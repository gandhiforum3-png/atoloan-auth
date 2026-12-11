"""
Hydra's login endpoint: who is signing in.

GET  /login?login_challenge=…     Hydra sends the browser here. A remembered browser
                                  (skip) goes straight back; otherwise the email form.
POST /login/email                 Turnstile, then email a 6-digit code.
POST /login/code                  Check the code, accept the login with Hydra, and
                                  send the browser back to Hydra (303).

Customers only for now (clients in CUSTOMER_CLIENTS); any other client's login
is rejected back to it. Dealer password login comes next.
"""
import asyncio
import logging
import re

from fastapi import APIRouter, Form, Query, Request
from fastapi.responses import RedirectResponse

from app.api.pages import message_page, render
from app.copy import pick_language
from app.core.captcha import CaptchaFailed, CaptchaUnavailable, client_ip, verify_captcha
from app.core.config import get_settings
from app.db import get_engine
from app.integrations import hydra
from app.integrations.email import send_disabled_notice, send_login_code
from app.services import customers

logger = logging.getLogger(__name__)

router = APIRouter(tags=["login"])

_EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_CODE = re.compile(r"^\d{6}$")
# Hydra v26 challenges are stateless encrypted blobs, ~1.7 KB
_MAX_CHALLENGE = 4096
_CHALLENGE = Query(..., min_length=1, max_length=_MAX_CHALLENGE)
_CUSTOMER_AMR = ["otp"]  # RFC 8176: a one-time password (the emailed code)


class _Stop(Exception):
    """Finish the request with this response (a dead-end page or a redirect)."""

    def __init__(self, response):
        self.response = response


def _redirect(url: str) -> RedirectResponse:
    # 303: the browser follows a form POST with a GET
    return RedirectResponse(url, status_code=303)


async def _customer_login_request(request: Request, challenge: str, lang: str) -> dict:
    """Hydra's login request, if it's live and for a customer client. Otherwise
    raises _Stop with the page (or Hydra redirect) to show instead."""
    try:
        login = await hydra.get_login_request(challenge)
    except hydra.ChallengeGone:
        raise _Stop(message_page(request, lang, "expired", 410))
    except hydra.HydraUnavailable:
        raise _Stop(message_page(request, lang, "unavailable", 503))
    client_id = (login.get("client") or {}).get("client_id")
    if client_id not in get_settings().customer_client_ids:
        logger.warning("login refused: client %s has no sign-in page here", client_id)
        try:
            raise _Stop(_redirect(await hydra.reject_login(challenge, "access_denied", "no sign-in page for this client")))
        except (hydra.ChallengeGone, hydra.HydraUnavailable):
            raise _Stop(message_page(request, lang, "error", 400))
    return login


async def _accept_customer(request: Request, challenge: str, lang: str, account_id: int) -> RedirectResponse:
    try:
        return _redirect(await hydra.accept_login(
            challenge,
            subject=str(account_id),
            remember_for=get_settings().login_remember_seconds,
            amr=_CUSTOMER_AMR,
            context={"typ": "customer"},
        ))
    except hydra.ChallengeGone:
        return message_page(request, lang, "expired", 410)
    except hydra.HydraUnavailable:
        return message_page(request, lang, "unavailable", 503)


@router.get("/login")
async def login_page(request: Request, login_challenge: str = _CHALLENGE, lang: str | None = Query(None, max_length=8)):
    try:
        login = await _customer_login_request(request, login_challenge, pick_language(lang))
    except _Stop as stop:
        return stop.response
    ui_locales = (login.get("oidc_context") or {}).get("ui_locales") or []
    lang = pick_language(lang, " ".join(ui_locales), request.headers.get("accept-language"))

    if login.get("skip"):
        # Hydra remembers this browser. The account may have been closed or
        # disabled since, so check before letting it straight back in.
        async with get_engine().connect() as conn:
            customer = await customers.active_customer(conn, login.get("subject") or "")
        if customer is None:
            try:
                return _redirect(await hydra.reject_login(login_challenge, "access_denied", "account unavailable"))
            except (hydra.ChallengeGone, hydra.HydraUnavailable):
                return message_page(request, lang, "error", 400)
        return await _accept_customer(request, login_challenge, lang, customer["id"])

    return render(request, "email.html", lang, challenge=login_challenge)


@router.post("/login/email")
async def request_code(
    request: Request,
    login_challenge: str = Form(..., max_length=_MAX_CHALLENGE),
    email: str = Form("", max_length=320),
    lang: str = Form("en", max_length=8),
    turnstile_token: str = Form("", alias="cf-turnstile-response", max_length=2048),
):
    lang = pick_language(lang)
    try:
        await _customer_login_request(request, login_challenge, lang)
    except _Stop as stop:
        return stop.response

    def again(error: str, status_code: int):
        return render(request, "email.html", lang, status_code=status_code, challenge=login_challenge, email=email, error=error)

    email = customers.normalize_email(email)
    if not _EMAIL.match(email):
        return again("bad_email", 400)
    try:
        await verify_captcha(turnstile_token, client_ip(request))
    except CaptchaFailed:
        return again("captcha_failed", 403)
    except CaptchaUnavailable:
        return message_page(request, lang, "unavailable", 503)

    try:
        # Sent inside the transaction: if the email fails, the new code rolls back,
        # the code already in the customer's inbox keeps working and no send is used up
        async with get_engine().begin() as conn:
            code = await customers.issue_code(conn, email)
            if code is None:  # disabled account: tell them why, instead of a code
                await asyncio.to_thread(send_disabled_notice, email, lang)
            else:
                await asyncio.to_thread(send_login_code, email, code, lang)
    except customers.CodeRateLimited:
        return again("rate_limited", 429)
    except RuntimeError as exc:  # CUSTOMER_AUTH_SECRET or SES sender missing in a deployed env
        logger.error("sign-in unavailable: %s", exc)
        return message_page(request, lang, "unavailable", 503)
    except Exception as exc:
        # Type only: SES errors can quote the recipient address
        logger.error("sending sign-in email failed: %s", type(exc).__name__)
        return again("send_failed", 502)
    return render(request, "code.html", lang, challenge=login_challenge, email=email)


@router.post("/login/code")
async def check_code(
    request: Request,
    login_challenge: str = Form(..., max_length=_MAX_CHALLENGE),
    email: str = Form("", max_length=320),
    code: str = Form("", max_length=16),
    lang: str = Form("en", max_length=8),
):
    lang = pick_language(lang)
    try:
        await _customer_login_request(request, login_challenge, lang)
    except _Stop as stop:
        return stop.response

    email = customers.normalize_email(email)
    if not _EMAIL.match(email):
        return render(request, "email.html", lang, status_code=400, challenge=login_challenge, error="bad_email")
    code = code.strip()
    if not _CODE.match(code):
        return render(request, "code.html", lang, status_code=400, challenge=login_challenge, email=email, error="bad_code")

    # The failed-attempt count must commit, so the outcome is acted on after the transaction
    async with get_engine().begin() as conn:
        result = await customers.verify_code(conn, email, code)
        account_id = await customers.sign_in(conn, email) if result == "ok" else None
    if result == "wrong":
        return render(request, "code.html", lang, status_code=400, challenge=login_challenge, email=email, error="wrong_code")
    if result == "expired":
        return render(request, "email.html", lang, status_code=410, challenge=login_challenge, email=email, error="expired_code")
    if result == "locked":
        return render(request, "email.html", lang, status_code=429, challenge=login_challenge, email=email, error="locked")
    return await _accept_customer(request, login_challenge, lang, account_id)
