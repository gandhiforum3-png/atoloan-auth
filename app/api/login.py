"""
Hydra's login endpoint: who is signing in.

GET  /login?login_challenge=…     Hydra sends the browser here. A remembered browser
                                  (skip) goes straight back, once the account is checked
                                  still active (remembered as another kind of account, from
                                  another of our sites: that browser's sign-in is forgotten
                                  and this one starts afresh); otherwise the sign-in form:
                                    customer apps (CUSTOMER_CLIENTS): email -> 6-digit code
                                    dealer apps (DEALER_CLIENTS):     email + password
                                    staff apps (STAFF_CLIENTS):       email + password, then
                                                                      a passkey (app/api/staff.py)
POST /login/email                 Customers: Turnstile, then email a 6-digit code.
POST /login/code                  Customers: check the code.
POST /login/dealer                Dealers: dealer-hub checks the password, then the passkey
                                  step (app/api/passkey_login.py): use one, or set one up
                                  (put off for up to DEALER_PASSKEY_GRACE_DAYS).

On success the login is accepted with Hydra and the browser goes back to Hydra (303).
A login for any other client is rejected back to it.
"""
import asyncio
import logging
import math
import re
from datetime import datetime, timezone
from typing import Literal

from fastapi import APIRouter, Form, Query, Request
from urllib.parse import urlencode

from fastapi.responses import RedirectResponse

from app.api.pages import message_page, render
from app.copy import pick_language
from app.core import webauthn_ceremony
from app.core.captcha import CaptchaFailed, CaptchaUnavailable, client_ip, verify_captcha
from app.core.config import get_settings
from app.core.sites import site_for, site_of
from app.db import get_engine
from app.integrations import dealer_hub, hydra
from app.integrations.email import send_disabled_notice, send_login_code
from app.services import customers, second_factor
from app.services import staff as staff_service

logger = logging.getLogger(__name__)

router = APIRouter(tags=["login"])

Kind = Literal["customer", "dealer", "staff"]

_EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_CODE = re.compile(r"^\d{6}$")
# Hydra v26 challenges are stateless encrypted blobs, ~1.7 KB
_MAX_CHALLENGE = 4096
_CHALLENGE = Query(..., min_length=1, max_length=_MAX_CHALLENGE)
# RFC 8176 authentication methods: a one-time password (the emailed code) / a password,
# plus a hardware-bound key (the passkey) for dealers who have one
_AMR: dict[Kind, list[str]] = {"customer": ["otp"], "dealer": ["pwd"], "staff": ["pwd", "hwk"]}
AMR_PASSKEY = ["pwd", "hwk"]
# A sign-in remembered for less than this isn't remembered at all
_MIN_REMEMBER = 60
_FORM: dict[Kind, str] = {"customer": "email.html", "dealer": "dealer.html"}


class _Stop(Exception):
    """Finish the request with this response (a dead-end page or a redirect)."""

    def __init__(self, response):
        self.response = response


def _redirect(url: str) -> RedirectResponse:
    # 303: the browser follows a form POST with a GET
    return RedirectResponse(url, status_code=303)


def _kind_of(client_id: str | None) -> Kind | None:
    settings = get_settings()
    if client_id in settings.customer_client_ids:
        return "customer"
    if client_id in settings.dealer_client_ids:
        return "dealer"
    if client_id in settings.staff_client_ids:
        return "staff"
    return None


async def _reject(request: Request, challenge: str, lang: str, description: str):
    try:
        return _redirect(await hydra.reject_login(challenge, "access_denied", description))
    except (hydra.ChallengeGone, hydra.HydraUnavailable):
        return message_page(request, lang, "error", 400)


async def _login_request(request: Request, challenge: str, lang: str, want: Kind | None = None) -> tuple[dict, Kind]:
    """Hydra's login request and which kind of user it's for, if it's live and for
    one of our apps (of kind `want`, when given). Otherwise raises _Stop with the
    page (or Hydra redirect) to show instead."""
    try:
        login = await hydra.get_login_request(challenge)
    except hydra.ChallengeGone:
        raise _Stop(message_page(request, lang, "expired", 410))
    except hydra.HydraUnavailable:
        raise _Stop(message_page(request, lang, "unavailable", 503))
    client_id = (login.get("client") or {}).get("client_id")
    kind = _kind_of(client_id)
    if kind is None:
        logger.warning("login refused: client %s has no sign-in page here", client_id)
        raise _Stop(await _reject(request, challenge, lang, "no sign-in page for this client"))
    if want is not None and kind != want:
        # A customer form posted with a dealer app's challenge, or the reverse
        raise _Stop(message_page(request, lang, "error", 400))
    return login, kind


async def _accept(request: Request, challenge: str, lang: str, kind: Kind, subject: str, *,
                  amr: list[str] | None = None, remember_until: datetime | None = None) -> RedirectResponse:
    """`remember_until`: Hydra must forget this sign-in by then (a dealer who put off
    their passkey is remembered no longer than their setup deadline)."""
    remember_for = get_settings().login_remember_seconds
    if remember_until is not None:
        remember_for = min(remember_for, int((remember_until - datetime.now(timezone.utc)).total_seconds()))
    try:
        return _redirect(await hydra.accept_login(
            challenge,
            subject=subject,
            remember_for=max(remember_for, 0),
            remember=remember_for >= _MIN_REMEMBER,
            amr=amr or _AMR[kind],
            context={"typ": kind},
        ))
    except hydra.ChallengeGone:
        return message_page(request, lang, "expired", 410)
    except hydra.HydraUnavailable:
        return message_page(request, lang, "unavailable", 503)


def _kind_of_subject(subject: str) -> Kind | None:
    """Whose subject this is: staff STF-…, dealer users USR-…, customers a number."""
    if subject.startswith("STF-"):
        return "staff"
    if subject.startswith("USR-"):
        return "dealer"
    if subject.isdigit():
        return "customer"
    return None


async def _switch_account(request: Request, login: dict, challenge: str, lang: str, kind: Kind):
    """The browser is remembered as another kind of account (someone signed in to another
    of our sites in it). Forget that sign-in in this browser only and start this one
    afresh: Hydra then has no session to skip with and shows this site's sign-in page.
    Without this, Hydra would only let the remembered account in, and this site refuses it."""
    sid = login.get("session_id") or ""
    request_url = login.get("request_url") or ""
    # Hydra's own authorization URL, back on Hydra (auth.<domain>/oauth2/auth); anything else
    # would make this an open redirect
    if not sid or not request_url.startswith(get_settings().public_origin + "/oauth2/auth?"):
        logger.warning("remembered %s account on a %s sign-in, and no way to restart it", _kind_of_subject(login.get("subject") or ""), kind)
        return await _reject(request, challenge, lang, "signed in as another kind of account")
    try:
        await hydra.revoke_login_session(sid)
    except hydra.HydraUnavailable:
        return message_page(request, lang, "unavailable", 503)
    logger.info("browser remembered as a %s account: forgotten here for a %s sign-in",
                _kind_of_subject(login.get("subject") or "") or "unknown", kind)
    return _redirect(request_url)


async def _still_active(kind: Kind, subject: str) -> bool | None:
    """Whether a remembered subject may still sign in; None if that can't be checked now."""
    if kind == "customer":
        async with get_engine().connect() as conn:
            return await customers.active_customer(conn, subject) is not None
    if kind == "staff":
        async with get_engine().connect() as conn:
            return await staff_service.active_staff(conn, subject) is not None
    try:
        return await dealer_hub.get_user(subject) is not None
    except dealer_hub.DealerHubUnavailable:
        return None


@router.get("/login")
async def login_page(request: Request, login_challenge: str = _CHALLENGE, lang: str | None = Query(None, max_length=8)):
    try:
        login, kind = await _login_request(request, login_challenge, pick_language(lang))
    except _Stop as stop:
        return stop.response
    ui_locales = (login.get("oidc_context") or {}).get("ui_locales") or []
    lang = pick_language(lang, " ".join(ui_locales), request.headers.get("accept-language"))

    if login.get("skip"):
        # Hydra remembers this browser. The account may have been closed,
        # disabled or deactivated since, so check before letting it straight back in.
        subject = login.get("subject") or ""
        if _kind_of_subject(subject) != kind:
            return await _switch_account(request, login, login_challenge, lang, kind)
        active = await _still_active(kind, subject)
        if active is None:
            return message_page(request, lang, "unavailable", 503)
        if not active:
            return await _reject(request, login_challenge, lang, "account unavailable")
        if kind == "dealer":
            # Remembered dealer sessions are safe to resume: adding a passkey ends every
            # earlier session, and one that put the passkey off is remembered no longer
            # than the setup deadline. Past the deadline without a passkey: sign in again.
            async with get_engine().begin() as conn:
                has_passkey = bool(await second_factor.passkeys_of(conn, subject))
                deadline = None if has_passkey else await second_factor.enroll_deadline(conn, subject)
            if has_passkey:
                return await _accept(request, login_challenge, lang, kind, subject, amr=AMR_PASSKEY)
            if deadline <= datetime.now(timezone.utc):
                return _sign_in_form(request, kind, lang, login_challenge)
            return await _accept(request, login_challenge, lang, kind, subject, remember_until=deadline)
        return await _accept(request, login_challenge, lang, kind, subject)

    return _sign_in_form(request, kind, lang, login_challenge)


def _sign_in_form(request: Request, kind: Kind, lang: str, login_challenge: str):
    """The form for this kind of account, on its own site's address when it has one
    (DEALER_SIGNIN_URL / STAFF_SIGNIN_URL), otherwise here on PUBLIC_URL."""
    home, here = site_for(kind), site_of(request)
    if home != here:
        base = home.url if home else f"{get_settings().public_url.rstrip('/')}/login"
        return _redirect(f"{base}?{urlencode({'login_challenge': login_challenge, 'lang': lang})}")
    if kind == "staff":
        from app.api.staff import staff_login_page  # it imports this module

        return staff_login_page(request, lang, login_challenge)
    return render(request, _FORM[kind], lang, challenge=login_challenge)


# --- Customers: emailed code ---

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
        await _login_request(request, login_challenge, lang, want="customer")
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
        await _login_request(request, login_challenge, lang, want="customer")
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
    return await _accept(request, login_challenge, lang, "customer", str(account_id))


# --- Dealers: email + password, checked by dealer-hub ---

@router.post("/login/dealer")
async def dealer_login(
    request: Request,
    login_challenge: str = Form(..., max_length=_MAX_CHALLENGE),
    email: str = Form("", max_length=320),
    password: str = Form("", max_length=200),
    lang: str = Form("en", max_length=8),
):
    lang = pick_language(lang)
    try:
        await _login_request(request, login_challenge, lang, want="dealer")
    except _Stop as stop:
        return stop.response

    def again(error: str, status_code: int):
        return render(request, "dealer.html", lang, status_code=status_code, challenge=login_challenge, email=email, error=error)

    email = email.strip().lower()
    # bcrypt reads at most 72 bytes; dealer-hub refuses longer ones, so do it here first
    if not _EMAIL.match(email) or not password or len(password.encode()) > 72:
        return again("wrong_password", 401)
    try:
        dealer = await dealer_hub.dealer_login(email, password, client_ip(request))
    except dealer_hub.Throttled:
        return again("dealer_throttled", 429)
    except dealer_hub.DealerHubUnavailable:
        return message_page(request, lang, "unavailable", 503)
    if dealer is None:
        return again("wrong_password", 401)
    # The token subject is the person (USR-…), not the dealership: several users share a dealer_id.
    # Not accepted yet: the passkey comes next. The flow row records who passed the password.
    subject = dealer["user_id"]
    async with get_engine().begin() as conn:
        passkeys = await second_factor.passkeys_of(conn, subject)
        if passkeys:
            challenge = webauthn_ceremony.new_challenge()
            flow = await second_factor.start_flow(conn, subject, "passkey_login", login_challenge, challenge)
        else:
            deadline = await second_factor.enroll_deadline(conn, subject)
            flow = await second_factor.start_flow(conn, subject, "passkey_register", login_challenge)
    if passkeys:
        return passkey_page(request, lang, login_challenge, flow, "login",
                            webauthn_ceremony.authentication_options(challenge=challenge, passkeys=passkeys))
    return setup_page(request, lang, login_challenge, flow, deadline)


# --- Dealer second-factor pages (used here and by app/api/passkey_login.py) ---

def days_left(deadline: datetime) -> int:
    return max(math.ceil((deadline - datetime.now(timezone.utc)).total_seconds() / 86400), 0)


def setup_page(request: Request, lang: str, challenge: str, flow: str, deadline: datetime,
               error: str | None = None, status_code: int = 200):
    """No passkey yet: set one up now, or later while the setup period lasts."""
    days = days_left(deadline)
    return render(request, "passkey_setup.html", lang, status_code=status_code, challenge=challenge, flow=flow,
                  can_defer=deadline > datetime.now(timezone.utc), days=days, error=error)


def passkey_page(request: Request, lang: str, challenge: str, flow: str, mode: Literal["login", "register"], options: str,
                 error: str | None = None, status_code: int = 200, can_defer: bool = False, days: int = 0):
    return render(request, "passkey.html", lang, status_code=status_code, challenge=challenge, flow=flow,
                  mode=mode, options=options, error=error, can_defer=can_defer, days=days)
