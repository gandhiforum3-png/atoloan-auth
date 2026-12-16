"""
Dealer password reset by email link (auth plan step 5b).

GET  /reset            the form: the dealer's email (Turnstile, like the customer email step)
POST /reset            always the same answer ("if that email has an account, a link is on
                       its way"); the lookup and the email happen after the response, so
                       neither the words nor the timing say whether the email exists
GET  /reset/{token}    the new-password form, if the link is live
POST /reset/{token}    dealer-hub sets the password (its rules apply), the link is used up,
                       every Hydra session of the dealer ends

The passkey is still asked for at the next sign-in: a reset changes the password only.
"""
import asyncio
import logging
import re

from fastapi import APIRouter, BackgroundTasks, Form, Query, Request

from app.api.pages import message_page, render
from app.copy import pick_language
from app.core.captcha import CaptchaFailed, CaptchaUnavailable, client_ip, verify_captcha
from app.core.sites import page_origin, signin_base
from app.db import get_engine
from app.integrations import dealer_hub, hydra
from app.integrations.email import send_reset_link
from app.services import password_resets

logger = logging.getLogger(__name__)

router = APIRouter(tags=["password-reset"])

_EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_TOKEN = re.compile(r"^[A-Za-z0-9_-]{20,128}$")
_MAX_PASSWORD_BYTES = 72  # bcrypt's limit; dealer-hub refuses longer ones


@router.get("/reset")
async def reset_form(request: Request, lang: str | None = Query(None, max_length=8)):
    lang = pick_language(lang, request.headers.get("accept-language"))
    return render(request, "reset_request.html", lang)


async def _send_link(email: str, ip: str | None, lang: str) -> None:
    """After the response: find the dealer user, issue a link, email it. Failures are
    logged only; the person was already told to check their email either way."""
    try:
        user = await dealer_hub.find_user(email)
        if user is None:
            logger.info("password reset asked for an email with no active dealer user")
            return
        async with get_engine().begin() as conn:
            token = await password_resets.issue(conn, subject=user["user_id"], email=user["email"], ip=ip)
            # On Dealer Hub's address when dealers sign in there (DEALER_SIGNIN_URL)
            link = f"{signin_base('dealer')}/reset/{token}?lang={lang}"
            await asyncio.to_thread(send_reset_link, user["email"], link, lang)
        logger.info("password reset link sent to dealer user %s", user["user_id"])
    except password_resets.ResetRateLimited:
        logger.warning("password reset refused: too many links for this email or address this hour")
    except dealer_hub.DealerHubUnavailable:
        logger.error("password reset: dealer-hub unavailable")
    except Exception as exc:  # SES errors can quote the address: type only
        logger.error("password reset email failed: %s", type(exc).__name__)


@router.post("/reset")
async def request_reset(
    request: Request,
    background: BackgroundTasks,
    email: str = Form("", max_length=320),
    lang: str = Form("en", max_length=8),
    turnstile_token: str = Form("", alias="cf-turnstile-response", max_length=2048),
):
    lang = pick_language(lang)
    email = email.strip().lower()
    if not _EMAIL.match(email):
        return render(request, "reset_request.html", lang, status_code=400, email=email, error="bad_email")
    try:
        await verify_captcha(turnstile_token, client_ip(request), action="reset", origin=page_origin(request))
    except CaptchaFailed:
        return render(request, "reset_request.html", lang, status_code=403, email=email, error="captcha_failed")
    except CaptchaUnavailable:
        return message_page(request, lang, "unavailable", 503)
    background.add_task(_send_link, email, client_ip(request), lang)
    return message_page(request, lang, "reset_sent", 200)


def _token_ok(token: str) -> bool:
    return bool(_TOKEN.match(token))


@router.get("/reset/{token}")
async def new_password_form(request: Request, token: str, lang: str | None = Query(None, max_length=8)):
    lang = pick_language(lang, request.headers.get("accept-language"))
    if not _token_ok(token):
        return message_page(request, lang, "reset_expired", 410)
    async with get_engine().connect() as conn:
        link = await password_resets.live(conn, token)
    if link is None:
        return message_page(request, lang, "reset_expired", 410)
    return render(request, "reset_password.html", lang, token=token, email=link["email"])


@router.post("/reset/{token}")
async def set_new_password(
    request: Request,
    token: str,
    password: str = Form("", max_length=200),
    confirm: str = Form("", max_length=200),
    lang: str = Form("en", max_length=8),
):
    lang = pick_language(lang)
    if not _token_ok(token):
        return message_page(request, lang, "reset_expired", 410)

    def again(email: str, error: str, status_code: int, detail: str | None = None):
        return render(request, "reset_password.html", lang, status_code=status_code, token=token, email=email,
                      error=error, detail=detail)

    # Locked for the whole change: the same link can't be used twice at once
    async with get_engine().begin() as conn:
        link = await password_resets.live(conn, token, lock=True)
        if link is None:
            return message_page(request, lang, "reset_expired", 410)
        if not password or password != confirm:
            return again(link["email"], "password_mismatch", 400)
        if len(password.encode()) > _MAX_PASSWORD_BYTES:
            return again(link["email"], "password_too_long", 400)
        try:
            await dealer_hub.set_password(link["subject"], password)
        except dealer_hub.PasswordRejected as exc:
            return again(link["email"], "password_rejected", 400, detail=exc.detail)
        except dealer_hub.DealerHubUnavailable:
            return message_page(request, lang, "unavailable", 503)
        await password_resets.use(conn, token)
        subject = link["subject"]
    try:
        await hydra.revoke_subject_sessions(subject)
    except hydra.HydraUnavailable:
        # The password is changed either way; sessions from before it last until they expire
        logger.error("password reset: could not end the sessions of %s", subject)
    logger.info("dealer user %s reset their password", subject)
    return message_page(request, lang, "password_changed", 200)
