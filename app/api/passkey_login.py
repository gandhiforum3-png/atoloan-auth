"""
The dealer's second step, after dealer-hub accepted the password (auth plan step 5b).

POST /login/passkey/verify    a dealer with a passkey: check the WebAuthn assertion
POST /login/passkey/later     no passkey yet, still within the setup period: sign in without one
POST /login/passkey/setup     no passkey yet: email a 6-digit code to the dealer (proves the email)
POST /login/passkey/code      check that code, then show the passkey creation step
POST /login/passkey/register  check the new passkey, store it, end every other session, sign in

Every form carries Hydra's login_challenge and the flow id from auth_challenges; who
passed the password is read from that row, never from the browser. A flow lasts 15
minutes from the password, a WebAuthn challenge 5.
"""
import asyncio
import logging
from datetime import datetime, timezone

from fastapi import APIRouter, Form, Request
from sqlalchemy.exc import IntegrityError

from app.api.login import (
    _MAX_CHALLENGE,
    _CODE,
    _FORM,
    AMR_PASSKEY,
    _accept,
    _login_request,
    _Stop,
    days_left,
    passkey_page,
    setup_page,
)
from app.api.pages import message_page, render
from app.copy import pick_language
from app.core import webauthn_ceremony
from app.core.sites import page_origin
from app.db import get_engine
from app.integrations import dealer_hub, hydra
from app.integrations.email import send_passkey_code
from app.services import second_factor

logger = logging.getLogger(__name__)

router = APIRouter(tags=["passkeys"])

_FLOW_ID = 36
_CREDENTIAL_MAX = 16_384  # a WebAuthn response is a few KB, attestation included


async def _dealer_request(request: Request, login_challenge: str, lang: str):
    """None if Hydra's login request is live and for a dealer app; else the page to show."""
    try:
        await _login_request(request, login_challenge, lang, want="dealer")
    except _Stop as stop:
        return stop.response
    return None


def _start_over(request: Request, lang: str, login_challenge: str):
    """The flow is gone (too slow, or already used): back to the password form."""
    return render(request, _FORM["dealer"], lang, status_code=410, challenge=login_challenge, error="start_over")


@router.post("/login/passkey/verify")
async def verify_passkey(
    request: Request,
    login_challenge: str = Form(..., max_length=_MAX_CHALLENGE),
    flow: str = Form(..., max_length=_FLOW_ID),
    credential: str = Form("", max_length=_CREDENTIAL_MAX),
    lang: str = Form("en", max_length=8),
):
    lang = pick_language(lang)
    if (stop := await _dealer_request(request, login_challenge, lang)) is not None:
        return stop
    async with get_engine().begin() as conn:
        state = await second_factor.get_flow(conn, flow, "passkey_login", login_challenge)
        if state is None or state["challenge"] is None:
            return _start_over(request, lang, login_challenge)
        subject = state["subject"]
        ok = False
        try:
            credential_id = webauthn_ceremony.credential_id_of(credential)
            passkey = await second_factor.passkey_for_use(conn, subject, credential_id)
            if passkey is None:
                raise webauthn_ceremony.CeremonyFailed("not one of this user's passkeys")
            new_count = webauthn_ceremony.verify_authentication(
                credential, challenge=bytes(state["challenge"]), public_key=bytes(passkey["public_key"]),
                sign_count=int(passkey["sign_count"]), origin=page_origin(request))
            await second_factor.record_use(conn, passkey["id"], new_count)
            await second_factor.end_flow(conn, flow)
            ok = True
        except webauthn_ceremony.CeremonyFailed as exc:
            logger.info("passkey sign-in failed for %s: %s", subject, exc)
            # A new challenge for the next try: one never verifies twice
            challenge = webauthn_ceremony.new_challenge()
            await second_factor.set_flow_challenge(conn, flow, challenge)
            passkeys = await second_factor.passkeys_of(conn, subject)
    if ok:
        return await _accept(request, login_challenge, lang, "dealer", subject, amr=AMR_PASSKEY)
    return passkey_page(request, lang, login_challenge, flow, "login",
                        webauthn_ceremony.authentication_options(challenge=challenge, passkeys=passkeys),
                        error="passkey_failed", status_code=400)


@router.post("/login/passkey/later")
async def later(
    request: Request,
    login_challenge: str = Form(..., max_length=_MAX_CHALLENGE),
    flow: str = Form(..., max_length=_FLOW_ID),
    lang: str = Form("en", max_length=8),
):
    lang = pick_language(lang)
    if (stop := await _dealer_request(request, login_challenge, lang)) is not None:
        return stop
    async with get_engine().begin() as conn:
        state = await second_factor.get_flow(conn, flow, "passkey_register", login_challenge)
        if state is None:
            return _start_over(request, lang, login_challenge)
        subject = state["subject"]
        deadline = await second_factor.enroll_deadline(conn, subject)
        if deadline <= datetime.now(timezone.utc):
            return setup_page(request, lang, login_challenge, flow, deadline, error="setup_required", status_code=403)
        await second_factor.end_flow(conn, flow)
    # Remembered no longer than the deadline: after it, this browser must sign in and set one up
    return await _accept(request, login_challenge, lang, "dealer", subject, remember_until=deadline)


@router.post("/login/passkey/setup")
async def send_setup_code(
    request: Request,
    login_challenge: str = Form(..., max_length=_MAX_CHALLENGE),
    flow: str = Form(..., max_length=_FLOW_ID),
    lang: str = Form("en", max_length=8),
):
    lang = pick_language(lang)
    if (stop := await _dealer_request(request, login_challenge, lang)) is not None:
        return stop
    async with get_engine().connect() as conn:
        state = await second_factor.get_flow(conn, flow, "passkey_register", login_challenge)
    if state is None:
        return _start_over(request, lang, login_challenge)
    subject = state["subject"]
    try:
        user = await dealer_hub.get_user(subject)
    except dealer_hub.DealerHubUnavailable:
        return message_page(request, lang, "unavailable", 503)
    if user is None:  # deactivated since the password
        return _start_over(request, lang, login_challenge)
    try:
        # Sent inside the transaction: if the email fails, the code rolls back
        async with get_engine().begin() as conn:
            code = await second_factor.issue_code(conn, subject, login_challenge)
            await asyncio.to_thread(send_passkey_code, user["email"], code, lang)
    except second_factor.CodeRateLimited:
        async with get_engine().begin() as conn:
            deadline = await second_factor.enroll_deadline(conn, subject)
        return setup_page(request, lang, login_challenge, flow, deadline, error="passkey_code_limited", status_code=429)
    except RuntimeError as exc:  # SES sender or code key missing in a deployed env
        logger.error("passkey setup unavailable: %s", exc)
        return message_page(request, lang, "unavailable", 503)
    except Exception as exc:
        logger.error("sending the passkey setup code failed: %s", type(exc).__name__)
        return message_page(request, lang, "unavailable", 502)
    return render(request, "passkey_code.html", lang, challenge=login_challenge, flow=flow, email=user["email"])


@router.post("/login/passkey/code")
async def check_setup_code(
    request: Request,
    login_challenge: str = Form(..., max_length=_MAX_CHALLENGE),
    flow: str = Form(..., max_length=_FLOW_ID),
    code: str = Form("", max_length=16),
    email: str = Form("", max_length=320),
    lang: str = Form("en", max_length=8),
):
    lang = pick_language(lang)
    if (stop := await _dealer_request(request, login_challenge, lang)) is not None:
        return stop

    def code_page(error: str, status_code: int):
        return render(request, "passkey_code.html", lang, status_code=status_code, challenge=login_challenge,
                      flow=flow, email=email, error=error)

    code = code.strip()
    # The failed-attempt count must commit, so the outcome is acted on after the transaction
    async with get_engine().begin() as conn:
        state = await second_factor.get_flow(conn, flow, "passkey_register", login_challenge)
        if state is None:
            return _start_over(request, lang, login_challenge)
        subject = state["subject"]
        result = await second_factor.check_code(conn, subject, login_challenge, code) if _CODE.match(code) else "bad"
        if result == "ok":
            challenge = webauthn_ceremony.new_challenge()
            await second_factor.set_flow_challenge(conn, flow, challenge)
            existing = await second_factor.passkeys_of(conn, subject)
        deadline = await second_factor.enroll_deadline(conn, subject)
    if result == "bad":
        return code_page("bad_code", 400)
    if result == "wrong":
        return code_page("wrong_code", 400)
    if result == "expired":
        return setup_page(request, lang, login_challenge, flow, deadline, error="passkey_code_expired", status_code=410)
    try:
        user = await dealer_hub.get_user(subject)
    except dealer_hub.DealerHubUnavailable:
        return message_page(request, lang, "unavailable", 503)
    if user is None:
        return _start_over(request, lang, login_challenge)
    options = webauthn_ceremony.registration_options(challenge=challenge, subject=subject, email=user["email"],
                                                     name=user.get("name"), existing=existing)
    can_defer = deadline > datetime.now(timezone.utc)
    return passkey_page(request, lang, login_challenge, flow, "register", options, can_defer=can_defer,
                        days=days_left(deadline))


@router.post("/login/passkey/register")
async def register_passkey(
    request: Request,
    login_challenge: str = Form(..., max_length=_MAX_CHALLENGE),
    flow: str = Form(..., max_length=_FLOW_ID),
    credential: str = Form("", max_length=_CREDENTIAL_MAX),
    lang: str = Form("en", max_length=8),
):
    lang = pick_language(lang)
    if (stop := await _dealer_request(request, login_challenge, lang)) is not None:
        return stop
    error = None
    try:
        async with get_engine().begin() as conn:
            state = await second_factor.get_flow(conn, flow, "passkey_register", login_challenge)
            # The challenge is set only once the emailed code was right
            if state is None or state["challenge"] is None:
                return _start_over(request, lang, login_challenge)
            subject = state["subject"]
            try:
                new = webauthn_ceremony.verify_registration(credential, challenge=bytes(state["challenge"]),
                                                          origin=page_origin(request))
            except webauthn_ceremony.CeremonyFailed as exc:
                logger.info("passkey registration failed for %s: %s", subject, exc)
                error = "passkey_failed"
            else:
                await second_factor.add_passkey(
                    conn, subject, credential_id=new.credential_id, public_key=new.public_key, sign_count=new.sign_count,
                    transports=new.transports, aaguid=new.aaguid, name=None)
                await second_factor.end_flow(conn, flow)
    except IntegrityError:  # this credential is already registered (to anyone)
        error = "passkey_exists"
    if error:
        async with get_engine().begin() as conn:
            state = await second_factor.get_flow(conn, flow, "passkey_register", login_challenge)
            if state is None or state["challenge"] is None:
                return _start_over(request, lang, login_challenge)
            challenge = webauthn_ceremony.new_challenge()
            await second_factor.set_flow_challenge(conn, flow, challenge)
            existing = await second_factor.passkeys_of(conn, subject)
            deadline = await second_factor.enroll_deadline(conn, subject)
        try:
            user = await dealer_hub.get_user(subject)
        except dealer_hub.DealerHubUnavailable:
            return message_page(request, lang, "unavailable", 503)
        if user is None:
            return _start_over(request, lang, login_challenge)
        options = webauthn_ceremony.registration_options(challenge=challenge, subject=subject, email=user["email"],
                                                         name=user.get("name"), existing=existing)
        return passkey_page(request, lang, login_challenge, flow, "register", options, error=error, status_code=400,
                            can_defer=deadline > datetime.now(timezone.utc), days=days_left(deadline))
    # Every session from before the passkey (signed in with the password alone) ends now,
    # so any browser Hydra still remembers for this dealer signed in with the passkey
    try:
        await hydra.revoke_subject_sessions(subject)
    except hydra.HydraUnavailable:
        logger.error("could not end the earlier sessions of %s after adding a passkey", subject)
        return message_page(request, lang, "unavailable", 503)
    logger.info("dealer user %s added a passkey", subject)
    return await _accept(request, login_challenge, lang, "dealer", subject, amr=AMR_PASSKEY)
