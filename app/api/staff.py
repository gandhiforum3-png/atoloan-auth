"""
Atoloan staff sign-in (auth plan step 5c): email and password, then a passkey of theirs.

GET  /login (a staff app's challenge)  email + password
POST /login/staff                      check the password (bcrypt, throttled like dealers');
                                       then "Confirm with your passkey", offering only that
                                       staff member's passkeys (user verification required)
POST /login/staff/verify               check the answer: the passkey must belong to the staff
                                       member whose password was right, who must still be
                                       active; then accept the login (amr ["pwd", "hwk"])
GET  /staff/invite/{token}             a new staff member's single-use link (72 h): choose a
                                       password and create a passkey (discoverable, user
                                       verification required), in one step
POST /staff/invite/{token}             store both, use up the invite, point to the admin site

A password alone isn't enough, and neither is a passkey alone: on a shared computer,
a coworker's saved passkey is no way in without their password. Every WebAuthn
challenge lives server-side (auth_challenges), bound to the Hydra login or to the
invite, and is answered at most once.
"""
import logging

import asyncio

from fastapi import APIRouter, Form, Query, Request
from sqlalchemy.exc import IntegrityError

from app.api.login import _EMAIL, _MAX_CHALLENGE, _accept, _login_request, _Stop
from app.api.pages import message_page, render
from app.copy import pick_language
from app.core import passwords, webauthn_ceremony
from app.core.captcha import client_ip
from app.core.config import get_settings
from app.core.sites import page_origin
from app.db import get_engine
from app.services import second_factor
from app.services import staff as staff_service

logger = logging.getLogger(__name__)

router = APIRouter(tags=["staff"])

_FLOW_ID = 36
_CREDENTIAL_MAX = 16_384
_TOKEN_MAX = 128


def staff_login_page(request: Request, lang: str, login_challenge: str, email: str | None = None,
                     error: str | None = None, status_code: int = 200):
    """The staff sign-in form: email and password."""
    return render(request, "staff_login.html", lang, status_code=status_code, challenge=login_challenge,
                  email=email, error=error)


@router.post("/login/staff")
async def staff_password(
    request: Request,
    login_challenge: str = Form(..., max_length=_MAX_CHALLENGE),
    email: str = Form("", max_length=320),
    password: str = Form("", max_length=200),
    lang: str = Form("en", max_length=8),
):
    lang = pick_language(lang)
    try:
        await _login_request(request, login_challenge, lang, want="staff")
    except _Stop as stop:
        return stop.response
    email = email.strip().lower()

    def again(error: str, status_code: int):
        return staff_login_page(request, lang, login_challenge, email=email, error=error, status_code=status_code)

    if not _EMAIL.match(email):
        return again("wrong_password", 401)
    ip = client_ip(request) or ""
    # The failure count must commit, so the outcome is acted on after the transaction
    async with get_engine().begin() as conn:
        if await staff_service.login_throttled(conn, email, ip):
            return again("dealer_throttled", 429)
        record = await staff_service.sign_in_record(conn, email)
        ok = await asyncio.to_thread(passwords.check, password, record["password_hash"] if record else None)
        # A deactivated staff member gets the same answer as a wrong password
        if not ok or not record["active"]:
            await staff_service.record_failed_login(conn, email, ip)
            staff_id = None
        else:
            await staff_service.clear_failed_logins(conn, email, ip)
            staff_id = record["staff_id"]
            passkeys = await second_factor.passkeys_of(conn, staff_id)
            if passkeys:
                challenge = webauthn_ceremony.new_challenge()
                flow = await staff_service.start_login(conn, staff_id, login_challenge, challenge)
    if staff_id is None:
        return again("wrong_password", 401)
    if not passkeys:  # only after a reset, whose invite sets both again
        return again("staff_no_passkey", 403)
    options = webauthn_ceremony.authentication_options(challenge=challenge, passkeys=passkeys, strict=True)
    return render(request, "staff_passkey.html", lang, challenge=login_challenge, flow=flow, options=options)


@router.post("/login/staff/verify")
async def verify_staff_passkey(
    request: Request,
    login_challenge: str = Form(..., max_length=_MAX_CHALLENGE),
    flow: str = Form(..., max_length=_FLOW_ID),
    credential: str = Form("", max_length=_CREDENTIAL_MAX),
    lang: str = Form("en", max_length=8),
):
    lang = pick_language(lang)
    try:
        await _login_request(request, login_challenge, lang, want="staff")
    except _Stop as stop:
        return stop.response
    subject = None
    async with get_engine().begin() as conn:
        state = await staff_service.take_flow(conn, flow, "staff_login", login_challenge)
        if state is None or state["challenge"] is None or not state["subject"]:
            failure = "start_over"
        else:
            failure = None
            try:
                credential_id = webauthn_ceremony.credential_id_of(credential)
                passkey = await staff_service.passkey_by_credential(conn, credential_id)
                # Theirs: the staff member whose password was right, not anyone's saved on this computer
                if passkey is None or passkey["subject"] != state["subject"]:
                    raise webauthn_ceremony.CeremonyFailed("not this staff member's passkey")
                staff = await staff_service.active_staff(conn, state["subject"])
                if staff is None:
                    raise webauthn_ceremony.CeremonyFailed("not an active staff member")
                new_count = webauthn_ceremony.verify_authentication(
                    credential, challenge=bytes(state["challenge"]), public_key=bytes(passkey["public_key"]),
                    sign_count=int(passkey["sign_count"]), origin=page_origin(request), strict=True)
                await second_factor.record_use(conn, passkey["id"], new_count)
                await staff_service.record_login(conn, staff["staff_id"])
                subject = staff["staff_id"]
            except webauthn_ceremony.CeremonyFailed as exc:
                logger.info("staff passkey sign-in failed: %s", exc)
                failure = "staff_passkey_failed"
    if subject is None:
        # Back to the password: the passkey step is answered once
        return staff_login_page(request, lang, login_challenge, error=failure, status_code=400)
    logger.info("staff member %s signed in", subject)
    return await _accept(request, login_challenge, lang, "staff", subject)


# --- Invites ---

def _token_ok(token: str) -> bool:
    return 20 <= len(token) <= _TOKEN_MAX and all(c.isalnum() or c in "-_" for c in token)


def _invite_page(request: Request, lang: str, token: str, invite: dict, flow: str, options: str,
                 error: str | None = None, status_code: int = 200):
    return render(request, "staff_invite.html", lang, status_code=status_code, token=token, flow=flow, options=options,
                  name=invite["name"], email=invite["email"], error=error)


async def _fresh_invite_page(request: Request, lang: str, token: str, error: str | None = None, status_code: int = 200):
    async with get_engine().begin() as conn:
        invite = await staff_service.live_invite(conn, token)
        if invite is None:
            return message_page(request, lang, "invite_expired", 410)
        challenge = webauthn_ceremony.new_challenge()
        flow = await staff_service.start_registration(conn, invite["staff_id"], token, challenge)
        existing = await second_factor.passkeys_of(conn, invite["staff_id"])
    options = webauthn_ceremony.registration_options(
        challenge=challenge, subject=invite["staff_id"], email=invite["email"], name=invite["name"],
        existing=existing, strict=True)
    return _invite_page(request, lang, token, invite, flow, options, error=error, status_code=status_code)


@router.get("/staff/invite/{token}")
async def invite_page(request: Request, token: str, lang: str | None = Query(None, max_length=8)):
    lang = pick_language(lang, request.headers.get("accept-language"))
    if not _token_ok(token):
        return message_page(request, lang, "invite_expired", 410)
    return await _fresh_invite_page(request, lang, token)


@router.post("/staff/invite/{token}")
async def create_staff_passkey(
    request: Request,
    token: str,
    flow: str = Form(..., max_length=_FLOW_ID),
    credential: str = Form("", max_length=_CREDENTIAL_MAX),
    password: str = Form("", max_length=200),
    confirm: str = Form("", max_length=200),
    lang: str = Form("en", max_length=8),
):
    lang = pick_language(lang)
    if not _token_ok(token):
        return message_page(request, lang, "invite_expired", 410)
    error = "password_mismatch" if password != confirm else passwords.problem(password)
    if error:
        return await _fresh_invite_page(request, lang, token, error=error, status_code=400)
    password_hash = await asyncio.to_thread(passwords.hash_password, password)
    try:
        async with get_engine().begin() as conn:
            # Locked for the whole registration: the same invite can't be used twice at once
            invite = await staff_service.live_invite(conn, token, lock=True)
            if invite is None:
                return message_page(request, lang, "invite_expired", 410)
            state = await staff_service.take_flow(conn, flow, "staff_register", staff_service.invite_binding(token))
            if state is None or state["challenge"] is None or state["subject"] != invite["staff_id"]:
                error = "start_over_invite"
            else:
                try:
                    new = webauthn_ceremony.verify_registration(credential, challenge=bytes(state["challenge"]),
                                                              origin=page_origin(request), strict=True)
                except webauthn_ceremony.CeremonyFailed as exc:
                    logger.info("staff passkey registration failed for %s: %s", invite["staff_id"], exc)
                    error = "passkey_failed"
                else:
                    await second_factor.add_passkey(
                        conn, invite["staff_id"], credential_id=new.credential_id, public_key=new.public_key,
                        sign_count=new.sign_count, transports=new.transports, aaguid=new.aaguid, name=None)
                    await staff_service.set_password(conn, invite["staff_id"], password_hash)
                    await staff_service.use_invite(conn, token)
    except IntegrityError:  # this credential is already registered (to anyone)
        error = "passkey_exists"
    if error:
        return await _fresh_invite_page(request, lang, token, error=error, status_code=400)
    logger.info("staff member %s set a password and created a passkey", invite["staff_id"])
    return render(request, "staff_done.html", lang, admin_site_url=get_settings().admin_site_url)
