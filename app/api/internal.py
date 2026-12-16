"""
Routes for other services, never browsers: dealer-hub only, with its service token
(audience atoloans-auth), each route needing its own scope.

  POST   /internal/users/{user_id}/revoke-sessions  sessions:revoke   end every Hydra session of a dealer user
  POST   /internal/passkeys/status                  passkeys:read     how many passkeys, setup deadline (user list)
  DELETE /internal/users/{user_id}/passkeys         passkeys:reset    an owner resets a user's passkeys
  GET    /internal/staff                            staff:read        Atoloan staff, for the admin site
  POST   /internal/staff                            staff:manage      add a staff member and email their invite
  PATCH  /internal/staff/{staff_id}                 staff:manage      deactivate or reactivate
  POST   /internal/staff/{staff_id}/reset           staff:manage      lost password or passkey: clear both, email a new invite

Staff routes take the acting staff member (`actor`, STF-…) from dealer-hub, which checked
their token; it's logged and recorded, and nobody can deactivate or reset themselves.

auth.<domain>'s public ingress sends every other path here too, so a request that
came through it (ingress-nginx always sets the forwarding headers, which a client
can't remove) gets a 404.
"""
import asyncio
import logging
import re
from datetime import datetime

from fastapi import APIRouter, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from app.core.config import get_settings
from app.core.sites import signin_base
from app.core.service_auth import require_dealer_hub_scope
from app.db import get_engine
from app.integrations import hydra
from app.integrations.email import send_staff_invite
from app.services import second_factor
from app.services import staff as staff_service

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/internal", include_in_schema=False)

_USER_ID = re.compile(r"^USR-\d{6,}$")
_STAFF_ID = re.compile(r"^STF-\d{6,}$")
_EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
# Set by ingress-nginx on every request it proxies
_INGRESS_HEADERS = ("x-forwarded-for", "x-real-ip", "x-forwarded-host")
MAX_STATUS_IDS = 200


async def _dealer_hub(request: Request, scope: str) -> None:
    if any(name in request.headers for name in _INGRESS_HEADERS):
        raise HTTPException(status_code=404, detail="Not Found")
    caller = await require_dealer_hub_scope(request, scope)
    logger.info("service call from %s: %s %s", caller.client_id, request.method, request.url.path)


def _user_id(user_id: str) -> str:
    if not _USER_ID.match(user_id):
        raise HTTPException(status_code=422, detail="not a dealer user id")
    return user_id


async def _end_sessions(user_id: str) -> None:
    try:
        await hydra.revoke_subject_sessions(user_id)
    except hydra.HydraUnavailable as exc:
        raise HTTPException(status_code=503, detail="sign-in service temporarily unavailable") from exc


@router.post("/users/{user_id}/revoke-sessions", status_code=204)
async def revoke_user_sessions(user_id: str, request: Request) -> Response:
    """Every Hydra session of this dealer user (token subject = user_id): refresh tokens
    stop working and every browser must sign in again with the password."""
    await _dealer_hub(request, "sessions:revoke")
    await _end_sessions(_user_id(user_id))
    logger.info("ended every session of dealer user %s", user_id)
    return Response(status_code=204)


class StatusRequest(BaseModel):
    user_ids: list[str] = Field(..., max_length=MAX_STATUS_IDS)


class PasskeyStatus(BaseModel):
    passkeys: int
    enroll_deadline: datetime | None


@router.post("/passkeys/status")
async def passkey_status(body: StatusRequest, request: Request) -> dict[str, PasskeyStatus]:
    """For dealer-hub's user list: each user's passkey count and, without one, the date
    they must have set one up by (null if they haven't been asked yet)."""
    await _dealer_hub(request, "passkeys:read")
    ids = [_user_id(u) for u in dict.fromkeys(body.user_ids)]
    if not ids:
        return {}
    async with get_engine().connect() as conn:
        found = await second_factor.status(conn, ids)
    return {u: PasskeyStatus(**found.get(u, {"passkeys": 0, "enroll_deadline": None})) for u in ids}


@router.delete("/users/{user_id}/passkeys", status_code=204)
async def reset_passkeys(user_id: str, request: Request) -> Response:
    """A lost or replaced device: delete the user's passkeys, give them a fresh setup
    window, and end their sessions so their next sign-in asks for a new passkey."""
    await _dealer_hub(request, "passkeys:reset")
    user_id = _user_id(user_id)
    async with get_engine().begin() as conn:
        removed = await second_factor.remove_passkeys(conn, user_id)
    await _end_sessions(user_id)
    logger.info("reset the passkeys of dealer user %s (%d removed)", user_id, removed)
    return Response(status_code=204)


# ── Atoloan staff (auth plan step 5c) ─────────────────────────────────────────────

class StaffOut(BaseModel):
    staff_id: str
    email: str
    name: str
    active: bool
    created_at: datetime
    last_login_at: datetime | None
    passkeys: int = 0


class NewStaff(BaseModel):
    email: str = Field(..., max_length=320)
    name: str = Field(..., min_length=1, max_length=200)
    actor: str = Field(..., max_length=20)


class StaffChange(BaseModel):
    active: bool
    actor: str = Field(..., max_length=20)


class Actor(BaseModel):
    actor: str = Field(..., max_length=20)


def _staff_id(staff_id: str) -> str:
    if not _STAFF_ID.match(staff_id):
        raise HTTPException(status_code=422, detail="not a staff id")
    return staff_id


def _invite_link(token: str) -> str:
    # On the admin site's address when staff sign in there (STAFF_SIGNIN_URL)
    return f"{signin_base('staff')}/staff/invite/{token}"


async def _email_invite(member: dict, token: str) -> None:
    """502 if the email can't be sent; the staff member and their invite stay (resend with reset)."""
    try:
        await asyncio.to_thread(send_staff_invite, member["email"], member["name"], _invite_link(token),
                                get_settings().staff_invite_hours)
    except Exception as exc:  # SES errors can quote the address: type only
        logger.error("staff invite email for %s failed: %s", member["staff_id"], type(exc).__name__)
        raise HTTPException(status_code=502, detail="the invite email could not be sent; reset the staff member to try again") from exc


@router.get("/staff")
async def list_staff(request: Request) -> list[StaffOut]:
    await _dealer_hub(request, "staff:read")
    async with get_engine().connect() as conn:
        return [StaffOut(**m) for m in await staff_service.list_staff(conn)]


@router.post("/staff", status_code=201)
async def add_staff(body: NewStaff, request: Request) -> StaffOut:
    await _dealer_hub(request, "staff:manage")
    actor = _staff_id(body.actor)
    email = body.email.strip().lower()
    if not _EMAIL.match(email) or not body.name.strip():
        raise HTTPException(status_code=422, detail="a valid email and a name are required")
    try:
        async with get_engine().begin() as conn:
            member = await staff_service.create_staff(conn, email=email, name=body.name, created_by=actor)
            token = await staff_service.issue_invite(conn, member["staff_id"])
    except staff_service.StaffExists:
        return JSONResponse(status_code=409, content={"detail": "a staff member with this email already exists"})
    logger.info("staff member %s added by %s", member["staff_id"], actor)
    await _email_invite(member, token)
    return StaffOut(**member)


@router.patch("/staff/{staff_id}")
async def change_staff(staff_id: str, body: StaffChange, request: Request) -> StaffOut:
    await _dealer_hub(request, "staff:manage")
    staff_id, actor = _staff_id(staff_id), _staff_id(body.actor)
    if not body.active and actor == staff_id:
        return JSONResponse(status_code=409, content={"detail": "you can't deactivate yourself"})
    try:
        async with get_engine().begin() as conn:
            member = await staff_service.set_active(conn, staff_id, body.active)
    except staff_service.LastActiveStaff:
        return JSONResponse(status_code=409, content={"detail": "at least one staff member must stay active"})
    if member is None:
        raise HTTPException(status_code=404, detail="no such staff member")
    if not body.active:
        await _end_sessions(staff_id)
    logger.info("staff member %s %s by %s", staff_id, "reactivated" if body.active else "deactivated", actor)
    async with get_engine().connect() as conn:
        passkeys = len(await second_factor.passkeys_of(conn, staff_id))
    return StaffOut(**member, passkeys=passkeys)


@router.post("/staff/{staff_id}/reset", status_code=204)
async def reset_staff(staff_id: str, body: Actor, request: Request) -> Response:
    """A lost password or passkey: clear the password, remove every passkey, end the
    sessions, email a new invite (which sets both again)."""
    await _dealer_hub(request, "staff:manage")
    staff_id, actor = _staff_id(staff_id), _staff_id(body.actor)
    if actor == staff_id:
        return JSONResponse(status_code=409, content={"detail": "ask another staff member to reset your sign-in"})
    async with get_engine().begin() as conn:
        member = await staff_service.get_staff(conn, staff_id)
        if member is None:
            raise HTTPException(status_code=404, detail="no such staff member")
        removed = await staff_service.remove_passkeys(conn, staff_id)
        await staff_service.set_password(conn, staff_id, None)
        token = await staff_service.issue_invite(conn, staff_id)
    await _end_sessions(staff_id)
    logger.info("staff member %s reset by %s (%d passkeys removed)", staff_id, actor, removed)
    await _email_invite(member, token)
    return Response(status_code=204)
