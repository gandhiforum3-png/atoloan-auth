"""
Routes for other services, never browsers: dealer-hub only, with its service token
(audience atoloans-auth), each route needing its own scope.

  POST   /internal/users/{user_id}/revoke-sessions  sessions:revoke   end every Hydra session of a dealer user
  POST   /internal/passkeys/status                  passkeys:read     how many passkeys, setup deadline (user list)
  DELETE /internal/users/{user_id}/passkeys         passkeys:reset    an owner resets a user's passkeys

auth.<domain>'s public ingress sends every other path here too, so a request that
came through it (ingress-nginx always sets the forwarding headers, which a client
can't remove) gets a 404.
"""
import logging
import re
from datetime import datetime

from fastapi import APIRouter, HTTPException, Request, Response
from pydantic import BaseModel, Field

from app.core.service_auth import require_dealer_hub_scope
from app.db import get_engine
from app.integrations import hydra
from app.services import second_factor

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/internal", include_in_schema=False)

_USER_ID = re.compile(r"^USR-\d{6,}$")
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
