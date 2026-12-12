"""
Routes for other services, never browsers. Today: dealer-hub ends a dealer user's
sessions after a password change or reset, a role change, or a deactivation.

Called inside the cluster only, with dealer-hub's service token (audience
atoloans-auth, scope sessions:revoke). auth.<domain>'s public ingress sends every
other path here too, so a request that came through it (ingress-nginx always sets
the forwarding headers, which a client can't remove) gets a 404.
"""
import logging
import re

from fastapi import APIRouter, Depends, HTTPException, Request, Response

from app.core.service_auth import require_session_revoker
from app.integrations import hydra

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/internal", include_in_schema=False)

_USER_ID = re.compile(r"^USR-\d{6,}$")
# Set by ingress-nginx on every request it proxies
_INGRESS_HEADERS = ("x-forwarded-for", "x-real-ip", "x-forwarded-host")


async def require_dealer_hub(request: Request) -> None:
    if any(name in request.headers for name in _INGRESS_HEADERS):
        raise HTTPException(status_code=404, detail="Not Found")
    caller = await require_session_revoker(request)
    logger.info("service call from %s: %s %s", caller.client_id, request.method, request.url.path)


@router.post("/users/{user_id}/revoke-sessions", status_code=204, dependencies=[Depends(require_dealer_hub)])
async def revoke_user_sessions(user_id: str) -> Response:
    """Every Hydra session of this dealer user (token subject = user_id): refresh tokens
    stop working and every browser must sign in again with the password."""
    if not _USER_ID.match(user_id):
        raise HTTPException(status_code=422, detail="not a dealer user id")
    try:
        await hydra.revoke_subject_sessions(user_id)
    except hydra.HydraUnavailable as exc:
        raise HTTPException(status_code=503, detail="sign-in service temporarily unavailable") from exc
    logger.info("ended every session of dealer user %s", user_id)
    return Response(status_code=204)
