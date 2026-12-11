"""
Routes for other services, never browsers. Today: dealer-hub ends a dealer's
sessions after a password change or reset, or a deactivation.

Called inside the cluster only, with dealer-hub's own token (X-Service-Token =
TOKEN_FROM_DEALER_HUB here, TOKEN_TO_AUTH there). auth.<domain>'s public ingress
sends every other path here too, so a request that came through it (ingress-nginx
always sets the forwarding headers, which a client can't remove) gets a 404.
"""
import hmac
import logging
import re

from fastapi import APIRouter, Depends, Header, HTTPException, Request, Response

from app.core.config import get_settings
from app.integrations import hydra

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/internal", include_in_schema=False)

_DEALER_ID = re.compile(r"^DLR-\d{6,}$")
# Set by ingress-nginx on every request it proxies
_INGRESS_HEADERS = ("x-forwarded-for", "x-real-ip", "x-forwarded-host")


def require_dealer_hub(request: Request, x_service_token: str = Header(default="")) -> None:
    if any(name in request.headers for name in _INGRESS_HEADERS):
        raise HTTPException(status_code=404, detail="Not Found")
    expected = get_settings().token_from_dealer_hub
    # Fail closed: with no token configured nothing matches, not even an empty header
    if not expected or not hmac.compare_digest(x_service_token.encode(), expected.encode()):
        raise HTTPException(status_code=401, detail="not authorized")
    logger.info("service call from dealer-hub: %s %s", request.method, request.url.path)


@router.post("/dealers/{dealer_id}/revoke-sessions", status_code=204, dependencies=[Depends(require_dealer_hub)])
async def revoke_dealer_sessions(dealer_id: str) -> Response:
    """Every Hydra session of this dealer (token subject = dealer_id): refresh tokens
    stop working and every browser must sign in again with the password."""
    if not _DEALER_ID.match(dealer_id):
        raise HTTPException(status_code=422, detail="not a dealer id")
    try:
        await hydra.revoke_subject_sessions(dealer_id)
    except hydra.HydraUnavailable as exc:
        raise HTTPException(status_code=503, detail="sign-in service temporarily unavailable") from exc
    logger.info("ended every session of dealer %s", dealer_id)
    return Response(status_code=204)
