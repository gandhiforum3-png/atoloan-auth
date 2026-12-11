"""
dealer-hub-backend's /internal/auth routes: dealer passwords live there until
dealer accounts are redesigned (auth plan step 5). Called with this service's
own token (TOKEN_TO_DEALER_HUB; dealer-hub's TOKEN_FROM_AUTH). Dealer-hub
throttles failed logins per (email, browser IP) and per email.
"""
import logging
from urllib.parse import quote

import httpx

from app.core.config import get_settings

logger = logging.getLogger(__name__)


class DealerHubUnavailable(Exception):
    pass


class Throttled(Exception):
    """Too many failed sign-ins for this email (from this address)."""


def _client() -> httpx.AsyncClient:
    settings = get_settings()
    return httpx.AsyncClient(
        base_url=settings.dealer_hub_url.rstrip("/"),
        headers={"X-Service-Token": settings.token_to_dealer_hub},
        timeout=10.0,
    )


async def dealer_login(email: str, password: str, client_ip: str | None) -> dict | None:
    """The dealer for a right password on an active account; None for a wrong one."""
    try:
        async with _client() as client:
            response = await client.post("/internal/auth/dealer-login",
                                         json={"email": email, "password": password, "client_ip": client_ip})
    except httpx.HTTPError as exc:
        logger.error("dealer-hub login check failed: %s", type(exc).__name__)
        raise DealerHubUnavailable from exc
    if response.status_code == 200:
        return response.json()
    if response.status_code == 401 and _detail(response) == "invalid email or password":
        return None
    if response.status_code == 422:  # not an email or password dealer-hub accepts: still just a failed sign-in
        return None
    if response.status_code == 429:
        raise Throttled
    # Any other 401 is dealer-hub refusing *our* token: a deployment problem, which
    # must not look like every dealer typing a wrong password
    logger.error("dealer-hub login check returned %s%s", response.status_code,
                 " (atoloans-auth's service token was refused)" if response.status_code == 401 else "")
    raise DealerHubUnavailable


def _detail(response: httpx.Response) -> str | None:
    try:
        return response.json().get("detail")
    except (ValueError, AttributeError):
        return None


async def get_dealer(dealer_id: str) -> dict | None:
    """The dealer if still active; None if unknown or deactivated."""
    try:
        async with _client() as client:
            response = await client.get(f"/internal/auth/dealers/{quote(dealer_id, safe='')}")
    except httpx.HTTPError as exc:
        logger.error("dealer-hub dealer lookup failed: %s", type(exc).__name__)
        raise DealerHubUnavailable from exc
    if response.status_code == 200:
        return response.json()
    if response.status_code == 404:
        return None
    logger.error("dealer-hub dealer lookup returned %s%s", response.status_code,
                 " (atoloans-auth's service token was refused)" if response.status_code == 401 else "")
    raise DealerHubUnavailable
