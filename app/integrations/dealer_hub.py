"""
dealer-hub-backend's /internal/auth routes: dealer passwords live there until
dealer accounts are redesigned (auth plan step 5). Called with this service's
token from Hydra (audience atoloans-dealer-api, scope dealers:authenticate).
Dealer-hub throttles failed logins per (email, browser IP) and per email.
"""
import logging
from urllib.parse import quote

import httpx
from atoloans_auth_client import ServiceTokenError

from app.core import service_auth
from app.core.config import get_settings

logger = logging.getLogger(__name__)


class DealerHubUnavailable(Exception):
    pass


class Throttled(Exception):
    """Too many failed sign-ins for this email (from this address)."""


AUDIENCE = "atoloans-dealer-api"
SCOPES = ("dealers:authenticate",)


async def _client() -> httpx.AsyncClient:
    try:
        headers = await service_auth.token_source().headers(AUDIENCE, SCOPES)
    except (ServiceTokenError, ValueError) as exc:  # Hydra refused us, or AUTH_CLIENT_SECRET unset
        logger.error("no service token for dealer-hub: %s", exc)
        raise DealerHubUnavailable from exc
    return httpx.AsyncClient(base_url=get_settings().dealer_hub_url.rstrip("/"), headers=headers, timeout=10.0)


async def dealer_login(email: str, password: str, client_ip: str | None) -> dict | None:
    """The dealer user for a right password on an active account (user_id, dealer_id, role, ...);
    None for a wrong one."""
    try:
        async with await _client() as client:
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


async def find_user(email: str) -> dict | None:
    """{user_id, email, name} of the active dealer user with this email (any case), or
    None: unknown, deactivated, or their dealership is deactivated. For password reset."""
    try:
        async with await _client() as client:
            response = await client.post("/internal/auth/users/lookup", json={"email": email})
    except httpx.HTTPError as exc:
        logger.error("dealer-hub user lookup by email failed: %s", type(exc).__name__)
        raise DealerHubUnavailable from exc
    if response.status_code == 200:
        return response.json()
    if response.status_code == 404:
        return None
    logger.error("dealer-hub user lookup by email returned %s", response.status_code)
    raise DealerHubUnavailable


class PasswordRejected(Exception):
    """dealer-hub's password rules refused the new password; `detail` says why."""

    def __init__(self, detail: str):
        super().__init__(detail)
        self.detail = detail


async def set_password(user_id: str, new_password: str) -> None:
    """Sets a dealer user's password (a reset by email link). PasswordRejected if
    dealer-hub's rules refuse it; DealerHubUnavailable otherwise (incl. unknown user)."""
    try:
        async with await _client() as client:
            response = await client.post(f"/internal/auth/users/{quote(user_id, safe='')}/password",
                                         json={"new_password": new_password})
    except httpx.HTTPError as exc:
        logger.error("dealer-hub password set failed: %s", type(exc).__name__)
        raise DealerHubUnavailable from exc
    if response.status_code in (200, 204):
        return
    if response.status_code == 422:
        detail = _detail(response)
        raise PasswordRejected(detail if isinstance(detail, str) else "That password isn't allowed.")
    logger.error("dealer-hub password set returned %s", response.status_code)
    raise DealerHubUnavailable


async def get_user(user_id: str) -> dict | None:
    """The dealer user if still active (and their dealership); None if unknown or deactivated."""
    try:
        async with await _client() as client:
            response = await client.get(f"/internal/auth/users/{quote(user_id, safe='')}")
    except httpx.HTTPError as exc:
        logger.error("dealer-hub user lookup failed: %s", type(exc).__name__)
        raise DealerHubUnavailable from exc
    if response.status_code == 200:
        return response.json()
    if response.status_code == 404:
        return None
    logger.error("dealer-hub user lookup returned %s%s", response.status_code,
                 " (atoloans-auth's service token was refused)" if response.status_code == 401 else "")
    raise DealerHubUnavailable
