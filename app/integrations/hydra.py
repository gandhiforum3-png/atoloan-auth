"""
Ory Hydra admin API: the login, consent and logout requests this service answers.

Hydra sends the browser here with a one-time challenge; we look the request up,
decide, and send the browser back to the `redirect_to` Hydra returns. Paths and
fields are from Hydra v26.2.0's OpenAPI spec (spec/api.json).
"""
import logging
from typing import Any

import httpx

from app.core.config import get_settings

logger = logging.getLogger(__name__)

_TIMEOUT = 10.0


class HydraUnavailable(Exception):
    """Hydra didn't answer, or answered something unexpected."""


class ChallengeGone(Exception):
    """The challenge is unknown, used or expired (Hydra 404 / 409 / 410): start over."""


async def _call(method: str, flow: str, action: str, challenge: str, body: dict | None = None) -> dict[str, Any]:
    path = f"/admin/oauth2/auth/requests/{flow}" + (f"/{action}" if action else "")
    url = get_settings().hydra_admin_url.rstrip("/") + path
    try:
        async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
            response = await client.request(method, url, params={f"{flow}_challenge": challenge}, json=body)
    except httpx.HTTPError as exc:
        logger.error("hydra %s %s failed: %s", method, path, type(exc).__name__)
        raise HydraUnavailable(path) from exc
    if response.status_code in (404, 409, 410):
        raise ChallengeGone(path)
    if response.status_code >= 400:
        # No body in the log: Hydra's error can quote request data
        logger.error("hydra %s %s returned %s", method, path, response.status_code)
        raise HydraUnavailable(path)
    try:
        return response.json()
    except ValueError as exc:
        raise HydraUnavailable(path) from exc


def _redirect(result: dict) -> str:
    try:
        return result["redirect_to"]
    except (KeyError, TypeError) as exc:
        raise HydraUnavailable("no redirect_to") from exc


async def get_login_request(challenge: str) -> dict:
    return await _call("GET", "login", "", challenge)


async def accept_login(challenge: str, *, subject: str, remember_for: int, amr: list[str], context: dict,
                       remember: bool = True) -> str:
    # remember_for 0 would mean "for the browser session", so a sign-in that mustn't be
    # remembered says remember=False instead
    return _redirect(await _call("PUT", "login", "accept", challenge, {
        "subject": subject,
        "remember": remember,
        "remember_for": remember_for if remember else 0,
        "amr": amr,
        "context": context,
    }))


async def reject_login(challenge: str, error: str, description: str) -> str:
    return _redirect(await _call("PUT", "login", "reject", challenge, {"error": error, "error_description": description}))


async def get_consent_request(challenge: str) -> dict:
    return await _call("GET", "consent", "", challenge)


async def accept_consent(challenge: str, *, grant_scope: list[str], audience: list[str], session: dict) -> str:
    return _redirect(await _call("PUT", "consent", "accept", challenge, {
        "grant_scope": grant_scope,
        "grant_access_token_audience": audience,
        # First-party clients only (skip_consent): nothing for the user to remember
        "remember": False,
        "session": session,
    }))


async def reject_consent(challenge: str, error: str, description: str) -> str:
    return _redirect(await _call("PUT", "consent", "reject", challenge, {"error": error, "error_description": description}))


async def revoke_subject_sessions(subject: str) -> None:
    """End everything Hydra holds for a subject: every consent session, which revokes
    the refresh tokens (and opaque access tokens) issued under it, then every login
    session, so no browser Hydra remembers can sign in again without a password.
    Already-issued JWT access tokens stay valid until they expire (5 minutes):
    services check them offline."""
    base = get_settings().hydra_admin_url.rstrip("/")
    for path, params in (
        ("/admin/oauth2/auth/sessions/consent", {"subject": subject, "all": "true"}),
        ("/admin/oauth2/auth/sessions/login", {"subject": subject}),
    ):
        try:
            async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
                response = await client.delete(base + path, params=params)
        except httpx.HTTPError as exc:
            logger.error("hydra DELETE %s failed: %s", path, type(exc).__name__)
            raise HydraUnavailable(path) from exc
        # 404: nothing to revoke for this subject
        if response.status_code >= 400 and response.status_code != 404:
            logger.error("hydra DELETE %s returned %s", path, response.status_code)
            raise HydraUnavailable(path)


async def revoke_login_session(sid: str) -> None:
    """End one browser's login session (Hydra's session_id): that browser has to sign
    in again, every other browser of the same person is left alone."""
    base = get_settings().hydra_admin_url.rstrip("/")
    try:
        async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
            response = await client.delete(base + "/admin/oauth2/auth/sessions/login", params={"sid": sid})
    except httpx.HTTPError as exc:
        logger.error("hydra DELETE login session failed: %s", type(exc).__name__)
        raise HydraUnavailable("login session") from exc
    # 404: already gone
    if response.status_code >= 400 and response.status_code != 404:
        logger.error("hydra DELETE login session returned %s", response.status_code)
        raise HydraUnavailable("login session")


async def get_logout_request(challenge: str) -> dict:
    return await _call("GET", "logout", "", challenge)


async def accept_logout(challenge: str) -> str:
    return _redirect(await _call("PUT", "logout", "accept", challenge))
