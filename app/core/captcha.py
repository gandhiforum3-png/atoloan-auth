"""
Cloudflare Turnstile check for the anonymous step of sign-in (asking for a code),
and the client-IP lookup.
"""
import logging
from urllib.parse import urlsplit

import httpx
from fastapi import Request

from app.core.config import get_settings

logger = logging.getLogger(__name__)

_TURNSTILE_VERIFY_URL = "https://challenges.cloudflare.com/turnstile/v0/siteverify"


class CaptchaFailed(Exception):
    pass


class CaptchaUnavailable(Exception):
    pass


def client_ip(request: Request) -> str | None:
    # ingress-nginx sets X-Real-IP to the connecting address (not client-controlled)
    return request.headers.get("x-real-ip") or (request.client.host if request.client else None)


async def verify_captcha(token: str | None, ip: str | None, action: str = "login", origin: str | None = None) -> None:
    """`origin`: the page's own (sites.page_origin), PUBLIC_URL's by default. No-op when TURNSTILE_SECRET_KEY is unset locally; in a deployed env a missing
    secret refuses (CaptchaUnavailable) instead of silently skipping the check."""
    settings = get_settings()
    if not settings.turnstile_secret_key:
        if settings.is_local:
            return
        logger.error("TURNSTILE_SECRET_KEY is not set in %s — refusing sign-in", settings.app_env)
        raise CaptchaUnavailable
    if not token:
        raise CaptchaFailed
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            response = await client.post(
                _TURNSTILE_VERIFY_URL,
                data={"secret": settings.turnstile_secret_key, "response": token, "remoteip": ip or ""},
            )
        result = response.json()
    except Exception as exc:
        logger.error("captcha verification failed: %s", type(exc).__name__)
        raise CaptchaUnavailable from exc
    # The token must have been minted for this form, on the page it was posted from
    if not (
        result.get("success") is True
        and result.get("action") == action
        and result.get("hostname") == urlsplit(origin or settings.public_url).hostname
    ):
        raise CaptchaFailed
