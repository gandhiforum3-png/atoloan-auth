"""
Service tokens: how one Atoloans service gets an access token to call another.

    source = ServiceTokenSource(issuer=settings.auth_issuer,
                                client_id=settings.auth_client_id,
                                client_secret=settings.auth_client_secret)
    headers = await source.headers("atoloans-rate-sheets", ["ratesheets:parse"])
    await client.post(url, headers=headers, ...)

Each service is a Hydra OAuth client. It asks Hydra's token endpoint for a token with the
client credentials grant: for one audience (the service it's about to call) and only the
scopes that call needs. The client secret goes only to Hydra, never to another service.

Tokens are cached per (audience, scopes) until shortly before they expire (Hydra issues
them for 5 minutes), so a busy service asks Hydra about once every 4 minutes per target,
not once per call. Concurrent callers wait for the same fetch.
"""
import asyncio
import logging
import time
from collections.abc import Iterable
from urllib.parse import quote

import httpx

logger = logging.getLogger(__name__)


class ServiceTokenError(Exception):
    """Hydra didn't issue a token: unreachable, or it refused this client (the call can't be made)."""


class ServiceTokenSource:
    """One per service (its own client); safe to share across requests and tasks."""

    def __init__(
        self,
        *,
        issuer: str,
        client_id: str,
        client_secret: str,
        token_url: str | None = None,
        refresh_margin_seconds: int = 60,
        http_timeout_seconds: float = 5.0,
        transport: httpx.AsyncBaseTransport | None = None,
    ):
        if not issuer or not client_id or not client_secret:
            raise ValueError("issuer, client_id and client_secret are required")
        self.client_id = client_id
        self.token_url = token_url or issuer.rstrip("/") + "/oauth2/token"
        # client_secret_basic: both parts form-urlencoded before base64 (RFC 6749 §2.3.1)
        self._auth = httpx.BasicAuth(quote(client_id, safe=""), quote(client_secret, safe=""))
        self.margin = refresh_margin_seconds
        self._timeout = http_timeout_seconds
        self._transport = transport
        self._cache: dict[tuple[str, frozenset[str]], tuple[str, float]] = {}
        self._locks: dict[tuple[str, frozenset[str]], asyncio.Lock] = {}

    async def token(self, audience: str, scopes: Iterable[str]) -> str:
        """An access token for `audience` carrying exactly `scopes`; ServiceTokenError if none."""
        key = (audience, frozenset(scopes))
        if not audience or not key[1]:
            raise ValueError("an audience and at least one scope are required")
        cached = self._cache.get(key)
        if cached and cached[1] > time.monotonic():
            return cached[0]
        lock = self._locks.setdefault(key, asyncio.Lock())
        async with lock:
            cached = self._cache.get(key)
            if cached and cached[1] > time.monotonic():
                return cached[0]
            token, lifetime = await self._fetch(audience, key[1])
            # Refresh ahead of expiry; a very short lifetime is used for at most half of it
            keep = max(min(lifetime - self.margin, lifetime / 2), 0)
            self._cache[key] = (token, time.monotonic() + keep)
            return token

    async def headers(self, audience: str, scopes: Iterable[str]) -> dict[str, str]:
        return {"Authorization": f"Bearer {await self.token(audience, scopes)}"}

    def forget(self, audience: str, scopes: Iterable[str]) -> None:
        """Drop a cached token (the target refused it as invalid), so the next call fetches anew."""
        self._cache.pop((audience, frozenset(scopes)), None)

    async def _fetch(self, audience: str, scopes: frozenset[str]) -> tuple[str, float]:
        data = {"grant_type": "client_credentials", "scope": " ".join(sorted(scopes)), "audience": audience}
        try:
            async with httpx.AsyncClient(timeout=self._timeout, transport=self._transport) as client:
                response = await client.post(self.token_url, data=data, auth=self._auth)
        except httpx.HTTPError as exc:
            logger.error("token request to %s failed: %s", self.token_url, type(exc).__name__)
            raise ServiceTokenError("token endpoint unreachable") from exc
        if response.status_code != 200:
            # Hydra's error code only (invalid_client, invalid_scope, ...): never the request
            try:
                error = response.json().get("error", "")
            except ValueError:
                error = ""
            logger.error("token for %s (%s) refused: HTTP %s %s", audience, " ".join(sorted(scopes)), response.status_code, error)
            raise ServiceTokenError(f"token refused: {error or response.status_code}")
        try:
            body = response.json()
            token = body["access_token"]
            lifetime = float(body.get("expires_in", 60))
        except (ValueError, KeyError, TypeError) as exc:
            raise ServiceTokenError("malformed token response") from exc
        if not isinstance(token, str) or not token:
            raise ServiceTokenError("malformed token response")
        return token, lifetime
