"""
Checks an Atoloans access token: a JWT that Ory Hydra signed (ES256) and
atoloans-auth filled in, following the JWT access-token profile (RFC 9068).

A token is accepted only if all of these hold:
- it is signed with one of the issuer's current public keys (JWKS), using an
  allowed algorithm (ES256 by default; never "none" or an HMAC algorithm);
- `iss` is exactly the expected issuer, and `aud` includes this service's audience;
- it isn't expired, and isn't used before `nbf` (with a small leeway for clock skew);
- it carries `sub`, `client_id`, `iat`, `exp` and `jti`. ID tokens have no
  `client_id`, so one can't be passed off as an access token.

Keys are fetched from the issuer's JWKS and cached. A token signed with a key
id the cache doesn't know triggers one refetch (Hydra rotated its key), at most
once per `refetch_interval`, so a stream of forged key ids can't hammer Hydra.
"""
import asyncio
import json
import logging
import time
from dataclasses import dataclass, field
from typing import Any

import httpx
import jwt
from jwt.algorithms import get_default_algorithms

logger = logging.getLogger(__name__)

_REQUIRED = ["iss", "aud", "sub", "exp", "iat", "client_id", "jti"]


class AuthError(Exception):
    """The token is missing, malformed, forged, expired or not meant for this service (401)."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


class AuthUnavailable(Exception):
    """The issuer's keys can't be fetched, so no token can be checked right now (503)."""


@dataclass(frozen=True)
class Principal:
    """Who the token is for, from its claims."""

    sub: str
    typ: str | None          # "customer" | "dealer" (set by atoloans-auth at consent)
    client_id: str           # the app the token was issued to
    scopes: frozenset[str]
    roles: frozenset[str]
    email: str | None = None
    dealer_id: str | None = None
    expires_at: int = 0
    claims: dict[str, Any] = field(default_factory=dict, repr=False)

    @property
    def is_service(self) -> bool:
        """A client credentials token: a service acting as itself, not a person."""
        return self.typ is None and self.sub == self.client_id

    @classmethod
    def from_claims(cls, claims: dict[str, Any]) -> "Principal":
        scopes = claims.get("scp", [])
        if isinstance(scopes, str):  # strategies.jwt.scope_claim = string
            scopes = scopes.split()
        return cls(
            sub=str(claims["sub"]),
            typ=claims.get("typ"),
            client_id=str(claims["client_id"]),
            scopes=frozenset(s for s in scopes if isinstance(s, str)),
            roles=frozenset(r for r in claims.get("roles", []) if isinstance(r, str)),
            email=claims.get("email"),
            dealer_id=claims.get("dealer_id"),
            expires_at=int(claims["exp"]),
            claims=claims,
        )


class TokenVerifier:
    """One per service and audience; safe to share across requests (and event-loop tasks)."""

    def __init__(
        self,
        *,
        issuer: str,
        audience: str,
        jwks_url: str | None = None,
        algorithms: tuple[str, ...] = ("ES256",),
        leeway_seconds: int = 30,
        cache_seconds: int = 600,
        refetch_interval_seconds: int = 30,
        http_timeout_seconds: float = 5.0,
        transport: httpx.AsyncBaseTransport | None = None,
    ):
        if not issuer or not audience:
            raise ValueError("issuer and audience are required")
        unsafe = {a for a in algorithms if a == "none" or a.startswith("HS")}
        if unsafe or not algorithms:
            raise ValueError(f"refusing algorithms {sorted(unsafe) or algorithms}: use asymmetric ones like ES256")
        self.issuer = issuer
        self.audience = audience
        self.jwks_url = jwks_url or issuer.rstrip("/") + "/.well-known/jwks.json"
        self.algorithms = list(algorithms)
        self.leeway = leeway_seconds
        self.cache_seconds = cache_seconds
        self.refetch_interval = refetch_interval_seconds
        self._timeout = http_timeout_seconds
        self._transport = transport
        self._keys: dict[str, Any] = {}
        self._fetched_at = float("-inf")
        self._lock = asyncio.Lock()
        self._known_algs = get_default_algorithms()

    async def verify(self, token: str) -> Principal:
        """The token's principal, or AuthError (bad token) / AuthUnavailable (keys unreachable)."""
        if not token or token.count(".") != 2:
            raise AuthError("not a JWT")
        try:
            header = jwt.get_unverified_header(token)
        except jwt.InvalidTokenError as exc:
            raise AuthError("malformed header") from exc
        alg, kid = header.get("alg"), header.get("kid")
        # Checked before any key lookup: the algorithm comes from the token, so
        # an attacker could otherwise pick "none" or HMAC-with-the-public-key
        if alg not in self.algorithms:
            raise AuthError(f"algorithm {alg!r} not allowed")
        if not isinstance(kid, str) or not kid:
            raise AuthError("no key id")
        key = await self._key(kid)
        try:
            claims = jwt.decode(
                token,
                key=key,
                algorithms=self.algorithms,
                audience=self.audience,
                issuer=self.issuer,
                leeway=self.leeway,
                options={"require": _REQUIRED, "verify_signature": True, "strict_aud": False},
            )
        except jwt.ExpiredSignatureError as exc:
            raise AuthError("expired") from exc
        except jwt.InvalidAudienceError as exc:
            raise AuthError("not for this audience") from exc
        except jwt.InvalidIssuerError as exc:
            raise AuthError("wrong issuer") from exc
        except jwt.MissingRequiredClaimError as exc:
            raise AuthError(f"missing claim {exc.claim}") from exc
        except jwt.InvalidTokenError as exc:
            raise AuthError(type(exc).__name__) from exc
        return Principal.from_claims(claims)

    async def _key(self, kid: str):
        now = time.monotonic()
        if kid in self._keys and now - self._fetched_at < self.cache_seconds:
            return self._keys[kid]
        async with self._lock:
            now = time.monotonic()
            fresh = now - self._fetched_at < self.cache_seconds
            if kid in self._keys and fresh:
                return self._keys[kid]
            # Unknown kid with a fresh cache: refetch only if we haven't just done so
            if not fresh or now - self._fetched_at >= self.refetch_interval:
                await self._fetch()
            if kid not in self._keys:
                raise AuthError("unknown key id")
            return self._keys[kid]

    async def _fetch(self) -> None:
        try:
            async with httpx.AsyncClient(timeout=self._timeout, transport=self._transport) as client:
                response = await client.get(self.jwks_url)
                response.raise_for_status()
                jwks = response.json()
        except (httpx.HTTPError, ValueError) as exc:
            logger.error("fetching %s failed: %s", self.jwks_url, type(exc).__name__)
            if not self._keys:
                raise AuthUnavailable(self.jwks_url) from exc
            # Keep serving the keys we have; try again after the refetch interval
            self._fetched_at = time.monotonic() - self.cache_seconds + self.refetch_interval
            return
        keys = {}
        for jwk in jwks.get("keys", []):
            kid, alg = jwk.get("kid"), jwk.get("alg")
            if not kid or jwk.get("use", "sig") != "sig" or "d" in jwk:  # a private key here is a misconfiguration: skip it
                continue
            if alg and alg not in self.algorithms:
                continue
            algorithm = self._known_algs.get(alg or self.algorithms[0])
            if algorithm is None:
                continue
            try:
                keys[kid] = algorithm.from_jwk(json.dumps(jwk))
            except (jwt.InvalidKeyError, ValueError, TypeError):
                logger.warning("skipping unusable key %s in %s", kid, self.jwks_url)
        self._keys = keys
        self._fetched_at = time.monotonic()
