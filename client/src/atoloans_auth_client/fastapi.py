"""
FastAPI dependencies for routes that need a signed-in principal.

    verifier = TokenVerifier(issuer=settings.auth_issuer, audience="atoloans-api")
    require_customer = Authenticated(verifier, typ="customer")

    @router.get("/me")
    async def me(principal: Principal = Depends(require_customer)): ...

    require_admin = Authenticated(dealer_verifier, typ="dealer", roles={"admin"})

The token comes from `Authorization: Bearer …` (service-to-service calls) or, when
that's absent, `X-Auth-Request-Access-Token` (what ingress-nginx copies from the
oauth2-proxy gateway's answer). Where it came from doesn't matter for trust: the
token itself is verified either way.

Errors follow RFC 6750: 401 with `WWW-Authenticate: Bearer error="invalid_token"`
for a missing or bad token, 403 `insufficient_scope` for a valid token that
lacks the type, role or scope the route needs, 503 if the keys can't be fetched.
The reason a token failed is logged, never returned.
"""
import logging
from collections.abc import Iterable

from fastapi import HTTPException, Request

from atoloans_auth_client.verifier import AuthError, AuthUnavailable, Principal, TokenVerifier

logger = logging.getLogger(__name__)


def _unauthorized(error: str | None = None) -> HTTPException:
    challenge = "Bearer" + (f' error="{error}"' if error else "")
    return HTTPException(status_code=401, detail="not authenticated", headers={"WWW-Authenticate": challenge})


GATEWAY_HEADER = "x-auth-request-access-token"


def _token(request: Request) -> str | None:
    scheme, _, credentials = (request.headers.get("authorization") or "").partition(" ")
    if scheme.lower() == "bearer" and credentials.strip():
        return credentials.strip()
    return (request.headers.get(GATEWAY_HEADER) or "").strip() or None


class Authenticated:
    """A route dependency returning the Principal, or raising 401 / 403 / 503."""

    def __init__(
        self,
        verifier: TokenVerifier,
        *,
        typ: str | None = None,
        roles: Iterable[str] = (),
        scopes: Iterable[str] = (),
    ):
        self.verifier = verifier
        self.typ = typ
        self.roles = frozenset(roles)
        self.scopes = frozenset(scopes)

    async def __call__(self, request: Request) -> Principal:
        token = _token(request)
        if token is None:
            raise _unauthorized()  # no error code when no credentials were sent (RFC 6750 §3.1)
        try:
            principal = await self.verifier.verify(token)
        except AuthError as exc:
            logger.info("token refused on %s %s: %s", request.method, request.url.path, exc.reason)
            raise _unauthorized("invalid_token") from exc
        except AuthUnavailable as exc:
            raise HTTPException(status_code=503, detail="sign-in check unavailable") from exc
        missing = []
        if self.typ is not None and principal.typ != self.typ:
            missing.append(f"typ={self.typ}")
        missing += sorted(f"role={r}" for r in self.roles - principal.roles)
        missing += sorted(f"scope={s}" for s in self.scopes - principal.scopes)
        if missing:
            logger.info("token for %s lacks %s on %s %s", principal.sub, ", ".join(missing), request.method, request.url.path)
            raise HTTPException(status_code=403, detail="not allowed",
                                headers={"WWW-Authenticate": 'Bearer error="insufficient_scope"'})
        request.state.principal = principal
        return principal
