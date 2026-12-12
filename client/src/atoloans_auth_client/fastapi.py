"""
FastAPI dependencies for routes that need a signed-in principal.

    verifier = TokenVerifier(issuer=settings.auth_issuer, audience="atoloans-api")
    require_customer = Authenticated(verifier, typ="customer")

    @router.get("/me")
    async def me(principal: Principal = Depends(require_customer)): ...

    require_admin = Authenticated(dealer_verifier, typ="dealer", roles={"admin"})

Service-to-service routes (auth plan step 4) take a service token: one Hydra issued to
another service with the client credentials grant. Name the scope and the callers:

    require_ingest = Authenticated(verifier, service=True, scopes={"ratesheets:ingest"},
                                   clients={"atoloan-api"})

When dealer-hub calls on a dealer's behalf it also forwards the dealer's own access token
in X-Dealer-Access-Token; `ActingDealer` checks it and is the only source of dealer_id:

    acting_dealer = ActingDealer(dealer_verifier)        # audience atoloans-dealer-api

    @router.get("/applications/{application_id}/credit-report")
    async def report(application_id: int,
                     caller: Principal = Depends(require_reports),
                     dealer: Principal = Depends(acting_dealer)): ...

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
        service: bool = False,
        clients: Iterable[str] = (),
    ):
        if service and typ is not None:
            raise ValueError("a service token has no typ")
        self.verifier = verifier
        self.typ = typ
        self.roles = frozenset(roles)
        self.scopes = frozenset(scopes)
        self.service = service
        self.clients = frozenset(clients)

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
        # A client credentials token is the client's own: no typ (atoloans-auth sets one only
        # for people, at consent) and sub == client_id. A person's token never passes.
        if self.service and not principal.is_service:
            missing.append("a service token")
        if self.clients and principal.client_id not in self.clients:
            missing.append(f"client in {sorted(self.clients)}")
        missing += sorted(f"role={r}" for r in self.roles - principal.roles)
        missing += sorted(f"scope={s}" for s in self.scopes - principal.scopes)
        if missing:
            logger.info("token for %s lacks %s on %s %s", principal.sub, ", ".join(missing), request.method, request.url.path)
            raise HTTPException(status_code=403, detail="not allowed",
                                headers={"WWW-Authenticate": 'Bearer error="insufficient_scope"'})
        request.state.principal = principal
        return principal


DEALER_HEADER = "x-dealer-access-token"


class ActingDealer:
    """The dealer a service call is made for: their own access token, forwarded by dealer-hub
    in X-Dealer-Access-Token beside its service token. Use with a service-token dependency
    (Authenticated(service=True, clients={"dealer-hub"})): this proves who the dealer is,
    that one proves which service is asking. 401 if missing or invalid, 403 without `roles`."""

    def __init__(self, dealer_verifier: TokenVerifier, *, roles: Iterable[str] = ()):
        self.verifier = dealer_verifier
        self.roles = frozenset(roles)

    async def __call__(self, request: Request) -> Principal:
        token = (request.headers.get(DEALER_HEADER) or "").strip()
        if not token:
            raise _unauthorized()
        try:
            principal = await self.verifier.verify(token)
        except AuthError as exc:
            logger.info("dealer token refused on %s %s: %s", request.method, request.url.path, exc.reason)
            raise _unauthorized("invalid_token") from exc
        except AuthUnavailable as exc:
            raise HTTPException(status_code=503, detail="sign-in check unavailable") from exc
        if principal.typ != "dealer" or not principal.dealer_id:
            logger.info("token for %s is not a dealer's on %s %s", principal.sub, request.method, request.url.path)
            raise _unauthorized("invalid_token")
        if self.roles - principal.roles:
            raise HTTPException(status_code=403, detail="not allowed",
                                headers={"WWW-Authenticate": 'Bearer error="insufficient_scope"'})
        request.state.acting_dealer = principal
        return principal


STAFF_HEADER = "x-staff-access-token"


class ActingStaff:
    """The Atoloan staff member a service call is made for (auth plan step 5c): their own
    access token (typ "staff", audience atoloans-admin-api), forwarded by dealer-hub in
    X-Staff-Access-Token beside its service token. The admin counterpart of ActingDealer:
    this proves which person is acting, the service token which service is asking.
    401 if missing, invalid or not a staff member's token."""

    def __init__(self, staff_verifier: TokenVerifier):
        self.verifier = staff_verifier

    async def __call__(self, request: Request) -> Principal:
        token = (request.headers.get(STAFF_HEADER) or "").strip()
        if not token:
            raise _unauthorized()
        try:
            principal = await self.verifier.verify(token)
        except AuthError as exc:
            logger.info("staff token refused on %s %s: %s", request.method, request.url.path, exc.reason)
            raise _unauthorized("invalid_token") from exc
        except AuthUnavailable as exc:
            raise HTTPException(status_code=503, detail="sign-in check unavailable") from exc
        if principal.typ != "staff" or "staff" not in principal.roles:
            logger.info("token for %s is not a staff member's on %s %s", principal.sub, request.method, request.url.path)
            raise _unauthorized("invalid_token")
        request.state.acting_staff = principal
        return principal
