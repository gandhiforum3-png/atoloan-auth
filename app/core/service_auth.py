"""
Service tokens (auth plan step 4): this service as a Hydra client, and the check on
calls from other services.

atoloans-auth is the Hydra client AUTH_CLIENT_ID (atoloans-auth). It gets a 5-minute
token from Hydra's token endpoint (client credentials) to call dealer-hub's
/internal/auth routes. Other services call its /internal routes with their own
tokens, for the audience "atoloans-auth".
"""
from functools import lru_cache

from atoloans_auth_client import ServiceTokenSource, TokenVerifier
from atoloans_auth_client.fastapi import Authenticated

from app.core.config import get_settings

AUDIENCE = "atoloans-auth"


@lru_cache
def token_source() -> ServiceTokenSource:
    """ValueError if AUTH_CLIENT_SECRET isn't set."""
    s = get_settings()
    return ServiceTokenSource(issuer=s.auth_issuer, client_id=s.auth_client_id, client_secret=s.auth_client_secret,
                              token_url=s.auth_token_url or None)


@lru_cache
def verifier() -> TokenVerifier:
    s = get_settings()
    return TokenVerifier(issuer=s.auth_issuer, audience=AUDIENCE, jwks_url=s.auth_jwks_url or None)


@lru_cache
def _require_session_revoker() -> Authenticated:
    return Authenticated(verifier(), service=True, scopes={"sessions:revoke"}, clients={"dealer-hub"})


async def require_session_revoker(request):
    """dealer-hub's service token with scope sessions:revoke (401 / 403 / 503 otherwise)."""
    return await _require_session_revoker()(request)
