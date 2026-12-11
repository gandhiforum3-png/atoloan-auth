# atoloans-auth-client

How Atoloans services check an access token. Hydra signs the token (ES256), and atoloans-auth
fills in its claims. Use this library rather than calling PyJWT directly: every check below is
easy to get subtly wrong.

```python
from atoloans_auth_client import TokenVerifier, Principal
from atoloans_auth_client.fastapi import Authenticated

verifier = TokenVerifier(issuer=settings.auth_issuer, audience="atoloans-api")   # one per service
require_customer = Authenticated(verifier, typ="customer")

@router.get("/me")
async def me(principal: Principal = Depends(require_customer)):
    principal.sub, principal.email          # account id, verified email
```

Dealer routes: `TokenVerifier(..., audience="atoloans-dealer-api")` and
`Authenticated(verifier, typ="dealer")`. For admins, add `roles={"admin"}`. For service-to-service
calls (step 4), check scopes, e.g. `scopes={"ratesheets:ingest"}`.

## What a token must satisfy

| Check | Why |
|---|---|
| Signed with a current key from the issuer's JWKS | Forged tokens fail |
| Algorithm on an allow-list (ES256), checked before any key lookup | Stops `alg: none`, HS256 signed with the public key, and RS256 confusion |
| `iss` equals the issuer exactly | No tokens from another issuer |
| `aud` includes this service's audience | A dealer token can't call the customer API, or the reverse |
| `exp` and `nbf` checked, with 30 s leeway | Expired tokens are dead (access tokens live 5 minutes) |
| `sub`, `client_id`, `iat`, `exp` and `jti` present (RFC 9068) | ID tokens have no `client_id`, so one can't be used as an access token |

**Key handling:**
- Keys are cached for 10 minutes.
- An unknown key id (Hydra rotated its key) triggers one refetch, at most every 30 seconds, so
  forged key ids can't flood the issuer.
- If the JWKS can't be fetched, cached keys keep working. With nothing cached, the request
  gets 503, not 401.
- A private key or a non-signing key published in the JWKS is ignored.

## FastAPI responses (RFC 6750)

| Situation | Response |
|---|---|
| No token in either header | 401, `WWW-Authenticate: Bearer` |
| Bad, forged, expired or wrong-audience token | 401, `WWW-Authenticate: Bearer error="invalid_token"`. The reason is logged, never returned |
| Valid token without the route's `typ`, role or scope | 403, `error="insufficient_scope"` |
| The issuer's keys can't be fetched | 503 |

The token is read from `Authorization: Bearer …`, used by service-to-service calls. Without
that header, it's read from `X-Auth-Request-Access-Token`, the header ingress-nginx copies from
the oauth2-proxy gateway's answer. The header isn't a trust boundary, because the token is
verified either way. Cookies are never read.

## Tests

```bash
pip install -e ".[test]" && python -m pytest -q
```

The tests cover:
- forged signatures and tampered payloads;
- `alg: none`, HMAC key confusion and RS256;
- expiry and leeway, and wrong issuer or audience;
- ID-token misuse and missing claims;
- key rotation, forged key-id flooding, the issuer being down, and leaked private keys in the JWKS;
- the FastAPI responses.

The repo's `scripts/e2e.py` also checks real Hydra tokens with this library.
