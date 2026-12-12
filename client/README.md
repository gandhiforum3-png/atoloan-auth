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
`Authenticated(verifier, typ="dealer")`. For admins, add `roles={"admin"}`.

## Service to service (0.3.0)

Calling another service: get a token from Hydra for that service's audience and only the
scopes the call needs (client credentials; cached until shortly before it expires).

```python
from atoloans_auth_client import ServiceTokenSource

tokens = ServiceTokenSource(issuer=settings.auth_issuer, client_id=settings.auth_client_id,
                            client_secret=settings.auth_client_secret)
headers = await tokens.headers("atoloans-rate-sheets", ["ratesheets:parse"])
```

`ServiceTokenError` means Hydra was unreachable or refused this client: the call can't be made.

Accepting calls: name the scope and the callers. `service=True` refuses any person's token
(a service token has no `typ` and `sub == client_id`).

```python
require_ingest = Authenticated(verifier, service=True, scopes={"ratesheets:ingest"}, clients={"atoloan-api"})
```

Acting for a dealer: dealer-hub forwards the dealer's own access token in `X-Dealer-Access-Token`
beside its service token. `ActingDealer` checks it (audience `atoloans-dealer-api`, `typ` dealer)
and is the only place `dealer_id` may come from:

```python
acting_dealer = ActingDealer(dealer_verifier)                 # or ActingDealer(dealer_verifier, roles={"admin"})

@router.post("/findback")
async def findback(caller: Principal = Depends(require_pull), dealer: Principal = Depends(acting_dealer)):
    dealer.dealer_id
```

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

Acting for Atoloan staff (0.4.0): dealer-hub's admin routes take a staff member's own token
(`typ` staff, audience `atoloans-admin-api`) and forward it in `X-Staff-Access-Token` when they
call another service. `ActingStaff(staff_verifier)` checks it, beside the service-token check:

```python
acting_staff = ActingStaff(TokenVerifier(issuer=settings.auth_issuer, audience="atoloans-admin-api"))

@router.post("/credit-unions/{bank_id}/approval")
async def approve(caller: Principal = Depends(require_write), staff: Principal = Depends(acting_staff)):
    staff.sub        # STF-…
```
