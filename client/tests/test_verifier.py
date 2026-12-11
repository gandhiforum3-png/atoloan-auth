"""
TokenVerifier against tokens signed with local ES256 keys and a fake JWKS endpoint,
including the ways a token can be forged or misused.
"""
import base64
import json
import time

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from atoloans_auth_client import AuthError, AuthUnavailable, TokenVerifier

ISSUER = "https://auth.atoloans.test"
AUDIENCE = "atoloans-api"


def _es256():
    return ec.generate_private_key(ec.SECP256R1())


def _jwk(private_key, kid, **extra):
    jwk = json.loads(jwt.algorithms.ECAlgorithm.to_jwk(private_key.public_key()))
    return {**jwk, "kid": kid, "alg": "ES256", "use": "sig", **extra}


class Issuer:
    """A fake Hydra: signs tokens and serves its JWKS, counting fetches."""

    def __init__(self):
        self.keys = {"k1": _es256()}
        self.fetches = 0
        self.down = False
        self.extra_jwks = []

    def jwks(self):
        return {"keys": [_jwk(k, kid) for kid, k in self.keys.items()] + self.extra_jwks}

    def transport(self):
        def handler(request):
            assert request.url == f"{ISSUER}/.well-known/jwks.json"
            self.fetches += 1
            if self.down:
                return httpx.Response(503)
            return httpx.Response(200, json=self.jwks())

        return httpx.MockTransport(handler)

    def token(self, kid="k1", key=None, alg="ES256", headers=None, **overrides):
        now = int(time.time())
        claims = {"iss": ISSUER, "aud": [AUDIENCE], "sub": "7", "client_id": "customer-web", "iat": now, "nbf": now,
                  "exp": now + 300, "jti": "j1", "scp": ["openid", "email"], "typ": "customer", "email": "jane@example.com"}
        claims.update(overrides)
        claims = {k: v for k, v in claims.items() if v is not None}
        return jwt.encode(claims, key or self.keys[kid], algorithm=alg, headers={"kid": kid, **(headers or {})})


@pytest.fixture
def issuer():
    return Issuer()


@pytest.fixture
def verifier(issuer):
    return TokenVerifier(issuer=ISSUER, audience=AUDIENCE, transport=issuer.transport())


async def _refused(verifier, token, reason=None):
    with pytest.raises(AuthError) as exc:
        await verifier.verify(token)
    if reason:
        assert reason in exc.value.reason, exc.value.reason


async def test_valid_token(verifier, issuer):
    principal = await verifier.verify(issuer.token())
    assert (principal.sub, principal.typ, principal.client_id, principal.email) == ("7", "customer", "customer-web", "jane@example.com")
    assert principal.scopes == {"openid", "email"} and principal.roles == frozenset()


async def test_dealer_claims(verifier, issuer):
    principal = await verifier.verify(issuer.token(sub="DLR-000007", typ="dealer", dealer_id="DLR-000007", roles=["dealer", "admin"]))
    assert principal.dealer_id == "DLR-000007" and principal.roles == {"dealer", "admin"}


async def test_scope_as_a_string(verifier, issuer):
    assert (await verifier.verify(issuer.token(scp="openid email"))).scopes == {"openid", "email"}


# --- forgeries ---

async def test_tampered_payload(verifier, issuer):
    header, payload, signature = issuer.token().split(".")
    claims = json.loads(base64.urlsafe_b64decode(payload + "=="))
    claims["sub"] = "1"
    forged = base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b"=").decode()
    await _refused(verifier, f"{header}.{forged}.{signature}", "InvalidSignatureError")


async def test_signed_by_someone_elses_key_with_our_kid(verifier, issuer):
    await _refused(verifier, issuer.token(key=_es256()), "InvalidSignatureError")


async def test_alg_none(verifier, issuer):
    token = jwt.encode({"iss": ISSUER, "aud": AUDIENCE, "sub": "1"}, None, algorithm="none", headers={"kid": "k1"})
    await _refused(verifier, token, "not allowed")


async def test_hmac_signed_with_the_public_key(verifier, issuer):
    """The classic key-confusion attack: HS256 keyed with the issuer's public key."""
    public_pem = issuer.keys["k1"].public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    header = base64.urlsafe_b64encode(json.dumps({"alg": "HS256", "kid": "k1", "typ": "JWT"}).encode()).rstrip(b"=")
    body = base64.urlsafe_b64encode(json.dumps({"iss": ISSUER, "aud": AUDIENCE, "sub": "1"}).encode()).rstrip(b"=")
    import hmac, hashlib
    sig = base64.urlsafe_b64encode(hmac.new(public_pem, header + b"." + body, hashlib.sha256).digest()).rstrip(b"=")
    await _refused(verifier, (header + b"." + body + b"." + sig).decode(), "not allowed")


async def test_rs256_is_not_accepted(verifier, issuer):
    await _refused(verifier, issuer.token(key=rsa.generate_private_key(public_exponent=65537, key_size=2048), alg="RS256"), "not allowed")


@pytest.mark.parametrize("junk", ["", "abc", "a.b", "a.b.c", "....", "eyJhbGciOiJFUzI1NiJ9.e30."])
async def test_junk(verifier, junk):
    await _refused(verifier, junk)


# --- claims ---

async def test_expired(verifier, issuer):
    now = int(time.time())
    await _refused(verifier, issuer.token(iat=now - 400, nbf=now - 400, exp=now - 60), "expired")


async def test_clock_skew_within_leeway_is_fine(verifier, issuer):
    now = int(time.time())
    assert await verifier.verify(issuer.token(exp=now - 10))
    assert await verifier.verify(issuer.token(nbf=now + 10, iat=now + 10))


async def test_not_yet_valid(verifier, issuer):
    now = int(time.time())
    await _refused(verifier, issuer.token(nbf=now + 120, iat=now + 120))


@pytest.mark.parametrize("iss", ["https://evil.example", ISSUER + "/", ISSUER.upper()])
async def test_wrong_issuer(verifier, issuer, iss):
    await _refused(verifier, issuer.token(iss=iss), "wrong issuer")


@pytest.mark.parametrize("aud", [["atoloans-dealer-api"], ["customer-web"], [], "atoloans-dealer-api"])
async def test_wrong_audience(verifier, issuer, aud):
    await _refused(verifier, issuer.token(aud=aud))


async def test_audience_among_several(verifier, issuer):
    assert await verifier.verify(issuer.token(aud=["other", AUDIENCE]))
    assert await verifier.verify(issuer.token(aud=AUDIENCE))


async def test_an_id_token_is_not_an_access_token(verifier, issuer):
    """ID tokens carry no client_id (RFC 9068 requires it on access tokens)."""
    await _refused(verifier, issuer.token(client_id=None, aud=[AUDIENCE], nonce="n", at_hash="x"), "missing claim client_id")


@pytest.mark.parametrize("claim", ["sub", "jti", "iat", "exp"])
async def test_required_claims(verifier, issuer, claim):
    await _refused(verifier, issuer.token(**{claim: None}), f"missing claim {claim}")


# --- keys ---

async def test_keys_are_cached(verifier, issuer):
    for _ in range(5):
        await verifier.verify(issuer.token())
    assert issuer.fetches == 1


async def test_rotation_refetches_for_a_new_kid(issuer):
    verifier = TokenVerifier(issuer=ISSUER, audience=AUDIENCE, transport=issuer.transport(), refetch_interval_seconds=0)
    await verifier.verify(issuer.token())
    issuer.keys["k2"] = _es256()
    assert await verifier.verify(issuer.token(kid="k2"))
    assert issuer.fetches == 2


async def test_forged_kids_cant_hammer_the_issuer(verifier, issuer):
    await verifier.verify(issuer.token())
    for i in range(20):
        await _refused(verifier, issuer.token(key=_es256(), headers={"kid": f"forged-{i}"}), "unknown key id")
    assert issuer.fetches == 1  # within the refetch interval: no extra fetches


async def test_issuer_down_before_any_key_is_unavailable(issuer):
    issuer.down = True
    verifier = TokenVerifier(issuer=ISSUER, audience=AUDIENCE, transport=issuer.transport())
    with pytest.raises(AuthUnavailable):
        await verifier.verify(issuer.token())


async def test_issuer_down_later_keeps_serving_cached_keys(issuer):
    verifier = TokenVerifier(issuer=ISSUER, audience=AUDIENCE, transport=issuer.transport(), cache_seconds=0, refetch_interval_seconds=0)
    await verifier.verify(issuer.token())
    issuer.down = True
    assert await verifier.verify(issuer.token())


async def test_private_and_foreign_keys_in_the_jwks_are_ignored(issuer):
    leaked = _es256()
    private_jwk = {**json.loads(jwt.algorithms.ECAlgorithm.to_jwk(leaked)), "kid": "leaked", "alg": "ES256", "use": "sig"}
    issuer.extra_jwks = [private_jwk, {"kid": "enc", "kty": "EC", "use": "enc"}, {"kid": "rsa", "alg": "RS256", "kty": "RSA"}]
    verifier = TokenVerifier(issuer=ISSUER, audience=AUDIENCE, transport=issuer.transport())
    await verifier.verify(issuer.token())
    await _refused(verifier, issuer.token(kid="leaked", key=leaked), "unknown key id")


@pytest.mark.parametrize("algorithms", [("HS256",), ("none",), ("ES256", "HS512"), ()])
def test_unsafe_algorithms_are_refused_at_setup(algorithms):
    with pytest.raises(ValueError):
        TokenVerifier(issuer=ISSUER, audience=AUDIENCE, algorithms=algorithms)


def test_issuer_and_audience_are_required():
    with pytest.raises(ValueError):
        TokenVerifier(issuer="", audience=AUDIENCE)
    with pytest.raises(ValueError):
        TokenVerifier(issuer=ISSUER, audience="")
