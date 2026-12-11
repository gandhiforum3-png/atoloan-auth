"""Test service tokens: a local ES256 key standing in for Hydra's, and its JWKS."""
import json
import time

import httpx
import jwt
from atoloans_auth_client import TokenVerifier
from cryptography.hazmat.primitives.asymmetric import ec

ISSUER = "http://hydra.test"
KEY = ec.generate_private_key(ec.SECP256R1())
_JWK = {**json.loads(jwt.algorithms.ECAlgorithm.to_jwk(KEY.public_key())), "kid": "test", "alg": "ES256", "use": "sig"}


def verifier(audience: str) -> TokenVerifier:
    transport = httpx.MockTransport(lambda request: httpx.Response(200, json={"keys": [_JWK]}))
    return TokenVerifier(issuer=ISSUER, audience=audience, transport=transport)


def service_token(client: str, scopes, audience: str, **overrides) -> str:
    now = int(time.time())
    claims = {"iss": ISSUER, "aud": [audience], "sub": client, "client_id": client, "scp": list(scopes),
              "iat": now, "nbf": now, "exp": now + 300, "jti": f"j{now}{client}"}
    claims.update(overrides)
    claims = {k: v for k, v in claims.items() if v is not None}
    return jwt.encode(claims, KEY, algorithm="ES256", headers={"kid": "test"})
