"""The FastAPI dependency: RFC 6750 responses, and type / role / scope checks."""
import pytest
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient

from atoloans_auth_client import Principal, TokenVerifier
from atoloans_auth_client.fastapi import Authenticated
from tests.test_verifier import AUDIENCE, ISSUER, Issuer, _es256


@pytest.fixture
def issuer():
    return Issuer()


@pytest.fixture
def client(issuer):
    verifier = TokenVerifier(issuer=ISSUER, audience=AUDIENCE, transport=issuer.transport())
    app = FastAPI()

    @app.get("/me")
    async def me(p: Principal = Depends(Authenticated(verifier, typ="customer"))):
        return {"sub": p.sub}

    @app.get("/admin")
    async def admin(p: Principal = Depends(Authenticated(verifier, typ="dealer", roles={"admin"}))):
        return {"sub": p.sub}

    @app.get("/ingest")
    async def ingest(p: Principal = Depends(Authenticated(verifier, scopes={"ratesheets:ingest"}))):
        return {"sub": p.sub}

    return TestClient(app)


def _bearer(token):
    return {"Authorization": f"Bearer {token}"}


def test_valid_token(client, issuer):
    assert client.get("/me", headers=_bearer(issuer.token())).json() == {"sub": "7"}


def test_token_from_the_gateway_header(client, issuer):
    assert client.get("/me", headers={"X-Auth-Request-Access-Token": issuer.token()}).json() == {"sub": "7"}


def test_bearer_wins_over_the_gateway_header(client, issuer):
    resp = client.get("/me", headers={**_bearer(issuer.token(aud=["elsewhere"])), "X-Auth-Request-Access-Token": issuer.token()})
    assert resp.status_code == 401  # the Authorization header is what was checked


def test_a_forged_gateway_header_is_still_verified(client, issuer):
    resp = client.get("/me", headers={"X-Auth-Request-Access-Token": issuer.token(key=_es256())})
    assert resp.status_code == 401


@pytest.mark.parametrize("headers", [{}, {"Authorization": "Basic abc"}, {"Authorization": "Bearer "}, {"Authorization": "Bearer"},
                                     {"X-Auth-Request-Access-Token": "  "}])
def test_no_credentials(client, headers):
    resp = client.get("/me", headers=headers)
    assert resp.status_code == 401 and resp.headers["www-authenticate"] == "Bearer"


def test_bad_token_says_invalid_token_and_nothing_more(client, issuer):
    resp = client.get("/me", headers=_bearer(issuer.token(aud=["somewhere-else"])))
    assert resp.status_code == 401 and resp.headers["www-authenticate"] == 'Bearer error="invalid_token"'
    assert "audience" not in resp.text  # the reason is logged, not returned


def test_cookie_is_not_a_token(client, issuer):
    client.cookies.set("session", issuer.token())
    assert client.get("/me").status_code == 401


def test_wrong_user_type_is_forbidden(client, issuer):
    resp = client.get("/me", headers=_bearer(issuer.token(typ="dealer")))
    assert resp.status_code == 403 and 'error="insufficient_scope"' in resp.headers["www-authenticate"]


@pytest.mark.parametrize("roles,status", [(["dealer"], 403), (["dealer", "admin"], 200)])
def test_roles(client, issuer, roles, status):
    assert client.get("/admin", headers=_bearer(issuer.token(typ="dealer", roles=roles))).status_code == status


@pytest.mark.parametrize("scp,status", [(["openid"], 403), (["ratesheets:ingest"], 200)])
def test_scopes(client, issuer, scp, status):
    assert client.get("/ingest", headers=_bearer(issuer.token(scp=scp))).status_code == status


def test_keys_unreachable_is_503(client, issuer):
    issuer.down = True
    assert client.get("/me", headers=_bearer(issuer.token())).status_code == 503
