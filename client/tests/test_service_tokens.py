"""Service tokens (auth plan step 4): fetching them, and the service / acting-dealer checks."""
import asyncio
import base64
from urllib.parse import parse_qs

import httpx
import pytest
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient

from atoloans_auth_client import Principal, ServiceTokenError, ServiceTokenSource, TokenVerifier
from atoloans_auth_client.fastapi import ActingDealer, ActingStaff, Authenticated
from tests.test_verifier import AUDIENCE, ISSUER, Issuer

DEALER_AUDIENCE = "atoloans-dealer-api"


# ── ServiceTokenSource ────────────────────────────────────────────────────────────


class FakeTokenEndpoint:
    def __init__(self, status=200, expires_in=300, error=None):
        self.requests = []
        self.status, self.expires_in, self.error = status, expires_in, error

    def transport(self):
        def handler(request):
            self.requests.append(request)
            if self.error:
                raise self.error
            if self.status != 200:
                return httpx.Response(self.status, json={"error": "invalid_client", "error_description": "secret details"})
            n = len(self.requests)
            return httpx.Response(200, json={"access_token": f"tok{n}", "expires_in": self.expires_in, "token_type": "bearer"})

        return httpx.MockTransport(handler)


def _source(endpoint, **kw):
    return ServiceTokenSource(issuer=ISSUER, client_id="atoloan-api", client_secret="s3cr:et/", transport=endpoint.transport(), **kw)


async def test_asks_hydra_for_one_audience_and_the_scopes_needed():
    endpoint = FakeTokenEndpoint()
    token = await _source(endpoint).token("atoloans-rate-sheets", ["ratesheets:parse"])
    assert token == "tok1"
    (req,) = endpoint.requests
    assert str(req.url) == f"{ISSUER}/oauth2/token"
    form = parse_qs(req.content.decode())
    assert form == {"grant_type": ["client_credentials"], "scope": ["ratesheets:parse"], "audience": ["atoloans-rate-sheets"]}
    # client_secret_basic, each part form-urlencoded first (RFC 6749 §2.3.1)
    scheme, _, value = req.headers["authorization"].partition(" ")
    assert scheme == "Basic" and base64.b64decode(value).decode() == "atoloan-api:s3cr%3Aet%2F"


async def test_caches_per_audience_and_scopes():
    endpoint = FakeTokenEndpoint()
    source = _source(endpoint)
    a = await source.token("atoloans-rate-sheets", ["ratesheets:parse"])
    assert await source.token("atoloans-rate-sheets", {"ratesheets:parse"}) == a
    assert await source.token("atoloans-rate-sheets", ["ratesheets:ingest"]) != a
    assert await source.token("atoloans-bank-finder", ["ratesheets:parse"]) != a
    assert len(endpoint.requests) == 3


async def test_refetches_ahead_of_expiry():
    endpoint = FakeTokenEndpoint(expires_in=50)  # shorter than the 60 s margin: kept for half its life
    source = _source(endpoint, refresh_margin_seconds=60)
    await source.token("a", ["s"])
    key = ("a", frozenset({"s"}))
    token, until = source._cache[key]
    source._cache[key] = (token, 0)  # time passes
    assert await source.token("a", ["s"]) == "tok2"


async def test_concurrent_callers_share_one_fetch():
    endpoint = FakeTokenEndpoint()
    source = _source(endpoint)
    tokens = await asyncio.gather(*[source.token("a", ["s"]) for _ in range(10)])
    assert set(tokens) == {"tok1"} and len(endpoint.requests) == 1


async def test_forget_drops_the_cached_token():
    endpoint = FakeTokenEndpoint()
    source = _source(endpoint)
    await source.token("a", ["s"])
    source.forget("a", ["s"])
    assert await source.token("a", ["s"]) == "tok2"


async def test_refused_by_hydra(caplog):
    with pytest.raises(ServiceTokenError, match="invalid_client"):
        await _source(FakeTokenEndpoint(status=401)).token("a", ["s"])
    assert "s3cr" not in caplog.text and "secret details" not in caplog.text


async def test_hydra_unreachable():
    with pytest.raises(ServiceTokenError, match="unreachable"):
        await _source(FakeTokenEndpoint(error=httpx.ConnectError("down"))).token("a", ["s"])


async def test_needs_an_audience_and_a_scope():
    source = _source(FakeTokenEndpoint())
    with pytest.raises(ValueError):
        await source.token("", ["s"])
    with pytest.raises(ValueError):
        await source.token("a", [])


def test_needs_credentials():
    with pytest.raises(ValueError):
        ServiceTokenSource(issuer=ISSUER, client_id="x", client_secret="")


# ── Service-only routes and the acting dealer ─────────────────────────────────────


@pytest.fixture
def issuer():
    return Issuer()


def _service_token(issuer, client="dealer-hub", scopes=("softpull:run",), aud=AUDIENCE, **kw):
    return issuer.token(sub=client, client_id=client, scp=list(scopes), typ=None, email=None, aud=[aud], **kw)


def _dealer_token(issuer, dealer="DLR-000004", roles=("dealer",), aud=DEALER_AUDIENCE, **kw):
    claims = {"sub": dealer, "client_id": "dealer-web", "typ": "dealer", "dealer_id": dealer, "roles": list(roles), "aud": [aud], **kw}
    return issuer.token(**claims)


@pytest.fixture
def client(issuer):
    verifier = TokenVerifier(issuer=ISSUER, audience=AUDIENCE, transport=issuer.transport())
    dealer_verifier = TokenVerifier(issuer=ISSUER, audience=DEALER_AUDIENCE, transport=issuer.transport())
    require_pull = Authenticated(verifier, service=True, scopes={"softpull:run"}, clients={"dealer-hub"})
    app = FastAPI()

    @app.post("/findback")
    async def findback(caller: Principal = Depends(require_pull), dealer: Principal = Depends(ActingDealer(dealer_verifier))):
        return {"caller": caller.client_id, "dealer_id": dealer.dealer_id}

    @app.get("/admin-only")
    async def admin_only(caller: Principal = Depends(require_pull),
                         dealer: Principal = Depends(ActingDealer(dealer_verifier, roles={"admin"}))):
        return {"dealer_id": dealer.dealer_id}

    return TestClient(app)


def _h(service=None, dealer=None):
    headers = {}
    if service:
        headers["Authorization"] = f"Bearer {service}"
    if dealer:
        headers["X-Dealer-Access-Token"] = dealer
    return headers


def test_service_call_for_a_dealer(client, issuer):
    resp = client.post("/findback", headers=_h(_service_token(issuer), _dealer_token(issuer)))
    assert resp.status_code == 200
    assert resp.json() == {"caller": "dealer-hub", "dealer_id": "DLR-000004"}


def test_a_persons_token_is_never_a_service_token(client, issuer):
    # even with the right scope and client_id, a token with typ is a person's
    person = issuer.token(client_id="dealer-hub", scp=["softpull:run"], typ="customer")
    resp = client.post("/findback", headers=_h(person, _dealer_token(issuer)))
    assert resp.status_code == 403


def test_service_token_for_another_client_or_scope(client, issuer):
    assert client.post("/findback", headers=_h(_service_token(issuer, client="bank-finder"), _dealer_token(issuer))).status_code == 403
    assert client.post("/findback", headers=_h(_service_token(issuer, scopes=["creditreports:read"]), _dealer_token(issuer))).status_code == 403


def test_service_token_for_another_audience(client, issuer):
    assert client.post("/findback", headers=_h(_service_token(issuer, aud="elsewhere"), _dealer_token(issuer))).status_code == 401


def test_dealer_token_required_and_checked(client, issuer):
    service = _service_token(issuer)
    assert client.post("/findback", headers=_h(service)).status_code == 401
    assert client.post("/findback", headers=_h(service, "garbage")).status_code == 401
    # a dealer token for another audience, or a customer's token, doesn't say which dealer
    assert client.post("/findback", headers=_h(service, _dealer_token(issuer, aud=AUDIENCE))).status_code == 401
    customer = issuer.token(aud=[DEALER_AUDIENCE])
    assert client.post("/findback", headers=_h(service, customer)).status_code == 401
    assert client.post("/findback", headers=_h(service, _dealer_token(issuer, dealer_id=None))).status_code == 401


def test_dealer_token_alone_is_not_enough(client, issuer):
    dealer = _dealer_token(issuer)
    assert client.post("/findback", headers={"Authorization": f"Bearer {dealer}", "X-Dealer-Access-Token": dealer}).status_code in (401, 403)


def test_dealer_roles(client, issuer):
    service = _service_token(issuer)
    assert client.get("/admin-only", headers=_h(service, _dealer_token(issuer))).status_code == 403
    resp = client.get("/admin-only", headers=_h(service, _dealer_token(issuer, roles=["dealer", "admin"])))
    assert resp.status_code == 200


def test_service_and_typ_are_exclusive(issuer):
    verifier = TokenVerifier(issuer=ISSUER, audience=AUDIENCE, transport=issuer.transport())
    with pytest.raises(ValueError):
        Authenticated(verifier, service=True, typ="dealer")


# ── ActingStaff (0.4.0) ───────────────────────────────────────────────────────────

STAFF_AUDIENCE = "atoloans-admin-api"


def _staff_token(issuer, sub="STF-000001", typ="staff", roles=("staff",), aud=STAFF_AUDIENCE, **kw):
    claims = {"sub": sub, "client_id": "staff-web", "typ": typ, "roles": list(roles), "aud": [aud], "dealer_id": None, **kw}
    return issuer.token(**claims)


@pytest.fixture
def staff_client(issuer):
    verifier = TokenVerifier(issuer=ISSUER, audience=AUDIENCE, transport=issuer.transport())
    staff_verifier = TokenVerifier(issuer=ISSUER, audience=STAFF_AUDIENCE, transport=issuer.transport())
    require = Authenticated(verifier, service=True, scopes={"customers:admin"}, clients={"dealer-hub"})
    app = FastAPI()

    @app.get("/customers")
    async def customers(caller: Principal = Depends(require), staff: Principal = Depends(ActingStaff(staff_verifier))):
        return {"staff": staff.sub}

    return TestClient(app)


def _staff_headers(service, staff=None):
    headers = {"Authorization": f"Bearer {service}"}
    if staff:
        headers["X-Staff-Access-Token"] = staff
    return headers


def test_service_call_for_a_staff_member(staff_client, issuer):
    service = _service_token(issuer, scopes=["customers:admin"])
    resp = staff_client.get("/customers", headers=_staff_headers(service, _staff_token(issuer)))
    assert resp.status_code == 200 and resp.json() == {"staff": "STF-000001"}


def test_staff_token_required_and_checked(staff_client, issuer):
    service = _service_token(issuer, scopes=["customers:admin"])
    assert staff_client.get("/customers", headers=_staff_headers(service)).status_code == 401
    assert staff_client.get("/customers", headers=_staff_headers(service, "garbage")).status_code == 401
    # a dealer's token (even an old "admin" one), a staff token for another audience, or without the role
    assert staff_client.get("/customers", headers=_staff_headers(service, _dealer_token(issuer, roles=["dealer", "admin"], aud=STAFF_AUDIENCE))).status_code == 401
    assert staff_client.get("/customers", headers=_staff_headers(service, _staff_token(issuer, aud=DEALER_AUDIENCE))).status_code == 401
    assert staff_client.get("/customers", headers=_staff_headers(service, _staff_token(issuer, roles=()))).status_code == 401
