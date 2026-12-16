"""
Dealer sign-in (email + password, checked by dealer-hub) with Hydra and dealer-hub
faked, and the dealer-hub client's handling of each answer.
"""
import asyncio

import httpx
import pytest
from fastapi.testclient import TestClient

from app.integrations import dealer_hub
from app.main import app
from tests.conftest import ORIGIN

DEALER = {"user_id": "USR-000012", "dealer_id": "DLR-000007", "email": "sam@motors.example", "name": "Sam",
          "dealership_name": "Sam Motors", "role": "manager", "is_admin": False, "must_change_password": False}


@pytest.fixture
def client():
    return TestClient(app, follow_redirects=False)


@pytest.fixture
def hub(monkeypatch):
    """dealer-hub faked: state["login"] is what a password check returns (a dict,
    None for wrong, or an exception), state["dealer"] what a lookup returns."""
    state = {"login": dict(DEALER), "dealer": dict(DEALER), "seen": []}

    async def dealer_login(email, password, client_ip):
        state["seen"].append((email, password, client_ip))
        if isinstance(state["login"], Exception):
            raise state["login"]
        return state["login"]

    async def get_user(user_id):
        if isinstance(state["dealer"], Exception):
            raise state["dealer"]
        return state["dealer"] if state["dealer"] and state["dealer"]["user_id"] == user_id else None

    monkeypatch.setattr(dealer_hub, "dealer_login", dealer_login)
    monkeypatch.setattr(dealer_hub, "get_user", get_user)
    return state


@pytest.fixture
def dealer_app(fake_hydra):
    fake_hydra.login["client"] = {"client_id": "dealer-web"}
    fake_hydra.consent.update(subject="USR-000012", context={"typ": "dealer"},
                              client={"client_id": "dealer-web", "skip_consent": True, "audience": ["atoloans-dealer-api"]})
    return fake_hydra


def _post(client, email="Sam@Motors.example", password="correct horse battery", challenge="lc"):
    return client.post("/login/dealer", data={"login_challenge": challenge, "email": email, "password": password, "lang": "en"},
                       headers={"Origin": ORIGIN, "X-Real-IP": "203.0.113.9"})


def test_dealer_app_gets_the_password_form(client, dealer_app, hub, fake_db):
    resp = client.get("/login", params={"login_challenge": "lc"})
    assert resp.status_code == 200 and 'action="/login/dealer"' in resp.text and 'type="password"' in resp.text
    assert 'action="/login/email"' not in resp.text
    assert 'class="hero hero--dealer"' in resp.text and "Atoloan Dealer Hub" in resp.text


def test_right_password_goes_on_to_the_passkey_step(client, dealer_app, hub, fake_db, fake_2fa):
    resp = _post(client)
    # Not signed in yet: no passkey, so the setup choice (step 5b)
    assert resp.status_code == 200 and 'action="/login/passkey/setup"' in resp.text
    assert not dealer_app.called("accept_login")
    (flow,) = fake_2fa.flows.values()
    assert (flow["subject"], flow["purpose"], flow["login_challenge"]) == ("USR-000012", "passkey_register", "lc")
    assert hub["seen"] == [("sam@motors.example", "correct horse battery", "203.0.113.9")]  # browser IP for the throttle


def test_right_password_with_a_passkey_asks_for_it(client, dealer_app, hub, fake_db, fake_2fa):
    fake_2fa.passkeys["USR-000012"] = [{"id": 1, "credential_id": b"cred-1", "public_key": b"k", "sign_count": 0,
                                        "transports": ["internal"]}]
    resp = _post(client)
    assert resp.status_code == 200 and 'action="/login/passkey/verify"' in resp.text
    assert "Y3JlZC0x" in resp.text  # the allowed credential, base64url, in the options
    assert not dealer_app.called("accept_login")


def test_wrong_password(client, dealer_app, hub, fake_db):
    hub["login"] = None
    resp = _post(client)
    assert resp.status_code == 401 and "don&#39;t match an active account" in resp.text
    assert 'value="sam@motors.example"' in resp.text and "correct horse battery" not in resp.text  # never echo the password
    assert not dealer_app.called("accept_login")


@pytest.mark.parametrize("email,password", [("", "pw"), ("not-an-email", "pw"), ("sam@motors.example", ""),
                                            ("sam@motors.example", "x" * 73)])
def test_unusable_input_never_reaches_dealer_hub(client, dealer_app, hub, fake_db, email, password):
    assert _post(client, email=email, password=password).status_code == 401
    assert hub["seen"] == []


def test_throttled(client, dealer_app, hub, fake_db):
    hub["login"] = dealer_hub.Throttled()
    assert _post(client).status_code == 429


def test_dealer_hub_down(client, dealer_app, hub, fake_db):
    hub["login"] = dealer_hub.DealerHubUnavailable()
    assert _post(client).status_code == 503


def test_customer_challenge_cant_be_used_on_the_dealer_form(client, fake_hydra, hub, fake_db):
    # fake_hydra's login is for customer-web
    assert _post(client).status_code == 400 and hub["seen"] == []


def test_dealer_challenge_cant_be_used_on_the_customer_forms(client, dealer_app, hub, fake_db):
    resp = client.post("/login/email", data={"login_challenge": "lc", "email": "a@b.example", "lang": "en"}, headers={"Origin": ORIGIN})
    assert resp.status_code == 400 and fake_db["issued"] == []


def test_remembered_dealer_with_a_passkey_goes_straight_back(client, dealer_app, hub, fake_db, fake_2fa):
    # Adding a passkey ends every earlier session, so a remembered one signed in with it
    fake_2fa.passkeys["USR-000012"] = [{"id": 1, "credential_id": b"c", "public_key": b"k", "sign_count": 0, "transports": None}]
    dealer_app.login.update(skip=True, subject="USR-000012")
    resp = client.get("/login", params={"login_challenge": "lc"})
    assert resp.headers["location"] == "http://hydra/after-login"
    (_, accepted), = dealer_app.called("accept_login")
    assert accepted["amr"] == ["pwd", "hwk"]


def test_remembered_dealer_within_the_setup_period_goes_back_until_the_deadline(client, dealer_app, hub, fake_db, fake_2fa):
    from datetime import datetime, timedelta, timezone

    fake_2fa.deadlines["USR-000012"] = datetime.now(timezone.utc) + timedelta(hours=2)
    dealer_app.login.update(skip=True, subject="USR-000012")
    resp = client.get("/login", params={"login_challenge": "lc"})
    assert resp.headers["location"] == "http://hydra/after-login"
    (_, accepted), = dealer_app.called("accept_login")
    assert accepted["amr"] == ["pwd"] and accepted["remember"] is True and 7100 < accepted["remember_for"] <= 7200


def test_remembered_dealer_past_the_deadline_signs_in_again(client, dealer_app, hub, fake_db, fake_2fa):
    from datetime import datetime, timedelta, timezone

    fake_2fa.deadlines["USR-000012"] = datetime.now(timezone.utc) - timedelta(minutes=1)
    dealer_app.login.update(skip=True, subject="USR-000012")
    resp = client.get("/login", params={"login_challenge": "lc"})
    assert resp.status_code == 200 and 'action="/login/dealer"' in resp.text
    assert not dealer_app.called("accept_login")


def test_remembered_but_deactivated_dealer_is_refused(client, dealer_app, hub, fake_db):
    dealer_app.login.update(skip=True, subject="USR-000012")
    hub["dealer"] = None
    resp = client.get("/login", params={"login_challenge": "lc"})
    assert resp.headers["location"] == "http://app/cb?error=access_denied"


def test_remembered_dealer_when_dealer_hub_is_down_is_not_let_in(client, dealer_app, hub, fake_db):
    dealer_app.login.update(skip=True, subject="USR-000012")
    hub["dealer"] = dealer_hub.DealerHubUnavailable()
    assert client.get("/login", params={"login_challenge": "lc"}).status_code == 503
    assert not dealer_app.called("accept_login")


# Admin rights are staff tokens' (auth plan step 5c): never a dealer's, whatever dealer-hub says
@pytest.mark.parametrize("is_admin,roles", [(False, ["dealer"]), (True, ["dealer"])])
def test_dealer_consent_claims(client, dealer_app, hub, fake_db, is_admin, roles):
    hub["dealer"]["is_admin"] = is_admin
    resp = client.get("/consent", params={"consent_challenge": "cc"})
    assert resp.status_code == 303
    (_, accepted), = dealer_app.called("accept_consent")
    assert accepted["audience"] == ["atoloans-dealer-api"]
    assert accepted["session"]["access_token"] == {"typ": "dealer", "dealer_id": "DLR-000007", "dealer_role": "manager",
                                                   "email": "sam@motors.example", "roles": roles}
    id_token = accepted["session"]["id_token"]
    assert (id_token["dealer_id"], id_token["dealer_role"], id_token["name"]) == ("DLR-000007", "manager", "Sam")


@pytest.mark.parametrize("change", [{"role": "superuser"}, {"role": None}, {"dealer_id": None}])
def test_dealer_consent_refused_for_an_odd_user(client, dealer_app, hub, fake_db, change):
    hub["dealer"].update(change)
    resp = client.get("/consent", params={"consent_challenge": "cc"})
    assert resp.headers["location"] == "http://app/cb?error=access_denied"


def test_dealer_consent_refused_when_the_lookup_names_someone_else(client, dealer_app, hub, fake_db, monkeypatch):
    async def someone_else(user_id):
        return {**DEALER, "user_id": "USR-000099"}

    monkeypatch.setattr(dealer_hub, "get_user", someone_else)
    resp = client.get("/consent", params={"consent_challenge": "cc"})
    assert resp.headers["location"] == "http://app/cb?error=access_denied"


def test_deactivated_dealer_gets_no_tokens(client, dealer_app, hub, fake_db):
    hub["dealer"] = None
    resp = client.get("/consent", params={"consent_challenge": "cc"})
    assert resp.headers["location"] == "http://app/cb?error=access_denied"


def test_dealer_consent_when_dealer_hub_is_down(client, dealer_app, hub, fake_db):
    hub["dealer"] = dealer_hub.DealerHubUnavailable()
    assert client.get("/consent", params={"consent_challenge": "cc"}).status_code == 503
    assert not dealer_app.called("accept_consent")


# --- the dealer-hub client itself ---

def _answer(monkeypatch, status, body=None):
    seen = {}

    def handler(request):
        seen["auth"], seen["path"] = request.headers.get("authorization"), request.url.raw_path.decode()  # as sent
        return httpx.Response(status, json=body if body is not None else {})

    real = httpx.AsyncClient
    monkeypatch.setattr(dealer_hub.httpx, "AsyncClient", lambda **kw: real(transport=httpx.MockTransport(handler), **kw))
    return seen


class FakeSource:
    def __init__(self, error=None):
        self.asked, self.error = [], error

    async def headers(self, audience, scopes):
        self.asked.append((audience, tuple(scopes)))
        if self.error:
            raise self.error
        return {"Authorization": "Bearer svc-token"}


@pytest.fixture
def token(monkeypatch):
    from app.core import service_auth

    source = FakeSource()
    monkeypatch.setattr(service_auth, "token_source", lambda: source)
    return source


def test_client_sends_its_service_token(monkeypatch, token):
    seen = _answer(monkeypatch, 200, DEALER)
    assert asyncio.run(dealer_hub.dealer_login("a@b.example", "pw", "1.2.3.4")) == DEALER
    assert seen == {"auth": "Bearer svc-token", "path": "/internal/auth/dealer-login"}
    assert token.asked == [("atoloans-dealer-api", ("dealers:authenticate",))]


@pytest.mark.parametrize("error", [ValueError("no secret"), None])
def test_no_service_token_means_dealer_hub_is_unavailable(monkeypatch, error):
    from atoloans_auth_client import ServiceTokenError

    from app.core import service_auth

    source = FakeSource(error=error or ServiceTokenError("token refused: invalid_client"))
    monkeypatch.setattr(service_auth, "token_source", lambda: source)
    with pytest.raises(dealer_hub.DealerHubUnavailable):
        asyncio.run(dealer_hub.dealer_login("a@b.example", "pw", None))


@pytest.mark.parametrize("status,body,outcome", [
    (401, {"detail": "invalid email or password"}, None),
    (422, {"detail": []}, None),
    (429, {"detail": "too many"}, dealer_hub.Throttled),
    (401, {"detail": "not authorized"}, dealer_hub.DealerHubUnavailable),  # our token refused: not a wrong password
    (500, {}, dealer_hub.DealerHubUnavailable),
])
def test_client_outcomes(monkeypatch, token, status, body, outcome):
    _answer(monkeypatch, status, body)
    if outcome is None:
        assert asyncio.run(dealer_hub.dealer_login("a@b.example", "pw", None)) is None
    else:
        with pytest.raises(outcome):
            asyncio.run(dealer_hub.dealer_login("a@b.example", "pw", None))


def test_lookup_escapes_the_dealer_id(monkeypatch, token):
    seen = _answer(monkeypatch, 404)
    assert asyncio.run(dealer_hub.get_user("../admin")) is None
    assert seen["path"] == "/internal/auth/users/..%2Fadmin"
