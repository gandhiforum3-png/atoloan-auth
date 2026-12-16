"""Dealer password reset by email link (auth plan step 5b): dealer-hub, SES, Hydra and the database faked."""
import pytest
from fastapi.testclient import TestClient

import app.api.reset as reset_api
from app.integrations import dealer_hub, hydra
from app.main import app
from tests.conftest import ORIGIN

POST = {"Origin": ORIGIN}
USER = {"user_id": "USR-000012", "email": "sam@motors.example", "name": "Sam"}


@pytest.fixture
def client():
    return TestClient(app, follow_redirects=False)


@pytest.fixture
def hub(monkeypatch):
    state = {"user": dict(USER), "looked_up": [], "set": [], "reject": None}

    async def find_user(email):
        state["looked_up"].append(email)
        if isinstance(state["user"], Exception):
            raise state["user"]
        return state["user"] if state["user"] and state["user"]["email"] == email else None

    async def set_password(user_id, new_password):
        if state["reject"]:
            raise dealer_hub.PasswordRejected(state["reject"])
        state["set"].append((user_id, new_password))

    monkeypatch.setattr(dealer_hub, "find_user", find_user)
    monkeypatch.setattr(dealer_hub, "set_password", set_password)
    return state


@pytest.fixture
def mail(monkeypatch):
    out = []
    monkeypatch.setattr(reset_api, "send_reset_link", lambda to, link, lang: out.append((to, link, lang)))
    return out


@pytest.fixture
def revoked(monkeypatch):
    calls = []

    async def revoke(subject):
        calls.append(subject)

    monkeypatch.setattr(hydra, "revoke_subject_sessions", revoke)
    return calls


def _ask(client, email="Sam@Motors.example", **extra):
    return client.post("/reset", data={"email": email, "lang": "en", **extra}, headers={**POST, "X-Real-IP": "203.0.113.9"})


def test_the_dealer_form_links_to_reset(client, fake_hydra, fake_db):
    fake_hydra.login["client"] = {"client_id": "dealer-web"}
    resp = client.get("/login", params={"login_challenge": "lc"})
    assert 'href="/reset?lang=en"' in resp.text


def test_reset_form(client):
    resp = client.get("/reset", params={"lang": "es"})
    assert resp.status_code == 200 and 'action="/reset"' in resp.text and 'lang="es"' in resp.text


def test_a_known_email_gets_a_link(client, hub, mail, fake_db, fake_resets):
    resp = _ask(client)
    assert resp.status_code == 200 and "If that email has a Dealer Hub account" in resp.text
    assert hub["looked_up"] == ["sam@motors.example"]
    (to, link, lang), = mail
    token = next(iter(fake_resets.links))
    assert to == "sam@motors.example" and link == f"{ORIGIN}/reset/{token}?lang=en" and lang == "en"
    assert fake_resets.issued == [("USR-000012", "sam@motors.example", "203.0.113.9")]


def test_an_unknown_email_gets_the_same_answer_and_no_email(client, hub, mail, fake_db, fake_resets):
    known = _ask(client).text
    mail.clear()
    unknown = _ask(client, email="nobody@example.com")
    assert unknown.status_code == 200 and unknown.text == known
    assert mail == []


@pytest.mark.parametrize("failure", ["limited", "down"])
def test_limits_and_outages_dont_change_the_answer(client, hub, mail, fake_db, fake_resets, failure):
    if failure == "limited":
        fake_resets.limited = True
    else:
        hub["user"] = dealer_hub.DealerHubUnavailable()
    resp = _ask(client)
    assert resp.status_code == 200 and "If that email has a Dealer Hub account" in resp.text and mail == []


def test_bad_email_and_cross_origin(client, hub, mail, fake_db, fake_resets):
    assert _ask(client, email="not-an-email").status_code == 400
    resp = client.post("/reset", data={"email": "sam@motors.example"}, headers={"Origin": "https://evil.example"})
    assert resp.status_code == 403 and hub["looked_up"] == []


def test_turnstile_is_checked_for_the_reset_action(client, hub, mail, fake_db, fake_resets, monkeypatch):
    from app.core.captcha import CaptchaFailed

    seen = []

    async def verify(token, ip, action="login", origin=None):
        seen.append((token, action, origin))
        raise CaptchaFailed

    monkeypatch.setattr(reset_api, "verify_captcha", verify)
    resp = _ask(client, **{"cf-turnstile-response": "t"})
    assert resp.status_code == 403 and seen == [("t", "reset", ORIGIN)] and hub["looked_up"] == []


def _token(fake_resets, client):
    _ask(client)
    return next(iter(fake_resets.links))


def test_the_link_sets_a_new_password_once(client, hub, mail, fake_db, fake_resets, revoked):
    token = _token(fake_resets, client)
    page = client.get(f"/reset/{token}")
    assert page.status_code == 200 and "sam@motors.example" in page.text and 'autocomplete="new-password"' in page.text
    resp = client.post(f"/reset/{token}", data={"password": "a new good password", "confirm": "a new good password", "lang": "en"},
                       headers=POST)
    assert resp.status_code == 200 and "Password changed" in resp.text
    assert hub["set"] == [("USR-000012", "a new good password")] and revoked == ["USR-000012"]
    # Used up: the link works once
    assert client.get(f"/reset/{token}").status_code == 410
    again = client.post(f"/reset/{token}", data={"password": "x" * 12, "confirm": "x" * 12}, headers=POST)
    assert again.status_code == 410 and len(hub["set"]) == 1


def test_mismatch_too_long_and_rejected_passwords(client, hub, mail, fake_db, fake_resets, revoked):
    token = _token(fake_resets, client)

    def post(password, confirm):
        return client.post(f"/reset/{token}", data={"password": password, "confirm": confirm, "lang": "en"}, headers=POST)

    assert "don&#39;t match" in post("one password", "another").text
    assert "too long" in post("é" * 40, "é" * 40).text  # 80 bytes
    hub["reject"] = "Password must be at least 12 characters"
    resp = post("short", "short")
    assert resp.status_code == 400 and "at least 12 characters" in resp.text
    assert hub["set"] == [] and revoked == [] and client.get(f"/reset/{token}").status_code == 200  # still usable


@pytest.mark.parametrize("token", ["unknown-token-0000000000000000", "short", "has.dots.in.it.000000000000"])
def test_unknown_or_malformed_links(client, fake_db, fake_resets, token):
    assert client.get(f"/reset/{token}").status_code == 410


def test_an_expired_link(client, hub, mail, fake_db, fake_resets):
    token = _token(fake_resets, client)
    fake_resets.links[token]["expired"] = True
    assert client.get(f"/reset/{token}").status_code == 410
