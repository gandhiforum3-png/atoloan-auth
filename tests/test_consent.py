"""Consent, logout and error pages, with Hydra and the database faked."""
import pytest
from fastapi.testclient import TestClient

from app.main import app


@pytest.fixture
def client():
    return TestClient(app, follow_redirects=False)


def test_customer_consent_puts_claims_in_the_tokens(client, fake_hydra, fake_db):
    resp = client.get("/consent", params={"consent_challenge": "cc"})
    assert resp.status_code == 303 and resp.headers["location"] == "http://hydra/after-consent"
    (_, accepted), = fake_hydra.called("accept_consent")
    assert accepted["grant_scope"] == ["openid", "email"]
    assert accepted["audience"] == ["atoloans-api"]  # the client's own, when none was asked for
    assert accepted["session"] == {
        "access_token": {"typ": "customer", "email": "jane@example.com"},
        "id_token": {"typ": "customer", "email": "jane@example.com", "email_verified": True},
    }


def test_requested_audience_is_kept(client, fake_hydra, fake_db):
    fake_hydra.consent["requested_access_token_audience"] = ["bank-finder"]
    client.get("/consent", params={"consent_challenge": "cc"})
    (_, accepted), = fake_hydra.called("accept_consent")
    assert accepted["audience"] == ["bank-finder"]


@pytest.mark.parametrize("change", [
    {"client": {"client_id": "third-party", "skip_consent": False}},  # not one of our apps
    {"context": {}},                                                   # login didn't come from us
    {"context": {"typ": "dealer"}},                                    # not supported yet
])
def test_consent_is_refused_unless_first_party_customer(client, fake_hydra, fake_db, change):
    fake_hydra.consent.update(change)
    resp = client.get("/consent", params={"consent_challenge": "cc"})
    assert resp.headers["location"] == "http://app/cb?error=access_denied"
    assert not fake_hydra.called("accept_consent")


def test_consent_refused_when_the_account_was_closed_meanwhile(client, fake_hydra, fake_db):
    fake_db["account"] = None
    resp = client.get("/consent", params={"consent_challenge": "cc"})
    assert resp.headers["location"] == "http://app/cb?error=access_denied"


def test_logout_is_accepted(client, fake_hydra, fake_db):
    resp = client.get("/logout", params={"logout_challenge": "lo"})
    assert resp.status_code == 303 and resp.headers["location"] == "http://hydra/after-logout"


def test_used_logout_link_says_signed_out(client, fake_hydra, fake_db):
    fake_hydra.gone = True
    resp = client.get("/logout", params={"logout_challenge": "lo"})
    assert resp.status_code == 200 and "signed out" in resp.text


def test_error_page_never_echoes_hydras_description(client, caplog):
    resp = client.get("/error", params={"error": "invalid_request\nINJECTED", "error_description": "<b>evil</b>"})
    assert resp.status_code == 400 and "evil" not in resp.text
    assert "INJECTED" not in caplog.text


def test_health():
    assert TestClient(app).get("/health").json() == {"status": "ok"}
