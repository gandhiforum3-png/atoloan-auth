"""
A browser Hydra remembers as one kind of account (signed in to another of our sites)
opening another site's sign-in: that browser's sign-in is forgotten and this one starts
afresh, instead of a dead end ("account unavailable").
"""
import pytest
from fastapi.testclient import TestClient

from app.main import app
from tests.conftest import ORIGIN

AUTHORIZE = f"{ORIGIN}/oauth2/auth?client_id=x&state=s"


@pytest.fixture
def client():
    return TestClient(app, follow_redirects=False)


def _remembered(fake_hydra, client_id, subject, request_url=AUTHORIZE, sid="sid-1"):
    fake_hydra.login.update(skip=True, subject=subject, client={"client_id": client_id}, session_id=sid,
                            request_url=request_url)


@pytest.mark.parametrize("client_id,subject", [
    ("staff-web", "USR-000007"),     # a dealer user, then the admin site
    ("dealer-web", "STF-000002"),    # staff, then Dealer Hub
    ("customer-web", "USR-000007"),  # a dealer user, then the customer site
    ("dealer-web", "42"),            # a customer, then Dealer Hub
])
def test_another_kind_of_account_is_forgotten_and_sign_in_restarts(client, fake_hydra, fake_db, client_id, subject):
    _remembered(fake_hydra, client_id, subject)
    resp = client.get("/login", params={"login_challenge": "lc"})
    assert resp.status_code == 303 and resp.headers["location"] == AUTHORIZE
    assert fake_hydra.called("revoke_login_session") == [("revoke_login_session", "sid-1")]
    assert not fake_hydra.called("accept_login") and not fake_hydra.called("reject_login")


def test_hydra_down_while_forgetting(client, fake_hydra, fake_db):
    _remembered(fake_hydra, "staff-web", "USR-000007")
    fake_hydra.revoke_down = True
    resp = client.get("/login", params={"login_challenge": "lc"})
    assert resp.status_code == 503 and not fake_hydra.called("accept_login")


@pytest.mark.parametrize("request_url,sid", [
    ("https://evil.example/oauth2/auth?x=1", "sid-1"),   # never redirect anywhere but Hydra
    (f"{ORIGIN}/somewhere-else?x=1", "sid-1"),
    (AUTHORIZE, ""),                                    # no session to forget
])
def test_cant_restart_safely_rejects(client, fake_hydra, fake_db, request_url, sid):
    _remembered(fake_hydra, "staff-web", "USR-000007", request_url=request_url, sid=sid)
    resp = client.get("/login", params={"login_challenge": "lc"})
    assert resp.headers["location"] == "http://app/cb?error=access_denied"
    assert not fake_hydra.called("revoke_login_session")


def test_same_kind_but_deactivated_is_still_refused(client, fake_hydra, fake_db, fake_staff):
    fake_staff.add("STF-000001", active=False)
    _remembered(fake_hydra, "staff-web", "STF-000001")
    resp = client.get("/login", params={"login_challenge": "lc"})
    assert resp.headers["location"] == "http://app/cb?error=access_denied"
    assert not fake_hydra.called("revoke_login_session")
