"""Sign-in on the sites' own addresses (app/core/sites.py): dealer.<domain>/signin and
admin.<domain>/signin serve the sign-in pages, and auth.<domain>/login sends each
dealer or staff sign-in there."""
import pytest
from fastapi.testclient import TestClient

from app.core import webauthn_ceremony
from app.core.config import get_settings
from app.core.sites import signin_base, site_for
from app.main import app
from tests.conftest import ORIGIN

DEALER, ADMIN = "https://dealer.example.com", "https://admin.example.com"


@pytest.fixture
def client():
    return TestClient(app, follow_redirects=False)


@pytest.fixture(autouse=True)
def on_sites(monkeypatch):
    s = get_settings()
    monkeypatch.setattr(s, "dealer_signin_url", f"{DEALER}/signin")
    monkeypatch.setattr(s, "staff_signin_url", f"{ADMIN}/signin/")


def _client_is(fake_hydra, client_id):
    fake_hydra.login["client"] = {"client_id": client_id}


@pytest.mark.parametrize("client_id, to", [
    ("dealer-web", f"{DEALER}/signin?login_challenge=lc&lang=en"),
    ("staff-web", f"{ADMIN}/signin?login_challenge=lc&lang=en"),
])
def test_auth_sends_dealers_and_staff_to_their_sites_sign_in(client, fake_hydra, fake_db, client_id, to):
    _client_is(fake_hydra, client_id)
    resp = client.get("/login", params={"login_challenge": "lc"})
    assert resp.status_code == 303 and resp.headers["location"] == to


def test_customers_still_sign_in_on_auth(client, fake_hydra, fake_db):
    resp = client.get("/login", params={"login_challenge": "lc"})
    assert resp.status_code == 200 and 'action="/login/email"' in resp.text


def test_the_dealer_site_serves_the_form_with_its_own_links(client, fake_hydra, fake_db):
    _client_is(fake_hydra, "dealer-web")
    resp = client.get(f"{DEALER}/signin", params={"login_challenge": "lc", "lang": "es"})
    assert resp.status_code == 200
    page = resp.text
    assert 'action="/signin/login/dealer"' in page and 'href="/signin/static/auth.css"' in page
    assert 'href="/signin/reset?lang=es"' in page and 'href="/signin/login?login_challenge=lc&amp;lang=en"' in page
    assert client.get(f"{DEALER}/signin/static/auth.css").status_code == 200


def test_the_admin_site_serves_the_staff_form(client, fake_hydra, fake_db, fake_staff):
    _client_is(fake_hydra, "staff-web")
    resp = client.get(f"{ADMIN}/signin/login", params={"login_challenge": "lc"})
    assert resp.status_code == 200 and 'action="/signin/login/staff"' in resp.text


@pytest.mark.parametrize("client_id, to", [
    ("staff-web", f"{ADMIN}/signin?login_challenge=lc&lang=en"),
    ("customer-web", f"{ORIGIN}/login?login_challenge=lc&lang=en"),
])
def test_another_kinds_sign_in_on_the_dealer_site_goes_to_its_own_page(client, fake_hydra, fake_db, client_id, to):
    _client_is(fake_hydra, client_id)
    resp = client.get(f"{DEALER}/signin", params={"login_challenge": "lc"})
    assert resp.status_code == 303 and resp.headers["location"] == to


@pytest.mark.parametrize("path", ["/", "/dashboard", "/signin/internal/staff", "/signin/consent?consent_challenge=c",
                                  "/signin/logout", "/signin/docs", "/signin/healthz", "/signinx", "/signin/loginx"])
def test_a_site_reaches_only_the_sign_in_pages(client, path):
    assert client.get(f"{DEALER}{path}").status_code == 404
    assert client.post(f"{DEALER}{path}", headers={"Origin": DEALER}).status_code == 404


def test_a_form_posted_on_a_site_must_come_from_that_site(client):
    url = f"{DEALER}/signin/login/dealer"
    assert client.post(url, headers={"Origin": ORIGIN}).status_code == 403
    assert client.post(url, headers={"Origin": ADMIN}).status_code == 403
    assert client.post(url, headers={"Origin": DEALER}).status_code == 422  # past the guard: no form fields
    # and a site's origin is no good on auth's own address
    assert client.post("/login/dealer", headers={"Origin": DEALER}).status_code == 403


def test_emailed_links_use_the_sites_address():
    assert signin_base("dealer") == f"{DEALER}/signin"
    assert signin_base("staff") == f"{ADMIN}/signin"
    assert signin_base("customer") == ORIGIN


def test_unset_means_everything_stays_on_auth(monkeypatch):
    s = get_settings()
    monkeypatch.setattr(s, "dealer_signin_url", "")
    monkeypatch.setattr(s, "staff_signin_url", "")
    assert site_for("dealer") is None and signin_base("staff") == ORIGIN


def test_a_sign_in_url_needs_a_path(monkeypatch):
    monkeypatch.setattr(get_settings(), "dealer_signin_url", DEALER)
    with pytest.raises(ValueError):
        site_for("dealer")


def test_passkeys_belong_to_the_shared_parent_domain(monkeypatch):
    assert webauthn_ceremony.rp_id() == "testserver"
    monkeypatch.setattr(get_settings(), "webauthn_rp_id", "example.com")
    assert webauthn_ceremony.rp_id() == "example.com"
