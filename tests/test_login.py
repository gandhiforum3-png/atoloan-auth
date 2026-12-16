"""
The login endpoint with Hydra and the database faked: every branch from Hydra's
redirect to the accepted login. scripts/e2e.py runs the same flow against real Hydra.
"""
import pytest
from fastapi.testclient import TestClient

from app.main import app
from tests.conftest import ORIGIN

POST = {"Origin": ORIGIN}


@pytest.fixture
def client():
    return TestClient(app, follow_redirects=False)


def _email(client, email="Jane@Example.com", **extra):
    return client.post("/login/email", data={"login_challenge": "lc", "email": email, "lang": "en", **extra}, headers=POST)


def _code(client, code="123456", email="jane@example.com"):
    return client.post("/login/code", data={"login_challenge": "lc", "email": email, "code": code, "lang": "en"}, headers=POST)


# --- GET /login ---

def test_login_page_shows_the_email_form(client, fake_hydra, fake_db):
    resp = client.get("/login", params={"login_challenge": "lc"})
    assert resp.status_code == 200
    assert 'action="/login/email"' in resp.text and 'name="login_challenge" value="lc"' in resp.text
    assert 'class="hero hero--customer"' in resp.text


def test_login_page_speaks_spanish_when_asked(client, fake_hydra, fake_db):
    resp = client.get("/login", params={"login_challenge": "lc"}, headers={"Accept-Language": "es-MX,es;q=0.9"})
    assert 'lang="es"' in resp.text and "Inicia sesión" in resp.text


def test_ui_locales_from_the_app_win_over_the_browser(client, fake_hydra, fake_db):
    fake_hydra.login["oidc_context"] = {"ui_locales": ["es"]}
    resp = client.get("/login", params={"login_challenge": "lc"}, headers={"Accept-Language": "en"})
    assert 'lang="es"' in resp.text


def test_other_clients_are_rejected_back_to_the_app(client, fake_hydra, fake_db):
    fake_hydra.login["client"] = {"client_id": "third-party"}
    resp = client.get("/login", params={"login_challenge": "lc"})
    assert resp.status_code == 303 and resp.headers["location"] == "http://app/cb?error=access_denied"
    assert not fake_hydra.called("accept_login")


def test_remembered_browser_goes_straight_back(client, fake_hydra, fake_db):
    fake_hydra.login.update(skip=True, subject="7")
    resp = client.get("/login", params={"login_challenge": "lc"})
    assert resp.status_code == 303 and resp.headers["location"] == "http://hydra/after-login"
    (_, accepted), = fake_hydra.called("accept_login")
    assert accepted["subject"] == "7" and accepted["context"] == {"typ": "customer"}


def test_remembered_browser_of_a_closed_or_disabled_account_is_refused(client, fake_hydra, fake_db):
    fake_hydra.login.update(skip=True, subject="7")
    fake_db["account"] = None
    resp = client.get("/login", params={"login_challenge": "lc"})
    assert resp.headers["location"] == "http://app/cb?error=access_denied"
    assert not fake_hydra.called("accept_login")


def test_expired_challenge_shows_a_dead_end(client, fake_hydra, fake_db):
    fake_hydra.gone = True
    resp = client.get("/login", params={"login_challenge": "lc"})
    assert resp.status_code == 410 and "expired" in resp.text


def test_hydra_down_is_a_503_page(client, fake_hydra, fake_db):
    fake_hydra.down = True
    assert client.get("/login", params={"login_challenge": "lc"}).status_code == 503


def test_challenge_is_required(client, fake_hydra, fake_db):
    assert client.get("/login").status_code == 422


# --- POST /login/email ---

def test_email_sends_a_code_and_shows_the_code_form(client, fake_hydra, fake_db):
    resp = _email(client)
    assert resp.status_code == 200 and 'action="/login/code"' in resp.text
    assert fake_db["issued"] == ["jane@example.com"]  # normalized
    assert fake_db["sent"] == [("jane@example.com", "123456", "en")]


def test_disabled_account_gets_a_notice_and_the_same_page(client, fake_hydra, fake_db):
    fake_db["code"] = None
    resp = _email(client)
    assert resp.status_code == 200 and 'action="/login/code"' in resp.text  # no tell
    assert fake_db["sent"] == [("jane@example.com", None, "en")]


@pytest.mark.parametrize("email", ["", "not-an-email", "a@b", "two words@example.com"])
def test_bad_email_is_refused_before_any_code(client, fake_hydra, fake_db, email):
    resp = _email(client, email=email)
    assert resp.status_code == 400 and fake_db["issued"] == []


def test_rate_limited_email(client, fake_hydra, fake_db):
    fake_db["code"] = "limited"
    resp = _email(client)
    assert resp.status_code == 429 and "Too many codes" in resp.text


def test_email_failure_is_reported_without_the_address(client, fake_hydra, fake_db, monkeypatch, caplog):
    import app.api.login as login_api

    def boom(*_):
        raise ValueError("SES refused jane@example.com")

    monkeypatch.setattr(login_api, "send_login_code", boom)
    resp = _email(client)
    assert resp.status_code == 502 and "couldn&#39;t send" in resp.text
    assert "jane@example.com" not in caplog.text


def test_turnstile_is_required_when_configured(client, fake_hydra, fake_db, monkeypatch):
    import app.api.login as login_api
    from app.core.captcha import CaptchaFailed
    from app.core.config import get_settings

    monkeypatch.setattr(get_settings(), "turnstile_secret_key", "secret")

    async def refuse(token, ip):
        assert token == ""
        raise CaptchaFailed

    monkeypatch.setattr(login_api, "verify_captcha", refuse)
    resp = _email(client)
    assert resp.status_code == 403 and fake_db["issued"] == []


def test_deployed_env_without_turnstile_refuses(client, fake_hydra, fake_db, monkeypatch):
    from app.core.config import get_settings

    monkeypatch.setattr(get_settings(), "app_env", "prod")
    resp = _email(client)
    assert resp.status_code == 503 and fake_db["issued"] == []


def test_email_step_checks_the_challenge_is_still_live(client, fake_hydra, fake_db):
    fake_hydra.gone = True
    assert _email(client).status_code == 410 and fake_db["issued"] == []


# --- POST /login/code ---

def test_right_code_accepts_the_login(client, fake_hydra, fake_db):
    resp = _code(client)
    assert resp.status_code == 303 and resp.headers["location"] == "http://hydra/after-login"
    (_, accepted), = fake_hydra.called("accept_login")
    assert accepted == {"subject": "7", "remember_for": 43200, "remember": True, "amr": ["otp"], "context": {"typ": "customer"}}


@pytest.mark.parametrize("result,status,text", [
    ("wrong", 400, "isn&#39;t right"),
    ("expired", 410, "expired or was already used"),
    ("locked", 429, "Try again tomorrow"),
])
def test_code_failures(client, fake_hydra, fake_db, result, status, text):
    fake_db["verify"] = result
    resp = _code(client)
    assert resp.status_code == status and text in resp.text
    assert not fake_hydra.called("accept_login")


@pytest.mark.parametrize("code", ["", "12345", "1234567", "abcdef"])
def test_malformed_code_never_reaches_the_check(client, fake_hydra, fake_db, code, monkeypatch):
    from app.services import customers

    async def must_not_run(*_):
        raise AssertionError("verify_code called")

    monkeypatch.setattr(customers, "verify_code", must_not_run)
    assert _code(client, code=code).status_code == 400


# --- CSRF and headers ---

@pytest.mark.parametrize("headers", [{}, {"Origin": "https://evil.example"}, {"Origin": "null"}])
def test_posts_from_anywhere_else_are_blocked(fake_hydra, fake_db, headers):
    resp = TestClient(app).post("/login/email", data={"login_challenge": "lc", "email": "jane@example.com"}, headers=headers)
    assert resp.status_code == 403 and fake_db["issued"] == []


def test_pages_are_not_cached_framed_or_referred(client, fake_hydra, fake_db):
    headers = client.get("/login", params={"login_challenge": "lc"}).headers
    assert headers["cache-control"] == "no-store"
    assert headers["referrer-policy"] == "same-origin"  # no-referrer makes Chrome post "Origin: null"
    assert headers["x-frame-options"] == "DENY"
    csp = headers["content-security-policy"]
    assert "frame-ancestors 'none'" in csp and "default-src 'self'" in csp


def test_challenge_and_email_are_escaped_in_the_page(client, fake_hydra, fake_db):
    resp = client.post("/login/code", data={"login_challenge": 'lc"><script>x</script>', "email": "jane@example.com",
                                            "code": "12", "lang": "en"}, headers=POST)
    assert "<script>x</script>" not in resp.text
