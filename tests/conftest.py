import sys
from contextlib import asynccontextmanager
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

ORIGIN = "http://testserver"  # TestClient's default base URL


@pytest.fixture(autouse=True)
def _settings(monkeypatch):
    """Known local settings, whatever a developer's .env holds."""
    from app.core.config import get_settings

    s = get_settings()
    for name, value in {
        "public_url": ORIGIN, "app_env": "", "customer_clients": "customer-web", "turnstile_secret_key": "",
        "turnstile_site_key": "", "ses_from_email": "", "customer_auth_secret": "", "login_remember_seconds": 43200,
    }.items():
        monkeypatch.setattr(s, name, value)


class FakeHydra:
    """Records admin calls; each accept/reject returns a recognisable redirect."""

    def __init__(self):
        self.calls = []
        self.login = {"challenge": "lc", "skip": False, "subject": "", "client": {"client_id": "customer-web"}, "request_url": "x"}
        self.consent = {"challenge": "cc", "subject": "7", "context": {"typ": "customer"},
                        "client": {"client_id": "customer-web", "skip_consent": True, "audience": ["atoloans-api"]},
                        "requested_scope": ["openid", "email"], "requested_access_token_audience": []}
        self.gone = False
        self.down = False

    def _check(self):
        from app.integrations import hydra

        if self.gone:
            raise hydra.ChallengeGone("x")
        if self.down:
            raise hydra.HydraUnavailable("x")

    def install(self, monkeypatch):
        from app.integrations import hydra

        async def get_login_request(challenge):
            self._check(); self.calls.append(("get_login", challenge)); return dict(self.login)

        async def accept_login(challenge, **kw):
            self._check(); self.calls.append(("accept_login", kw)); return "http://hydra/after-login"

        async def reject_login(challenge, error, description):
            self.calls.append(("reject_login", error)); return f"http://app/cb?error={error}"

        async def get_consent_request(challenge):
            self._check(); return dict(self.consent)

        async def accept_consent(challenge, **kw):
            self.calls.append(("accept_consent", kw)); return "http://hydra/after-consent"

        async def reject_consent(challenge, error, description):
            self.calls.append(("reject_consent", error)); return f"http://app/cb?error={error}"

        async def get_logout_request(challenge):
            self._check(); return {}

        async def accept_logout(challenge):
            self.calls.append(("accept_logout", challenge)); return "http://hydra/after-logout"

        for fn in (get_login_request, accept_login, reject_login, get_consent_request, accept_consent,
                   reject_consent, get_logout_request, accept_logout):
            monkeypatch.setattr(hydra, fn.__name__, fn)
        return self

    def called(self, name):
        return [c for c in self.calls if c[0] == name]


@pytest.fixture
def fake_hydra(monkeypatch):
    return FakeHydra().install(monkeypatch)


@pytest.fixture
def fake_db(monkeypatch):
    """No Postgres: get_engine() hands out a dummy connection; the customers
    service functions are replaced per test through the returned dict."""
    import app.api.consent as consent_api
    import app.api.login as login_api
    from app.services import customers

    @asynccontextmanager
    async def _conn():
        yield object()

    class Engine:
        def begin(self):
            return _conn()

        def connect(self):
            return _conn()

    for module in (login_api, consent_api):
        monkeypatch.setattr(module, "get_engine", lambda: Engine())

    state = {"code": "123456", "verify": "ok", "account": {"id": 7, "email": "jane@example.com"}, "issued": [], "sent": []}

    async def issue_code(conn, email):
        if state["code"] == "limited":
            raise customers.CodeRateLimited(email)
        state["issued"].append(email)
        return state["code"]

    async def verify_code(conn, email, code):
        return state["verify"]

    async def sign_in(conn, email):
        return state["account"]["id"]

    async def active_customer(conn, account_id):
        return state["account"] if state["account"] and str(state["account"]["id"]) == account_id else None

    for fn in (issue_code, verify_code, sign_in, active_customer):
        monkeypatch.setattr(customers, fn.__name__, fn)
    monkeypatch.setattr(login_api, "send_login_code", lambda to, code, lang: state["sent"].append((to, code, lang)))
    monkeypatch.setattr(login_api, "send_disabled_notice", lambda to, lang: state["sent"].append((to, None, lang)))
    return state
