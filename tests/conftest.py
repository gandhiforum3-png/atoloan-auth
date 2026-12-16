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
        "dealer_signin_url": "", "staff_signin_url": "", "webauthn_rp_id": "",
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
        self.revoke_down = False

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

        async def revoke_login_session(sid):
            if self.revoke_down:
                raise hydra.HydraUnavailable("x")
            self.calls.append(("revoke_login_session", sid))

        for fn in (get_login_request, accept_login, reject_login, get_consent_request, accept_consent,
                   reject_consent, get_logout_request, accept_logout, revoke_login_session):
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
    import app.api.internal as internal_api
    import app.api.login as login_api
    import app.api.passkey_login as passkey_api
    import app.api.reset as reset_api
    import app.api.staff as staff_api
    from app.services import customers

    @asynccontextmanager
    async def _conn():
        yield object()

    class Engine:
        def begin(self):
            return _conn()

        def connect(self):
            return _conn()

    for module in (login_api, consent_api, passkey_api, reset_api, internal_api, staff_api):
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


class FakeSecondFactor:
    """app.services.second_factor without Postgres: passkeys, deadlines, flows, codes."""

    CODE = "246810"

    def __init__(self):
        from datetime import datetime, timedelta, timezone

        self.now = lambda: datetime.now(timezone.utc)
        self.td = timedelta
        self.passkeys = {}   # subject -> [{id, credential_id, public_key, sign_count, transports}]
        self.deadlines = {}  # subject -> datetime
        self.flows = {}      # id -> {subject, purpose, challenge, login_challenge, created_at, expires_at}
        self.codes = []      # {subject, login_challenge, code, attempts, live}
        self.code_limited = False
        self.uses = []

    def install(self, monkeypatch):
        import uuid

        from app.services import second_factor as sf

        fake = self

        async def passkeys_of(conn, subject):
            return [dict(p) for p in fake.passkeys.get(subject, [])]

        async def passkey_for_use(conn, subject, credential_id):
            return next((dict(p) for p in fake.passkeys.get(subject, []) if p["credential_id"] == credential_id), None)

        async def record_use(conn, passkey_id, sign_count):
            fake.uses.append((passkey_id, sign_count))

        async def add_passkey(conn, subject, *, credential_id, public_key, sign_count, transports, aaguid, name):
            from sqlalchemy.exc import IntegrityError

            if any(p["credential_id"] == credential_id for ps in fake.passkeys.values() for p in ps):
                raise IntegrityError("INSERT", {}, Exception("duplicate credential_id"))
            fake.passkeys.setdefault(subject, []).append(
                {"id": len(fake.uses) + 100, "credential_id": credential_id, "public_key": public_key,
                 "sign_count": sign_count, "transports": transports})

        async def remove_passkeys(conn, subject):
            n = len(fake.passkeys.pop(subject, []))
            fake.deadlines[subject] = fake.now() + sf.grace()
            return n

        async def enroll_deadline(conn, subject):
            return fake.deadlines.setdefault(subject, fake.now() + sf.grace())

        async def status(conn, subjects):
            return {s: {"passkeys": len(fake.passkeys.get(s, [])), "enroll_deadline": fake.deadlines.get(s)}
                    for s in subjects if s in fake.passkeys or s in fake.deadlines}

        async def start_flow(conn, subject, purpose, login_challenge, challenge=None):
            for k in [k for k, f in fake.flows.items() if f["subject"] == subject and f["purpose"] == purpose]:
                del fake.flows[k]
            flow_id = str(uuid.uuid4())
            fake.flows[flow_id] = {"subject": subject, "purpose": purpose, "challenge": challenge,
                                   "login_challenge": login_challenge, "expired": False}
            return flow_id

        async def get_flow(conn, flow_id, purpose, login_challenge):
            f = fake.flows.get(flow_id)
            if f is None or f["purpose"] != purpose or f["login_challenge"] != login_challenge or f["expired"]:
                return None
            return {"id": flow_id, **f}

        async def set_flow_challenge(conn, flow_id, challenge):
            fake.flows[flow_id]["challenge"] = challenge

        async def end_flow(conn, flow_id):
            fake.flows.pop(flow_id, None)

        async def issue_code(conn, subject, login_challenge):
            if fake.code_limited:
                raise sf.CodeRateLimited(subject)
            for c in fake.codes:
                if c["subject"] == subject:
                    c["live"] = False
            fake.codes.append({"subject": subject, "login_challenge": login_challenge, "code": fake.CODE,
                               "attempts": 0, "live": True})
            return fake.CODE

        async def check_code(conn, subject, login_challenge, code):
            live = [c for c in fake.codes if c["subject"] == subject and c["login_challenge"] == login_challenge and c["live"]]
            if not live or live[-1]["attempts"] >= sf.CODE_MAX_ATTEMPTS:
                return "expired"
            if live[-1]["code"] == code:
                live[-1]["live"] = False
                return "ok"
            live[-1]["attempts"] += 1
            return "wrong"

        for fn in (passkeys_of, passkey_for_use, record_use, add_passkey, remove_passkeys, enroll_deadline, status,
                   start_flow, get_flow, set_flow_challenge, end_flow, issue_code, check_code):
            monkeypatch.setattr(sf, fn.__name__, fn)
        return self


@pytest.fixture
def fake_2fa(monkeypatch):
    return FakeSecondFactor().install(monkeypatch)


class FakeResets:
    """app.services.password_resets without Postgres."""

    def __init__(self):
        self.links = {}  # token -> {subject, email, used, expired}
        self.limited = False
        self.issued = []

    def install(self, monkeypatch):
        from app.services import password_resets as pr

        fake = self

        async def issue(conn, *, subject, email, ip):
            if fake.limited:
                raise pr.ResetRateLimited(email)
            token = f"tok{len(fake.links)}" + "x" * 40
            fake.links[token] = {"subject": subject, "email": email, "used": False, "expired": False}
            fake.issued.append((subject, email, ip))
            return token

        async def live(conn, token, *, lock=False):
            link = fake.links.get(token)
            if link is None or link["used"] or link["expired"]:
                return None
            return {"subject": link["subject"], "email": link["email"]}

        async def use(conn, token):
            subject = fake.links[token]["subject"]
            for link in fake.links.values():
                if link["subject"] == subject:
                    link["used"] = True

        for fn in (issue, live, use):
            monkeypatch.setattr(pr, fn.__name__, fn)
        return self


@pytest.fixture
def fake_resets(monkeypatch):
    return FakeResets().install(monkeypatch)


class FakeStaff:
    """app.services.staff without Postgres. Passkeys live in the FakeSecondFactor's store
    (auth_passkeys is shared): staff ones have a STF- subject."""

    def __init__(self, fake_2fa):
        from datetime import datetime, timezone

        self.now = lambda: datetime.now(timezone.utc)
        self.f2 = fake_2fa
        self.members = {}  # staff_id -> {staff_id, email, name, active, created_at, last_login_at}
        self.invites = {}  # token -> {staff_id, used, expired}
        self.flows = {}    # id -> {purpose, subject, challenge, binding}
        self.logins = []
        self.passwords = {}  # staff_id -> bcrypt hash (auth_staff.password_hash)
        self.failures = []   # (email, ip) wrong passwords

    def add(self, staff_id="STF-000001", email="ana@atoloans.example", name="Ana", active=True, password=None):
        self.members[staff_id] = {"staff_id": staff_id, "email": email, "name": name, "active": active,
                                  "created_at": self.now(), "last_login_at": None}
        if password is not None:
            from app.core.passwords import hash_password

            self.passwords[staff_id] = hash_password(password)
        return self.members[staff_id]

    def install(self, monkeypatch):
        import uuid

        from app.services import staff as st

        fake = self

        async def get_staff(conn, staff_id):
            m = fake.members.get(staff_id)
            return dict(m) if m else None

        async def active_staff(conn, staff_id):
            m = fake.members.get(staff_id)
            return dict(m) if m and m["active"] else None

        async def list_staff(conn):
            return [{**m, "passkeys": len(fake.f2.passkeys.get(i, []))} for i, m in sorted(fake.members.items())]

        async def create_staff(conn, *, email, name, created_by):
            email = email.strip().lower()
            if any(m["email"].lower() == email for m in fake.members.values()):
                raise st.StaffExists(email)
            return dict(fake.add(f"STF-{len(fake.members) + 1:06d}", email, name.strip()))

        async def set_active(conn, staff_id, active):
            if staff_id not in fake.members:
                return None
            actives = [i for i, m in fake.members.items() if m["active"]]
            if not active and actives == [staff_id]:
                raise st.LastActiveStaff(staff_id)
            fake.members[staff_id]["active"] = active
            return dict(fake.members[staff_id])

        async def record_login(conn, staff_id):
            fake.logins.append(staff_id)
            fake.members[staff_id]["last_login_at"] = fake.now()

        async def remove_passkeys(conn, staff_id):
            return len(fake.f2.passkeys.pop(staff_id, []))

        async def sign_in_record(conn, email):
            for i, m in fake.members.items():
                if m["email"].lower() == email.strip().lower():
                    return {"staff_id": i, "active": m["active"], "password_hash": fake.passwords.get(i)}
            return None

        async def set_password(conn, staff_id, password_hash):
            if password_hash is None:
                fake.passwords.pop(staff_id, None)
            else:
                fake.passwords[staff_id] = password_hash

        async def login_throttled(conn, email, ip):
            here = sum(1 for f in fake.failures if f == (email, ip))
            return here >= st.MAX_FAILURES or sum(1 for e, _ in fake.failures if e == email) >= st.MAX_FAILURES_PER_EMAIL

        async def record_failed_login(conn, email, ip):
            fake.failures.append((email, ip))

        async def clear_failed_logins(conn, email, ip):
            fake.failures = [f for f in fake.failures if f != (email, ip)]

        async def issue_invite(conn, staff_id):
            for inv in fake.invites.values():
                if inv["staff_id"] == staff_id:
                    inv["used"] = True
            token = f"inv{len(fake.invites)}" + "y" * 40
            fake.invites[token] = {"staff_id": staff_id, "used": False, "expired": False}
            return token

        async def live_invite(conn, token, *, lock=False):
            inv = fake.invites.get(token)
            if inv is None or inv["used"] or inv["expired"]:
                return None
            m = fake.members.get(inv["staff_id"])
            if not m or not m["active"]:
                return None
            return {"staff_id": m["staff_id"], "email": m["email"], "name": m["name"]}

        async def use_invite(conn, token):
            fake.invites[token]["used"] = True

        async def passkey_by_credential(conn, credential_id):
            for subject, keys in fake.f2.passkeys.items():
                for p in keys:
                    if p["credential_id"] == credential_id:
                        return {"id": p["id"], "subject": subject, "public_key": p["public_key"], "sign_count": p["sign_count"]}
            return None

        async def start_login(conn, staff_id, login_challenge, challenge):
            flow_id = str(uuid.uuid4())
            fake.flows[flow_id] = {"purpose": "staff_login", "subject": staff_id, "challenge": challenge,
                                   "binding": login_challenge}
            return flow_id

        async def start_registration(conn, staff_id, token, challenge):
            for k in [k for k, f in fake.flows.items() if f["subject"] == staff_id and f["purpose"] == "staff_register"]:
                del fake.flows[k]
            flow_id = str(uuid.uuid4())
            fake.flows[flow_id] = {"purpose": "staff_register", "subject": staff_id, "challenge": challenge,
                                   "binding": st.invite_binding(token)}
            return flow_id

        async def take_flow(conn, flow_id, purpose, binding):
            f = fake.flows.get(flow_id)
            if f is None or f["purpose"] != purpose or f["binding"] != binding:
                return None
            del fake.flows[flow_id]
            return {"subject": f["subject"], "challenge": f["challenge"]}

        for fn in (get_staff, active_staff, list_staff, create_staff, set_active, record_login, remove_passkeys,
                   sign_in_record, set_password, login_throttled, record_failed_login, clear_failed_logins,
                   issue_invite, live_invite, use_invite, passkey_by_credential, start_login, start_registration, take_flow):
            monkeypatch.setattr(st, fn.__name__, fn)
        return self


@pytest.fixture
def fake_staff(monkeypatch, fake_2fa):
    return FakeStaff(fake_2fa).install(monkeypatch)
