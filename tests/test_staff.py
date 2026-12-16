"""
Atoloan staff sign-in, invites and the staff routes for dealer-hub (auth plan step 5c),
with Hydra, SES and the database faked. The WebAuthn checks are py_webauthn's own: the
soft authenticator produces real signatures, user verification flags and user handles.
"""
import html
import json
import re

import pytest
from fastapi.testclient import TestClient

import app.api.internal as internal_api
from app.core import service_auth
from app.integrations import hydra
from app.main import app
from tests.conftest import ORIGIN
from tests.soft_authenticator import SoftAuthenticator
from tests.tokens import service_token, verifier

POST = {"Origin": ORIGIN}
ANA = "STF-000001"
PASSWORD = "correct horse battery"


@pytest.fixture
def client():
    return TestClient(app, follow_redirects=False)


@pytest.fixture
def staff_app(fake_hydra):
    fake_hydra.login["client"] = {"client_id": "staff-web"}
    fake_hydra.consent.update(subject=ANA, context={"typ": "staff"},
                              client={"client_id": "staff-web", "skip_consent": True, "audience": ["atoloans-admin-api"]})
    return fake_hydra


@pytest.fixture
def revoked(monkeypatch):
    calls = []

    async def revoke(subject):
        calls.append(subject)

    monkeypatch.setattr(hydra, "revoke_subject_sessions", revoke)
    return calls


@pytest.fixture
def invites_sent(monkeypatch):
    out = []
    monkeypatch.setattr(internal_api, "send_staff_invite", lambda to, name, link, hours, language="en": out.append((to, link, hours)))
    return out


def _flow(resp) -> str:
    return re.search(r'name="flow" value="([^"]+)"', resp.text).group(1)


def _options(resp) -> str:
    return html.unescape(re.search(r'data-options="([^"]+)"', resp.text).group(1))


def _accepted(fake_hydra):
    (_, accepted), = fake_hydra.called("accept_login")
    return accepted


def _authenticator():
    return SoftAuthenticator(rp_id="testserver", origin=ORIGIN)


def _enrolled(fake_staff, fake_2fa, staff_id=ANA, **member):
    """A staff member with a password and a passkey made through the real registration check."""
    from app.core import webauthn_ceremony

    member.setdefault("password", PASSWORD)
    fake_staff.add(staff_id, **member)
    authenticator = _authenticator()
    options = webauthn_ceremony.registration_options(challenge=b"c" * 32, subject=staff_id, email="a@b.example",
                                                     name="A", existing=[], strict=True)
    new = webauthn_ceremony.verify_registration(authenticator.create(options), challenge=b"c" * 32,
                                                origin=ORIGIN, strict=True)
    fake_2fa.passkeys.setdefault(staff_id, []).append({"id": 500 + len(fake_2fa.passkeys), "credential_id": new.credential_id,
                                                       "public_key": new.public_key, "sign_count": new.sign_count,
                                                       "transports": new.transports})
    return authenticator


def _sign_in_page(client):
    resp = client.get("/login", params={"login_challenge": "lc"})
    assert resp.status_code == 200 and 'action="/login/staff"' in resp.text
    return resp


def _password(client, email="ana@atoloans.example", password=PASSWORD, ip=None):
    headers = {**POST, **({"X-Real-IP": ip} if ip else {})}
    return client.post("/login/staff", data={"login_challenge": "lc", "email": email, "password": password, "lang": "en"},
                       headers=headers)


def _verify(client, page, credential):
    return client.post("/login/staff/verify", data={"login_challenge": "lc", "flow": _flow(page), "lang": "en",
                                                    "credential": credential}, headers=POST)


# --- Sign-in ---

def test_the_sign_in_page_asks_for_email_and_password(client, staff_app, fake_db, fake_staff):
    page = _sign_in_page(client)
    assert 'type="password"' in page.text and 'name="email"' in page.text and "data-options" not in page.text
    assert 'class="hero hero--staff"' in page.text and "Atoloan Staff" in page.text


def test_staff_sign_in_password_then_passkey(client, staff_app, fake_db, fake_2fa, fake_staff):
    authenticator = _enrolled(fake_staff, fake_2fa)
    _sign_in_page(client)
    step = _password(client, email=" Ana@Atoloans.example ")
    assert step.status_code == 200 and 'action="/login/staff/verify"' in step.text
    # Only her passkeys are offered, and user verification is required
    options = json.loads(_options(step))
    assert [c["id"] for c in options["allowCredentials"]] and options["userVerification"] == "required"
    assert not staff_app.called("accept_login")  # not yet: the password alone isn't enough

    resp = _verify(client, step, authenticator.get(_options(step)))
    assert resp.status_code == 303 and resp.headers["location"] == "http://hydra/after-login"
    accepted = _accepted(staff_app)
    assert (accepted["subject"], accepted["amr"], accepted["context"]) == (ANA, ["pwd", "hwk"], {"typ": "staff"})
    assert fake_staff.logins == [ANA] and fake_2fa.uses  # sign count recorded

    # The challenge was used up: the same answer again starts over
    staff_app.calls.clear()
    assert _verify(client, step, authenticator.get(_options(step))).status_code == 400
    assert not staff_app.called("accept_login")


@pytest.mark.parametrize("case", ["wrong", "unknown", "inactive", "no_password", "empty", "too_long"])
def test_staff_password_refused(client, staff_app, fake_db, fake_2fa, fake_staff, case):
    _enrolled(fake_staff, fake_2fa, active=(case != "inactive"))
    if case == "no_password":  # invited but not set up yet, or reset
        fake_staff.passwords.clear()
    email = "nobody@atoloans.example" if case == "unknown" else "ana@atoloans.example"
    password = {"wrong": "not the password", "empty": "", "too_long": "x" * 73}.get(case, PASSWORD)
    resp = _password(client, email=email, password=password)
    assert resp.status_code == 401 and "don&#39;t match an active account" in resp.text
    assert 'action="/login/staff/verify"' not in resp.text and not fake_staff.flows
    assert not staff_app.called("accept_login")


def test_staff_password_throttled_per_address(client, staff_app, fake_db, fake_2fa, fake_staff):
    _enrolled(fake_staff, fake_2fa)
    for _ in range(5):
        assert _password(client, password="not the password", ip="198.51.100.7").status_code == 401
    # Even the right password now waits, from that address
    assert _password(client, ip="198.51.100.7").status_code == 429
    # Not from hers
    assert _password(client, ip="192.0.2.1").status_code == 200


def test_a_right_password_clears_that_addresses_failures(client, staff_app, fake_db, fake_2fa, fake_staff):
    _enrolled(fake_staff, fake_2fa)
    for _ in range(4):
        _password(client, password="not the password", ip="192.0.2.1")
    assert _password(client, ip="192.0.2.1").status_code == 200
    assert fake_staff.failures == []


def test_password_without_passkey_after_a_reset(client, staff_app, fake_db, fake_2fa, fake_staff):
    fake_staff.add(ANA, password=PASSWORD)
    resp = _password(client)
    assert resp.status_code == 403 and "Your sign-in was reset" in resp.text and not staff_app.called("accept_login")


@pytest.mark.parametrize("case", ["coworker", "dealer_passkey", "unknown", "no_uv", "wrong_origin", "deactivated"])
def test_staff_passkey_refused(client, staff_app, fake_db, fake_2fa, fake_staff, case):
    authenticator = _enrolled(fake_staff, fake_2fa)
    step = _password(client)
    options = _options(step)
    if case == "coworker":  # Ben's passkey, saved on the same computer, after Ana's password
        authenticator = _enrolled(fake_staff, fake_2fa, staff_id="STF-000002", email="ben@atoloans.example")
    if case == "dealer_passkey":
        fake_2fa.passkeys["USR-000012"] = fake_2fa.passkeys.pop(ANA)
    if case == "unknown":
        authenticator = _authenticator()
    if case == "deactivated":  # between the password and the passkey
        fake_staff.members[ANA]["active"] = False
    answer = {
        "no_uv": lambda: authenticator.get(options, uv=False),
        "wrong_origin": lambda: authenticator.get(options, origin="https://evil.example"),
    }.get(case, lambda: authenticator.get(options))()
    resp = _verify(client, step, answer)
    assert resp.status_code == 400 and "Sign in again" in resp.text
    assert 'action="/login/staff"' in resp.text  # back to the password
    assert not staff_app.called("accept_login") and fake_staff.logins == []


def test_staff_challenge_cant_be_used_on_the_dealer_form(client, staff_app, fake_db, fake_staff):
    resp = client.post("/login/dealer", data={"login_challenge": "lc", "email": "a@b.example", "password": "x" * 12,
                                              "lang": "en"}, headers=POST)
    assert resp.status_code == 400


@pytest.mark.parametrize("path", ["/login/staff", "/login/staff/verify"])
def test_dealer_challenge_cant_be_used_on_the_staff_routes(client, fake_hydra, fake_db, fake_staff, path):
    fake_hydra.login["client"] = {"client_id": "dealer-web"}
    resp = client.post(path, data={"login_challenge": "lc", "flow": "x", "email": "ana@atoloans.example",
                                   "password": PASSWORD, "lang": "en"}, headers=POST)
    assert resp.status_code == 400 and not fake_hydra.called("accept_login")


@pytest.mark.parametrize("active", [True, False])
def test_remembered_staff_browser(client, staff_app, fake_db, fake_staff, active):
    fake_staff.add(ANA, active=active)
    staff_app.login.update(skip=True, subject=ANA)
    resp = client.get("/login", params={"login_challenge": "lc"})
    if active:
        assert resp.headers["location"] == "http://hydra/after-login"
        assert _accepted(staff_app)["amr"] == ["pwd", "hwk"]
    else:
        assert resp.headers["location"] == "http://app/cb?error=access_denied"


# --- Consent ---

def test_staff_consent_claims(client, staff_app, fake_db, fake_staff):
    fake_staff.add(ANA, email="ana@atoloans.example", name="Ana Ruiz")
    resp = client.get("/consent", params={"consent_challenge": "cc"})
    assert resp.status_code == 303
    (_, accepted), = staff_app.called("accept_consent")
    assert accepted["audience"] == ["atoloans-admin-api"]
    assert accepted["session"]["access_token"] == {"typ": "staff", "email": "ana@atoloans.example", "name": "Ana Ruiz", "roles": ["staff"]}
    assert accepted["session"]["id_token"] == {"typ": "staff", "email": "ana@atoloans.example", "name": "Ana Ruiz"}


@pytest.mark.parametrize("member", [None, {"active": False}])
def test_staff_consent_refused_for_unknown_or_inactive(client, staff_app, fake_db, fake_staff, member):
    if member is not None:
        fake_staff.add(ANA, **member)
    resp = client.get("/consent", params={"consent_challenge": "cc"})
    assert resp.headers["location"] == "http://app/cb?error=access_denied"


# --- Invites ---

def _invite(fake_staff, **member):
    fake_staff.add(ANA, **member)
    token = "inv0" + "y" * 40
    fake_staff.invites[token] = {"staff_id": ANA, "used": False, "expired": False}
    return token


def _register(client, token, page, authenticator=None, password=PASSWORD, confirm=None, **create):
    authenticator = authenticator or _authenticator()
    return client.post(f"/staff/invite/{token}", data={
        "flow": _flow(page), "lang": "en", "password": password, "confirm": password if confirm is None else confirm,
        "credential": authenticator.create(_options(page), **create)}, headers=POST)


def test_invite_sets_a_password_and_a_verified_passkey(client, fake_db, fake_2fa, fake_staff, monkeypatch):
    from app.core.config import get_settings

    monkeypatch.setattr(get_settings(), "admin_site_url", "https://admin.atoloans.example")
    token = _invite(fake_staff, name="Ana Ruiz", email="ana@atoloans.example")
    page = client.get(f"/staff/invite/{token}")
    assert page.status_code == 200 and "Ana Ruiz" in page.text and "ana@atoloans.example" in page.text
    options = json.loads(_options(page))
    assert options["authenticatorSelection"]["residentKey"] == "required"
    assert options["authenticatorSelection"]["userVerification"] == "required"
    assert options["user"]["name"] == "ana@atoloans.example"

    assert 'name="password"' in page.text and 'name="confirm"' in page.text
    authenticator = _authenticator()
    resp = _register(client, token, page, authenticator)
    assert resp.status_code == 200 and 'href="https://admin.atoloans.example"' in resp.text
    from app.core import passwords

    assert passwords.check(PASSWORD, fake_staff.passwords[ANA])
    (stored,) = fake_2fa.passkeys[ANA]
    assert stored["credential_id"] == authenticator.credential_id
    assert authenticator.user_handle == ANA.encode()  # what sign-in will match on
    assert fake_staff.invites[token]["used"]

    # Single use
    assert client.get(f"/staff/invite/{token}").status_code == 410


def test_invite_registration_needs_user_verification(client, fake_db, fake_2fa, fake_staff):
    token = _invite(fake_staff)
    page = client.get(f"/staff/invite/{token}")
    resp = _register(client, token, page, uv=False)
    assert resp.status_code == 400 and ANA not in fake_2fa.passkeys and not fake_staff.invites[token]["used"]
    assert ANA not in fake_staff.passwords


@pytest.mark.parametrize("password,confirm,message", [
    ("short pass", None, "too short"),
    ("x" * 73, None, "too long"),
    (PASSWORD, PASSWORD + "!", "don&#39;t match"),
])
def test_invite_password_rules(client, fake_db, fake_2fa, fake_staff, password, confirm, message):
    token = _invite(fake_staff)
    page = client.get(f"/staff/invite/{token}")
    resp = _register(client, token, page, password=password, confirm=confirm)
    assert resp.status_code == 400 and message in resp.text and 'name="flow"' in resp.text
    assert ANA not in fake_2fa.passkeys and ANA not in fake_staff.passwords and not fake_staff.invites[token]["used"]


@pytest.mark.parametrize("state", ["used", "expired", "inactive", "unknown", "bad"])
def test_dead_invites(client, fake_db, fake_staff, state):
    token = _invite(fake_staff, active=(state != "inactive"))
    if state in ("used", "expired"):
        fake_staff.invites[token][state] = True
    if state == "unknown":
        token = "nope" + "z" * 40
    if state == "bad":
        token = "short"
    assert client.get(f"/staff/invite/{token}").status_code == 410
    assert client.post(f"/staff/invite/{token}", data={"flow": "x", "lang": "en"}, headers=POST).status_code == 410


def test_an_invite_flow_is_bound_to_its_invite(client, fake_db, fake_2fa, fake_staff):
    token = _invite(fake_staff)
    page = client.get(f"/staff/invite/{token}")
    fake_staff.add("STF-000002")
    other = "inv1" + "y" * 40
    fake_staff.invites[other] = {"staff_id": "STF-000002", "used": False, "expired": False}
    resp = _register(client, other, page)
    assert resp.status_code == 400 and not fake_2fa.passkeys.get("STF-000002") and not fake_2fa.passkeys.get(ANA)
    assert not fake_staff.passwords


# --- The staff routes for dealer-hub ---

def _auth(scope, client_id="dealer-hub"):
    return {"Authorization": f"Bearer {service_token(client_id, [scope], 'atoloans-auth')}"}


@pytest.fixture
def svc(monkeypatch):
    service_auth._requirement.cache_clear()
    monkeypatch.setattr(service_auth, "verifier", lambda: verifier("atoloans-auth"))


def test_list_staff(client, svc, fake_db, fake_2fa, fake_staff):
    _enrolled(fake_staff, fake_2fa)
    resp = client.get("/internal/staff", headers=_auth("staff:read"))
    assert resp.status_code == 200
    (member,) = resp.json()
    assert member["staff_id"] == ANA and member["passkeys"] == 1 and member["active"] is True


@pytest.mark.parametrize("method,path,body", [
    ("GET", "/internal/staff", None),
    ("POST", "/internal/staff", {"email": "b@atoloans.example", "name": "B", "actor": ANA}),
    ("PATCH", f"/internal/staff/{ANA}", {"active": False, "actor": "STF-000002"}),
    ("POST", f"/internal/staff/{ANA}/reset", {"actor": "STF-000002"}),
])
def test_staff_routes_need_their_scope_and_dealer_hub(client, svc, fake_db, fake_staff, method, path, body):
    fake_staff.add(ANA)
    wrong_scope = "staff:read" if method != "GET" else "staff:manage"
    assert client.request(method, path, json=body, headers=_auth("passkeys:read")).status_code == 403
    assert client.request(method, path, json=body, headers=_auth(wrong_scope)).status_code == 403
    assert client.request(method, path, json=body, headers=_auth("staff:manage" if method != "GET" else "staff:read",
                                                                 client_id="bank-finder")).status_code == 403
    assert client.request(method, path, json=body).status_code == 401
    # Never through the public ingress
    good = _auth("staff:manage" if method != "GET" else "staff:read")
    assert client.request(method, path, json=body, headers={**good, "X-Forwarded-For": "203.0.113.9"}).status_code == 404


def test_add_staff_emails_an_invite(client, svc, fake_db, fake_staff, invites_sent):
    fake_staff.add(ANA)
    resp = client.post("/internal/staff", json={"email": " Ben@Atoloans.example ", "name": "Ben", "actor": ANA},
                       headers=_auth("staff:manage"))
    assert resp.status_code == 201
    assert resp.json()["email"] == "ben@atoloans.example" and resp.json()["staff_id"] == "STF-000002"
    ((to, link, hours),) = invites_sent
    assert to == "ben@atoloans.example" and link.startswith(f"{ORIGIN}/staff/invite/") and hours == 72
    token = link.rsplit("/", 1)[1]
    assert fake_staff.invites[token]["staff_id"] == "STF-000002"

    # The same email again, in any case
    again = client.post("/internal/staff", json={"email": "BEN@atoloans.example", "name": "Ben", "actor": ANA},
                        headers=_auth("staff:manage"))
    assert again.status_code == 409


@pytest.mark.parametrize("body", [{"email": "not-an-email", "name": "X", "actor": ANA},
                                  {"email": "x@atoloans.example", "name": "X", "actor": "USR-000001"}])
def test_add_staff_validates(client, svc, fake_db, fake_staff, invites_sent, body):
    fake_staff.add(ANA)
    assert client.post("/internal/staff", json=body, headers=_auth("staff:manage")).status_code == 422
    assert invites_sent == []


def test_add_staff_email_failure_is_502_and_keeps_the_member(client, svc, fake_db, fake_staff, monkeypatch):
    fake_staff.add(ANA)

    def boom(*args, **kwargs):
        raise RuntimeError("SES down")

    monkeypatch.setattr(internal_api, "send_staff_invite", boom)
    resp = client.post("/internal/staff", json={"email": "c@atoloans.example", "name": "C", "actor": ANA},
                       headers=_auth("staff:manage"))
    assert resp.status_code == 502 and "STF-000002" in fake_staff.members


def test_deactivate_and_reactivate(client, svc, fake_db, fake_staff, revoked):
    fake_staff.add(ANA)
    fake_staff.add("STF-000002", email="ben@atoloans.example")
    off = client.patch("/internal/staff/STF-000002", json={"active": False, "actor": ANA}, headers=_auth("staff:manage"))
    assert off.status_code == 200 and off.json()["active"] is False and revoked == ["STF-000002"]
    on = client.patch("/internal/staff/STF-000002", json={"active": True, "actor": ANA}, headers=_auth("staff:manage"))
    assert on.status_code == 200 and on.json()["active"] is True and revoked == ["STF-000002"]


def test_cant_deactivate_yourself_or_the_last_active(client, svc, fake_db, fake_staff, revoked):
    fake_staff.add(ANA)
    fake_staff.add("STF-000002", email="ben@atoloans.example", active=False)
    assert client.patch(f"/internal/staff/{ANA}", json={"active": False, "actor": ANA},
                        headers=_auth("staff:manage")).status_code == 409
    # Ben (inactive) can't be the actor here in practice, but the rule holds whoever asks
    assert client.patch(f"/internal/staff/{ANA}", json={"active": False, "actor": "STF-000002"},
                        headers=_auth("staff:manage")).status_code == 409
    assert fake_staff.members[ANA]["active"] and revoked == []
    assert client.patch("/internal/staff/STF-000009", json={"active": False, "actor": ANA},
                        headers=_auth("staff:manage")).status_code == 404


def test_reset_clears_password_and_passkeys_ends_sessions_and_reinvites(client, svc, fake_db, fake_2fa, fake_staff, revoked,
                                                                         invites_sent):
    fake_staff.add("STF-000002", email="ben@atoloans.example")
    _enrolled(fake_staff, fake_2fa)
    resp = client.post(f"/internal/staff/{ANA}/reset", json={"actor": "STF-000002"}, headers=_auth("staff:manage"))
    assert resp.status_code == 204
    assert ANA not in fake_2fa.passkeys and ANA not in fake_staff.passwords and revoked == [ANA]
    ((to, link, _),) = invites_sent
    assert to == "ana@atoloans.example" and fake_staff.invites[link.rsplit("/", 1)[1]]["staff_id"] == ANA


def test_cant_reset_yourself(client, svc, fake_db, fake_2fa, fake_staff, revoked, invites_sent):
    _enrolled(fake_staff, fake_2fa)
    resp = client.post(f"/internal/staff/{ANA}/reset", json={"actor": ANA}, headers=_auth("staff:manage"))
    assert resp.status_code == 409 and fake_2fa.passkeys[ANA] and fake_staff.passwords[ANA] and revoked == [] and invites_sent == []
    assert client.post("/internal/staff/STF-000009/reset", json={"actor": ANA},
                       headers=_auth("staff:manage")).status_code == 404


# --- The bootstrap script ---

def test_create_staff_script_reads_a_csv(tmp_path):
    from scripts import create_staff

    path = tmp_path / "admins.csv"
    path.write_text("email,name\nAna@Atoloans.example,Ana Ruiz\nben@atoloans.example,\n")
    args = create_staff.argparse.Namespace(csv=str(path), email=None, name=None)
    assert create_staff.read_people(args) == [("ana@atoloans.example", "Ana Ruiz"), ("ben@atoloans.example", "ben")]
    path.write_text("email,name\nnot-an-email,X\n")
    with pytest.raises(SystemExit):
        create_staff.read_people(args)


def test_create_staff_script_skips_existing(fake_db, fake_staff, monkeypatch, capsys):
    from scripts import create_staff

    fake_staff.add(ANA, email="ana@atoloans.example")
    import app.db

    monkeypatch.setattr(app.db, "get_engine", lambda: __import__("app.api.staff", fromlist=["get_engine"]).get_engine())
    create_staff.main(["--email", "ana@atoloans.example", "--name", "Ana"])
    create_staff.main(["--email", "ben@atoloans.example", "--name", "Ben"])
    out = capsys.readouterr().out
    assert "ana@atoloans.example: already a staff member, skipped" in out
    assert re.search(r"ben@atoloans.example: STF-000002  invite: http://testserver/staff/invite/\S+", out)
