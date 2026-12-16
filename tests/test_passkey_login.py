"""
The dealer passkey step (auth plan step 5b), with Hydra, dealer-hub, SES and the
database faked. The WebAuthn checks are py_webauthn's own: the soft authenticator
produces real signatures, except where a test replaces the check to reach a branch.
"""
import html
import re
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

import app.api.passkey_login as passkey_api
from app.core import webauthn_ceremony
from app.integrations import dealer_hub
from app.main import app
from tests.conftest import ORIGIN
from tests.soft_authenticator import SoftAuthenticator

USER = {"user_id": "USR-000012", "dealer_id": "DLR-000007", "email": "sam@motors.example", "name": "Sam",
        "dealership_name": "Sam Motors", "role": "manager", "is_admin": False, "must_change_password": False}
POST = {"Origin": ORIGIN}


@pytest.fixture
def client():
    return TestClient(app, follow_redirects=False)


@pytest.fixture
def dealer(fake_hydra, monkeypatch):
    fake_hydra.login["client"] = {"client_id": "dealer-web"}
    state = {"user": dict(USER), "login": dict(USER)}

    async def dealer_login(email, password, client_ip):
        return state["login"]

    async def get_user(user_id):
        if isinstance(state["user"], Exception):
            raise state["user"]
        return state["user"] if state["user"] and state["user"]["user_id"] == user_id else None

    monkeypatch.setattr(dealer_hub, "dealer_login", dealer_login)
    monkeypatch.setattr(dealer_hub, "get_user", get_user)
    return state


@pytest.fixture
def sent(monkeypatch):
    out = []
    monkeypatch.setattr(passkey_api, "send_passkey_code", lambda to, code, lang: out.append((to, code, lang)))
    return out


@pytest.fixture
def revoked(monkeypatch):
    from app.integrations import hydra

    calls = []

    async def revoke(subject):
        calls.append(subject)

    monkeypatch.setattr(hydra, "revoke_subject_sessions", revoke)
    return calls


def _password(client):
    return client.post("/login/dealer", data={"login_challenge": "lc", "email": "sam@motors.example",
                                              "password": "correct horse battery", "lang": "en"}, headers=POST)


def _flow(resp) -> str:
    return re.search(r'name="flow" value="([^"]+)"', resp.text).group(1)


def _options(resp) -> str:
    return html.unescape(re.search(r'data-options="([^"]+)"', resp.text).group(1))


def _post(client, path, flow, **data):
    return client.post(path, data={"login_challenge": "lc", "flow": flow, "lang": "en", **data}, headers=POST)


def _accepted(fake_hydra):
    (_, accepted), = fake_hydra.called("accept_login")
    return accepted


def _authenticator():
    return SoftAuthenticator(rp_id="testserver", origin=ORIGIN)


def _enroll(client, fake_2fa, sent):
    """Password, then setup, the emailed code, and the registration options."""
    flow = _flow(_password(client))
    assert _post(client, "/login/passkey/setup", flow).status_code == 200
    resp = _post(client, "/login/passkey/code", flow, code=sent[-1][1], email=USER["email"])
    assert resp.status_code == 200 and 'action="/login/passkey/register"' in resp.text
    return flow, resp


# --- A dealer with a passkey ---

def test_full_round_trip_with_real_webauthn(client, fake_hydra, dealer, fake_db, fake_2fa, sent, revoked):
    authenticator = _authenticator()
    flow, resp = _enroll(client, fake_2fa, sent)
    options = _options(resp)
    assert '"name": "sam@motors.example"' in options and '"residentKey": "preferred"' in options

    resp = _post(client, "/login/passkey/register", flow, credential=authenticator.create(options))
    assert resp.status_code == 303 and resp.headers["location"] == "http://hydra/after-login"
    assert _accepted(fake_hydra)["amr"] == ["pwd", "hwk"]
    assert revoked == ["USR-000012"]  # sessions from before the passkey end
    (stored,) = fake_2fa.passkeys["USR-000012"]
    assert stored["credential_id"] == authenticator.credential_id and stored["transports"] == ["internal"]
    assert not fake_2fa.flows

    # Next sign-in: the password, then the passkey
    fake_hydra.calls.clear()
    resp = _password(client)
    assert 'action="/login/passkey/verify"' in resp.text
    resp = _post(client, "/login/passkey/verify", _flow(resp), credential=authenticator.get(_options(resp)))
    assert resp.status_code == 303 and _accepted(fake_hydra)["amr"] == ["pwd", "hwk"]
    assert fake_2fa.uses == [(stored["id"], 1)]


def test_a_passkey_answer_for_another_origin_fails(client, fake_hydra, dealer, fake_db, fake_2fa, sent, revoked):
    authenticator = _authenticator()
    flow, resp = _enroll(client, fake_2fa, sent)
    _post(client, "/login/passkey/register", flow, credential=authenticator.create(_options(resp)))
    fake_hydra.calls.clear()
    resp = _password(client)
    first_flow = _flow(resp)
    resp = _post(client, "/login/passkey/verify", first_flow,
                 credential=authenticator.get(_options(resp), origin="https://phish.example"))
    assert resp.status_code == 400 and "didn&#39;t work" in resp.text
    assert not fake_hydra.called("accept_login")
    # A fresh challenge for the next try, same flow
    assert _flow(resp) == first_flow and 'action="/login/passkey/verify"' in resp.text


def test_sign_count_regression_is_refused():
    # A cloned authenticator: its counter is behind the one we stored
    authenticator = _authenticator()
    challenge = webauthn_ceremony.new_challenge()
    from app.core.config import get_settings

    get_settings().public_url = ORIGIN
    new = webauthn_ceremony.verify_registration(
        authenticator.create(webauthn_ceremony.registration_options(challenge=challenge, subject="USR-000012",
                                                                    email="a@b.example", name=None, existing=[])),
        challenge=challenge, origin=ORIGIN)
    challenge = webauthn_ceremony.new_challenge()
    answer = authenticator.get(webauthn_ceremony.authentication_options(challenge=challenge, passkeys=[]), count_step=3)
    with pytest.raises(webauthn_ceremony.CeremonyFailed):
        webauthn_ceremony.verify_authentication(answer, challenge=challenge, public_key=new.public_key, sign_count=10,
                                                origin=ORIGIN)


def test_someone_elses_passkey_fails(client, fake_hydra, dealer, fake_db, fake_2fa):
    fake_2fa.passkeys["USR-000012"] = [{"id": 1, "credential_id": b"mine", "public_key": b"k", "sign_count": 0, "transports": None}]
    fake_2fa.passkeys["USR-000099"] = [{"id": 2, "credential_id": b"theirs", "public_key": b"k", "sign_count": 0, "transports": None}]
    resp = _password(client)
    other = SoftAuthenticator("testserver", ORIGIN)
    other.credential_id = b"theirs"
    resp = _post(client, "/login/passkey/verify", _flow(resp), credential=other.get(_options(resp)))
    assert resp.status_code == 400 and not fake_hydra.called("accept_login")


@pytest.mark.parametrize("credential", ["", "not json", '{"rawId": 5}', '{"id": "x"}'])
def test_malformed_answers_fail_cleanly(client, fake_hydra, dealer, fake_db, fake_2fa, credential):
    fake_2fa.passkeys["USR-000012"] = [{"id": 1, "credential_id": b"mine", "public_key": b"k", "sign_count": 0, "transports": None}]
    resp = _password(client)
    assert _post(client, "/login/passkey/verify", _flow(resp), credential=credential).status_code == 400


def test_a_flow_only_works_for_its_own_sign_in(client, fake_hydra, dealer, fake_db, fake_2fa):
    fake_2fa.passkeys["USR-000012"] = [{"id": 1, "credential_id": b"mine", "public_key": b"k", "sign_count": 0, "transports": None}]
    flow = _flow(_password(client))
    other = client.post("/login/passkey/verify", data={"login_challenge": "another", "flow": flow, "lang": "en", "credential": "{}"},
                        headers=POST)
    assert other.status_code == 410 and 'action="/login/dealer"' in other.text  # start over
    assert _post(client, "/login/passkey/verify", "not-a-flow", credential="{}").status_code == 410
    # A register flow can't be used to verify, nor the reverse
    assert _post(client, "/login/passkey/later", flow).status_code == 410


def test_an_expired_flow_starts_over(client, fake_hydra, dealer, fake_db, fake_2fa):
    fake_2fa.passkeys["USR-000012"] = [{"id": 1, "credential_id": b"mine", "public_key": b"k", "sign_count": 0, "transports": None}]
    flow = _flow(_password(client))
    fake_2fa.flows[flow]["expired"] = True
    resp = _post(client, "/login/passkey/verify", flow, credential="{}")
    assert resp.status_code == 410 and "took too long" in resp.text


def test_a_customer_sign_in_cant_use_the_passkey_routes(client, fake_hydra, fake_db, fake_2fa):
    # fake_hydra's login request is for customer-web
    assert _post(client, "/login/passkey/verify", "x", credential="{}").status_code == 400
    assert _post(client, "/login/passkey/later", "x").status_code == 400


# --- No passkey yet: later, or set one up ---

def test_setup_page_offers_later_within_the_period(client, fake_hydra, dealer, fake_db, fake_2fa):
    resp = _password(client)
    assert "Later (14 days left)" in resp.text and 'action="/login/passkey/later"' in resp.text


def test_later_signs_in_without_a_passkey_until_the_deadline(client, fake_hydra, dealer, fake_db, fake_2fa):
    flow = _flow(_password(client))
    fake_2fa.deadlines["USR-000012"] = datetime.now(timezone.utc) + timedelta(hours=3)
    resp = _post(client, "/login/passkey/later", flow)
    assert resp.status_code == 303
    accepted = _accepted(fake_hydra)
    assert accepted["amr"] == ["pwd"] and accepted["remember"] is True and accepted["remember_for"] <= 3 * 3600
    assert flow not in fake_2fa.flows


def test_later_close_to_the_deadline_isnt_remembered(client, fake_hydra, dealer, fake_db, fake_2fa):
    flow = _flow(_password(client))
    fake_2fa.deadlines["USR-000012"] = datetime.now(timezone.utc) + timedelta(seconds=30)
    _post(client, "/login/passkey/later", flow)
    assert _accepted(fake_hydra)["remember"] is False


def test_past_the_deadline_there_is_no_later(client, fake_hydra, dealer, fake_db, fake_2fa):
    fake_2fa.deadlines["USR-000012"] = datetime.now(timezone.utc) - timedelta(days=1)
    resp = _password(client)
    assert 'action="/login/passkey/later"' not in resp.text and "setup period is over" in resp.text
    resp = _post(client, "/login/passkey/later", _flow(resp))  # posted anyway
    assert resp.status_code == 403 and not fake_hydra.called("accept_login")


def test_setup_emails_a_code_to_the_dealer(client, fake_hydra, dealer, fake_db, fake_2fa, sent):
    flow = _flow(_password(client))
    resp = _post(client, "/login/passkey/setup", flow)
    assert resp.status_code == 200 and "sam@motors.example" in resp.text
    assert sent == [("sam@motors.example", fake_2fa.CODE, "en")]


def test_setup_codes_are_rate_limited(client, fake_hydra, dealer, fake_db, fake_2fa, sent):
    flow = _flow(_password(client))
    fake_2fa.code_limited = True
    resp = _post(client, "/login/passkey/setup", flow)
    assert resp.status_code == 429 and sent == []


def test_setup_when_dealer_hub_is_down_or_the_user_was_deactivated(client, fake_hydra, dealer, fake_db, fake_2fa, sent):
    flow = _flow(_password(client))
    dealer["user"] = dealer_hub.DealerHubUnavailable()
    assert _post(client, "/login/passkey/setup", flow).status_code == 503
    dealer["user"] = None
    assert _post(client, "/login/passkey/setup", flow).status_code == 410
    assert sent == []


def test_wrong_code_then_too_many(client, fake_hydra, dealer, fake_db, fake_2fa, sent):
    flow = _flow(_password(client))
    _post(client, "/login/passkey/setup", flow)
    for _ in range(5):
        resp = _post(client, "/login/passkey/code", flow, code="000000", email=USER["email"])
        assert resp.status_code == 400 and "isn&#39;t right" in resp.text
    # The right code is no use after 5 wrong ones: send a new one
    resp = _post(client, "/login/passkey/code", flow, code=fake_2fa.CODE, email=USER["email"])
    assert resp.status_code == 410 and 'action="/login/passkey/setup"' in resp.text
    assert fake_2fa.flows[flow]["challenge"] is None


def test_malformed_code_isnt_counted(client, fake_hydra, dealer, fake_db, fake_2fa, sent):
    flow = _flow(_password(client))
    _post(client, "/login/passkey/setup", flow)
    assert _post(client, "/login/passkey/code", flow, code="12ab", email=USER["email"]).status_code == 400
    assert fake_2fa.codes[-1]["attempts"] == 0


def test_register_needs_the_emailed_code_first(client, fake_hydra, dealer, fake_db, fake_2fa, sent):
    flow = _flow(_password(client))
    resp = _post(client, "/login/passkey/register", flow, credential=_authenticator().create(
        '{"challenge": "AAAA", "user": {"id": "AA"}}'))
    assert resp.status_code == 410 and not fake_2fa.passkeys


def test_a_failed_registration_can_be_tried_again(client, fake_hydra, dealer, fake_db, fake_2fa, sent, revoked):
    flow, resp = _enroll(client, fake_2fa, sent)
    old_challenge = fake_2fa.flows[flow]["challenge"]
    resp = _post(client, "/login/passkey/register", flow, credential=_authenticator().create(
        '{"challenge": "d3JvbmctY2hhbGxlbmdl", "user": {"id": "AA"}}'))
    assert resp.status_code == 400 and 'action="/login/passkey/register"' in resp.text
    assert fake_2fa.flows[flow]["challenge"] != old_challenge and not fake_2fa.passkeys
    assert "Later (14 days left)" in resp.text  # still within the period


def test_a_passkey_registered_twice_is_refused(client, fake_hydra, dealer, fake_db, fake_2fa, sent, revoked):
    authenticator = _authenticator()
    fake_2fa.passkeys["USR-000077"] = [{"id": 9, "credential_id": authenticator.credential_id, "public_key": b"k",
                                        "sign_count": 0, "transports": None}]
    flow, resp = _enroll(client, fake_2fa, sent)
    resp = _post(client, "/login/passkey/register", flow, credential=authenticator.create(_options(resp)))
    assert resp.status_code == 400 and "already set up" in resp.text
    assert not fake_hydra.called("accept_login")


def test_hydra_down_after_registering(client, fake_hydra, dealer, fake_db, fake_2fa, sent, monkeypatch):
    from app.integrations import hydra

    async def down(subject):
        raise hydra.HydraUnavailable("x")

    monkeypatch.setattr(hydra, "revoke_subject_sessions", down)
    flow, resp = _enroll(client, fake_2fa, sent)
    resp = _post(client, "/login/passkey/register", flow, credential=_authenticator().create(_options(resp)))
    # Kept: the passkey works at the next sign-in; this one isn't accepted with old sessions alive
    assert resp.status_code == 503 and fake_2fa.passkeys["USR-000012"]
    assert not fake_hydra.called("accept_login")


def test_pages_have_no_inline_script(client, fake_hydra, dealer, fake_db, fake_2fa, sent):
    _, resp = _enroll(client, fake_2fa, sent)
    assert '<script src="/static/passkey.js" defer></script>' in resp.text
    assert re.search(r"<script(?![^>]*\bsrc=)", resp.text) is None
    js = client.get("/static/passkey.js")
    assert js.status_code == 200 and "navigator.credentials" in js.text
