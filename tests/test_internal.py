"""
/internal/users/{id}/revoke-sessions: dealer-hub ends a dealer user's Hydra sessions.
Hydra faked; the Hydra client itself checked against a fake admin API.
"""
import asyncio

import httpx
import pytest
from fastapi.testclient import TestClient

from app.core import service_auth
from app.integrations import hydra
from app.main import app
from tests.tokens import service_token, verifier

URL = "/internal/users/USR-000007/revoke-sessions"
TOKEN = service_token("dealer-hub", ["sessions:revoke"], "atoloans-auth")
AUTH = {"Authorization": f"Bearer {TOKEN}"}


@pytest.fixture
def client():
    return TestClient(app)


@pytest.fixture
def revoked(monkeypatch):
    service_auth._requirement.cache_clear()
    monkeypatch.setattr(service_auth, "verifier", lambda: verifier("atoloans-auth"))
    calls = []

    async def revoke_subject_sessions(subject):
        calls.append(subject)

    monkeypatch.setattr(hydra, "revoke_subject_sessions", revoke_subject_sessions)
    return calls


def test_ends_the_dealers_sessions(client, revoked, caplog):
    caplog.set_level("INFO")
    response = client.post(URL, headers=AUTH)
    assert response.status_code == 204
    assert revoked == ["USR-000007"]
    assert "service call from dealer-hub" in caplog.text
    assert TOKEN not in caplog.text


# bytes: a non-ASCII header as it arrives on the wire (latin-1), a mismatch, not a crash
@pytest.mark.parametrize("value", ["", "Bearer", "Bearer wrong", "Bearer " + TOKEN + "x", "Bearer ünïcode".encode("latin-1")])
def test_refuses_anything_but_a_valid_token(client, revoked, value):
    assert client.post(URL, headers={"Authorization": value}).status_code == 401
    assert client.post(URL).status_code == 401
    assert revoked == []


@pytest.mark.parametrize("token", [
    service_token("bank-finder", ["sessions:revoke"], "atoloans-auth"),     # another service
    service_token("dealer-hub", ["softpull:run"], "atoloans-auth"),         # another scope
    service_token("dealer-hub", ["sessions:revoke"], "atoloans-auth", sub="USR-000007", typ="dealer"),  # a person's token
])
def test_refuses_the_wrong_caller(client, revoked, token):
    assert client.post(URL, headers={"Authorization": f"Bearer {token}"}).status_code == 403
    assert revoked == []


def test_refuses_a_token_for_another_audience(client, revoked):
    token = service_token("dealer-hub", ["sessions:revoke"], "atoloans-api")
    assert client.post(URL, headers={"Authorization": f"Bearer {token}"}).status_code == 401
    assert revoked == []


@pytest.mark.parametrize("header", ["X-Forwarded-For", "X-Real-IP", "X-Forwarded-Host"])
def test_not_found_through_the_public_ingress(client, revoked, header):
    # Even with the right token: /internal is for the cluster only
    response = client.post(URL, headers={**AUTH, header: "203.0.113.9"})
    assert response.status_code == 404
    assert revoked == []


@pytest.mark.parametrize("user_id", ["7", "USR-1", "usr-000007", "USR-000007x", "DLR-000007"])
def test_only_dealer_user_ids(client, revoked, user_id):
    # Customers' subjects are account numbers: this route can never end a customer's sessions
    response = client.post(f"/internal/users/{user_id}/revoke-sessions", headers=AUTH)
    assert response.status_code == 422
    assert revoked == []


def test_hydra_down_is_a_503(client, revoked, monkeypatch):
    async def down(subject):
        raise hydra.HydraUnavailable("x")

    monkeypatch.setattr(hydra, "revoke_subject_sessions", down)
    assert client.post(URL, headers=AUTH).status_code == 503


def test_browser_posts_elsewhere_still_need_this_sites_origin(client):
    assert client.post("/login/email", data={}).status_code == 403


# ── the Hydra admin calls ─────────────────────────────────────────────────────

def _fake_admin(monkeypatch, status_by_path):
    seen = []

    def handler(request: httpx.Request):
        seen.append((request.method, request.url.path, dict(request.url.params)))
        return httpx.Response(status_by_path.get(request.url.path, 204))

    real = httpx.AsyncClient
    monkeypatch.setattr(hydra.httpx, "AsyncClient", lambda **kw: real(transport=httpx.MockTransport(handler), **kw))
    return seen


def test_revokes_consent_then_login_sessions(monkeypatch):
    seen = _fake_admin(monkeypatch, {})
    asyncio.run(hydra.revoke_subject_sessions("DLR-000007"))
    assert seen == [
        ("DELETE", "/admin/oauth2/auth/sessions/consent", {"subject": "DLR-000007", "all": "true"}),
        ("DELETE", "/admin/oauth2/auth/sessions/login", {"subject": "DLR-000007"}),
    ]


def test_nothing_to_revoke_is_fine(monkeypatch):
    _fake_admin(monkeypatch, {"/admin/oauth2/auth/sessions/login": 404})
    asyncio.run(hydra.revoke_subject_sessions("DLR-000007"))


def test_a_hydra_error_is_unavailable(monkeypatch):
    _fake_admin(monkeypatch, {"/admin/oauth2/auth/sessions/consent": 500})
    with pytest.raises(hydra.HydraUnavailable):
        asyncio.run(hydra.revoke_subject_sessions("DLR-000007"))


# --- Passkey status and reset (auth plan step 5b) ---

def _token(scope, client_id="dealer-hub"):
    return {"Authorization": f"Bearer {service_token(client_id, [scope], 'atoloans-auth')}"}


@pytest.fixture
def internal(monkeypatch, fake_db, fake_2fa):
    service_auth._requirement.cache_clear()
    monkeypatch.setattr(service_auth, "verifier", lambda: verifier("atoloans-auth"))
    calls = []

    async def revoke_subject_sessions(subject):
        calls.append(subject)

    monkeypatch.setattr(hydra, "revoke_subject_sessions", revoke_subject_sessions)
    return calls


def test_passkey_status(client, internal, fake_2fa):
    from datetime import datetime, timezone

    deadline = datetime(2027, 1, 5, tzinfo=timezone.utc)
    fake_2fa.passkeys["USR-000001"] = [{"id": 1, "credential_id": b"a", "public_key": b"k", "sign_count": 0, "transports": None}] * 2
    fake_2fa.deadlines["USR-000002"] = deadline
    resp = client.post("/internal/passkeys/status", json={"user_ids": ["USR-000001", "USR-000002", "USR-000003"]},
                       headers=_token("passkeys:read"))
    assert resp.status_code == 200
    assert resp.json() == {
        "USR-000001": {"passkeys": 2, "enroll_deadline": None},
        "USR-000002": {"passkeys": 0, "enroll_deadline": "2027-01-05T00:00:00Z"},
        "USR-000003": {"passkeys": 0, "enroll_deadline": None},
    }


def test_passkey_status_limits(client, internal):
    assert client.post("/internal/passkeys/status", json={"user_ids": ["DLR-000001"]}, headers=_token("passkeys:read")).status_code == 422
    ids = [f"USR-{i:06d}" for i in range(201)]
    assert client.post("/internal/passkeys/status", json={"user_ids": ids}, headers=_token("passkeys:read")).status_code == 422


def test_passkey_reset(client, internal, fake_2fa):
    fake_2fa.passkeys["USR-000001"] = [{"id": 1, "credential_id": b"a", "public_key": b"k", "sign_count": 0, "transports": None}]
    resp = client.delete("/internal/users/USR-000001/passkeys", headers=_token("passkeys:reset"))
    assert resp.status_code == 204
    assert "USR-000001" not in fake_2fa.passkeys and "USR-000001" in fake_2fa.deadlines  # a fresh setup window
    assert internal == ["USR-000001"]  # and their sessions end


@pytest.mark.parametrize("method,path,needs", [
    ("post", "/internal/passkeys/status", "passkeys:read"),
    ("delete", "/internal/users/USR-000001/passkeys", "passkeys:reset"),
    ("post", "/internal/users/USR-000001/revoke-sessions", "sessions:revoke"),
])
def test_each_route_needs_its_own_scope(client, internal, fake_2fa, method, path, needs):
    kwargs = {"json": {"user_ids": ["USR-000001"]}} if path.endswith("status") else {}
    for scope in ("passkeys:read", "passkeys:reset", "sessions:revoke"):
        status = getattr(client, method)(path, headers=_token(scope), **kwargs).status_code
        assert (status < 400) == (scope == needs), (scope, status)
    assert getattr(client, method)(path, headers=_token(needs, "bank-finder"), **kwargs).status_code == 403
    assert getattr(client, method)(path, headers={**_token(needs), "X-Real-IP": "203.0.113.9"}, **kwargs).status_code == 404
