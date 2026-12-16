"""
The staff SQL against real Postgres (auth plan step 5c), on the tables atoloan-backend's
migrations create (built here in a throwaway schema, dropped afterwards). Skipped when
local Postgres isn't reachable.
"""
import asyncio
import uuid
from datetime import timedelta

import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine
from sqlalchemy.pool import NullPool

from app.db import get_database_url
from app.services import second_factor
from app.services import staff as st

SCHEMA = """
CREATE TABLE auth_passkeys (
    id BIGSERIAL PRIMARY KEY, subject TEXT NOT NULL, credential_id BYTEA UNIQUE NOT NULL, public_key BYTEA NOT NULL,
    sign_count BIGINT NOT NULL DEFAULT 0, transports TEXT[], aaguid TEXT, name TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(), last_used_at TIMESTAMPTZ);
CREATE TABLE auth_challenges (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(), subject TEXT NOT NULL,
    purpose TEXT NOT NULL CHECK (purpose IN ('passkey_register', 'passkey_login', 'enroll_code', 'staff_login', 'staff_register')),
    challenge BYTEA, code_hash BYTEA, attempts INT NOT NULL DEFAULT 0, login_challenge TEXT,
    expires_at TIMESTAMPTZ NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE SEQUENCE auth_staff_id_seq;
CREATE TABLE auth_staff (
    staff_id TEXT PRIMARY KEY, email TEXT NOT NULL, name TEXT NOT NULL, active BOOLEAN NOT NULL DEFAULT true,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(), last_login_at TIMESTAMPTZ, created_by TEXT, password_hash TEXT);
CREATE UNIQUE INDEX auth_staff_email_lower ON auth_staff (lower(email));
CREATE TABLE auth_staff_invites (
    token_hash BYTEA PRIMARY KEY, staff_id TEXT NOT NULL REFERENCES auth_staff (staff_id) ON DELETE CASCADE,
    expires_at TIMESTAMPTZ NOT NULL, used_at TIMESTAMPTZ, created_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE TABLE auth_staff_login_failures (
    id BIGSERIAL PRIMARY KEY, email TEXT NOT NULL, ip TEXT NOT NULL, failed_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE INDEX ix_auth_staff_login_failures_email ON auth_staff_login_failures (email, failed_at)
"""


def _db_available() -> bool:
    async def probe():
        engine = create_async_engine(get_database_url(), poolclass=NullPool)
        try:
            async with engine.connect() as conn:
                await conn.execute(text("SELECT 1"))
                return True
        except Exception:
            return False
        finally:
            await engine.dispose()

    return asyncio.run(probe())


pytestmark = pytest.mark.skipif(not _db_available(), reason="local Postgres not reachable")


@pytest.fixture
async def conn():
    schema = f"auth5c_{uuid.uuid4().hex[:8]}"
    admin = create_async_engine(get_database_url(), poolclass=NullPool)
    async with admin.begin() as c:
        await c.execute(text(f"CREATE SCHEMA {schema}"))
    engine = create_async_engine(get_database_url(), poolclass=NullPool,
                                 connect_args={"server_settings": {"search_path": schema}})
    async with engine.begin() as c:
        for statement in SCHEMA.split(";"):
            await c.execute(text(statement))
    async with engine.connect() as connection:
        yield connection
    await engine.dispose()
    async with admin.begin() as c:
        await c.execute(text(f"DROP SCHEMA {schema} CASCADE"))
    await admin.dispose()


async def test_create_list_and_duplicate_emails(conn):
    ana = await st.create_staff(conn, email=" Ana@Atoloans.example ", name=" Ana ", created_by="script")
    assert ana["staff_id"] == "STF-000001" and ana["email"] == "ana@atoloans.example" and ana["name"] == "Ana"
    ben = await st.create_staff(conn, email="ben@atoloans.example", name="Ben", created_by="STF-000001")
    assert ben["staff_id"] == "STF-000002"
    with pytest.raises(st.StaffExists):
        await st.create_staff(conn, email="ANA@atoloans.example", name="Ana again", created_by=None)
    # The transaction survives the duplicate (it ran in a savepoint)
    await second_factor.add_passkey(conn, "STF-000001", credential_id=b"c1", public_key=b"k", sign_count=0,
                                    transports=None, aaguid=None, name=None)
    listed = await st.list_staff(conn)
    assert [(m["staff_id"], m["passkeys"]) for m in listed] == [("STF-000001", 1), ("STF-000002", 0)]
    assert await conn.scalar(text("SELECT created_by FROM auth_staff WHERE staff_id = 'STF-000002'")) == "STF-000001"


async def test_never_leaves_no_active_staff(conn):
    await st.create_staff(conn, email="a@x.example", name="A", created_by=None)
    await st.create_staff(conn, email="b@x.example", name="B", created_by=None)
    assert (await st.set_active(conn, "STF-000002", False))["active"] is False
    with pytest.raises(st.LastActiveStaff):
        await st.set_active(conn, "STF-000001", False)
    assert await st.active_staff(conn, "STF-000002") is None
    assert (await st.set_active(conn, "STF-000002", True))["active"] is True
    assert await st.set_active(conn, "STF-000099", False) is None


async def test_invites_are_single_use_hashed_and_replaced(conn):
    await st.create_staff(conn, email="a@x.example", name="A", created_by=None)
    first = await st.issue_invite(conn, "STF-000001")
    assert (await st.live_invite(conn, first))["staff_id"] == "STF-000001"
    # Only the hash is stored
    assert await conn.scalar(text("SELECT count(*) FROM auth_staff_invites WHERE token_hash = :t"), {"t": first.encode()}) == 0
    second = await st.issue_invite(conn, "STF-000001")
    assert await st.live_invite(conn, first) is None  # replaced
    assert await st.live_invite(conn, second, lock=True) is not None
    await st.use_invite(conn, second)
    assert await st.live_invite(conn, second) is None
    third = await st.issue_invite(conn, "STF-000001")
    await conn.execute(text("UPDATE auth_staff_invites SET expires_at = now() - interval '1 minute' WHERE token_hash = :h"),
                       {"h": st.token_hash(third)})
    assert await st.live_invite(conn, third) is None
    fourth = await st.issue_invite(conn, "STF-000001")
    await conn.execute(text("UPDATE auth_staff SET active = false"))
    assert await st.live_invite(conn, fourth) is None  # inactive staff can't use an invite


async def test_flows_are_bound_and_used_once(conn):
    login_flow = await st.start_login(conn, "STF-000001", "lc-1", b"x" * 32)
    second = await st.start_login(conn, "STF-000002", "lc-2", b"y" * 32)  # another browser's sign-in isn't disturbed
    assert await st.take_flow(conn, login_flow, "staff_login", "lc-2") is None
    assert (await st.take_flow(conn, login_flow, "staff_login", "lc-1"))["challenge"] == b"x" * 32
    assert await st.take_flow(conn, login_flow, "staff_login", "lc-1") is None
    assert (await st.take_flow(conn, second, "staff_login", "lc-2"))["subject"] == "STF-000002"

    await st.create_staff(conn, email="a@x.example", name="A", created_by=None)
    reg = await st.start_registration(conn, "STF-000001", "tok-a", b"z" * 32)
    assert await st.take_flow(conn, reg, "staff_register", st.invite_binding("tok-b")) is None
    assert (await st.take_flow(conn, reg, "staff_register", st.invite_binding("tok-a")))["subject"] == "STF-000001"
    expired = await st.start_login(conn, "STF-000001", "lc-3", b"w" * 32)
    await conn.execute(text("UPDATE auth_challenges SET expires_at = now() - interval '1 second' WHERE id = :i"), {"i": expired})
    assert await st.take_flow(conn, expired, "staff_login", "lc-3") is None
    assert await st.take_flow(conn, "not-a-uuid", "staff_login", "lc-3") is None


async def test_passkey_lookup_remove_and_login(conn):
    await st.create_staff(conn, email="a@x.example", name="A", created_by=None)
    await second_factor.add_passkey(conn, "STF-000001", credential_id=b"cred", public_key=b"k", sign_count=3,
                                    transports=None, aaguid=None, name=None)
    found = await st.passkey_by_credential(conn, b"cred")
    assert found["subject"] == "STF-000001" and found["sign_count"] == 3
    assert await st.passkey_by_credential(conn, b"other") is None
    await st.record_login(conn, "STF-000001")
    assert (await st.get_staff(conn, "STF-000001"))["last_login_at"] is not None
    assert await st.remove_passkeys(conn, "STF-000001") == 1
    assert await st.passkey_by_credential(conn, b"cred") is None


def test_invite_lifetime_comes_from_settings():
    assert st.invite_ttl() == timedelta(hours=72)


async def test_password_and_sign_in_record(conn):
    await st.create_staff(conn, email="Ana@X.example", name="A", created_by=None)
    assert await st.sign_in_record(conn, " ana@x.EXAMPLE ") == {"staff_id": "STF-000001", "active": True, "password_hash": None}
    await st.set_password(conn, "STF-000001", "$2b$hash")
    assert (await st.sign_in_record(conn, "ana@x.example"))["password_hash"] == "$2b$hash"
    await st.set_password(conn, "STF-000001", None)
    assert (await st.sign_in_record(conn, "ana@x.example"))["password_hash"] is None
    assert await st.sign_in_record(conn, "nobody@x.example") is None


async def test_login_throttle(conn):
    for _ in range(st.MAX_FAILURES - 1):
        await st.record_failed_login(conn, "a@x.example", "198.51.100.7")
    assert not await st.login_throttled(conn, "a@x.example", "198.51.100.7")
    await st.record_failed_login(conn, "a@x.example", "198.51.100.7")
    assert await st.login_throttled(conn, "a@x.example", "198.51.100.7")
    assert not await st.login_throttled(conn, "a@x.example", "192.0.2.1")  # another address
    assert not await st.login_throttled(conn, "b@x.example", "198.51.100.7")  # another email
    # Old failures don't count
    await conn.execute(text("UPDATE auth_staff_login_failures SET failed_at = now() - interval '16 minutes'"))
    assert not await st.login_throttled(conn, "a@x.example", "198.51.100.7")
    # The ceiling per email, across addresses
    for i in range(st.MAX_FAILURES_PER_EMAIL):
        await st.record_failed_login(conn, "a@x.example", f"203.0.113.{i}")
    assert await st.login_throttled(conn, "a@x.example", "192.0.2.1")
    await st.record_failed_login(conn, "a@x.example", "192.0.2.1")
    await st.clear_failed_logins(conn, "a@x.example", "192.0.2.1")
    assert await conn.scalar(text("SELECT count(*) FROM auth_staff_login_failures WHERE ip = '192.0.2.1'")) == 0
