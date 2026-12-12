"""
The passkey and password-reset SQL against real Postgres, on the tables atoloan-backend's
migrations create (built here in a throwaway schema, dropped afterwards). Skipped when
local Postgres isn't reachable.
"""
import asyncio
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine
from sqlalchemy.pool import NullPool

from app.db import get_database_url
from app.services import password_resets, second_factor

SCHEMA = """
CREATE TABLE auth_passkeys (
    id BIGSERIAL PRIMARY KEY, subject TEXT NOT NULL, credential_id BYTEA UNIQUE NOT NULL, public_key BYTEA NOT NULL,
    sign_count BIGINT NOT NULL DEFAULT 0, transports TEXT[], aaguid TEXT, name TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(), last_used_at TIMESTAMPTZ);
CREATE INDEX ON auth_passkeys (subject);
CREATE TABLE auth_second_factor (subject TEXT PRIMARY KEY, enroll_deadline TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE TABLE auth_challenges (
    id UUID PRIMARY KEY, subject TEXT NOT NULL,
    purpose TEXT NOT NULL CHECK (purpose IN ('passkey_register', 'passkey_login', 'enroll_code')),
    challenge BYTEA, code_hash BYTEA, attempts INT NOT NULL DEFAULT 0, login_challenge TEXT,
    expires_at TIMESTAMPTZ NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE INDEX ON auth_challenges (subject, purpose);
CREATE TABLE auth_password_resets (
    token_hash BYTEA PRIMARY KEY, subject TEXT NOT NULL, email TEXT NOT NULL, expires_at TIMESTAMPTZ NOT NULL,
    used_at TIMESTAMPTZ, requested_ip TEXT, created_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE INDEX ON auth_password_resets (email, created_at)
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
    schema = f"auth5b_{uuid.uuid4().hex[:8]}"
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


SUBJECT = "USR-000042"


async def test_deadline_is_set_once_and_status(conn):
    first = await second_factor.enroll_deadline(conn, SUBJECT)
    assert timedelta(days=13, hours=23) < first - datetime.now(timezone.utc) <= timedelta(days=14)
    assert await second_factor.enroll_deadline(conn, SUBJECT) == first
    await second_factor.add_passkey(conn, SUBJECT, credential_id=b"c1", public_key=b"k", sign_count=0,
                                    transports=["internal", "hybrid"], aaguid=None, name=None)
    found = await second_factor.status(conn, [SUBJECT, "USR-000043"])
    assert found[SUBJECT]["passkeys"] == 1 and found[SUBJECT]["enroll_deadline"] == first
    assert found["USR-000043"] == {"passkeys": 0, "enroll_deadline": None}
    (p,) = await second_factor.passkeys_of(conn, SUBJECT)
    assert bytes(p["credential_id"]) == b"c1" and p["transports"] == ["internal", "hybrid"]


async def test_passkey_use_and_reset(conn):
    await second_factor.add_passkey(conn, SUBJECT, credential_id=b"c1", public_key=b"k", sign_count=3,
                                    transports=None, aaguid="00000000-0000-0000-0000-000000000000", name=None)
    assert await second_factor.passkey_for_use(conn, "USR-000043", b"c1") is None  # not theirs
    used = await second_factor.passkey_for_use(conn, SUBJECT, b"c1")
    await second_factor.record_use(conn, used["id"], 4)
    assert (await second_factor.passkey_for_use(conn, SUBJECT, b"c1"))["sign_count"] == 4
    await second_factor.start_flow(conn, SUBJECT, "passkey_login", "lc", b"ch")
    assert await second_factor.remove_passkeys(conn, SUBJECT) == 1
    assert await second_factor.passkeys_of(conn, SUBJECT) == []
    assert await conn.scalar(text("SELECT count(*) FROM auth_challenges")) == 0  # flows in progress end too


async def test_flows_are_bound_to_their_sign_in_and_purpose(conn):
    flow = await second_factor.start_flow(conn, SUBJECT, "passkey_register", "lc-1")
    assert (await second_factor.get_flow(conn, flow, "passkey_register", "lc-1"))["subject"] == SUBJECT
    assert await second_factor.get_flow(conn, flow, "passkey_register", "lc-2") is None
    assert await second_factor.get_flow(conn, flow, "passkey_login", "lc-1") is None
    assert await second_factor.get_flow(conn, "not-a-uuid", "passkey_register", "lc-1") is None
    await second_factor.set_flow_challenge(conn, flow, b"x" * 32)
    assert bytes((await second_factor.get_flow(conn, flow, "passkey_register", "lc-1"))["challenge"]) == b"x" * 32
    # A new one for the same purpose replaces it
    newer = await second_factor.start_flow(conn, SUBJECT, "passkey_register", "lc-3")
    assert await second_factor.get_flow(conn, flow, "passkey_register", "lc-1") is None
    await conn.execute(text("UPDATE auth_challenges SET expires_at = now() - interval '1 second' WHERE id = :i"), {"i": newer})
    assert await second_factor.get_flow(conn, newer, "passkey_register", "lc-3") is None


async def test_setup_codes(conn):
    code = await second_factor.issue_code(conn, SUBJECT, "lc")
    assert await second_factor.check_code(conn, SUBJECT, "other-lc", code) == "expired"  # bound to the sign-in
    assert await second_factor.check_code(conn, SUBJECT, "lc", "000000" if code != "000000" else "111111") == "wrong"
    assert await second_factor.check_code(conn, SUBJECT, "lc", code) == "ok"
    assert await second_factor.check_code(conn, SUBJECT, "lc", code) == "expired"  # used up
    stored = await conn.scalar(text("SELECT code_hash FROM auth_challenges WHERE purpose = 'enroll_code' LIMIT 1"))
    assert code.encode() not in bytes(stored)
    # One every 30 seconds
    with pytest.raises(second_factor.CodeRateLimited):
        await second_factor.issue_code(conn, SUBJECT, "lc")


async def test_codes_burn_after_five_wrong_and_cap_at_five_an_hour(conn):
    code = await second_factor.issue_code(conn, SUBJECT, "lc")
    for _ in range(5):
        assert await second_factor.check_code(conn, SUBJECT, "lc", "999999" if code != "999999" else "111111") == "wrong"
    assert await second_factor.check_code(conn, SUBJECT, "lc", code) == "expired"
    await conn.execute(text("UPDATE auth_challenges SET created_at = now() - interval '1 minute'"))
    for _ in range(4):
        await second_factor.issue_code(conn, SUBJECT, "lc")
        await conn.execute(text("UPDATE auth_challenges SET created_at = created_at - interval '1 minute'"))
    with pytest.raises(second_factor.CodeRateLimited):  # the sixth in the hour
        await second_factor.issue_code(conn, SUBJECT, "lc")


async def test_reset_links(conn):
    token = await password_resets.issue(conn, subject=SUBJECT, email="sam@motors.example", ip="203.0.113.9")
    assert len(token) >= 40
    assert await conn.scalar(text("SELECT count(*) FROM auth_password_resets WHERE token_hash = :t"),
                             {"t": token.encode()}) == 0  # only the hash is stored
    assert await password_resets.live(conn, token) == {"subject": SUBJECT, "email": "sam@motors.example"}
    other = await password_resets.issue(conn, subject=SUBJECT, email="sam@motors.example", ip="203.0.113.9")
    await password_resets.use(conn, token)
    assert await password_resets.live(conn, token) is None
    assert await password_resets.live(conn, other) is None  # every open link of the user is spent
    await password_resets.issue(conn, subject=SUBJECT, email="sam@motors.example", ip="198.51.100.1")
    with pytest.raises(password_resets.ResetRateLimited):  # a fourth for this email this hour
        await password_resets.issue(conn, subject=SUBJECT, email="sam@motors.example", ip="198.51.100.2")


async def test_reset_links_expire_and_cap_per_address(conn):
    token = await password_resets.issue(conn, subject=SUBJECT, email="a@example.com", ip="203.0.113.9")
    await conn.execute(text("UPDATE auth_password_resets SET expires_at = now() - interval '1 second'"))
    assert await password_resets.live(conn, token) is None
    for i in range(9):
        await password_resets.issue(conn, subject=f"USR-1{i:05d}", email=f"u{i}@example.com", ip="203.0.113.9")
    with pytest.raises(password_resets.ResetRateLimited):  # the 11th from one address this hour
        await password_resets.issue(conn, subject="USR-199999", email="z@example.com", ip="203.0.113.9")
