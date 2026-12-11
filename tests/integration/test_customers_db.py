"""
The customer sign-in service against the real atoloan database (schema from
atoloan-backend's migrations). Skipped when local Postgres isn't reachable.
"""
import asyncio
import uuid

import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine
from sqlalchemy.pool import NullPool

from app.db import get_database_url
from app.services import customers


def _db_available() -> bool:
    async def probe():
        engine = create_async_engine(get_database_url(), poolclass=NullPool)
        try:
            async with engine.connect() as conn:
                return bool(await conn.scalar(text("SELECT to_regclass('public.customer_login_codes') IS NOT NULL")))
        except Exception:
            return False
        finally:
            await engine.dispose()

    return asyncio.run(probe())


pytestmark = pytest.mark.skipif(not _db_available(), reason="local Postgres with atoloan-backend's schema not reachable")


@pytest.fixture
async def conn():
    engine = create_async_engine(get_database_url(), poolclass=NullPool)
    async with engine.connect() as connection:
        transaction = await connection.begin()
        yield connection
        await transaction.rollback()  # nothing a test writes survives it
    await engine.dispose()


@pytest.fixture
def email():
    return f"auth-it-{uuid.uuid4().hex[:10]}@example.com"


async def test_code_round_trip_signs_in_and_creates_the_account(conn, email):
    code = await customers.issue_code(conn, email.upper())
    assert code is not None and len(code) == 6
    assert await customers.verify_code(conn, email, code) == "ok"
    assert await customers.verify_code(conn, email, code) == "expired"  # consumed
    account_id = await customers.sign_in(conn, email)
    assert await customers.active_customer(conn, str(account_id)) == {"id": account_id, "email": email}
    assert await customers.sign_in(conn, email) == account_id  # same account next time


async def test_wrong_codes_burn_the_code_then_lock(conn, email):
    await customers.issue_code(conn, email)
    for _ in range(customers.MAX_ATTEMPTS):
        assert await customers.verify_code(conn, email, "000000") == "wrong"
    assert await customers.verify_code(conn, email, "000000") == "expired"  # 5 misses burn the code
    await customers.issue_code(conn, email)  # a new code doesn't buy fresh guesses
    for _ in range(customers.MAX_FAILURES_PER_DAY - customers.MAX_ATTEMPTS):
        assert await customers.verify_code(conn, email, "000000") == "wrong"
    assert await customers.verify_code(conn, email, "000000") == "locked"  # 10 misses in 24h


async def test_send_cap(conn, email):
    for _ in range(customers.MAX_SENDS_PER_HOUR):
        await customers.issue_code(conn, email)
    with pytest.raises(customers.CodeRateLimited):
        await customers.issue_code(conn, email)


async def test_disabled_account_gets_no_code_and_no_session(conn, email):
    account_id = await customers.sign_in(conn, email)
    await conn.execute(text("UPDATE users SET status = 'disabled' WHERE id = :i"), {"i": account_id})
    assert await customers.issue_code(conn, email) is None
    assert await customers.active_customer(conn, str(account_id)) is None


async def test_first_sign_in_wipes_details_someone_else_typed(conn, email):
    await conn.execute(text("INSERT INTO users (email, first_name, last_name, address) VALUES (:e, 'Typed', 'ByDealer', '1 Main St')"),
                       {"e": email})
    account_id = await customers.sign_in(conn, email)
    row = (await conn.execute(text("SELECT first_name, last_name, address FROM users WHERE id = :i"), {"i": account_id})).one()
    assert tuple(row) == ("", "", None)


@pytest.mark.parametrize("account_id", ["", "abc", "1 OR 1=1", "-1", "999999999999"])
async def test_active_customer_with_odd_subjects(conn, account_id):
    assert await customers.active_customer(conn, account_id) is None
