"""
Dealer second factor (auth plan step 5b): passkeys, their setup deadline, and the
server-side state of a sign-in between the password and the passkey.

Tables (schema owned by atoloan-backend's migrations):
  auth_passkeys        one row per registered passkey (WebAuthn credential) of a subject
  auth_second_factor   when a subject without a passkey must have set one up
  auth_challenges      a sign-in in progress, bound to Hydra's login_challenge:
                         passkey_login     password passed, passkey assertion pending
                         passkey_register  password passed, no passkey yet; once the emailed
                                           code is checked it holds the registration challenge
                         enroll_code       the emailed code that proves the email before setup

The browser only carries the flow id: who passed the password is read from here.
"""
import hashlib
import hmac
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from typing import Literal

from sqlalchemy import bindparam, text
from sqlalchemy.dialects.postgresql import ARRAY, TEXT
from sqlalchemy.ext.asyncio import AsyncConnection

from app.core.config import get_settings
from app.services import customers

# The password proves who it is for this long; the WebAuthn challenge within it, 5 minutes
FLOW_MAX_AGE = timedelta(minutes=15)
CHALLENGE_TTL = timedelta(minutes=5)
CODE_TTL = timedelta(minutes=10)
CODE_MAX_ATTEMPTS = 5
CODE_MAX_SENDS_PER_HOUR = 5
CODE_MIN_INTERVAL = timedelta(seconds=30)

Purpose = Literal["passkey_login", "passkey_register", "enroll_code"]


class CodeRateLimited(Exception):
    pass


def _now() -> datetime:
    return datetime.now(timezone.utc)


def grace() -> timedelta:
    return timedelta(days=get_settings().dealer_passkey_grace_days)


def _code_hash(subject: str, code: str) -> bytes:
    # Same key as customer codes, separated by purpose: a leaked table can't be brute-forced offline
    return hmac.new(customers._key(), f"passkey-enroll:{subject}:{code}".encode(), hashlib.sha256).digest()


# --- Passkeys ---

async def passkeys_of(conn: AsyncConnection, subject: str) -> list[dict]:
    rows = await conn.execute(
        text("SELECT credential_id, public_key, sign_count, transports FROM auth_passkeys WHERE subject = :s ORDER BY id"),
        {"s": subject},
    )
    return [dict(r) for r in rows.mappings()]


async def passkey_for_use(conn: AsyncConnection, subject: str, credential_id: bytes) -> dict | None:
    """This subject's passkey with this credential id, locked for the sign-count update."""
    row = (await conn.execute(
        text("SELECT id, public_key, sign_count FROM auth_passkeys WHERE subject = :s AND credential_id = :c FOR UPDATE"),
        {"s": subject, "c": credential_id},
    )).mappings().first()
    return dict(row) if row else None


async def record_use(conn: AsyncConnection, passkey_id: int, sign_count: int) -> None:
    await conn.execute(
        text("UPDATE auth_passkeys SET sign_count = :n, last_used_at = now() WHERE id = :i"),
        {"n": sign_count, "i": passkey_id},
    )


async def add_passkey(conn: AsyncConnection, subject: str, *, credential_id: bytes, public_key: bytes, sign_count: int,
                      transports: list[str] | None, aaguid: str | None, name: str | None) -> None:
    await conn.execute(
        text("""
            INSERT INTO auth_passkeys (subject, credential_id, public_key, sign_count, transports, aaguid, name)
            VALUES (:s, :c, :k, :n, :t, :a, :name)
        """).bindparams(bindparam("t", type_=ARRAY(TEXT))),
        {"s": subject, "c": credential_id, "k": public_key, "n": sign_count, "t": transports, "a": aaguid, "name": name},
    )


async def remove_passkeys(conn: AsyncConnection, subject: str) -> int:
    """Deletes every passkey of the subject and starts a fresh setup window."""
    deleted = (await conn.execute(text("DELETE FROM auth_passkeys WHERE subject = :s"), {"s": subject})).rowcount
    await conn.execute(
        text("""
            INSERT INTO auth_second_factor (subject, enroll_deadline) VALUES (:s, now() + :g)
            ON CONFLICT (subject) DO UPDATE SET enroll_deadline = EXCLUDED.enroll_deadline
        """),
        {"s": subject, "g": grace()},
    )
    await conn.execute(text("DELETE FROM auth_challenges WHERE subject = :s"), {"s": subject})
    return deleted


# --- Setup deadline ---

async def enroll_deadline(conn: AsyncConnection, subject: str) -> datetime:
    """When this subject must have a passkey: set the first time they're seen without one."""
    await conn.execute(
        text("INSERT INTO auth_second_factor (subject, enroll_deadline) VALUES (:s, now() + :g) ON CONFLICT (subject) DO NOTHING"),
        {"s": subject, "g": grace()},
    )
    return await conn.scalar(text("SELECT enroll_deadline FROM auth_second_factor WHERE subject = :s"), {"s": subject})


async def status(conn: AsyncConnection, subjects: list[str]) -> dict[str, dict]:
    """{subject: {passkeys, enroll_deadline}} for dealer-hub's user list."""
    rows = await conn.execute(
        text("""
            SELECT s.subject,
                   (SELECT count(*) FROM auth_passkeys p WHERE p.subject = s.subject) AS passkeys,
                   f.enroll_deadline
            FROM unnest(:subjects) AS s(subject)
            LEFT JOIN auth_second_factor f ON f.subject = s.subject
        """).bindparams(bindparam("subjects", type_=ARRAY(TEXT))),
        {"subjects": subjects},
    )
    return {r["subject"]: {"passkeys": int(r["passkeys"]), "enroll_deadline": r["enroll_deadline"]} for r in rows.mappings()}


# --- Sign-in flows ---

async def start_flow(conn: AsyncConnection, subject: str, purpose: Purpose, login_challenge: str,
                     challenge: bytes | None = None) -> str:
    """A new flow for this sign-in; any earlier one of the subject for the same purpose ends."""
    await conn.execute(text("DELETE FROM auth_challenges WHERE subject = :s AND purpose = :p"), {"s": subject, "p": purpose})
    # Housekeeping: rows long expired, of anyone (cheap, indexed scan is not needed at this size)
    await conn.execute(text("DELETE FROM auth_challenges WHERE expires_at < now() - interval '1 day'"))
    flow_id = str(uuid.uuid4())
    ttl = CHALLENGE_TTL if challenge is not None else FLOW_MAX_AGE
    await conn.execute(
        text("""
            INSERT INTO auth_challenges (id, subject, purpose, challenge, login_challenge, expires_at)
            VALUES (:i, :s, :p, :c, :lc, now() + :ttl)
        """),
        {"i": flow_id, "s": subject, "p": purpose, "c": challenge, "lc": login_challenge, "ttl": ttl},
    )
    return flow_id


async def get_flow(conn: AsyncConnection, flow_id: str, purpose: Purpose, login_challenge: str) -> dict | None:
    """The live flow with this id, for this purpose and this very Hydra sign-in; locked."""
    try:
        uuid.UUID(flow_id)
    except ValueError:
        return None
    row = (await conn.execute(
        text("""
            SELECT id::text AS id, subject, challenge, created_at, expires_at > now() AS live
            FROM auth_challenges WHERE id = :i AND purpose = :p AND login_challenge = :lc FOR UPDATE
        """),
        {"i": flow_id, "p": purpose, "lc": login_challenge},
    )).mappings().first()
    if row is None or not row["live"]:
        return None
    return dict(row)


async def set_flow_challenge(conn: AsyncConnection, flow_id: str, challenge: bytes) -> None:
    """A fresh WebAuthn challenge, live 5 minutes but never past the flow's 15."""
    await conn.execute(
        text("""
            UPDATE auth_challenges SET challenge = :c, expires_at = least(now() + :ttl, created_at + :max_age)
            WHERE id = :i
        """),
        {"c": challenge, "ttl": CHALLENGE_TTL, "max_age": FLOW_MAX_AGE, "i": flow_id},
    )


async def end_flow(conn: AsyncConnection, flow_id: str) -> None:
    await conn.execute(text("DELETE FROM auth_challenges WHERE id = :i"), {"i": flow_id})


# --- Emailed code before setup ---

async def issue_code(conn: AsyncConnection, subject: str, login_challenge: str) -> str:
    """A new 6-digit code (the previous one stops working). At most 5 an hour and one
    every 30 seconds per subject; older codes are kept, used up, to count sends."""
    recent = (await conn.execute(
        text("""
            SELECT count(*) AS sends, max(created_at) AS last FROM auth_challenges
            WHERE subject = :s AND purpose = 'enroll_code' AND created_at > now() - interval '1 hour'
        """),
        {"s": subject},
    )).mappings().one()
    if recent["sends"] >= CODE_MAX_SENDS_PER_HOUR or (recent["last"] and recent["last"] > _now() - CODE_MIN_INTERVAL):
        raise CodeRateLimited(subject)
    await conn.execute(
        text("UPDATE auth_challenges SET expires_at = least(expires_at, now()) WHERE subject = :s AND purpose = 'enroll_code'"),
        {"s": subject},
    )
    code = f"{secrets.randbelow(10**6):06d}"
    await conn.execute(
        text("""
            INSERT INTO auth_challenges (id, subject, purpose, code_hash, login_challenge, expires_at)
            VALUES (:i, :s, 'enroll_code', :h, :lc, now() + :ttl)
        """),
        {"i": str(uuid.uuid4()), "s": subject, "h": _code_hash(subject, code), "lc": login_challenge, "ttl": CODE_TTL},
    )
    return code


CodeResult = Literal["ok", "wrong", "expired"]


async def check_code(conn: AsyncConnection, subject: str, login_challenge: str, code: str) -> CodeResult:
    """"ok" once for the live code of this sign-in (it is used up); "wrong" counts an
    attempt; "expired": none live (timed out, replaced, used, or 5 wrong burnt it)."""
    row = (await conn.execute(
        text("""
            SELECT id, code_hash, attempts FROM auth_challenges
            WHERE subject = :s AND purpose = 'enroll_code' AND login_challenge = :lc AND expires_at > now()
            ORDER BY created_at DESC LIMIT 1 FOR UPDATE
        """),
        {"s": subject, "lc": login_challenge},
    )).mappings().first()
    if row is None or row["attempts"] >= CODE_MAX_ATTEMPTS:
        return "expired"
    if hmac.compare_digest(bytes(row["code_hash"]), _code_hash(subject, code)):
        await conn.execute(text("UPDATE auth_challenges SET expires_at = now() WHERE id = :i"), {"i": row["id"]})
        return "ok"
    await conn.execute(text("UPDATE auth_challenges SET attempts = attempts + 1 WHERE id = :i"), {"i": row["id"]})
    return "wrong"
