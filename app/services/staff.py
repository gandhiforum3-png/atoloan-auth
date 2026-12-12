"""
Atoloan staff accounts (auth plan step 5c): who may sign in to the staff admin site.

Tables (schema owned by atoloan-backend's migrations):
  auth_staff           staff_id (STF-######), email, name, active, password_hash (bcrypt;
                       NULL until their invite is used, and again after a reset)
  auth_staff_invites   single-use links (72 h) to choose the staff member's password and
                       create their passkey; only the token's SHA-256 is stored
  auth_staff_login_failures  wrong passwords, for the sign-in throttle (shared by replicas)
  auth_passkeys        staff passkeys too, with subject = staff_id
  auth_challenges      'staff_login': the passkey step of a sign-in, bound to Hydra's
                       login challenge, its subject the staff member whose password was
                       right. 'staff_register': an invite's registration, bound to the
                       invite ("invite:<token hash>").

Staff sign in with their email and password, then a passkey of theirs: the passkey
alone isn't enough, so on a shared computer a coworker's saved passkey is no way in.
"""
import hashlib
import secrets
import uuid
from datetime import timedelta

from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncConnection

from app.core.config import get_settings

CHALLENGE_TTL = timedelta(minutes=5)
# Wrong passwords (as dealer-hub counts dealers'): per email and address, so a stranger
# can't lock a staff member out from the staff member's own address; per email, a
# ceiling on guessing from many addresses.
FAILURE_WINDOW = timedelta(minutes=15)
MAX_FAILURES = 5
MAX_FAILURES_PER_EMAIL = 50
_COLUMNS = "staff_id, email, name, active, created_at, last_login_at"


class StaffExists(Exception):
    """A staff member with this email (any case) already exists."""


class LastActiveStaff(Exception):
    """Deactivating them would leave no active staff member."""


def invite_ttl() -> timedelta:
    return timedelta(hours=get_settings().staff_invite_hours)


def token_hash(token: str) -> bytes:
    return hashlib.sha256(token.encode()).digest()


def invite_binding(token: str) -> str:
    """What a registration flow is bound to: this invite (never the token itself)."""
    return "invite:" + token_hash(token).hex()


# --- Accounts ---

async def get_staff(conn: AsyncConnection, staff_id: str) -> dict | None:
    row = (await conn.execute(text(f"SELECT {_COLUMNS} FROM auth_staff WHERE staff_id = :i"), {"i": staff_id})).mappings().first()
    return dict(row) if row else None


async def active_staff(conn: AsyncConnection, staff_id: str) -> dict | None:
    staff = await get_staff(conn, staff_id)
    return staff if staff and staff["active"] else None


async def list_staff(conn: AsyncConnection) -> list[dict]:
    rows = await conn.execute(text(f"""
        SELECT {_COLUMNS}, (SELECT count(*) FROM auth_passkeys p WHERE p.subject = s.staff_id) AS passkeys
        FROM auth_staff s ORDER BY created_at, staff_id
    """))
    return [{**r, "passkeys": int(r["passkeys"])} for r in rows.mappings()]


async def create_staff(conn: AsyncConnection, *, email: str, name: str, created_by: str | None) -> dict:
    """The new staff member; StaffExists if the email is taken (in any case). Runs in a
    savepoint, so the caller's transaction survives a duplicate."""
    email = email.strip().lower()
    if await conn.scalar(text("SELECT 1 FROM auth_staff WHERE lower(email) = :e"), {"e": email}):
        raise StaffExists(email)
    try:
        async with conn.begin_nested():
            row = (await conn.execute(text(f"""
                INSERT INTO auth_staff (staff_id, email, name, created_by)
                VALUES ('STF-' || lpad(nextval('auth_staff_id_seq')::text, 6, '0'), :e, :n, :by)
                RETURNING {_COLUMNS}
            """), {"e": email, "n": name.strip(), "by": created_by})).mappings().one()
    except IntegrityError as exc:  # a concurrent insert of the same email
        raise StaffExists(email) from exc
    return dict(row)


async def set_active(conn: AsyncConnection, staff_id: str, active: bool) -> dict | None:
    """The updated staff member, None if unknown. LastActiveStaff if it would leave none
    active: every active row is locked first, so two deactivations can't both pass."""
    if not active:
        actives = (await conn.execute(text("SELECT staff_id FROM auth_staff WHERE active FOR UPDATE"))).scalars().all()
        if staff_id in actives and len(actives) == 1:
            raise LastActiveStaff(staff_id)
    row = (await conn.execute(text(f"UPDATE auth_staff SET active = :a WHERE staff_id = :i RETURNING {_COLUMNS}"),
                              {"a": active, "i": staff_id})).mappings().first()
    return dict(row) if row else None


async def record_login(conn: AsyncConnection, staff_id: str) -> None:
    await conn.execute(text("UPDATE auth_staff SET last_login_at = now() WHERE staff_id = :i"), {"i": staff_id})


async def sign_in_record(conn: AsyncConnection, email: str) -> dict | None:
    """{staff_id, active, password_hash} for this email (any case), None if unknown."""
    row = (await conn.execute(text("""
        SELECT staff_id, active, password_hash FROM auth_staff WHERE lower(email) = :e
    """), {"e": email.strip().lower()})).mappings().first()
    return dict(row) if row else None


async def set_password(conn: AsyncConnection, staff_id: str, password_hash: str | None) -> None:
    """None clears it: no sign-in until the next invite sets one."""
    await conn.execute(text("UPDATE auth_staff SET password_hash = :h WHERE staff_id = :i"),
                       {"h": password_hash, "i": staff_id})


async def login_throttled(conn: AsyncConnection, email: str, ip: str) -> bool:
    row = (await conn.execute(text("""
        SELECT count(*) FILTER (WHERE ip = :ip) AS here, count(*) AS everywhere
        FROM auth_staff_login_failures WHERE email = :e AND failed_at > now() - CAST(:w AS interval)
    """), {"e": email, "ip": ip, "w": FAILURE_WINDOW})).mappings().one()
    return row["here"] >= MAX_FAILURES or row["everywhere"] >= MAX_FAILURES_PER_EMAIL


async def record_failed_login(conn: AsyncConnection, email: str, ip: str) -> None:
    await conn.execute(text("DELETE FROM auth_staff_login_failures WHERE failed_at < now() - interval '1 day'"))
    await conn.execute(text("INSERT INTO auth_staff_login_failures (email, ip) VALUES (:e, :ip)"), {"e": email, "ip": ip})


async def clear_failed_logins(conn: AsyncConnection, email: str, ip: str) -> None:
    await conn.execute(text("DELETE FROM auth_staff_login_failures WHERE email = :e AND ip = :ip"), {"e": email, "ip": ip})


async def remove_passkeys(conn: AsyncConnection, staff_id: str) -> int:
    deleted = (await conn.execute(text("DELETE FROM auth_passkeys WHERE subject = :s"), {"s": staff_id})).rowcount
    await conn.execute(text("DELETE FROM auth_challenges WHERE subject = :s"), {"s": staff_id})
    return deleted


# --- Invites ---

async def issue_invite(conn: AsyncConnection, staff_id: str) -> str:
    """A new invite link token; any earlier unused invite of this staff member stops working."""
    await conn.execute(text("UPDATE auth_staff_invites SET used_at = now() WHERE staff_id = :i AND used_at IS NULL"),
                       {"i": staff_id})
    await conn.execute(text("DELETE FROM auth_staff_invites WHERE expires_at < now() - interval '30 days'"))
    token = secrets.token_urlsafe(32)
    await conn.execute(text("""
        INSERT INTO auth_staff_invites (token_hash, staff_id, expires_at) VALUES (:h, :i, now() + :ttl)
    """), {"h": token_hash(token), "i": staff_id, "ttl": invite_ttl()})
    return token


async def live_invite(conn: AsyncConnection, token: str, *, lock: bool = False) -> dict | None:
    """{staff_id, email, name} for an unused, unexpired invite of an active staff member."""
    if not token or len(token) > 128:
        return None
    row = (await conn.execute(text("""
        SELECT s.staff_id, s.email, s.name FROM auth_staff_invites i JOIN auth_staff s USING (staff_id)
        WHERE i.token_hash = :h AND i.used_at IS NULL AND i.expires_at > now() AND s.active
    """ + (" FOR UPDATE OF i" if lock else "")), {"h": token_hash(token)})).mappings().first()
    return dict(row) if row else None


async def use_invite(conn: AsyncConnection, token: str) -> None:
    await conn.execute(text("UPDATE auth_staff_invites SET used_at = now() WHERE token_hash = :h"), {"h": token_hash(token)})


# --- Passkeys (looked up by the credential, then checked against the flow's subject) ---

async def passkey_by_credential(conn: AsyncConnection, credential_id: bytes) -> dict | None:
    row = (await conn.execute(text("""
        SELECT id, subject, public_key, sign_count FROM auth_passkeys WHERE credential_id = :c FOR UPDATE
    """), {"c": credential_id})).mappings().first()
    return dict(row) if row else None


# --- Ceremony state ---

async def start_login(conn: AsyncConnection, staff_id: str, login_challenge: str, challenge: bytes) -> str:
    """The passkey step for this Hydra login, once staff_id's password was right: the
    WebAuthn challenge, 5 minutes."""
    await conn.execute(text("DELETE FROM auth_challenges WHERE expires_at < now() - interval '1 day'"))
    flow_id = str(uuid.uuid4())
    await conn.execute(text("""
        INSERT INTO auth_challenges (id, subject, purpose, challenge, login_challenge, expires_at)
        VALUES (:i, :s, 'staff_login', :c, :lc, now() + :ttl)
    """), {"i": flow_id, "s": staff_id, "c": challenge, "lc": login_challenge, "ttl": CHALLENGE_TTL})
    return flow_id


async def start_registration(conn: AsyncConnection, staff_id: str, token: str, challenge: bytes) -> str:
    """A registration flow for this invite; an earlier one of the same staff member ends."""
    await conn.execute(text("DELETE FROM auth_challenges WHERE subject = :s AND purpose = 'staff_register'"), {"s": staff_id})
    flow_id = str(uuid.uuid4())
    await conn.execute(text("""
        INSERT INTO auth_challenges (id, subject, purpose, challenge, login_challenge, expires_at)
        VALUES (:i, :s, 'staff_register', :c, :b, now() + :ttl)
    """), {"i": flow_id, "s": staff_id, "c": challenge, "b": invite_binding(token), "ttl": CHALLENGE_TTL})
    return flow_id


async def take_flow(conn: AsyncConnection, flow_id: str, purpose: str, binding: str) -> dict | None:
    """The live flow (purpose, bound to this Hydra login or invite), removed so its
    challenge is answered at most once. None if unknown, expired or already used."""
    try:
        uuid.UUID(flow_id)
    except ValueError:
        return None
    row = (await conn.execute(text("""
        DELETE FROM auth_challenges
        WHERE id = :i AND purpose = :p AND login_challenge = :b AND expires_at > now()
        RETURNING subject, challenge
    """), {"i": flow_id, "p": purpose, "b": binding})).mappings().first()
    return dict(row) if row else None
