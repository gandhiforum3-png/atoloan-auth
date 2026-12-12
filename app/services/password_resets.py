"""
Dealer password reset links (auth plan step 5b), on auth_password_resets (schema owned
by atoloan-backend's migrations).

A link carries a 32-byte random token; only its SHA-256 is stored, so the table can't
be used to reset anyone's password. Links last 30 minutes and work once. At most 3
links per email and 10 per requesting address an hour.
"""
import hashlib
import secrets
from datetime import timedelta

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

TTL = timedelta(minutes=30)
MAX_PER_EMAIL_PER_HOUR = 3
MAX_PER_IP_PER_HOUR = 10


class ResetRateLimited(Exception):
    pass


def token_hash(token: str) -> bytes:
    return hashlib.sha256(token.encode()).digest()


async def issue(conn: AsyncConnection, *, subject: str, email: str, ip: str | None) -> str:
    """A new link token for this user; ResetRateLimited past the hourly caps."""
    counts = (await conn.execute(
        text("""
            SELECT count(*) FILTER (WHERE email = :e) AS by_email,
                   count(*) FILTER (WHERE CAST(:ip AS TEXT) IS NOT NULL AND requested_ip = CAST(:ip AS TEXT)) AS by_ip
            FROM auth_password_resets WHERE created_at > now() - interval '1 hour'
        """),
        {"e": email, "ip": ip},
    )).mappings().one()
    if counts["by_email"] >= MAX_PER_EMAIL_PER_HOUR or counts["by_ip"] >= MAX_PER_IP_PER_HOUR:
        raise ResetRateLimited(email)
    await conn.execute(text("DELETE FROM auth_password_resets WHERE expires_at < now() - interval '1 day'"))
    token = secrets.token_urlsafe(32)
    await conn.execute(
        text("""
            INSERT INTO auth_password_resets (token_hash, subject, email, expires_at, requested_ip)
            VALUES (:h, :s, :e, now() + :ttl, :ip)
        """),
        {"h": token_hash(token), "s": subject, "e": email, "ttl": TTL, "ip": ip},
    )
    return token


async def live(conn: AsyncConnection, token: str, *, lock: bool = False) -> dict | None:
    """{subject, email} for an unused, unexpired link; None otherwise."""
    if not token or len(token) > 128:
        return None
    row = (await conn.execute(
        text("SELECT subject, email FROM auth_password_resets "
             "WHERE token_hash = :h AND used_at IS NULL AND expires_at > now()" + (" FOR UPDATE" if lock else "")),
        {"h": token_hash(token)},
    )).mappings().first()
    return dict(row) if row else None


async def use(conn: AsyncConnection, token: str) -> None:
    """The link is spent, and so is every other open link of the same user."""
    subject = await conn.scalar(text("SELECT subject FROM auth_password_resets WHERE token_hash = :h"), {"h": token_hash(token)})
    await conn.execute(
        text("UPDATE auth_password_resets SET used_at = now() WHERE subject = :s AND used_at IS NULL"),
        {"s": subject},
    )
