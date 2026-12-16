"""
Staff passwords: bcrypt, with dealer-hub's rules for dealers' (at least 12 characters,
at most 72 bytes, bcrypt's limit). Hashing and checking take ~250 ms of CPU: callers
run them in a thread.
"""
import bcrypt

MIN_CHARS = 12
MAX_BYTES = 72


def problem(password: str) -> str | None:
    """The copy key of the rule a new password breaks, or None."""
    if len(password) < MIN_CHARS:
        return "password_too_short"
    if len(password.encode()) > MAX_BYTES:
        return "password_too_long"
    return None


def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()


# Checked when the email is unknown or has no password yet, so every answer takes the
# same bcrypt time and the timing doesn't say which staff accounts exist
_DUMMY_HASH = hash_password("timing-equaliser-not-a-real-password")


def check(password: str, password_hash: str | None) -> bool:
    """Whether password matches; False (after the same work) when there's no hash."""
    if not password or len(password.encode()) > MAX_BYTES:
        return False
    ok = bcrypt.checkpw(password.encode(), (password_hash or _DUMMY_HASH).encode())
    return ok and password_hash is not None
