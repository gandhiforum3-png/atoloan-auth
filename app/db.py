"""
Async SQLAlchemy engine for the shared atoloan PostgreSQL database.
"""
import getpass
from typing import AsyncGenerator, Optional

from sqlalchemy import text
from sqlalchemy.engine import URL, make_url
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine, create_async_engine

from app.core.config import get_settings

_engine: Optional[AsyncEngine] = None


def get_database_url() -> URL:
    settings = get_settings()
    if settings.database_url.strip():
        return make_url(settings.database_url.strip())
    # A URL object, never str(): SQLAlchemy masks the password as "***" in str(URL).
    return URL.create(
        "postgresql+asyncpg",
        username=settings.pguser or getpass.getuser(),
        password=settings.pgpassword or None,
        host=settings.pghost,
        port=settings.pgport,
        database=settings.pgdatabase,
    )


def get_engine() -> AsyncEngine:
    global _engine
    if _engine is None:
        # hide_parameters: DB errors would otherwise put customer emails in the logs
        _engine = create_async_engine(get_database_url(), pool_pre_ping=True, hide_parameters=True)
    return _engine


async def get_conn() -> AsyncGenerator[AsyncConnection, None]:
    """A transactional connection for a route handler: commits on success, rolls back on error."""
    async with get_engine().begin() as conn:
        yield conn


async def check_connection() -> None:
    async with get_engine().connect() as conn:
        await conn.execute(text("SELECT 1"))
