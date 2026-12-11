"""Liveness and readiness (no auth)."""
import httpx
from fastapi import APIRouter
from fastapi.responses import JSONResponse

from app.core.config import get_settings
from app.db import check_connection

router = APIRouter(tags=["health"])


@router.get("/health")
async def health() -> dict:
    return {"status": "ok"}


@router.get("/health/ready")
async def ready():
    """Ready when both the database and Hydra's admin API answer."""
    checks = {}
    try:
        await check_connection()
        checks["database"] = "ok"
    except Exception:
        checks["database"] = "unavailable"
    try:
        async with httpx.AsyncClient(timeout=3.0) as client:
            response = await client.get(get_settings().hydra_admin_url.rstrip("/") + "/health/ready")
        checks["hydra"] = "ok" if response.status_code == 200 else "unavailable"
    except httpx.HTTPError:
        checks["hydra"] = "unavailable"
    ok = all(v == "ok" for v in checks.values())
    return JSONResponse({"status": "ok" if ok else "unavailable", **checks}, status_code=200 if ok else 503)
