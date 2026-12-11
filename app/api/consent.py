"""
Hydra's consent and logout endpoints.

GET /consent?consent_challenge=…  Atoloans' own apps only (clients with
    skip_consent): no screen. Re-checks the account is still active and puts the
    claims services read into the tokens. Any other client is refused.
GET /logout?logout_challenge=…    Accepts at once (our clients set skip_logout_consent).
GET /error                        Hydra's error page for errors it can't send back to the app.

Access-token claims (top level, oauth2.allowed_top_level_claims in hydra.yml):
  typ    "customer"
  email  the account's verified email
ID-token claims: typ, email, email_verified.
"""
import logging

from fastapi import APIRouter, Query, Request
from fastapi.responses import RedirectResponse

from app.api.pages import message_page
from app.copy import pick_language
from app.db import get_engine
from app.integrations import hydra
from app.services import customers

logger = logging.getLogger(__name__)

router = APIRouter(tags=["consent"])


def _challenge():
    # Hydra v26 challenges are stateless encrypted blobs, ~1.7 KB. A new Query per
    # parameter: FastAPI binds a Query object to the first parameter it's used on.
    return Query(..., min_length=1, max_length=4096)


def _redirect(url: str) -> RedirectResponse:
    return RedirectResponse(url, status_code=303)


async def _session_for(consent: dict) -> dict | None:
    """Token claims for this consent's subject, or None to refuse it."""
    if (consent.get("context") or {}).get("typ") != "customer":
        return None
    async with get_engine().connect() as conn:
        customer = await customers.active_customer(conn, consent.get("subject") or "")
    if customer is None:
        return None
    return {
        "access_token": {"typ": "customer", "email": customer["email"]},
        "id_token": {"typ": "customer", "email": customer["email"], "email_verified": True},
    }


@router.get("/consent")
async def consent(request: Request, consent_challenge: str = _challenge()):
    lang = pick_language(request.headers.get("accept-language"))
    try:
        consent = await hydra.get_consent_request(consent_challenge)
        client = consent.get("client") or {}
        session = await _session_for(consent) if client.get("skip_consent") else None
        if session is None:
            logger.warning("consent refused for client %s", client.get("client_id"))
            return _redirect(await hydra.reject_consent(consent_challenge, "access_denied", "not allowed"))
        return _redirect(await hydra.accept_consent(
            consent_challenge,
            grant_scope=consent.get("requested_scope") or [],
            # Browser apps (oauth2-proxy) don't ask for an audience, so our own
            # clients get the ones registered on them: services check `aud`.
            audience=consent.get("requested_access_token_audience") or client.get("audience") or [],
            session=session,
        ))
    except hydra.ChallengeGone:
        return message_page(request, lang, "expired", 410)
    except hydra.HydraUnavailable:
        return message_page(request, lang, "unavailable", 503)


@router.get("/logout")
async def logout(request: Request, logout_challenge: str = _challenge()):
    lang = pick_language(request.headers.get("accept-language"))
    try:
        await hydra.get_logout_request(logout_challenge)
        return _redirect(await hydra.accept_logout(logout_challenge))
    except hydra.ChallengeGone:
        return message_page(request, lang, "signed_out", 200)
    except hydra.HydraUnavailable:
        return message_page(request, lang, "unavailable", 503)


@router.get("/error")
async def error(request: Request, error: str = Query("", max_length=100)):
    # Hydra's error_description is not shown: it can echo request parameters
    logger.warning("hydra error page: %s", error if error.isidentifier() else "(unrecognized)")
    return message_page(request, pick_language(request.headers.get("accept-language")), "error", 400)
