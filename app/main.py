"""
atoloans-auth: the login, consent and logout provider for Ory Hydra.

Hydra (OpenID Connect provider: /oauth2/auth, /oauth2/token, JWKS, discovery)
sends browsers here to sign in; this service decides who they are and tells
Hydra over its admin API. See README.md for the whole flow.
"""
import logging
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import PlainTextResponse
from fastapi.staticfiles import StaticFiles

from app.api.consent import router as consent_router
from app.api.health import router as health_router
from app.api.internal import router as internal_router
from app.api.login import router as login_router
from app.api.passkey_login import router as passkey_router
from app.api.reset import router as reset_router
from app.api.staff import router as staff_router
from app.core.config import get_settings
from app.core.sites import SitePrefix, page_origin

logging.basicConfig(level=logging.INFO)

settings = get_settings()

_docs = settings.enable_docs
app = FastAPI(
    title="Atoloans Auth",
    docs_url="/docs" if _docs else None,
    redoc_url="/redoc" if _docs else None,
    openapi_url="/openapi.json" if _docs else None,
)

_TURNSTILE = "https://challenges.cloudflare.com"
_CSP = "; ".join([
    "default-src 'self'",
    f"script-src 'self' {_TURNSTILE}",
    f"frame-src {_TURNSTILE}",
    "style-src 'self'",
    "img-src 'self' data:",
    f"connect-src 'self' {_TURNSTILE}",
    # No form-action: Chrome applies it to the redirects after a post, and a
    # sign-in deliberately redirects to Hydra and then to the app's callback.
    "frame-ancestors 'none'",
    "base-uri 'none'",
    "object-src 'none'",
])


@app.middleware("http")
async def guards(request: Request, call_next):
    """CSRF: the forms only post from their own page's origin (this service, or the site
    it's served on: app/core/sites.py), and browsers always
    send Origin on a POST. Every page carries a one-time challenge in its URL, so
    no Referer leaves it, nothing is cached, and it can't be framed (clickjacking)."""
    # /internal/: service calls, no browser, so no Origin; authenticated by token instead
    if (request.method == "POST" and not request.url.path.startswith("/internal/")
            and request.headers.get("origin") != page_origin(request)):
        return PlainTextResponse("cross-origin request blocked", status_code=403)
    response = await call_next(request)
    response.headers["Cache-Control"] = "no-store"
    # same-origin, not no-referrer: under no-referrer Chrome sends "Origin: null" on
    # form posts and the check above refuses every one. same-origin still keeps the
    # challenge in the URL from leaking to any other site.
    response.headers["Referrer-Policy"] = "same-origin"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Content-Security-Policy"] = _CSP
    if settings.public_url.startswith("https://"):
        response.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains"
    return response


# Outside the guards: they need to know which site (if any) the request came in through
app.add_middleware(SitePrefix)
app.mount("/static", StaticFiles(directory=str(Path(__file__).resolve().parent / "static")), name="static")
app.include_router(health_router)
app.include_router(login_router)
app.include_router(passkey_router)
app.include_router(reset_router)
app.include_router(staff_router)
app.include_router(consent_router)
app.include_router(internal_router)
