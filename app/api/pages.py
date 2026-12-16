"""
Server-rendered pages shared by the login, consent and logout routes.
"""
from pathlib import Path

from fastapi import Request
from fastapi.templating import Jinja2Templates

from app.copy import COPY
from app.core.config import get_settings
from app.core.sites import site_of

# Which site a page is for, for the left-hand panel (brand and pitch). Passkeys and
# password resets are dealer-only; a page not listed (message.html) is plain Atoloans.
SITE_OF = {
    "email.html": "customer", "code.html": "customer",
    "dealer.html": "dealer", "passkey.html": "dealer", "passkey_setup.html": "dealer",
    "passkey_code.html": "dealer", "reset_request.html": "dealer", "reset_password.html": "dealer",
    "staff_login.html": "staff", "staff_passkey.html": "staff", "staff_invite.html": "staff",
    "staff_done.html": "staff",
}

templates = Jinja2Templates(directory=str(Path(__file__).resolve().parents[1] / "templates"))


def render(request: Request, template: str, lang: str, status_code: int = 200, **context):
    # base: what the pages' own links start with, /signin when served on a site's address
    site = site_of(request)
    return templates.TemplateResponse(
        request,
        template,
        {"t": COPY[lang], "lang": lang, "base": site.prefix if site else "", "site": SITE_OF.get(template, "customer"), "turnstile_site_key": get_settings().turnstile_site_key, **context},
        status_code=status_code,
    )


def message_page(request: Request, lang: str, kind: str, status_code: int):
    """A dead end with no form: expired link, unavailable, error, signed out."""
    return render(request, "message.html", lang, status_code=status_code, kind=kind)
