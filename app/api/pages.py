"""
Server-rendered pages shared by the login, consent and logout routes.
"""
from pathlib import Path

from fastapi import Request
from fastapi.templating import Jinja2Templates

from app.copy import COPY
from app.core.config import get_settings

templates = Jinja2Templates(directory=str(Path(__file__).resolve().parents[1] / "templates"))


def render(request: Request, template: str, lang: str, status_code: int = 200, **context):
    return templates.TemplateResponse(
        request,
        template,
        {"t": COPY[lang], "lang": lang, "turnstile_site_key": get_settings().turnstile_site_key, **context},
        status_code=status_code,
    )


def message_page(request: Request, lang: str, kind: str, status_code: int):
    """A dead end with no form: expired link, unavailable, error, signed out."""
    return render(request, "message.html", lang, status_code=status_code, kind=kind)
