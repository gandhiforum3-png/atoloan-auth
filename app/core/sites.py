"""
Sign-in on the sites' own addresses.

Hydra sends every sign-in to PUBLIC_URL/login (auth.<domain>). With DEALER_SIGNIN_URL /
STAFF_SIGNIN_URL set, that page sends a dealer or staff sign-in on to its site, e.g.
https://dealer.<domain>/signin, whose ingress passes /signin to this service with the
site's Host. There, the sign-in pages (forms, passkey, reset, staff invite) are served
under the prefix, so the address bar keeps the site's address throughout.

Each site only reaches the sign-in pages (SITE_PATHS), never /internal, consent or
logout, and a form posted there must come from that same site (app/main.py).
"""
from dataclasses import dataclass
from urllib.parse import urlsplit

from app.core.config import Settings, get_settings

# What a site's /signin serves, beneath the prefix (each path and what's under it)
SITE_PATHS = ("/login", "/reset", "/staff/invite", "/static")


def _served_on_sites(path: str) -> bool:
    return any(path == p or path.startswith(p + "/") for p in SITE_PATHS)


@dataclass(frozen=True)
class Site:
    origin: str  # https://dealer.<domain>
    prefix: str  # /signin
    url: str     # https://dealer.<domain>/signin


def _site(url: str) -> Site | None:
    if not url:
        return None
    parts = urlsplit(url.rstrip("/"))
    if not parts.scheme or not parts.netloc or parts.path in ("", "/"):
        raise ValueError(f"a sign-in URL needs a path, like https://dealer.example.com/signin: {url!r}")
    return Site(origin=f"{parts.scheme}://{parts.netloc}", prefix=parts.path, url=f"{parts.scheme}://{parts.netloc}{parts.path}")


def site_for(kind: str, settings: Settings | None = None) -> Site | None:
    """Where this kind of account signs in, if not on PUBLIC_URL."""
    settings = settings or get_settings()
    return _site({"dealer": settings.dealer_signin_url, "staff": settings.staff_signin_url}.get(kind, ""))


def sites(settings: Settings | None = None) -> list[Site]:
    return [s for s in (site_for("dealer", settings), site_for("staff", settings)) if s]


def site_by_host(host: str | None, settings: Settings | None = None) -> Site | None:
    """The site a request came in through, by its Host (set by the site's ingress)."""
    if not host:
        return None
    for site in sites(settings):
        if urlsplit(site.origin).netloc == host.lower():
            return site
    return None


def signin_base(kind: str) -> str:
    """Where links to this kind's sign-in pages start (emails: reset, staff invite)."""
    site = site_for(kind)
    return site.url if site else get_settings().public_url.rstrip("/")


def allowed_origins(settings: Settings | None = None) -> list[str]:
    settings = settings or get_settings()
    return [settings.public_origin, *(s.origin for s in sites(settings))]


class SitePrefix:
    """ASGI: a request through a site's /signin is served as this service's own path,
    with the prefix as root_path (so pages link back under it). /signin alone is /login.
    Anything else on a site's host is not found."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        host = dict(scope.get("headers") or []).get(b"host", b"").decode("latin-1")
        site = site_by_host(host)
        if site is None:
            return await self.app(scope, receive, send)
        path = scope["path"]
        rest = path[len(site.prefix):] if path == site.prefix or path.startswith(site.prefix + "/") else None
        if rest in ("", "/"):
            rest = "/login"
        if rest is None or not _served_on_sites(rest):
            await send({"type": "http.response.start", "status": 404,
                        "headers": [(b"content-type", b"text/plain; charset=utf-8"), (b"cache-control", b"no-store")]})
            await send({"type": "http.response.body", "body": b"not found"})
            return
        scope = dict(scope, root_path=site.prefix, path=site.prefix + rest,
                     raw_path=(site.prefix + rest).encode(), site=site)
        await self.app(scope, receive, send)


def site_of(request) -> Site | None:
    """The site this request came in through (set by SitePrefix), None on PUBLIC_URL."""
    return request.scope.get("site")


def page_origin(request) -> str:
    """The origin of the page a request belongs to: its site's, or PUBLIC_URL's."""
    site = site_of(request)
    return site.origin if site else get_settings().public_origin
