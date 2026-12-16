"""
Settings for atoloans-auth, the login, consent and logout provider for Ory Hydra.

Loaded from environment variables (Kubernetes ConfigMap / secrets in deployed
environments) and, for local development only, a .env file in the repo root.
"""
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

from pydantic_settings import BaseSettings, SettingsConfigDict

_ENV_FILE = Path(__file__).resolve().parents[2] / ".env"


class Settings(BaseSettings):
    # PostgreSQL — the shared atoloan database (users, customer_login_codes; schema
    # owned by atoloan-backend). Hydra keeps its own data in a separate database.
    database_url: str = ""
    pghost: str = "localhost"
    pgport: int = 5432
    pguser: str = ""
    pgpassword: str = ""
    pgdatabase: str = "atoloan"

    # Hydra's admin API. Cluster-internal only: it accepts logins for any subject.
    hydra_admin_url: str = "http://localhost:4445"

    # This service's own browser origin (where Hydra sends users to /login). Form
    # posts must come from it, and Turnstile tokens must be minted on its hostname.
    public_url: str = "http://localhost:8004"

    # dev / uat / prod from the ConfigMap; empty locally. When set, the dev
    # fallbacks below (no Turnstile, logged codes, built-in code key) are refused.
    app_env: str = ""

    # Customer sign-in codes: HMAC key for stored codes.
    customer_auth_secret: str = ""
    turnstile_site_key: str = ""
    turnstile_secret_key: str = ""
    ses_from_email: str = ""
    aws_region: str = "us-east-2"

    # Hydra client ids whose users are customers (email-code sign-in) / dealers
    # (email + password, checked by dealer-hub), comma-separated
    customer_clients: str = "customer-web"
    dealer_clients: str = "dealer-web"
    # Hydra client ids whose users are Atoloan staff: email and password, then a passkey
    # (auth plan step 5c). They're invited by email to choose the password and create the passkey.
    staff_clients: str = "staff-web"
    # The staff admin site, where an invite sends a new staff member once their password and passkey exist
    admin_site_url: str = "http://localhost:5176"
    # Sign-in on the sites' own addresses (app/core/sites.py): the dealer and staff
    # sign-in pages served at e.g. https://dealer.<domain>/signin, the site's ingress
    # sending that path here. Unset = those pages stay on PUBLIC_URL.
    dealer_signin_url: str = ""
    staff_signin_url: str = ""
    # The passkeys' relying party: the domain they belong to. Must be PUBLIC_URL's host or a
    # parent of it, and of every sign-in URL above (so, with those set, the shared parent
    # domain). Unset = PUBLIC_URL's host. Changing it orphans every passkey already made.
    webauthn_rp_id: str = ""
    staff_invite_hours: int = 72

    # dealer-hub-backend: dealer passwords live there until dealer accounts are
    # redesigned (step 5). Called with a service token (scope dealers:authenticate).
    dealer_hub_url: str = "http://localhost:8000"
    # Service tokens (auth plan step 4). AUTH_ISSUER: Hydra's issuer, whose token
    # endpoint and keys these use (in a cluster, https://auth.<domain>). This service is
    # the Hydra client AUTH_CLIENT_ID with AUTH_CLIENT_SECRET; unset secret = no calls
    # to dealer-hub. Calls to /internal here must carry dealer-hub's token.
    auth_issuer: str = "http://localhost:4444"
    auth_client_id: str = "atoloans-auth"
    auth_client_secret: str = ""
    # Only where the issuer URL isn't reachable from here (docker compose: http://hydra:4444/...)
    auth_token_url: str = ""
    auth_jwks_url: str = ""
    # How long a sign-in is remembered (Hydra's login session), in seconds
    login_remember_seconds: int = 12 * 60 * 60
    # Dealers sign in with a password and then a passkey (auth plan step 5b). A dealer
    # without one may put off setting it up for this many days after first being asked.
    dealer_passkey_grace_days: int = 14

    enable_docs: bool = False

    model_config = SettingsConfigDict(
        env_file=str(_ENV_FILE) if _ENV_FILE.exists() else None,
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    @property
    def is_local(self) -> bool:
        return self.app_env in ("", "local")

    @property
    def public_origin(self) -> str:
        parts = urlsplit(self.public_url)
        return f"{parts.scheme}://{parts.netloc}"

    @property
    def customer_client_ids(self) -> set[str]:
        return {c.strip() for c in self.customer_clients.split(",") if c.strip()}

    @property
    def dealer_client_ids(self) -> set[str]:
        # A client can't be both: customer wins, so a typo can't give customers the dealer form
        return {c.strip() for c in self.dealer_clients.split(",") if c.strip()} - self.customer_client_ids

    @property
    def staff_client_ids(self) -> set[str]:
        # Never also a customer or dealer client: those sign in very differently
        return ({c.strip() for c in self.staff_clients.split(",") if c.strip()}
                - self.customer_client_ids - self.dealer_client_ids)


@lru_cache
def get_settings() -> Settings:
    return Settings()
