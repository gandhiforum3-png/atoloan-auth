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

    # Customer sign-in codes: HMAC key for stored codes. The same value as
    # atoloan-backend's CUSTOMER_AUTH_SECRET while both can issue codes.
    customer_auth_secret: str = ""
    turnstile_site_key: str = ""
    turnstile_secret_key: str = ""
    ses_from_email: str = ""
    aws_region: str = "us-east-2"

    # Hydra client ids whose users are customers (email-code sign-in) / dealers
    # (email + password, checked by dealer-hub), comma-separated
    customer_clients: str = "customer-web"
    dealer_clients: str = "dealer-web"

    # dealer-hub-backend: dealer passwords live there until dealer accounts are
    # redesigned (step 5). TOKEN_TO_DEALER_HUB = dealer-hub's TOKEN_FROM_AUTH
    # (atoloan/<env>/auth-to-dealer-hub). No SERVICE_TOKEN fallback: dealer-hub
    # only lets atoloans-auth's own token check passwords.
    dealer_hub_url: str = "http://localhost:8000"
    token_to_dealer_hub: str = ""
    # dealer-hub's own token for this service's /internal routes (ending a dealer's
    # sessions after a password change): TOKEN_FROM_DEALER_HUB = dealer-hub's
    # TOKEN_TO_AUTH. Unset = those routes refuse every call.
    token_from_dealer_hub: str = ""
    # How long a sign-in is remembered (Hydra's login session), in seconds
    login_remember_seconds: int = 12 * 60 * 60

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


@lru_cache
def get_settings() -> Settings:
    return Settings()
