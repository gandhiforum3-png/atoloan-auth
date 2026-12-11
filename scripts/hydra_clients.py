"""
Register (or update) the OAuth 2.0 clients in hydra/clients.json with Hydra.

    HYDRA_ADMIN_URL=http://localhost:4445 \
    CUSTOMER_WEB_CLIENT_SECRET=... CUSTOMER_WEB_REDIRECT_URI=... CUSTOMER_WEB_POST_LOGOUT_URI=... \
    python scripts/hydra_clients.py

${VAR} placeholders are filled from the environment, so secrets and per-environment
URLs never live in the repo; an unset or empty one is an error. Existing clients
are replaced (PUT), so rerunning after a change is safe. Secrets are never printed.
"""
import json
import os
import re
import sys
from pathlib import Path

import httpx

CLIENTS_FILE = Path(__file__).resolve().parents[1] / "hydra" / "clients.json"
_PLACEHOLDER = re.compile(r"\$\{([A-Z0-9_]+)\}")


def load_clients(path: Path = CLIENTS_FILE, env: dict | None = None) -> list[dict]:
    env = os.environ if env is None else env
    missing = sorted({name for name in _PLACEHOLDER.findall(path.read_text()) if not env.get(name)})
    if missing:
        raise SystemExit(f"set {', '.join(missing)} first")
    # Substitute inside parsed strings, so a value can't break out of its JSON string
    def fill(value):
        if isinstance(value, str):
            return _PLACEHOLDER.sub(lambda m: env[m.group(1)], value)
        if isinstance(value, list):
            return [fill(v) for v in value]
        if isinstance(value, dict):
            return {k: fill(v) for k, v in value.items()}
        return value

    return fill(json.loads(path.read_text()))


def register(client: httpx.Client, oauth_client: dict) -> str:
    client_id = oauth_client["client_id"]
    exists = client.get(f"/admin/clients/{client_id}").status_code == 200
    response = client.put(f"/admin/clients/{client_id}", json=oauth_client) if exists else client.post("/admin/clients", json=oauth_client)
    if response.status_code >= 400:
        # Hydra's message names the bad field; it doesn't echo the secret
        raise SystemExit(f"{client_id}: HTTP {response.status_code} {response.json().get('error_description', '')}")
    return "updated" if exists else "created"


def main() -> None:
    admin = os.environ.get("HYDRA_ADMIN_URL", "http://localhost:4445")
    with httpx.Client(base_url=admin, timeout=10.0) as client:
        for oauth_client in load_clients():
            print(f"{oauth_client['client_id']}: {register(client, oauth_client)}")


if __name__ == "__main__":
    sys.exit(main())
