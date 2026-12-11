"""
Make sure Hydra signs access and ID tokens with ES256.

Hydra creates its signing keys lazily (RS256) the first time it needs one, so run
this right after `hydra migrate sql up` and before the first token is issued:

    HYDRA_ADMIN_URL=http://localhost:4445 python scripts/hydra_keys.py

Creates an ES256 key in each key set that has none. A set that already holds
another algorithm is an error unless --replace is given (only safe before any
token has been issued with it: replacing invalidates those tokens).

Never prints a key: the admin API's answer includes the private key.
"""
import argparse
import os
import sys
from datetime import datetime, timezone

import httpx

KEY_SETS = ("hydra.jwt.access-token", "hydra.openid.id-token")
ALG = "ES256"


def ensure(client: httpx.Client, key_set: str, replace: bool) -> str:
    response = client.get(f"/admin/keys/{key_set}")
    if response.status_code == 200:
        algs = {key.get("alg") for key in response.json().get("keys", [])}
        if algs == {ALG}:
            return "already ES256"
        if not replace:
            raise SystemExit(f"{key_set} holds {sorted(algs)}; rerun with --replace if no token was issued with it yet")
        client.delete(f"/admin/keys/{key_set}").raise_for_status()
    elif response.status_code != 404:
        response.raise_for_status()
    kid = f"{key_set.rsplit('.', 1)[-1]}-{datetime.now(timezone.utc):%Y%m%d%H%M%S}"
    created = client.post(f"/admin/keys/{key_set}", json={"alg": ALG, "use": "sig", "kid": kid})
    if created.status_code >= 400:
        raise SystemExit(f"creating {key_set} failed: HTTP {created.status_code}")
    return f"created {ALG} key {kid}"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--replace", action="store_true", help="replace key sets that hold another algorithm")
    args = parser.parse_args()
    admin = os.environ.get("HYDRA_ADMIN_URL", "http://localhost:4445")
    with httpx.Client(base_url=admin, timeout=10.0) as client:
        for key_set in KEY_SETS:
            print(f"{key_set}: {ensure(client, key_set, args.replace)}")


if __name__ == "__main__":
    sys.exit(main())
