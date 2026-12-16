"""The client registration script's placeholder filling, the key script, and language picking."""
import json

import httpx
import pytest

from app.copy import COPY, pick_language
from scripts import hydra_clients, hydra_keys


def test_every_language_has_every_string():
    assert set(COPY["en"]) == set(COPY["es"])


@pytest.mark.parametrize("candidates,lang", [
    ((None,), "en"), (("es",), "es"), (("fr", "es-MX,es;q=0.9"), "es"), (("de-DE",), "en"), (("ES",), "es"),
])
def test_pick_language(candidates, lang):
    assert pick_language(*candidates) == lang


def test_client_placeholders_are_filled_inside_strings(tmp_path):
    path = tmp_path / "clients.json"
    path.write_text(json.dumps([{"client_id": "c", "client_secret": "${SECRET}", "redirect_uris": ["${URI}"]}]))
    clients = hydra_clients.load_clients(path, {"SECRET": 's3"cr}et', "URI": "https://a/cb"})
    assert clients == [{"client_id": "c", "client_secret": 's3"cr}et', "redirect_uris": ["https://a/cb"]}]


def test_unset_placeholders_stop_registration(tmp_path):
    path = tmp_path / "clients.json"
    path.write_text(json.dumps([{"client_secret": "${SECRET}", "x": "${OTHER}"}]))
    with pytest.raises(SystemExit, match="OTHER, SECRET"):
        hydra_clients.load_clients(path, {"SECRET": ""})


SERVICES = {"atoloan-api", "dealer-hub", "bank-finder", "atoloans-auth"}


def _repo_clients():
    names = {f"{app}_{part}" for app in ("CUSTOMER_WEB", "DEALER_WEB", "STAFF_WEB")
             for part in ("CLIENT_SECRET", "REDIRECT_URI", "POST_LOGOUT_URI")}
    names |= {f"{s.upper().replace('-', '_')}_CLIENT_SECRET" for s in SERVICES}
    return {c["client_id"]: c for c in hydra_clients.load_clients(env={n: "v" for n in names})}


def test_repo_clients_need_only_env_values():
    clients = _repo_clients()
    assert set(clients) == {"customer-web", "dealer-web", "staff-web"} | SERVICES
    for c in (clients["customer-web"], clients["dealer-web"], clients["staff-web"]):
        assert c["skip_consent"] is True and c["access_token_strategy"] == "jwt"
        assert c["token_endpoint_auth_method"] == "client_secret_basic"
        assert "implicit" not in c["grant_types"] and c["response_types"] == ["code"]
    # Each app's tokens are for its own API, so a customer token is useless at dealer-hub
    assert clients["customer-web"]["audience"] != clients["dealer-web"]["audience"]
    # Staff tokens are for the admin API only (auth plan step 5c)
    assert clients["staff-web"]["audience"] == ["atoloans-admin-api"]


def test_service_clients_only_get_service_tokens():
    clients = _repo_clients()
    for name in SERVICES:
        c = clients[name]
        assert c["grant_types"] == ["client_credentials"] and c["response_types"] == []
        assert c["token_endpoint_auth_method"] == "client_secret_basic" and c["access_token_strategy"] == "jwt"
        assert "openid" not in c["scope"].split() and "offline_access" not in c["scope"].split()
        assert "redirect_uris" not in c
    # Who may call what (auth plan step 4)
    assert clients["atoloan-api"]["audience"] == ["atoloans-rate-sheets"]
    assert clients["bank-finder"]["scope"] == "banknetwork:read"
    assert clients["atoloans-auth"]["scope"] == "dealers:authenticate"
    assert "sessions:revoke" in clients["dealer-hub"]["scope"].split()
    assert {"passkeys:read", "passkeys:reset"} <= set(clients["dealer-hub"]["scope"].split())
    assert {"staff:read", "staff:manage"} <= set(clients["dealer-hub"]["scope"].split())


def _keys_admin(existing):
    calls = []

    def handler(request):
        calls.append((request.method, request.url.path, json.loads(request.content) if request.content else None))
        if request.method == "GET":
            return httpx.Response(200, json={"keys": [{"alg": a} for a in existing]}) if existing else httpx.Response(404)
        return httpx.Response(201 if request.method == "POST" else 204, json={"keys": [{"alg": "ES256", "d": "PRIVATE"}]})

    return httpx.Client(base_url="http://admin", transport=httpx.MockTransport(handler)), calls


def test_keys_created_when_missing(capsys):
    client, calls = _keys_admin([])
    assert hydra_keys.ensure(client, "hydra.jwt.access-token", replace=False).startswith("created ES256")
    assert calls[-1][0] == "POST" and calls[-1][2]["alg"] == "ES256" and calls[-1][2]["use"] == "sig"
    assert "PRIVATE" not in capsys.readouterr().out


def test_keys_left_alone_when_already_es256():
    client, calls = _keys_admin(["ES256"])
    assert hydra_keys.ensure(client, "hydra.jwt.access-token", replace=False) == "already ES256"
    assert [c[0] for c in calls] == ["GET"]


def test_other_algorithm_needs_replace():
    client, _ = _keys_admin(["RS256"])
    with pytest.raises(SystemExit, match="--replace"):
        hydra_keys.ensure(client, "hydra.jwt.access-token", replace=False)
    client, calls = _keys_admin(["RS256"])
    hydra_keys.ensure(client, "hydra.jwt.access-token", replace=True)
    assert [c[0] for c in calls] == ["GET", "DELETE", "POST"]


def test_every_site_panel_has_its_copy_and_every_mapped_page_exists():
    from pathlib import Path
    from app.api.pages import SITE_OF
    from app.copy import COPY

    templates = Path(__file__).resolve().parents[1] / "app" / "templates"
    assert all((templates / name).is_file() for name in SITE_OF)
    for site in {*SITE_OF.values(), "customer"}:
        for lang in COPY:
            for part in ("name", "title", "lead"):
                assert COPY[lang][f"hero_{site}_{part}"]
