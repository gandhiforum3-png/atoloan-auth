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


def test_repo_clients_need_only_env_values():
    names = {"CUSTOMER_WEB_CLIENT_SECRET", "CUSTOMER_WEB_REDIRECT_URI", "CUSTOMER_WEB_POST_LOGOUT_URI"}
    clients = hydra_clients.load_clients(env={n: "v" for n in names})
    customer = clients[0]
    assert customer["skip_consent"] is True and customer["access_token_strategy"] == "jwt"
    assert customer["token_endpoint_auth_method"] == "client_secret_basic"
    assert "implicit" not in customer["grant_types"] and customer["response_types"] == ["code"]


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
