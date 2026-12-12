"""
End to end against a real Hydra: a customer signs in with an emailed code, and a
dealer with a password checked by the real dealer-hub, through the OpenID Connect
authorization code flow with PKCE, and the tokens check out.

    HYDRA_BIN=/path/to/hydra DEALER_HUB_DIR=../atoloan-dealer-hub-backend .venv/bin/python scripts/e2e.py

Needs local Postgres with atoloan-backend's schema (users, customer_login_codes) and
dealer-hub's database (dealerhub). Without DEALER_HUB_DIR the dealer part is skipped.
Starts Hydra (on a throwaway database, hydra_e2e), atoloans-auth and dealer-hub on
spare ports (9444/9445, 9004, 9100), and cleans up the rows, database and processes it made.

With O2P_BIN (oauth2-proxy v7.15.6) and REDIS_URL set, it also signs in through the
customer oauth2-proxy (oauth2-proxy/customer.cfg, on 9180) and checks what a service
behind it receives, token refresh (also under concurrent requests) and sign-out.
"""
import base64
import hashlib
import os
import re
import secrets
import shutil
import subprocess
import sys
import time
import uuid
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlsplit

import asyncio

import httpx
import jwt

from atoloans_auth_client import AuthError, TokenVerifier  # client/ (pip install -e client)

ROOT = Path(__file__).resolve().parents[1]
WORK = ROOT / ".e2e"
HYDRA_BIN = os.environ.get("HYDRA_BIN") or shutil.which("hydra")
DB = "hydra_e2e"
PUBLIC, ADMIN, AUTH = "http://localhost:9444", "http://127.0.0.1:9445", "http://localhost:9004"
CLIENT_ID, CLIENT_SECRET = "e2e-customer", secrets.token_urlsafe(24)
DEALER_CLIENT_ID, DEALER_CLIENT_SECRET = "e2e-dealer", secrets.token_urlsafe(24)
DEALER_HUB_DIR = os.environ.get("DEALER_HUB_DIR")
DEALER_HUB = "http://127.0.0.1:9100"
O2P_BIN, REDIS_URL = os.environ.get("O2P_BIN"), os.environ.get("REDIS_URL")
PROXY, ECHO = "http://localhost:9180", "http://127.0.0.1:9801"
ECHO_SERVER = """
import json, socketserver, sys
from http.server import BaseHTTPRequestHandler, HTTPServer
class Echo(BaseHTTPRequestHandler):
    def do_GET(self):
        body = json.dumps({"path": self.path, "headers": dict(self.headers)}).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def log_message(self, *a): pass
class Server(HTTPServer):
    server_bind = socketserver.TCPServer.server_bind  # skip HTTPServer's reverse-DNS lookup, which can hang
Server(("127.0.0.1", 9801), Echo).serve_forever()
"""
AUTH_SERVICE_SECRET = secrets.token_urlsafe(24)  # atoloans-auth's own client (calls to dealer-hub)
DEALER_USER_ID = f"USR-E2E{secrets.randbelow(10**6):06d}"  # the person; DEALER_ID is their dealership
DEALER_ID, DEALER_EMAIL, DEALER_PASSWORD = f"DLR-E2E{secrets.randbelow(10**6):06d}", f"e2e-dealer-{uuid.uuid4().hex[:8]}@example.com", secrets.token_urlsafe(18)
REDIRECT_URI, POST_LOGOUT_URI = "http://127.0.0.1:9799/callback", "http://127.0.0.1:9799/signed-out"
EMAIL = f"e2e-auth-{uuid.uuid4().hex[:8]}@example.com"
failures = 0


def check(label, ok, detail=""):
    global failures
    print(("PASS " if ok else "FAIL ") + label + (f" — {detail}" if detail and not ok else ""))
    failures += 0 if ok else 1


def psql(sql, db="atoloan"):
    return subprocess.run(["psql", "-h", "localhost", "-d", db, "-Atc", sql], capture_output=True, text=True, check=True).stdout.strip()


def wait_for(url):
    for _ in range(120):
        try:
            if httpx.get(url, timeout=1).status_code == 200:
                return
        except httpx.HTTPError:
            pass
        time.sleep(0.25)
    raise SystemExit(f"{url} never came up — see {WORK}")


def pkce():
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    return verifier, challenge


def authorize_url(challenge, state, nonce, client_id=CLIENT_ID, **extra):
    params = {"response_type": "code", "client_id": client_id, "redirect_uri": REDIRECT_URI,
              "scope": "openid offline_access email", "state": state, "nonce": nonce,
              "code_challenge": challenge, "code_challenge_method": "S256", **extra}
    return f"{PUBLIC}/oauth2/auth?{urlencode({k: v for k, v in params.items() if v is not None})}"


def follow(browser, url, stop_at=(REDIRECT_URI, POST_LOGOUT_URI)):
    """Follow redirects like a browser until a page renders or the app's redirect URI is reached."""
    for _ in range(12):
        if url.startswith(stop_at):
            return url, None
        response = browser.get(url)
        if response.status_code not in (301, 302, 303, 307):
            return url, response
        url = httpx.URL(url).join(response.headers["location"]).__str__()
    raise SystemExit(f"redirect loop at {url}")


def form_value(html, name):
    match = re.search(rf'name="{name}" value="([^"]*)"', html)
    return match.group(1) if match else None


def latest_code():
    for _ in range(40):
        found = re.findall(rf"DEV email for {re.escape(EMAIL)}: sign-in code (\d{{6}})", (WORK / "auth.log").read_text())
        if found:
            return found[-1]
        time.sleep(0.25)
    return None


def token(data, client=(CLIENT_ID, CLIENT_SECRET)):
    return httpx.post(f"{PUBLIC}/oauth2/token", data=data, auth=client)


def enter_code(browser, page, stop_at=(REDIRECT_URI, POST_LOGOUT_URI)):
    """On the login page: email -> code -> back through Hydra; returns follow()'s (url, page)."""
    login_challenge = form_value(page.text, "login_challenge")
    response = browser.post(f"{AUTH}/login/email", data={"login_challenge": login_challenge, "email": EMAIL, "lang": "en"},
                            headers={"Origin": AUTH})
    code = latest_code()
    response = browser.post(f"{AUTH}/login/code", data={"login_challenge": login_challenge, "email": EMAIL, "code": code, "lang": "en"},
                            headers={"Origin": AUTH})
    if response.status_code != 303:
        return response.url, response
    return follow(browser, response.headers["location"], stop_at=stop_at)


def sign_in(browser):
    """The interactive sign-in: authorize -> login page -> code -> consent -> callback.
    Returns (callback query, code_verifier, nonce)."""
    verifier, challenge = pkce()
    state, nonce = secrets.token_urlsafe(16), secrets.token_urlsafe(16)
    url, page = follow(browser, authorize_url(challenge, state, nonce))
    check("authorize sends the browser to the login page", url.startswith(f"{AUTH}/login?") and page.status_code == 200, url)
    login_challenge = form_value(page.text, "login_challenge")
    response = browser.post(f"{AUTH}/login/email", data={"login_challenge": login_challenge, "email": EMAIL, "lang": "en"},
                            headers={"Origin": AUTH})
    check("email step shows the code form", response.status_code == 200 and 'name="code"' in response.text, response.status_code)
    code = latest_code()
    check("a sign-in code was emailed (dev log)", code is not None)
    wrong = "000000" if code != "000000" else "111111"
    response = browser.post(f"{AUTH}/login/code", data={"login_challenge": login_challenge, "email": EMAIL, "code": wrong, "lang": "en"},
                            headers={"Origin": AUTH})
    check("a wrong code is refused on the code form", response.status_code == 400 and "isn&#39;t right" in response.text, response.status_code)
    response = browser.post(f"{AUTH}/login/code", data={"login_challenge": login_challenge, "email": EMAIL, "code": code, "lang": "en"},
                            headers={"Origin": AUTH})
    check("the right code sends the browser back to Hydra", response.status_code == 303 and response.headers["location"].startswith(PUBLIC),
          response.status_code)
    url, _ = follow(browser, response.headers["location"])
    query = parse_qs(urlsplit(url).query)
    check("consent passes and the app gets a code", url.startswith(REDIRECT_URI) and "code" in query and query.get("state") == [state], url[:120])
    return query, verifier, nonce


def main():
    if not HYDRA_BIN:
        raise SystemExit("set HYDRA_BIN to the hydra binary (https://github.com/ory/hydra/releases)")
    WORK.mkdir(exist_ok=True)
    (WORK / "hydra-e2e.yml").write_text(f"""
serve: {{public: {{port: 9444}}, admin: {{port: 9445, host: 127.0.0.1}}}}
urls:
  self: {{issuer: {PUBLIC}}}
  login: {AUTH}/login
  consent: {AUTH}/consent
  logout: {AUTH}/logout
  error: {AUTH}/error
  post_logout_redirect: {POST_LOGOUT_URI}
secrets: {{system: [{secrets.token_hex(24)}]}}
""")
    subprocess.run(["dropdb", "-h", "localhost", "--if-exists", DB], check=True)
    subprocess.run(["createdb", "-h", "localhost", DB], check=True)
    dsn = f"postgres://{os.environ.get('USER')}@localhost:5432/{DB}?sslmode=disable"
    env = {**os.environ, "DSN": dsn}
    subprocess.run([HYDRA_BIN, "migrate", "sql", "up", "-e", "--yes"], env=env, check=True, capture_output=True)
    procs = []
    browser = httpx.Client(timeout=20)
    try:
        procs.append(subprocess.Popen(
            [HYDRA_BIN, "serve", "all", "--dev", "--sqa-opt-out", "-c", str(ROOT / "hydra" / "hydra.yml"), "-c", str(WORK / "hydra-e2e.yml")],
            env=env, stdout=open(WORK / "hydra.log", "w"), stderr=subprocess.STDOUT))
        auth_env = {**os.environ, "HYDRA_ADMIN_URL": ADMIN, "PUBLIC_URL": AUTH, "APP_ENV": "", "CUSTOMER_CLIENTS": CLIENT_ID,
                    "TURNSTILE_SECRET_KEY": "", "TURNSTILE_SITE_KEY": "", "SES_FROM_EMAIL": "",
                    "DEALER_CLIENTS": DEALER_CLIENT_ID, "DEALER_HUB_URL": DEALER_HUB,
                    "AUTH_ISSUER": PUBLIC, "AUTH_CLIENT_ID": "atoloans-auth", "AUTH_CLIENT_SECRET": AUTH_SERVICE_SECRET}
        if DEALER_HUB_DIR:
            hub = Path(DEALER_HUB_DIR).resolve()
            password_hash = subprocess.run([str(hub / ".venv/bin/python"), "-c", "import bcrypt,sys; print(bcrypt.hashpw(sys.argv[1].encode(), bcrypt.gensalt()).decode())",
                                            DEALER_PASSWORD], capture_output=True, text=True, check=True).stdout.strip()
            psql(f"INSERT INTO dealerships (dealer_id, dealership_name) VALUES ('{DEALER_ID}', 'E2E Motors')", db="dealerhub")
            psql(f"INSERT INTO dealer_users (user_id, dealer_id, email, password_hash, name, role) "
                 f"VALUES ('{DEALER_USER_ID}', '{DEALER_ID}', '{DEALER_EMAIL}', '{password_hash}', 'E2E Dealer', 'manager')", db="dealerhub")
            procs.append(subprocess.Popen([str(hub / ".venv/bin/uvicorn"), "app.main:app", "--port", "9100"], cwd=hub,
                                          env={**os.environ, "AUTH_ISSUER": PUBLIC},
                                          stdout=open(WORK / "dealer-hub.log", "w"), stderr=subprocess.STDOUT))
        procs.append(subprocess.Popen([str(ROOT / ".venv/bin/uvicorn"), "app.main:app", "--port", "9004"], cwd=ROOT, env=auth_env,
                                      stdout=open(WORK / "auth.log", "w"), stderr=subprocess.STDOUT))
        if O2P_BIN and REDIS_URL:
            procs.append(subprocess.Popen([sys.executable, "-c", ECHO_SERVER], stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT))
        wait_for(f"{ADMIN}/health/ready")
        wait_for(f"{AUTH}/health")
        if DEALER_HUB_DIR:
            wait_for(f"{DEALER_HUB}/hello")  # dealer-hub's liveness route

        keys_env = {**os.environ, "HYDRA_ADMIN_URL": ADMIN}
        subprocess.run([sys.executable, str(ROOT / "scripts/hydra_keys.py")], env=keys_env, check=True, capture_output=True)
        httpx.post(f"{ADMIN}/admin/clients", json={
            "client_id": CLIENT_ID, "client_secret": CLIENT_SECRET, "token_endpoint_auth_method": "client_secret_basic",
            "grant_types": ["authorization_code", "refresh_token"], "response_types": ["code"],
            "scope": "openid offline_access email", "audience": ["atoloans-api"], "redirect_uris": [REDIRECT_URI, f"{PROXY}/oauth2/callback"],
            "post_logout_redirect_uris": [POST_LOGOUT_URI], "access_token_strategy": "jwt",
            "skip_consent": True, "skip_logout_consent": True,
        }).raise_for_status()
        httpx.post(f"{ADMIN}/admin/clients", json={
            "client_id": DEALER_CLIENT_ID, "client_secret": DEALER_CLIENT_SECRET, "token_endpoint_auth_method": "client_secret_basic",
            "grant_types": ["authorization_code", "refresh_token"], "response_types": ["code"],
            "scope": "openid offline_access email", "audience": ["atoloans-dealer-api"], "redirect_uris": [REDIRECT_URI],
            "post_logout_redirect_uris": [POST_LOGOUT_URI], "access_token_strategy": "jwt",
            "skip_consent": True, "skip_logout_consent": True,
        }).raise_for_status()
        # atoloans-auth's own client: a service token for dealer-hub's /internal/auth (auth plan step 4)
        httpx.post(f"{ADMIN}/admin/clients", json={
            "client_id": "atoloans-auth", "client_secret": AUTH_SERVICE_SECRET, "token_endpoint_auth_method": "client_secret_basic",
            "grant_types": ["client_credentials"], "response_types": [], "scope": "dealers:authenticate",
            "audience": ["atoloans-dealer-api"], "access_token_strategy": "jwt",
        }).raise_for_status()
        check("auth service ready (database + Hydra)", httpx.get(f"{AUTH}/health/ready").status_code == 200)

        # --- 1. Interactive sign-in and the tokens ---
        query, verifier, nonce = sign_in(browser)
        response = token({"grant_type": "authorization_code", "code": query["code"][0], "redirect_uri": REDIRECT_URI, "code_verifier": verifier})
        check("code + verifier exchanged for tokens", response.status_code == 200, response.text[:200])
        tokens = response.json()
        jwks = jwt.PyJWKClient(f"{PUBLIC}/.well-known/jwks.json")
        access = tokens["access_token"]
        claims = jwt.decode(access, jwks.get_signing_key_from_jwt(access).key, algorithms=["ES256"],
                            audience="atoloans-api", issuer=PUBLIC)
        account_id = psql(f"SELECT id FROM users WHERE email = '{EMAIL}'")
        check("access token: ES256, issuer and audience verify", jwt.get_unverified_header(access)["alg"] == "ES256")
        principal = asyncio.run(TokenVerifier(issuer=PUBLIC, audience="atoloans-api").verify(access))
        check("the services' client library accepts it (sub, typ, email, client_id, scopes)",
              (principal.sub, principal.typ, principal.email, principal.client_id) == (account_id, "customer", EMAIL, CLIENT_ID)
              and principal.scopes == {"openid", "offline_access", "email"}, principal)

        async def refused(verifier, token):
            try:
                await verifier.verify(token)
                return False
            except AuthError:
                return True

        check("the client library refuses the access token for the dealer audience",
              asyncio.run(refused(TokenVerifier(issuer=PUBLIC, audience="atoloans-dealer-api"), access)))
        check("the client library refuses a real Hydra ID token, even aimed at its own client id",
              asyncio.run(refused(TokenVerifier(issuer=PUBLIC, audience=CLIENT_ID), tokens["id_token"])))
        check("access token: sub is the account id, typ and email at the top level",
              claims["sub"] == account_id and claims.get("typ") == "customer" and claims.get("email") == EMAIL and "ext" not in claims,
              {k: claims.get(k) for k in ("sub", "typ", "email", "ext")})
        check("access token lives 5 minutes", 299 <= claims["exp"] - claims["iat"] <= 301, claims["exp"] - claims["iat"])  # Hydra rounds iat
        check("access token carries the granted scopes", set(claims.get("scp", [])) == {"openid", "offline_access", "email"}, claims.get("scp"))
        id_token = tokens["id_token"]
        id_claims = jwt.decode(id_token, jwks.get_signing_key_from_jwt(id_token).key, algorithms=["ES256"], audience=CLIENT_ID, issuer=PUBLIC)
        check("ID token: nonce, verified email, amr otp", id_claims.get("nonce") == nonce and id_claims.get("email_verified") is True
              and id_claims.get("amr") == ["otp"], {k: id_claims.get(k) for k in ("nonce", "email_verified", "amr")})

        # --- 2. Refresh rotation ---
        first_refresh = tokens["refresh_token"]
        rotated = token({"grant_type": "refresh_token", "refresh_token": first_refresh})
        check("refresh gives new tokens", rotated.status_code == 200 and rotated.json().get("refresh_token") not in (None, first_refresh),
              rotated.text[:300])
        reuse = token({"grant_type": "refresh_token", "refresh_token": first_refresh})
        check("a used refresh token is refused", reuse.status_code in (400, 401), reuse.status_code)
        after_reuse = token({"grant_type": "refresh_token", "refresh_token": rotated.json()["refresh_token"]})
        check("reuse revokes the whole chain (the newer refresh token too)", after_reuse.status_code in (400, 401), after_reuse.status_code)

        # --- 2b. A replayed authorization code is refused, and revokes what it issued (RFC 6749 §4.1.2) ---
        query2, verifier2, _ = sign_in(httpx.Client(timeout=20))  # a second browser: the first one is remembered
        first = token({"grant_type": "authorization_code", "code": query2["code"][0], "redirect_uri": REDIRECT_URI, "code_verifier": verifier2})
        replay = token({"grant_type": "authorization_code", "code": query2["code"][0], "redirect_uri": REDIRECT_URI, "code_verifier": verifier2})
        check("a code can't be used twice", first.status_code == 200 and replay.status_code == 400, (first.status_code, replay.status_code))
        after_replay = token({"grant_type": "refresh_token", "refresh_token": first.json()["refresh_token"]})
        check("replaying a code revokes the tokens it issued", after_replay.status_code in (400, 401), after_replay.status_code)

        # --- 3. PKCE is required, and only S256 ---
        # Hydra checks PKCE when it issues the code, after sign-in, so these use the
        # signed-in browser (it skips the form) and must end with an error, not a code.
        _, challenge = pkce()
        url, _ = follow(browser, authorize_url(None, secrets.token_urlsafe(16), secrets.token_urlsafe(16)))
        detail = parse_qs(urlsplit(url).query)
        check("authorize without PKCE is refused (for PKCE)", url.startswith(REDIRECT_URI) and "code" not in detail
              and "code_challenge" in " ".join(detail.get("error_description", [])).lower() + " ".join(detail.get("error_hint", [])).lower(), url[:200])
        url, _ = follow(browser, authorize_url(challenge, secrets.token_urlsafe(16), secrets.token_urlsafe(16), code_challenge_method="plain"))
        detail = parse_qs(urlsplit(url).query)
        check("PKCE 'plain' is refused (for PKCE)", url.startswith(REDIRECT_URI) and "code" not in detail
              and "plain" in " ".join(detail.get("error_description", []) + detail.get("error_hint", [])).lower(), url[:200])

        # --- 4. Guards on the login pages ---
        fresh = httpx.Client(timeout=20)
        _, page = follow(fresh, authorize_url(pkce()[1], secrets.token_urlsafe(16), secrets.token_urlsafe(16)))
        login_challenge = form_value(page.text, "login_challenge")
        response = fresh.post(f"{AUTH}/login/email", data={"login_challenge": login_challenge, "email": EMAIL}, headers={"Origin": "https://evil.example"})
        check("a cross-origin form post is blocked", response.status_code == 403)
        response = fresh.post(f"{AUTH}/login/email", data={"login_challenge": login_challenge, "email": EMAIL})
        check("a form post without Origin is blocked", response.status_code == 403)
        headers = page.headers
        check("login page: no-store, no-referrer, CSP, no framing",
              headers.get("cache-control") == "no-store" and headers.get("referrer-policy") == "no-referrer"
              and "frame-ancestors 'none'" in headers.get("content-security-policy", "") and headers.get("x-frame-options") == "DENY")
        response = fresh.get(f"{AUTH}/login", params={"login_challenge": "not-a-real-challenge"})
        check("an unknown login challenge shows the expired page", response.status_code == 410)

        # --- 5. A remembered browser skips the form, unless the account is disabled ---
        verifier, challenge = pkce()
        url, page = follow(browser, authorize_url(challenge, secrets.token_urlsafe(16), secrets.token_urlsafe(16)))
        check("signed-in browser goes straight back with a code (no form)", url.startswith(REDIRECT_URI) and "code=" in url, url[:120])
        psql(f"UPDATE users SET status = 'disabled' WHERE email = '{EMAIL}'")
        url, _ = follow(browser, authorize_url(pkce()[1], secrets.token_urlsafe(16), secrets.token_urlsafe(16)))
        check("a disabled account is turned away even with a remembered browser",
              url.startswith(REDIRECT_URI) and "error=access_denied" in url, url[:120])
        psql(f"UPDATE users SET status = 'active' WHERE email = '{EMAIL}'")

        # --- 6. Logout ends the Hydra session ---
        url, _ = follow(browser, f"{PUBLIC}/oauth2/sessions/logout?" + urlencode(
            {"id_token_hint": id_token, "post_logout_redirect_uri": POST_LOGOUT_URI, "state": "bye"}))
        check("logout returns to the app's post-logout page", url.startswith(POST_LOGOUT_URI) and "state=bye" in url, url[:120])
        url, page = follow(browser, authorize_url(pkce()[1], secrets.token_urlsafe(16), secrets.token_urlsafe(16)))
        check("after logout the login form is shown again", url.startswith(f"{AUTH}/login?") and page is not None and page.status_code == 200, url[:120])

        # --- 7. A dealer signs in with a password checked by dealer-hub ---
        if DEALER_HUB_DIR:
            dealer_browser = httpx.Client(timeout=20)
            verifier, challenge = pkce()
            state, nonce = secrets.token_urlsafe(16), secrets.token_urlsafe(16)
            url, page = follow(dealer_browser, authorize_url(challenge, state, nonce, client_id=DEALER_CLIENT_ID))
            check("dealer app gets the password form", page is not None and 'action="/login/dealer"' in page.text, url[:120])
            login_challenge = form_value(page.text, "login_challenge")
            response = dealer_browser.post(f"{AUTH}/login/dealer", headers={"Origin": AUTH}, data={
                "login_challenge": login_challenge, "email": DEALER_EMAIL, "password": "wrong-password-123", "lang": "en"})
            check("a wrong dealer password is refused", response.status_code == 401, response.status_code)
            response = dealer_browser.post(f"{AUTH}/login/dealer", headers={"Origin": AUTH}, data={
                "login_challenge": login_challenge, "email": DEALER_EMAIL.upper(), "password": DEALER_PASSWORD, "lang": "en"})
            check("the right dealer password leads to the passkey step (setup, can be put off)",
                  response.status_code == 200 and 'action="/login/passkey/later"' in response.text, response.status_code)
            response = dealer_browser.post(f"{AUTH}/login/passkey/later", headers={"Origin": AUTH}, data={
                "login_challenge": login_challenge, "flow": form_value(response.text, "flow"), "lang": "en"})
            check("'later' signs in within the setup period", response.status_code == 303, response.status_code)
            url, _ = follow(dealer_browser, response.headers["location"])
            query = parse_qs(urlsplit(url).query)
            response = token({"grant_type": "authorization_code", "code": query["code"][0], "redirect_uri": REDIRECT_URI,
                              "code_verifier": verifier}, client=(DEALER_CLIENT_ID, DEALER_CLIENT_SECRET))
            check("dealer code exchanged for tokens", response.status_code == 200, response.text[:200])
            dealer_access = response.json()["access_token"]
            dealer_claims = jwt.decode(dealer_access, jwks.get_signing_key_from_jwt(dealer_access).key, algorithms=["ES256"],
                                       audience="atoloans-dealer-api", issuer=PUBLIC)
            check("dealer access token: sub (the user), typ, dealer_id, dealer_role, roles, own audience",
                  dealer_claims["sub"] == DEALER_USER_ID and dealer_claims.get("typ") == "dealer" and dealer_claims.get("dealer_id") == DEALER_ID
                  and dealer_claims.get("dealer_role") == "manager" and dealer_claims.get("roles") == ["dealer"]
                  and dealer_claims.get("email") == DEALER_EMAIL,
                  {k: dealer_claims.get(k) for k in ("sub", "typ", "dealer_id", "dealer_role", "roles", "email", "aud")})
            try:
                jwt.decode(dealer_access, jwks.get_signing_key_from_jwt(dealer_access).key, algorithms=["ES256"], audience="atoloans-api", issuer=PUBLIC)
                check("a dealer token is not valid for the customer API", False)
            except jwt.InvalidAudienceError:
                check("a dealer token is not valid for the customer API", True)
            dealer_principal = asyncio.run(TokenVerifier(issuer=PUBLIC, audience="atoloans-dealer-api").verify(dealer_access))
            check("the client library reads the dealer (dealer_id, roles)",
                  dealer_principal.dealer_id == DEALER_ID and dealer_principal.roles == {"dealer"} and dealer_principal.typ == "dealer")
            dealer_id_token = response.json()["id_token"]
            check("dealer ID token says password (amr pwd)", jwt.decode(dealer_id_token, options={"verify_signature": False}).get("amr") == ["pwd"])
            psql(f"UPDATE dealer_users SET is_active = false WHERE user_id = '{DEALER_USER_ID}'", db="dealerhub")
            url, _ = follow(dealer_browser, authorize_url(pkce()[1], secrets.token_urlsafe(16), secrets.token_urlsafe(16), client_id=DEALER_CLIENT_ID))
            check("a deactivated dealer is turned away even with a remembered browser",
                  url.startswith(REDIRECT_URI) and "error=access_denied" in url, url[:120])
            hub_log = (WORK / "dealer-hub.log").read_text()
            check("dealer-hub logged the caller as atoloans-auth", "service call from atoloans-auth: POST /internal/auth/dealer-login" in hub_log)
            check("no dealer password or service token in any log", all(
                DEALER_PASSWORD not in (WORK / f).read_text() and AUTH_SERVICE_SECRET not in (WORK / f).read_text()
                for f in ("auth.log", "dealer-hub.log", "hydra.log")))
        else:
            print("SKIP dealer sign-in (set DEALER_HUB_DIR)")

        # --- 8. The customer site's oauth2-proxy (the BFF) ---
        if O2P_BIN and REDIS_URL:
            proxy_env = {**os.environ,
                         "OAUTH2_PROXY_OIDC_ISSUER_URL": PUBLIC, "OAUTH2_PROXY_CLIENT_ID": CLIENT_ID,
                         "OAUTH2_PROXY_CLIENT_SECRET": CLIENT_SECRET,
                         "OAUTH2_PROXY_COOKIE_SECRET": base64.urlsafe_b64encode(secrets.token_bytes(32)).decode(),
                         "OAUTH2_PROXY_REDIRECT_URL": f"{PROXY}/oauth2/callback", "OAUTH2_PROXY_HTTP_ADDRESS": "127.0.0.1:9180",
                         "OAUTH2_PROXY_UPSTREAMS": f"{ECHO}/", "OAUTH2_PROXY_REDIS_CONNECTION_URL": REDIS_URL,
                         "OAUTH2_PROXY_COOKIE_REFRESH": "3s", "OAUTH2_PROXY_WHITELIST_DOMAINS": "localhost:9180",
                         "OAUTH2_PROXY_BACKEND_LOGOUT_URL": f"{PUBLIC}/oauth2/sessions/logout?id_token_hint={{id_token}}"}
            procs.append(subprocess.Popen([O2P_BIN, "--config", str(ROOT / "oauth2-proxy/customer.cfg")], env=proxy_env,
                                          stdout=open(WORK / "oauth2-proxy.log", "w"), stderr=subprocess.STDOUT))
            wait_for(f"{PROXY}/ping")
            site = httpx.Client(timeout=20)
            verifier = TokenVerifier(issuer=PUBLIC, audience="atoloans-api")

            response = httpx.get(f"{PROXY}/me")
            check("proxy: an API call without a session gets 401, not a redirect", response.status_code == 401, response.status_code)
            url, page = follow(site, f"{PROXY}/account", stop_at=())
            check("proxy: a page visit without a session goes to the login page", url.startswith(f"{AUTH}/login?"), url[:120])
            url, page = enter_code(site, page, stop_at=())
            echoed = page.json() if page is not None and page.headers.get("content-type") == "application/json" else {}
            check("proxy: after sign-in the browser is back on the page it asked for", echoed.get("path") == "/account", url[:120])
            cookie = next((c for c in site.cookies.jar if c.name == "atoloans_session"), None)
            flags = {k.lower(): v for k, v in (cookie._rest if cookie else {}).items()}  # attributes the jar kept
            check("proxy: session cookie is HttpOnly and SameSite=Strict, and holds no token (Redis does)",
                  cookie is not None and "httponly" in flags and (flags.get("samesite") or "").lower() == "strict"
                  and len(cookie.value) < 400, (flags, len(cookie.value) if cookie else None))
            forwarded = echoed.get("headers", {})
            access_header = forwarded.get("X-Forwarded-Access-Token", "")
            principal = asyncio.run(verifier.verify(access_header)) if access_header else None
            check("proxy: the service receives a valid access token (reverse-proxy mode)",
                  principal is not None and principal.email == EMAIL and principal.typ == "customer")
            check("proxy: no ID token is passed as Authorization", "Authorization" not in forwarded, list(forwarded))

            auth = site.get(f"{PROXY}/oauth2/auth")
            first = auth.headers.get("x-auth-request-access-token", "")
            check("proxy: /oauth2/auth (nginx auth_request) answers 202 with the access token",
                  auth.status_code == 202 and asyncio.run(verifier.verify(first)).sub == principal.sub, auth.status_code)
            check("proxy: /oauth2/auth without a session is 401", httpx.get(f"{PROXY}/oauth2/auth").status_code == 401)

            time.sleep(4)  # past cookie_refresh (3s in this test)
            refreshed = site.get(f"{PROXY}/oauth2/auth").headers.get("x-auth-request-access-token", "")
            check("proxy: the session refreshes to a new access token", refreshed and asyncio.run(verifier.verify(refreshed)).claims["jti"]
                  != asyncio.run(verifier.verify(first)).claims["jti"])

            time.sleep(4)
            import concurrent.futures
            cookies = dict(site.cookies)
            with concurrent.futures.ThreadPoolExecutor(10) as pool:
                statuses = list(pool.map(lambda _: httpx.get(f"{PROXY}/oauth2/auth", cookies=cookies).status_code, range(10)))
            check("proxy: 10 requests refreshing at once all succeed", statuses == [202] * 10, statuses)
            time.sleep(4)
            after = site.get(f"{PROXY}/oauth2/auth")
            check("proxy: the session survives concurrent refreshes (no refresh-token reuse)",
                  after.status_code == 202 and asyncio.run(verifier.verify(after.headers["x-auth-request-access-token"])), after.status_code)

            site.get(f"{PROXY}/oauth2/sign_out")
            check("proxy: after sign-out /oauth2/auth is 401", site.get(f"{PROXY}/oauth2/auth").status_code == 401)
            url, page = follow(site, authorize_url(pkce()[1], secrets.token_urlsafe(16), secrets.token_urlsafe(16)))
            check("proxy: sign-out also ended the Hydra session (login form again)", url.startswith(f"{AUTH}/login?"), url[:120])
            o2p_log = (WORK / "oauth2-proxy.log").read_text()
            check("proxy: no tokens or secrets in its log", CLIENT_SECRET not in o2p_log and first not in o2p_log and refreshed not in o2p_log)
        else:
            print("SKIP oauth2-proxy (set O2P_BIN and REDIS_URL)")

        log = (WORK / "auth.log").read_text()
        check("no token or code values in the auth service log", CLIENT_SECRET not in log and access not in log)
    finally:
        browser.close()
        for proc in procs:
            proc.terminate()
        for proc in procs:
            proc.wait(timeout=10)
        if DEALER_HUB_DIR:
            psql(f"DELETE FROM dealer_users WHERE user_id = '{DEALER_USER_ID}'", db="dealerhub")
            for table in ("auth_challenges", "auth_second_factor", "auth_passkeys"):
                psql(f"DELETE FROM {table} WHERE subject = '{DEALER_USER_ID}'")
            psql(f"DELETE FROM dealerships WHERE dealer_id = '{DEALER_ID}'", db="dealerhub")
        psql(f"DELETE FROM customer_login_codes WHERE email = '{EMAIL}'")
        psql(f"DELETE FROM users WHERE email = '{EMAIL}'")
        subprocess.run(["dropdb", "-h", "localhost", "--if-exists", DB], check=False)
    print(f"{'END-TO-END OK' if not failures else f'{failures} FAILED'}")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
