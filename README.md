# atoloans-auth

Sign-in for Atoloans. [Ory Hydra](https://github.com/ory/hydra) (open source, OpenID Certified)
is the OAuth 2.0 / OpenID Connect provider: `/oauth2/auth`, `/oauth2/token`, refresh tokens,
JWKS, discovery, logout. This service is Hydra's **login, consent and logout provider**: the
pages where people sign in, and the decision about who they are and what goes in their tokens.

```
browser ──► app (oauth2-proxy, step 2d) ──► Hydra /oauth2/auth ──► atoloans-auth /login
                                                  customers: email → 6-digit code   ┐
                                                  dealers: email + password,        ├ accept login
                                                           checked by dealer-hub    ┘
            Hydra ◄──────────────────────────────────────────────── 303 to Hydra
            Hydra ──► atoloans-auth /consent  (our own apps: no screen; claims into the tokens)
app ◄── code ── Hydra;  app ──► Hydra /oauth2/token (code + PKCE verifier) ──► access, ID and refresh tokens
services check the access token (ES256 JWT, 5 minutes) against Hydra's JWKS
```

Today:
- **customers** (email code), for clients in `CUSTOMER_CLIENTS`;
- **dealers** (email and password, then a passkey), for clients in `DEALER_CLIENTS`.

Dealer passwords stay in dealer-hub-backend until dealer accounts are redesigned (several users
per dealership, roles, a second factor: auth plan step 5). atoloans-auth checks them through
dealer-hub's `/internal/auth` routes. Only atoloans-auth's own service token (scope `dealers:authenticate`) may
call those routes, and dealer-hub throttles failed sign-ins per email and per browser address.

## Dealer passkeys and password reset (auth plan step 5b)

After dealer-hub accepts the password, the login isn't accepted yet. A row in
`auth_challenges` (bound to Hydra's `login_challenge`) records who passed it, and the
browser only carries that row's id.

- **Has a passkey:** a WebAuthn assertion with only their passkeys allowed. On success the
  sign count is updated (a count that goes backwards, a cloned authenticator, fails) and
  the login is accepted with `amr` `["pwd","hwk"]`.
- **No passkey yet:** the first time, they get a setup deadline of
  `DEALER_PASSKEY_GRACE_DAYS` (14). Until then they can choose *Later*: the login is
  accepted with `amr` `["pwd"]`, and Hydra remembers it no longer than the deadline. After
  it, setup is required.
- **Setup:** a 6-digit code is emailed (10 minutes, 5 tries, one every 30 seconds and 5 an
  hour, HMAC-stored like customer codes). Then a WebAuthn registration (a discoverable
  credential and user verification where the device can, none already registered). Adding
  a passkey **ends every earlier Hydra session** of the dealer, so any browser Hydra still
  remembers signed in with the passkey. That is why a remembered dealer with a passkey goes
  straight back.
- **Lost passkey:** the dealership's owner resets it in Dealer Hub. dealer-hub calls
  `DELETE /internal/users/{id}/passkeys`, which removes their passkeys, starts a fresh setup
  period and ends their sessions.
- **Relying party:** RP ID is `WEBAUTHN_RP_ID`, else `PUBLIC_URL`'s host; the expected origin
  is the page's own (`PUBLIC_URL`, or the site's when signing in on its address, below).

## Sign-in on the sites' own addresses

With `DEALER_SIGNIN_URL` / `STAFF_SIGNIN_URL` set (e.g. `https://dealer.<domain>/signin`),
people never see `auth.<domain>`: Hydra still sends every sign-in to `PUBLIC_URL/login`, which
sends a dealer or staff sign-in on (303) to its site's `/signin`. That site's ingress passes
`/signin` here with the site's `Host`, and `app/core/sites.py` serves the sign-in pages under
the prefix: the forms, passkey steps, password reset and staff invite, never `/internal`,
consent or logout (404). A form must be posted from the same site's origin. Reset and invite
emails link to the site's address. Customers still sign in on `PUBLIC_URL`.

Passkeys then need `WEBAUTHN_RP_ID` set to the parent domain the sites and `auth.<domain>`
share (e.g. `atoloans.com`). Changing the RP ID orphans every passkey already made: dealers set
theirs up again, and staff need a reset (a new invite).
- **Pages:** server-rendered (`templates/passkey*.html`). The ceremony runs in
  `static/passkey.js`, with no inline script, so the CSP is unchanged.

Password reset: *Forgot your password?* on the dealer form leads to `/reset`.
- **The request:** the email with Turnstile (`action` `reset`). The answer is always the
  same, and dealer-hub's lookup and the email happen after the response, so neither the
  words nor the timing say whether the email has an account.
- **The link:** `/reset/{token}`. The 32-byte token is stored as SHA-256 only, works once,
  for 30 minutes. At most 3 links an hour per email and 10 per requesting address, counted
  over links actually sent.
- **Setting the password:** dealer-hub sets it and its rules apply; its 422 detail is shown.
  Every open link of the user is spent, and every Hydra session ends.
- **The passkey:** still asked for at the next sign-in.

## Atoloan staff (auth plan step 5c)

Staff sign in to the staff admin site with **their email and password, then a passkey of
theirs**. Neither alone is enough: on a shared computer, a coworker's saved passkey is no
way in without the coworker's password.
Their Hydra client is `staff-web` (`STAFF_CLIENTS`); their tokens are for the admin API only
(audience `atoloans-admin-api`, `typ` `staff`, `roles` `["staff"]`, `sub` `STF-…`). Dealer
tokens never carry an admin role any more.

- **Sign-in:** email and password (bcrypt in `auth_staff.password_hash`; at least 12
  characters, at most 72 bytes). Wrong passwords are throttled like dealers': 5 per email and
  address, 50 per email, in 15 minutes (`auth_staff_login_failures`, so every replica counts
  them). A deactivated staff member gets the same answer as a wrong password. Then *Use my
  passkey*, offering only that staff member's passkeys (user verification required: PIN,
  fingerprint or face); the passkey must belong to the staff member whose password was
  right. Accepted with `amr` `["pwd", "hwk"]`. A browser Hydra remembers goes straight back
  if the staff member is still active.
- **Invites:** a staff member is created by another staff member on the admin site (through
  dealer-hub's admin API) or by `scripts/create_staff.py`. They get a single-use link,
  `/staff/invite/{token}` (`STAFF_INVITE_HOURS`, 72; SHA-256 stored only). On it they choose
  their password and create their passkey (discoverable, user verification required) in one
  step, then go to `ADMIN_SITE_URL`.
- **Forgotten password or lost passkey:** another staff member resets their sign-in: the
  password is cleared, their passkeys are removed, their sessions end and a new invite is
  emailed, which sets both again. There's no self-service reset for staff. Nobody can reset
  or deactivate themselves, and the last active staff member can't be deactivated.
- **Bootstrap and today's admins:** the dealer users with `is_admin` become staff. Export
  them with dealer-hub's legacy-admin script (CSV `email,name`), then:

  ```bash
  python scripts/create_staff.py --csv admins.csv          # or --email ana@atoloans.com --name "Ana Ruiz"
  ```

  It skips emails that are already staff, prints each invite link, and emails it when
  `SES_FROM_EMAIL` is set.

Services check the access tokens with [`client/`](client/README.md) (`atoloans-auth-client`). Browsers reach them through the gateway below. Next in step 2: the Kubernetes manifests.

## Tokens

| Token | Lifetime | Contents |
|---|---|---|
| Access, customer (JWT, ES256) | 5 min | `iss`, `sub` (account id), `aud` (`atoloans-api`), `scp`, `typ` = `customer`, `email` |
| Access, dealer (JWT, ES256) | 5 min | `sub` = the user (`USR-…`), `aud` (`atoloans-dealer-api`), `typ` = `dealer`, `dealer_id` (their dealership), `dealer_role` (`owner`, `manager` or `staff`), `email`, `roles` (`dealer`) |
| Access, staff (JWT, ES256) | 5 min | `sub` = the staff member (`STF-…`), `aud` (`atoloans-admin-api`), `typ` = `staff`, `email`, `name`, `roles` (`staff`) |
| ID (JWT, ES256) | 5 min | `sub`, `nonce`, `amr` (`["otp"]` customers; dealers `["pwd","hwk"]` with a passkey, `["pwd"]` during the setup period), `typ`, `email`; customers `email_verified`; dealers `dealer_id`, `dealer_role`, `name`; staff `amr` `["hwk"]`, `name` |
| Refresh (opaque) | 12 h | Rotates on every use; reusing an old one revokes the whole chain |

Each app's tokens carry its own audience, so a customer token is refused by the dealer API and
the reverse. Hydra's settings are in `hydra/hydra.yml`:
- PKCE (S256) required for every client;
- strict refresh rotation;
- custom claims at the top level only.

Accounts are re-checked at every sign-in and every consent. A closed, disabled or deactivated
account gets no new tokens, even from a browser Hydra remembers.

## Gateway: oauth2-proxy per site

`oauth2-proxy/customer.cfg` and `oauth2-proxy/dealer.cfg` configure oauth2-proxy v7.15.6 as
each site's backend-for-frontend.

**What it does:**
- runs the code flow with PKCE against Hydra, server-side;
- keeps the access, ID and refresh tokens in Redis (Valkey locally);
- gives the browser only an HttpOnly, `SameSite=Strict` session cookie. Its name is
  `__Host-atoloans` / `__Host-atoloans-dealer` in AWS.

**On each request:** ingress-nginx asks the proxy's `/oauth2/auth` (`auth-url`).
- With a session, the answer is 202 with `X-Auth-Request-Access-Token`, which nginx passes
  on to the service.
- Without one, the answer is 401: API routes never get a redirect.

The ID token is never forwarded, and services would refuse it.

**Refresh:** the session refreshes the 5-minute access token after 4 minutes. oauth2-proxy
locks the session while refreshing, so parallel requests never reuse a refresh token. A reused
one would make Hydra revoke the session.

**Sign-out:** `/oauth2/sign_out` deletes the session and also ends the Hydra session,
server-side, with the ID token as the hint.

| | Customer | Dealer | Staff |
|---|---|---|---|
| Hydra client | `customer-web` | `dealer-web` | `staff-web` |
| Port (local) | 4180 | 4181 | 4182 |
| Access-token audience | `atoloans-api` | `atoloans-dealer-api` | `atoloans-admin-api` |
| API routes (401, no redirect) | `/me`, `/findback`, `/applications…` | everything | everything |

`docker compose up` starts the three proxies with Valkey. The end-to-end script runs the customer
proxy against real Hydra, with `O2P_BIN` and `REDIS_URL` set. It checks:
- sign-in through the proxy;
- the cookie's flags;
- what the service receives in both modes;
- 401s for API calls;
- refresh, including 10 requests refreshing at once;
- that sign-out ends both sessions.

## Service tokens (auth plan step 4)

Services call each other with 5-minute access tokens from Hydra, not shared secrets. Each
service is a Hydra client (`hydra/clients.json`, client credentials grant, `client_secret_basic`)
allowed only the audiences and scopes it needs:

| Client | Calls | Audience | Scopes |
|---|---|---|---|
| `atoloan-api` | rate-sheets | `atoloans-rate-sheets` | `ratesheets:parse`, `ratesheets:ingest` |
| `dealer-hub` | atoloan-api | `atoloans-api` | `creditunions:read`, `creditunions:write`, `ratesheets:upload`, `loanapplications:read`, `customers:admin` |
| `dealer-hub` | bank-finder | `atoloans-bank-finder` | `softpull:run`, `creditreports:read` |
| `dealer-hub` | this service | `atoloans-auth` | `sessions:revoke`, `passkeys:read`, `passkeys:reset`, `staff:read`, `staff:manage` |
| `bank-finder` | dealer-hub | `atoloans-dealer-api` | `banknetwork:read` |
| `atoloans-auth` | dealer-hub | `atoloans-dealer-api` | `dealers:authenticate` |

A service token has no `typ` and its `sub` is the client id, so a person's token never passes
for one. When dealer-hub acts for a dealer it also forwards the dealer's own access token in
`X-Dealer-Access-Token`; the target takes `dealer_id` and roles only from that. Hydra v26 has
no token exchange (RFC 8693), so the dealer's token itself is the proof. See `client/README.md`.

## Endpoints (this service)

| Path | What it does |
|---|---|
| `GET /login?login_challenge=` | The app's sign-in form (customer email, or dealer email and password); a browser Hydra remembers goes straight back, after checking the account is still active. Remembered as another kind of account (it signed in to another of our sites: customer, dealer or staff), that browser's Hydra login session is ended (by its `sid`, no other browser's) and the browser is sent back to Hydra's own authorization URL, so this site's sign-in form appears instead of a refusal |
| `POST /login/email` | Customers: Turnstile, then email a code (5 per hour per email) |
| `POST /login/code` | Customers: check the code (5 tries per code, 10 per day per email), accept the login with Hydra |
| `POST /login/dealer` | Dealers: dealer-hub checks the password, then the passkey step (not accepted yet) |
| `POST /login/passkey/verify` | Dealers with a passkey: check the WebAuthn assertion, accept the login |
| `POST /login/passkey/later` | No passkey, within the setup period: accept the login without one |
| `POST /login/passkey/setup` | No passkey: email a 6-digit setup code |
| `POST /login/passkey/code` | Check the setup code, then the passkey creation page |
| `POST /login/passkey/register` | Check and store the new passkey, end every earlier session, accept the login |
| `GET`, `POST /reset` | Dealers: ask for a password reset link (Turnstile; the same answer for every email) |
| `GET`, `POST /reset/{token}` | Dealers: choose a new password with a live link |
| `GET /consent?consent_challenge=` | Our own clients only (`skip_consent`); re-checks the account; sets token claims |
| `GET /logout?logout_challenge=` | Accepts and returns to Hydra |
| `GET /error` | Hydra's error page |
| `POST /internal/users/{user_id}/revoke-sessions` | dealer-hub's service token only (scope `sessions:revoke`), from inside the cluster (404 through the ingress): ends every Hydra session of a dealer user after a password change or reset, a role change, or a deactivation (of the user or their dealership). Revokes the consent sessions (refresh tokens) and login sessions; a JWT access token already issued lasts until it expires (5 min) |
| `POST /internal/passkeys/status` | dealer-hub (scope `passkeys:read`): `{"user_ids": [...]}` (at most 200 `USR-…`) → `{id: {passkeys, enroll_deadline}}` for its user list |
| `DELETE /internal/users/{user_id}/passkeys` | dealer-hub (scope `passkeys:reset`): remove the user's passkeys, start a fresh setup period, end their sessions |
| `POST /login/staff` | Staff: check the email and password (throttled), then the passkey step |
| `POST /login/staff/verify` | Staff: check the passkey is theirs (user verified), accept the login |
| `GET`/`POST /staff/invite/{token}` | A new staff member chooses a password and creates their passkey (single use, 72 h) |
| `GET /internal/staff` | dealer-hub (scope `staff:read`): `[{staff_id, email, name, active, created_at, last_login_at, passkeys}]` |
| `POST /internal/staff` | dealer-hub (scope `staff:manage`): `{email, name, actor}` → 201, the invite is emailed; 409 for a taken email; 502 if the email fails (the staff member stays: reset to resend) |
| `PATCH /internal/staff/{staff_id}` | dealer-hub (scope `staff:manage`): `{active, actor}`; 409 for deactivating yourself or the last active staff member; deactivating ends their sessions |
| `POST /internal/staff/{staff_id}/reset` | dealer-hub (scope `staff:manage`): `{actor}` → 204: clears their password, removes their passkeys, ends their sessions, emails a new invite; 409 for yourself |
| `GET /health`, `GET /health/ready` | Liveness; readiness checks the database and Hydra |

Every page: `Cache-Control: no-store`, `Referrer-Policy: same-origin` (challenges are in URLs; not `no-referrer`, which makes Chrome post `Origin: null`),
a strict CSP, no framing. Form posts are refused unless `Origin` is this service's own.

## Database

The shared atoloan PostgreSQL: reads and writes `users` and `customer_login_codes`, whose
schema atoloan-backend owns (`scripts/run_migrations.py`). This service is the only one that
issues and checks sign-in codes. Hydra keeps its own data in a separate database (`hydra`).

Dealer passkeys and resets, in the same database (schema also atoloan-backend's):

| Table | What it holds |
|---|---|
| `auth_passkeys` | one row per passkey: `subject` (`USR-…`), `credential_id` (unique), COSE `public_key`, `sign_count`, `transports`, `aaguid` |
| `auth_second_factor` | `subject` → `enroll_deadline`, set the first time a dealer without a passkey signs in |
| `auth_challenges` | sign-ins in progress (`passkey_login`, `passkey_register`) and setup codes (`enroll_code`), bound to the Hydra `login_challenge`; expire within 15 minutes |
| `auth_password_resets` | SHA-256 of each reset token, its user and email, expiry, when used, the requesting address |
| `auth_staff` | staff members: `staff_id` (`STF-…`, from `auth_staff_id_seq`), email (unique in any case), name, active, `last_login_at`, `created_by` |
| `auth_staff_invites` | SHA-256 of each invite token, its staff member, expiry, when used |

`auth_passkeys` holds staff passkeys too (`subject` `STF-…`). `auth_challenges` also holds
staff sign-ins (`staff_login`, subject `''` until the passkey answers) and invite
registrations (`staff_register`, bound to the invite).

## Local development

```bash
python3.12 -m venv .venv && .venv/bin/pip install -r requirements.txt
cp .env.example .env
# Hydra: download the release binary (https://github.com/ory/hydra/releases, v26.2.0)
createdb -h localhost hydra
DSN="postgres://$USER@localhost:5432/hydra?sslmode=disable" hydra migrate sql up -e --yes
DSN="postgres://$USER@localhost:5432/hydra?sslmode=disable" hydra serve all --dev -c hydra/hydra.yml
.venv/bin/python scripts/hydra_keys.py        # ES256 signing keys, before the first token
CUSTOMER_WEB_CLIENT_SECRET=... .venv/bin/python scripts/hydra_clients.py
.venv/bin/uvicorn app.main:app --reload --port 8004
```

Or `docker compose up` (Hydra image pinned by digest; see `docker-compose.yml`).

Without `APP_ENV`, sign-in codes are logged (`DEV email for …`) instead of emailed and
Turnstile is skipped. With `APP_ENV` set, missing `TURNSTILE_SECRET_KEY`, `SES_FROM_EMAIL` or
`CUSTOMER_AUTH_SECRET` refuses sign-in instead of skipping.

Ports: dealer-hub-backend 8000, atoloan-backend 8001, rate-sheets 8002, bank-finder 8003,
this service 8004, Hydra 4444 (public) and 4445 (admin).

## Tests

```bash
.venv/bin/python -m pytest -q --ignore=tests/integration   # Hydra and the DB faked (what CI runs)
.venv/bin/python -m pytest -q                              # + the sign-in code service on local Postgres
(cd client && pip install -e ".[test]" && python -m pytest -q)   # the services' token library
HYDRA_BIN=/path/to/hydra DEALER_HUB_DIR=../atoloan-dealer-hub-backend \
  O2P_BIN=/path/to/oauth2-proxy REDIS_URL=redis://localhost:6379 \
  .venv/bin/python scripts/e2e.py                          # real Hydra (+ real dealer-hub), full browser flow
```

`scripts/e2e.py` runs Hydra on a throwaway database and checks, end to end:
- sign-in, the code and consent;
- the tokens: ES256, issuer, audience, claims, lifetimes;
- refresh rotation and reuse revocation;
- a replayed authorization code is refused and revokes what it issued;
- PKCE is required, and `plain` is refused;
- the CSRF guard and security headers;
- a remembered browser, a disabled account, and logout;
- dealers, with `DEALER_HUB_DIR`:
  - a wrong and a right password;
  - dealer claims, and the dealer audience (a dealer token is refused for the customer API);
  - a deactivated dealer is turned away;
  - dealer-hub logs the caller;
  - no password or service token appears in any log.

## Configuration

| Variable | Default | Purpose |
|---|---|---|
| `PG*` / `DATABASE_URL` | localhost / atoloan | shared atoloan database |
| `HYDRA_ADMIN_URL` | http://localhost:4445 | Hydra admin API (never exposed outside the cluster) |
| `PUBLIC_URL` | http://localhost:8004 | this service's origin (CSRF check, Turnstile hostname) |
| `APP_ENV` | — | dev / uat / prod; empty = local fallbacks |
| `CUSTOMER_AUTH_SECRET` | — | HMAC key for stored sign-in codes |
| `TURNSTILE_SITE_KEY` / `TURNSTILE_SECRET_KEY` | — | Cloudflare Turnstile on the email step |
| `SES_FROM_EMAIL` / `AWS_REGION` | — / us-east-2 | sign-in code email |
| `CUSTOMER_CLIENTS` | customer-web | Hydra clients whose users sign in with an email code |
| `DEALER_CLIENTS` | dealer-web | Hydra clients whose users sign in with a dealer password |
| `DEALER_HUB_URL` | http://localhost:8000 | dealer-hub-backend (`/internal/auth`) |
| `AUTH_ISSUER` | http://localhost:4444 | Hydra's issuer: its token endpoint and keys, for service tokens |
| `AUTH_CLIENT_ID` / `AUTH_CLIENT_SECRET` | atoloans-auth / — | this service's own Hydra client (calls to dealer-hub); unset secret = dealer sign-in unavailable |
| `AUTH_TOKEN_URL` / `AUTH_JWKS_URL` | — | only where the issuer URL isn't reachable (docker compose) |
| `LOGIN_REMEMBER_SECONDS` | 43200 | how long Hydra remembers a sign-in |
| `DEALER_PASSKEY_GRACE_DAYS` | 14 | how long a dealer may put off setting up a passkey |
| `STAFF_CLIENTS` | staff-web | Hydra clients whose users are Atoloan staff (password, then passkey) |
| `ADMIN_SITE_URL` | http://localhost:5176 | where a staff invite sends the new staff member |
| `STAFF_INVITE_HOURS` | 72 | how long a staff invite link works |
| `DEALER_SIGNIN_URL` | (unset) | dealers sign in here, e.g. `https://dealer.<domain>/signin` (see above) |
| `STAFF_SIGNIN_URL` | (unset) | staff sign in here, e.g. `https://admin.<domain>/signin` |
| `WEBAUTHN_RP_ID` | `PUBLIC_URL`'s host | the domain passkeys belong to: the sites' shared parent when they host sign-in |
| `ENABLE_DOCS` | false | expose `/docs` |
