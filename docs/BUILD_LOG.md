# Build Log

## Phase 0 — Skeleton and Docker Compose

### What Was Built
- Monorepo layout with separate Python packages (`auth_service`, `notes_service`, `billing_service`) and a shared `sso_client` package stub (`shared/sso_client`).
- Typed `pydantic-settings` configuration per service with `env_prefix` isolation (`AUTH_`, `NOTES_`, `BILLING_`) and separate `public_url` vs `internal_url` settings.
- Synchronous SQLAlchemy 2.0 DB wiring (`pool_pre_ping=True`, `SessionLocal`, `get_db`, `check_db_connection`) and `GET /health` on all three services.
- Multi-service `Dockerfile`s (`python:3.13-slim`, non-root `appuser`, `auth_keys` directory ownership, built-in Python `HEALTHCHECK`) and `docker-compose.yml` (`postgres:16-alpine` + `depends_on: service_healthy`).
- Root `pyproject.toml` (`ruff` with security rules `S` + `pytest --import-mode=importlib`), GitHub Actions CI (`.github/workflows/ci.yml`), `.env.example`, `.gitignore`, `.dockerignore`, and `README.md`.

### Edge Cases & Fixes
- **Cookie isolation on localhost:** Distinct hostnames (`auth.localhost`, `notes.localhost`, `billing.localhost`) are used because browsers scope cookies by hostname, not port.
- **Package collision prevention:** Services are named `auth_service`, `notes_service`, and `billing_service` (not `app`) and `pytest` uses `--import-mode=importlib` so multi-service in-process tests can run in one Python process.
- **Docker Compose port/network recovery:** Recreating the stack with `docker compose down && docker compose up -d --wait` cleared a stale container created during an earlier port-conflict failure (`address already in use` on `8002`) so all containers attached to the Compose network and bound host ports cleanly.

### Tests
- `services/auth/tests/test_health.py`: verifies `GET /health` (`200` + real PostgreSQL `SELECT 1`) and env var config loading.
- `services/notes/tests/test_health.py`: verifies `GET /health` and env var config loading.
- `services/billing/tests/test_health.py`: verifies `GET /health` and env var config loading.

## Phase 1 — Database Schema, Migrations, and Seed

### What Was Built
- SQLAlchemy 2.0 models across 3 isolated PostgreSQL schemas (`auth`, `notes`, `billing`).
- Per-service Alembic migrations with `version_table_schema` + `include_name` isolation so each service keeps its own `alembic_version` table inside its own schema.
- Argon2id password hashing and SHA-256 + `hmac.compare_digest` token/secret hashing in `auth_service/security.py`.
- Idempotent seed (`auth_service/seed.py`) creating `notes` and `billing` products and 3 demo users (`Uday`, `Rahul`, `Amit`) with deterministic UUIDs.

### Edge Cases Covered
- Migrations cleanly upgrade from empty, downgrade to `base`, and re-upgrade.
- Duplicate emails and duplicate `(user_id, product_id)` access grants fail at the DB constraint level (`IntegrityError`).
- Seed runs multiple times without duplicating products, users, or access rows.

### Tests
- `services/auth/tests/test_models_and_seed.py`: migration up/down/up, unique email & `(user_id, product_id)` constraints, and seed idempotency.
- `services/notes/tests/test_migrations.py`: migration up/down/up.
- `services/billing/tests/test_migrations.py`: migration up/down/up.

## Phase 2 — Registration, Login, Rate Limiting, CSRF, and Admin CLI

### What Was Built
- Server-rendered Jinja2 UI (`/register`, `/login`, `/`) with a single shared CSS file (`shared/static/styles.css`) mounted at `/static`.
- Double-submit CSRF protection (`auth_csrf` cookie + hidden `csrf_token` form field compared with `hmac.compare_digest`).
- Argon2id registration (`min_password_length=8`, case-insensitive lowercase email normalization) and timing-equalized authentication (`burn_password_timing` when email doesn't exist).
- Central `auth_sessions` creation storing only SHA-256 token hash in PostgreSQL and setting host-only `HttpOnly`, `SameSite=Lax` `auth_session` cookie (8-hour default TTL).
- DB-backed login rate limiting (`5` failures per `15` minutes per `(email, ip)` returning `429`).
- Admin CLI (`python -m auth_service.cli`) supporting `create-user`, `grant`, `revoke`, `list-access`, and `cleanup-expired`.

### Edge Cases Covered
- Duplicate or mixed-case emails handled cleanly.
- Unknown email and wrong password return identical `401` status and identical message (`Invalid email or password.`).
- Expired `auth_sessions` rows are treated as logged out.
- Missing or mismatched CSRF token returns `403`.
- Rate limit lockout (`429`) and automatic recovery once the 15-minute window passes.

### Tests
- `services/auth/tests/test_auth_phase2.py`: registration, login, Argon2id storage check, cookie flags, duplicate email, identical generic errors, expired session, rate limit lockout/recovery, CSRF rejection, and Admin CLI lifecycle.

## Phase 3 — The `/authorize` Endpoint

### What Was Built
- `GET /authorize` (`auth_service/routers/oidc.py` + `services/oidc.py`) implementing OIDC/PKCE authorization requests.
- Strict validation order: `client_id` (active product) and exact-match `redirect_uri` are checked **first** (rendering a `400` error page and never redirecting on failure); only after `redirect_uri` is trusted are `response_type=code`, `scope=openid`, `state`, `nonce`, `code_challenge`, and `code_challenge_method=S256` validated.
- Login/register resume flow via `?next=...` sanitized with `sanitize_next_path()` (only relative paths starting with a single `/`, rejecting `//`, `\`, schemes, and control chars).
- Per-product access enforcement (`user_product_access`) returning a friendly `403` "No access" page without issuing a code.
- Short-lived (60s) single-use authorization code stored as SHA-256 hash in `auth.authorization_codes`.

### Tests
- `services/auth/tests/test_authorize_phase3.py`: logged-out login+resume flow, hashed code storage + 60s expiry, invalid client/redirect/inactive product refusal without redirect, invalid PKCE (`plain`) & missing params, no-access user `403`, and open-redirect sanitization.

## Phase 4 — `/token`, Signing Keys, JWKS, and `/userinfo`

### What Was Built
- RS256 keypair management (`auth_service/keys.py`): auto-generates a 2048-bit RSA keypair on first run with `0o600` permissions and `kid` derived from the public key's SHA-256 fingerprint.
- `GET /.well-known/jwks.json` and `GET /.well-known/openid-configuration` discovery endpoints.
- `POST /token`: authenticates the product client (`client_id` + `client_secret` via `hmac.compare_digest`), atomically redeems `authorization_codes` in one SQL `UPDATE ... WHERE used_at IS NULL AND expires_at > now() RETURNING ...`, verifies PKCE `S256`, records `(sid, product_id)` in `auth.session_clients`, and returns RS256 `id_token` + 5-min `access_token` with `Cache-Control: no-store`.
- `GET /userinfo`: verifies the Bearer RS256 `access_token` (`token_use="access"`) and returns `sub`, `email`, `name`, and active authorized `products`.

### Tests
- `services/auth/tests/test_token_jwks_userinfo_phase4.py`: discovery/JWKS, full exchange + JWKS signature verification, replay rejection, 5-thread concurrent redemption (exactly 1 winner), wrong client secret, wrong redirect_uri, cross-client code rejection, wrong PKCE verifier, expired code, tampered/HS256/ID-token rejection at `/userinfo`, and per-user product filtering.

## Phase 5 — Shared `sso_client` Library and Notes App

### What Was Built
- `shared/sso_client` package:
  - `AppSessionMixin` & `LoginTransactionMixin` (`sso_client/models.py`) shared by product schemas without duplicating column definitions.
  - `JWKSCache` (`sso_client/jwks.py`) caching Auth's RS256 public keys and refreshing once when an unknown `kid` is encountered.
  - `SSOClient` (`sso_client/client.py`) & `create_sso_router` (`sso_client/router.py`): PKCE `S256` transaction creation, single-use `DELETE ... RETURNING` transaction consumption, injectable `http_client_factory`, RS256 ID token verification (`iss`, `aud`, `exp` with 30s leeway, `nonce`), `/userinfo` lookup, local `app_sessions` creation, `require_user` dependency, and `build_nav_products()`.
- Notes app (`notes_service`):
  - `GET /`, `GET /notes`, `POST /notes`, `GET /notes/{id}` protected by `require_notes_user`.
  - Owner-filtered queries returning `404` when another user requests a note.
  - Server-rendered templates with nav bar showing user email, authorized product links, and Logout.

### Tests
- `services/notes/tests/test_notes_sso_phase5.py`: full E2E Notes login via Auth, deep link `/notes/{id}` preservation, cross-user `404`, silent re-login on expired product session, unknown-`kid` JWKS refresh, forged `state`, single-use transaction rejection, external `return_to` sanitization, tampered ID token rejection, and friendly `502` when Auth is unreachable.

## Phase 6 — Billing App and Cross-Product SSO

### What Was Built
- Billing service (`billing_service`) using the exact same `sso_client` package and `AppSessionMixin` / `LoginTransactionMixin`.
- Invoice list (`/invoices`), create invoice (`POST /invoices`), and owner-filtered invoice detail (`/invoices/{id}` returning `404` for other users).
- Idempotent Billing seed (`billing_service/seed.py`) seeding demo invoices for Uday (`INV-0042` at `/invoices/42`, `INV-0043`) and Amit (`INV-0101`), syncing the PostgreSQL serial sequence afterward.

### Tests
- `tests/test_sso_phase6.py`: full SSO from Notes to Billing with zero second login prompt, verification of three distinct host-only cookies (`auth_session`, `notes_session`, `billing_session`), cold-start deep link to `/invoices/42`, and cross-user `404` for Amit on Uday's invoice.

## Phase 7 — Per-Product Access Matrix and Interlinking

### What Was Built
- Dynamic interlinking in Notes (`notes_list.html`) showing a deep link to Billing's `/invoices/42` **only** when `billing` is present in `user.nav_products` (from Auth `/userinfo`).
- End-to-end verification of the Uday / Rahul / Amit access matrix, Admin CLI `revoke` & `grant` flows, and dynamic 3rd-product discovery from `auth.products`.

### Tests
- `tests/test_access_matrix_phase7.py`: verifies Uday/Rahul/Amit nav links & 403 refusals (with zero unauthorized `app_sessions` created), `revoke` then re-login refusal, `grant` then re-login success, and a new `analytics` product row appearing automatically in Notes' nav.

## Phase 8 — OIDC Back-Channel Logout

### What Was Built
- Product `GET /logout` (`sso_client`): deletes local `app_sessions` row, clears product cookie, and redirects to Auth `/logout` with `client_id` and `post_logout_redirect_uri`.
- Auth `GET /logout` & `POST /logout` (`auth_service/services/logout.py`, `routers/oidc.py`):
  - Validates `client_id` and exact registered `post_logout_redirect_uri`; if invalid or missing, renders a CSRF-protected `POST /logout` confirmation form (`logout_confirm.html`).
  - Queries `auth.session_clients` for all products in the session before deleting `auth.auth_sessions`, clears `auth_session` cookie, and POSTs a signed RS256 `logout_token` (`iss`, `aud`, `iat`, `exp`, `jti`, `sid`, `events`) to each product's internal `backchannel_logout_uri`.
- Product `POST /backchannel-logout` (`sso_client`): verifies the RS256 `logout_token` (`iss`, `aud`, `events`, `jti`, `sid`, rejects `nonce` and non-RS256) and deletes all `app_sessions` rows for that `central_sid`.

### Tests
- `tests/test_logout_phase8.py`: global logout from Notes ending Billing & Auth, global logout from Billing ending Notes & Auth, forged/HS256/missing-event `logout_token` rejection, unregistered `post_logout_redirect_uri` confirmation form, CSRF `403`, idempotent logout, and Auth logout resilience when a product is unreachable.

## Phase 9 — Hardening and Cleanup

### What Was Built
- Security headers middleware (`Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: strict-origin-when-cross-origin`) on Auth, Notes, and Billing (`auth_service/hardening.py` and `sso_client/hardening.py`).
- Structured JSON access logging with `X-Request-ID` propagation that logs only `method`, `path` (never query strings, cookies, or form bodies), `status_code`, and `duration_ms`.
- Friendly HTML error pages for `404`, `403`, and `500` (never exposing stack traces).
- Product cleanup utilities (`sso_client/cleanup.py`, `notes_service.cleanup`, `billing_service.cleanup`) for expired `app_sessions` and `login_transactions`.
- Written security checklist audit in `docs/SECURITY_AUDIT.md`.

### Tests
- `tests/test_hardening_phase9.py`: verifies security headers and friendly 404 pages on all 3 services, cleanup of expired records across Auth/Notes/Billing, and that logs never contain passwords or query parameters.

## Phase 10 — End-to-End Journey, Smoke Script, and Documentation

### What Was Built
- Full-journey end-to-end test (`tests/test_e2e_full_journey_phase10.py`): registration → Notes-only access & Billing 403 refusal → Billing grant & silent SSO (3 distinct host-only cookies) → invoice creation & cold-start deep link → global logout ending all sessions.
- Copied `alembic.ini` and `alembic/` into all three Dockerfiles so `docker compose exec <svc> alembic upgrade head` works from a fresh clone.
- Live-stack smoke test script (`scripts/smoke_test.sh`).
- Complete `README.md` with Mermaid architecture & sequence diagrams, 5 user journeys, design decisions, security measures, trade-offs, future improvements, and honest AI tools attribution.
