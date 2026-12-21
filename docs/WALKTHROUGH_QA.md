# Technical Walkthrough Q&A

## Phase 0 — Skeleton and Docker Compose

1. **Why use `auth.localhost`, `notes.localhost`, and `billing.localhost` instead of `localhost:8000/8001/8002`?**
   - Cookies are scoped by domain/hostname, not by port. Three apps on `localhost` with different ports would share and overwrite each other's cookies. Separate hostnames keep each app's host-only cookies isolated.

2. **Why does every service have both `public_url` and `internal_url` in `config.py`?**
   - The browser runs on the host and uses `http://auth.localhost:8000` (which is also the JWT `iss` issuer). Inside Docker, containers cannot reach `auth.localhost`; they call `http://auth:8000` over Docker's bridge network for server-to-server calls (`/token`, JWKS, `/userinfo`, back-channel logout).

3. **Why use schema-only isolation (`auth`, `notes`, `billing`) in one Postgres instance for now?**
   - Separate schemas keep each service's tables and Alembic migration history cleanly separated while keeping local dev, Docker Compose, and in-process CI tests fast with a single database container. In production, each service should get its own restricted DB role or separate database.

4. **Why rename `app/` to `auth_service/`, `notes_service/`, `billing_service/` and enable `pytest --import-mode=importlib`?**
   - From Phase 5 onward, cross-service tests run Notes and Billing in-process against Auth in a single `pytest` run. Distinct package names prevent `sys.modules` collisions, and `--import-mode=importlib` prevents identically named test files (`test_health.py`) from colliding.

5. **Why run containers as non-root `appuser` and use `.dockerignore` + `.gitignore`?**
   - Running as non-root limits blast radius if a container is compromised. `.gitignore` keeps `.env` and `*.pem` keys out of Git, and `.dockerignore` keeps `.env`, `.git`, and `.venv` out of Docker image layers.

## Phase 1 — Database Schema, Migrations, and Seed

1. **Why store `alembic_version` inside each service's own schema?**
   - Otherwise all three services would overwrite `public.alembic_version` and corrupt each other's migration history.
2. **Why use Argon2id for passwords but SHA-256 for tokens and client secrets?**
   - Passwords are low-entropy and need slow memory-hard hashing. Session tokens, auth codes, and client secrets are high-entropy random strings, so SHA-256 + constant-time `hmac.compare_digest` is secure and fast.
3. **Why deterministic UUIDs for demo users?**
   - Product seeds (Notes and Billing) can reference Uday, Rahul, and Amit by UUID without cross-schema foreign keys or querying `auth.users`.
4. **Why store `used_at` and `expires_at` as timezone-aware UTC `DateTime(timezone=True)`?**
   - Prevents naive/aware datetime comparison bugs and timezone drift across containers or CI runners.
5. **Why `ondelete="CASCADE"` on `auth_sessions`, `authorization_codes`, and `session_clients`?**
   - Deleting a user or expired/revoked `auth_session` automatically cleans up dependent rows without orphan records.

## Phase 2 — Registration, Login, Rate Limiting, CSRF, and Admin CLI

1. **How does your CSRF protection work without a server-side CSRF table?**
   - We use the double-submit cookie pattern: `GET` generates a 256-bit `secrets` token, sets it in an `HttpOnly`, `SameSite=Lax` cookie (`auth_csrf`), and embeds it in a hidden form input. `POST` compares both in constant time with `hmac.compare_digest`. Cross-site attackers cannot read or forge matching values.
2. **Why do you run a dummy Argon2id check when an email is not found?**
   - Argon2id takes ~50-100ms, while a DB lookup returning `None` takes <1ms. Without the dummy check, an attacker could measure response latency to enumerate which emails are registered.
3. **Why rate-limit by `(email, ip)` instead of only `email` or only `ip`?**
   - Rate-limiting only by `email` lets an attacker lock out any victim's account from anywhere. Rate-limiting only by `ip` breaks shared office/campus NATs. `(email, ip)` protects accounts without locking out everyone behind the same NAT.
4. **Why does `set_cookie` omit the `domain` parameter?**
   - Omitting `domain` creates a **host-only** cookie, so `auth.localhost` cookies are never sent to `notes.localhost` or `billing.localhost` (and subdomains can't read parent cookies).
5. **How are expired sessions handled?**
   - `get_active_auth_session` filters `expires_at > utc_now()` in SQL, so expired sessions are immediately treated as logged out even before `cleanup-expired` deletes the rows.

## Phase 3 — The `/authorize` Endpoint

1. **Why must `client_id` and `redirect_uri` be validated BEFORE `state`, `scope`, or `code_challenge`?**
   - OAuth errors like `invalid_request` are returned by redirecting to `redirect_uri`. If you redirect before confirming `redirect_uri` is registered for an active `client_id`, an attacker can use `/authorize` as an open redirector.
2. **Why reject `code_challenge_method=plain` and require `S256`?**
   - `plain` sends the raw verifier in the browser URL (`code_challenge == code_verifier`), which gives zero protection if the authorization code is intercepted. `S256` sends only `BASE64URL(SHA256(verifier))`.
3. **Why does `sanitize_next_path` reject backslashes (`\`) as well as `//`?**
   - Browsers normalize `/\evil.com` into `//evil.com` (a protocol-relative redirect to an external host).
4. **Why store `code_hash` instead of the raw authorization `code`?**
   - If an attacker gains read access to the database, they cannot exchange active authorization codes at `/token`.
5. **What happens if a logged-in user visits a product they don't have access to?**
   - Auth checks `user_product_access` after login and renders a `403` "No access" page without issuing an authorization code.

## Phase 4 — `/token`, Signing Keys, JWKS, and `/userinfo`

1. **How do you prevent an authorization code from being redeemed twice under concurrent requests?**
   - We redeem it in a single atomic SQL statement: `UPDATE auth.authorization_codes SET used_at = now() WHERE code_hash = ... AND used_at IS NULL AND expires_at > now() RETURNING *`. PostgreSQL's row lock guarantees only one transaction sees `used_at IS NULL`; all concurrent callers update 0 rows and get `400 invalid_grant`.
2. **Why include `kid` in JWT headers and `/.well-known/jwks.json`?**
   - `kid` (Key ID) enables zero-downtime key rotation: clients cache JWKS and re-fetch once if they encounter an unknown `kid`.
3. **Why put `token_use="access"` and `aud=auth_public_url` on the access token, separate from the ID token?**
   - Prevents token confusion: a product's ID token (`aud=notes-client`) cannot be accepted by `/userinfo`, and an access token cannot be accepted as an ID token by a product.
4. **Why verify `alg=["RS256"]` explicitly in `jwt.decode`?**
   - Prevents algorithm-confusion attacks (`alg: none` or signing with the public key using `HS256`).
5. **Why return `Cache-Control: no-store` on `/token`?**
   - Ensures proxies and intermediaries never cache issued ID tokens or access tokens.

## Phase 5 — Shared `sso_client` Library and Notes App

1. **How do `sso_client` and the product apps share `app_sessions` and `login_transactions` without duplicating models?**
   - `sso_client` defines SQLAlchemy mixins (`AppSessionMixin`, `LoginTransactionMixin`), and each product inherits them in its own schema-bound `Base` (`notes` and `billing`), keeping migrations independent per service.
2. **Why is `login_transactions` deleted with `DELETE ... WHERE id = ... RETURNING *` during `/callback`?**
   - Guarantees a login transaction can only be used once, preventing callback replay attacks even under concurrent requests.
3. **Why does Notes return `404` instead of `403` when Rahul requests Uday's `/notes/{id}`?**
   - Returning `404` avoids confirming whether a given note ID exists at all (prevents ID enumeration).
4. **How does silent re-login work when Notes' 15-minute session expires?**
   - `require_user` sees no active `notes_session`, starts a fresh PKCE transaction, and redirects to Auth `/authorize`. Because Auth's 8-hour `auth_session` cookie is still valid, Auth immediately issues a new code without showing the login form.
5. **Why is `http_client_factory` injectable in `SSOConfig`?**
   - Production uses real `httpx.Client` over Docker DNS (`http://auth:8000`), while pytest injects `httpx.ASGITransport(app=auth_app)` to run full multi-app OIDC flows in-process without Docker.

## Phase 6 — Billing App and Cross-Product SSO

1. **Walk me through what happens when a user signed into Notes clicks the Billing link.**
   - Billing sees no `billing_session` cookie, creates a PKCE transaction in `billing.login_transactions` + `billing_tx` cookie, and redirects to Auth `/authorize`. Auth sees the user's `auth_session` cookie is already valid, checks `user_product_access` for Billing, and immediately issues a single-use code back to `billing.localhost:8002/callback` with no login form. Billing exchanges the code, verifies the RS256 ID token, calls `/userinfo`, and sets its own `billing_session` cookie.
2. **How do deep links like `/invoices/42` survive a cold logged-out start?**
   - `require_billing_user` captures `/invoices/42` in `login_transactions.return_to` before redirecting to Auth. After Auth login + callback, Billing reads `return_to` from the consumed transaction, sanitizes it with `sanitize_return_to()`, and redirects straight to `/invoices/42`.
3. **How do you guarantee no cookie is shared between Auth, Notes, and Billing?**
   - Distinct hostnames (`auth.localhost`, `notes.localhost`, `billing.localhost`), distinct cookie names (`auth_session`, `notes_session`, `billing_session`), and omitting `Domain` on `set_cookie` so every cookie is strictly host-only.
4. **Why sync `billing.invoices_id_seq` after seeding explicit ID `42`?**
   - Inserting explicit integer IDs in PostgreSQL does not advance the `SERIAL`/`IDENTITY` sequence; `setval` prevents `POST /invoices` from colliding with seeded IDs.

## Phase 7 — Per-Product Access Matrix and Interlinking

1. **If Rahul doesn't see a Billing link, what stops him from typing `http://billing.localhost:8002/invoices` directly?**
   - Billing redirects him to Auth `/authorize`, which checks `auth.user_product_access` and renders `403 No access to Billing` without issuing an authorization code. Even if he reached `/callback`, `sso_client` also verifies `product_slug` in `/userinfo` before creating a session.
2. **How do you add a third product (say Analytics) to the SSO platform?**
   - Insert a row in `auth.products` (plus `user_product_access` grants), install `shared/sso_client` in the new service, and set its `client_id` / `client_secret` env vars. Existing products automatically show the Analytics nav link on next login.
3. **What is the trade-off when an admin revokes access while a user already has a product session?**
   - Because product sessions are local and short-lived (15 minutes default), revoking access prevents any new logins/re-logins immediately, while an already-issued product session expires within its 15-minute TTL.

## Phase 8 — OIDC Back-Channel Logout

1. **How does global logout end sessions in products without sharing cookies?**
   - Auth records every product a central `sid` signed into inside `auth.session_clients`. On logout, Auth deletes the central session and sends a server-to-server `POST` with a signed RS256 `logout_token` containing `sid` to each product's `backchannel_logout_uri`. Each product verifies the token and deletes all local `app_sessions` rows with `central_sid == sid`.
2. **What happens if a product is down during back-channel logout?**
   - Auth logs the HTTP failure and still completes central logout and clears `auth_session`. As a safety net, the down product's local session expires within its short 15-minute TTL.
3. **Why does Auth show a CSRF-protected confirmation form if `post_logout_redirect_uri` is missing or invalid?**
   - Prevents open-redirect abuse and prevents third-party sites from triggering forced logouts via `<img src="http://auth.localhost:8000/logout">` (login/logout CSRF).
4. **Why must `logout_token` NOT contain a `nonce` claim?**
   - Per OIDC Back-Channel Logout 1.0, rejecting `nonce` ensures an ID token can never be replayed as a `logout_token`.

## Phase 9 — Hardening and Cleanup

1. **Why does your access logger log `request.url.path` and never `request.url.query`?**
   - OIDC `/authorize` and `/callback` pass `code`, `state`, and `nonce` in query parameters; logging `request.url.query` would leak authorization codes into log files.
2. **Why set `frame-ancestors 'none'` in CSP as well as `X-Frame-Options: DENY`?**
   - Prevents clickjacking attacks where an attacker embeds Auth's `/login` or `/authorize` inside a hidden iframe. `X-Frame-Options: DENY` covers legacy browsers while CSP `frame-ancestors` is the modern standard.
3. **How do you handle `COOKIE_SECURE` between local dev and production?**
   - Controlled by the `COOKIE_SECURE` env var (`false` for local `http://*.localhost`, `true` behind HTTPS in production so cookies are never sent over plaintext HTTP).

## Phase 10 — End-to-End Review

1. **If you had to scale this system to 10x traffic, what would you change first?**
   - Move `login_attempts` rate limiting and `auth_sessions` / `app_sessions` lookups to Redis with TTLs, put an API gateway/reverse proxy with TLS termination (`COOKIE_SECURE=true`) in front, and separate `auth` into its own database instance.
2. **Walk through how a request to `/invoices/42` works from a completely logged-out browser.**
   - Billing's `require_billing_user` sees no `billing_session`, stores `return_to="/invoices/42"` + PKCE `code_verifier` + `state` + `nonce` in `billing.login_transactions`, sets `billing_tx` cookie, and redirects to Auth `/authorize`. Auth validates `client_id` + `redirect_uri`, sees no `auth_session`, redirects to `/login?next=/authorize?...`, authenticates the user, resumes `/authorize`, checks `user_product_access`, issues a 60s hashed code, and redirects to Billing `/callback`. Billing consumes the transaction, exchanges the code at `/token`, verifies the RS256 ID token via JWKS, fetches `/userinfo`, creates `billing.app_sessions`, and redirects to `/invoices/42`.
