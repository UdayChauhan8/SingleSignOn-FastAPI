# Single Sign-On (SSO) Platform — FastAPI

A custom **OpenID Connect (OIDC) on OAuth 2.0 Authorization Code + PKCE (`S256`)** Single Sign-On system built from scratch with **FastAPI**, **SQLAlchemy 2.0**, **PostgreSQL 16**, and **Docker Compose** — no Keycloak, Auth0, Firebase Auth, or `fastapi-users`.

---

## Core Expectations Delivered

| Requirement | How It Works |
| --- | --- |
| **Registration & Password Login** | Users register and sign in on Auth (`auth.localhost:8000`) with passwords hashed using **Argon2id**. |
| **SSO Without Shared Cookies** | OIDC Authorization Code + PKCE (`S256`) flow with `RS256`-signed ID tokens verified via Auth's public JWKS (`/.well-known/jwks.json`). Each service runs on its own hostname (`auth.localhost`, `notes.localhost`, `billing.localhost`) with host-only `HttpOnly` cookies. |
| **Interlinking & Deep Links** | Each product renders links only to products the user can access, including deep links (e.g., `/invoices/42`). Clicking a link signs the user in silently if needed and lands them on the exact target page. |
| **Per-Product Access Control** | Access is stored in `auth.user_product_access` and checked at three layers: product nav links, Auth's `/authorize` & `/userinfo` endpoints, and product-local access enforcement (`403`). Admins can toggle access in `/admin`. |
| **Global Logout** | Logging out from any service ends the central Auth session and notifies all connected products via server-to-server back-channel logout (`logout_token`), clearing their local sessions. |
| **PostgreSQL + Docker Compose** | One `docker compose up --build` starts PostgreSQL 16 plus Auth, Notes, and Billing, running Alembic migrations and demo seed data automatically on startup. |
| **Automated Tests** | Unit, security, and end-to-end SSO/access/logout tests via `pytest` (run locally or in GitHub Actions CI). |

---

## Services & URLs

| Service | Role | Public URL (Browser & `iss`) | Internal Docker URL (Server-to-Server) |
| :--- | :--- | :--- | :--- |
| **Auth** | Central Identity Provider (IdP) + `/admin` | `http://auth.localhost:8000` | `http://auth:8000` |
| **Notes** | Notes product app | `http://notes.localhost:8001` | `http://notes:8001` |
| **Billing** | Billing product app | `http://billing.localhost:8002` | `http://billing:8002` |
| **PostgreSQL** | Database (`auth`, `notes`, `billing` schemas) | `localhost:5432` | `postgres:5432` |

---

## Quick Setup (From a Fresh Clone)

1. **Map local hostnames** (so browsers and `curl` isolate host-only cookies per service):
   ```bash
   echo "127.0.0.1 auth.localhost notes.localhost billing.localhost" | sudo tee -a /etc/hosts
   ```

2. **Copy `.env.example` to `.env`:**
   ```bash
   cp .env.example .env
   ```

3. **Start the full stack:**
   ```bash
   docker compose up --build
   ```
   Alembic migrations and demo data (users, products, and sample invoices) are applied automatically at container startup. *(Optional: run `./scripts/smoke_test.sh` to verify health, discovery, JWKS, and OIDC redirects.)*

4. **Open in browser:**
   - Notes: `http://notes.localhost:8001/notes`
   - Billing: `http://billing.localhost:8002/invoices`
   - Billing deep-link demo: `http://billing.localhost:8002/invoices/42`
   - Auth & Admin console: `http://auth.localhost:8000/login` and `http://auth.localhost:8000/admin`

---

## Demo Users (Demo-Only)

| User | Email | Password | Authorized Products |
| :--- | :--- | :--- | :--- |
| **Uday** | `uday@example.com` | `DemoPass123!` | **Notes + Billing** (+ Auth `/admin`) |
| **Rahul** | `rahul@example.com` | `DemoPass123!` | **Notes only** |
| **Amit** | `amit@example.com` | `DemoPass123!` | **Billing only** |

---

## Architecture & Login Flow

### System Architecture

```mermaid
flowchart LR
  Browser["Browser (Host-Only Cookies per Hostname)"]
  Auth["Auth Service (auth.localhost:8000 / auth:8000)"]
  Notes["Notes Service (notes.localhost:8001 / notes:8001)\nuses shared/sso_client"]
  Billing["Billing Service (billing.localhost:8002 / billing:8002)\nuses shared/sso_client"]
  PG[("PostgreSQL 16\nschemas: auth | notes | billing")]

  Browser -- "auth_session" --> Auth
  Browser -- "notes_session" --> Notes
  Browser -- "billing_session" --> Billing
  Notes <-- "POST /token, JWKS, /userinfo" --> Auth
  Billing <-- "POST /token, JWKS, /userinfo" --> Auth
  Auth <-- "POST /backchannel-logout" --> Notes
  Auth <-- "POST /backchannel-logout" --> Billing
  Auth --> PG
  Notes --> PG
  Billing --> PG
```

### OIDC Authorization Code + PKCE (`S256`) Login Flow

```mermaid
sequenceDiagram
  autonumber
  actor U as Browser
  participant P as Product (Notes / Billing)
  participant A as Auth Service (IdP)

  U->>P: GET /invoices/42 (no product session)
  P->>P: Save PKCE verifier, state, nonce, return_to=/invoices/42
  P-->>U: 303 -> auth.localhost:8000/authorize?...&code_challenge=...
  U->>A: GET /authorize (validates client_id + exact redirect_uri first)
  alt No active auth_session
    A-->>U: 303 -> /login?next=/authorize?...
    U->>A: POST /login (Argon2id + CSRF + rate-limit check)
    A-->>U: 303 -> /authorize?... (sets auth_session cookie)
  end
  A->>A: Check user_product_access (403 if unauthorized)
  A-->>U: 302 -> product/callback?code=...&state=...
  U->>P: GET /callback?code=...&state=...
  P->>P: Atomically consume login_transaction + verify state
  P->>A: POST http://auth:8000/token (code + code_verifier + client_secret)
  A->>A: Atomic UPDATE authorization_codes WHERE used_at IS NULL, verify S256
  A-->>P: RS256 id_token + 5-min access_token
  P->>A: GET http://auth:8000/.well-known/jwks.json (cached, refresh on unknown kid)
  P->>P: Verify RS256, iss, aud, exp, nonce
  P->>A: GET http://auth:8000/userinfo (Bearer access_token)
  A-->>P: User profile + authorized products list
  P->>P: Create product app_session + set host-only product cookie
  P-->>U: 303 -> /invoices/42
```

---

## How the 5 Core Journeys Work

1. **Registration & Login:** Users register or sign in on Auth (`/register`, `/login`) with Argon2id password hashing, case-insensitive lowercase emails, CSRF tokens, and DB-backed rate limiting (5 failures / 15 min per `(email, ip)` → `429`).
2. **SSO Between Notes and Billing:** Logging into Notes sets `auth_session` on `auth.localhost` and `notes_session` on `notes.localhost`. Clicking **Billing** triggers an OIDC+PKCE flow where Auth sees the active `auth_session` and issues a code silently with no second login screen.
3. **Cold-Start Deep Linking (`/invoices/42`):** `require_user` stores `/invoices/42` in `login_transactions.return_to` before redirecting to Auth. After login + `/callback`, Billing redirects straight to `/invoices/42`.
4. **Per-Product Access & Interlinking:** `/userinfo` returns only active products the user has access to in `auth.user_product_access`. Product navbars exclude the current app and hide unauthorized products, while Auth `/authorize` and `/callback` enforce `403` on direct URL access. Admins can manage per-user product access via `/admin` or `python -m auth_service.cli`.
5. **Global Back-Channel Logout:** Clicking Logout in any product deletes its local session and redirects to Auth `/logout`. Auth deletes `auth_sessions`, clears `auth_session`, and POSTs a signed RS256 `logout_token` (`sid`, `events`) to every product recorded in `auth.session_clients`, ending all product sessions immediately.

---

## Key Design Decisions

- **OIDC + PKCE (`S256`):** Standard browser SSO flow without sharing cookies across products. `S256` ensures an intercepted authorization code cannot be exchanged without the product's `code_verifier`.
- **Asymmetric `RS256` + JWKS:** Auth signs ID tokens with its private RSA key, and products verify them with Auth's public key from `/.well-known/jwks.json` — no shared signing secret needed.
- **Separate Host-Only Cookies per Product:** Distinct hostnames (`auth.localhost`, `notes.localhost`, `billing.localhost`) with no `Domain` attribute prevent cookies from leaking across ports.
- **Products as Data (`auth.products`) + `shared/sso_client`:** Product metadata and access rules live in PostgreSQL (`auth.products`, `auth.user_product_access`), while Notes and Billing reuse one small client package (`shared/sso_client`) for login, callback, session checks, and logout.
- **Short Product Sessions (15 min) + 8-hour Auth Session:** Keeps product requests fast via local DB sessions while ensuring any access revocation or missed logout is caught on silent re-login within 15 minutes.
- **Back-Channel Logout:** Server-to-server `logout_token` POSTs terminate sessions across products cleanly without relying on shared cookies or browser iframes.
- **Isolated Schemas per Service (`auth`, `notes`, `billing`):** Keeps each service's tables and Alembic migrations cleanly separated inside one PostgreSQL 16 instance without extra database containers.

---

## Security & Simplicity Choices

- **Password & Token Hygiene:** Passwords use Argon2id; opaque session tokens, authorization codes, and client secrets are stored as SHA-256 hashes in PostgreSQL; all auth cookies are `HttpOnly` and `SameSite=Lax`.
- **CSRF & Redirect Protection:** Double-submit CSRF tokens (`hmac.compare_digest`) protect state-changing forms (`/register`, `/login`, `/logout`, `/admin`), and `redirect_uri` / `next` paths are strictly validated to prevent open redirects.
- **Single-Use Code & Transaction Redemption:** Authorization codes and login transactions are consumed atomically in SQL (`RETURNING`) so replay attempts fail.
- **Zero Extra Infrastructure:** Login rate limiting, sessions, and audit/access state live in PostgreSQL instead of adding Redis or external queues; security headers (`X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `CSP`) are applied in FastAPI middleware.

See [docs/SECURITY_AUDIT.md](docs/SECURITY_AUDIT.md) for the detailed security checklist.

---

## Known Limitations & Trade-Offs

- **Revocation window:** Revoking a user's product access blocks new logins immediately, while an existing product session remains active until its 15-minute TTL expires.
- **Unreachable product on logout:** If a product container is down during logout, Auth logs the failure and finishes central logout; that product's session expires naturally within 15 minutes.
- **Single PostgreSQL role:** All three schemas (`auth`, `notes`, `billing`) share one Postgres role for local and Docker Compose simplicity.

---

## Future Improvements

- **Dedicated DB roles or instances per service** for strict least-privilege isolation across product teams.
- **Redis** for high-throughput rate limiting, session caching, and distributed JWKS caching.
- **Refresh tokens & automated `RS256` key rotation** (`kid` overlap window) for longer-lived sessions without re-authentication.
- **MFA (TOTP/WebAuthn)**, **social/enterprise IdP federation**, and **TLS termination (`COOKIE_SECURE=true`)** behind a reverse proxy or API gateway.

---

## Running Tests & Linting

With the root `.venv` activated and PostgreSQL running:

```bash
ruff check .
ruff format --check .
pytest -v
```

GitHub Actions CI ([.github/workflows/ci.yml](.github/workflows/ci.yml)) runs `ruff check`, `ruff format --check`, Alembic migrations, and the full `pytest` suite against PostgreSQL 16 on every push.

---

## AI Tools Used

Gemini (Antigravity) and Claude were used as guides for explanations and code suggestions, which I typed, tested, understood, and modified myself.
