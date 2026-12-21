# Single Sign-On (SSO) Platform — FastAPI

A custom **OpenID Connect (OIDC) on OAuth 2.0 Authorization Code + PKCE (`S256`)** Single Sign-On system built from scratch with **FastAPI**, **SQLAlchemy 2.0**, **PostgreSQL 16**, and **Docker Compose** — no Keycloak, Auth0, Firebase Auth, or `fastapi-users`.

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

3. **Start the full stack, run migrations, seed demo data, and smoke-test:**
   ```bash
   chmod +x scripts/smoke_test.sh
   ./scripts/smoke_test.sh
   ```
   *(Or run `docker compose up --build -d --wait`, then `docker compose exec -T <svc> alembic upgrade head` for `auth`, `notes`, `billing`, and `docker compose exec -T auth python -m auth_service.seed` + `billing` seed.)*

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
4. **Per-Product Access & Interlinking:** `/userinfo` returns only active products the user has access to in `auth.user_product_access`. Product navbars exclude the current app and hide unauthorized products, while Auth `/authorize` and `/callback` enforce `403` on direct URL access. Admins can manage access and register new products via `/admin` or `python -m auth_service.cli`.
5. **Global Back-Channel Logout:** Clicking Logout in any product deletes its local session and redirects to Auth `/logout`. Auth deletes `auth_sessions`, clears `auth_session`, and POSTs a signed RS256 `logout_token` (`sid`, `events`) to every product recorded in `auth.session_clients`, ending all product sessions immediately.

---

## Key Design Decisions

- **OIDC + PKCE (`S256` only):** Industry-standard browser SSO flow; `S256` protects authorization codes against interception even in browser history/redirects.
- **RS256 & JWKS with `kid`:** Products verify ID tokens using Auth's public key from `/.well-known/jwks.json` without sharing signing secrets, and `kid` enables key rotation.
- **Separate Host-Only Cookies per Product:** Distinct hostnames (`auth.localhost`, `notes.localhost`, `billing.localhost`) + no `Domain` attribute prevent cookie leakage across ports.
- **Products Stored as Data (`auth.products`) + `shared/sso_client`:** Adding a new product requires a row in `auth.products` (via `/admin` or seed) plus installing `sso_client`; existing products discover it automatically via `/userinfo`.
- **Short Product Sessions (15 min) + 8-hour Auth Session:** Balances performance with freshness—if access is revoked or a product misses a back-channel logout, silent re-login re-checks Auth within 15 minutes.
- **Back-Channel Logout:** Server-to-server `logout_token` POSTs terminate sessions across products without shared cookies or front-channel iframes.
- **Isolated Schemas per Service (`auth`, `notes`, `billing`):** Keeps tables and `alembic_version` histories cleanly separated in one PostgreSQL 16 instance.

---

## Security Measures

See [docs/SECURITY_AUDIT.md](file:///home/chauhan_817/AuthService/docs/SECURITY_AUDIT.md) for the full mapped checklist:
- Argon2id password hashing + timing-equalized login (`burn_password_timing`) + identical generic `401` errors.
- DB-backed login rate limiting (`429`).
- Double-submit CSRF tokens compared with `hmac.compare_digest` on `/register`, `/login`, `/logout` confirmation, and `/admin`.
- Exact-match `redirect_uri` / `post_logout_redirect_uri` validation and strict relative-path `sanitize_next_path` / `sanitize_return_to`.
- Atomic single-use SQL redemption for `authorization_codes` (`UPDATE ... WHERE used_at IS NULL AND expires_at > now() RETURNING`) and `login_transactions` (`DELETE ... RETURNING`).
- SHA-256 hashes stored in DB for all session tokens, authorization codes, and client secrets.
- `RS256` pinned verification (`iss`, `aud`, `exp`, `nonce`, `events`) and `0o600` private key storage in Docker volume (never in Git).
- Security headers (`Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`) and structured JSON logs without secrets or query strings.
- Owner-scoped queries returning `404` for other users' notes and invoices.

---

## Known Limitations & Trade-Offs

- **Access revocation latency:** Revoking a user's access immediately blocks new logins/re-logins, while an already-issued product session remains valid until its 15-minute TTL expires.
- **Unreachable product during logout:** If a product container is down when Auth dispatches back-channel logout, Auth logs the warning and still completes central logout; the product session expires within its 15-minute TTL.
- **Schema-only DB isolation:** All three services share one PostgreSQL role across three schemas (`auth`, `notes`, `billing`) for local/CI simplicity.

---

## Future Improvements

- Separate PostgreSQL roles (or dedicated databases) per service with least-privilege schema grants.
- Redis-backed rate limiting and session/JWKS caching at scale.
- Refresh tokens and automated RS256 key rotation (`kid` overlap window).
- MFA (TOTP/WebAuthn) and social/enterprise IdP federation.
- API gateway rate limiting and TLS termination (`COOKIE_SECURE=true`).

---

## Running Tests & Linting

With the root `.venv` activated and PostgreSQL running:

```bash
ruff check .
ruff format --check .
pytest -v
```

GitHub Actions CI ([.github/workflows/ci.yml](file:///home/chauhan_817/AuthService/.github/workflows/ci.yml)) runs `ruff check`, `ruff format --check`, Alembic migrations, and the full `pytest` suite against PostgreSQL 16 on every push.

---

## AI Tools Used

Gemini (Antigravity) and Claude were used as guides for explanations and code suggestions, which I typed, tested, understood, and modified myself.
