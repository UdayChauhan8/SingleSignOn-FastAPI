# Single Sign-On (SSO) Platform — FastAPI

A custom OpenID Connect (OIDC) / OAuth 2.0 Authorization Code + PKCE (`S256`) Single Sign-On system built with FastAPI, SQLAlchemy 2.0, PostgreSQL 16, and Docker Compose.

## Services & Local URLs

| Service | Purpose | Public URL | Internal Docker URL |
| :--- | :--- | :--- | :--- |
| **Auth** | Central Identity Provider (IdP) | `http://auth.localhost:8000` | `http://auth:8000` |
| **Notes** | Notes product app | `http://notes.localhost:8001` | `http://notes:8001` |
| **Billing** | Billing product app | `http://billing.localhost:8002` | `http://billing:8002` |
| **PostgreSQL** | Database (3 isolated schemas) | `localhost:5432` | `postgres:5432` |

## Quick Setup (Phase 0)

1. **Map local hostnames** (required on Linux so `curl` and all browsers isolate cookies per hostname):
   ```bash
   echo "127.0.0.1 auth.localhost notes.localhost billing.localhost" | sudo tee -a /etc/hosts
   ```

2. **Create `.env` from `.env.example`:**
   ```bash
   cp .env.example .env
   ```

3. **Start the full stack:**
   ```bash
   docker compose up --build -d --wait
   docker compose ps
   ```

4. **Check health endpoints:**
   ```bash
   curl -i http://auth.localhost:8000/health
   curl -i http://notes.localhost:8001/health
   curl -i http://billing.localhost:8002/health
   ```

## Running Tests Locally

With the root `.venv` activated and PostgreSQL running:

```bash
ruff check .
ruff format --check .
pytest
```

## Demo Users (Demo-Only)

| User | Email | Password | Access |
| :--- | :--- | :--- | :--- |
| **Uday** | `uday@example.com` | `DemoPass123!` | Notes + Billing |
| **Rahul** | `rahul@example.com` | `DemoPass123!` | Notes only |
| **Amit** | `amit@example.com` | `DemoPass123!` | Billing only |

## AI Tools Used

Gemini (Antigravity) and Claude were used as guides for explanations and code suggestions, which I typed, tested, understood, and modified myself.
