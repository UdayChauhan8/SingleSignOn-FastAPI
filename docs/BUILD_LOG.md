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
