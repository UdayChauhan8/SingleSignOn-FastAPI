#!/usr/bin/env bash
set -euo pipefail

echo "1. Ensuring Docker Compose stack is up and healthy..."
docker compose up --build -d --wait

echo "2. Running Alembic migrations inside containers..."
docker compose exec -T auth alembic upgrade head
docker compose exec -T notes alembic upgrade head
docker compose exec -T billing alembic upgrade head

echo "3. Seeding demo users, products, and demo invoices..."
docker compose exec -T auth python -m auth_service.seed
docker compose exec -T billing python -m billing_service.seed

echo "4. Checking health, discovery, and JWKS endpoints..."
curl -fsS http://auth.localhost:8000/health | grep -q '"database":"ok"'
curl -fsS http://notes.localhost:8001/health | grep -q '"database":"ok"'
curl -fsS http://billing.localhost:8002/health | grep -q '"database":"ok"'
curl -fsS http://auth.localhost:8000/.well-known/openid-configuration | grep -q '"S256"'
curl -fsS http://auth.localhost:8000/.well-known/jwks.json | grep -q '"RS256"'

echo "5. Checking unauthenticated product redirects to Auth /authorize..."
NOTES_LOC=$(curl -s -o /dev/null -w '%{http_code} %{redirect_url}' http://notes.localhost:8001/notes)
BILLING_LOC=$(curl -s -o /dev/null -w '%{http_code} %{redirect_url}' http://billing.localhost:8002/invoices)
echo "   Notes /notes -> $NOTES_LOC"
echo "   Billing /invoices -> $BILLING_LOC"

echo "$NOTES_LOC" | grep -q "303 http://auth.localhost:8000/authorize"
echo "$BILLING_LOC" | grep -q "303 http://auth.localhost:8000/authorize"

echo "Smoke test passed!"
