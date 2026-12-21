import logging
import re
from datetime import timedelta

from fastapi.testclient import TestClient
from sqlalchemy import delete, select

from auth_service.db import SessionLocal as AuthSessionLocal
from auth_service.main import app as auth_app
from auth_service.models import AuthSession, LoginAttempt
from auth_service.seed import UDAY_ID, seed_auth_data
from auth_service.services.auth import cleanup_expired_records
from billing_service.db import SessionLocal as BillingSessionLocal
from billing_service.main import app as billing_app
from billing_service.models import (
    AppSession as BillingSession,
)
from billing_service.models import (
    LoginTransaction as BillingTx,
)
from notes_service.db import SessionLocal as NotesSessionLocal
from notes_service.main import app as notes_app
from notes_service.models import (
    AppSession as NotesSession,
)
from notes_service.models import (
    LoginTransaction as NotesTx,
)
from notes_service.models import (
    utc_now,
)
from sso_client.cleanup import cleanup_expired_product_records


def test_security_headers_and_friendly_404_on_all_services() -> None:
    for svc_app in (auth_app, notes_app, billing_app):
        client = TestClient(svc_app)
        resp = client.get("/health")
        assert resp.status_code == 200
        assert "X-Request-ID" in resp.headers
        assert "Content-Security-Policy" in resp.headers
        assert "frame-ancestors 'none'" in resp.headers["Content-Security-Policy"]
        assert resp.headers["X-Content-Type-Options"] == "nosniff"
        assert resp.headers["X-Frame-Options"] == "DENY"
        assert resp.headers["Referrer-Policy"] == "strict-origin-when-cross-origin"

        not_found = client.get("/this-route-does-not-exist", follow_redirects=False)
        assert not_found.status_code == 404
        assert "404" in not_found.text
        assert "Traceback" not in not_found.text


def test_cleanup_removes_expired_sessions_and_transactions() -> None:
    with AuthSessionLocal() as db:
        seed_auth_data(db)
        expired_auth = AuthSession(
            token_hash="expired-auth-token-hash-phase9",
            user_id=UDAY_ID,
            expires_at=utc_now() - timedelta(minutes=5),
        )
        db.add(expired_auth)
        db.commit()

        counts = cleanup_expired_records(db)
        assert counts["auth_sessions"] >= 1
        assert (
            db.scalar(
                select(AuthSession).where(
                    AuthSession.token_hash == "expired-auth-token-hash-phase9"
                )
            )
            is None
        )

    with NotesSessionLocal() as db:
        db.add(
            NotesSession(
                token_hash="expired-notes-sess-phase9",
                user_sub=UDAY_ID,
                email="uday@example.com",
                name="Uday",
                products=[],
                central_sid=UDAY_ID,
                expires_at=utc_now() - timedelta(minutes=5),
            )
        )
        db.add(
            NotesTx(
                state="expired-notes-tx-phase9",
                code_verifier="v",
                nonce="n",
                return_to="/",
                expires_at=utc_now() - timedelta(minutes=5),
            )
        )
        db.commit()
        n_counts = cleanup_expired_product_records(
            db, session_model=NotesSession, transaction_model=NotesTx
        )
        assert n_counts["app_sessions"] >= 1
        assert n_counts["login_transactions"] >= 1

    with BillingSessionLocal() as db:
        db.add(
            BillingSession(
                token_hash="expired-billing-sess-phase9",
                user_sub=UDAY_ID,
                email="uday@example.com",
                name="Uday",
                products=[],
                central_sid=UDAY_ID,
                expires_at=utc_now() - timedelta(minutes=5),
            )
        )
        db.add(
            BillingTx(
                state="expired-billing-tx-phase9",
                code_verifier="v",
                nonce="n",
                return_to="/",
                expires_at=utc_now() - timedelta(minutes=5),
            )
        )
        db.commit()
        b_counts = cleanup_expired_product_records(
            db, session_model=BillingSession, transaction_model=BillingTx
        )
        assert b_counts["app_sessions"] >= 1
        assert b_counts["login_transactions"] >= 1


def test_logs_never_contain_passwords_tokens_or_secrets(caplog) -> None:
    with AuthSessionLocal() as db:
        seed_auth_data(db)

    caplog.set_level(logging.INFO, logger="auth.access")
    client = TestClient(auth_app)
    login_page = client.get("/login")
    match = re.search(r'name="csrf_token"\s+value="([^"]+)"', login_page.text)
    assert match is not None

    client.post(
        "/login",
        data={
            "email": "uday@example.com",
            "password": "DemoPass123!",
            "csrf_token": match.group(1),
        },
        follow_redirects=False,
    )
    client.get(
        "/authorize",
        params={
            "response_type": "code",
            "client_id": "notes-client",
            "redirect_uri": "http://notes.localhost:8001/callback",
            "scope": "openid",
            "state": "secret-state-value-999",
            "nonce": "secret-nonce-value-999",
            "code_challenge": "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
            "code_challenge_method": "S256",
        },
        follow_redirects=False,
    )

    joined_logs = "\n".join(rec.getMessage() for rec in caplog.records)
    assert "DemoPass123!" not in joined_logs
    assert "secret-state-value-999" not in joined_logs
    assert "secret-nonce-value-999" not in joined_logs
    assert '"event": "http_request"' in joined_logs

    with AuthSessionLocal() as db:
        db.execute(delete(LoginAttempt).where(LoginAttempt.email == "uday@example.com"))
        db.commit()
