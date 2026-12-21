import re
import uuid
from datetime import timedelta

from fastapi.testclient import TestClient
from sqlalchemy import delete, select

from auth_service.cli import main as cli_main
from auth_service.db import SessionLocal
from auth_service.main import app
from auth_service.models import AuthSession, LoginAttempt, User, utc_now
from auth_service.seed import seed_auth_data


def _extract_csrf(html: str) -> str:
    match = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
    assert match is not None
    return match.group(1)


def _unique_email(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:8]}@example.com"


def test_register_and_login_case_insensitive_and_argon2id_and_cookie_flags() -> None:
    client = TestClient(app)
    raw_email = _unique_email("RegUser").upper()
    norm_email = raw_email.lower()

    reg_page = client.get("/register")
    assert reg_page.status_code == 200
    csrf = _extract_csrf(reg_page.text)

    reg_resp = client.post(
        "/register",
        data={"name": "Test User", "email": raw_email, "password": "MySecretPassword123"},
        # missing csrf must be rejected
        follow_redirects=False,
    )
    assert reg_resp.status_code == 403

    reg_resp = client.post(
        "/register",
        data={
            "name": "Test User",
            "email": raw_email,
            "password": "MySecretPassword123",
            "csrf_token": csrf,
        },
        follow_redirects=False,
    )
    assert reg_resp.status_code == 303
    assert reg_resp.headers["location"] == "/"

    set_cookie = reg_resp.headers["set-cookie"]
    assert "auth_session=" in set_cookie
    assert "HttpOnly" in set_cookie
    assert "SameSite=lax" in set_cookie.lower() or "samesite=lax" in set_cookie.lower()
    assert "Domain=" not in set_cookie

    home_resp = client.get("/")
    assert home_resp.status_code == 200
    assert norm_email in home_resp.text

    with SessionLocal() as db:
        user = db.scalar(select(User).where(User.email == norm_email))
        assert user is not None
        assert user.password_hash.startswith("$argon2id$")
        assert "MySecretPassword123" not in user.password_hash

    # Duplicate registration (different case) must fail cleanly
    client.cookies.clear()
    reg_page2 = client.get("/register")
    csrf2 = _extract_csrf(reg_page2.text)
    dup_resp = client.post(
        "/register",
        data={
            "name": "Dup",
            "email": norm_email,
            "password": "MySecretPassword123",
            "csrf_token": csrf2,
        },
        follow_redirects=False,
    )
    assert dup_resp.status_code == 400
    assert "already exists" in dup_resp.text

    # Login with lowercase email works
    login_page = client.get("/login")
    login_csrf = _extract_csrf(login_page.text)
    login_resp = client.post(
        "/login",
        data={
            "email": norm_email,
            "password": "MySecretPassword123",
            "csrf_token": login_csrf,
        },
        follow_redirects=False,
    )
    assert login_resp.status_code == 303

    with SessionLocal() as db:
        db.execute(delete(User).where(User.email == norm_email))
        db.execute(delete(LoginAttempt).where(LoginAttempt.email == norm_email))
        db.commit()


def test_wrong_password_and_unknown_email_return_identical_generic_error() -> None:
    client = TestClient(app)
    with SessionLocal() as db:
        seed_auth_data(db)

    page = client.get("/login")
    csrf = _extract_csrf(page.text)

    bad_pw = client.post(
        "/login",
        data={"email": "uday@example.com", "password": "WrongPassword999", "csrf_token": csrf},
        follow_redirects=False,
    )
    unknown = client.post(
        "/login",
        data={
            "email": _unique_email("nobody"),
            "password": "WrongPassword999",
            "csrf_token": csrf,
        },
        follow_redirects=False,
    )
    assert bad_pw.status_code == 401
    assert unknown.status_code == 401
    assert "Invalid email or password." in bad_pw.text
    assert "Invalid email or password." in unknown.text

    with SessionLocal() as db:
        db.execute(delete(LoginAttempt).where(LoginAttempt.email == "uday@example.com"))
        db.commit()


def test_expired_session_treated_as_logged_out() -> None:
    client = TestClient(app)
    email = _unique_email("expired")

    reg_page = client.get("/register")
    csrf = _extract_csrf(reg_page.text)
    client.post(
        "/register",
        data={
            "name": "Expired User",
            "email": email,
            "password": "StrongPassword123",
            "csrf_token": csrf,
        },
        follow_redirects=False,
    )

    with SessionLocal() as db:
        user = db.scalar(select(User).where(User.email == email))
        assert user is not None
        session = db.scalar(select(AuthSession).where(AuthSession.user_id == user.id))
        assert session is not None
        session.expires_at = utc_now() - timedelta(minutes=1)
        db.commit()

    resp = client.get("/", follow_redirects=False)
    assert resp.status_code == 303
    assert resp.headers["location"] == "/login"

    with SessionLocal() as db:
        db.execute(delete(User).where(User.email == email))
        db.commit()


def test_rate_limit_lockout_and_recovery() -> None:
    client = TestClient(app)
    email = _unique_email("ratelimit")

    reg_page = client.get("/register")
    csrf = _extract_csrf(reg_page.text)
    client.post(
        "/register",
        data={
            "name": "Rate User",
            "email": email,
            "password": "CorrectPassword123",
            "csrf_token": csrf,
        },
        follow_redirects=False,
    )
    client.cookies.clear()

    login_page = client.get("/login")
    login_csrf = _extract_csrf(login_page.text)

    for _ in range(5):
        resp = client.post(
            "/login",
            data={"email": email, "password": "WrongPassword!", "csrf_token": login_csrf},
            follow_redirects=False,
        )
        assert resp.status_code == 401

    locked = client.post(
        "/login",
        data={"email": email, "password": "CorrectPassword123", "csrf_token": login_csrf},
        follow_redirects=False,
    )
    assert locked.status_code == 429

    # Age out the attempts past the 15-minute window and confirm recovery
    with SessionLocal() as db:
        attempts = db.scalars(select(LoginAttempt).where(LoginAttempt.email == email)).all()
        for attempt in attempts:
            attempt.attempted_at = utc_now() - timedelta(minutes=20)
        db.commit()

    recovered = client.post(
        "/login",
        data={"email": email, "password": "CorrectPassword123", "csrf_token": login_csrf},
        follow_redirects=False,
    )
    assert recovered.status_code == 303

    with SessionLocal() as db:
        db.execute(delete(User).where(User.email == email))
        db.execute(delete(LoginAttempt).where(LoginAttempt.email == email))
        db.commit()


def test_admin_cli_lifecycle(capsys) -> None:
    with SessionLocal() as db:
        seed_auth_data(db)

    email = _unique_email("cli")
    rc = cli_main(["create-user", "--email", email, "--name", "CLI", "--password", "CliPass123!"])
    assert rc == 0
    assert cli_main(["grant", "--email", email, "--product", "notes"]) == 0
    assert cli_main(["list-access", "--email", email]) == 0
    assert "notes" in capsys.readouterr().out

    assert cli_main(["revoke", "--email", email, "--product", "notes"]) == 0
    assert cli_main(["list-access", "--email", email]) == 0
    assert "(none)" in capsys.readouterr().out

    assert cli_main(["cleanup-expired"]) == 0

    with SessionLocal() as db:
        db.execute(delete(User).where(User.email == email))
        db.commit()
