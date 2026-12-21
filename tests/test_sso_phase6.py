import re

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete

from auth_service.db import SessionLocal as AuthSessionLocal
from auth_service.main import app as auth_app
from auth_service.models import LoginAttempt
from auth_service.seed import seed_auth_data
from billing_service.db import SessionLocal as BillingSessionLocal
from billing_service.main import app as billing_app
from billing_service.seed import seed_billing_data
from billing_service.sso import sso_client as billing_sso
from notes_service.main import app as notes_app
from notes_service.sso import sso_client as notes_sso


def _extract_csrf(html: str) -> str:
    match = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
    assert match is not None
    return match.group(1)


def _extract_next(html: str) -> str:
    match = re.search(r'name="next"\s+value="([^"]+)"', html)
    assert match is not None
    return match.group(1).replace("&amp;", "&")


@pytest.fixture()
def wired_all_products():
    """Wire both Notes and Billing sso_client HTTP calls in-process to auth_app."""
    orig_notes = notes_sso.config.http_client_factory
    orig_billing = billing_sso.config.http_client_factory
    factory = lambda: TestClient(auth_app, base_url="http://auth:8000")  # noqa: E731
    notes_sso.config.http_client_factory = factory
    billing_sso.config.http_client_factory = factory
    notes_sso.jwks_cache.clear()
    billing_sso.jwks_cache.clear()
    try:
        yield
    finally:
        notes_sso.config.http_client_factory = orig_notes
        billing_sso.config.http_client_factory = orig_billing
        notes_sso.jwks_cache.clear()
        billing_sso.jwks_cache.clear()


def test_real_sso_notes_to_billing_and_three_host_only_cookies(wired_all_products) -> None:
    with AuthSessionLocal() as db:
        seed_auth_data(db)
    with BillingSessionLocal() as db:
        seed_billing_data(db)

    notes_client = TestClient(notes_app)
    billing_client = TestClient(billing_app)
    auth_client = TestClient(auth_app)

    # 1. Log in through Notes
    n1 = notes_client.get("/notes", follow_redirects=False)
    assert n1.status_code == 303
    auth_path = n1.headers["location"].removeprefix("http://auth.localhost:8000")
    login_redirect = auth_client.get(auth_path, follow_redirects=False)
    login_page = auth_client.get(login_redirect.headers["location"])
    csrf = _extract_csrf(login_page.text)
    next_val = _extract_next(login_page.text)

    login_post = auth_client.post(
        "/login",
        data={
            "email": "uday@example.com",
            "password": "DemoPass123!",
            "csrf_token": csrf,
            "next": next_val,
        },
        follow_redirects=False,
    )
    assert login_post.status_code == 303
    assert "auth_session=" in login_post.headers["set-cookie"]
    assert "Domain=" not in login_post.headers["set-cookie"]

    auth_code_resp = auth_client.get(login_post.headers["location"], follow_redirects=False)
    assert auth_code_resp.status_code == 302
    notes_cb_path = auth_code_resp.headers["location"].removeprefix("http://notes.localhost:8001")
    notes_cb = notes_client.get(notes_cb_path, follow_redirects=False)
    assert notes_cb.status_code == 303
    assert "notes_session=" in notes_cb.headers["set-cookie"]
    assert "Domain=" not in notes_cb.headers["set-cookie"]

    # 2. Now open Billing (no Billing session yet, but Auth session is alive): NO login form!
    b1 = billing_client.get("/invoices", follow_redirects=False)
    assert b1.status_code == 303
    b_auth_path = b1.headers["location"].removeprefix("http://auth.localhost:8000")
    b_auth_resp = auth_client.get(b_auth_path, follow_redirects=False)
    assert b_auth_resp.status_code == 302  # Direct code redirect, NO /login page!

    b_cb_path = b_auth_resp.headers["location"].removeprefix("http://billing.localhost:8002")
    b_cb = billing_client.get(b_cb_path, follow_redirects=False)
    assert b_cb.status_code == 303
    assert b_cb.headers["location"] == "/invoices"
    assert "billing_session=" in b_cb.headers["set-cookie"]
    assert "Domain=" not in b_cb.headers["set-cookie"]

    # 3. Verify three distinct cookies and Billing page works
    assert auth_client.cookies.get("auth_session")
    assert notes_client.cookies.get("notes_session")
    assert billing_client.cookies.get("billing_session")
    assert auth_client.cookies.get("notes_session") is None
    assert notes_client.cookies.get("billing_session") is None
    assert billing_client.cookies.get("notes_session") is None

    invoices_page = billing_client.get("/invoices")
    assert invoices_page.status_code == 200
    assert "INV-0042" in invoices_page.text
    assert "Notes" in invoices_page.text

    with AuthSessionLocal() as db:
        db.execute(delete(LoginAttempt).where(LoginAttempt.email == "uday@example.com"))
        db.commit()


def test_cold_start_invoice_42_deep_link_and_cross_user_404(wired_all_products) -> None:
    with AuthSessionLocal() as db:
        seed_auth_data(db)
    with BillingSessionLocal() as db:
        seed_billing_data(db)

    billing_client = TestClient(billing_app)
    auth_client = TestClient(auth_app)

    # Cold start directly to /invoices/42 while logged out
    b1 = billing_client.get("/invoices/42", follow_redirects=False)
    assert b1.status_code == 303
    auth_path = b1.headers["location"].removeprefix("http://auth.localhost:8000")
    login_redirect = auth_client.get(auth_path, follow_redirects=False)
    login_page = auth_client.get(login_redirect.headers["location"])
    csrf = _extract_csrf(login_page.text)
    next_val = _extract_next(login_page.text)

    login_post = auth_client.post(
        "/login",
        data={
            "email": "uday@example.com",
            "password": "DemoPass123!",
            "csrf_token": csrf,
            "next": next_val,
        },
        follow_redirects=False,
    )
    auth_code_resp = auth_client.get(login_post.headers["location"], follow_redirects=False)
    b_cb_path = auth_code_resp.headers["location"].removeprefix("http://billing.localhost:8002")
    b_cb = billing_client.get(b_cb_path, follow_redirects=False)
    assert b_cb.status_code == 303
    assert b_cb.headers["location"] == "/invoices/42"

    detail = billing_client.get("/invoices/42")
    assert detail.status_code == 200
    assert "INV-0042" in detail.text
    assert "CloudZen Enterprise" in detail.text

    # Amit has Billing access, but invoice 42 belongs to Uday -> must return 404
    amit_billing = TestClient(billing_app)
    amit_auth = TestClient(auth_app)
    a1 = amit_billing.get("/invoices", follow_redirects=False)
    a_login_page = amit_auth.get(
        amit_auth.get(
            a1.headers["location"].removeprefix("http://auth.localhost:8000"),
            follow_redirects=False,
        ).headers["location"]
    )
    amit_post = amit_auth.post(
        "/login",
        data={
            "email": "amit@example.com",
            "password": "DemoPass123!",
            "csrf_token": _extract_csrf(a_login_page.text),
            "next": _extract_next(a_login_page.text),
        },
        follow_redirects=False,
    )
    amit_code = amit_auth.get(amit_post.headers["location"], follow_redirects=False)
    amit_billing.get(
        amit_code.headers["location"].removeprefix("http://billing.localhost:8002"),
        follow_redirects=False,
    )
    assert amit_billing.get("/invoices/42", follow_redirects=False).status_code == 404

    with AuthSessionLocal() as db:
        db.execute(
            delete(LoginAttempt).where(
                LoginAttempt.email.in_(["uday@example.com", "amit@example.com"])
            )
        )
        db.commit()
