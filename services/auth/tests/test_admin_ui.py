import re

from fastapi.testclient import TestClient
from sqlalchemy import delete, select

from auth_service.db import SessionLocal
from auth_service.main import app
from auth_service.models import LoginAttempt, Product
from auth_service.seed import seed_auth_data


def _extract_csrf(html: str) -> str:
    match = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
    assert match is not None
    return match.group(1)


def _login_as(client: TestClient, email: str) -> None:
    page = client.get("/login")
    csrf = _extract_csrf(page.text)
    resp = client.post(
        "/login",
        data={"email": email, "password": "DemoPass123!", "csrf_token": csrf},
        follow_redirects=False,
    )
    assert resp.status_code == 303


def test_admin_ui_requires_admin_and_manages_access_and_products() -> None:
    with SessionLocal() as db:
        seed_auth_data(db)

    # Logged-out user redirects to /login?next=%2Fadmin
    anon = TestClient(app)
    r_anon = anon.get("/admin", follow_redirects=False)
    assert r_anon.status_code == 303
    assert r_anon.headers["location"] == "/login?next=%2Fadmin"

    # Non-admin user (Rahul) gets 403
    rahul = TestClient(app)
    _login_as(rahul, "rahul@example.com")
    assert rahul.get("/admin", follow_redirects=False).status_code == 403

    # Admin user (Uday) gets 200, can grant/revoke access & register a product
    uday = TestClient(app)
    _login_as(uday, "uday@example.com")
    admin_page = uday.get("/admin")
    assert admin_page.status_code == 200
    csrf = _extract_csrf(admin_page.text)

    # CSRF failure rejected
    bad_csrf = uday.post(
        "/admin/access",
        data={"email": "rahul@example.com", "product_slug": "billing", "action": "grant"},
        follow_redirects=False,
    )
    assert bad_csrf.status_code == 403

    # Grant billing to Rahul via UI, then revoke it back
    grant_resp = uday.post(
        "/admin/access",
        data={
            "email": "rahul@example.com",
            "product_slug": "billing",
            "action": "grant",
            "csrf_token": csrf,
        },
        follow_redirects=False,
    )
    assert grant_resp.status_code == 303
    revoke_resp = uday.post(
        "/admin/access",
        data={
            "email": "rahul@example.com",
            "product_slug": "billing",
            "action": "revoke",
            "csrf_token": csrf,
        },
        follow_redirects=False,
    )
    assert revoke_resp.status_code == 303

    # Register a new product via UI (secret stored hashed)
    prod_resp = uday.post(
        "/admin/products",
        data={
            "slug": "crm-ui",
            "name": "CRM UI",
            "client_id": "crm-ui-client",
            "client_secret": "super-secret-crm-value",
            "base_url": "http://crm.localhost:8004",
            "csrf_token": csrf,
        },
        follow_redirects=False,
    )
    assert prod_resp.status_code == 303

    with SessionLocal() as db:
        prod = db.scalar(select(Product).where(Product.slug == "crm-ui"))
        assert prod is not None
        assert prod.client_secret_hash != "super-secret-crm-value"
        db.delete(prod)
        db.execute(
            delete(LoginAttempt).where(
                LoginAttempt.email.in_(["rahul@example.com", "uday@example.com"])
            )
        )
        db.commit()
