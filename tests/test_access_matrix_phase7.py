import re
import uuid
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete, select, update

from auth_service.cli import main as cli_main
from auth_service.db import SessionLocal as AuthSessionLocal
from auth_service.main import app as auth_app
from auth_service.models import LoginAttempt, Product, UserProductAccess
from auth_service.security import hash_token
from auth_service.seed import AMIT_ID, RAHUL_ID, UDAY_ID, seed_auth_data
from billing_service.db import SessionLocal as BillingSessionLocal
from billing_service.main import app as billing_app
from billing_service.models import AppSession as BillingSession
from billing_service.seed import seed_billing_data
from billing_service.sso import sso_client as billing_sso
from notes_service.db import SessionLocal as NotesSessionLocal
from notes_service.main import app as notes_app
from notes_service.models import AppSession as NotesSession
from notes_service.models import utc_now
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


def _drive_to_auth_authorize(
    product_client: TestClient,
    auth_client: TestClient,
    *,
    path: str,
    email: str,
) -> tuple[int, str]:
    """Hit a protected product URL, log into Auth if needed, and return (status, loc_or_body)."""
    r1 = product_client.get(path, follow_redirects=False)
    assert r1.status_code == 303
    auth_path = r1.headers["location"].removeprefix("http://auth.localhost:8000")
    r2 = auth_client.get(auth_path, follow_redirects=False)
    if r2.status_code == 303 and r2.headers["location"].startswith("/login?next="):
        login_page = auth_client.get(r2.headers["location"])
        r_post = auth_client.post(
            "/login",
            data={
                "email": email,
                "password": "DemoPass123!",
                "csrf_token": _extract_csrf(login_page.text),
                "next": _extract_next(login_page.text),
            },
            follow_redirects=False,
        )
        r2 = auth_client.get(r_post.headers["location"], follow_redirects=False)
    return r2.status_code, r2.headers.get("location", r2.text)


def test_uday_rahul_amit_access_matrix_and_interlinking(wired_all_products) -> None:
    with AuthSessionLocal() as db:
        seed_auth_data(db)
    cli_main(["revoke", "--email", "rahul@example.com", "--product", "billing"])
    cli_main(["revoke", "--email", "amit@example.com", "--product", "notes"])
    with BillingSessionLocal() as db:
        seed_billing_data(db)

    # 1. Uday: Notes + Billing, sees Billing link in Notes and Notes link in Billing
    u_notes, u_billing, u_auth = (
        TestClient(notes_app),
        TestClient(billing_app),
        TestClient(auth_app),
    )
    status_n, cb_n = _drive_to_auth_authorize(
        u_notes, u_auth, path="/notes", email="uday@example.com"
    )
    assert status_n == 302
    u_notes.get(cb_n.removeprefix("http://notes.localhost:8001"), follow_redirects=False)
    notes_html = u_notes.get("/notes").text
    assert "http://billing.localhost:8002" in notes_html
    assert "http://billing.localhost:8002/invoices/42" in notes_html
    assert "http://auth.localhost:8000/admin" in notes_html

    status_b, cb_b = _drive_to_auth_authorize(
        u_billing, u_auth, path="/invoices", email="uday@example.com"
    )
    assert status_b == 302
    u_billing.get(cb_b.removeprefix("http://billing.localhost:8002"), follow_redirects=False)
    billing_html = u_billing.get("/invoices").text
    assert "http://notes.localhost:8001" in billing_html

    # 2. Rahul: Notes only — sees NO Billing link, refused (403) on Billing URL
    r_notes, r_billing, r_auth = (
        TestClient(notes_app),
        TestClient(billing_app),
        TestClient(auth_app),
    )
    status_rn, cb_rn = _drive_to_auth_authorize(
        r_notes, r_auth, path="/notes", email="rahul@example.com"
    )
    assert status_rn == 302
    r_notes.get(cb_rn.removeprefix("http://notes.localhost:8001"), follow_redirects=False)
    rahul_notes_html = r_notes.get("/notes").text
    assert "http://billing.localhost:8002" not in rahul_notes_html
    assert "/admin" not in rahul_notes_html

    status_rb, body_rb = _drive_to_auth_authorize(
        r_billing, r_auth, path="/invoices", email="rahul@example.com"
    )
    assert status_rb == 403
    assert "No access to Billing" in body_rb
    with BillingSessionLocal() as db:
        assert db.scalar(select(BillingSession).where(BillingSession.user_sub == RAHUL_ID)) is None

    # 3. Amit: Billing only — sees NO Notes link, refused (403) on Notes URL
    a_notes, a_billing, a_auth = (
        TestClient(notes_app),
        TestClient(billing_app),
        TestClient(auth_app),
    )
    status_ab, cb_ab = _drive_to_auth_authorize(
        a_billing, a_auth, path="/invoices", email="amit@example.com"
    )
    assert status_ab == 302
    a_billing.get(cb_ab.removeprefix("http://billing.localhost:8002"), follow_redirects=False)
    amit_billing_html = a_billing.get("/invoices").text
    assert "http://notes.localhost:8001" not in amit_billing_html
    assert "/admin" not in amit_billing_html

    status_an, body_an = _drive_to_auth_authorize(
        a_notes, a_auth, path="/notes", email="amit@example.com"
    )
    assert status_an == 403
    assert "No access to Notes" in body_an
    with NotesSessionLocal() as db:
        assert db.scalar(select(NotesSession).where(NotesSession.user_sub == AMIT_ID)) is None

    with AuthSessionLocal() as db:
        db.execute(
            delete(LoginAttempt).where(
                LoginAttempt.email.in_(
                    ["uday@example.com", "rahul@example.com", "amit@example.com"]
                )
            )
        )
        db.commit()


def test_revoke_and_grant_cli_and_dynamic_product_link(wired_all_products) -> None:
    with AuthSessionLocal() as db:
        seed_auth_data(db)

    u_notes, u_billing, u_auth = (
        TestClient(notes_app),
        TestClient(billing_app),
        TestClient(auth_app),
    )

    # Revoke billing from Uday
    assert cli_main(["revoke", "--email", "uday@example.com", "--product", "billing"]) == 0

    try:
        # Uday logs into Notes: Billing link must NOT appear
        status_n, cb_n = _drive_to_auth_authorize(
            u_notes, u_auth, path="/notes", email="uday@example.com"
        )
        assert status_n == 302
        u_notes.get(cb_n.removeprefix("http://notes.localhost:8001"), follow_redirects=False)
        assert "http://billing.localhost:8002" not in u_notes.get("/notes").text

        # Expire any prior Billing session for Uday and try visiting Billing -> refused 403
        with BillingSessionLocal() as db:
            db.execute(
                update(BillingSession)
                .where(BillingSession.user_sub == UDAY_ID)
                .values(expires_at=utc_now() - timedelta(minutes=1))
            )
            db.commit()

        status_b, body_b = _drive_to_auth_authorize(
            u_billing, u_auth, path="/invoices", email="uday@example.com"
        )
        assert status_b == 403
        assert "No access to Billing" in body_b

        # Grant billing back -> re-login succeeds!
        assert cli_main(["grant", "--email", "uday@example.com", "--product", "billing"]) == 0
        status_b2, cb_b2 = _drive_to_auth_authorize(
            u_billing, u_auth, path="/invoices", email="uday@example.com"
        )
        assert status_b2 == 302
        u_billing.get(cb_b2.removeprefix("http://billing.localhost:8002"), follow_redirects=False)
        assert u_billing.get("/invoices").status_code == 200

        # Add a 3rd product row in auth.products -> appears automatically in nav after re-login
        analytics_id = uuid.uuid4()
        with AuthSessionLocal() as db:
            db.add(
                Product(
                    id=analytics_id,
                    slug="analytics",
                    name="Analytics",
                    client_id="analytics-client",
                    client_secret_hash=hash_token("dev-analytics-secret"),
                    base_url="http://analytics.localhost:8003",
                    redirect_uris=["http://analytics.localhost:8003/callback"],
                    post_logout_redirect_uris=["http://analytics.localhost:8003/"],
                    backchannel_logout_uri="http://analytics:8003/backchannel-logout",
                    is_active=True,
                )
            )
            db.flush()
            db.add(UserProductAccess(user_id=UDAY_ID, product_id=analytics_id))
            db.commit()

        try:
            u_notes2 = TestClient(notes_app)
            status_n2, cb_n2 = _drive_to_auth_authorize(
                u_notes2, u_auth, path="/notes", email="uday@example.com"
            )
            assert status_n2 == 302
            u_notes2.get(cb_n2.removeprefix("http://notes.localhost:8001"), follow_redirects=False)
            assert "http://analytics.localhost:8003" in u_notes2.get("/notes").text
        finally:
            with AuthSessionLocal() as db:
                db.execute(delete(Product).where(Product.id == analytics_id))
                db.commit()
    finally:
        # Ensure Uday retains billing access for subsequent tests/demos
        cli_main(["grant", "--email", "uday@example.com", "--product", "billing"])
        with AuthSessionLocal() as db:
            db.execute(delete(LoginAttempt).where(LoginAttempt.email == "uday@example.com"))
            db.commit()
