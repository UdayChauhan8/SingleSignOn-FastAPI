import re
import uuid

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete

from auth_service.db import SessionLocal as AuthSessionLocal
from auth_service.main import app as auth_app
from auth_service.models import LoginAttempt, User
from auth_service.seed import seed_auth_data
from auth_service.services.auth import grant_product_access
from auth_service.services.logout import logout_dispatcher
from billing_service.db import SessionLocal as BillingSessionLocal
from billing_service.main import app as billing_app
from billing_service.models import Invoice
from billing_service.seed import seed_billing_data
from billing_service.sso import sso_client as billing_sso
from notes_service.db import SessionLocal as NotesSessionLocal
from notes_service.main import app as notes_app
from notes_service.models import Note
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
def wired_full_stack():
    orig_notes = notes_sso.config.http_client_factory
    orig_billing = billing_sso.config.http_client_factory
    orig_logout = logout_dispatcher.http_client_factory

    auth_factory = lambda: TestClient(auth_app, base_url="http://auth:8000")  # noqa: E731
    notes_sso.config.http_client_factory = auth_factory
    billing_sso.config.http_client_factory = auth_factory

    def backchannel_transport(request: httpx.Request) -> httpx.Response:
        target_app = notes_app if request.url.host == "notes" else billing_app
        with TestClient(target_app, base_url=f"http://{request.url.host}:{request.url.port}") as c:
            return c.request(
                request.method,
                request.url.path,
                content=request.content,
                headers=request.headers,
            )

    logout_dispatcher.http_client_factory = lambda: httpx.Client(
        transport=httpx.MockTransport(backchannel_transport)
    )
    notes_sso.jwks_cache.clear()
    billing_sso.jwks_cache.clear()
    try:
        yield
    finally:
        notes_sso.config.http_client_factory = orig_notes
        billing_sso.config.http_client_factory = orig_billing
        logout_dispatcher.http_client_factory = orig_logout
        notes_sso.jwks_cache.clear()
        billing_sso.jwks_cache.clear()


def test_full_end_to_end_sso_journey(wired_full_stack) -> None:
    with AuthSessionLocal() as db:
        seed_auth_data(db)
    with BillingSessionLocal() as db:
        seed_billing_data(db)

    email = f"journey-{uuid.uuid4().hex[:8]}@example.com"
    password = "JourneyPassword123!"

    auth_c = TestClient(auth_app)
    notes_c = TestClient(notes_app)
    billing_c = TestClient(billing_app)

    # 1. Register a brand-new user on Auth
    reg_page = auth_c.get("/register")
    reg_resp = auth_c.post(
        "/register",
        data={
            "name": "Journey User",
            "email": email,
            "password": password,
            "csrf_token": _extract_csrf(reg_page.text),
        },
        follow_redirects=False,
    )
    assert reg_resp.status_code == 303

    # 2. Grant Notes access only: Notes works, Billing link hidden, Billing returns 403
    with AuthSessionLocal() as db:
        grant_product_access(db, email=email, product_slug="notes")

    n1 = notes_c.get("/notes", follow_redirects=False)
    n_auth_path = n1.headers["location"].removeprefix("http://auth.localhost:8000")
    n_cb = auth_c.get(n_auth_path, follow_redirects=False).headers["location"]
    notes_c.get(n_cb.removeprefix("http://notes.localhost:8001"), follow_redirects=False)
    notes_html = notes_c.get("/notes").text
    assert email in notes_html
    assert "http://billing.localhost:8002" not in notes_html

    b_denied = billing_c.get("/invoices", follow_redirects=False)
    b_denied_auth = b_denied.headers["location"].removeprefix("http://auth.localhost:8000")
    assert auth_c.get(b_denied_auth, follow_redirects=False).status_code == 403

    # 3. Grant Billing access -> SSO into Billing with NO login prompt, 3 distinct cookies
    with AuthSessionLocal() as db:
        grant_product_access(db, email=email, product_slug="billing")

    b1 = billing_c.get("/invoices", follow_redirects=False)
    b_auth_path = b1.headers["location"].removeprefix("http://auth.localhost:8000")
    b_cb_resp = auth_c.get(b_auth_path, follow_redirects=False)
    assert b_cb_resp.status_code == 302
    billing_c.get(
        b_cb_resp.headers["location"].removeprefix("http://billing.localhost:8002"),
        follow_redirects=False,
    )
    assert billing_c.get("/invoices").status_code == 200
    assert auth_c.cookies.get("auth_session")
    assert notes_c.cookies.get("notes_session")
    assert billing_c.cookies.get("billing_session")

    # Create a note and an invoice for this user
    n_create = notes_c.post(
        "/notes",
        data={"title": "E2E Note", "body": "Full journey note"},
        follow_redirects=False,
    )
    assert n_create.status_code == 303
    inv_create = billing_c.post(
        "/invoices",
        data={
            "invoice_number": f"INV-{uuid.uuid4().hex[:6]}",
            "customer": "Test Co",
            "amount": "99.50",
        },
        follow_redirects=False,
    )
    assert inv_create.status_code == 303
    inv_path = inv_create.headers["location"]

    # 4. Cold-start deep link to the created invoice from a fresh logged-out browser
    cold_billing = TestClient(billing_app)
    cold_auth = TestClient(auth_app)
    c1 = cold_billing.get(inv_path, follow_redirects=False)
    c_auth_path = c1.headers["location"].removeprefix("http://auth.localhost:8000")
    c_login_page = cold_auth.get(
        cold_auth.get(c_auth_path, follow_redirects=False).headers["location"]
    )
    c_post = cold_auth.post(
        "/login",
        data={
            "email": email,
            "password": password,
            "csrf_token": _extract_csrf(c_login_page.text),
            "next": _extract_next(c_login_page.text),
        },
        follow_redirects=False,
    )
    c_cb = cold_auth.get(c_post.headers["location"], follow_redirects=False).headers["location"]
    c_final = cold_billing.get(
        c_cb.removeprefix("http://billing.localhost:8002"), follow_redirects=False
    )
    assert c_final.status_code == 303
    assert c_final.headers["location"] == inv_path
    assert cold_billing.get(inv_path).status_code == 200

    # 5. Global logout from Billing ends Notes, Billing, and Auth sessions
    b_logout = billing_c.get("/logout", follow_redirects=False)
    a_logout_path = b_logout.headers["location"].removeprefix("http://auth.localhost:8000")
    assert auth_c.get(a_logout_path, follow_redirects=False).status_code == 302

    # Notes now redirects to Auth /authorize -> /login (no silent SSO!)
    n_after = notes_c.get("/notes", follow_redirects=False)
    assert n_after.status_code == 303
    n_after_auth = n_after.headers["location"].removeprefix("http://auth.localhost:8000")
    n_after_resp = auth_c.get(n_after_auth, follow_redirects=False)
    assert n_after_resp.status_code == 303
    assert n_after_resp.headers["location"].startswith("/login?next=")

    with AuthSessionLocal() as db:
        user = db.query(User).filter(User.email == email).first()
        if user is not None:
            with NotesSessionLocal() as ndb:
                ndb.execute(delete(Note).where(Note.owner_sub == user.id))
                ndb.commit()
            with BillingSessionLocal() as bdb:
                bdb.execute(delete(Invoice).where(Invoice.owner_sub == user.id))
                bdb.commit()
            db.delete(user)
        db.execute(delete(LoginAttempt).where(LoginAttempt.email == email))
        db.commit()
