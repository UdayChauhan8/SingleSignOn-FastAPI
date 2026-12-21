import re

import httpx
import jwt
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete

from auth_service.db import SessionLocal as AuthSessionLocal
from auth_service.keys import sign_jwt
from auth_service.main import app as auth_app
from auth_service.models import LoginAttempt
from auth_service.seed import seed_auth_data
from auth_service.services.logout import logout_dispatcher
from billing_service.main import app as billing_app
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
def wired_mesh():
    """Wire Notes/Billing -> Auth and Auth -> Notes/Billing back-channel logout in-process."""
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


def _login_both_products(
    notes_client: TestClient, billing_client: TestClient, auth_client: TestClient
) -> None:
    # Log into Notes (also establishes central Auth session)
    n1 = notes_client.get("/notes", follow_redirects=False)
    auth_path = n1.headers["location"].removeprefix("http://auth.localhost:8000")
    login_redirect = auth_client.get(auth_path, follow_redirects=False)
    login_page = auth_client.get(login_redirect.headers["location"])
    r_post = auth_client.post(
        "/login",
        data={
            "email": "uday@example.com",
            "password": "DemoPass123!",
            "csrf_token": _extract_csrf(login_page.text),
            "next": _extract_next(login_page.text),
        },
        follow_redirects=False,
    )
    cb_n = auth_client.get(r_post.headers["location"], follow_redirects=False).headers["location"]
    notes_client.get(cb_n.removeprefix("http://notes.localhost:8001"), follow_redirects=False)
    assert notes_client.get("/notes").status_code == 200

    # SSO into Billing
    b1 = billing_client.get("/invoices", follow_redirects=False)
    b_auth_path = b1.headers["location"].removeprefix("http://auth.localhost:8000")
    cb_b = auth_client.get(b_auth_path, follow_redirects=False).headers["location"]
    billing_client.get(cb_b.removeprefix("http://billing.localhost:8002"), follow_redirects=False)
    assert billing_client.get("/invoices").status_code == 200


def test_logout_from_notes_ends_billing_and_auth_sessions(wired_mesh) -> None:
    with AuthSessionLocal() as db:
        seed_auth_data(db)

    notes_c = TestClient(notes_app)
    billing_c = TestClient(billing_app)
    auth_c = TestClient(auth_app)
    _login_both_products(notes_c, billing_c, auth_c)

    # Logout from Notes
    logout_resp = notes_c.get("/logout", follow_redirects=False)
    assert logout_resp.status_code == 303
    auth_logout_path = logout_resp.headers["location"].removeprefix("http://auth.localhost:8000")
    auth_logout = auth_c.get(auth_logout_path, follow_redirects=False)
    assert auth_logout.status_code == 302
    assert auth_logout.headers["location"] == "http://notes.localhost:8001/"

    # Billing must now reject (redirect to Auth /authorize -> /login, NOT silent SSO)
    b_after = billing_c.get("/invoices", follow_redirects=False)
    assert b_after.status_code == 303
    b_auth_path = b_after.headers["location"].removeprefix("http://auth.localhost:8000")
    b_auth_resp = auth_c.get(b_auth_path, follow_redirects=False)
    assert b_auth_resp.status_code == 303
    assert b_auth_resp.headers["location"].startswith("/login?next=")

    with AuthSessionLocal() as db:
        db.execute(delete(LoginAttempt).where(LoginAttempt.email == "uday@example.com"))
        db.commit()


def test_logout_from_billing_ends_notes_and_auth_sessions(wired_mesh) -> None:
    with AuthSessionLocal() as db:
        seed_auth_data(db)

    notes_c = TestClient(notes_app)
    billing_c = TestClient(billing_app)
    auth_c = TestClient(auth_app)
    _login_both_products(notes_c, billing_c, auth_c)

    # Logout from Billing
    logout_resp = billing_c.get("/logout", follow_redirects=False)
    assert logout_resp.status_code == 303
    auth_logout_path = logout_resp.headers["location"].removeprefix("http://auth.localhost:8000")
    auth_logout = auth_c.get(auth_logout_path, follow_redirects=False)
    assert auth_logout.status_code == 302
    assert auth_logout.headers["location"] == "http://billing.localhost:8002/"

    # Notes must now require fresh login
    n_after = notes_c.get("/notes", follow_redirects=False)
    assert n_after.status_code == 303
    n_auth_path = n_after.headers["location"].removeprefix("http://auth.localhost:8000")
    n_auth_resp = auth_c.get(n_auth_path, follow_redirects=False)
    assert n_auth_resp.status_code == 303
    assert n_auth_resp.headers["location"].startswith("/login?next=")

    with AuthSessionLocal() as db:
        db.execute(delete(LoginAttempt).where(LoginAttempt.email == "uday@example.com"))
        db.commit()


def test_logout_edge_cases_forged_token_unregistered_redirect_csrf_idempotent_unreachable(
    wired_mesh,
) -> None:
    with AuthSessionLocal() as db:
        seed_auth_data(db)

    notes_c = TestClient(notes_app)
    auth_c = TestClient(auth_app)

    # 1. Forged / HS256 / missing-events logout_token rejected at /backchannel-logout
    hs_tok = jwt.encode(
        {"sid": "11111111-1111-1111-1111-111111111111"}, "secret", algorithm="HS256"
    )
    assert notes_c.post("/backchannel-logout", data={"logout_token": hs_tok}).status_code == 400

    # Valid RS256 token but missing backchannel-logout events claim (like an ID token)
    no_event_tok = sign_jwt(
        {"aud": "notes-client", "sid": "11111111-1111-1111-1111-111111111111", "jti": "j1"},
        ttl_seconds=60,
    )
    assert (
        notes_c.post("/backchannel-logout", data={"logout_token": no_event_tok}).status_code == 400
    )

    # 2. Unregistered post_logout_redirect_uri renders confirmation form (no redirect)
    bad_redir = auth_c.get(
        "/logout",
        params={"client_id": "notes-client", "post_logout_redirect_uri": "https://evil.com/"},
        follow_redirects=False,
    )
    assert bad_redir.status_code == 200
    assert "Log Out Everywhere" in bad_redir.text
    csrf = _extract_csrf(bad_redir.text)

    # 3. CSRF failure on POST /logout returns 403
    bad_csrf = auth_c.post("/logout", data={"csrf_token": "wrong"}, follow_redirects=False)
    assert bad_csrf.status_code == 403
    csrf = _extract_csrf(bad_csrf.text)

    # 4. Idempotent logout when already logged out succeeds cleanly
    ok_post = auth_c.post("/logout", data={"csrf_token": csrf}, follow_redirects=False)
    assert ok_post.status_code == 200
    assert "You are logged out" in ok_post.text

    # 5. Auth logout still succeeds if a product back-channel URL is unreachable
    notes_c2 = TestClient(notes_app)
    billing_c2 = TestClient(billing_app)
    auth_c2 = TestClient(auth_app)
    _login_both_products(notes_c2, billing_c2, auth_c2)

    def broken_transport(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("Product down")

    logout_dispatcher.http_client_factory = lambda: httpx.Client(
        transport=httpx.MockTransport(broken_transport)
    )
    res = auth_c2.get(
        "/logout",
        params={
            "client_id": "notes-client",
            "post_logout_redirect_uri": "http://notes.localhost:8001/",
        },
        follow_redirects=False,
    )
    assert res.status_code == 302
    assert auth_c2.get("/", follow_redirects=False).status_code == 303  # Auth session is gone!

    with AuthSessionLocal() as db:
        db.execute(delete(LoginAttempt).where(LoginAttempt.email == "uday@example.com"))
        db.commit()
