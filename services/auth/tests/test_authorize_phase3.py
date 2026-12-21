import re
from urllib.parse import parse_qs, urlsplit

from fastapi.testclient import TestClient
from sqlalchemy import delete, select

from auth_service.db import SessionLocal
from auth_service.main import app
from auth_service.models import AuthorizationCode, LoginAttempt, Product, utc_now
from auth_service.security import hash_token, sanitize_next_path
from auth_service.seed import seed_auth_data

NOTES_CALLBACK = "http://notes.localhost:8001/callback"
BILLING_CALLBACK = "http://billing.localhost:8002/callback"


def _extract_csrf(html: str) -> str:
    match = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
    assert match is not None
    return match.group(1)


def _authorize_params(**overrides: str) -> dict[str, str]:
    params = {
        "response_type": "code",
        "client_id": "notes-client",
        "redirect_uri": NOTES_CALLBACK,
        "scope": "openid",
        "state": "state-abc-123",
        "nonce": "nonce-xyz-789",
        "code_challenge": "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
        "code_challenge_method": "S256",
    }
    params.update(overrides)
    return params


def test_logged_out_user_redirects_to_login_and_resumes_authorize() -> None:
    with SessionLocal() as db:
        seed_auth_data(db)

    client = TestClient(app)
    auth_resp = client.get("/authorize", params=_authorize_params(), follow_redirects=False)
    assert auth_resp.status_code == 303
    location = auth_resp.headers["location"]
    assert location.startswith("/login?next=")

    login_page = client.get(location)
    assert login_page.status_code == 200
    csrf = _extract_csrf(login_page.text)

    # Extract the sanitized next URL from the hidden form input
    next_match = re.search(r'name="next"\s+value="([^"]+)"', login_page.text)
    assert next_match is not None
    next_val = next_match.group(1).replace("&amp;", "&")

    login_resp = client.post(
        "/login",
        data={
            "email": "uday@example.com",
            "password": "DemoPass123!",
            "csrf_token": csrf,
            "next": next_val,
        },
        follow_redirects=False,
    )
    assert login_resp.status_code == 303
    assert login_resp.headers["location"].startswith("/authorize?")

    # Resuming /authorize now that Auth session cookie is set issues a code
    resumed = client.get(login_resp.headers["location"], follow_redirects=False)
    assert resumed.status_code == 302
    redirected = urlsplit(resumed.headers["location"])
    assert f"{redirected.scheme}://{redirected.netloc}{redirected.path}" == NOTES_CALLBACK
    qs = parse_qs(redirected.query)
    assert qs["state"] == ["state-abc-123"]
    raw_code = qs["code"][0]

    with SessionLocal() as db:
        code_row = db.scalar(
            select(AuthorizationCode).where(AuthorizationCode.code_hash == hash_token(raw_code))
        )
        assert code_row is not None
        assert code_row.used_at is None
        assert code_row.expires_at > utc_now()
        db.delete(code_row)
        db.execute(delete(LoginAttempt).where(LoginAttempt.email == "uday@example.com"))
        db.commit()


def test_invalid_client_redirect_and_inactive_product_never_redirect() -> None:
    with SessionLocal() as db:
        seed_auth_data(db)

    client = TestClient(app)

    # Bad client_id
    r1 = client.get(
        "/authorize",
        params=_authorize_params(client_id="unknown-client"),
        follow_redirects=False,
    )
    assert r1.status_code == 400
    assert "location" not in r1.headers

    # Unregistered redirect_uri (even with valid client_id)
    r2 = client.get(
        "/authorize",
        params=_authorize_params(redirect_uri="https://evil.example.com/steal"),
        follow_redirects=False,
    )
    assert r2.status_code == 400
    assert "location" not in r2.headers

    # Inactive product
    with SessionLocal() as db:
        notes = db.scalar(select(Product).where(Product.slug == "notes"))
        assert notes is not None
        notes.is_active = False
        db.commit()

    try:
        r3 = client.get("/authorize", params=_authorize_params(), follow_redirects=False)
        assert r3.status_code == 400
        assert "location" not in r3.headers
    finally:
        with SessionLocal() as db:
            notes = db.scalar(select(Product).where(Product.slug == "notes"))
            assert notes is not None
            notes.is_active = True
            db.commit()


def test_invalid_pkce_or_missing_params_redirects_with_error() -> None:
    with SessionLocal() as db:
        seed_auth_data(db)

    client = TestClient(app)

    # Reject plain PKCE
    r_plain = client.get(
        "/authorize",
        params=_authorize_params(code_challenge_method="plain"),
        follow_redirects=False,
    )
    assert r_plain.status_code == 302
    qs_plain = parse_qs(urlsplit(r_plain.headers["location"]).query)
    assert qs_plain["error"] == ["invalid_request"]
    assert qs_plain["state"] == ["state-abc-123"]

    # Reject missing nonce
    bad_params = _authorize_params()
    del bad_params["nonce"]
    r_nonce = client.get("/authorize", params=bad_params, follow_redirects=False)
    assert r_nonce.status_code == 302
    qs_nonce = parse_qs(urlsplit(r_nonce.headers["location"]).query)
    assert qs_nonce["error"] == ["invalid_request"]


def test_no_access_user_gets_403_and_no_code_issued() -> None:
    with SessionLocal() as db:
        seed_auth_data(db)

    client = TestClient(app)
    login_page = client.get("/login")
    csrf = _extract_csrf(login_page.text)
    client.post(
        "/login",
        data={"email": "rahul@example.com", "password": "DemoPass123!", "csrf_token": csrf},
        follow_redirects=False,
    )

    # Rahul has Notes only, NOT Billing
    resp = client.get(
        "/authorize",
        params=_authorize_params(
            client_id="billing-client",
            redirect_uri=BILLING_CALLBACK,
            state="rahul-billing-state",
        ),
        follow_redirects=False,
    )
    assert resp.status_code == 403
    assert "No access to Billing" in resp.text

    with SessionLocal() as db:
        db.execute(delete(LoginAttempt).where(LoginAttempt.email == "rahul@example.com"))
        db.commit()


def test_open_redirect_attempts_in_next_sanitize_to_root() -> None:
    bad_targets = [
        None,
        "",
        "https://evil.com/phish",
        "http://auth.localhost:8000/login",
        "//evil.com/path",
        "/\\evil.com",
        "javascript:alert(1)",
        "/ok\r\nSet-Cookie: a=b",
        "relative-no-slash",
    ]
    for target in bad_targets:
        assert sanitize_next_path(target) == "/"

    assert sanitize_next_path("/authorize?client_id=notes-client") == (
        "/authorize?client_id=notes-client"
    )
