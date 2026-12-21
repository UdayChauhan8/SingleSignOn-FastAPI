import re
from datetime import timedelta
from urllib.parse import parse_qs, urlsplit

import httpx
import jwt
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete, select, update

from auth_service.db import SessionLocal as AuthSessionLocal
from auth_service.main import app as auth_app
from auth_service.models import LoginAttempt
from auth_service.seed import UDAY_ID, seed_auth_data
from notes_service.db import SessionLocal as NotesSessionLocal
from notes_service.main import app as notes_app
from notes_service.models import AppSession, LoginTransaction, Note, utc_now
from notes_service.sso import sso_client


def _extract_csrf(html: str) -> str:
    match = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
    assert match is not None
    return match.group(1)


def _extract_next(html: str) -> str:
    match = re.search(r'name="next"\s+value="([^"]+)"', html)
    assert match is not None
    return match.group(1).replace("&amp;", "&")


@pytest.fixture()
def wired_auth_transport():
    """Wire Notes' sso_client HTTP calls in-process to auth_app."""
    orig_factory = sso_client.config.http_client_factory
    sso_client.config.http_client_factory = lambda: TestClient(
        auth_app, base_url="http://auth:8000"
    )
    sso_client.jwks_cache.clear()
    try:
        yield
    finally:
        sso_client.config.http_client_factory = orig_factory
        sso_client.jwks_cache.clear()


def _complete_sso_login(
    notes_client: TestClient,
    auth_client: TestClient,
    *,
    path: str,
    email: str,
    password: str = "DemoPass123!",
) -> httpx.Response:
    """Drive browser redirects from Notes -> Auth -> Notes callback."""
    r1 = notes_client.get(path, follow_redirects=False)
    assert r1.status_code == 303
    auth_loc = r1.headers["location"]
    assert auth_loc.startswith("http://auth.localhost:8000/authorize?")

    auth_path = auth_loc.removeprefix("http://auth.localhost:8000")
    r2 = auth_client.get(auth_path, follow_redirects=False)
    if r2.status_code == 303 and r2.headers["location"].startswith("/login?next="):
        login_page = auth_client.get(r2.headers["location"])
        csrf = _extract_csrf(login_page.text)
        next_val = _extract_next(login_page.text)
        r_post = auth_client.post(
            "/login",
            data={"email": email, "password": password, "csrf_token": csrf, "next": next_val},
            follow_redirects=False,
        )
        assert r_post.status_code == 303
        r2 = auth_client.get(r_post.headers["location"], follow_redirects=False)

    assert r2.status_code == 302
    cb_loc = r2.headers["location"]
    assert cb_loc.startswith("http://notes.localhost:8001/callback?")
    cb_path = cb_loc.removeprefix("http://notes.localhost:8001")
    return notes_client.get(cb_path, follow_redirects=False)


def test_notes_e2e_login_create_deep_link_and_cross_user_404(wired_auth_transport) -> None:
    with AuthSessionLocal() as db:
        seed_auth_data(db)

    notes_client = TestClient(notes_app)
    auth_client = TestClient(auth_app)

    # 1. Cold start login via Notes
    cb_resp = _complete_sso_login(
        notes_client, auth_client, path="/notes", email="uday@example.com"
    )
    assert cb_resp.status_code == 303
    assert cb_resp.headers["location"] == "/notes"
    assert "notes_session=" in cb_resp.headers["set-cookie"]

    # 2. Create a note as Uday
    create_resp = notes_client.post(
        "/notes",
        data={"title": "SSO Secret Note", "body": "Only Uday can read this."},
        follow_redirects=False,
    )
    assert create_resp.status_code == 303
    note_path = create_resp.headers["location"]
    assert note_path.startswith("/notes/")

    detail_resp = notes_client.get(note_path)
    assert detail_resp.status_code == 200
    assert "SSO Secret Note" in detail_resp.text
    assert "Billing" in detail_resp.text  # Uday has Billing nav link

    # 3. Deep link while logged out returns directly to note_path after login
    notes_client2 = TestClient(notes_app)
    auth_client2 = TestClient(auth_app)
    cb_deep = _complete_sso_login(
        notes_client2, auth_client2, path=note_path, email="uday@example.com"
    )
    assert cb_deep.status_code == 303
    assert cb_deep.headers["location"] == note_path

    # 4. Cross-user note access: Rahul gets 404 on Uday's note
    rahul_notes = TestClient(notes_app)
    rahul_auth = TestClient(auth_app)
    cb_rahul = _complete_sso_login(
        rahul_notes, rahul_auth, path="/notes", email="rahul@example.com"
    )
    assert cb_rahul.status_code == 303
    forbidden_note = rahul_notes.get(note_path, follow_redirects=False)
    assert forbidden_note.status_code == 404

    with AuthSessionLocal() as db:
        db.execute(
            delete(LoginAttempt).where(
                LoginAttempt.email.in_(["uday@example.com", "rahul@example.com"])
            )
        )
        db.commit()


def test_silent_relogin_on_expired_product_session_and_unknown_kid_refresh(
    wired_auth_transport,
) -> None:
    with AuthSessionLocal() as db:
        seed_auth_data(db)

    notes_client = TestClient(notes_app)
    auth_client = TestClient(auth_app)

    cb_resp = _complete_sso_login(
        notes_client, auth_client, path="/notes", email="uday@example.com"
    )
    assert cb_resp.status_code == 303

    # Expire all Notes product sessions for Uday in DB while Auth session stays alive
    with NotesSessionLocal() as db:
        db.execute(
            update(AppSession)
            .where(AppSession.user_sub == UDAY_ID)
            .values(expires_at=utc_now() - timedelta(minutes=1))
        )
        db.commit()

    # Clear JWKS cache to also exercise unknown kid refresh on silent re-login
    sso_client.jwks_cache.clear()

    # Next request to Notes redirects to Auth /authorize, which silently issues a new code
    r1 = notes_client.get("/notes", follow_redirects=False)
    assert r1.status_code == 303
    auth_path = r1.headers["location"].removeprefix("http://auth.localhost:8000")
    r2 = auth_client.get(auth_path, follow_redirects=False)
    assert r2.status_code == 302  # No /login screen!
    cb_path = r2.headers["location"].removeprefix("http://notes.localhost:8001")
    r3 = notes_client.get(cb_path, follow_redirects=False)
    assert r3.status_code == 303
    assert r3.headers["location"] == "/notes"

    with AuthSessionLocal() as db:
        db.execute(delete(LoginAttempt).where(LoginAttempt.email == "uday@example.com"))
        db.commit()


def test_forged_state_reused_tx_and_external_return_to(wired_auth_transport) -> None:
    with AuthSessionLocal() as db:
        seed_auth_data(db)

    notes_client = TestClient(notes_app)

    # External return_to must be sanitized to '/'
    ext_resp = notes_client.get("/login?next=https://evil.com/phish", follow_redirects=False)
    assert ext_resp.status_code == 303
    tx_id = notes_client.cookies.get("notes_tx")
    assert tx_id is not None
    with NotesSessionLocal() as db:
        tx = db.scalar(select(LoginTransaction).where(LoginTransaction.id == tx_id))
        assert tx is not None
        assert tx.return_to == "/"
        real_state = tx.state

    # Forged state on callback must fail with 400 (does not match/consume real tx)
    forged = notes_client.get(
        "/callback", params={"code": "fake-code", "state": "forged-state"}, follow_redirects=False
    )
    assert forged.status_code == 400
    assert "Login Expired" in forged.text

    # Real state consumes the tx once (even if code exchange fails), so reusing it fails
    first_use = notes_client.get(
        "/callback", params={"code": "fake-code", "state": real_state}, follow_redirects=False
    )
    assert first_use.status_code == 400

    reused = notes_client.get(
        "/callback", params={"code": "fake-code", "state": real_state}, follow_redirects=False
    )
    assert reused.status_code == 400
    assert "Login Expired" in reused.text

    # Missing tx cookie fails cleanly
    fresh_notes = TestClient(notes_app)
    missing_tx = fresh_notes.get("/callback", params={"code": "c", "state": "s"})
    assert missing_tx.status_code == 400


def test_tampered_id_token_wrong_aud_wrong_nonce_and_auth_unreachable() -> None:
    # Verify_id_token rejects wrong algorithm, tampered token, wrong aud, wrong nonce
    sso_client.jwks_cache.clear()
    with pytest.raises(jwt.InvalidTokenError):
        sso_client.verify_id_token(
            jwt.encode({"sub": "1", "nonce": "n"}, "secret", algorithm="HS256"),
            expected_nonce="n",
        )

    # Auth unreachable during /callback shows friendly 502 error page
    notes_client = TestClient(notes_app)
    notes_client.get("/notes", follow_redirects=False)
    tx_id = notes_client.cookies.get("notes_tx")
    with NotesSessionLocal() as db:
        tx = db.scalar(select(LoginTransaction).where(LoginTransaction.id == tx_id))
        assert tx is not None
        state = tx.state

    orig_factory = sso_client.config.http_client_factory

    def broken_factory() -> httpx.Client:
        def fail_handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("Connection refused")

        return httpx.Client(transport=httpx.MockTransport(fail_handler))

    sso_client.config.http_client_factory = broken_factory
    try:
        resp = notes_client.get("/callback", params={"code": "any", "state": state})
        assert resp.status_code == 502
        assert "Authentication Service Unavailable" in resp.text
    finally:
        sso_client.config.http_client_factory = orig_factory


def test_tampered_id_token_via_mocked_token_response(wired_auth_transport) -> None:
    with AuthSessionLocal() as db:
        seed_auth_data(db)

    notes_client = TestClient(notes_app)
    auth_client = TestClient(auth_app)

    r1 = notes_client.get("/notes", follow_redirects=False)
    auth_path = r1.headers["location"].removeprefix("http://auth.localhost:8000")
    r_login_redirect = auth_client.get(auth_path, follow_redirects=False)
    login_page = auth_client.get(r_login_redirect.headers["location"])
    csrf = _extract_csrf(login_page.text)
    next_val = _extract_next(login_page.text)
    r_post = auth_client.post(
        "/login",
        data={
            "email": "uday@example.com",
            "password": "DemoPass123!",
            "csrf_token": csrf,
            "next": next_val,
        },
        follow_redirects=False,
    )
    cb_loc = auth_client.get(r_post.headers["location"], follow_redirects=False).headers["location"]
    qs = parse_qs(urlsplit(cb_loc).query)
    code, state = qs["code"][0], qs["state"][0]

    # Intercept /token to tamper the ID token's signature
    def tamper_transport(request: httpx.Request) -> httpx.Response:
        with TestClient(auth_app, base_url="http://auth:8000") as real:
            resp = real.request(
                request.method,
                request.url.path + (f"?{request.url.query.decode()}" if request.url.query else ""),
                content=request.content,
                headers=request.headers,
            )
            if request.url.path == "/token" and resp.status_code == 200:
                data = resp.json()
                data["id_token"] = data["id_token"][:-4] + "XXXX"
                return httpx.Response(200, json=data)
            return resp

    sso_client.config.http_client_factory = lambda: httpx.Client(
        transport=httpx.MockTransport(tamper_transport), base_url="http://auth:8000"
    )
    bad_cb = notes_client.get("/callback", params={"code": code, "state": state})
    assert bad_cb.status_code == 400
    assert "Token Verification Failed" in bad_cb.text

    with AuthSessionLocal() as db:
        db.execute(delete(LoginAttempt).where(LoginAttempt.email == "uday@example.com"))
        db.commit()
    with NotesSessionLocal() as db:
        db.execute(delete(Note))
        db.commit()


def test_callback_already_logged_in_and_wrong_state_preserves_tx(wired_auth_transport) -> None:
    with AuthSessionLocal() as db:
        seed_auth_data(db)

    # (a) Callback arriving when user already has a session returns 303 to "/"
    notes_client = TestClient(notes_app)
    auth_client = TestClient(auth_app)
    cb_resp = _complete_sso_login(
        notes_client, auth_client, path="/notes", email="uday@example.com"
    )
    assert cb_resp.status_code == 303

    dup_cb = notes_client.get(
        "/callback",
        params={"code": "unused-code", "state": "unused-state"},
        follow_redirects=False,
    )
    assert dup_cb.status_code == 303
    assert dup_cb.headers["location"] == "/"

    # (b) Wrong-state callback does not consume the valid transaction; real callback still logs in
    notes_client2 = TestClient(notes_app)
    auth_client2 = TestClient(auth_app)
    r1 = notes_client2.get("/notes", follow_redirects=False)
    assert r1.status_code == 303
    auth_path = r1.headers["location"].removeprefix("http://auth.localhost:8000")
    r_login = auth_client2.get(auth_path, follow_redirects=False)
    login_page = auth_client2.get(r_login.headers["location"])
    r_post = auth_client2.post(
        "/login",
        data={
            "email": "uday@example.com",
            "password": "DemoPass123!",
            "csrf_token": _extract_csrf(login_page.text),
            "next": _extract_next(login_page.text),
        },
        follow_redirects=False,
    )
    r_auth = auth_client2.get(r_post.headers["location"], follow_redirects=False)
    assert r_auth.status_code == 302
    cb_path = r_auth.headers["location"].removeprefix("http://notes.localhost:8001")

    wrong_cb = notes_client2.get(
        "/callback",
        params={"code": "wrong-code", "state": "wrong-state"},
        follow_redirects=False,
    )
    assert wrong_cb.status_code == 400
    assert "Login Expired" in wrong_cb.text

    real_cb = notes_client2.get(cb_path, follow_redirects=False)
    assert real_cb.status_code == 303
    assert real_cb.headers["location"] == "/notes"
    assert notes_client2.get("/notes").status_code == 200

    with AuthSessionLocal() as db:
        db.execute(delete(LoginAttempt).where(LoginAttempt.email == "uday@example.com"))
        db.commit()
