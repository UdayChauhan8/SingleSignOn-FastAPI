import json
import os
import re
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from urllib.parse import parse_qs, urlsplit

import jwt
from fastapi.testclient import TestClient
from jwt.algorithms import RSAAlgorithm
from sqlalchemy import delete, select

from auth_service.config import get_settings
from auth_service.db import SessionLocal
from auth_service.main import app
from auth_service.models import AuthorizationCode, LoginAttempt, utc_now
from auth_service.security import hash_token
from auth_service.seed import seed_auth_data
from auth_service.services.oidc import compute_s256_challenge

NOTES_CALLBACK = "http://notes.localhost:8001/callback"
BILLING_CALLBACK = "http://billing.localhost:8002/callback"
NOTES_SECRET = os.getenv("NOTES_CLIENT_SECRET", "dev-notes-client-secret-change-in-prod")
BILLING_SECRET = os.getenv("BILLING_CLIENT_SECRET", "dev-billing-client-secret-change-in-prod")


def _extract_csrf(html: str) -> str:
    match = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
    assert match is not None
    return match.group(1)


def _login_and_get_code(
    client: TestClient,
    *,
    email: str,
    client_id: str,
    redirect_uri: str,
    verifier: str = "test-pkce-verifier-with-sufficient-length-0123456789",
    nonce: str = "nonce-phase4",
    state: str = "state-phase4",
) -> str:
    login_page = client.get("/login")
    csrf = _extract_csrf(login_page.text)
    resp = client.post(
        "/login",
        data={"email": email, "password": "DemoPass123!", "csrf_token": csrf},
        follow_redirects=False,
    )
    assert resp.status_code == 303

    auth_resp = client.get(
        "/authorize",
        params={
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "scope": "openid",
            "state": state,
            "nonce": nonce,
            "code_challenge": compute_s256_challenge(verifier),
            "code_challenge_method": "S256",
        },
        follow_redirects=False,
    )
    assert auth_resp.status_code == 302
    qs = parse_qs(urlsplit(auth_resp.headers["location"]).query)
    return qs["code"][0]


def test_discovery_and_jwks_and_full_token_exchange() -> None:
    with SessionLocal() as db:
        seed_auth_data(db)

    client = TestClient(app)
    disco = client.get("/.well-known/openid-configuration")
    assert disco.status_code == 200
    assert disco.json()["code_challenge_methods_supported"] == ["S256"]

    jwks_resp = client.get("/.well-known/jwks.json")
    assert jwks_resp.status_code == 200
    keys = jwks_resp.json()["keys"]
    assert len(keys) == 1
    jwk = keys[0]
    assert jwk["alg"] == "RS256"
    assert "kid" in jwk

    verifier = "my-super-secret-pkce-verifier-0123456789abcdef"
    code = _login_and_get_code(
        client,
        email="uday@example.com",
        client_id="notes-client",
        redirect_uri=NOTES_CALLBACK,
        verifier=verifier,
        nonce="nonce-uday-1",
    )

    token_resp = client.post(
        "/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": NOTES_CALLBACK,
            "code_verifier": verifier,
            "client_id": "notes-client",
            "client_secret": NOTES_SECRET,
        },
    )
    assert token_resp.status_code == 200
    body = token_resp.json()
    assert body["token_type"] == "Bearer"

    # Verify ID token using JWKS public key
    public_key = RSAAlgorithm.from_jwk(json.dumps(jwk))
    header = jwt.get_unverified_header(body["id_token"])
    assert header["kid"] == jwk["kid"]
    claims = jwt.decode(
        body["id_token"],
        public_key,
        algorithms=["RS256"],
        issuer=get_settings().public_url,
        audience="notes-client",
    )
    assert claims["email"] == "uday@example.com"
    assert claims["nonce"] == "nonce-uday-1"
    assert "sid" in claims

    # Replay of the same code must fail
    replay_resp = client.post(
        "/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": NOTES_CALLBACK,
            "code_verifier": verifier,
            "client_id": "notes-client",
            "client_secret": NOTES_SECRET,
        },
    )
    assert replay_resp.status_code == 400
    assert replay_resp.json()["error"] == "invalid_grant"

    # /userinfo returns Uday's accessible products (Notes + Billing)
    ui_resp = client.get("/userinfo", headers={"Authorization": f"Bearer {body['access_token']}"})
    assert ui_resp.status_code == 200
    slugs = [p["slug"] for p in ui_resp.json()["products"]]
    assert slugs == ["billing", "notes"]

    with SessionLocal() as db:
        db.execute(delete(LoginAttempt).where(LoginAttempt.email == "uday@example.com"))
        db.commit()


def test_concurrent_code_redemption_allows_only_one_winner() -> None:
    with SessionLocal() as db:
        seed_auth_data(db)

    client = TestClient(app)
    verifier = "concurrent-pkce-verifier-0123456789abcdef"
    code = _login_and_get_code(
        client,
        email="uday@example.com",
        client_id="notes-client",
        redirect_uri=NOTES_CALLBACK,
        verifier=verifier,
    )

    def redeem() -> int:
        local_client = TestClient(app)
        resp = local_client.post(
            "/token",
            data={
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": NOTES_CALLBACK,
                "code_verifier": verifier,
                "client_id": "notes-client",
                "client_secret": NOTES_SECRET,
            },
        )
        return resp.status_code

    with ThreadPoolExecutor(max_workers=5) as pool:
        statuses = list(pool.map(lambda _: redeem(), range(5)))

    assert statuses.count(200) == 1
    assert statuses.count(400) == 4

    with SessionLocal() as db:
        db.execute(delete(LoginAttempt).where(LoginAttempt.email == "uday@example.com"))
        db.commit()


def test_token_failure_cases_and_userinfo_security() -> None:
    with SessionLocal() as db:
        seed_auth_data(db)

    client = TestClient(app)
    verifier = "failure-cases-pkce-verifier-0123456789abcdef"

    # 1. Wrong client_secret
    code1 = _login_and_get_code(
        client,
        email="rahul@example.com",
        client_id="notes-client",
        redirect_uri=NOTES_CALLBACK,
        verifier=verifier,
    )
    bad_secret = client.post(
        "/token",
        data={
            "grant_type": "authorization_code",
            "code": code1,
            "redirect_uri": NOTES_CALLBACK,
            "code_verifier": verifier,
            "client_id": "notes-client",
            "client_secret": "wrong-secret",
        },
    )
    assert bad_secret.status_code == 401
    assert bad_secret.json()["error"] == "invalid_client"

    # 2. Wrong redirect_uri
    bad_redir = client.post(
        "/token",
        data={
            "grant_type": "authorization_code",
            "code": code1,
            "redirect_uri": BILLING_CALLBACK,
            "code_verifier": verifier,
            "client_id": "notes-client",
            "client_secret": NOTES_SECRET,
        },
    )
    assert bad_redir.status_code == 400
    assert bad_redir.json()["error"] == "invalid_grant"

    # 3. Code issued to notes-client redeemed by billing-client
    wrong_client = client.post(
        "/token",
        data={
            "grant_type": "authorization_code",
            "code": code1,
            "redirect_uri": NOTES_CALLBACK,
            "code_verifier": verifier,
            "client_id": "billing-client",
            "client_secret": BILLING_SECRET,
        },
    )
    assert wrong_client.status_code == 400
    assert wrong_client.json()["error"] == "invalid_grant"

    # 4. Wrong PKCE code_verifier (also consumes the code so it can't be brute-forced)
    bad_pkce = client.post(
        "/token",
        data={
            "grant_type": "authorization_code",
            "code": code1,
            "redirect_uri": NOTES_CALLBACK,
            "code_verifier": "completely-wrong-verifier",
            "client_id": "notes-client",
            "client_secret": NOTES_SECRET,
        },
    )
    assert bad_pkce.status_code == 400
    assert bad_pkce.json()["error"] == "invalid_grant"

    # 5. Expired code
    code2 = _login_and_get_code(
        client,
        email="rahul@example.com",
        client_id="notes-client",
        redirect_uri=NOTES_CALLBACK,
        verifier=verifier,
    )
    with SessionLocal() as db:
        row = db.scalar(
            select(AuthorizationCode).where(AuthorizationCode.code_hash == hash_token(code2))
        )
        assert row is not None
        row.expires_at = utc_now() - timedelta(seconds=10)
        db.commit()

    expired_resp = client.post(
        "/token",
        data={
            "grant_type": "authorization_code",
            "code": code2,
            "redirect_uri": NOTES_CALLBACK,
            "code_verifier": verifier,
            "client_id": "notes-client",
            "client_secret": NOTES_SECRET,
        },
    )
    assert expired_resp.status_code == 400
    assert expired_resp.json()["error"] == "invalid_grant"

    # 6. /userinfo lists ONLY Rahul's accessible product (notes)
    code3 = _login_and_get_code(
        client,
        email="rahul@example.com",
        client_id="notes-client",
        redirect_uri=NOTES_CALLBACK,
        verifier=verifier,
    )
    ok_resp = client.post(
        "/token",
        data={
            "grant_type": "authorization_code",
            "code": code3,
            "redirect_uri": NOTES_CALLBACK,
            "code_verifier": verifier,
            "client_id": "notes-client",
            "client_secret": NOTES_SECRET,
        },
    )
    assert ok_resp.status_code == 200
    rahul_tokens = ok_resp.json()

    ui_rahul = client.get(
        "/userinfo", headers={"Authorization": f"Bearer {rahul_tokens['access_token']}"}
    )
    assert ui_rahul.status_code == 200
    assert [p["slug"] for p in ui_rahul.json()["products"]] == ["notes"]

    # 7. Tampered token, HS256 token, and ID token used as access token all fail at /userinfo
    tampered = rahul_tokens["access_token"][:-4] + "xxxx"
    assert (
        client.get("/userinfo", headers={"Authorization": f"Bearer {tampered}"}).status_code == 401
    )
    hs_token = jwt.encode(
        {"sub": "11111111-1111-1111-1111-111111111111"}, "secret", algorithm="HS256"
    )
    assert (
        client.get("/userinfo", headers={"Authorization": f"Bearer {hs_token}"}).status_code == 401
    )
    assert (
        client.get(
            "/userinfo", headers={"Authorization": f"Bearer {rahul_tokens['id_token']}"}
        ).status_code
        == 401
    )

    with SessionLocal() as db:
        db.execute(delete(LoginAttempt).where(LoginAttempt.email == "rahul@example.com"))
        db.commit()
