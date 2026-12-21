import html
import uuid
from dataclasses import dataclass
from datetime import timedelta
from urllib.parse import urlencode

import httpx
import jwt
from fastapi import FastAPI, Request, Response, status
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from sso_client.config import SSOConfig
from sso_client.jwks import JWKSCache
from sso_client.models import utc_now
from sso_client.security import (
    compute_s256_challenge,
    constant_time_equals,
    generate_random_token,
    hash_token,
    sanitize_return_to,
)


@dataclass
class AuthenticatedUser:
    """Authenticated product user derived from the product's local app_sessions row."""

    sub: uuid.UUID
    email: str
    name: str
    central_sid: uuid.UUID
    products: list[dict[str, str]]
    nav_products: list[dict[str, str]]
    auth_home_url: str = ""
    admin_url: str | None = None


class LoginRequiredError(Exception):
    """Raised by require_user when no active product session exists."""

    def __init__(self, return_to: str) -> None:
        self.return_to = return_to
        super().__init__("Authentication required")


def build_nav_products(products: list[dict[str, str]], current_slug: str) -> list[dict[str, str]]:
    """Return authorized product links excluding the current product."""
    return [p for p in products if p.get("slug") != current_slug and not p.get("is_admin_link")]


def _render_error_page(status_code: int, title: str, message: str) -> HTMLResponse:
    safe_title = html.escape(title)
    safe_msg = html.escape(message)
    body = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>{safe_title}</title>
  <link rel="stylesheet" href="/static/styles.css">
</head>
<body>
  <main class="container">
    <section class="card">
      <h1>{safe_title}</h1>
      <div class="alert-error">{safe_msg}</div>
      <p><a href="/">Try again</a></p>
    </section>
  </main>
</body>
</html>"""
    return HTMLResponse(content=body, status_code=status_code)


class SSOClient:
    """Reusable OIDC + PKCE client for FastAPI product services."""

    def __init__(self, config: SSOConfig) -> None:
        self.config = config
        self.jwks_cache = JWKSCache(
            jwks_url=f"{config.auth_internal_url.rstrip('/')}/.well-known/jwks.json",
            http_client_factory=lambda: self.config.http_client_factory(),
        )

    @property
    def callback_url(self) -> str:
        return f"{self.config.public_url.rstrip('/')}/callback"

    def get_current_user(self, request: Request, db: Session) -> AuthenticatedUser | None:
        """Load the current user from the product's own session cookie."""
        raw_token = request.cookies.get(self.config.session_cookie_name)
        if not raw_token:
            return None

        session_model = self.config.session_model
        row = db.scalar(
            select(session_model).where(
                session_model.token_hash == hash_token(raw_token),
                session_model.expires_at > utc_now(),
            )
        )
        if row is None:
            return None

        products = list(row.products or [])
        admin_url = next(
            (p.get("base_url") for p in products if p.get("is_admin_link")),
            None,
        )
        return AuthenticatedUser(
            sub=row.user_sub,
            email=row.email,
            name=row.name,
            central_sid=row.central_sid,
            products=products,
            nav_products=build_nav_products(products, self.config.product_slug),
            auth_home_url=f"{self.config.auth_public_url.rstrip('/')}/",
            admin_url=admin_url,
        )

    def require_user(self, request: Request, db: Session) -> AuthenticatedUser:
        """Return authenticated user or trigger OIDC login redirect preserving return_to."""
        user = self.get_current_user(request, db)
        if user is None:
            raw_path = request.url.path + (f"?{request.url.query}" if request.url.query else "")
            raise LoginRequiredError(return_to=sanitize_return_to(raw_path))
        return user

    def start_login_redirect(self, db: Session, return_to: str) -> RedirectResponse:
        """Create a single-use PKCE transaction and redirect browser to Auth /authorize."""
        tx_model = self.config.transaction_model
        state = generate_random_token(32)
        code_verifier = generate_random_token(48)
        nonce = generate_random_token(32)
        safe_return_to = sanitize_return_to(return_to)

        tx = tx_model(
            state=state,
            code_verifier=code_verifier,
            nonce=nonce,
            return_to=safe_return_to,
            expires_at=utc_now() + timedelta(minutes=self.config.tx_ttl_minutes),
        )
        db.add(tx)
        db.commit()
        db.refresh(tx)

        params = urlencode(
            {
                "response_type": "code",
                "client_id": self.config.client_id,
                "redirect_uri": self.callback_url,
                "scope": "openid",
                "state": state,
                "nonce": nonce,
                "code_challenge": compute_s256_challenge(code_verifier),
                "code_challenge_method": "S256",
            }
        )
        authorize_url = f"{self.config.auth_public_url.rstrip('/')}/authorize?{params}"
        response = RedirectResponse(url=authorize_url, status_code=status.HTTP_303_SEE_OTHER)
        response.set_cookie(
            key=self.config.tx_cookie_name,
            value=str(tx.id),
            max_age=self.config.tx_ttl_minutes * 60,
            httponly=True,
            samesite="lax",
            secure=self.config.cookie_secure,
            path="/",
        )
        return response

    def verify_id_token(self, id_token: str, *, expected_nonce: str) -> dict:
        """Verify RS256 ID token signature (via JWKS), iss, aud, exp, and nonce."""
        unverified_header = jwt.get_unverified_header(id_token)
        if unverified_header.get("alg") != "RS256":
            raise jwt.InvalidTokenError("Unexpected signing algorithm.")
        kid = unverified_header.get("kid")
        if not kid:
            raise jwt.InvalidTokenError("Missing key id (kid) header.")

        public_key = self.jwks_cache.get_key(kid)
        claims = jwt.decode(
            id_token,
            public_key,
            algorithms=["RS256"],
            issuer=self.config.auth_public_url.rstrip("/"),
            audience=self.config.client_id,
            leeway=30,
        )
        token_nonce = str(claims.get("nonce", ""))
        if not token_nonce or not constant_time_equals(token_nonce, expected_nonce):
            raise jwt.InvalidTokenError("Nonce mismatch.")
        return claims

    def handle_callback(
        self,
        request: Request,
        db: Session,
        *,
        code: str | None,
        state: str | None,
        error: str | None,
    ) -> Response:
        """Complete OIDC callback: consume tx, exchange code, verify ID token, create session."""
        if error:
            return _render_error_page(
                status.HTTP_400_BAD_REQUEST,
                "Sign-in Cancelled",
                f"Authorization failed: {error}",
            )
        if self.get_current_user(request, db) is not None:
            response = RedirectResponse(url="/", status_code=status.HTTP_303_SEE_OTHER)
            response.delete_cookie(key=self.config.tx_cookie_name, path="/")
            return response
        if not code or not state:
            return _render_error_page(
                status.HTTP_400_BAD_REQUEST,
                "Invalid Callback",
                "Missing authorization code or state.",
            )

        raw_tx_id = request.cookies.get(self.config.tx_cookie_name)
        if not raw_tx_id:
            return _render_error_page(
                status.HTTP_400_BAD_REQUEST,
                "Login Expired",
                "Missing login transaction cookie. Please try signing in again.",
            )
        try:
            tx_uuid = uuid.UUID(raw_tx_id)
        except ValueError:
            return _render_error_page(
                status.HTTP_400_BAD_REQUEST, "Invalid Login", "Malformed transaction cookie."
            )

        tx_model = self.config.transaction_model
        # Consume the transaction atomically in one DELETE ... RETURNING statement (single use).
        tx_row = db.execute(
            delete(tx_model)
            .where(tx_model.id == tx_uuid, tx_model.state == state)
            .returning(
                tx_model.state,
                tx_model.code_verifier,
                tx_model.nonce,
                tx_model.return_to,
                tx_model.expires_at,
            )
        ).first()
        db.commit()

        if tx_row is None:
            return _render_error_page(
                status.HTTP_400_BAD_REQUEST,
                "Login Expired",
                "Your login transaction has expired or was already used.",
            )

        tx_state, tx_code_verifier, tx_nonce, tx_return_to, tx_expires_at = tx_row
        if tx_expires_at <= utc_now():
            return _render_error_page(
                status.HTTP_400_BAD_REQUEST,
                "Login Expired",
                "Your login transaction has expired or was already used.",
            )

        if not constant_time_equals(tx_state, state):
            return _render_error_page(
                status.HTTP_400_BAD_REQUEST,
                "Security Check Failed",
                "State parameter mismatch.",
            )

        try:
            with self.config.http_client_factory() as client:
                token_resp = client.post(
                    f"{self.config.auth_internal_url.rstrip('/')}/token",
                    data={
                        "grant_type": "authorization_code",
                        "code": code,
                        "redirect_uri": self.callback_url,
                        "code_verifier": tx_code_verifier,
                        "client_id": self.config.client_id,
                        "client_secret": self.config.client_secret,
                    },
                )
        except httpx.HTTPError:
            return _render_error_page(
                status.HTTP_502_BAD_GATEWAY,
                "Authentication Service Unavailable",
                "Could not reach the central Auth service. Please try again shortly.",
            )

        if token_resp.status_code != 200:
            return _render_error_page(
                status.HTTP_400_BAD_REQUEST,
                "Token Exchange Failed",
                "Could not exchange authorization code for tokens.",
            )

        tokens = token_resp.json()
        id_token = tokens.get("id_token", "")
        access_token = tokens.get("access_token", "")

        try:
            claims = self.verify_id_token(id_token, expected_nonce=tx_nonce)
        except (jwt.PyJWTError, httpx.HTTPError):
            return _render_error_page(
                status.HTTP_400_BAD_REQUEST,
                "Token Verification Failed",
                "ID token signature or claims could not be verified.",
            )

        try:
            with self.config.http_client_factory() as client:
                ui_resp = client.get(
                    f"{self.config.auth_internal_url.rstrip('/')}/userinfo",
                    headers={"Authorization": f"Bearer {access_token}"},
                )
        except httpx.HTTPError:
            return _render_error_page(
                status.HTTP_502_BAD_GATEWAY,
                "Authentication Service Unavailable",
                "Could not load user profile from Auth service.",
            )

        if ui_resp.status_code != 200:
            return _render_error_page(
                status.HTTP_400_BAD_REQUEST,
                "Profile Lookup Failed",
                "Could not verify user permissions.",
            )

        userinfo = ui_resp.json()
        products = userinfo.get("products", [])
        allowed_slugs = {p.get("slug") for p in products}
        if self.config.product_slug not in allowed_slugs:
            return _render_error_page(
                status.HTTP_403_FORBIDDEN,
                "Access Denied",
                f"Your account does not have access to {self.config.product_slug}.",
            )

        raw_session_token = generate_random_token(32)
        stored_products = list(products)
        if userinfo.get("is_admin"):
            stored_products.append(
                {
                    "slug": "_admin",
                    "name": "Admin",
                    "base_url": f"{self.config.auth_public_url.rstrip('/')}/admin",
                    "is_admin_link": True,
                }
            )
        session_model = self.config.session_model
        app_session = session_model(
            token_hash=hash_token(raw_session_token),
            user_sub=uuid.UUID(str(claims["sub"])),
            email=str(userinfo.get("email", claims.get("email", ""))),
            name=str(userinfo.get("name", claims.get("name", ""))),
            products=stored_products,
            central_sid=uuid.UUID(str(claims["sid"])),
            expires_at=utc_now() + timedelta(minutes=self.config.session_ttl_minutes),
        )
        db.add(app_session)
        db.commit()

        target = sanitize_return_to(tx_return_to)
        response = RedirectResponse(url=target, status_code=status.HTTP_303_SEE_OTHER)
        response.delete_cookie(key=self.config.tx_cookie_name, path="/")
        response.set_cookie(
            key=self.config.session_cookie_name,
            value=raw_session_token,
            max_age=self.config.session_ttl_minutes * 60,
            httponly=True,
            samesite="lax",
            secure=self.config.cookie_secure,
            path="/",
        )
        return response

    def logout_local(self, request: Request, db: Session) -> RedirectResponse:
        """Delete local session + cookie and redirect to Auth /logout for global sign-out."""
        raw_token = request.cookies.get(self.config.session_cookie_name)
        if raw_token:
            session_model = self.config.session_model
            db.execute(
                delete(session_model).where(session_model.token_hash == hash_token(raw_token))
            )
            db.commit()

        params = urlencode(
            {
                "client_id": self.config.client_id,
                "post_logout_redirect_uri": f"{self.config.public_url.rstrip('/')}/",
            }
        )
        auth_logout_url = f"{self.config.auth_public_url.rstrip('/')}/logout?{params}"
        response = RedirectResponse(url=auth_logout_url, status_code=status.HTTP_303_SEE_OTHER)
        response.delete_cookie(key=self.config.session_cookie_name, path="/")
        return response

    def handle_backchannel_logout(self, db: Session, *, logout_token: str) -> Response:
        """Verify RS256 logout_token and delete all local sessions for that central_sid."""
        if not logout_token:
            return JSONResponse(
                status_code=status.HTTP_400_BAD_REQUEST,
                content={"error": "invalid_request", "error_description": "Missing logout_token."},
                headers={"Cache-Control": "no-store"},
            )

        try:
            header = jwt.get_unverified_header(logout_token)
            if header.get("alg") != "RS256":
                raise jwt.InvalidTokenError("Unexpected signing algorithm.")
            kid = header.get("kid")
            if not kid:
                raise jwt.InvalidTokenError("Missing kid header.")

            public_key = self.jwks_cache.get_key(kid)
            claims = jwt.decode(
                logout_token,
                public_key,
                algorithms=["RS256"],
                issuer=self.config.auth_public_url.rstrip("/"),
                audience=self.config.client_id,
                leeway=30,
            )
            if "nonce" in claims:
                raise jwt.InvalidTokenError("logout_token must not contain nonce.")
            events = claims.get("events")
            backchannel_event = "http://schemas.openid.net/event/backchannel-logout"
            if not isinstance(events, dict) or backchannel_event not in events:
                raise jwt.InvalidTokenError("Missing backchannel-logout event claim.")
            if not claims.get("jti"):
                raise jwt.InvalidTokenError("Missing jti claim.")
            sid_uuid = uuid.UUID(str(claims.get("sid", "")))
        except (jwt.PyJWTError, httpx.HTTPError, ValueError):
            return JSONResponse(
                status_code=status.HTTP_400_BAD_REQUEST,
                content={"error": "invalid_request", "error_description": "Invalid logout_token."},
                headers={"Cache-Control": "no-store"},
            )

        session_model = self.config.session_model
        db.execute(delete(session_model).where(session_model.central_sid == sid_uuid))
        db.commit()
        return JSONResponse(
            status_code=status.HTTP_200_OK,
            content={"status": "ok"},
            headers={"Cache-Control": "no-store"},
        )

    def install(self, app: FastAPI) -> None:
        """Attach SSO routes and the LoginRequiredError redirect handler to a FastAPI app."""
        from sso_client.router import create_sso_router

        @app.exception_handler(LoginRequiredError)
        def _handle_login_required(request: Request, exc: LoginRequiredError) -> Response:
            db_gen = self.config.get_db()
            db = next(db_gen)
            try:
                return self.start_login_redirect(db, exc.return_to)
            finally:
                try:
                    next(db_gen)
                except StopIteration:
                    pass

        app.include_router(create_sso_router(self))
