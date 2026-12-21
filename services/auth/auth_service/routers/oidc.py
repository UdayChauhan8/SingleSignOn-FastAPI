from pathlib import Path
from typing import Annotated
from urllib.parse import quote

import jwt
from fastapi import APIRouter, Depends, Form, Header, Request, Response, status
from fastapi.responses import JSONResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session

from auth_service.config import get_settings
from auth_service.db import get_db
from auth_service.keys import get_jwks, verify_access_token
from auth_service.security import (
    constant_time_equals,
    generate_random_token,
    sanitize_next_path,
)
from auth_service.services.auth import get_active_auth_session
from auth_service.services.logout import (
    get_valid_post_logout_redirect,
    perform_global_logout,
)
from auth_service.services.oidc import (
    TokenError,
    build_redirect_with_params,
    exchange_authorization_code,
    get_userinfo_payload,
    get_valid_product_and_redirect,
    issue_authorization_code,
    user_has_product_access,
    validate_authorize_params,
)

TEMPLATES_DIR = Path(__file__).resolve().parent.parent / "templates"
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))

router = APIRouter()


@router.get("/.well-known/jwks.json")
def jwks() -> dict:
    """Expose active RS256 public keys for ID token verification."""
    return get_jwks()


@router.get("/.well-known/openid-configuration")
def openid_configuration() -> dict[str, object]:
    """Static OIDC discovery metadata."""
    base = get_settings().public_url.rstrip("/")
    return {
        "issuer": base,
        "authorization_endpoint": f"{base}/authorize",
        "token_endpoint": f"{base}/token",
        "userinfo_endpoint": f"{base}/userinfo",
        "jwks_uri": f"{base}/.well-known/jwks.json",
        "end_session_endpoint": f"{base}/logout",
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
        "code_challenge_methods_supported": ["S256"],
    }


@router.get("/authorize")
def authorize(
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    response_type: str | None = None,
    client_id: str | None = None,
    redirect_uri: str | None = None,
    scope: str | None = None,
    state: str | None = None,
    nonce: str | None = None,
    code_challenge: str | None = None,
    code_challenge_method: str | None = None,
) -> Response:
    settings = get_settings()

    # 1. Validate client_id and exact redirect_uri FIRST; never redirect on failure.
    product = get_valid_product_and_redirect(db, client_id=client_id, redirect_uri=redirect_uri)
    if product is None or redirect_uri is None:
        return templates.TemplateResponse(
            request=request,
            name="authorize_error.html",
            status_code=status.HTTP_400_BAD_REQUEST,
            context={
                "error_title": "Invalid Authorization Request",
                "error_message": "Unknown or inactive client_id, or unregistered redirect_uri.",
            },
        )

    # 2. Validate remaining OIDC + PKCE parameters; redirect back with error if invalid.
    param_error = validate_authorize_params(
        response_type=response_type,
        scope=scope,
        state=state,
        nonce=nonce,
        code_challenge=code_challenge,
        code_challenge_method=code_challenge_method,
    )
    if param_error is not None:
        err_code, err_desc = param_error
        error_params = {"error": err_code, "error_description": err_desc}
        if state:
            error_params["state"] = state
        return RedirectResponse(
            url=build_redirect_with_params(redirect_uri, error_params),
            status_code=status.HTTP_302_FOUND,
        )

    # 3. Require an active central Auth session; otherwise redirect to /login?next=...
    active = get_active_auth_session(db, request.cookies.get(settings.auth_cookie_name))
    if active is None:
        raw_resume = request.url.path + (f"?{request.url.query}" if request.url.query else "")
        safe_resume = sanitize_next_path(raw_resume)
        login_url = f"/login?next={quote(safe_resume, safe='')}"
        return RedirectResponse(url=login_url, status_code=status.HTTP_303_SEE_OTHER)

    auth_session, user = active

    # 4. Enforce per-product authorization before issuing any code.
    if not user_has_product_access(db, user=user, product=product):
        return templates.TemplateResponse(
            request=request,
            name="no_access.html",
            status_code=status.HTTP_403_FORBIDDEN,
            context={"user": user, "product": product},
        )

    # 5. Issue single-use hashed authorization code and redirect back to product.
    if state is None or nonce is None or code_challenge is None:
        return RedirectResponse(
            url=build_redirect_with_params(
                redirect_uri,
                {"error": "invalid_request", "error_description": "Missing required parameters."},
            ),
            status_code=status.HTTP_302_FOUND,
        )
    raw_code = issue_authorization_code(
        db,
        user=user,
        product=product,
        auth_session=auth_session,
        redirect_uri=redirect_uri,
        code_challenge=code_challenge,
        nonce=nonce,
        ttl_seconds=settings.auth_code_ttl_seconds,
    )
    callback_url = build_redirect_with_params(redirect_uri, {"code": raw_code, "state": state})
    return RedirectResponse(url=callback_url, status_code=status.HTTP_302_FOUND)


@router.post("/token")
def token(
    db: Annotated[Session, Depends(get_db)],
    grant_type: Annotated[str, Form()] = "",
    code: Annotated[str, Form()] = "",
    redirect_uri: Annotated[str, Form()] = "",
    code_verifier: Annotated[str, Form()] = "",
    client_id: Annotated[str, Form()] = "",
    client_secret: Annotated[str, Form()] = "",
) -> Response:
    settings = get_settings()
    try:
        payload = exchange_authorization_code(
            db,
            grant_type=grant_type,
            code=code,
            redirect_uri=redirect_uri,
            code_verifier=code_verifier,
            client_id=client_id,
            client_secret=client_secret,
            public_url=settings.public_url,
            token_ttl_seconds=settings.token_ttl_seconds,
        )
    except TokenError as exc:
        return JSONResponse(
            status_code=exc.status_code,
            content={"error": exc.error, "error_description": exc.description},
            headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
        )

    return JSONResponse(
        status_code=status.HTTP_200_OK,
        content=payload,
        headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
    )


@router.get("/userinfo")
def userinfo(
    db: Annotated[Session, Depends(get_db)],
    authorization: Annotated[str | None, Header()] = None,
) -> Response:
    if not authorization or not authorization.startswith("Bearer "):
        return JSONResponse(
            status_code=status.HTTP_401_UNAUTHORIZED,
            content={"error": "invalid_token", "error_description": "Missing Bearer token."},
            headers={"WWW-Authenticate": "Bearer"},
        )

    raw_token = authorization.removeprefix("Bearer ").strip()
    try:
        claims = verify_access_token(raw_token)
    except jwt.PyJWTError:
        return JSONResponse(
            status_code=status.HTTP_401_UNAUTHORIZED,
            content={"error": "invalid_token", "error_description": "Invalid or expired token."},
            headers={"WWW-Authenticate": "Bearer"},
        )

    payload = get_userinfo_payload(db, user_id_str=str(claims.get("sub", "")))
    if payload is None:
        return JSONResponse(
            status_code=status.HTTP_401_UNAUTHORIZED,
            content={"error": "invalid_token", "error_description": "User not found."},
            headers={"WWW-Authenticate": "Bearer"},
        )
    return JSONResponse(status_code=status.HTTP_200_OK, content=payload)


@router.get("/logout")
def logout_get(
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    client_id: str | None = None,
    post_logout_redirect_uri: str | None = None,
) -> Response:
    settings = get_settings()
    valid_redirect = get_valid_post_logout_redirect(
        db, client_id=client_id, post_logout_redirect_uri=post_logout_redirect_uri
    )
    if valid_redirect is not None:
        perform_global_logout(db, raw_auth_token=request.cookies.get(settings.auth_cookie_name))
        resp = RedirectResponse(url=valid_redirect, status_code=status.HTTP_302_FOUND)
        resp.delete_cookie(key=settings.auth_cookie_name, path="/")
        resp.set_cookie(
            key="auth_flash",
            value="logged_out",
            max_age=30,
            httponly=True,
            samesite="lax",
            secure=settings.cookie_secure,
            path="/",
        )
        return resp

    # Without valid client_id + registered redirect URI, require CSRF-protected POST confirmation.
    csrf_token = request.cookies.get(settings.csrf_cookie_name) or generate_random_token(32)
    resp = templates.TemplateResponse(
        request=request,
        name="logout_confirm.html",
        context={"csrf_token": csrf_token, "error": None},
    )
    resp.set_cookie(
        key=settings.csrf_cookie_name,
        value=csrf_token,
        httponly=True,
        samesite="lax",
        secure=settings.cookie_secure,
        path="/",
    )
    return resp


@router.post("/logout")
def logout_post(
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    csrf_token: Annotated[str, Form()] = "",
) -> Response:
    settings = get_settings()
    cookie_csrf = request.cookies.get(settings.csrf_cookie_name, "")
    if not cookie_csrf or not csrf_token or not constant_time_equals(cookie_csrf, csrf_token):
        new_csrf = generate_random_token(32)
        resp = templates.TemplateResponse(
            request=request,
            name="logout_confirm.html",
            status_code=status.HTTP_403_FORBIDDEN,
            context={"csrf_token": new_csrf, "error": "Invalid CSRF token. Please try again."},
        )
        resp.set_cookie(
            key=settings.csrf_cookie_name,
            value=new_csrf,
            httponly=True,
            samesite="lax",
            secure=settings.cookie_secure,
            path="/",
        )
        return resp

    perform_global_logout(db, raw_auth_token=request.cookies.get(settings.auth_cookie_name))
    resp = templates.TemplateResponse(
        request=request,
        name="logged_out.html",
        context={},
    )
    resp.delete_cookie(key=settings.auth_cookie_name, path="/")
    return resp
