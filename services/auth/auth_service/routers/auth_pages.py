from pathlib import Path
from typing import Annotated
from urllib.parse import quote

from fastapi import APIRouter, Depends, Form, Request, Response, status
from fastapi.responses import RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session

from auth_service.config import get_settings
from auth_service.db import get_db
from auth_service.security import (
    constant_time_equals,
    generate_random_token,
    sanitize_next_path,
)
from auth_service.services.auth import (
    EmailAlreadyRegisteredError,
    InvalidCredentialsError,
    RateLimitExceededError,
    ValidationError,
    authenticate_user,
    create_auth_session,
    get_active_auth_session,
    register_user,
)
from auth_service.services.oidc import get_userinfo_payload

TEMPLATES_DIR = Path(__file__).resolve().parent.parent / "templates"
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))

router = APIRouter()


def _set_csrf_cookie(response: Response, token: str) -> None:
    settings = get_settings()
    response.set_cookie(
        key=settings.csrf_cookie_name,
        value=token,
        httponly=True,
        samesite="lax",
        secure=settings.cookie_secure,
        path="/",
    )


def _set_session_cookie(response: Response, raw_token: str) -> None:
    settings = get_settings()
    # Host-only cookie (no Domain attribute), HttpOnly, SameSite=Lax.
    response.set_cookie(
        key=settings.auth_cookie_name,
        value=raw_token,
        max_age=settings.session_ttl_hours * 3600,
        httponly=True,
        samesite="lax",
        secure=settings.cookie_secure,
        path="/",
    )


def _verify_csrf(request: Request, form_token: str) -> bool:
    settings = get_settings()
    cookie_token = request.cookies.get(settings.csrf_cookie_name, "")
    if not cookie_token or not form_token:
        return False
    return constant_time_equals(cookie_token, form_token)


def _get_or_create_csrf_token(request: Request) -> str:
    settings = get_settings()
    existing = request.cookies.get(settings.csrf_cookie_name)
    return existing or generate_random_token(32)


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


@router.get("/")
def home(request: Request, db: Annotated[Session, Depends(get_db)]) -> Response:
    settings = get_settings()
    raw_token = request.cookies.get(settings.auth_cookie_name)
    active = get_active_auth_session(db, raw_token)
    if active is None:
        return RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)

    auth_session, user = active
    csrf_token = _get_or_create_csrf_token(request)
    userinfo = get_userinfo_payload(db, user_id_str=str(user.id)) or {}
    resp = templates.TemplateResponse(
        request=request,
        name="logged_in.html",
        context={
            "user": user,
            "session": auth_session,
            "is_admin": user.email.lower() in settings.admin_email_set,
            "nav_products": userinfo.get("products", []),
            "csrf_token": csrf_token,
        },
    )
    _set_csrf_cookie(resp, csrf_token)
    return resp


@router.get("/register")
def register_page(request: Request, next: str | None = None) -> Response:
    settings = get_settings()
    csrf_token = _get_or_create_csrf_token(request)
    safe_next = sanitize_next_path(next)
    response = templates.TemplateResponse(
        request=request,
        name="register.html",
        context={
            "csrf_token": csrf_token,
            "min_password_length": settings.min_password_length,
            "error": None,
            "name": "",
            "email": "",
            "next_url": safe_next,
            "next_encoded": quote(safe_next, safe=""),
        },
    )
    _set_csrf_cookie(response, csrf_token)
    return response


@router.post("/register")
def register_submit(
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    name: Annotated[str, Form()] = "",
    email: Annotated[str, Form()] = "",
    password: Annotated[str, Form()] = "",
    csrf_token: Annotated[str, Form()] = "",
    next: Annotated[str, Form()] = "/",
) -> Response:
    settings = get_settings()
    safe_next = sanitize_next_path(next)
    if not _verify_csrf(request, csrf_token):
        new_csrf = _get_or_create_csrf_token(request)
        resp = templates.TemplateResponse(
            request=request,
            name="register.html",
            status_code=status.HTTP_403_FORBIDDEN,
            context={
                "csrf_token": new_csrf,
                "min_password_length": settings.min_password_length,
                "error": "Invalid or missing CSRF token. Please try again.",
                "name": name,
                "email": email,
                "next_url": safe_next,
                "next_encoded": quote(safe_next, safe=""),
            },
        )
        _set_csrf_cookie(resp, new_csrf)
        return resp

    try:
        user = register_user(
            db,
            email=email,
            name=name,
            password=password,
            min_password_length=settings.min_password_length,
        )
    except (ValidationError, EmailAlreadyRegisteredError) as exc:
        return templates.TemplateResponse(
            request=request,
            name="register.html",
            status_code=status.HTTP_400_BAD_REQUEST,
            context={
                "csrf_token": csrf_token,
                "min_password_length": settings.min_password_length,
                "error": str(exc),
                "name": name,
                "email": email,
                "next_url": safe_next,
                "next_encoded": quote(safe_next, safe=""),
            },
        )

    raw_token, _ = create_auth_session(db, user=user, ttl_hours=settings.session_ttl_hours)
    response = RedirectResponse(url=safe_next, status_code=status.HTTP_303_SEE_OTHER)
    _set_session_cookie(response, raw_token)
    return response


@router.get("/login")
def login_page(request: Request, next: str | None = None) -> Response:
    csrf_token = _get_or_create_csrf_token(request)
    safe_next = sanitize_next_path(next)
    flash = request.cookies.get("auth_flash")
    notice = (
        "You have been signed out. Please sign in to continue." if flash == "logged_out" else None
    )
    response = templates.TemplateResponse(
        request=request,
        name="login.html",
        context={
            "csrf_token": csrf_token,
            "error": None,
            "notice": notice,
            "email": "",
            "next_url": safe_next,
            "next_encoded": quote(safe_next, safe=""),
        },
    )
    _set_csrf_cookie(response, csrf_token)
    if flash:
        response.delete_cookie(key="auth_flash", path="/")
    return response


@router.post("/login")
def login_submit(
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    email: Annotated[str, Form()] = "",
    password: Annotated[str, Form()] = "",
    csrf_token: Annotated[str, Form()] = "",
    next: Annotated[str, Form()] = "/",
) -> Response:
    settings = get_settings()
    safe_next = sanitize_next_path(next)
    if not _verify_csrf(request, csrf_token):
        new_csrf = _get_or_create_csrf_token(request)
        resp = templates.TemplateResponse(
            request=request,
            name="login.html",
            status_code=status.HTTP_403_FORBIDDEN,
            context={
                "csrf_token": new_csrf,
                "error": "Invalid or missing CSRF token. Please try again.",
                "email": email,
                "next_url": safe_next,
                "next_encoded": quote(safe_next, safe=""),
            },
        )
        _set_csrf_cookie(resp, new_csrf)
        return resp

    try:
        user = authenticate_user(
            db,
            email=email,
            password=password,
            ip=_client_ip(request),
            max_attempts=settings.login_rate_limit_attempts,
            window_minutes=settings.login_rate_limit_window_minutes,
        )
    except RateLimitExceededError as exc:
        return templates.TemplateResponse(
            request=request,
            name="login.html",
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            context={
                "csrf_token": csrf_token,
                "error": str(exc),
                "email": email,
                "next_url": safe_next,
                "next_encoded": quote(safe_next, safe=""),
            },
        )
    except InvalidCredentialsError as exc:
        return templates.TemplateResponse(
            request=request,
            name="login.html",
            status_code=status.HTTP_401_UNAUTHORIZED,
            context={
                "csrf_token": csrf_token,
                "error": str(exc),
                "email": email,
                "next_url": safe_next,
                "next_encoded": quote(safe_next, safe=""),
            },
        )

    raw_token, _ = create_auth_session(db, user=user, ttl_hours=settings.session_ttl_hours)
    response = RedirectResponse(url=safe_next, status_code=status.HTTP_303_SEE_OTHER)
    _set_session_cookie(response, raw_token)
    return response
