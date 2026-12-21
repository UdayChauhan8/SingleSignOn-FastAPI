from pathlib import Path
from typing import Annotated

from fastapi import APIRouter, Depends, Form, Request, Response, status
from fastapi.responses import RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy import select
from sqlalchemy.orm import Session

from auth_service.config import get_settings
from auth_service.db import get_db
from auth_service.models import Product, User, UserProductAccess
from auth_service.security import constant_time_equals, generate_random_token, hash_token
from auth_service.services.auth import (
    AuthError,
    get_active_auth_session,
    grant_product_access,
    revoke_product_access,
)

TEMPLATES_DIR = Path(__file__).resolve().parent.parent / "templates"
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))

router = APIRouter(prefix="/admin")


def _require_admin(request: Request, db: Session) -> tuple[User, Response | None]:
    settings = get_settings()
    active = get_active_auth_session(db, request.cookies.get(settings.auth_cookie_name))
    if active is None:
        return (
            None,  # type: ignore[return-value]
            RedirectResponse(url="/login?next=%2Fadmin", status_code=status.HTTP_303_SEE_OTHER),
        )
    _, user = active
    if user.email.lower() not in settings.admin_email_set:
        return (
            user,
            templates.TemplateResponse(
                request=request,
                name="authorize_error.html",
                status_code=status.HTTP_403_FORBIDDEN,
                context={
                    "error_title": "Admin Access Required",
                    "error_message": "Your account is not authorized to open the Admin console.",
                },
            ),
        )
    return user, None


def _verify_csrf(request: Request, form_token: str) -> bool:
    settings = get_settings()
    cookie_token = request.cookies.get(settings.csrf_cookie_name, "")
    return bool(cookie_token and form_token and constant_time_equals(cookie_token, form_token))


def _render_admin(
    request: Request,
    db: Session,
    *,
    admin_user: User,
    error: str | None = None,
    status_code: int = status.HTTP_200_OK,
) -> Response:
    settings = get_settings()
    csrf_token = request.cookies.get(settings.csrf_cookie_name) or generate_random_token(32)
    users = list(db.scalars(select(User).order_by(User.email)).all())
    products = list(db.scalars(select(Product).order_by(Product.slug)).all())
    access_rows = db.execute(
        select(UserProductAccess.user_id, Product.slug).join(
            Product, UserProductAccess.product_id == Product.id
        )
    ).all()

    access_by_user: dict[str, list[str]] = {}
    for uid, slug in access_rows:
        access_by_user.setdefault(str(uid), []).append(slug)

    resp = templates.TemplateResponse(
        request=request,
        name="admin.html",
        status_code=status_code,
        context={
            "admin_user": admin_user,
            "users": users,
            "products": products,
            "access_by_user": access_by_user,
            "csrf_token": csrf_token,
            "error": error,
        },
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


@router.get("")
def admin_home(request: Request, db: Annotated[Session, Depends(get_db)]) -> Response:
    admin_user, error_resp = _require_admin(request, db)
    if error_resp is not None:
        return error_resp
    return _render_admin(request, db, admin_user=admin_user)


@router.post("/access")
def admin_update_access(
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    email: Annotated[str, Form()] = "",
    product_slug: Annotated[str, Form()] = "",
    action: Annotated[str, Form()] = "grant",
    csrf_token: Annotated[str, Form()] = "",
) -> Response:
    admin_user, error_resp = _require_admin(request, db)
    if error_resp is not None:
        return error_resp
    if not _verify_csrf(request, csrf_token):
        return _render_admin(
            request,
            db,
            admin_user=admin_user,
            error="Invalid CSRF token.",
            status_code=status.HTTP_403_FORBIDDEN,
        )

    try:
        if action == "revoke":
            revoke_product_access(db, email=email, product_slug=product_slug)
        else:
            grant_product_access(db, email=email, product_slug=product_slug)
    except AuthError as exc:
        return _render_admin(
            request,
            db,
            admin_user=admin_user,
            error=str(exc),
            status_code=status.HTTP_400_BAD_REQUEST,
        )

    return RedirectResponse(url="/admin", status_code=status.HTTP_303_SEE_OTHER)


@router.post("/products")
def admin_create_product(
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    slug: Annotated[str, Form()] = "",
    name: Annotated[str, Form()] = "",
    client_id: Annotated[str, Form()] = "",
    client_secret: Annotated[str, Form()] = "",
    base_url: Annotated[str, Form()] = "",
    redirect_uri: Annotated[str, Form()] = "",
    post_logout_redirect_uri: Annotated[str, Form()] = "",
    backchannel_logout_uri: Annotated[str, Form()] = "",
    csrf_token: Annotated[str, Form()] = "",
) -> Response:
    admin_user, error_resp = _require_admin(request, db)
    if error_resp is not None:
        return error_resp
    if not _verify_csrf(request, csrf_token):
        return _render_admin(
            request,
            db,
            admin_user=admin_user,
            error="Invalid CSRF token.",
            status_code=status.HTTP_403_FORBIDDEN,
        )

    clean_slug = slug.strip().lower()
    clean_client_id = client_id.strip()
    if not clean_slug or not name.strip() or not clean_client_id or not client_secret:
        return _render_admin(
            request,
            db,
            admin_user=admin_user,
            error="Slug, name, client_id, and client_secret are required.",
            status_code=status.HTTP_400_BAD_REQUEST,
        )

    existing = db.scalar(
        select(Product).where((Product.slug == clean_slug) | (Product.client_id == clean_client_id))
    )
    if existing is not None:
        return _render_admin(
            request,
            db,
            admin_user=admin_user,
            error="A product with that slug or client_id already exists.",
            status_code=status.HTTP_400_BAD_REQUEST,
        )

    clean_base = base_url.strip().rstrip("/")
    product = Product(
        slug=clean_slug,
        name=name.strip(),
        client_id=clean_client_id,
        client_secret_hash=hash_token(client_secret),
        base_url=clean_base,
        redirect_uris=[redirect_uri.strip() or f"{clean_base}/callback"],
        post_logout_redirect_uris=[post_logout_redirect_uri.strip() or f"{clean_base}/"],
        backchannel_logout_uri=backchannel_logout_uri.strip() or f"{clean_base}/backchannel-logout",
        is_active=True,
    )
    db.add(product)
    db.commit()
    return RedirectResponse(url="/admin", status_code=status.HTTP_303_SEE_OTHER)
