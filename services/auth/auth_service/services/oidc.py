from datetime import timedelta
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from sqlalchemy import select
from sqlalchemy.orm import Session

from auth_service.models import (
    AuthorizationCode,
    AuthSession,
    Product,
    User,
    UserProductAccess,
    utc_now,
)
from auth_service.security import generate_random_token, hash_token


def get_valid_product_and_redirect(
    db: Session, *, client_id: str | None, redirect_uri: str | None
) -> Product | None:
    """Validate client_id (active) and exact-match redirect_uri FIRST."""
    if not client_id or not redirect_uri:
        return None
    product = db.scalar(
        select(Product).where(Product.client_id == client_id, Product.is_active.is_(True))
    )
    if product is None:
        return None
    if redirect_uri not in product.redirect_uris:
        return None
    return product


def validate_authorize_params(
    *,
    response_type: str | None,
    scope: str | None,
    state: str | None,
    nonce: str | None,
    code_challenge: str | None,
    code_challenge_method: str | None,
) -> tuple[str, str] | None:
    """Validate OIDC+PKCE query parameters after redirect_uri is trusted.

    Returns (error, error_description) or None if valid.
    """
    if response_type != "code":
        return ("unsupported_response_type", "Only response_type=code is supported.")
    scopes = (scope or "").split()
    if "openid" not in scopes:
        return ("invalid_scope", "Scope must include openid.")
    if not state:
        return ("invalid_request", "Missing required state parameter.")
    if not nonce:
        return ("invalid_request", "Missing required nonce parameter.")
    if not code_challenge:
        return ("invalid_request", "Missing required code_challenge parameter.")
    if code_challenge_method != "S256":
        return ("invalid_request", "Only code_challenge_method=S256 is supported.")
    return None


def user_has_product_access(db: Session, *, user: User, product: Product) -> bool:
    """Return True if the user is authorized to access the given product."""
    access = db.scalar(
        select(UserProductAccess).where(
            UserProductAccess.user_id == user.id,
            UserProductAccess.product_id == product.id,
        )
    )
    return access is not None


def issue_authorization_code(
    db: Session,
    *,
    user: User,
    product: Product,
    auth_session: AuthSession,
    redirect_uri: str,
    code_challenge: str,
    nonce: str,
    ttl_seconds: int,
) -> str:
    """Create a short-lived, single-use hashed authorization code and return raw code."""
    raw_code = generate_random_token(32)
    record = AuthorizationCode(
        code_hash=hash_token(raw_code),
        user_id=user.id,
        product_id=product.id,
        auth_session_sid=auth_session.sid,
        redirect_uri=redirect_uri,
        code_challenge=code_challenge,
        nonce=nonce,
        expires_at=utc_now() + timedelta(seconds=ttl_seconds),
    )
    db.add(record)
    db.commit()
    return raw_code


def build_redirect_with_params(base_url: str, extra_params: dict[str, str]) -> str:
    """Append query parameters cleanly to a validated redirect_uri."""
    parts = urlsplit(base_url)
    query_items = dict(parse_qsl(parts.query, keep_blank_values=True))
    query_items.update(extra_params)
    return urlunsplit(
        (parts.scheme, parts.netloc, parts.path, urlencode(query_items), parts.fragment)
    )
