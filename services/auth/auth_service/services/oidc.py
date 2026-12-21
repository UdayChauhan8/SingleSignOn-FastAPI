import base64
import hashlib
import uuid
from datetime import timedelta
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from sqlalchemy import select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from auth_service.config import get_settings
from auth_service.keys import sign_jwt
from auth_service.models import (
    AuthorizationCode,
    AuthSession,
    Product,
    SessionClient,
    User,
    UserProductAccess,
    utc_now,
)
from auth_service.security import (
    constant_time_equals,
    generate_random_token,
    hash_token,
    verify_token_hash,
)


class TokenError(Exception):
    """OAuth 2.0 token endpoint error."""

    def __init__(self, status_code: int, error: str, description: str) -> None:
        self.status_code = status_code
        self.error = error
        self.description = description
        super().__init__(description)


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
    """Validate OIDC+PKCE query parameters after redirect_uri is trusted."""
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


def compute_s256_challenge(code_verifier: str) -> str:
    """Compute BASE64URL(SHA256(code_verifier)) without '=' padding."""
    digest = hashlib.sha256(code_verifier.encode("utf-8")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def exchange_authorization_code(
    db: Session,
    *,
    grant_type: str,
    code: str,
    redirect_uri: str,
    code_verifier: str,
    client_id: str,
    client_secret: str,
    public_url: str,
    token_ttl_seconds: int,
) -> dict[str, object]:
    """Authenticate client, atomically consume code, verify PKCE, and mint RS256 tokens."""
    if grant_type != "authorization_code":
        raise TokenError(400, "unsupported_grant_type", "Only authorization_code is supported.")

    product = db.scalar(
        select(Product).where(Product.client_id == client_id, Product.is_active.is_(True))
    )
    if (
        product is None
        or not client_secret
        or not verify_token_hash(client_secret, product.client_secret_hash)
    ):
        raise TokenError(401, "invalid_client", "Client authentication failed.")

    if not code or not redirect_uri or not code_verifier:
        raise TokenError(400, "invalid_request", "Missing code, redirect_uri, or code_verifier.")

    now = utc_now()
    # Atomic single-use redemption: only one concurrent transaction can flip used_at from NULL.
    consumed = db.scalar(
        update(AuthorizationCode)
        .where(
            AuthorizationCode.code_hash == hash_token(code),
            AuthorizationCode.product_id == product.id,
            AuthorizationCode.redirect_uri == redirect_uri,
            AuthorizationCode.used_at.is_(None),
            AuthorizationCode.expires_at > now,
        )
        .values(used_at=now)
        .returning(AuthorizationCode)
    )
    db.commit()

    if consumed is None:
        raise TokenError(400, "invalid_grant", "Authorization code is invalid, expired, or used.")

    expected_challenge = compute_s256_challenge(code_verifier)
    if not constant_time_equals(expected_challenge, consumed.code_challenge):
        raise TokenError(400, "invalid_grant", "PKCE verification failed.")

    user = db.scalar(select(User).where(User.id == consumed.user_id))
    if user is None:
        raise TokenError(400, "invalid_grant", "User account no longer exists.")

    # Record (sid, product_id) for back-channel logout without failing on duplicates.
    db.execute(
        pg_insert(SessionClient)
        .values(sid=consumed.auth_session_sid, product_id=product.id)
        .on_conflict_do_nothing(constraint="uq_session_client")
    )
    db.commit()

    id_token = sign_jwt(
        {
            "sub": str(user.id),
            "aud": product.client_id,
            "nonce": consumed.nonce,
            "sid": str(consumed.auth_session_sid),
            "email": user.email,
            "name": user.name,
        },
        ttl_seconds=token_ttl_seconds,
    )
    access_token = sign_jwt(
        {
            "sub": str(user.id),
            "aud": public_url,
            "sid": str(consumed.auth_session_sid),
            "token_use": "access",
        },
        ttl_seconds=token_ttl_seconds,
    )
    return {
        "token_type": "Bearer",
        "expires_in": token_ttl_seconds,
        "id_token": id_token,
        "access_token": access_token,
    }


def get_userinfo_payload(db: Session, *, user_id_str: str) -> dict[str, object] | None:
    """Return user profile and active authorized products for /userinfo."""
    try:
        user_uuid = uuid.UUID(user_id_str)
    except ValueError:
        return None

    user = db.scalar(select(User).where(User.id == user_uuid))
    if user is None:
        return None

    products = db.scalars(
        select(Product)
        .join(UserProductAccess, UserProductAccess.product_id == Product.id)
        .where(UserProductAccess.user_id == user.id, Product.is_active.is_(True))
        .order_by(Product.slug)
    ).all()

    return {
        "sub": str(user.id),
        "email": user.email,
        "name": user.name,
        "is_admin": user.email.lower() in get_settings().admin_email_set,
        "products": [{"slug": p.slug, "name": p.name, "base_url": p.base_url} for p in products],
    }
