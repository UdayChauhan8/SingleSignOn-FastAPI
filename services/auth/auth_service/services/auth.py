from datetime import timedelta

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from auth_service.models import (
    AuthorizationCode,
    AuthSession,
    LoginAttempt,
    Product,
    User,
    UserProductAccess,
    utc_now,
)
from auth_service.security import (
    burn_password_timing,
    generate_random_token,
    hash_password,
    hash_token,
    verify_password,
)


class AuthError(Exception):
    """Base domain error for auth workflows."""


class ValidationError(AuthError):
    """Raised when registration or input validation fails."""


class EmailAlreadyRegisteredError(AuthError):
    """Raised when attempting to register an existing email."""


class InvalidCredentialsError(AuthError):
    """Raised for both unknown email and wrong password (generic message)."""


class RateLimitExceededError(AuthError):
    """Raised when failed login attempts exceed the configured threshold."""


class NotFoundError(AuthError):
    """Raised when a user or product does not exist."""


def normalize_email(email: str) -> str:
    """Normalize email for case-insensitive lookup and storage."""
    return email.strip().lower()


def register_user(
    db: Session,
    *,
    email: str,
    name: str,
    password: str,
    min_password_length: int,
) -> User:
    """Validate input, hash password with Argon2id, and create a new user."""
    clean_email = normalize_email(email)
    clean_name = name.strip()

    if not clean_email or "@" not in clean_email or "." not in clean_email.split("@")[-1]:
        raise ValidationError("Please enter a valid email address.")
    if not clean_name:
        raise ValidationError("Name is required.")
    if len(password) < min_password_length:
        raise ValidationError(f"Password must be at least {min_password_length} characters.")

    existing = db.scalar(select(User).where(User.email == clean_email))
    if existing is not None:
        raise EmailAlreadyRegisteredError("An account with this email already exists.")

    user = User(
        email=clean_email,
        name=clean_name,
        password_hash=hash_password(password),
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


def is_rate_limited(
    db: Session,
    *,
    email: str,
    ip: str,
    max_attempts: int,
    window_minutes: int,
) -> bool:
    """Return True if failed attempts for (email, ip) reached max_attempts in window."""
    cutoff = utc_now() - timedelta(minutes=window_minutes)
    failures = db.scalar(
        select(func.count())
        .select_from(LoginAttempt)
        .where(
            LoginAttempt.email == normalize_email(email),
            LoginAttempt.ip == ip,
            LoginAttempt.success.is_(False),
            LoginAttempt.attempted_at >= cutoff,
        )
    )
    return (failures or 0) >= max_attempts


def record_login_attempt(db: Session, *, email: str, ip: str, success: bool) -> None:
    """Persist a login attempt for DB-backed rate limiting."""
    db.add(
        LoginAttempt(
            email=normalize_email(email),
            ip=ip,
            success=success,
        )
    )
    db.commit()


def authenticate_user(
    db: Session,
    *,
    email: str,
    password: str,
    ip: str,
    max_attempts: int,
    window_minutes: int,
) -> User:
    """Enforce rate limit and verify credentials without leaking user existence."""
    clean_email = normalize_email(email)
    if is_rate_limited(
        db,
        email=clean_email,
        ip=ip,
        max_attempts=max_attempts,
        window_minutes=window_minutes,
    ):
        raise RateLimitExceededError("Too many failed login attempts. Please try again later.")

    user = db.scalar(select(User).where(User.email == clean_email))
    if user is None:
        # Equalize response timing so attackers cannot enumerate registered emails.
        burn_password_timing(password)
        record_login_attempt(db, email=clean_email, ip=ip, success=False)
        raise InvalidCredentialsError("Invalid email or password.")

    if not verify_password(user.password_hash, password):
        record_login_attempt(db, email=clean_email, ip=ip, success=False)
        raise InvalidCredentialsError("Invalid email or password.")

    record_login_attempt(db, email=clean_email, ip=ip, success=True)
    return user


def create_auth_session(db: Session, *, user: User, ttl_hours: int) -> tuple[str, AuthSession]:
    """Create a central AuthSession storing only the SHA-256 hash of the cookie token."""
    raw_token = generate_random_token(32)
    session = AuthSession(
        token_hash=hash_token(raw_token),
        user_id=user.id,
        expires_at=utc_now() + timedelta(hours=ttl_hours),
    )
    db.add(session)
    db.commit()
    db.refresh(session)
    return raw_token, session


def get_active_auth_session(db: Session, raw_token: str | None) -> tuple[AuthSession, User] | None:
    """Look up an unexpired central session by cookie token; expired sessions return None."""
    if not raw_token:
        return None
    token_hash = hash_token(raw_token)
    row = db.execute(
        select(AuthSession, User)
        .join(User, AuthSession.user_id == User.id)
        .where(
            AuthSession.token_hash == token_hash,
            AuthSession.expires_at > utc_now(),
        )
    ).first()
    if row is None:
        return None
    return row[0], row[1]


def grant_product_access(db: Session, *, email: str, product_slug: str) -> None:
    """Grant a user access to a product (idempotent)."""
    user = db.scalar(select(User).where(User.email == normalize_email(email)))
    if user is None:
        raise NotFoundError(f"User not found: {email}")
    product = db.scalar(select(Product).where(Product.slug == product_slug))
    if product is None:
        raise NotFoundError(f"Product not found: {product_slug}")

    existing = db.scalar(
        select(UserProductAccess).where(
            UserProductAccess.user_id == user.id,
            UserProductAccess.product_id == product.id,
        )
    )
    if existing is None:
        db.add(UserProductAccess(user_id=user.id, product_id=product.id))
        db.commit()


def revoke_product_access(db: Session, *, email: str, product_slug: str) -> bool:
    """Revoke a user's access to a product; returns True if a row was removed."""
    user = db.scalar(select(User).where(User.email == normalize_email(email)))
    if user is None:
        raise NotFoundError(f"User not found: {email}")
    product = db.scalar(select(Product).where(Product.slug == product_slug))
    if product is None:
        raise NotFoundError(f"Product not found: {product_slug}")

    result = db.execute(
        delete(UserProductAccess).where(
            UserProductAccess.user_id == user.id,
            UserProductAccess.product_id == product.id,
        )
    )
    db.commit()
    return (result.rowcount or 0) > 0


def list_user_access(db: Session, *, email: str) -> list[str]:
    """Return sorted product slugs the user currently has access to."""
    user = db.scalar(select(User).where(User.email == normalize_email(email)))
    if user is None:
        raise NotFoundError(f"User not found: {email}")
    slugs = db.scalars(
        select(Product.slug)
        .join(UserProductAccess, UserProductAccess.product_id == Product.id)
        .where(UserProductAccess.user_id == user.id)
        .order_by(Product.slug)
    ).all()
    return list(slugs)


def cleanup_expired_records(db: Session, *, login_attempt_retention_hours: int = 24) -> dict:
    """Delete expired auth sessions, authorization codes, and old login attempts."""
    now = utc_now()
    attempt_cutoff = now - timedelta(hours=login_attempt_retention_hours)

    codes_res = db.execute(delete(AuthorizationCode).where(AuthorizationCode.expires_at <= now))
    sessions_res = db.execute(delete(AuthSession).where(AuthSession.expires_at <= now))
    attempts_res = db.execute(
        delete(LoginAttempt).where(LoginAttempt.attempted_at <= attempt_cutoff)
    )
    db.commit()
    return {
        "authorization_codes": codes_res.rowcount or 0,
        "auth_sessions": sessions_res.rowcount or 0,
        "login_attempts": attempts_res.rowcount or 0,
    }
