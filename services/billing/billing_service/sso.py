from typing import Annotated

from fastapi import Depends, Request
from sqlalchemy.orm import Session

from billing_service.config import get_settings
from billing_service.db import get_db
from billing_service.models import AppSession, LoginTransaction
from sso_client import AuthenticatedUser, SSOClient, SSOConfig


def _build_sso_client() -> SSOClient:
    settings = get_settings()
    config = SSOConfig(
        product_slug="billing",
        client_id=settings.client_id,
        client_secret=settings.client_secret,
        public_url=settings.public_url,
        auth_public_url=settings.auth_public_url,
        auth_internal_url=settings.auth_internal_url,
        session_cookie_name=settings.session_cookie_name,
        tx_cookie_name=settings.tx_cookie_name,
        session_model=AppSession,
        transaction_model=LoginTransaction,
        get_db=get_db,
        cookie_secure=settings.cookie_secure,
        session_ttl_minutes=settings.session_ttl_minutes,
        tx_ttl_minutes=settings.tx_ttl_minutes,
    )
    return SSOClient(config)


sso_client = _build_sso_client()


def require_billing_user(
    request: Request,
    db: Annotated[Session, Depends(get_db)],
) -> AuthenticatedUser:
    """FastAPI dependency enforcing an authenticated Billing session."""
    return sso_client.require_user(request, db)
