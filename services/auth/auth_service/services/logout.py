import logging
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from urllib.parse import urlencode

import httpx
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from auth_service.keys import sign_jwt
from auth_service.models import AuthSession, Product, SessionClient
from auth_service.security import hash_token

logger = logging.getLogger(__name__)

BACKCHANNEL_LOGOUT_EVENT = "http://schemas.openid.net/event/backchannel-logout"


def _default_http_client() -> httpx.Client:
    return httpx.Client(timeout=3.0)


@dataclass
class LogoutDispatcher:
    """Injectable HTTP client factory for sending back-channel logout POSTs."""

    http_client_factory: Callable[[], httpx.Client] = _default_http_client


logout_dispatcher = LogoutDispatcher()


def get_valid_post_logout_redirect(
    db: Session, *, client_id: str | None, post_logout_redirect_uri: str | None
) -> str | None:
    """Return post_logout_redirect_uri only if client_id is active and URI is registered."""
    if not client_id or not post_logout_redirect_uri:
        return None
    product = db.scalar(
        select(Product).where(Product.client_id == client_id, Product.is_active.is_(True))
    )
    if product is None:
        return None
    if post_logout_redirect_uri not in product.post_logout_redirect_uris:
        return None
    return post_logout_redirect_uri


def perform_global_logout(db: Session, *, raw_auth_token: str | None) -> None:
    """Delete central AuthSession and notify all products recorded in session_clients."""
    if not raw_auth_token:
        return

    auth_session = db.scalar(
        select(AuthSession).where(AuthSession.token_hash == hash_token(raw_auth_token))
    )
    if auth_session is None:
        return

    sid = auth_session.sid
    # Query session_clients BEFORE deleting auth_sessions (which cascades session_clients).
    products = list(
        db.scalars(
            select(Product)
            .join(SessionClient, SessionClient.product_id == Product.id)
            .where(SessionClient.sid == sid, Product.is_active.is_(True))
        ).all()
    )

    db.execute(delete(AuthSession).where(AuthSession.sid == sid))
    db.commit()

    for product in products:
        logout_token = sign_jwt(
            {
                "aud": product.client_id,
                "jti": str(uuid.uuid4()),
                "sid": str(sid),
                "events": {BACKCHANNEL_LOGOUT_EVENT: {}},
            },
            ttl_seconds=60,
        )
        try:
            with logout_dispatcher.http_client_factory() as client:
                resp = client.post(
                    product.backchannel_logout_uri,
                    data={"logout_token": logout_token},
                )
                if resp.status_code >= 400:
                    logger.warning(
                        "Back-channel logout returned %s for product %s",
                        resp.status_code,
                        product.slug,
                    )
        except httpx.HTTPError as exc:
            # Logout on Auth must still succeed; short product sessions act as safety net.
            logger.warning(
                "Back-channel logout failed for product %s: %s",
                product.slug,
                exc,
            )


def build_auth_logout_url(
    *, auth_public_url: str, client_id: str, post_logout_redirect_uri: str
) -> str:
    params = urlencode(
        {
            "client_id": client_id,
            "post_logout_redirect_uri": post_logout_redirect_uri,
        }
    )
    return f"{auth_public_url.rstrip('/')}/logout?{params}"
