from typing import Any

from sqlalchemy import delete
from sqlalchemy.orm import Session

from sso_client.models import utc_now


def cleanup_expired_product_records(
    db: Session,
    *,
    session_model: type[Any],
    transaction_model: type[Any],
) -> dict[str, int]:
    """Delete expired app_sessions and login_transactions for a product service."""
    now = utc_now()
    sess_res = db.execute(delete(session_model).where(session_model.expires_at <= now))
    tx_res = db.execute(delete(transaction_model).where(transaction_model.expires_at <= now))
    db.commit()
    return {
        "app_sessions": sess_res.rowcount or 0,
        "login_transactions": tx_res.rowcount or 0,
    }
