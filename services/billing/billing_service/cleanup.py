from billing_service.db import SessionLocal
from billing_service.models import AppSession, LoginTransaction
from sso_client.cleanup import cleanup_expired_product_records


def main() -> None:
    with SessionLocal() as db:
        counts = cleanup_expired_product_records(
            db, session_model=AppSession, transaction_model=LoginTransaction
        )
    print(f"Billing cleanup complete: {counts}")


if __name__ == "__main__":
    main()
