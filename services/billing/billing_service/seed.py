import uuid
from decimal import Decimal

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from billing_service.db import SessionLocal
from billing_service.models import Invoice

UDAY_ID = uuid.UUID("11111111-1111-1111-1111-111111111111")
AMIT_ID = uuid.UUID("33333333-3333-3333-3333-333333333333")

DEMO_INVOICES = [
    (42, UDAY_ID, "INV-0042", "CloudZen Enterprise", Decimal("1250.00"), "paid"),
    (43, UDAY_ID, "INV-0043", "Bangalore Labs", Decimal("340.00"), "pending"),
    (101, AMIT_ID, "INV-0101", "Acme Corp", Decimal("499.00"), "paid"),
]


def seed_billing_data(db: Session) -> None:
    """Idempotently seed demo invoices (including /invoices/42 for Uday)."""
    for inv_id, owner_sub, number, customer, amount, inv_status in DEMO_INVOICES:
        existing = db.scalar(select(Invoice).where(Invoice.invoice_number == number))
        if existing is None:
            db.add(
                Invoice(
                    id=inv_id,
                    owner_sub=owner_sub,
                    invoice_number=number,
                    customer=customer,
                    amount=amount,
                    status=inv_status,
                )
            )
    db.flush()
    # Keep PostgreSQL serial sequence ahead of explicit seeded IDs.
    db.execute(
        text(
            "SELECT setval(pg_get_serial_sequence('billing.invoices', 'id'), "
            "COALESCE((SELECT MAX(id) FROM billing.invoices), 1), true)"
        )
    )
    db.commit()


def main() -> None:
    with SessionLocal() as db:
        seed_billing_data(db)
    print("Billing seed complete.")


if __name__ == "__main__":
    main()
