import uuid
from decimal import Decimal

from sqlalchemy import select
from sqlalchemy.orm import Session

from billing_service.models import Invoice


def list_user_invoices(db: Session, *, owner_sub: uuid.UUID) -> list[Invoice]:
    """Return all invoices owned by the authenticated user, newest first."""
    return list(
        db.scalars(
            select(Invoice).where(Invoice.owner_sub == owner_sub).order_by(Invoice.id.desc())
        ).all()
    )


def create_user_invoice(
    db: Session,
    *,
    owner_sub: uuid.UUID,
    invoice_number: str,
    customer: str,
    amount: Decimal,
    invoice_status: str = "pending",
) -> Invoice:
    """Create an invoice owned by the authenticated user."""
    invoice = Invoice(
        owner_sub=owner_sub,
        invoice_number=invoice_number.strip(),
        customer=customer.strip(),
        amount=amount,
        status=invoice_status.strip() or "pending",
    )
    db.add(invoice)
    db.commit()
    db.refresh(invoice)
    return invoice


def get_user_invoice(db: Session, *, invoice_id: int, owner_sub: uuid.UUID) -> Invoice | None:
    """Fetch a single invoice only if owned by owner_sub (else None -> 404)."""
    return db.scalar(
        select(Invoice).where(Invoice.id == invoice_id, Invoice.owner_sub == owner_sub)
    )
