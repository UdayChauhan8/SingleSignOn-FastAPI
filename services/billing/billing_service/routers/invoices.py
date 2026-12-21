from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Annotated

from fastapi import APIRouter, Depends, Form, HTTPException, Request, Response, status
from fastapi.responses import RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from billing_service.db import get_db
from billing_service.services.billing import (
    create_user_invoice,
    get_user_invoice,
    list_user_invoices,
)
from billing_service.sso import require_billing_user
from sso_client import AuthenticatedUser

TEMPLATES_DIR = Path(__file__).resolve().parent.parent / "templates"
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))

router = APIRouter()


@router.get("/")
def home(
    user: Annotated[AuthenticatedUser, Depends(require_billing_user)],
) -> Response:
    return RedirectResponse(url="/invoices", status_code=status.HTTP_303_SEE_OTHER)


@router.get("/invoices")
def invoices_list(
    request: Request,
    user: Annotated[AuthenticatedUser, Depends(require_billing_user)],
    db: Annotated[Session, Depends(get_db)],
) -> Response:
    invoices = list_user_invoices(db, owner_sub=user.sub)
    return templates.TemplateResponse(
        request=request,
        name="invoices_list.html",
        context={"user": user, "invoices": invoices, "error": None},
    )


@router.post("/invoices")
def invoices_create(
    request: Request,
    user: Annotated[AuthenticatedUser, Depends(require_billing_user)],
    db: Annotated[Session, Depends(get_db)],
    invoice_number: Annotated[str, Form()] = "",
    customer: Annotated[str, Form()] = "",
    amount: Annotated[str, Form()] = "",
    invoice_status: Annotated[str, Form()] = "pending",
) -> Response:
    try:
        parsed_amount = Decimal(amount.strip())
    except InvalidOperation:
        parsed_amount = Decimal("-1")

    if not invoice_number.strip() or not customer.strip() or parsed_amount <= 0:
        invoices = list_user_invoices(db, owner_sub=user.sub)
        return templates.TemplateResponse(
            request=request,
            name="invoices_list.html",
            status_code=status.HTTP_400_BAD_REQUEST,
            context={
                "user": user,
                "invoices": invoices,
                "error": "Invoice number, customer, and positive amount are required.",
            },
        )

    try:
        invoice = create_user_invoice(
            db,
            owner_sub=user.sub,
            invoice_number=invoice_number,
            customer=customer,
            amount=parsed_amount,
            invoice_status=invoice_status,
        )
    except IntegrityError:
        db.rollback()
        invoices = list_user_invoices(db, owner_sub=user.sub)
        return templates.TemplateResponse(
            request=request,
            name="invoices_list.html",
            status_code=status.HTTP_400_BAD_REQUEST,
            context={
                "user": user,
                "invoices": invoices,
                "error": "An invoice with that number already exists.",
            },
        )

    return RedirectResponse(url=f"/invoices/{invoice.id}", status_code=status.HTTP_303_SEE_OTHER)


@router.get("/invoices/{invoice_id}")
def invoice_detail(
    invoice_id: int,
    request: Request,
    user: Annotated[AuthenticatedUser, Depends(require_billing_user)],
    db: Annotated[Session, Depends(get_db)],
) -> Response:
    invoice = get_user_invoice(db, invoice_id=invoice_id, owner_sub=user.sub)
    if invoice is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Invoice not found")
    return templates.TemplateResponse(
        request=request,
        name="invoice_detail.html",
        context={"user": user, "invoice": invoice},
    )
