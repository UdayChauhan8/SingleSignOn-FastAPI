import uuid
from datetime import datetime
from decimal import Decimal

from sqlalchemy import DateTime, Integer, MetaData, Numeric, String, Uuid
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

from sso_client.models import AppSessionMixin, LoginTransactionMixin, utc_now


class Base(DeclarativeBase):
    metadata = MetaData(schema="billing")


class AppSession(AppSessionMixin, Base):
    __tablename__ = "app_sessions"


class LoginTransaction(LoginTransactionMixin, Base):
    __tablename__ = "login_transactions"


class Invoice(Base):
    __tablename__ = "invoices"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    owner_sub: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False, index=True)
    invoice_number: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    customer: Mapped[str] = mapped_column(String(200), nullable=False)
    amount: Mapped[Decimal] = mapped_column(Numeric(10, 2), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="paid")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )
