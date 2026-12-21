import uuid
from datetime import datetime

from sqlalchemy import DateTime, Integer, MetaData, String, Text, Uuid
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

from sso_client.models import AppSessionMixin, LoginTransactionMixin, utc_now


class Base(DeclarativeBase):
    metadata = MetaData(schema="notes")


class AppSession(AppSessionMixin, Base):
    __tablename__ = "app_sessions"


class LoginTransaction(LoginTransactionMixin, Base):
    __tablename__ = "login_transactions"


class Note(Base):
    __tablename__ = "notes"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    owner_sub: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    body: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )
