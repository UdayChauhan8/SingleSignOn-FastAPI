from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError

from auth_service.db import SessionLocal
from auth_service.models import Product, User, UserProductAccess
from auth_service.security import hash_password
from auth_service.seed import seed_auth_data

AUTH_ALEMBIC_INI = Path(__file__).resolve().parents[1] / "alembic.ini"


def test_auth_migrations_up_down_up() -> None:
    cfg = Config(str(AUTH_ALEMBIC_INI))
    command.upgrade(cfg, "head")
    command.downgrade(cfg, "base")
    command.upgrade(cfg, "head")


def test_unique_email_and_user_product_constraints() -> None:
    cfg = Config(str(AUTH_ALEMBIC_INI))
    command.upgrade(cfg, "head")

    with SessionLocal() as db:
        u1 = User(
            email="dup-test@example.com",
            name="Dup One",
            password_hash=hash_password("StrongPass123!"),
        )
        db.add(u1)
        db.commit()

        u2 = User(
            email="dup-test@example.com",
            name="Dup Two",
            password_hash=hash_password("StrongPass123!"),
        )
        db.add(u2)
        with pytest.raises(IntegrityError):
            db.commit()
        db.rollback()

        seed_auth_data(db)
        notes = db.scalar(select(Product).where(Product.slug == "notes"))
        assert notes is not None

        db.add(UserProductAccess(user_id=u1.id, product_id=notes.id))
        db.commit()

        db.add(UserProductAccess(user_id=u1.id, product_id=notes.id))
        with pytest.raises(IntegrityError):
            db.commit()
        db.rollback()

        db.delete(u1)
        db.commit()


def test_seed_is_idempotent() -> None:
    cfg = Config(str(AUTH_ALEMBIC_INI))
    command.upgrade(cfg, "head")

    with SessionLocal() as db:
        seed_auth_data(db)
        seed_auth_data(db)

        product_count = db.scalar(select(func.count()).select_from(Product))
        user_count = db.scalar(select(func.count()).select_from(User))
        access_count = db.scalar(select(func.count()).select_from(UserProductAccess))

        assert product_count == 2
        assert user_count is not None and user_count >= 3
        assert access_count is not None and access_count >= 4
