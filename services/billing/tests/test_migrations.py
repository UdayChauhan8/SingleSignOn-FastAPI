from pathlib import Path

from alembic import command
from alembic.config import Config

BILLING_ALEMBIC_INI = Path(__file__).resolve().parents[1] / "alembic.ini"


def test_billing_migrations_up_down_up() -> None:
    cfg = Config(str(BILLING_ALEMBIC_INI))
    command.upgrade(cfg, "head")
    command.downgrade(cfg, "base")
    command.upgrade(cfg, "head")
