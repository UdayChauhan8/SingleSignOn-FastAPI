from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config

ROOT_DIR = Path(__file__).resolve().parent


@pytest.fixture(scope="session", autouse=True)
def ensure_schemas_migrated() -> None:
    """Ensure all service schemas are migrated to head on a fresh database."""
    for service in ("auth", "notes", "billing"):
        ini_path = ROOT_DIR / "services" / service / "alembic.ini"
        command.upgrade(Config(str(ini_path)), "head")
