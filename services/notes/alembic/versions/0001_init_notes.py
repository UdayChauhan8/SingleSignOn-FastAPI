"""init notes schema

Revision ID: 0001_init_notes
Revises:
Create Date: 2026-12-20
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0001_init_notes"
down_revision: str | Sequence[str] | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute("CREATE SCHEMA IF NOT EXISTS notes")

    op.create_table(
        "app_sessions",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("token_hash", sa.String(length=64), nullable=False),
        sa.Column("user_sub", sa.Uuid(), nullable=False),
        sa.Column("email", sa.String(length=255), nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("products", sa.JSON(), nullable=False),
        sa.Column("central_sid", sa.Uuid(), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        schema="notes",
    )
    op.create_index(
        "ix_notes_app_sessions_token_hash",
        "app_sessions",
        ["token_hash"],
        unique=True,
        schema="notes",
    )
    op.create_index(
        "ix_notes_app_sessions_user_sub",
        "app_sessions",
        ["user_sub"],
        unique=False,
        schema="notes",
    )
    op.create_index(
        "ix_notes_app_sessions_central_sid",
        "app_sessions",
        ["central_sid"],
        unique=False,
        schema="notes",
    )
    op.create_index(
        "ix_notes_app_sessions_expires_at",
        "app_sessions",
        ["expires_at"],
        unique=False,
        schema="notes",
    )

    op.create_table(
        "login_transactions",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("state", sa.String(length=128), nullable=False),
        sa.Column("code_verifier", sa.String(length=128), nullable=False),
        sa.Column("nonce", sa.String(length=128), nullable=False),
        sa.Column("return_to", sa.String(length=512), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        schema="notes",
    )
    op.create_index(
        "ix_notes_login_transactions_state",
        "login_transactions",
        ["state"],
        unique=True,
        schema="notes",
    )
    op.create_index(
        "ix_notes_login_transactions_expires_at",
        "login_transactions",
        ["expires_at"],
        unique=False,
        schema="notes",
    )

    op.create_table(
        "notes",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("owner_sub", sa.Uuid(), nullable=False),
        sa.Column("title", sa.String(length=200), nullable=False),
        sa.Column("body", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        schema="notes",
    )
    op.create_index(
        "ix_notes_notes_owner_sub", "notes", ["owner_sub"], unique=False, schema="notes"
    )


def downgrade() -> None:
    op.drop_table("notes", schema="notes")
    op.drop_table("login_transactions", schema="notes")
    op.drop_table("app_sessions", schema="notes")
