"""init auth schema

Revision ID: 0001_init_auth
Revises:
Create Date: 2026-12-20
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0001_init_auth"
down_revision: str | Sequence[str] | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute("CREATE SCHEMA IF NOT EXISTS auth")

    op.create_table(
        "users",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("email", sa.String(length=255), nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("password_hash", sa.String(length=255), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        schema="auth",
    )
    op.create_index("ix_auth_users_email", "users", ["email"], unique=True, schema="auth")

    op.create_table(
        "products",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("slug", sa.String(length=64), nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("client_id", sa.String(length=128), nullable=False),
        sa.Column("client_secret_hash", sa.String(length=64), nullable=False),
        sa.Column("base_url", sa.String(length=512), nullable=False),
        sa.Column("redirect_uris", sa.JSON(), nullable=False),
        sa.Column("post_logout_redirect_uris", sa.JSON(), nullable=False),
        sa.Column("backchannel_logout_uri", sa.String(length=512), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        schema="auth",
    )
    op.create_index("ix_auth_products_slug", "products", ["slug"], unique=True, schema="auth")
    op.create_index(
        "ix_auth_products_client_id", "products", ["client_id"], unique=True, schema="auth"
    )

    op.create_table(
        "user_product_access",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("product_id", sa.Uuid(), nullable=False),
        sa.Column("granted_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["user_id"], ["auth.users.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["product_id"], ["auth.products.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("user_id", "product_id", name="uq_user_product_access"),
        schema="auth",
    )
    op.create_index(
        "ix_auth_user_product_access_user_id",
        "user_product_access",
        ["user_id"],
        unique=False,
        schema="auth",
    )
    op.create_index(
        "ix_auth_user_product_access_product_id",
        "user_product_access",
        ["product_id"],
        unique=False,
        schema="auth",
    )

    op.create_table(
        "auth_sessions",
        sa.Column("sid", sa.Uuid(), nullable=False),
        sa.Column("token_hash", sa.String(length=64), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["user_id"], ["auth.users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("sid"),
        schema="auth",
    )
    op.create_index(
        "ix_auth_auth_sessions_token_hash",
        "auth_sessions",
        ["token_hash"],
        unique=True,
        schema="auth",
    )
    op.create_index(
        "ix_auth_auth_sessions_user_id", "auth_sessions", ["user_id"], unique=False, schema="auth"
    )
    op.create_index(
        "ix_auth_auth_sessions_expires_at",
        "auth_sessions",
        ["expires_at"],
        unique=False,
        schema="auth",
    )

    op.create_table(
        "authorization_codes",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("code_hash", sa.String(length=64), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("product_id", sa.Uuid(), nullable=False),
        sa.Column("auth_session_sid", sa.Uuid(), nullable=False),
        sa.Column("redirect_uri", sa.String(length=512), nullable=False),
        sa.Column("code_challenge", sa.String(length=128), nullable=False),
        sa.Column("nonce", sa.String(length=128), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("used_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["user_id"], ["auth.users.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["product_id"], ["auth.products.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(
            ["auth_session_sid"], ["auth.auth_sessions.sid"], ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id"),
        schema="auth",
    )
    op.create_index(
        "ix_auth_authorization_codes_code_hash",
        "authorization_codes",
        ["code_hash"],
        unique=True,
        schema="auth",
    )
    op.create_index(
        "ix_auth_authorization_codes_user_id",
        "authorization_codes",
        ["user_id"],
        unique=False,
        schema="auth",
    )
    op.create_index(
        "ix_auth_authorization_codes_product_id",
        "authorization_codes",
        ["product_id"],
        unique=False,
        schema="auth",
    )
    op.create_index(
        "ix_auth_authorization_codes_auth_session_sid",
        "authorization_codes",
        ["auth_session_sid"],
        unique=False,
        schema="auth",
    )
    op.create_index(
        "ix_auth_authorization_codes_expires_at",
        "authorization_codes",
        ["expires_at"],
        unique=False,
        schema="auth",
    )

    op.create_table(
        "session_clients",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("sid", sa.Uuid(), nullable=False),
        sa.Column("product_id", sa.Uuid(), nullable=False),
        sa.ForeignKeyConstraint(["sid"], ["auth.auth_sessions.sid"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["product_id"], ["auth.products.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("sid", "product_id", name="uq_session_client"),
        schema="auth",
    )
    op.create_index(
        "ix_auth_session_clients_sid", "session_clients", ["sid"], unique=False, schema="auth"
    )
    op.create_index(
        "ix_auth_session_clients_product_id",
        "session_clients",
        ["product_id"],
        unique=False,
        schema="auth",
    )

    op.create_table(
        "login_attempts",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("email", sa.String(length=255), nullable=False),
        sa.Column("ip", sa.String(length=64), nullable=False),
        sa.Column("attempted_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("success", sa.Boolean(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        schema="auth",
    )
    op.create_index(
        "ix_auth_login_attempts_email", "login_attempts", ["email"], unique=False, schema="auth"
    )
    op.create_index(
        "ix_auth_login_attempts_ip", "login_attempts", ["ip"], unique=False, schema="auth"
    )
    op.create_index(
        "ix_auth_login_attempts_attempted_at",
        "login_attempts",
        ["attempted_at"],
        unique=False,
        schema="auth",
    )
    op.create_index(
        "ix_login_attempts_email_ip_at",
        "login_attempts",
        ["email", "ip", "attempted_at"],
        unique=False,
        schema="auth",
    )


def downgrade() -> None:
    op.drop_table("login_attempts", schema="auth")
    op.drop_table("session_clients", schema="auth")
    op.drop_table("authorization_codes", schema="auth")
    op.drop_table("auth_sessions", schema="auth")
    op.drop_table("user_product_access", schema="auth")
    op.drop_table("products", schema="auth")
    op.drop_table("users", schema="auth")
