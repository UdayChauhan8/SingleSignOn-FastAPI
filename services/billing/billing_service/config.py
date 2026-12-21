from functools import lru_cache

from pydantic import AliasChoices, Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="BILLING_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    service_name: str = "billing"
    environment: str = "development"
    database_url: str = "postgresql+psycopg://sso_user:sso_dev_password@localhost:5432/sso_db"
    public_url: str = "http://billing.localhost:8002"
    internal_url: str = "http://billing:8002"
    auth_public_url: str = "http://auth.localhost:8000"
    auth_internal_url: str = "http://auth:8000"
    client_id: str = "billing-client"
    client_secret: str = ""
    session_ttl_minutes: int = 15
    tx_ttl_minutes: int = 10
    session_cookie_name: str = "billing_session"
    tx_cookie_name: str = "billing_tx"
    cookie_secure: bool = Field(
        default=False,
        validation_alias=AliasChoices("BILLING_COOKIE_SECURE", "COOKIE_SECURE"),
    )


@lru_cache
def get_settings() -> Settings:
    """Cache settings so .env is parsed once per process."""
    return Settings()
