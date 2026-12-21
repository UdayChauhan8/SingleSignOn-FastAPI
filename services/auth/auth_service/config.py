from functools import lru_cache

from pydantic import AliasChoices, Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="AUTH_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    service_name: str = "auth"
    environment: str = "development"
    database_url: str = "postgresql+psycopg://sso_user:sso_dev_password@localhost:5432/sso_db"
    public_url: str = "http://auth.localhost:8000"
    internal_url: str = "http://auth:8000"
    cookie_secure: bool = Field(
        default=False,
        validation_alias=AliasChoices("AUTH_COOKIE_SECURE", "COOKIE_SECURE"),
    )


@lru_cache
def get_settings() -> Settings:
    """Cache settings so .env is parsed once per process."""
    return Settings()
