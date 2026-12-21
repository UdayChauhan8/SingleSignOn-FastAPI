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
    session_ttl_hours: int = 8
    auth_code_ttl_seconds: int = 60
    token_ttl_seconds: int = 300
    keys_dir: str = "keys"
    min_password_length: int = 8
    login_rate_limit_attempts: int = 5
    login_rate_limit_window_minutes: int = 15
    auth_cookie_name: str = "auth_session"
    csrf_cookie_name: str = "auth_csrf"
    admin_emails: str = "uday@example.com"

    @property
    def admin_email_set(self) -> set[str]:
        return {e.strip().lower() for e in self.admin_emails.split(",") if e.strip()}


@lru_cache
def get_settings() -> Settings:
    """Cache settings so .env is parsed once per process."""
    return Settings()
