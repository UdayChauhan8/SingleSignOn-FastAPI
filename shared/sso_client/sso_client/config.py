from collections.abc import Callable, Generator
from dataclasses import dataclass, field
from typing import Any

import httpx
from sqlalchemy.orm import Session


def default_http_client_factory() -> httpx.Client:
    """Default HTTP client for server-to-server calls inside Docker/prod."""
    return httpx.Client(timeout=5.0)


@dataclass
class SSOConfig:
    """Configuration for a product service integrating with Auth Service."""

    product_slug: str
    client_id: str
    client_secret: str
    public_url: str
    auth_public_url: str
    auth_internal_url: str
    session_cookie_name: str
    tx_cookie_name: str
    session_model: type[Any]
    transaction_model: type[Any]
    get_db: Callable[[], Generator[Session]]
    cookie_secure: bool = False
    session_ttl_minutes: int = 15
    tx_ttl_minutes: int = 10
    http_client_factory: Callable[[], httpx.Client] = field(default=default_http_client_factory)
