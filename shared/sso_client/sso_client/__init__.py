"""Shared OIDC/PKCE SSO client library for product services."""

from sso_client.cleanup import cleanup_expired_product_records
from sso_client.client import AuthenticatedUser, LoginRequiredError, SSOClient, build_nav_products
from sso_client.config import SSOConfig
from sso_client.hardening import install_hardening
from sso_client.models import AppSessionMixin, LoginTransactionMixin

__all__ = [
    "AppSessionMixin",
    "AuthenticatedUser",
    "LoginRequiredError",
    "LoginTransactionMixin",
    "SSOClient",
    "SSOConfig",
    "build_nav_products",
    "cleanup_expired_product_records",
    "install_hardening",
]
