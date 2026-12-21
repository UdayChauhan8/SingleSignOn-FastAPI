import json
import threading
from collections.abc import Callable
from typing import Any

import httpx
import jwt
from jwt.algorithms import RSAAlgorithm


class JWKSCache:
    """Thread-safe cache of Auth's JWKS public keys, refreshing once on unknown kid."""

    def __init__(
        self,
        *,
        jwks_url: str,
        http_client_factory: Callable[[], httpx.Client],
    ) -> None:
        self._jwks_url = jwks_url
        self._http_client_factory = http_client_factory
        self._lock = threading.Lock()
        self._keys_by_kid: dict[str, Any] = {}

    def _refresh(self) -> None:
        with self._http_client_factory() as client:
            resp = client.get(self._jwks_url)
            resp.raise_for_status()
            data = resp.json()

        new_keys: dict[str, Any] = {}
        for jwk in data.get("keys", []):
            kid = jwk.get("kid")
            if kid:
                new_keys[kid] = RSAAlgorithm.from_jwk(json.dumps(jwk))
        self._keys_by_kid = new_keys

    def get_key(self, kid: str) -> Any:
        """Return public key for kid; refreshes JWKS once if kid is not cached."""
        with self._lock:
            key = self._keys_by_kid.get(kid)
            if key is not None:
                return key
            self._refresh()
            key = self._keys_by_kid.get(kid)
            if key is None:
                raise jwt.InvalidTokenError(f"Unknown signing key id: {kid}")
            return key

    def clear(self) -> None:
        """Clear cached keys (useful in tests)."""
        with self._lock:
            self._keys_by_kid.clear()
