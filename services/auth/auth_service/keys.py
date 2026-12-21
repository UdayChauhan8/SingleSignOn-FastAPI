import hashlib
import json
import threading
from datetime import timedelta
from pathlib import Path
from typing import Any

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm

from auth_service.config import get_settings
from auth_service.models import utc_now

_key_lock = threading.Lock()


def _load_or_create_private_key(keys_dir: Path) -> tuple[rsa.RSAPrivateKey, str]:
    """Load RS256 private key from disk, or generate a 2048-bit keypair on first run."""
    with _key_lock:
        keys_dir.mkdir(parents=True, exist_ok=True)
        priv_path = keys_dir / "private_key.pem"
        pub_path = keys_dir / "public_key.pem"

        if priv_path.exists():
            private_key = serialization.load_pem_private_key(priv_path.read_bytes(), password=None)
            if not isinstance(private_key, rsa.RSAPrivateKey):
                raise TypeError("Loaded key is not an RSA private key.")
            pub_pem = private_key.public_key().public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        else:
            private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            priv_pem = private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
            pub_pem = private_key.public_key().public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            priv_path.write_bytes(priv_pem)
            priv_path.chmod(0o600)
            pub_path.write_bytes(pub_pem)

        kid = hashlib.sha256(pub_pem).hexdigest()[:16]
        return private_key, kid


def get_jwks() -> dict[str, list[dict[str, Any]]]:
    """Return the public JWKS document containing the active RS256 public key."""
    settings = get_settings()
    private_key, kid = _load_or_create_private_key(Path(settings.keys_dir))
    jwk_json = RSAAlgorithm.to_jwk(private_key.public_key())
    jwk_dict: dict[str, Any] = json.loads(jwk_json)
    jwk_dict["use"] = "sig"
    jwk_dict["alg"] = "RS256"
    jwk_dict["kid"] = kid
    return {"keys": [jwk_dict]}


def sign_jwt(claims: dict[str, Any], *, ttl_seconds: int) -> str:
    """Sign a JWT with RS256 and include the active kid header."""
    settings = get_settings()
    private_key, kid = _load_or_create_private_key(Path(settings.keys_dir))
    now = utc_now()
    payload = {
        **claims,
        "iss": settings.public_url,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(seconds=ttl_seconds)).timestamp()),
    }
    return jwt.encode(payload, private_key, algorithm="RS256", headers={"kid": kid})


def verify_access_token(token: str) -> dict[str, Any]:
    """Verify an RS256 access token issued by Auth for /userinfo."""
    settings = get_settings()
    private_key, _ = _load_or_create_private_key(Path(settings.keys_dir))
    payload = jwt.decode(
        token,
        private_key.public_key(),
        algorithms=["RS256"],
        issuer=settings.public_url,
        audience=settings.public_url,
    )
    if payload.get("token_use") != "access":
        raise jwt.InvalidTokenError("Token is not an access token.")
    return payload
