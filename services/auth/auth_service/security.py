import hashlib
import hmac

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

# Argon2id is memory-hard and resistant to GPU/ASIC brute-force attacks.
# argon2-cffi uses Argon2id (Type.ID) by default.
_password_hasher = PasswordHasher()


def hash_password(password: str) -> str:
    """Hash a plaintext user password with Argon2id and a unique random salt."""
    return _password_hasher.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    """Verify a plaintext password against an Argon2id hash in constant time."""
    try:
        return _password_hasher.verify(password_hash, password)
    except VerifyMismatchError:
        return False


def hash_token(raw_value: str) -> str:
    """Return a SHA-256 hex digest for high-entropy tokens, codes, and client secrets."""
    return hashlib.sha256(raw_value.encode("utf-8")).hexdigest()


def verify_token_hash(raw_value: str, expected_hash: str) -> bool:
    """Compare a raw token's SHA-256 digest against the stored hash in constant time."""
    actual_hash = hash_token(raw_value)
    return hmac.compare_digest(actual_hash, expected_hash)
