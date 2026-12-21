import hashlib
import hmac
import secrets
from urllib.parse import urlsplit

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

# Argon2id is memory-hard and resistant to GPU/ASIC brute-force attacks.
# argon2-cffi uses Argon2id (Type.ID) by default.
_password_hasher = PasswordHasher()

# Precomputed Argon2id hash used when an email does not exist so failed logins
# still pay Argon2id verification cost (mitigates timing-based user enumeration).
_DUMMY_PASSWORD_HASH = _password_hasher.hash("dummy-timing-equalizer-value")


def hash_password(password: str) -> str:
    """Hash a plaintext user password with Argon2id and a unique random salt."""
    return _password_hasher.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    """Verify a plaintext password against an Argon2id hash in constant time."""
    try:
        return _password_hasher.verify(password_hash, password)
    except VerifyMismatchError:
        return False


def burn_password_timing(password: str) -> None:
    """Run an Argon2id check against a dummy hash when an account is missing."""
    verify_password(_DUMMY_PASSWORD_HASH, password)


def generate_random_token(nbytes: int = 32) -> str:
    """Generate a cryptographically secure URL-safe random token."""
    return secrets.token_urlsafe(nbytes)


def hash_token(raw_value: str) -> str:
    """Return a SHA-256 hex digest for high-entropy tokens, codes, and client secrets."""
    return hashlib.sha256(raw_value.encode("utf-8")).hexdigest()


def verify_token_hash(raw_value: str, expected_hash: str) -> bool:
    """Compare a raw token's SHA-256 digest against the stored hash in constant time."""
    actual_hash = hash_token(raw_value)
    return hmac.compare_digest(actual_hash, expected_hash)


def constant_time_equals(a: str, b: str) -> bool:
    """Compare two strings in constant time to prevent timing side-channels."""
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def sanitize_next_path(raw_next: str | None) -> str:
    """Allow only safe relative paths (starting with a single '/'), else fall back to '/'."""
    if not raw_next:
        return "/"
    # Reject ASCII control chars (CR, LF, null, tabs, etc.) anywhere in the path.
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_next):
        return "/"
    # Reject backslashes because browsers normalize '/\' to '//' (protocol-relative redirect).
    if "\\" in raw_next:
        return "/"
    if not raw_next.startswith("/") or raw_next.startswith("//"):
        return "/"
    parsed = urlsplit(raw_next)
    if parsed.scheme or parsed.netloc:
        return "/"
    return raw_next
