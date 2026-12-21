import base64
import hashlib
import hmac
import secrets
from urllib.parse import urlsplit


def generate_random_token(nbytes: int = 32) -> str:
    """Generate a cryptographically secure URL-safe random token."""
    return secrets.token_urlsafe(nbytes)


def hash_token(raw_value: str) -> str:
    """Return a SHA-256 hex digest of a secret token."""
    return hashlib.sha256(raw_value.encode("utf-8")).hexdigest()


def compute_s256_challenge(code_verifier: str) -> str:
    """Compute BASE64URL(SHA256(code_verifier)) without '=' padding."""
    digest = hashlib.sha256(code_verifier.encode("utf-8")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def constant_time_equals(a: str, b: str) -> bool:
    """Compare two strings in constant time."""
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def sanitize_return_to(raw_path: str | None) -> str:
    """Allow only safe relative paths (starting with a single '/'), else fall back to '/'."""
    if not raw_path:
        return "/"
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_path):
        return "/"
    if "\\" in raw_path:
        return "/"
    if not raw_path.startswith("/") or raw_path.startswith("//"):
        return "/"
    parsed = urlsplit(raw_path)
    if parsed.scheme or parsed.netloc:
        return "/"
    return raw_path
