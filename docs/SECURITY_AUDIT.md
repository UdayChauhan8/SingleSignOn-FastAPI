# Security Audit Checklist

| Security Requirement | Implementation & Location | Verified By |
| :--- | :--- | :--- |
| Argon2id password hashing, min length, no plaintext | `auth_service/security.py` (`PasswordHasher`), `min_password_length=8` | `test_auth_phase2.py` |
| Case-insensitive emails, clean duplicate handling, generic login errors | `normalize_email()`, `burn_password_timing()`, generic `Invalid email or password.` | `test_auth_phase2.py` |
| DB-backed login rate limiting (5 failures / 15 min per email+IP -> 429) | `auth.login_attempts` + `is_rate_limited()` in `services/auth.py` | `test_auth_phase2.py` |
| CSRF protection on state-changing forms (register, login, logout confirm, admin) | Double-submit `auth_csrf` cookie + hidden `csrf_token` + `hmac.compare_digest` | `test_auth_phase2.py`, `test_logout_phase8.py`, `test_admin_ui.py` |
| Exact `redirect_uri` match & relative-only `next` / `return_to` | `get_valid_product_and_redirect()`, `sanitize_next_path()`, `sanitize_return_to()` | `test_authorize_phase3.py`, `test_notes_sso_phase5.py` |
| `secrets` tokens, constant-time compare, SHA-256 stored hashes | `secrets.token_urlsafe`, `hmac.compare_digest`, `hash_token()` | `test_models_and_seed.py`, `test_token_jwks_userinfo_phase4.py` |
| RS256 keypair in volume (never committed), `kid` in JWT & JWKS | `auth_service/keys.py` (`0o600`), `.gitignore` excludes `keys/`, `*.pem` | `test_token_jwks_userinfo_phase4.py` |
| Verification pins `RS256`, checks `iss`, `aud`, `exp`, `nonce` | `verify_id_token()`, `verify_access_token()`, `handle_backchannel_logout()` | `test_token_jwks_userinfo_phase4.py`, `test_notes_sso_phase5.py`, `test_logout_phase8.py` |
| Structured JSON logging with request IDs, no secrets/query strings logged | `auth_service/hardening.py`, `sso_client/hardening.py` | `test_hardening_phase9.py` |
| Security headers (`CSP`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`) | `install_hardening()` middleware on all 3 services | `test_hardening_phase9.py` |
| Owner-scoped product data (`owner_sub == user.sub`, else `404`) | `notes_service/services/notes.py`, `billing_service/services/billing.py` | `test_notes_sso_phase5.py`, `test_sso_phase6.py` |
| Timezone-aware UTC timestamps & server-side SQL/code expiry checks | `DateTime(timezone=True)`, `utc_now()`, SQL `expires_at > now()` | All migration & session tests |
