from fastapi.testclient import TestClient

from billing_service.config import Settings
from billing_service.main import app


def test_health_returns_ok_with_real_db() -> None:
    client = TestClient(app)
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {
        "status": "ok",
        "service": "billing",
        "database": "ok",
    }


def test_settings_load_from_env(monkeypatch) -> None:
    monkeypatch.setenv("BILLING_PUBLIC_URL", "https://billing.example.com")
    monkeypatch.setenv("BILLING_AUTH_INTERNAL_URL", "http://auth-internal:8000")
    monkeypatch.setenv("COOKIE_SECURE", "true")

    settings = Settings()
    assert settings.public_url == "https://billing.example.com"
    assert settings.auth_internal_url == "http://auth-internal:8000"
    assert settings.cookie_secure is True
