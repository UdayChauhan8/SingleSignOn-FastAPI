from fastapi.testclient import TestClient

from auth_service.config import Settings
from auth_service.main import app


def test_health_returns_ok_with_real_db() -> None:
    client = TestClient(app)
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {
        "status": "ok",
        "service": "auth",
        "database": "ok",
    }


def test_settings_load_from_env(monkeypatch) -> None:
    monkeypatch.setenv("AUTH_PUBLIC_URL", "https://auth.example.com")
    monkeypatch.setenv("AUTH_INTERNAL_URL", "http://auth-internal:8000")
    monkeypatch.setenv("COOKIE_SECURE", "true")

    settings = Settings()
    assert settings.public_url == "https://auth.example.com"
    assert settings.internal_url == "http://auth-internal:8000"
    assert settings.cookie_secure is True
