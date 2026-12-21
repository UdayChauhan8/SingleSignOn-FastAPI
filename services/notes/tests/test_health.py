from fastapi.testclient import TestClient

from notes_service.config import Settings
from notes_service.main import app


def test_health_returns_ok_with_real_db() -> None:
    client = TestClient(app)
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {
        "status": "ok",
        "service": "notes",
        "database": "ok",
    }


def test_settings_load_from_env(monkeypatch) -> None:
    monkeypatch.setenv("NOTES_PUBLIC_URL", "https://notes.example.com")
    monkeypatch.setenv("NOTES_AUTH_PUBLIC_URL", "https://auth.example.com")
    monkeypatch.setenv("COOKIE_SECURE", "true")

    settings = Settings()
    assert settings.public_url == "https://notes.example.com"
    assert settings.auth_public_url == "https://auth.example.com"
    assert settings.cookie_secure is True
