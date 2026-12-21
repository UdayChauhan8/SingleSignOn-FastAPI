from fastapi import FastAPI, Response, status

from auth_service.config import get_settings
from auth_service.db import check_db_connection

settings = get_settings()

app = FastAPI(title="Auth Service (IdP)", version="0.1.0")


@app.get("/health")
def health(response: Response) -> dict[str, str]:
    """Liveness and database connectivity check."""
    if not check_db_connection():
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
        return {
            "status": "error",
            "service": settings.service_name,
            "database": "unreachable",
        }
    return {
        "status": "ok",
        "service": settings.service_name,
        "database": "ok",
    }
