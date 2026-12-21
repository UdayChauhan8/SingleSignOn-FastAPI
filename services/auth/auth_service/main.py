from pathlib import Path

from fastapi import FastAPI, Response, status
from fastapi.staticfiles import StaticFiles

from auth_service.config import get_settings
from auth_service.db import check_db_connection
from auth_service.hardening import install_hardening
from auth_service.routers.admin import router as admin_router
from auth_service.routers.auth_pages import router as auth_pages_router
from auth_service.routers.oidc import router as oidc_router

settings = get_settings()

app = FastAPI(title="Auth Service (IdP)", version="0.1.0")


def _resolve_static_dir() -> Path:
    docker_static = Path("/app/static")
    if docker_static.is_dir():
        return docker_static
    return Path(__file__).resolve().parents[3] / "shared" / "static"


app.mount("/static", StaticFiles(directory=str(_resolve_static_dir())), name="static")
install_hardening(app, service_name=settings.service_name)
app.include_router(auth_pages_router)
app.include_router(admin_router)
app.include_router(oidc_router)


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
