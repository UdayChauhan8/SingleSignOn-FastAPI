from pathlib import Path

from fastapi import FastAPI, Response, status
from fastapi.staticfiles import StaticFiles

from billing_service.config import get_settings
from billing_service.db import check_db_connection
from billing_service.routers.invoices import router as invoices_router
from billing_service.sso import sso_client
from sso_client import install_hardening

settings = get_settings()

app = FastAPI(title="Billing Service", version="0.1.0")


def _resolve_static_dir() -> Path:
    docker_static = Path("/app/static")
    if docker_static.is_dir():
        return docker_static
    return Path(__file__).resolve().parents[3] / "shared" / "static"


app.mount("/static", StaticFiles(directory=str(_resolve_static_dir())), name="static")
install_hardening(app, service_name=settings.service_name)
sso_client.install(app)
app.include_router(invoices_router)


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
