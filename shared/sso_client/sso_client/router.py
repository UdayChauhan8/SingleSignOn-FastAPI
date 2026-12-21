from fastapi import APIRouter, Depends, Request, Response, status
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session

from sso_client.client import SSOClient
from sso_client.security import sanitize_return_to


def create_sso_router(sso: SSOClient) -> APIRouter:
    """Create standard /login, /callback, /logout, and /backchannel-logout routes."""
    router = APIRouter()

    def _get_db_dep():
        yield from sso.config.get_db()

    @router.get("/login")
    def sso_login(
        next: str | None = None,
        db: Session = Depends(_get_db_dep),  # noqa: B008
    ) -> Response:
        return sso.start_login_redirect(db, sanitize_return_to(next))

    @router.get("/callback")
    def sso_callback(
        request: Request,
        code: str | None = None,
        state: str | None = None,
        error: str | None = None,
        db: Session = Depends(_get_db_dep),  # noqa: B008
    ) -> Response:
        return sso.handle_callback(request, db, code=code, state=state, error=error)

    @router.get("/logout")
    def sso_logout(
        request: Request,
        db: Session = Depends(_get_db_dep),  # noqa: B008
    ) -> Response:
        return sso.logout_local(request, db)

    @router.post("/backchannel-logout")
    def sso_backchannel_logout() -> Response:
        # Full signed logout_token verification and central_sid purge added in Phase 8.
        return JSONResponse(
            status_code=status.HTTP_200_OK,
            content={"status": "ok"},
        )

    return router
