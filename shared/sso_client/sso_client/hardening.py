import html
import json
import logging
import time
import uuid

from fastapi import FastAPI, HTTPException, Request, Response, status
from fastapi.responses import HTMLResponse

logger = logging.getLogger("sso.access")

CSP_POLICY = (
    "default-src 'self'; "
    "style-src 'self' 'unsafe-inline'; "
    "form-action 'self' http://auth.localhost:8000 http://notes.localhost:8001 "
    "http://billing.localhost:8002; "
    "frame-ancestors 'none'; "
    "base-uri 'self'"
)


def _render_status_page(status_code: int, title: str, message: str) -> HTMLResponse:
    safe_title = html.escape(title)
    safe_msg = html.escape(message)
    body = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>{safe_title}</title>
  <link rel="stylesheet" href="/static/styles.css">
</head>
<body>
  <main class="container">
    <section class="card">
      <h1>{status_code} — {safe_title}</h1>
      <p class="muted">{safe_msg}</p>
      <p><a href="/">Return home</a></p>
    </section>
  </main>
</body>
</html>"""
    return HTMLResponse(content=body, status_code=status_code)


def install_hardening(app: FastAPI, *, service_name: str) -> None:
    """Add security headers, request-id JSON access logging, and friendly error pages."""

    @app.middleware("http")
    async def security_and_logging_middleware(request: Request, call_next) -> Response:
        request_id = request.headers.get("X-Request-ID") or uuid.uuid4().hex[:12]
        start = time.monotonic()
        try:
            response = await call_next(request)
        except Exception:
            duration_ms = round((time.monotonic() - start) * 1000, 2)
            logger.exception(
                json.dumps(
                    {
                        "event": "http_error",
                        "service": service_name,
                        "request_id": request_id,
                        "method": request.method,
                        "path": request.url.path,
                        "status_code": 500,
                        "duration_ms": duration_ms,
                    }
                )
            )
            response = _render_status_page(
                status.HTTP_500_INTERNAL_SERVER_ERROR,
                "Something went wrong",
                "An unexpected error occurred. Please try again later.",
            )

        duration_ms = round((time.monotonic() - start) * 1000, 2)
        # Log only method, path (never query string), status, and timing—never tokens/secrets.
        logger.info(
            json.dumps(
                {
                    "event": "http_request",
                    "service": service_name,
                    "request_id": request_id,
                    "method": request.method,
                    "path": request.url.path,
                    "status_code": response.status_code,
                    "duration_ms": duration_ms,
                }
            )
        )

        response.headers["X-Request-ID"] = request_id
        response.headers["Content-Security-Policy"] = CSP_POLICY
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        return response

    @app.exception_handler(404)
    def not_found_handler(request: Request, exc: HTTPException) -> Response:
        return _render_status_page(
            status.HTTP_404_NOT_FOUND,
            "Page Not Found",
            "The requested resource could not be found.",
        )

    @app.exception_handler(403)
    def forbidden_handler(request: Request, exc: HTTPException) -> Response:
        return _render_status_page(
            status.HTTP_403_FORBIDDEN,
            "Access Denied",
            "You do not have permission to view this resource.",
        )
