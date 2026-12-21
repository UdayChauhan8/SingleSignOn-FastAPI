FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY services/auth/requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt && rm /tmp/requirements.txt

COPY services/auth/auth_service /app/auth_service
COPY services/auth/alembic.ini /app/alembic.ini
COPY services/auth/alembic /app/alembic
COPY shared/static /app/static

# Pre-create /app/keys with non-root ownership so the auth_keys volume is writable.
RUN useradd --create-home --uid 10001 appuser \
    && mkdir -p /app/keys \
    && chown -R appuser:appuser /app

USER appuser

EXPOSE 8000

HEALTHCHECK --interval=10s --timeout=3s --start-period=30s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=2)"

CMD ["sh", "-c", "alembic upgrade head && python -m auth_service.seed && exec uvicorn auth_service.main:app --host 0.0.0.0 --port 8000"]