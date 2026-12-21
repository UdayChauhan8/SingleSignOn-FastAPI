FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY services/billing/requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt && rm /tmp/requirements.txt

COPY shared/sso_client /tmp/sso_client
RUN pip install --no-cache-dir /tmp/sso_client && rm -rf /tmp/sso_client

COPY services/billing/billing_service /app/billing_service
COPY services/billing/alembic.ini /app/alembic.ini
COPY services/billing/alembic /app/alembic
COPY shared/static /app/static

RUN useradd --create-home --uid 10001 appuser \
    && chown -R appuser:appuser /app

USER appuser

EXPOSE 8002

HEALTHCHECK --interval=10s --timeout=3s --start-period=30s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8002/health', timeout=2)"

CMD ["sh", "-c", "alembic upgrade head && python -m billing_service.seed && exec uvicorn billing_service.main:app --host 0.0.0.0 --port 8002"]