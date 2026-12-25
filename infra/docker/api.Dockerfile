FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

RUN groupadd --system app && useradd --system --gid app --home-dir /app app
RUN mkdir -p /app/.checkpoints && chown -R app:app /app/.checkpoints

COPY pyproject.toml README.md alembic.ini ./
COPY dharma_trace ./dharma_trace
COPY alembic ./alembic

RUN pip install --no-cache-dir .

USER app

EXPOSE 8000

CMD ["uvicorn", "dharma_trace.asgi:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--no-server-header"]
