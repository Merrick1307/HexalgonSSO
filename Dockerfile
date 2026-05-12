FROM python:3.14-slim AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    POETRY_VERSION=1.8.0 \
    VIRTUAL_ENV=/opt/venv

WORKDIR /build

RUN python -m venv "${VIRTUAL_ENV}"
ENV PATH="${VIRTUAL_ENV}/bin:${PATH}"

RUN pip install --upgrade pip setuptools wheel \
    && pip install "poetry==${POETRY_VERSION}"

COPY pyproject.toml poetry.lock ./
RUN poetry config virtualenvs.create false \
    && poetry install --only main --no-root --no-ansi


FROM python:3.14-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    VIRTUAL_ENV=/opt/venv \
    PATH="/opt/venv/bin:${PATH}" \
    PORT=8000 \
    UVICORN_WORKERS=2 \
    RUN_DB_MIGRATIONS=true \
    DATA_DIR=/var/lib/hexalgon-sso

WORKDIR /app

RUN adduser --disabled-password --gecos "" appuser \
    && mkdir -p /app "${DATA_DIR}" \
    && chown -R appuser:appuser /app "${DATA_DIR}"

COPY --from=builder /opt/venv /opt/venv
COPY app ./app
COPY migrations ./migrations
COPY README.md pyproject.toml ./
COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh

RUN chmod +x /usr/local/bin/docker-entrypoint.sh

USER appuser
EXPOSE 8000
VOLUME ["/var/lib/hexalgon-sso"]

HEALTHCHECK --interval=120s --timeout=5s --start-period=30s --retries=3 CMD sh -c "python -c \"import os, urllib.request; urllib.request.urlopen('http://127.0.0.1:%s/.well-known/openid-configuration' % os.environ.get('PORT', '8000'), timeout=3).read()\""

ENTRYPOINT ["docker-entrypoint.sh"]
