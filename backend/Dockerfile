# Shadow Agent backend — production image.
# Base image pinned by multi-arch manifest digest (refresh deliberately and
# update the supply-chain guard in tests/test_release_engineering.py).
FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76 AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

# jq-free healthcheck: use python stdlib to probe /health.
RUN groupadd --system shadowagent \
    && useradd --system --gid shadowagent --create-home shadowagent

WORKDIR /app

# Optional extras:
# - shared-state backend for multi-instance deployments: build with
#   --build-arg INSTALL_REDIS=true and set SHADOW_AGENT_REDIS_URL at runtime;
# - PostgreSQL driver: build with --build-arg INSTALL_POSTGRES=true (used by
#   docker-compose.postgres.yml) and set SHADOW_AGENT_DATABASE_URL at runtime.
ARG INSTALL_REDIS=false
ARG INSTALL_POSTGRES=false
COPY requirements.txt requirements-redis.txt requirements-postgres.txt ./
RUN set -- -r requirements.txt; \
    if [ "$INSTALL_REDIS" = "true" ]; then set -- "$@" -r requirements-redis.txt; fi; \
    if [ "$INSTALL_POSTGRES" = "true" ]; then set -- "$@" -r requirements-postgres.txt; fi; \
    pip install --no-cache-dir "$@"

COPY alembic.ini ./
COPY alembic ./alembic
COPY main.py env_loader.py database.py models.py \
     security_controls.py security_engine.py ./
COPY app ./app

RUN mkdir -p /data && chown -R shadowagent:shadowagent /app /data
USER shadowagent

ENV SHADOW_AGENT_DATABASE_PATH=/data/shadow_agent.db

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=4).status == 200 else 1)"

# Apply pending migrations, then serve. Default is one uvicorn worker process
# (in-memory single-instance state). Set SHADOW_AGENT_WORKERS>1 together with
# SHADOW_AGENT_REDIS_URL and a client-server database (PostgreSQL) for
# multi-worker / multi-replica deployments; readiness is GET /ready, liveness
# GET /health. On PostgreSQL the import-time bootstrap serializes via an
# advisory lock, and the entrypoint migration runs before workers start.
CMD ["sh", "-c", "python -m alembic upgrade head && exec python -m uvicorn main:app --host 0.0.0.0 --port 8000 --workers ${SHADOW_AGENT_WORKERS:-1}"]
