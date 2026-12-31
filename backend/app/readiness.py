"""Readiness probe: database, schema revision and shared-state connectivity.

``/health`` is the cheap liveness endpoint (process is up, no I/O). ``/ready``
answers whether this instance should receive traffic from a load balancer or
orchestrator:

- database: ``SELECT 1`` succeeds;
- schema: when the database carries an ``alembic_version`` stamp it must match
  the migration head checked into the image; databases created by the runtime
  ``create_all`` path (dev/SQLite without Alembic) report ``unmanaged`` and are
  still considered ready so existing self-initializing deployments keep working;
- shared state: when ``SHADOW_AGENT_REDIS_URL`` is configured, a Redis ``PING``
  must succeed. An unreachable Redis means the instance has silently fallen back
  to memory state (single-instance behavior), which must not receive traffic in
  an HA deployment.
"""

from __future__ import annotations

import logging
from typing import Any

from sqlalchemy import text

from app import shared_state
from database import database_schema_state, engine

logger = logging.getLogger("shadow_agent.readiness")


def _database_check() -> dict[str, Any]:
    backend = engine.dialect.name
    try:
        with engine.connect() as connection:
            connection.execute(text("SELECT 1"))
    except Exception as exc:
        logger.error("Readiness database check failed: %s", exc)
        return {"ok": False, "backend": backend, "error": type(exc).__name__}
    return {"ok": True, "backend": backend}


def _schema_check() -> dict[str, Any]:
    return database_schema_state()


def _shared_state_check() -> dict[str, Any]:
    configured = bool(shared_state.configured_redis_url())
    if not configured:
        return {"ok": True, "backend": "memory", "configured": False}
    alive = shared_state.ping_shared_redis()
    return {"ok": alive, "backend": "redis" if alive else "memory", "configured": True}


def check_readiness() -> dict[str, Any]:
    database = _database_check()
    if database["ok"]:
        schema = _schema_check()
    else:
        schema = {"ok": False, "state": "unchecked"}
    shared = _shared_state_check()
    ready = bool(database["ok"] and schema["ok"] and shared["ok"])
    return {
        "status": "ready" if ready else "not_ready",
        "service": "shadow-agent-gateway",
        "checks": {
            "database": database,
            "schema": schema,
            "shared_state": shared,
        },
    }
