"""Shared backend helpers for multi-instance (high-availability) deployments.

One optional dependency (Redis, ``SHADOW_AGENT_REDIS_URL``) backs every piece
of cross-replica state:

- rate limiting + console login lockout (``app.controls.rate_limit``)
- SSE event fan-out between instances (``app.events``)
- webhook alert queue + delivery idempotency (``app.alerts``)

When ``SHADOW_AGENT_REDIS_URL`` is unset (or Redis cannot be reached at
startup) every caller transparently falls back to its in-memory implementation,
which is the correct behavior for a single-instance deployment. Runtime Redis
failures degrade fail-open with an error log: availability of the gateway takes
precedence over throttling precision / cross-instance push.
"""

from __future__ import annotations

import logging
import os
import socket
import uuid

logger = logging.getLogger("shadow_agent.security")

_REDIS_TEST_ENV = "SHADOW_AGENT_REDIS_TEST_URL"

_shared_redis_client = None
_shared_redis_initialized = False
_instance_id: str | None = None


def configured_redis_url() -> str:
    """Return the configured shared-state Redis URL (empty when unset)."""
    return os.getenv("SHADOW_AGENT_REDIS_URL", "").strip()


def get_shared_redis_client():
    """Lazily connect to Redis when ``SHADOW_AGENT_REDIS_URL`` is configured.

    Returns None (single-instance memory mode) when the variable is unset,
    the redis package is missing, or the server cannot be reached at startup.
    """
    global _shared_redis_client, _shared_redis_initialized

    if _shared_redis_initialized:
        return _shared_redis_client

    _shared_redis_initialized = True
    _shared_redis_client = None

    url = configured_redis_url()
    if not url:
        return None

    try:
        import redis
    except ImportError:
        logger.error(
            "SHADOW_AGENT_REDIS_URL is set but the 'redis' package is not installed; "
            "falling back to in-memory shared state (single-instance mode). "
            "Install it with: pip install -r requirements-redis.txt"
        )
        return None

    try:
        client = redis.Redis.from_url(url, socket_timeout=2, socket_connect_timeout=2)
        client.ping()
    except Exception as exc:
        logger.error(
            "Cannot reach Redis at the configured SHADOW_AGENT_REDIS_URL; falling "
            "back to in-memory shared state (single-instance mode): %s",
            exc,
        )
        return None

    logger.info("Shared state backend: Redis (%s)", url)
    _shared_redis_client = client
    return _shared_redis_client


def reset_shared_redis_client() -> None:
    """Forget the cached client so the next lookup re-reads the environment.

    Used by tests (and by operators wiring a new backend without a restart).
    """
    global _shared_redis_client, _shared_redis_initialized
    _shared_redis_client = None
    _shared_redis_initialized = False


def shared_state_backend() -> str:
    """Report which backend holds shared state (for /health and /ready)."""
    return "redis" if get_shared_redis_client() is not None else "memory"


def ping_shared_redis(timeout: float = 1.0) -> bool:
    """Round-trip ping against the configured shared backend.

    Returns True when Redis is configured *and* answers. A configured but
    unreachable Redis reports False so readiness probes can take the instance
    out of rotation instead of letting it silently run on memory state.
    """
    client = get_shared_redis_client()
    if client is None:
        return False
    try:
        return bool(client.ping())
    except Exception as exc:
        logger.error("Redis ping failed during readiness check: %s", exc)
        return False


def instance_id() -> str:
    """Stable per-process identity used to suppress SSE echo duplication.

    Override with ``SHADOW_AGENT_INSTANCE_ID`` (e.g. pod name) so logs and
    pub/sub envelopes are easy to correlate; otherwise host:pid:random.
    """
    global _instance_id
    if _instance_id is None:
        configured = os.getenv("SHADOW_AGENT_INSTANCE_ID", "").strip()
        if configured:
            _instance_id = configured
        else:
            _instance_id = f"{socket.gethostname()}:{os.getpid()}:{uuid.uuid4().hex[:8]}"
    return _instance_id
