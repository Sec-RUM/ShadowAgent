"""IP rate limiting, login throttling and optional Redis shared state.

Control-plane routes are limited by client IP + path in ``rate_limit_middleware``.
Model-facing routes are excluded there (``DATA_PLANE_PATHS``) and limited per
authenticated key/organization by ``app.rate_limits`` instead.
"""

from __future__ import annotations

import ipaddress
import logging
import os
import re
import time
import uuid
from collections import defaultdict, deque
from typing import Any

from fastapi import Request, status
from fastapi.responses import JSONResponse

from app import shared_state

logger = logging.getLogger("shadow_agent.security")


class InMemoryRateLimiter:
    """Small fixed-window limiter for local/prototype deployments."""

    def __init__(self) -> None:
        self._hits: dict[str, deque[float]] = defaultdict(deque)

    def check(self, key: str, limit: int, window_seconds: int) -> tuple[bool, int]:
        now = time.monotonic()
        bucket = self._hits[key]
        while bucket and now - bucket[0] > window_seconds:
            bucket.popleft()

        if len(bucket) >= limit:
            retry_after = max(1, int(window_seconds - (now - bucket[0])))
            return False, retry_after

        bucket.append(now)
        return True, 0


class InMemoryLoginThrottle:
    """Track failed console logins per account to slow brute-force attacks."""

    def __init__(self) -> None:
        self._failures: dict[str, deque[float]] = defaultdict(deque)

    def _prune(self, key: str, now: float, window_seconds: float) -> None:
        bucket = self._failures[key]
        while bucket and now - bucket[0] > window_seconds:
            bucket.popleft()

    def locked_out_remaining(
        self,
        key: str,
        *,
        max_failures: int,
        window_seconds: float,
    ) -> int:
        now = time.monotonic()
        self._prune(key, now, window_seconds)
        bucket = self._failures[key]
        if len(bucket) >= max(1, max_failures):
            return max(1, int(window_seconds - (now - bucket[0])))
        return 0

    def record_failure(self, key: str, *, window_seconds: float) -> None:
        now = time.monotonic()
        self._prune(key, now, window_seconds)
        self._failures[key].append(now)

    def record_success(self, key: str) -> None:
        self._failures.pop(key, None)


# --- Optional Redis-backed shared state for multi-instance deployments ---
#
# Shared-state client resolution lives in ``app.shared_state`` so the rate
# limiter, login throttle, SSE event bus and alert queue all agree on one
# backend. Runtime Redis failures degrade fail-open with an error log:
# availability of the gateway takes precedence over throttling precision.

_SLIDING_WINDOW_LUA = """
local key = KEYS[1]
local now = tonumber(ARGV[1])
local window = tonumber(ARGV[2])
local limit = tonumber(ARGV[3])
local member = ARGV[4]

redis.call('ZREMRANGEBYSCORE', key, 0, now - window)
local count = redis.call('ZCARD', key)
if count >= limit then
    local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')
    if #oldest > 1 then
        local retry = math.ceil(window - (now - tonumber(oldest[2])))
        if retry < 1 then retry = 1 end
        return {0, retry}
    end
    return {0, 1}
end
redis.call('ZADD', key, now, member)
redis.call('PEXPIRE', key, math.ceil(window * 1000 * 2))
return {1, 0}
"""

_LOCKOUT_REMAINING_LUA = """
local key = KEYS[1]
local now = tonumber(ARGV[1])
local window = tonumber(ARGV[2])
local max_failures = tonumber(ARGV[3])

redis.call('ZREMRANGEBYSCORE', key, 0, now - window)
local count = redis.call('ZCARD', key)
if count >= max_failures then
    local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')
    if #oldest > 1 then
        local retry = math.ceil(window - (now - tonumber(oldest[2])))
        if retry < 1 then retry = 1 end
        return retry
    end
    return math.ceil(window)
end
return 0
"""

class RedisRateLimiter:
    """Sliding-window rate limiter backed by a Redis sorted set (atomic via Lua)."""

    def __init__(self, client: Any, prefix: str = "shadow_agent:rate") -> None:
        self._client = client
        self._prefix = prefix
        self._check_script = client.register_script(_SLIDING_WINDOW_LUA)

    def check(self, key: str, limit: int, window_seconds: int) -> tuple[bool, int]:
        try:
            allowed, retry_after = self._check_script(
                keys=[f"{self._prefix}:{key}"],
                args=[time.time(), window_seconds, limit, uuid.uuid4().hex],
            )
            return bool(int(allowed)), int(retry_after)
        except Exception as exc:
            logger.error("Redis rate limiter failed; allowing request (fail-open): %s", exc)
            return True, 0


class RedisLoginThrottle:
    """Login failure tracking backed by Redis so lockouts span all replicas."""

    def __init__(self, client: Any, prefix: str = "shadow_agent:login") -> None:
        self._client = client
        self._prefix = prefix
        self._lockout_script = client.register_script(_LOCKOUT_REMAINING_LUA)

    def locked_out_remaining(
        self,
        key: str,
        *,
        max_failures: int,
        window_seconds: float,
    ) -> int:
        try:
            return int(
                self._lockout_script(
                    keys=[f"{self._prefix}:{key}"],
                    args=[time.time(), window_seconds, max(1, max_failures)],
                )
            )
        except Exception as exc:
            logger.error("Redis login throttle lookup failed (fail-open): %s", exc)
            return 0

    def record_failure(self, key: str, *, window_seconds: float) -> None:
        try:
            redis_key = f"{self._prefix}:{key}"
            now = time.time()
            pipe = self._client.pipeline()
            pipe.zremrangebyscore(redis_key, 0, now - window_seconds)
            pipe.zadd(redis_key, {uuid.uuid4().hex: now})
            pipe.pexpire(redis_key, int(window_seconds * 1000 * 2))
            pipe.execute()
        except Exception as exc:
            logger.error("Redis login throttle record failed: %s", exc)

    def record_success(self, key: str) -> None:
        try:
            self._client.delete(f"{self._prefix}:{key}")
        except Exception as exc:
            logger.error("Redis login throttle reset failed: %s", exc)


def _get_shared_redis_client() -> Any:
    """Backwards-compatible indirection to ``app.shared_state``."""
    return shared_state.get_shared_redis_client()


def _build_rate_limiter() -> InMemoryRateLimiter | RedisRateLimiter:
    client = _get_shared_redis_client()
    if client is not None:
        return RedisRateLimiter(client)
    return InMemoryRateLimiter()


def _build_login_throttle() -> InMemoryLoginThrottle | RedisLoginThrottle:
    client = _get_shared_redis_client()
    if client is not None:
        return RedisLoginThrottle(client)
    return InMemoryLoginThrottle()


def shared_state_backend() -> str:
    """Report which backend holds shared state (for /health)."""
    return shared_state.shared_state_backend()


rate_limiter = _build_rate_limiter()
login_throttle = _build_login_throttle()


def _normalize_source_host(raw_value: str) -> str:
    value = raw_value.strip().strip("\"")
    if not value or value.lower() == "unknown":
        return ""

    bracket_match = re.match(r"^\[([^\]]+)\](?::\d+)?$", value)
    if bracket_match:
        candidate = bracket_match.group(1).strip()
        try:
            ipaddress.ip_address(candidate)
            return candidate
        except ValueError:
            return candidate

    try:
        ipaddress.ip_address(value)
        return value
    except ValueError:
        pass

    if value.count(":") == 1:
        host_candidate, port_candidate = value.rsplit(":", 1)
        if port_candidate.isdigit():
            try:
                ipaddress.ip_address(host_candidate)
                return host_candidate
            except ValueError:
                return host_candidate.strip()

    return value



# Model-facing routes are authenticated and rate-limited per API key / per
# organization by ``app.rate_limits.enforce_data_plane_rate_limit``. They are
# excluded here so the IP+path control-plane bucket neither double-limits them
# nor collapses every tenant behind a shared reverse-proxy address into one
# 60/min bucket.
DATA_PLANE_PATHS = frozenset(
    {
        "/api/v1/analyze",
        "/api/v1/chat/completions",
        "/api/v1/messages",
        "/api/v1/responses",
        "/api/v1/tools/authorize",
    }
)


def client_ip_for_rate_limit(request: Request) -> str:
    """Client address used for control-plane (IP) rate limiting.

    Proxy headers are only honoured when ``SHADOW_AGENT_TRUST_PROXY_HEADERS``
    is on: otherwise any client could rotate ``X-Forwarded-For`` to get a fresh
    bucket per request. With the switch on, the right-most ``X-Forwarded-For``
    entry is used — that is the address the nearest trusted proxy appended —
    falling back to ``X-Real-IP`` and then to the socket peer.
    """
    from app.config import _trust_proxy_headers

    if _trust_proxy_headers():
        forwarded_for = request.headers.get("x-forwarded-for", "")
        if forwarded_for:
            candidate = _normalize_source_host(forwarded_for.split(",")[-1])
            if candidate:
                return candidate
        real_ip = _normalize_source_host(request.headers.get("x-real-ip", ""))
        if real_ip:
            return real_ip
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


async def rate_limit_middleware(request: Request, call_next: Any) -> Any:
    path = request.url.path.rstrip("/") or "/"
    if path.startswith("/api/") and path not in DATA_PLANE_PATHS:
        default_limit = int(os.getenv("SHADOW_AGENT_RATE_LIMIT_PER_MINUTE", "60"))
        logs_limit = int(os.getenv("SHADOW_AGENT_LOG_RATE_LIMIT_PER_MINUTE", "20"))
        limit = logs_limit if path == "/api/v1/logs" else default_limit
        client_host = client_ip_for_rate_limit(request)
        key = f"{client_host}:{request.method}:{path}"

        allowed, retry_after = rate_limiter.check(key, max(1, limit), 60)
        if not allowed:
            from app.metrics import record_rate_limited

            record_rate_limited(dimension="ip")
            return JSONResponse(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                content={
                    "error": "rate_limited",
                    "message": "Too many requests. Try again later.",
                    "retry_after_seconds": retry_after,
                    "dimension": "ip",
                },
                headers={"Retry-After": str(retry_after)},
            )

    return await call_next(request)
