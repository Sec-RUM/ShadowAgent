"""Outbound webhook alerting for intercept events.

Intercepts are enqueued from request handlers (thread-safe, never blocking)
and delivered by a background dispatcher task started in the app lifespan.
Delivery is best-effort with bounded retries — the database audit log stays
the authoritative record.

Single-instance mode (default): a process-local asyncio queue feeds the
dispatcher. Multi-instance mode (``SHADOW_AGENT_REDIS_URL`` set): enqueue pushes
the alert onto a shared Redis list; every replica's dispatcher competes for
items via ``BLPOP`` so an alert is consumed by exactly one replica. A Redis
``SET NX`` idempotency key based on the alert identity additionally guarantees
at-most-once webhook delivery if an identical event is ever queued twice.

Configuration (read lazily so tests/operators can change it without restart):
- ``SHADOW_AGENT_ALERT_WEBHOOK_URL``: target URL (Slack / Feishu / DingTalk /
  generic receiver). Unset => dispatching is a no-op.
- ``SHADOW_AGENT_ALERT_WEBHOOK_SECRET``: when set, every delivery carries
  ``X-ShadowAgent-Signature: sha256=<hex hmac>`` over the exact body bytes so
  receivers can verify authenticity.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
import threading
import time
from datetime import datetime, timezone
from typing import Any

import httpx

from app import shared_state
from app.config import _alert_webhook_secret, _alert_webhook_url

logger = logging.getLogger("shadow_agent.alerts")

_MAX_QUEUE_SIZE = 500
_MAX_ATTEMPTS = 3
_RETRY_DELAYS: tuple[float, ...] = (1.0, 4.0)
_TIMEOUT_SECONDS = 5.0

# Shared (multi-instance) alert transport.
ALERTS_QUEUE_KEY = "shadow_agent:alerts:queue"
ALERT_DEDUPE_KEY_PREFIX = "shadow_agent:alerts:delivered:"
ALERT_DEDUPE_TTL_SECONDS = 24 * 60 * 60
_SHARED_QUEUE_MAX = 1000
_BLPOP_TIMEOUT_SECONDS = 1

_lock = threading.Lock()
_main_loop: asyncio.AbstractEventLoop | None = None
_queue: asyncio.Queue[dict[str, Any]] | None = None


def _shared_client() -> Any:
    """Resolve the shared Redis client dynamically (memory mode -> None)."""
    return shared_state.get_shared_redis_client()


def bind_main_loop(loop: asyncio.AbstractEventLoop | None) -> None:
    """Bind (or unbind with None) the serving loop for the alert queue."""
    global _main_loop, _queue
    with _lock:
        _main_loop = loop
        _queue = asyncio.Queue(maxsize=_MAX_QUEUE_SIZE) if loop is not None else None


def webhook_configured() -> bool:
    return bool(_alert_webhook_url())


def _push_shared_alert(client: Any, event: dict[str, Any]) -> bool:
    """Push one alert onto the shared Redis list; False means fall back local."""
    try:
        payload = json.dumps(event, ensure_ascii=False, separators=(",", ":"))
        pipe = client.pipeline()
        pipe.rpush(ALERTS_QUEUE_KEY, payload)
        pipe.ltrim(ALERTS_QUEUE_KEY, -_SHARED_QUEUE_MAX, -1)
        pipe.execute()
        return True
    except Exception as exc:
        logger.warning("Shared alert queue push failed; falling back to local queue: %s", exc)
        return False


def _enqueue_local(stamped: dict[str, Any]) -> None:
    try:
        with _lock:
            loop = _main_loop
            queue = _queue

        if loop is None or queue is None or loop.is_closed():
            return  # no serving loop (unit tests / shutdown): drop quietly

        def _put() -> None:
            if queue.full():
                try:
                    queue.get_nowait()  # drop oldest for slow consumers
                except asyncio.QueueEmpty:
                    pass
            queue.put_nowait(stamped)

        loop.call_soon_threadsafe(_put)
    except Exception:  # pragma: no cover - alerting must never break requests
        logger.exception("Failed to enqueue webhook alert")


def enqueue_alert(event: dict[str, Any]) -> None:
    """Queue an alert for webhook delivery. Thread-safe, never raises."""
    if not webhook_configured():
        return

    stamped = {**event, "ts": event.get("ts") or time.time()}
    client = _shared_client()
    if client is not None and _push_shared_alert(client, stamped):
        return
    _enqueue_local(stamped)


def _alert_id(event: dict[str, Any]) -> str:
    """Stable identity for one alert event (identical across replicas)."""
    explicit = event.get("alert_id")
    if explicit:
        return str(explicit)
    fields = (
        "type",
        "request_id",
        "layer",
        "action_taken",
        "threat_type",
        "category",
        "reason",
        "ts",
    )
    payload = {field: event.get(field) for field in fields}
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:40]


def _claim_delivery(client: Any, event: dict[str, Any]) -> bool:
    """Claim the right to deliver this alert; True once across replicas.

    Memory mode has a single dispatcher so every item is deliverable. In shared
    mode a Redis ``SET NX EX`` key acts as the idempotency guard.
    """
    if client is None:
        return True
    key = f"{ALERT_DEDUPE_KEY_PREFIX}{_alert_id(event)}"
    try:
        claimed = client.set(key, "1", nx=True, ex=ALERT_DEDUPE_TTL_SECONDS)
    except Exception as exc:
        # Fail-open on delivery (availability over duplicate suppression), same
        # stance as the rate limiter's runtime Redis failure handling.
        logger.error("Alert idempotency claim failed; delivering without guard: %s", exc)
        return True
    return bool(claimed)


def _blpop_shared_alert(client: Any) -> dict[str, Any] | None:
    """Block up to one second for the next shared alert (runs in a thread)."""
    try:
        item = client.blpop(ALERTS_QUEUE_KEY, timeout=_BLPOP_TIMEOUT_SECONDS)
    except Exception as exc:
        logger.error("Shared alert queue read failed; retrying shortly: %s", exc)
        time.sleep(0.5)
        return None
    if not item:
        return None
    try:
        _key, raw = item
        if isinstance(raw, bytes):
            raw = raw.decode("utf-8")
        event = json.loads(raw)
    except Exception:
        logger.warning("Dropping malformed alert payload from shared queue", exc_info=True)
        return None
    return event if isinstance(event, dict) else None


async def alert_dispatcher_loop() -> None:
    """Consume queued alerts and deliver them (started in app lifespan)."""
    while True:
        with _lock:
            queue = _queue
        if queue is None:
            await asyncio.sleep(1.0)
            continue

        client = _shared_client()
        from_local = False
        if client is not None:
            # Shared queue: any replica may deliver; BLPOP gives exclusive
            # ownership of an item to exactly one consumer.
            event = await asyncio.to_thread(_blpop_shared_alert, client)
            if event is None:
                # Drain any alert that fell back to the local queue while Redis
                # was unavailable from enqueue's point of view.
                try:
                    event = queue.get_nowait()
                    from_local = True
                except asyncio.QueueEmpty:
                    continue
        else:
            event = await queue.get()
            from_local = True

        try:
            if _claim_delivery(client, event):
                await deliver_webhook(event)
        except Exception:
            logger.exception("Webhook dispatcher iteration failed")
        finally:
            if from_local:
                queue.task_done()


_OPTIONAL_PAYLOAD_FIELDS = (
    "budget_id",
    "budget_name",
    "dimension",
    "limit_dimension",
    "period",
    "period_key",
    "used",
    "limit",
    "usage_percent",
)


def _build_payload(event: dict[str, Any]) -> dict[str, Any]:
    timestamp = event.get("ts") or time.time()
    payload: dict[str, Any] = {
        "source": "shadow-agent",
        "event": event.get("type", "intercept"),
        "timestamp": datetime.fromtimestamp(timestamp, tz=timezone.utc).isoformat(),
        "request_id": event.get("request_id"),
        "threat_type": event.get("threat_type"),
        "category": event.get("category"),
        "categories": event.get("categories"),
        "risk_score": event.get("risk_score"),
        "layer": event.get("layer"),
        "reason": event.get("reason"),
        "recommended_action": event.get("recommended_action"),
        "action_taken": event.get("action_taken", "Blocked"),
    }
    # Budget threshold alerts carry their own fields; intercept alerts omit
    # them so the existing webhook contract stays unchanged.
    for field in _OPTIONAL_PAYLOAD_FIELDS:
        if field in event:
            payload[field] = event[field]
    return payload


def _signature_header(body: bytes, secret: str) -> str:
    digest = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


async def deliver_webhook(
    event: dict[str, Any],
    *,
    transport: httpx.AsyncBaseTransport | None = None,
) -> bool:
    """POST one alert to the configured webhook. Returns True on 2xx.

    Retries up to ``_MAX_ATTEMPTS`` with backoff on failures. ``transport``
    is injectable for tests.
    """
    url = _alert_webhook_url()
    if not url:
        return False

    payload = _build_payload(event)
    body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        "User-Agent": "ShadowAgent-Webhook/1.0",
    }
    secret = _alert_webhook_secret()
    if secret:
        headers["X-ShadowAgent-Signature"] = _signature_header(body, secret)

    for attempt in range(1, _MAX_ATTEMPTS + 1):
        try:
            async with httpx.AsyncClient(
                timeout=_TIMEOUT_SECONDS,
                transport=transport,
            ) as client:
                response = await client.post(url, content=body, headers=headers)
            if 200 <= response.status_code < 300:
                return True
            logger.warning(
                "Webhook delivery attempt %d/%d returned HTTP %d",
                attempt,
                _MAX_ATTEMPTS,
                response.status_code,
            )
        except Exception as exc:
            logger.warning(
                "Webhook delivery attempt %d/%d failed: %s",
                attempt,
                _MAX_ATTEMPTS,
                exc,
            )

        if attempt < _MAX_ATTEMPTS:
            delay = _RETRY_DELAYS[min(attempt - 1, len(_RETRY_DELAYS) - 1)]
            await asyncio.sleep(delay)

    logger.error("Webhook delivery gave up after %d attempts", _MAX_ATTEMPTS)
    return False
