"""Multi-instance (HA) behavior that requires a live Redis server.

Skipped automatically unless ``SHADOW_AGENT_REDIS_TEST_URL`` (default
``redis://127.0.0.1:6379/15``) is reachable and the ``redis`` package is
installed. CI runs this file in the ``backend-tests-redis`` job next to
``tests/test_shared_state.py``.

Covers the cross-replica paths that single-process tests cannot:
- SSE event bus fan-out between two independent ``EventBus`` instances;
- shared webhook alert queue with at-most-once idempotency for duplicate events;
- fail-open behavior when the shared client errors.
"""

from __future__ import annotations

import asyncio
import os
import uuid

import pytest

from app import alerts, shared_state
from app.events import EventBus


def _redis_client_for_tests():
    try:
        import redis
    except ImportError:
        return None

    url = os.getenv("SHADOW_AGENT_REDIS_TEST_URL", "redis://127.0.0.1:6379/15")
    client = redis.Redis.from_url(url, socket_timeout=2, socket_connect_timeout=2)
    try:
        client.ping()
    except Exception:
        return None
    return client


def _require_redis():
    client = _redis_client_for_tests()
    if client is None:
        pytest.skip("Redis server not available for multi-instance tests")
    return client


# --- SSE event bus across replicas -------------------------------------------


def test_event_bus_relays_events_across_instances_via_redis() -> None:
    client = _require_redis()
    channel = f"shadow_agent:test:events:{uuid.uuid4().hex}"
    bus_a = EventBus(instance_id=f"a-{uuid.uuid4().hex[:8]}", channel=channel)
    bus_b = EventBus(instance_id=f"b-{uuid.uuid4().hex[:8]}", channel=channel)

    async def scenario() -> None:
        loop = asyncio.get_running_loop()
        bus_a.bind_main_loop(loop)
        bus_b.bind_main_loop(loop)
        assert bus_a.start_bridge(client) is True
        assert bus_b.start_bridge(client) is True
        try:
            queue_a = bus_a.subscribe()
            queue_b = bus_b.subscribe()
            for queue in (queue_a, queue_b):
                while not queue.empty():
                    queue.get_nowait()

            bus_a.publish({"type": "intercept", "request_id": "cross-instance-1"})

            received = None
            for _ in range(50):
                try:
                    received = await asyncio.wait_for(queue_b.get(), timeout=0.1)
                    break
                except asyncio.TimeoutError:
                    continue
            assert received is not None, "event published on replica A never reached replica B"
            assert received["request_id"] == "cross-instance-1"
            assert received["type"] == "intercept"

            # Give any late echo time to arrive, then assert exactly one copy on
            # each replica: local dispatch happens once and the Redis echo for
            # the originating instance is suppressed.
            await asyncio.sleep(0.25)
            local = [e for e in bus_a.history() if e.get("request_id") == "cross-instance-1"]
            remote = [e for e in bus_b.history() if e.get("request_id") == "cross-instance-1"]
            assert len(local) == 1
            assert len(remote) == 1

            local_queued = []
            while not queue_a.empty():
                local_queued.append(queue_a.get_nowait())
            assert len(
                [e for e in local_queued if e.get("request_id") == "cross-instance-1"]
            ) == 1
            remote_queued = []
            while not queue_b.empty():
                remote_queued.append(queue_b.get_nowait())
            assert len(
                [e for e in remote_queued if e.get("request_id") == "cross-instance-1"]
            ) == 0
        finally:
            bus_a.stop_bridge()
            bus_b.stop_bridge()

    asyncio.run(scenario())


# --- Shared alert queue + at-most-once delivery -------------------------------


def test_shared_alert_queue_delivers_duplicate_event_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client = _require_redis()
    monkeypatch.setenv("SHADOW_AGENT_ALERT_WEBHOOK_URL", "https://hooks.example.com/alert-test")
    monkeypatch.setattr(shared_state, "get_shared_redis_client", lambda: client)

    request_id = f"dup-alert-{uuid.uuid4().hex}"
    event = {
        "type": "intercept",
        "request_id": request_id,
        "layer": "trusted_instruction",
        "threat_type": "Prompt Injection",
        "category": "prompt_injection",
        "risk_score": 0.92,
        "reason": "instruction override detected",
        "recommended_action": "block",
        "action_taken": "Blocked",
        "ts": 1700000000.0,
    }
    dedupe_key = f"{alerts.ALERT_DEDUPE_KEY_PREFIX}{alerts._alert_id(event)}"
    client.delete(alerts.ALERTS_QUEUE_KEY, dedupe_key)

    delivered: list[dict] = []

    async def fake_deliver(payload: dict) -> bool:
        delivered.append(payload)
        return True

    monkeypatch.setattr(alerts, "deliver_webhook", fake_deliver)

    async def scenario() -> None:
        alerts.bind_main_loop(asyncio.get_running_loop())
        try:
            task = asyncio.create_task(alerts.alert_dispatcher_loop())
            # Two replicas observing the same event both push it: the queue has
            # two copies, but the idempotency key allows only one delivery.
            alerts.enqueue_alert(dict(event))
            alerts.enqueue_alert(dict(event))
            for _ in range(200):
                if delivered:
                    break
                await asyncio.sleep(0.01)
            await asyncio.sleep(0.3)
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
        finally:
            alerts.bind_main_loop(None)

    try:
        asyncio.run(scenario())
    finally:
        client.delete(alerts.ALERTS_QUEUE_KEY, dedupe_key)

    assert len(delivered) == 1
    assert delivered[0]["request_id"] == request_id


def test_shared_alert_push_failure_reports_false_for_local_fallback() -> None:
    class _BrokenPipe:
        def rpush(self, *_args, **_kwargs):
            raise ConnectionError("redis down")

        def ltrim(self, *_args, **_kwargs):
            raise ConnectionError("redis down")

        def execute(self):
            raise ConnectionError("redis down")

    class _BrokenClient:
        def pipeline(self):
            return _BrokenPipe()

    assert alerts._push_shared_alert(_BrokenClient(), {"type": "intercept"}) is False
