"""Real-time SSE event bus with optional cross-instance fan-out.

Intercepted requests are published here by the audit trail and fanned out to
all connected SSE subscribers (``GET /api/v1/events/stream``). A bounded
history ring is kept so newly connected dashboards immediately see recent
events.

Design notes:
- Single-instance mode is in-memory (``SHADOW_AGENT_REDIS_URL`` unset): same
  behavior as before. The authoritative record is always the database; the bus
  is best-effort push.
- Multi-instance mode (``SHADOW_AGENT_REDIS_URL`` set): when the app lifespan
  starts the bus, a background thread subscribes to a Redis Pub/Sub channel
  and feeds events published by other replicas into the local dispatcher. Each
  envelope carries the originating instance id, so a replica ignores its own
  echo (it already dispatched locally).
- ``publish_event()`` is thread-safe: it may be called from request handlers
  (event-loop thread) or worker threads.
- Slow subscribers never block publishers: each queue is bounded and drops
  the oldest event when full.
"""

from __future__ import annotations

import asyncio
import json
import logging
import threading
import time
import uuid
from collections import deque
from typing import Any

from app import shared_state

logger = logging.getLogger("shadow_agent.events")

_MAX_HISTORY = 50
_MAX_QUEUE_SIZE = 200
_MAX_SUBSCRIBERS = 64
EVENTS_CHANNEL = "shadow_agent:events"
_RELAY_ERROR_LOG_INTERVAL_SECONDS = 10.0


class EventBus:
    """Fan out events locally, optionally relayed across replicas via Redis."""

    def __init__(
        self,
        *,
        instance_id: str | None = None,
        channel: str = EVENTS_CHANNEL,
    ) -> None:
        self.instance_id = instance_id or uuid.uuid4().hex
        self.channel = channel
        self._lock = threading.Lock()
        self._subscribers: set[asyncio.Queue[dict[str, Any]]] = set()
        self._history: deque[dict[str, Any]] = deque(maxlen=_MAX_HISTORY)
        self._loop: asyncio.AbstractEventLoop | None = None
        self._redis_client: Any = None
        self._bridge_thread: threading.Thread | None = None
        self._bridge_stop: threading.Event | None = None
        self._bridge_pubsub: Any = None
        self._bridge_ready = threading.Event()
        self._last_relay_error_log = 0.0

    # -- loop binding -------------------------------------------------------

    def bind_main_loop(self, loop: asyncio.AbstractEventLoop | None) -> None:
        """Record the serving event loop so worker threads can publish safely."""
        with self._lock:
            self._loop = loop

    # -- local fan-out ------------------------------------------------------

    def _dispatch(self, event: dict[str, Any]) -> None:
        """Fan out one event to every local subscriber (runs on the event loop)."""
        with self._lock:
            self._history.append(event)
            subscribers = list(self._subscribers)
        for queue in subscribers:
            if queue.full():
                try:
                    queue.get_nowait()  # drop oldest for slow consumers
                except asyncio.QueueEmpty:
                    pass
            try:
                queue.put_nowait(event)
            except asyncio.QueueFull:
                logger.warning("SSE subscriber queue full; event dropped")

    def _relay(self, event: dict[str, Any], client: Any) -> None:
        """Best-effort publish to the shared Pub/Sub channel (never raises)."""
        if client is None:
            return
        try:
            envelope = json.dumps(
                {"origin": self.instance_id, "event": event},
                ensure_ascii=False,
                separators=(",", ":"),
            )
            client.publish(self.channel, envelope)
        except Exception as exc:
            now = time.monotonic()
            if now - self._last_relay_error_log >= _RELAY_ERROR_LOG_INTERVAL_SECONDS:
                self._last_relay_error_log = now
                logger.warning("SSE event relay to Redis failed; keeping local fan-out only: %s", exc)

    def publish(self, event: dict[str, Any]) -> None:
        """Publish an event locally and (if bridged) to other replicas."""
        stamped = {**event, "ts": event.get("ts") or time.time()}
        try:
            with self._lock:
                loop = self._loop
                client = self._redis_client
                if loop is None or loop.is_closed():
                    # No serving loop bound (e.g. unit tests): keep history only.
                    self._history.append(stamped)
                    should_relay = client is not None
                else:
                    should_relay = client is not None

            if loop is not None and not loop.is_closed():
                loop.call_soon_threadsafe(self._dispatch, stamped)
            if should_relay:
                self._relay(stamped, client)
        except RuntimeError:
            # Loop closed concurrently during shutdown; swallow.
            with self._lock:
                self._history.append(stamped)
        except Exception:  # pragma: no cover - defensive: push must never break request handling
            logger.exception("Failed to publish SSE event")

    # -- subscriber management ---------------------------------------------

    def subscribe(self) -> asyncio.Queue[dict[str, Any]]:
        """Register a new SSE subscriber queue (with replay history attached)."""
        queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=_MAX_QUEUE_SIZE)
        with self._lock:
            if len(self._subscribers) >= _MAX_SUBSCRIBERS:
                raise ConnectionRefusedError("too many SSE subscribers")
            self._subscribers.add(queue)
            history = list(self._history)
        # Replay recent history so dashboards render instantly on connect.
        for event in history:
            queue.put_nowait(event)
        return queue

    def unsubscribe(self, queue: asyncio.Queue[dict[str, Any]]) -> None:
        with self._lock:
            self._subscribers.discard(queue)

    def history(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._history)

    def subscriber_count(self) -> int:
        with self._lock:
            return len(self._subscribers)

    # -- shared Redis bridge ------------------------------------------------

    def bridge_active(self) -> bool:
        with self._lock:
            thread = self._bridge_thread
        return bool(thread is not None and thread.is_alive())

    def start_bridge(self, client: Any | None = None) -> bool:
        """Start the Redis Pub/Sub subscriber when a shared client is available.

        Returns True when the bridge thread is running (or already running),
        False in single-instance memory mode / before the loop is bound.
        """
        if self.bridge_active():
            return True
        if client is None:
            client = shared_state.get_shared_redis_client()
        if client is None:
            return False
        with self._lock:
            loop = self._loop
        if loop is None or loop.is_closed():
            logger.warning("Cannot start SSE Redis bridge before the event loop is bound")
            return False

        stop = threading.Event()
        ready = threading.Event()
        thread = threading.Thread(
            target=self._bridge_loop,
            args=(client, stop, ready),
            name=f"shadow-events-{self.instance_id}",
            daemon=True,
        )
        with self._lock:
            self._redis_client = client
            self._bridge_stop = stop
            self._bridge_ready = ready
            self._bridge_thread = thread
        thread.start()
        ready.wait(timeout=3.0)
        return thread.is_alive()

    def stop_bridge(self) -> None:
        with self._lock:
            stop = self._bridge_stop
            thread = self._bridge_thread
            pubsub = self._bridge_pubsub
            self._bridge_stop = None
            self._bridge_thread = None
            self._redis_client = None
            self._bridge_pubsub = None
        if stop is not None:
            stop.set()
        if pubsub is not None:
            try:
                pubsub.close()
            except Exception:
                pass
        if (
            thread is not None
            and thread.is_alive()
            and thread is not threading.current_thread()
        ):
            thread.join(timeout=2.0)

    def _bridge_loop(
        self,
        client: Any,
        stop: threading.Event,
        ready: threading.Event,
    ) -> None:
        while not stop.is_set():
            pubsub = None
            try:
                pubsub = client.pubsub(ignore_subscribe_messages=True)
                pubsub.subscribe(self.channel)
                with self._lock:
                    self._bridge_pubsub = pubsub
                ready.set()
                for message in pubsub.listen():
                    if stop.is_set():
                        break
                    if not isinstance(message, dict):
                        continue
                    if message.get("type") != "message":
                        continue
                    self._dispatch_relayed(message.get("data"))
            except Exception as exc:
                ready.set()
                if stop.is_set():
                    break
                logger.warning("SSE Redis bridge error; reconnecting: %s", exc)
                if stop.wait(0.5):
                    break
            finally:
                with self._lock:
                    if self._bridge_pubsub is pubsub:
                        self._bridge_pubsub = None
                if pubsub is not None:
                    try:
                        pubsub.close()
                    except Exception:
                        pass
        ready.set()

    def _dispatch_relayed(self, data: Any) -> None:
        try:
            if isinstance(data, bytes):
                data = data.decode("utf-8")
            envelope = json.loads(data)
            if not isinstance(envelope, dict):
                return
            if envelope.get("origin") == self.instance_id:
                return  # already dispatched locally by publish()
            event = envelope.get("event")
            if not isinstance(event, dict):
                return
            with self._lock:
                loop = self._loop
            if loop is not None and not loop.is_closed():
                loop.call_soon_threadsafe(self._dispatch, event)
        except Exception:
            logger.warning("Dropping malformed SSE event from Redis", exc_info=True)


# --- module-level default bus (kept for the existing call sites/tests) -------

_default_bus = EventBus(instance_id=shared_state.instance_id())


def bind_main_loop(loop: asyncio.AbstractEventLoop | None) -> None:
    """Record the serving event loop so worker threads can publish safely."""
    _default_bus.bind_main_loop(loop)


def publish_event(event: dict[str, Any]) -> None:
    """Publish an event to all SSE subscribers. Thread-safe, never raises."""
    _default_bus.publish(event)


def subscribe() -> asyncio.Queue[dict[str, Any]]:
    """Register a new SSE subscriber queue (with replay history attached)."""
    return _default_bus.subscribe()


def unsubscribe(queue: asyncio.Queue[dict[str, Any]]) -> None:
    _default_bus.unsubscribe(queue)


def event_history() -> list[dict[str, Any]]:
    return _default_bus.history()


def subscriber_count() -> int:
    return _default_bus.subscriber_count()


def start_shared_bridge(client: Any | None = None) -> bool:
    """Start cross-instance fan-out on the default bus (no-op without Redis)."""
    return _default_bus.start_bridge(client)


def stop_shared_bridge() -> None:
    _default_bus.stop_bridge()


def shared_bridge_active() -> bool:
    return _default_bus.bridge_active()


def event_bus_backend() -> str:
    """Report whether SSE fan-out is bridged across replicas."""
    return "redis" if shared_bridge_active() else "memory"
