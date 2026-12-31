"""Tests for the liveness/readiness split (``/health`` vs ``/ready``)."""

from __future__ import annotations

from fastapi.testclient import TestClient


def test_ready_reports_database_schema_and_shared_state(client: TestClient) -> None:
    response = client.get("/ready")
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["status"] == "ready"
    assert body["service"] == "shadow-agent-gateway"
    checks = body["checks"]
    assert checks["database"]["ok"] is True
    assert checks["database"]["backend"] in {"sqlite", "postgresql"}
    assert checks["schema"]["ok"] is True
    assert checks["schema"]["state"] in {"current", "unmanaged"}
    assert checks["shared_state"] == {
        "ok": True,
        "backend": "memory",
        "configured": False,
    }


def test_health_is_liveness_only_and_does_not_depend_on_database(
    client: TestClient,
    monkeypatch,
) -> None:
    from app import readiness

    monkeypatch.setattr(
        readiness,
        "_database_check",
        lambda: {"ok": False, "backend": "sqlite", "error": "OperationalError"},
    )
    health = client.get("/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"
    assert "shared_state" in health.json()

    ready = client.get("/ready")
    assert ready.status_code == 503
    assert ready.json()["status"] == "not_ready"
    assert ready.json()["checks"]["database"]["ok"] is False


def test_ready_503_when_schema_is_behind_head(client: TestClient, monkeypatch) -> None:
    from app import readiness

    monkeypatch.setattr(
        readiness,
        "database_schema_state",
        lambda: {
            "ok": False,
            "state": "behind",
            "revision": "old-revision",
            "head": "head-revision",
        },
    )

    response = client.get("/ready")
    assert response.status_code == 503
    body = response.json()
    assert body["status"] == "not_ready"
    assert body["checks"]["schema"] == {
        "ok": False,
        "state": "behind",
        "revision": "old-revision",
        "head": "head-revision",
    }


def test_ready_accepts_unmanaged_schema_without_alembic_stamp(
    client: TestClient,
    monkeypatch,
) -> None:
    from app import readiness

    monkeypatch.setattr(
        readiness,
        "database_schema_state",
        lambda: {
            "ok": True,
            "state": "unmanaged",
            "revision": None,
            "head": "head-revision",
        },
    )

    response = client.get("/ready")
    assert response.status_code == 200
    assert response.json()["checks"]["schema"]["state"] == "unmanaged"


def test_ready_503_when_configured_redis_is_unreachable(
    client: TestClient,
    monkeypatch,
) -> None:
    from app import shared_state

    monkeypatch.setenv("SHADOW_AGENT_REDIS_URL", "redis://127.0.0.1:6399/0")
    monkeypatch.setattr(shared_state, "ping_shared_redis", lambda timeout=1.0: False)

    response = client.get("/ready")
    assert response.status_code == 503
    body = response.json()
    assert body["status"] == "not_ready"
    assert body["checks"]["shared_state"] == {
        "ok": False,
        "backend": "memory",
        "configured": True,
    }
