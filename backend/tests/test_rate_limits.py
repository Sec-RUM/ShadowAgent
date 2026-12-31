"""Data-plane rate limiting: per-key budgets, org quotas, proxy trust.

Control-plane routes keep the historical IP+path limiter (pinned here via an
unknown ``/api/`` probe path so no route needs to be touched). Model routes are
limited after authentication, by the credential that actually spends upstream
budget: each managed key gets its own bucket, and an optional organization
budget caps the aggregate of all keys in the same tenant.
"""

from __future__ import annotations

import os
import uuid

import pytest
from fastapi.testclient import TestClient

from app.config import (
    _key_rate_limit_per_minute,
    _org_rate_limit_per_minute,
    _trust_proxy_headers,
)
from app.metrics import metrics_snapshot

_ORG_PATHS = ("SHADOW_AGENT_KEY_RATE_LIMIT_PER_MINUTE", "SHADOW_AGENT_ORG_RATE_LIMIT_PER_MINUTE")


@pytest.fixture(autouse=True)
def clean_rate_limit_env(monkeypatch: pytest.MonkeyPatch):
    """Tests opt into limits explicitly; the suite default stays unlimited."""
    for name in _ORG_PATHS:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.delenv("SHADOW_AGENT_TRUST_PROXY_HEADERS", raising=False)
    yield


def _create_key(client: TestClient, admin_headers: dict[str, str], name: str) -> tuple[int, str]:
    response = client.post(
        "/api/v1/api-keys",
        headers=admin_headers,
        json={"name": name, "role": "client"},
    )
    assert response.status_code == 200, response.text
    body = response.json()
    return int(body["item"]["id"]), str(body["api_key"])


def _analyze(client: TestClient, api_key: str) -> int:
    response = client.post(
        "/api/v1/analyze",
        headers={"x-api-key": api_key},
        json={"prompt": "Summarize the quarterly report."},
    )
    return response.status_code


# --- configuration parsing ---------------------------------------------------


def test_defaults_fall_back_to_the_historical_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SHADOW_AGENT_KEY_RATE_LIMIT_PER_MINUTE", raising=False)
    monkeypatch.delenv("SHADOW_AGENT_ORG_RATE_LIMIT_PER_MINUTE", raising=False)
    monkeypatch.setenv("SHADOW_AGENT_RATE_LIMIT_PER_MINUTE", "77")
    assert _key_rate_limit_per_minute() == 77
    assert _org_rate_limit_per_minute() == 0
    assert _trust_proxy_headers() is False


def test_dedicated_key_limit_overrides_the_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SHADOW_AGENT_RATE_LIMIT_PER_MINUTE", "77")
    monkeypatch.setenv("SHADOW_AGENT_KEY_RATE_LIMIT_PER_MINUTE", "9")
    monkeypatch.setenv("SHADOW_AGENT_ORG_RATE_LIMIT_PER_MINUTE", "40")
    monkeypatch.setenv("SHADOW_AGENT_TRUST_PROXY_HEADERS", "true")
    assert _key_rate_limit_per_minute() == 9
    assert _org_rate_limit_per_minute() == 40
    assert _trust_proxy_headers() is True


# --- per-key budgets ---------------------------------------------------------


def test_keys_have_independent_budgets(
    client: TestClient,
    admin_auth: dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
    unique_id: str,
) -> None:
    monkeypatch.setenv("SHADOW_AGENT_KEY_RATE_LIMIT_PER_MINUTE", "2")
    _, key_a = _create_key(client, admin_auth, f"rl-a-{unique_id}")
    _, key_b = _create_key(client, admin_auth, f"rl-b-{unique_id}")

    before = metrics_snapshot()["rate_limited"].get("key", 0)
    assert _analyze(client, key_a) == 200
    assert _analyze(client, key_a) == 200
    rejected = client.post(
        "/api/v1/analyze",
        headers={"x-api-key": key_a},
        json={"prompt": "Summarize the quarterly report."},
    )
    assert rejected.status_code == 429, rejected.text
    body = rejected.json()
    assert body["error"] == "rate_limited"
    assert body["dimension"] == "key"
    assert body["retry_after_seconds"] >= 1
    assert int(rejected.headers["Retry-After"]) >= 1
    assert metrics_snapshot()["rate_limited"].get("key", 0) == before + 1

    # The other key's bucket is untouched by key A's rejection.
    assert _analyze(client, key_b) == 200


def test_organization_quota_caps_aggregate_across_keys(
    client: TestClient,
    admin_auth: dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
    unique_id: str,
) -> None:
    monkeypatch.setenv("SHADOW_AGENT_KEY_RATE_LIMIT_PER_MINUTE", "100")
    monkeypatch.setenv("SHADOW_AGENT_ORG_RATE_LIMIT_PER_MINUTE", "2")
    _, key_a = _create_key(client, admin_auth, f"rl-org-a-{unique_id}")
    _, key_b = _create_key(client, admin_auth, f"rl-org-b-{unique_id}")

    assert _analyze(client, key_a) == 200
    assert _analyze(client, key_b) == 200
    rejected = client.post(
        "/api/v1/analyze",
        headers={"x-api-key": key_a},
        json={"prompt": "Summarize the quarterly report."},
    )
    assert rejected.status_code == 429, rejected.text
    assert rejected.json()["dimension"] == "org"


def test_org_tier_disabled_by_default_still_separates_keys(
    client: TestClient,
    admin_auth: dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
    unique_id: str,
) -> None:
    monkeypatch.setenv("SHADOW_AGENT_KEY_RATE_LIMIT_PER_MINUTE", "1")
    _, key_a = _create_key(client, admin_auth, f"rl-only-a-{unique_id}")
    _, key_b = _create_key(client, admin_auth, f"rl-only-b-{unique_id}")
    assert _analyze(client, key_a) == 200
    assert _analyze(client, key_b) == 200


def test_data_plane_is_not_limited_by_the_ip_middleware(
    client: TestClient,
    admin_auth: dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
    unique_id: str,
) -> None:
    """The old IP bucket must not double-limit model traffic behind a proxy."""
    _, api_key = _create_key(client, admin_auth, f"rl-ip-{unique_id}")
    monkeypatch.setenv("SHADOW_AGENT_RATE_LIMIT_PER_MINUTE", "1")
    monkeypatch.setenv("SHADOW_AGENT_KEY_RATE_LIMIT_PER_MINUTE", "1000")
    assert _analyze(client, api_key) == 200
    assert _analyze(client, api_key) == 200


# --- control-plane IP limiter + proxy trust ----------------------------------


def test_control_plane_stays_per_ip_and_ignores_forwarded_for_by_default(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SHADOW_AGENT_RATE_LIMIT_PER_MINUTE", "1")
    path = f"/api/v1/__rl_probe_{uuid.uuid4().hex[:8]}"
    first = client.get(path, headers={"x-forwarded-for": "203.0.113.7"})
    assert first.status_code == 404
    # A different spoofable header must NOT open a fresh bucket while trust is off.
    second = client.get(path, headers={"x-forwarded-for": "198.51.100.9"})
    assert second.status_code == 429
    assert second.json()["dimension"] == "ip"
    assert second.headers.get("Retry-After")


def test_trust_proxy_headers_uses_the_rightmost_forwarded_address(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SHADOW_AGENT_RATE_LIMIT_PER_MINUTE", "1")
    monkeypatch.setenv("SHADOW_AGENT_TRUST_PROXY_HEADERS", "true")
    path = f"/api/v1/__rl_proxy_{uuid.uuid4().hex[:8]}"

    assert client.get(path, headers={"x-forwarded-for": "203.0.113.7"}).status_code == 404
    # Different client behind the same trusted proxy -> its own bucket.
    assert client.get(path, headers={"x-forwarded-for": "198.51.100.9"}).status_code == 404
    # Right-most entry wins: a client-supplied left-most value cannot rotate it.
    assert client.get(
        path, headers={"x-forwarded-for": "192.0.2.1, 203.0.113.7"}
    ).status_code == 429


# --- Redis-backed path (skipped without a live Redis) ------------------------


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


def test_redis_backed_key_limit_enforced(
    client: TestClient,
    admin_auth: dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
    unique_id: str,
) -> None:
    redis_client = _redis_client_for_tests()
    if redis_client is None:
        pytest.skip("Redis server not available for shared-state tests")

    from security_controls import RedisRateLimiter

    key_id, api_key = _create_key(client, admin_auth, f"rl-redis-{unique_id}")
    redis_key = f"shadow_agent:rate:key:managed_api_key:managed-api-key:{key_id}"
    monkeypatch.setenv("SHADOW_AGENT_KEY_RATE_LIMIT_PER_MINUTE", "2")
    monkeypatch.setattr(
        "app.rate_limits.rate_limiter", RedisRateLimiter(redis_client)
    )
    try:
        assert _analyze(client, api_key) == 200
        assert _analyze(client, api_key) == 200
        rejected = client.post(
            "/api/v1/analyze",
            headers={"x-api-key": api_key},
            json={"prompt": "Summarize the quarterly report."},
        )
        assert rejected.status_code == 429
        assert rejected.json()["dimension"] == "key"
    finally:
        redis_client.delete(redis_key)
