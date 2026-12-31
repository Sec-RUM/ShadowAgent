"""Token usage accounting and cost reporting (``GET /api/v1/usage/summary``).

The shared pytest database accumulates usage rows across the whole session, so
endpoint tests compare totals before/after instead of assuming an empty table.
"""

from __future__ import annotations

import json
from datetime import timedelta

import pytest
from conftest import normal_payload
from fastapi.testclient import TestClient

from app.metrics import metrics_snapshot, record_usage_metrics
from app.retention import run_retention_cleanup
from app.usage import (
    estimate_cost_usd,
    model_pricing,
    normalize_usage,
    record_usage,
)
from app.utils import utc_now
from database import SessionLocal
from models import UsageRecord

_CHAT = "/api/v1/chat/completions"
_RESPONSES = "/api/v1/responses"
_MESSAGES = "/api/v1/messages"


@pytest.fixture(autouse=True)
def reset_pricing_and_allowlist(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv("SHADOW_AGENT_MODEL_PRICING", raising=False)
    monkeypatch.delenv("SHADOW_AGENT_METRICS_MODEL_ALLOWLIST", raising=False)
    yield


def _summary(client: TestClient, headers: dict[str, str], **params) -> dict:
    response = client.get("/api/v1/usage/summary", headers=headers, params=params)
    assert response.status_code == 200, response.text
    return response.json()


def _totals(client: TestClient, headers: dict[str, str]) -> dict:
    return _summary(client, headers)["totals"]


def _delta(before: dict, after: dict) -> dict[str, int]:
    return {
        key: after[key] - before[key]
        for key in ("requests", "prompt_tokens", "completion_tokens", "total_tokens")
    }


# --- unit: usage normalisation and pricing ----------------------------------


def test_normalize_usage_maps_each_protocol() -> None:
    assert normalize_usage(
        "chat", {"prompt_tokens": 12, "completion_tokens": 8, "total_tokens": 20}
    ) == (12, 8, 20)
    assert normalize_usage(
        "responses", {"input_tokens": 12, "output_tokens": 8, "total_tokens": 20}
    ) == (12, 8, 20)
    assert normalize_usage("messages", {"input_tokens": 12, "output_tokens": 8}) == (
        12,
        8,
        20,
    )
    assert normalize_usage("chat", {}) is None
    assert normalize_usage("chat", None) is None
    assert normalize_usage("chat", {"prompt_tokens": -3, "completion_tokens": True}) is None


def test_estimate_cost_requires_configured_price(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SHADOW_AGENT_MODEL_PRICING", raising=False)
    assert model_pricing() == {}
    assert estimate_cost_usd("gpt-4o", 1000, 500) is None

    monkeypatch.setenv(
        "SHADOW_AGENT_MODEL_PRICING",
        json.dumps(
            {"gpt-4o": {"input_per_million": 2.5, "output_per_million": 10.0}}
        ),
    )
    assert estimate_cost_usd("gpt-4o", 1_000_000, 1_000_000) == 12.5
    assert estimate_cost_usd("other-model", 1_000_000, 1_000_000) is None


def test_invalid_pricing_config_is_ignored(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setenv("SHADOW_AGENT_MODEL_PRICING", "{not json")
    assert model_pricing() == {}
    assert estimate_cost_usd("gpt-4o", 10, 10) is None

    monkeypatch.setenv("SHADOW_AGENT_MODEL_PRICING", '{"m": {"input_per_million": "NaN"}}')
    assert model_pricing() == {}


def test_record_usage_never_raises_on_missing_identity() -> None:
    record_usage(None, {"prompt_tokens": 5, "completion_tokens": 5})  # must be a no-op


# --- endpoint wiring: buffered and streamed ---------------------------------


def test_non_stream_chat_records_usage_and_estimates_cost(
    client: TestClient,
    client_headers: dict[str, str],
    admin_headers: dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(
        "SHADOW_AGENT_MODEL_PRICING",
        json.dumps(
            {"mock-upstream-model": {"input_per_million": 1.0, "output_per_million": 2.0}}
        ),
    )
    before = _totals(client, admin_headers)
    before_model = next(
        (item for item in _summary(client, admin_headers)["by_model"] if item["model"] == "mock-upstream-model"),
        {"estimated_cost_usd": None},
    )
    response = client.post(_CHAT, headers=client_headers, json=normal_payload())
    assert response.status_code == 200, response.text
    after = _totals(client, admin_headers)

    assert _delta(before, after) == {
        "requests": 1,
        "prompt_tokens": 12,
        "completion_tokens": 8,
        "total_tokens": 20,
    }
    model_item = next(
        item for item in _summary(client, admin_headers)["by_model"] if item["model"] == "mock-upstream-model"
    )
    expected_cost = 12 / 1_000_000 * 1.0 + 8 / 1_000_000 * 2.0
    gained = (model_item["estimated_cost_usd"] or 0.0) - (before_model["estimated_cost_usd"] or 0.0)
    assert round(gained, 8) == round(expected_cost, 8)


def test_unpriced_rows_report_null_cost_not_zero(
    client: TestClient, admin_headers: dict[str, str]
) -> None:
    db = SessionLocal()
    try:
        db.add(
            UsageRecord(
                org_id=None,
                request_id="pricing-less",
                endpoint="chat",
                model="never-priced-model",
                prompt_tokens=5,
                completion_tokens=5,
                total_tokens=10,
                estimated_cost=None,
            )
        )
        db.commit()
    finally:
        db.close()

    item = next(
        row for row in _summary(client, admin_headers)["by_model"] if row["model"] == "never-priced-model"
    )
    assert item["estimated_cost_usd"] is None
    assert item["unpriced_requests"] == 1
    assert item["total_tokens"] == 10


def test_responses_and_messages_non_stream_record_usage(
    client: TestClient,
    client_headers: dict[str, str],
    admin_headers: dict[str, str],
) -> None:
    before = _totals(client, admin_headers)
    responses = client.post(
        _RESPONSES,
        headers=client_headers,
        json={"model": "shadow-agent-simulated", "input": "hello"},
    )
    assert responses.status_code == 200, responses.text
    after_responses = _totals(client, admin_headers)
    assert _delta(before, after_responses) == {
        "requests": 1,
        "prompt_tokens": 12,
        "completion_tokens": 8,
        "total_tokens": 20,
    }

    message = client.post(
        _MESSAGES,
        headers=client_headers,
        json={
            "model": "shadow-agent-simulated",
            "max_tokens": 64,
            "messages": [{"role": "user", "content": "hello"}],
        },
    )
    assert message.status_code == 200, message.text
    after_messages = _totals(client, admin_headers)
    assert _delta(after_responses, after_messages) == {
        "requests": 1,
        "prompt_tokens": 12,
        "completion_tokens": 8,
        "total_tokens": 20,
    }


def test_streaming_usage_recorded_for_all_three_protocols(
    client: TestClient,
    client_headers: dict[str, str],
    admin_headers: dict[str, str],
) -> None:
    before = _totals(client, admin_headers)
    chat = client.post(
        _CHAT,
        headers=client_headers,
        json={
            "model": "shadow-agent-simulated",
            "messages": [{"role": "user", "content": "hello"}],
            "stream": True,
            "stream_options": {"include_usage": True},
        },
    )
    assert chat.status_code == 200
    after_chat = _totals(client, admin_headers)
    assert _delta(before, after_chat) == {
        "requests": 1,
        "prompt_tokens": 12,
        "completion_tokens": 8,
        "total_tokens": 20,
    }

    responses = client.post(
        _RESPONSES,
        headers=client_headers,
        json={"model": "shadow-agent-simulated", "input": "hello", "stream": True},
    )
    assert responses.status_code == 200
    after_responses = _totals(client, admin_headers)
    assert _delta(after_chat, after_responses)["total_tokens"] == 20

    messages = client.post(
        _MESSAGES,
        headers=client_headers,
        json={
            "model": "shadow-agent-simulated",
            "max_tokens": 64,
            "messages": [{"role": "user", "content": "hello"}],
            "stream": True,
        },
    )
    assert messages.status_code == 200
    after_messages = _totals(client, admin_headers)
    assert _delta(after_responses, after_messages)["total_tokens"] == 20


# --- access control, tenant isolation, retention -----------------------------


def test_usage_summary_requires_admin(
    client: TestClient, client_headers: dict[str, str]
) -> None:
    response = client.get("/api/v1/usage/summary", headers=client_headers)
    assert response.status_code == 403


def test_usage_summary_rejects_inverted_window(
    client: TestClient, admin_headers: dict[str, str]
) -> None:
    response = client.get(
        "/api/v1/usage/summary",
        headers=admin_headers,
        params={"since": "2026-02-01T00:00:00Z", "until": "2026-01-01T00:00:00Z"},
    )
    assert response.status_code == 422


def test_usage_is_tenant_scoped_for_org_principals(
    client: TestClient,
    admin_headers: dict[str, str],
    admin_auth: dict[str, str],
) -> None:
    me = client.get("/api/v1/auth/me", headers=admin_auth)
    assert me.status_code == 200, me.text
    org_id = me.json()["org_id"]
    assert org_id is not None

    db = SessionLocal()
    try:
        db.add_all(
            [
                UsageRecord(
                    org_id=org_id,
                    request_id="tenant-a",
                    api_key_id=4242,
                    key_prefix="sak_client_deadbeef",
                    endpoint="chat",
                    model="tenant-a-model",
                    prompt_tokens=111,
                    completion_tokens=222,
                    total_tokens=333,
                ),
                UsageRecord(
                    org_id=999_999_999,
                    request_id="tenant-b",
                    endpoint="chat",
                    model="tenant-b-model",
                    prompt_tokens=111,
                    completion_tokens=222,
                    total_tokens=333,
                ),
            ]
        )
        db.commit()
    finally:
        db.close()

    org_models = {row["model"] for row in _summary(client, admin_auth)["by_model"]}
    assert "tenant-a-model" in org_models
    assert "tenant-b-model" not in org_models

    platform_models = {row["model"] for row in _summary(client, admin_headers)["by_model"]}
    assert {"tenant-a-model", "tenant-b-model"} <= platform_models

    by_key = _summary(client, admin_auth)["by_key"]
    assert any(
        row["api_key_id"] == 4242 and row["key_prefix"] == "sak_client_deadbeef"
        for row in by_key
    )


def test_retention_purges_expired_usage_rows(monkeypatch: pytest.MonkeyPatch) -> None:
    db = SessionLocal()
    try:
        db.add(
            UsageRecord(
                org_id=None,
                request_id="retention-old",
                endpoint="chat",
                model="retention-old-model",
                prompt_tokens=1,
                completion_tokens=1,
                total_tokens=2,
                created_at=utc_now() - timedelta(days=400),
            )
        )
        db.commit()
    finally:
        db.close()

    monkeypatch.setenv("SHADOW_AGENT_USAGE_RETENTION_DAYS", "30")
    monkeypatch.setenv("SHADOW_AGENT_RETENTION_CLEANUP_INTERVAL_SECONDS", "3600")
    purged = run_retention_cleanup()
    assert purged.get("usage_records", 0) >= 1

    db = SessionLocal()
    try:
        remaining = (
            db.query(UsageRecord)
            .filter(UsageRecord.model == "retention-old-model")
            .count()
        )
        assert remaining == 0
    finally:
        db.close()


# --- metrics -----------------------------------------------------------------


def test_metrics_expose_usage_series_and_allowlist_folding(
    client: TestClient,
    admin_headers: dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    record_usage_metrics(
        endpoint="chat",
        model="allowed-metrics-model",
        prompt_tokens=7,
        completion_tokens=3,
        estimated_cost=0.5,
    )
    text = client.get("/metrics", headers=admin_headers).text
    assert 'shadow_agent_usage_requests_total{endpoint="chat",model="allowed-metrics-model"}' in text
    assert 'shadow_agent_usage_tokens_total{model="allowed-metrics-model",kind="prompt"}' in text
    assert 'shadow_agent_usage_cost_usd_total{model="allowed-metrics-model"}' in text

    # With an allowlist set, unlisted model names collapse into "other".
    monkeypatch.setenv("SHADOW_AGENT_METRICS_MODEL_ALLOWLIST", "allowed-metrics-model")
    before = metrics_snapshot()["usage"]["tokens"].get("other|prompt", 0)
    record_usage_metrics(
        endpoint="chat",
        model="unlisted-model-xyz",
        prompt_tokens=4,
        completion_tokens=1,
        estimated_cost=None,
    )
    assert metrics_snapshot()["usage"]["tokens"].get("other|prompt", 0) == before + 4
