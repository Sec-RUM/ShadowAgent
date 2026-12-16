"""Console read models: exact windows, tenant visibility and stable pagination."""

from datetime import datetime, timedelta

import pytest

from app import monitoring
from app.utils import utc_now
from database import SessionLocal
from models import ApprovalRequest, InterceptLog, Organization

LOGS = "/api/v1/logs"
SUMMARY = f"{LOGS}/summary"
APPROVALS = "/api/v1/approvals"
NOW = datetime(2024, 2, 29, 12, 30, 2, 123456)


@pytest.fixture
def events(monkeypatch, admin_auth, unique_id):
    monkeypatch.setattr(monitoring, "utc_now", lambda: NOW)
    with SessionLocal() as db:
        org = db.query(Organization).filter_by(is_default=True).one().id
        start = NOW - timedelta(hours=24)

        def add(time, action="Blocked", threat="A", tenant=org):
            db.add(InterceptLog(
                timestamp=time, request_id=unique_id, org_id=tenant, action_taken=action,
                threat_type=threat, original_prompt="private sample", details="[]",
            ))

        add(start - timedelta(microseconds=1))
        add(start)
        add(start + timedelta(hours=1), "Monitored", "B")
        add(NOW - timedelta(microseconds=1), "Redacted", "C", None)
        add(NOW - timedelta(microseconds=1), "Review", "C")
        add(NOW - timedelta(microseconds=1), "Blocked", "D", org + 10_000)
        add(NOW)
        db.commit()
        try:
            yield unique_id
        finally:
            db.query(InterceptLog).filter_by(request_id=unique_id).delete()
            db.commit()


def test_summary_matches_scoped_events_and_adjacent_buckets(client, admin_auth, admin_headers, events):
    response = client.get(SUMMARY, headers=admin_auth)
    assert response.status_code == 200, response.text
    data = response.json()
    assert "private sample" not in response.text and events not in response.text
    assert data["totals"] == {"total": 4, "blocked": 1, "monitored": 1, "redacted": 1, "other": 1}
    assert data["threats"] == [
        {"threat_type": "C", "count": 2},
        {"threat_type": "A", "count": 1},
        {"threat_type": "B", "count": 1},
    ]
    assert client.get(SUMMARY, headers=admin_headers).json()["totals"]["total"] == 5
    buckets = data["buckets"]
    assert len(buckets) == 24
    assert buckets[0]["blocked"] == buckets[1]["monitored"] == 1
    assert all(b["total"] == 0 for b in buckets[2:-1])
    assert buckets[-1]["redacted"] == buckets[-1]["other"] == 1
    assert all(a["end"] == b["start"] for a, b in zip(buckets, buckets[1:]))
    for bucket in [buckets[0], buckets[1], buckets[2], buckets[-1]]:
        params = {"since": bucket["start"], "until": bucket["end"]}
        rows = client.get(LOGS, headers=admin_auth, params=params).json()["items"]
        assert len(rows) == bucket["total"]
        assert all(row["details"] == {} for row in rows)


@pytest.mark.parametrize(("window", "size", "expected"), [("1h", 30, 2), ("7d", 28, 5)])
def test_summary_windows(client, admin_auth, events, window, size, expected):
    summary = client.get(SUMMARY, params={"window": window}, headers=admin_auth).json()
    assert len(summary["buckets"]) == size
    assert sum(bucket["total"] for bucket in summary["buckets"]) == expected


def test_log_filters_offsets_and_scope(client, admin_auth, events):
    params = {
        "request_id": events, "action": "Monitored", "threat_type": "B",
        "since": "2024-02-28T21:30:02+08:00", "until": "2024-02-28T21:30:03+08:00",
    }
    result = client.get(LOGS, headers=admin_auth, params=params).json()
    assert len(result["items"]) == 1 and result["next_cursor"] is None
    assert result["items"][0]["request_id"] == events
    for field, value in [("request_id", "missing"), ("action", "Blocked"), ("threat_type", "C")]:
        result = client.get(LOGS, headers=admin_auth, params={**params, field: value}).json()
        assert result["items"] == []
    other = client.get(LOGS, headers=admin_auth, params={"request_id": events, "threat_type": "D"})
    assert other.json()["items"] == []


def test_cursor_survives_ties_and_concurrent_insert(client, admin_auth, events):
    params = {"request_id": events, "limit": 2}
    first = client.get(LOGS, headers=admin_auth, params=params).json()
    assert len(first["items"]) == 2
    with SessionLocal() as db:
        db.add(InterceptLog(timestamp=NOW, request_id=events, action_taken="Blocked",
                            threat_type="New", original_prompt="", details="{}"))
        db.commit()
    items = first["items"]
    cursor = first["next_cursor"]
    while cursor:
        more = client.get(LOGS, headers=admin_auth, params={**params, "cursor": cursor}).json()
        items.extend(more["items"])
        cursor = more["next_cursor"]
        assert len(items) <= 6
    assert len({row["id"] for row in items}) == 6
    assert [row["threat_type"] for row in items] == ["A", "C", "C", "B", "A", "A"]


@pytest.mark.parametrize("params", [
    {"cursor": "nonsense"}, {"cursor": "2024-01-01|99999999999999999999999"},
    {"since": "2020-02-02", "until": "2020-02-01"}, {"until": "0001-01-01T00:00:00+02:00"},
])
def test_bad_filters_do_not_cause_server_errors(client, admin_headers, params):
    assert client.get(LOGS, headers=admin_headers, params=params).status_code == 422


def test_summary_requires_admin_and_known_window(client, client_headers, admin_headers):
    assert client.get(SUMMARY).status_code == 401
    assert client.get(SUMMARY, headers=client_headers).status_code == 403
    assert client.get(SUMMARY, headers=admin_headers, params={"window": "5y"}).status_code == 422


def test_summary_is_not_limited_to_the_first_page(client, admin_headers, unique_id, monkeypatch):
    monkeypatch.setattr(monitoring, "utc_now", lambda: NOW)
    with SessionLocal() as db:
        db.add_all([
            InterceptLog(timestamp=NOW - timedelta(seconds=1), request_id=unique_id,
                         action_taken="Blocked", threat_type="A", original_prompt="", details="{}")
            for _ in range(105)
        ])
        db.commit()
        try:
            summary = client.get(SUMMARY, headers=admin_headers).json()
            assert summary["totals"]["blocked"] == 105
            assert summary["buckets"][-1]["total"] == 105
        finally:
            db.query(InterceptLog).filter_by(request_id=unique_id).delete()
            db.commit()


def test_approval_queue_separates_expired_grants_from_reviews(client, admin_headers, unique_id):
    now = utc_now()
    old = now - timedelta(hours=1)
    with SessionLocal() as db:
        for suffix, created, binding in [
            ("review", old, None), ("expired", old, "private-binding"), ("current", now, "private-binding")
        ]:
            db.add(ApprovalRequest(request_id=unique_id + suffix, created_at=created, tool_name=unique_id,
                                   execution_binding=binding, threat_type="example", original_prompt="sample"))
        db.commit()
        try:
            page = client.get(APPROVALS, params={"limit": 1, "actionable_only": True}, headers=admin_headers)
            assert "private-binding" not in page.text
            assert page.json()["total"] >= 2
            assert len(page.json()["items"]) == 1 and page.json()["next_cursor"]
            data = client.get(APPROVALS, params={"actionable_only": True}, headers=admin_headers).json()
            visible = {item["request_id"]: item for item in data["items"] if item["tool_name"] == unique_id}
            assert set(visible) == {unique_id + "review", unique_id + "current"}
            assert visible[unique_id + "review"]["expires_at"] is None
            assert visible[unique_id + "current"]["kind"] == "tool_execution"
            assert visible[unique_id + "current"]["expires_at"]
            assert visible[unique_id + "current"]["consumed_at"] is None
            unfiltered = client.get(APPROVALS, headers=admin_headers).json()
            assert any(item["request_id"] == unique_id + "expired" for item in unfiltered["items"])
        finally:
            db.query(ApprovalRequest).filter_by(tool_name=unique_id).delete()
            db.commit()
