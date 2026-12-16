"""An Agent checks authorization before dispatching a read-only fixture."""

from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta

import pytest

from app.routers import tool_execution


@pytest.fixture
def execution_setup(client, admin_auth, unique_id):
    name = f"read_summary_{unique_id}"
    tool = client.post(
        "/api/v1/tool-policies",
        headers=admin_auth,
        json={"tool_name": name, "allowed": True, "requires_admin_approval": True},
    )
    assert tool.status_code == 200, tool.text
    credentials = []
    for label in ("first", "second"):
        key = client.post(
            "/api/v1/api-keys",
            headers=admin_auth,
            json={"name": f"execution-{label}-{unique_id}", "role": "client"},
        )
        assert key.status_code == 200, key.text
        credentials.append({"Authorization": f"Bearer {key.json()['api_key']}"})
    return {"tool_name": name, "parameters": {"chapter": 2, "edition": "draft"}}, credentials, tool.json()["item"]["id"]


URL = "/api/v1/tools/authorize"


def approve(client, admin_auth, approval_id):
    approvals = client.get("/api/v1/approvals?status=pending", headers=admin_auth).json()["items"]
    row = next(item for item in approvals if item["request_id"] == approval_id)
    assert row["original_prompt"] == '{"chapter":2,"edition":"draft"}'
    endpoint = f"/api/v1/approvals/{row['id']}/review"
    first = client.post(endpoint, headers=admin_auth, json={"status": "approved"})
    assert first.status_code == 200, first.text
    second = client.post(endpoint, headers=admin_auth, json={"status": "rejected"})
    assert second.status_code == 409


def test_execution_approval_is_bound_to_key_and_exact_arguments(client, admin_auth, execution_setup):
    payload, (agent, other_agent), _ = execution_setup
    pending = client.post(URL, headers=agent, json=payload)
    assert pending.status_code == 202, pending.text
    assert pending.json()["authorized"] is False
    body = {**payload, "approval_id": pending.json()["approval_id"]}
    assert client.post(URL, headers=agent, json=body).status_code == 409
    approve(client, admin_auth, body["approval_id"])
    assert client.post(URL, headers=other_agent, json=body).status_code == 409
    changed = {**body, "parameters": {"chapter": 3, "edition": "draft"}}
    assert client.post(URL, headers=agent, json=changed).status_code == 409

    calls = []
    reordered = {**body, "parameters": {"edition": "draft", "chapter": 2}}
    with ThreadPoolExecutor(max_workers=2) as workers:
        results = list(workers.map(lambda _: client.post(URL, headers=agent, json=reordered), range(2)))
    for result in results:
        if result.status_code == 200 and result.json() == {"authorized": True}:
            calls.append(reordered["parameters"]["chapter"])
    assert sorted(result.status_code for result in results) == [200, 409]
    assert calls == [2]


def test_expired_approval_and_plain_client_key_are_refused(
    client, admin_auth, client_headers, execution_setup, monkeypatch
):
    payload, (agent, _), _ = execution_setup
    assert client.post(URL, headers=client_headers, json=payload).status_code == 403
    pending = client.post(URL, headers=agent, json=payload)
    assert pending.status_code == 202, pending.text
    approval_id = pending.json()["approval_id"]
    approve(client, admin_auth, approval_id)
    monkeypatch.setattr(tool_execution, "APPROVAL_TTL", timedelta(0))
    assert client.post(URL, headers=agent, json={**payload, "approval_id": approval_id}).status_code == 409


def test_approval_cannot_override_a_new_denial(client, admin_auth, execution_setup):
    payload, (agent, _), policy_id = execution_setup
    pending = client.post(URL, headers=agent, json=payload)
    assert pending.status_code == 202, pending.text
    approval_id = pending.json()["approval_id"]
    approve(client, admin_auth, approval_id)
    change = client.put(
        f"/api/v1/tool-policies/{policy_id}",
        headers=admin_auth,
        json={"tool_name": payload["tool_name"], "allowed": False},
    )
    assert change.status_code == 200, change.text
    assert client.post(URL, headers=agent, json={**payload, "approval_id": approval_id}).status_code == 403
