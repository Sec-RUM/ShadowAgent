"""Editor metadata, pagination and safe imports against an isolated organization."""

import pytest


@pytest.fixture
def workspace(client, admin_auth, admin_session, admin_headers, unique_id):
    created = client.post(
        "/api/v1/orgs", headers=admin_headers,
        json={"slug": f"edit-{unique_id}", "name": "Editor workspace"},
    )
    assert created.status_code == 200, created.text
    org_id = created.json()["item"]["id"]
    membership = client.post(
        f"/api/v1/orgs/{org_id}/members", headers=admin_headers,
        json={"email": admin_session[1], "role": "owner"},
    )
    assert membership.status_code == 200, membership.text
    switched = client.post(
        "/api/v1/auth/switch-org", headers=admin_auth, json={"org_id": org_id}
    )
    assert switched.status_code == 200, switched.text
    return org_id, {"Authorization": "Bearer " + switched.json()["access_token"]}


def rule(name, pattern="test marker"):
    return {"name": name, "rule_type": "keyword", "pattern": pattern, "enabled": False}


@pytest.mark.parametrize(("kind", "payload"), [
    ("policies", {"name": "test-note", "blacklist_keyword": "readme-marker", "enabled": False}),
    ("tool-policies", {"tool_name": "get_demo_summary", "allowed": False}),
    ("rules", rule("workspace rule")),
])
def test_editor_can_distinguish_owned_and_shared_rows(
    client, admin_headers, workspace, unique_id, kind, payload
):
    org_id, headers = workspace
    endpoint = "/api/v1/" + kind
    created = client.post(endpoint, headers=headers, json=payload)
    assert created.status_code == 200, created.text
    row = created.json()["item"]
    assert row["org_id"] == org_id and row["can_manage"] is True
    shared_id = None
    if kind == "rules":
        shared = client.post(endpoint, headers=admin_headers, json=rule("shared-" + unique_id))
        shared_id = shared.json()["item"]["id"]
    try:
        items = client.get(endpoint, headers=headers).json()["items"]
        assert row in items
        shared_row = next(item for item in items if item["org_id"] is None)
        assert shared_row["can_manage"] is False
        other = client.get(endpoint, headers=admin_headers).json()["items"]
        assert all(item["can_manage"] for item in other)
        assert client.delete(f"{endpoint}/{shared_row['id']}", headers=headers).status_code == 403
        updated = client.put(f"{endpoint}/{row['id']}", headers=headers, json=payload)
        assert updated.json()["item"]["can_manage"] is True
        assert client.delete(f"{endpoint}/{row['id']}", headers=headers).status_code == 200
    finally:
        if shared_id:
            client.delete(f"{endpoint}/{shared_id}", headers=admin_headers)


@pytest.mark.parametrize(("kind", "payload"), [
    ("policies", {"name": "   ", "blacklist_keyword": "example"}),
    ("policies", {"name": "blank", "blacklist_keyword": "   "}),
    ("tool-policies", {"tool_name": "   "}),
    ("rules", rule("   ")),
])
def test_invalid_blank_names_and_patterns_are_rejected(client, admin_auth, kind, payload):
    response = client.post("/api/v1/" + kind, headers=admin_auth, json=payload)
    assert response.status_code in {400, 422}


def test_managed_keys_cursor_keeps_scope_and_order(client, admin_auth, workspace):
    _, headers = workspace
    endpoint = "/api/v1/api-keys"

    def issue(name, auth=headers):
        response = client.post(endpoint, headers=auth, json={"name": name})
        assert response.status_code == 200
        return response.json()["item"]["id"]

    first = issue("first")
    second = issue("second")
    issue("another org", admin_auth)
    third = issue("third")
    page = client.get(endpoint, headers=headers, params={"limit": 2}).json()
    assert page["can_manage"] and [item["id"] for item in page["items"]] == [third, second]
    assert all("key_hash" not in item and "api_key" not in item for item in page["items"])
    issue("new row")
    client.delete(f"{endpoint}/{second}", headers=headers)
    after = client.get(endpoint, headers=headers, params={"cursor": page["next_cursor"]}).json()
    assert [item["id"] for item in after["items"]] == [first]
    assert after["next_cursor"] is None
    assert client.get(endpoint + "?cursor=bad", headers=headers).status_code == 422


@pytest.mark.parametrize("invalid", [
    [rule("a"), rule(" a ")],
    [rule("ok"), rule("invalid", "  ")],
    [rule("ok"), {**rule("invalid", "["), "rule_type": "regex"}],
])
def test_replace_is_atomic(client, workspace, invalid):
    _, auth = workspace
    original = client.post("/api/v1/rules", headers=auth, json=rule("original")).json()["item"]
    before = client.get("/api/v1/rules", headers=auth).json()
    assert original in before["items"]
    response = client.post(
        "/api/v1/rules/import", headers=auth, json={"mode": "replace", "rules": invalid}
    )
    assert response.status_code in {400, 409}
    assert client.get("/api/v1/rules", headers=auth).json() == before


def test_replace_can_reuse_names_and_does_not_shadow_shared_rules(
    client, workspace, admin_headers, unique_id
):
    _, auth = workspace
    shared = rule("shared-" + unique_id)
    row = client.post("/api/v1/rules", headers=admin_headers, json=shared).json()["item"]
    try:
        for marker in ("v1", "v2"):
            result = client.post(
                "/api/v1/rules/import", headers=auth,
                json={"mode": "replace", "rules": [rule("a", marker)]},
            )
            assert result.json()["created"] == 1
        refused = client.post(
            "/api/v1/rules/import", headers=auth, json={"mode": "replace", "rules": [shared]}
        )
        assert refused.status_code == 409
        items = client.get("/api/v1/rules", headers=auth).json()["items"]
        assert [item["pattern"] for item in items if item["can_manage"]] == ["v2"]
    finally:
        client.delete(f"/api/v1/rules/{row['id']}", headers=admin_headers)


def test_merge_counts_pending_rows_and_normalized_duplicates(client, workspace, monkeypatch):
    from app.routers import rules

    monkeypatch.setattr(rules, "MAX_CUSTOM_RULES", 2)
    _, auth = workspace
    result = client.post(
        "/api/v1/rules/import", headers=auth,
        json={"rules": [rule("a"), rule(" a "), rule("b"), rule("c")]},
    )
    assert result.json() == {"created": 2, "updated": 0, "skipped": ["a", "c"]}
    edited = client.post(
        "/api/v1/rules/import", headers=auth,
        json={"rules": [rule("a", "edited"), rule("d")]},
    )
    assert edited.json() == {"created": 0, "updated": 1, "skipped": ["d"]}


def test_dry_run_bounds_match_details_but_returns_total(client, admin_auth):
    data = client.post(
        "/api/v1/rules/test", headers=admin_auth,
        json={"draft": rule("count", "a"), "sample_text": "A" * 20000},
    ).json()
    assert data["match_count"] == 20000
    assert len(data["matches"]) == 50


def test_custom_policy_names_are_unique_per_organization(client, admin_auth, workspace, unique_id):
    _, other = workspace
    endpoint = "/api/v1/policies"
    policy = {"name": "draft-" + unique_id, "blacklist_keyword": "example", "enabled": False}
    first = client.post(endpoint, headers=admin_auth, json=policy)
    second = client.post(endpoint, headers=other, json=policy)
    assert first.status_code == second.status_code == 200
    a, b = first.json()["item"], second.json()["item"]
    assert a["org_id"] != b["org_id"] and a["id"] != b["id"]
    assert client.post(endpoint, headers=other, json=policy).status_code == 409
    assert client.delete(f"{endpoint}/{a['id']}", headers=other).status_code == 404
    for row, headers in ((a, admin_auth), (b, other)):
        assert client.delete(f"{endpoint}/{row['id']}", headers=headers).status_code == 200
