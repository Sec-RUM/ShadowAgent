"""Exercise the installed Python package against the disposable HTTP fixture."""

import asyncio
import json
from uuid import uuid4

from shadowagent import ApprovalUnavailableError, AsyncShadowAgentClient, ShadowAgentClient

from release_smoke import ACCOUNT, BACKEND, MODEL, request, require

API = f"{BACKEND}/api/v1"
MESSAGES = [{"role": "user", "content": "What is the service status?"}]


async def verify_async(key: str) -> None:
    async with AsyncShadowAgentClient(BACKEND, key) as client:
        async with client.stream_chat(MESSAGES, model=MODEL) as stream:
            lines = [line async for line in stream.aiter_lines() if line.startswith("data:")]
        require(lines[-1] == "data: [DONE]", "Async stream was incomplete")
        require(any("Status: ready" in line for line in lines), "Async stream lost content")


def verify() -> None:
    session = json.loads(request(f"{API}/auth/login", ACCOUNT))
    admin = {"Authorization": f"Bearer {session['access_token']}"}
    issued = request(f"{API}/api-keys", {"name": f"sdk-smoke-{uuid4().hex[:8]}", "role": "client"}, headers=admin)
    key = json.loads(issued)["api_key"]
    with ShadowAgentClient(BACKEND, key) as client:
        require(MODEL in client.models(), "Fixture model unavailable")
        reply = client.chat(MESSAGES, model=MODEL)
        require(reply["choices"][0]["message"]["content"] == "Status: ready", "JSON chat failed")
        with client.stream_chat(MESSAGES, model=MODEL) as stream:
            require(any("Status: ready" in line for line in stream.iter_lines()), "Sync stream lost content")

        params = {"chapter": 4}
        pending = client.authorize_tool("read_summary", params)
        require(not pending and bool(pending.approval_id), "Expected a pending SDK authorization")
        queue = json.loads(request(f"{API}/approvals?status=pending", headers=admin))
        row = next(item for item in queue["items"] if item["request_id"] == pending.approval_id)
        request(f"{API}/approvals/{row['id']}/review", {"status": "approved"}, headers=admin)
        grant = client.authorize_tool("read_summary", params, approval_id=pending.approval_id)
        require(grant.authorized is True, "No grant after review")
        try:
            client.authorize_tool("read_summary", params, approval_id=pending.approval_id)
        except ApprovalUnavailableError:
            pass
        else:
            raise RuntimeError("SDK accepted an already consumed approval")
    asyncio.run(verify_async(key))
    print("PASS installed Python SDK: sync/async streams and one-time authorization")


if __name__ == "__main__":
    verify()
