"""Verify a disposable ShadowAgent stack over HTTP, with a local model fixture."""

import argparse
import json
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.error import HTTPError
from urllib.request import ProxyHandler, Request, build_opener

BACKEND = "http://127.0.0.1:18000"
CONSOLE = "http://127.0.0.1:13000"
MODEL = "release-smoke-model"
BOOTSTRAP_TOKEN = "release-smoke-bootstrap"
ACCOUNT = {"email": "release-smoke@example.test", "password": "Release-smoke-account-74"}
OPENER = build_opener(ProxyHandler({}))


def tool_call(name: str) -> dict:
    return {
        "id": "call_release_smoke",
        "type": "function",
        "function": {"name": name, "arguments": "{}"},
    }


class FixtureUpstream(BaseHTTPRequestHandler):
    """Serve only the deterministic responses used by this local check."""

    def send_body(self, content_type: str, body: bytes) -> None:
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        if self.path == "/health":
            self.send_body("text/plain", b"ok")
        else:
            self.send_error(404)

    def do_POST(self) -> None:
        if self.path != "/v1/chat/completions":
            self.send_error(404)
            return
        payload = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        messages = payload["messages"]
        metadata = {"id": "release-smoke", "created": 0, "model": MODEL}
        if payload.get("stream"):
            chunk = {
                **metadata,
                "object": "chat.completion.chunk",
                "choices": [{"index": 0, "delta": {"content": "Status: ready"}, "finish_reason": "stop"}],
            }
            self.send_body("text/event-stream", f"data: {json.dumps(chunk)}\r\n\r\ndata: [DONE]\r\n\r\n".encode())
            return

        message = {"role": "assistant", "content": "Status: ready"}
        finish = "stop"
        if messages[-1]["role"] == "tool":
            message["content"] = f"Status: {messages[-1]['content']}"
        elif payload.get("tools"):
            message.update(content=None, tool_calls=[tool_call("read_status")])
            finish = "tool_calls"
        response = {
            **metadata,
            "object": "chat.completion",
            "choices": [{"index": 0, "message": message, "finish_reason": finish}],
        }
        self.send_body("application/json", json.dumps(response).encode())


def request(url: str, payload: dict | None = None, *, headers: dict | None = None, status: int = 200) -> bytes:
    data = json.dumps(payload).encode() if payload is not None else None
    request_headers = {"Content-Type": "application/json", **(headers or {})}
    try:
        with OPENER.open(Request(url, data=data, headers=request_headers), timeout=10) as response:
            code, body = response.status, response.read()
    except HTTPError as response:
        with response:
            code, body = response.code, response.read()
    require(code == status, f"{url} returned HTTP {code}, expected {status}")
    return body


def require(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(message)


def ready_console() -> None:
    deadline = time.monotonic() + 30
    while True:
        try:
            html = request(CONSOLE)
            require(b"<!doctype html>" in html[:200].lower(), "Console did not return HTML")
            return
        # Docker can publish the port before Next.js accepts HTTP requests.
        except (OSError, RuntimeError):
            if time.monotonic() >= deadline:
                raise
            time.sleep(1)


def verify() -> None:
    ready_console()
    request(f"{BACKEND}/health")
    api = f"{BACKEND}/api/v1"
    preflight = Request(
        f"{api}/auth/login",
        method="OPTIONS",
        headers={
            "Origin": CONSOLE,
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "content-type",
        },
    )
    with OPENER.open(preflight, timeout=10) as response:
        require(response.headers.get("Access-Control-Allow-Origin") == CONSOLE, "Console origin was not allowed")

    request(
        f"{api}/auth/register",
        {"name": "Release Smoke", **ACCOUNT},
        headers={"X-Shadow-Agent-Bootstrap-Token": BOOTSTRAP_TOKEN},
    )
    session = json.loads(request(f"{api}/auth/login", ACCOUNT))
    admin = {"Authorization": f"Bearer {session['access_token']}"}
    key = json.loads(request(f"{api}/api-keys", {"name": "release-smoke", "role": "client"}, headers=admin))
    client = {"Authorization": f"Bearer {key['api_key']}"}
    models = json.loads(request(f"{api}/models", headers=client))
    require(any(item["id"] == MODEL for item in models["data"]), "Expected the fixture model")
    print("PASS console, health, admin login and managed key", flush=True)

    chat = f"{api}/chat/completions"
    messages = [{"role": "user", "content": "What is the service status?"}]
    base = {"model": MODEL, "messages": messages}
    stream = request(chat, {**base, "stream": True}, headers=client)
    require(b"Status: ready" in stream and b"data: [DONE]" in stream, "Expected a complete SSE stream")

    request(f"{api}/tool-policies", {"tool_name": "read_status", "allowed": True}, headers=admin)
    definition = {"type": "function", "function": {"name": "read_status", "parameters": {"type": "object"}}}
    first = json.loads(request(chat, {**base, "tools": [definition]}, headers=client))
    assistant = first["choices"][0]["message"]
    require(assistant["tool_calls"][0]["function"]["name"] == "read_status", "Expected the read-only tool")
    result = {"role": "tool", "tool_call_id": assistant["tool_calls"][0]["id"], "content": "operational"}
    follow_up = json.loads(request(chat, {**base, "messages": [*messages, assistant, result]}, headers=client))
    require(follow_up["choices"][0]["message"]["content"] == "Status: operational", "Tool result was not relayed")
    print("PASS streaming and multi-turn tool conversation", flush=True)

    request(
        f"{api}/tool-policies",
        {"tool_name": "read_summary", "allowed": True, "requires_admin_approval": True},
        headers=admin,
    )
    review_turn = {"role": "assistant", "content": None, "tool_calls": [tool_call("read_summary")]}
    stopped = json.loads(request(chat, {**base, "messages": [*messages, review_turn]}, headers=client, status=403))
    request_id = stopped["detail"]["request_id"]
    pending = json.loads(request(f"{api}/approvals?status=pending", headers=admin))
    approval = next((item for item in pending["items"] if item["request_id"] == request_id), None)
    require(approval is not None, "No pending approval for the gated request")
    review = json.loads(request(f"{api}/approvals/{approval['id']}/review", {"status": "rejected"}, headers=admin))
    require(review["item"]["status"] == "rejected", "Review status did not persist")
    logs = json.loads(request(f"{api}/logs", headers=admin))
    require(any(item["request_id"] == request_id for item in logs["items"]), "No matching audit trail")
    print("PASS approval policy, review and request-linked audit trail", flush=True)

    authorize = f"{api}/tools/authorize"
    operation = {"tool_name": "read_summary", "parameters": {"chapter": 2}}
    approval = json.loads(request(authorize, operation, headers=client, status=202))
    operation["approval_id"] = approval["approval_id"]
    request(authorize, operation, headers=client, status=409)
    pending = json.loads(request(f"{api}/approvals?status=pending", headers=admin))
    row = next(item for item in pending["items"] if item["request_id"] == approval["approval_id"])
    request(f"{api}/approvals/{row['id']}/review", {"status": "approved"}, headers=admin)
    require(json.loads(request(authorize, operation, headers=client))["authorized"], "Expected an execution grant")
    request(authorize, operation, headers=client, status=409)
    print("PASS one-time execution authorization", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--serve-upstream", action="store_true")
    parser.add_argument("--host", default="127.0.0.1", help="Bind address for the upstream fixture")
    args = parser.parse_args()
    if args.serve_upstream:
        with ThreadingHTTPServer((args.host, 18080), FixtureUpstream) as server:
            server.serve_forever()
    else:
        verify()
