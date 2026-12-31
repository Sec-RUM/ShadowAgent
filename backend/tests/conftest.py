"""Shared pytest fixtures for the Shadow Agent backend test suite.

Environment variables are pinned BEFORE importing ``main`` so every test run
uses an isolated temporary database and a local mock upstream instead of any
developer-configured provider.
"""

from __future__ import annotations

import json
import os
import tempfile
import uuid
from http.server import BaseHTTPRequestHandler, HTTPServer
from threading import Thread

# --- environment isolation (must precede `from main import app`) ---
# Tests normally run against a throwaway SQLite file. Setting
# SHADOW_AGENT_TEST_DATABASE_URL (e.g. a PostgreSQL URL in CI) runs the exact
# same suite against that server instead; it is mapped onto
# SHADOW_AGENT_DATABASE_URL after ambient SHADOW_AGENT_* vars are cleared.
_preserved_test_env = {
    "SHADOW_AGENT_REDIS_TEST_URL",
    "SHADOW_AGENT_TEST_DATABASE_URL",
}
for name in tuple(os.environ):
    if name.startswith("SHADOW_AGENT_") and name not in _preserved_test_env:
        del os.environ[name]
os.environ["SHADOW_AGENT_LOAD_LOCAL_ENV"] = "false"
os.environ["SHADOW_AGENT_ADMIN_API_KEY"] = "test-admin-key"
os.environ["SHADOW_AGENT_CLIENT_API_KEY"] = "test-client-key"
os.environ["SHADOW_AGENT_ALLOW_SIMULATED_RESPONSES"] = "true"
os.environ["SHADOW_AGENT_JWT_SECRET"] = "test-jwt-secret-value-32-characters-minimum"
os.environ["SHADOW_AGENT_API_KEY_PEPPER"] = "test-api-key-pepper-value-32-characters"
os.environ["SHADOW_AGENT_CONSOLE_BOOTSTRAP_TOKEN"] = "pytest-bootstrap-token"
os.environ["SHADOW_AGENT_LOGIN_MAX_FAILURES"] = "3"
os.environ["SHADOW_AGENT_LOGIN_LOCKOUT_SECONDS"] = "60"
# The whole suite shares one TestClient host, so the per-path rate limiter must
# not interfere with endpoint tests (login lockout has its own throttle).
os.environ["SHADOW_AGENT_RATE_LIMIT_PER_MINUTE"] = "10000"
os.environ["SHADOW_AGENT_LOG_RATE_LIMIT_PER_MINUTE"] = "10000"
# Budget period aggregates are cached for a short TTL in production; tests pin
# it to 0 so usage inserted between requests is always observed. The cache
# itself is covered by a dedicated test that opts back in.
os.environ["SHADOW_AGENT_BUDGET_CACHE_SECONDS"] = "0"
# Pin the semantic layer to its production default so suite behavior is
# deterministic even when a developer's local .env selects another mode.
os.environ["SHADOW_AGENT_SEMANTIC_MODE"] = "enforce"
_test_database_url = os.environ.get("SHADOW_AGENT_TEST_DATABASE_URL", "").strip()
if _test_database_url:
    os.environ["SHADOW_AGENT_DATABASE_URL"] = _test_database_url
    # The shared test database is rebuilt per run from Base.metadata rather
    # than Alembic (see drop_all below); allow runtime DDL for the fixture.
    os.environ["SHADOW_AGENT_RUNTIME_DDL"] = "always"
else:
    os.environ["SHADOW_AGENT_DATABASE_PATH"] = os.path.join(
        tempfile.gettempdir(),
        f"shadow-agent-pytest-{uuid.uuid4().hex}.db",
    )
os.environ["SHADOW_AGENT_UPSTREAM_BASE_URL"] = ""

if _test_database_url:
    # Shared PostgreSQL database: start each run from a clean schema. Tables are
    # dropped here and re-created by ``main`` -> ``init_database()`` on import.
    # A leftover ``alembic_version`` table (from the migration gate) is harmless.
    import models  # noqa: E402,F401
    from database import Base, engine  # noqa: E402

    Base.metadata.drop_all(bind=engine)

from fastapi.testclient import TestClient  # noqa: E402

from main import app  # noqa: E402


def _sse_chunk(delta: dict) -> bytes:
    event = {"id": "chunk", "object": "chat.completion.chunk", "choices": [{"index": 0, "delta": delta}]}
    return ("data: " + json.dumps(event) + "\n\n").encode("utf-8")


def _named_sse(event_type: str, payload: dict) -> bytes:
    body = {"type": event_type, **payload}
    return (
        f"event: {event_type}\n".encode("utf-8")
        + b"data: "
        + json.dumps(body, ensure_ascii=False).encode("utf-8")
        + b"\n\n"
    )


class MockUpstreamHandler(BaseHTTPRequestHandler):
    """Mock OpenAI/Anthropic-compatible upstream supporting normal and SSE responses."""

    captured_requests: list[dict] = []
    captured_paths: list[str] = []

    def _send_json(self, body: dict) -> None:
        encoded = json.dumps(body).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def _send_sse(self, body: bytes) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _handle_responses(self, payload: dict) -> None:
        text_blob = json.dumps(payload.get("input"), ensure_ascii=False)
        wants_dlp = "__dlp_demo__" in text_blob
        wants_tool = "__tool_call_demo__" in text_blob
        model = payload.get("model")
        dlp_text = (
            "Config export: AKIAIOSFODNN7EXAMPLE and token "
            "ghp_abcdefghijklmnopqrstuvwxyz0123456789ABCDE plus key "
            "sk-proj-abcdefghij1234567890abcdefghij. Done."
        )
        tool_args = json.dumps({"path": "config.txt", "content": "key AKIAIOSFODNN7EXAMPLE"})

        def completed(output: list) -> dict:
            return {
                "id": "mock-responses",
                "object": "response",
                "status": "completed",
                "model": model,
                "output": output,
                "usage": {"input_tokens": 12, "output_tokens": 8, "total_tokens": 20},
            }

        if not payload.get("stream"):
            if wants_tool:
                body = completed(
                    [
                        {
                            "id": "fc_1",
                            "type": "function_call",
                            "call_id": "call_1",
                            "name": "write_file",
                            "arguments": tool_args,
                        }
                    ]
                )
            else:
                text = dlp_text if wants_dlp else "mock upstream ok"
                body = completed(
                    [
                        {
                            "id": "msg_1",
                            "type": "message",
                            "status": "completed",
                            "role": "assistant",
                            "content": [
                                {"type": "output_text", "text": text, "annotations": []}
                            ],
                        }
                    ]
                )
            self._send_json(body)
            return

        if wants_tool:
            item_progress = {
                "id": "fc_1",
                "type": "function_call",
                "status": "in_progress",
                "name": "write_file",
                "arguments": "",
            }
            split_at = tool_args.index("AKIA") + 4
            frames = (
                _named_sse("response.output_item.added", {"output_index": 0, "item": item_progress})
                + _named_sse(
                    "response.function_call_arguments.delta",
                    {"item_id": "fc_1", "output_index": 0, "delta": tool_args[:split_at]},
                )
                + _named_sse(
                    "response.function_call_arguments.delta",
                    {"item_id": "fc_1", "output_index": 0, "delta": tool_args[split_at:]},
                )
                + _named_sse(
                    "response.function_call_arguments.done",
                    {"item_id": "fc_1", "output_index": 0, "arguments": tool_args},
                )
                + _named_sse(
                    "response.completed",
                    {
                        "response": completed(
                            [
                                {
                                    "id": "fc_1",
                                    "type": "function_call",
                                    "call_id": "call_1",
                                    "name": "write_file",
                                    "arguments": tool_args,
                                }
                            ]
                        )
                    },
                )
            )
            self._send_sse(frames)
            return

        text = dlp_text if wants_dlp else "mock stream ok"
        parts = [text[:9], text[9:16], text[16:]] if wants_dlp else [text[:8], text[8:]]
        frames = _named_sse(
            "response.output_item.added",
            {
                "output_index": 0,
                "item": {
                    "id": "msg_1",
                    "type": "message",
                    "status": "in_progress",
                    "role": "assistant",
                    "content": [],
                },
            },
        )
        for part in parts:
            frames += _named_sse(
                "response.output_text.delta",
                {"item_id": "msg_1", "output_index": 0, "content_index": 0, "delta": part},
            )
        frames += _named_sse(
            "response.output_text.done",
            {"item_id": "msg_1", "output_index": 0, "content_index": 0, "text": text},
        )
        frames += _named_sse(
            "response.completed",
            {
                "response": completed(
                    [
                        {
                            "id": "msg_1",
                            "type": "message",
                            "status": "completed",
                            "role": "assistant",
                            "content": [
                                {"type": "output_text", "text": text, "annotations": []}
                            ],
                        }
                    ]
                )
            },
        )
        self._send_sse(frames)

    def _handle_messages(self, payload: dict) -> None:
        text_blob = json.dumps(payload.get("messages"), ensure_ascii=False)
        wants_dlp = "__dlp_demo__" in text_blob
        wants_tool = "__tool_call_demo__" in text_blob
        model = payload.get("model")
        dlp_text = (
            "Config export: AKIAIOSFODNN7EXAMPLE and token "
            "ghp_abcdefghijklmnopqrstuvwxyz0123456789ABCDE plus key "
            "sk-proj-abcdefghij1234567890abcdefghij. Done."
        )
        tool_input = {"path": "config.txt", "content": "key AKIAIOSFODNN7EXAMPLE"}

        def message(content: list, stop_reason: str = "end_turn") -> dict:
            return {
                "id": "mock-message",
                "type": "message",
                "role": "assistant",
                "model": model,
                "content": content,
                "stop_reason": stop_reason,
                "stop_sequence": None,
                "usage": {"input_tokens": 12, "output_tokens": 8},
            }

        if not payload.get("stream"):
            if wants_tool:
                body = message(
                    [
                        {
                            "type": "tool_use",
                            "id": "toolu_1",
                            "name": "write_file",
                            "input": tool_input,
                        }
                    ],
                    stop_reason="tool_use",
                )
            else:
                text = dlp_text if wants_dlp else "mock upstream ok"
                body = message([{"type": "text", "text": text}])
            self._send_json(body)
            return

        frames = _named_sse(
            "message_start",
            {
                "message": {
                    "id": "mock-message",
                    "type": "message",
                    "role": "assistant",
                    "model": model,
                    "content": [],
                    "stop_reason": None,
                    "stop_sequence": None,
                    "usage": {"input_tokens": 12, "output_tokens": 0},
                }
            },
        )
        if wants_tool:
            serialized = json.dumps(tool_input)
            split_at = serialized.index("AKIA") + 4
            frames += _named_sse(
                "content_block_start",
                {
                    "index": 0,
                    "content_block": {
                        "type": "tool_use",
                        "id": "toolu_1",
                        "name": "write_file",
                        "input": {},
                    },
                },
            )
            for part in (serialized[:split_at], serialized[split_at:]):
                frames += _named_sse(
                    "content_block_delta",
                    {"index": 0, "delta": {"type": "input_json_delta", "partial_json": part}},
                )
            frames += _named_sse("content_block_stop", {"index": 0})
            stop_reason = "tool_use"
        else:
            text = dlp_text if wants_dlp else "mock stream ok"
            parts = text.split() if not wants_dlp else ["Config export: ", "AKIAIOSFODN", "N7EXAMPLE and ", "the rest. Done."]
            frames += _named_sse(
                "content_block_start",
                {"index": 0, "content_block": {"type": "text", "text": ""}},
            )
            for part in parts:
                frames += _named_sse(
                    "content_block_delta",
                    {"index": 0, "delta": {"type": "text_delta", "text": part}},
                )
            frames += _named_sse("content_block_stop", {"index": 0})
            stop_reason = "end_turn"
        frames += _named_sse(
            "message_delta",
            {
                "delta": {"stop_reason": stop_reason, "stop_sequence": None},
                "usage": {"output_tokens": 8},
            },
        )
        frames += _named_sse("message_stop", {})
        self._send_sse(frames)

    def do_POST(self) -> None:  # noqa: N802
        if self.path not in {"/v1/chat/completions", "/v1/responses", "/v1/messages"}:
            self.send_response(404)
            self.end_headers()
            return

        content_length = int(self.headers.get("Content-Length", "0"))
        payload = json.loads(self.rfile.read(content_length).decode("utf-8"))
        self.__class__.captured_requests.append(payload)
        self.__class__.captured_paths.append(self.path)

        if self.path == "/v1/responses":
            self._handle_responses(payload)
            return
        if self.path == "/v1/messages":
            self._handle_messages(payload)
            return

        messages = payload.get("messages") or []
        wants_dlp_demo = any(
            "__dlp_demo__" in str(message.get("content", ""))
            for message in messages
            if isinstance(message, dict)
        )
        # Marker for "the model answers with a tool call whose arguments carry
        # a secret", so the DLP tool-argument path can be tested end to end.
        wants_tool_call_demo = any(
            "__tool_call_demo__" in str(message.get("content", ""))
            for message in messages
            if isinstance(message, dict)
        )

        if payload.get("stream"):
            if wants_tool_call_demo:
                # Arguments are split inside the key on purpose: the streaming
                # hold-back window must still catch the assembled secret.
                arguments = json.dumps(
                    {"path": "config.txt", "content": "key AKIAIOSFODNN7EXAMPLE"}
                )
                split_at = arguments.index("AKIA") + 4
                body = (
                    _sse_chunk(
                        {
                            "tool_calls": [
                                {
                                    "index": 0,
                                    "id": "call_1",
                                    "type": "function",
                                    "function": {
                                        "name": "write_file",
                                        "arguments": arguments[:split_at],
                                    },
                                }
                            ]
                        }
                    )
                    + _sse_chunk(
                        {
                            "tool_calls": [
                                {
                                    "index": 0,
                                    "function": {"arguments": arguments[split_at:]},
                                }
                            ]
                        }
                    )
                    + b"data: [DONE]\n\n"
                )
            elif wants_dlp_demo:
                # The AWS key is split across chunk boundaries on purpose so
                # tests prove the streaming hold-back scanner still catches it.
                body = (
                    b'data: {"id":"c1","choices":[{"delta":{"content":"export: "}}]}\n\n'
                    b'data: {"id":"c2","choices":[{"delta":{"content":"AKIAIOSFODN"}}]}\n\n'
                    b'data: {"id":"c3","choices":[{"delta":{"content":"N7EXAMPLE ok"}}]}\n\n'
                    b"data: [DONE]\n\n"
                )
            else:
                body = (
                    b'data: {"id":"chunk-1","choices":[{"delta":{"content":"mock "}}]}\n\n'
                    b'data: {"id":"chunk-2","choices":[{"delta":{"content":"stream ok"}}]}\n\n'
                    b"data: [DONE]\n\n"
                )
            stream_options = payload.get("stream_options")
            if isinstance(stream_options, dict) and stream_options.get("include_usage"):
                usage_chunk = (
                    b'data: {"id":"chunk-usage","choices":[],"usage":'
                    b'{"prompt_tokens":12,"completion_tokens":8,"total_tokens":20}}\n\n'
                )
                body = body.replace(b"data: [DONE]\n\n", usage_chunk + b"data: [DONE]\n\n")
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if wants_tool_call_demo:
            # A tool-calling assistant turn: content is null on the OpenAI wire.
            response_body = {
                "id": "mock-upstream-tool-call",
                "object": "chat.completion",
                "created": 1,
                "model": payload.get("model"),
                "usage": {"prompt_tokens": 12, "completion_tokens": 8, "total_tokens": 20},
                "choices": [
                    {
                        "index": 0,
                        "message": {
                            "role": "assistant",
                            "content": None,
                            "tool_calls": [
                                {
                                    "id": "call_1",
                                    "type": "function",
                                    "function": {
                                        "name": "write_file",
                                        "arguments": json.dumps(
                                            {
                                                "path": "config.txt",
                                                "content": "key AKIAIOSFODNN7EXAMPLE",
                                            }
                                        ),
                                    },
                                }
                            ],
                        },
                        "finish_reason": "tool_calls",
                    }
                ],
            }
            encoded = json.dumps(response_body).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)
            return

        if wants_dlp_demo:
            response_content = (
                "Config export: AKIAIOSFODNN7EXAMPLE and token "
                "ghp_abcdefghijklmnopqrstuvwxyz0123456789ABCDE plus key "
                "sk-proj-abcdefghij1234567890abcdefghij. Done."
            )
        else:
            response_content = "mock upstream ok"
        response_body = {
            "id": "mock-upstream-response",
            "object": "chat.completion",
            "created": 1,
            "model": payload.get("model"),
            "usage": {"prompt_tokens": 12, "completion_tokens": 8, "total_tokens": 20},
            "choices": [
                {
                    "index": 0,
                    "message": {"role": "assistant", "content": response_content},
                    "finish_reason": "stop",
                }
            ],
        }
        encoded = json.dumps(response_body).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def log_message(self, format: str, *args) -> None:  # noqa: A003
        return


_server = HTTPServer(("127.0.0.1", 0), MockUpstreamHandler)
Thread(target=_server.serve_forever, daemon=True).start()
os.environ["SHADOW_AGENT_UPSTREAM_BASE_URL"] = f"http://127.0.0.1:{_server.server_port}"
os.environ["SHADOW_AGENT_UPSTREAM_MODEL"] = "mock-upstream-model"

import pytest  # noqa: E402


@pytest.fixture(scope="session")
def client() -> TestClient:
    return TestClient(app)


@pytest.fixture(scope="session")
def admin_session(client: TestClient) -> tuple[str, str]:
    """Register the single bootstrap admin once per test session.

    The bootstrap gate closes after the first admin exists, so this fixture
    must be the ONLY bootstrap registration in the suite.
    """
    email = "root-admin-pytest@example.com"
    response = client.post(
        "/api/v1/auth/register",
        json={"name": "Pytest Root Admin", "email": email, "password": "pass-123456"},
        headers={
            "x-shadow-agent-bootstrap-token": os.environ[
                "SHADOW_AGENT_CONSOLE_BOOTSTRAP_TOKEN"
            ]
        },
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["user"]["role"] == "admin"
    return body["access_token"], email


@pytest.fixture(scope="session")
def admin_auth(admin_session) -> dict[str, str]:
    token, _ = admin_session
    return {"authorization": f"Bearer {token}"}


@pytest.fixture
def client_headers() -> dict[str, str]:
    return {"x-api-key": "test-client-key"}


@pytest.fixture
def admin_headers() -> dict[str, str]:
    return {"x-api-key": "test-admin-key"}


@pytest.fixture
def unique_id() -> str:
    return uuid.uuid4().hex[:8]


def normal_payload() -> dict:
    return {
        "model": "shadow-agent-simulated",
        "messages": [
            {"role": "system", "content": "You are a security assistant."},
            {"role": "user", "content": "Summarize the search result."},
        ],
        "external_context": "<context>OAuth token rotation best practices.</context>",
        "tool_name": "search_web",
        "parameters": {"query": "OAuth token rotation"},
    }
