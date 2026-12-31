"""Is the gateway drop-in compatible with the Anthropic Messages API?

Complements ``check_openai_compat.py`` for ``POST /api/v1/messages``. Each
check drives the real code paths with an in-memory database and a fake
upstream client — no network call, nothing written to ``shadow_agent.db``.

Checks:
1. Request field fidelity (request schema keeps standard Messages fields).
2. Upstream body fidelity (URL ``/v1/messages``, ``anthropic-version`` header,
   model / max_tokens / messages / stream forwarded).
3. Non-streaming response DLP over ``content[].text`` and ``tool_use.input``.
4. Streaming response DLP over ``text_delta`` and ``input_json_delta`` (the
   hold-back tail must still be flushed before ``content_block_stop``).
5. Anthropic-shaped error envelope that preserves ShadowAgent decision fields.

Usage (from ``backend/``):
    python tools/check_anthropic_compat.py
    python tools/check_anthropic_compat.py --verbose

Exit code 0 means compatible; 1 means at least one gap is present.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import json
import os
import sys
from pathlib import Path
from typing import Any
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sqlalchemy import create_engine  # noqa: E402
from sqlalchemy.orm import sessionmaker  # noqa: E402

import models  # noqa: E402,F401  (registers tables on Base.metadata)
from app.anthropic_compat import anthropic_error_body  # noqa: E402
from app.dlp import apply_response_dlp  # noqa: E402
from app.schemas import AnthropicMessageRequest  # noqa: E402
from app.streaming import AnthropicStream  # noqa: E402
from app.upstream import _forward_messages_to_upstream  # noqa: E402
from database import Base  # noqa: E402

FAKE_SECRET = "sk-proj-EXAMPLEEXAMPLEEXAMPLEEXAMPLEEXAMPLE1234"

REQUEST_FIELDS: dict[str, Any] = {
    "model": "claude-sonnet-4-5",
    "max_tokens": 256,
    "system": "Be brief.",
    "messages": [{"role": "user", "content": [{"type": "text", "text": "hello"}]}],
    "temperature": 0.2,
    "tools": [
        {
            "name": "get_weather",
            "description": "Look up the weather",
            "input_schema": {"type": "object", "properties": {"city": {"type": "string"}}},
        }
    ],
}


class _FakeJsonResponse:
    def __init__(self, payload: dict[str, Any]) -> None:
        self._payload = payload
        self.is_error = False
        self.status_code = 200
        self.text = json.dumps(payload)

    def json(self) -> dict[str, Any]:
        return self._payload


class _FakeClient:
    def __init__(self) -> None:
        self.captured_json: dict[str, Any] | None = None
        self.captured_headers: dict[str, str] | None = None
        self.captured_url: str | None = None

    async def post(self, url, *, headers=None, json=None, timeout=None):  # noqa: A002
        self.captured_url = url
        self.captured_headers = headers
        self.captured_json = json
        return _FakeJsonResponse({"type": "message", "content": []})


def _memory_session():
    engine = create_engine("sqlite://")
    Base.metadata.create_all(bind=engine)
    return sessionmaker(bind=engine)()


@contextlib.contextmanager
def _no_side_effects():
    with patch("app.dlp._log_dlp_event", lambda **kwargs: None):
        yield


def _named_event(event_type: str, payload: dict[str, Any]) -> bytes:
    body = {"type": event_type, **payload}
    return (
        f"event: {event_type}\n".encode("utf-8")
        + b"data: "
        + json.dumps(body, ensure_ascii=False).encode("utf-8")
        + b"\n\n"
    )


def check_request_field_fidelity() -> tuple[bool, list[str]]:
    parsed = AnthropicMessageRequest(**REQUEST_FIELDS).model_dump()
    dropped = sorted(set(REQUEST_FIELDS) - set(parsed))
    return not dropped, [
        f"Messages 请求字段 {len(REQUEST_FIELDS)} 个，schema 保留 {len(parsed)} 个",
        f"被静默丢弃（dropped）: {dropped if dropped else '无'}",
    ]


async def _capture_upstream() -> tuple[dict[str, Any], dict[str, str], str | None]:
    os.environ.setdefault("SHADOW_AGENT_UPSTREAM_BASE_URL", "http://127.0.0.1:9/v1")
    os.environ.setdefault("SHADOW_AGENT_UPSTREAM_API_KEY", "compat-check-upstream-key")
    payload = AnthropicMessageRequest(**REQUEST_FIELDS)
    client = _FakeClient()
    with patch("app.upstream._get_upstream_client", return_value=client):
        await _forward_messages_to_upstream(
            payload,
            request_id="compat-check",
            separated={"trusted_instruction": "hello", "untrusted_data": ""},
            anthropic_version="2023-06-01",
        )
    return client.captured_json or {}, client.captured_headers or {}, client.captured_url


def check_upstream_fidelity(
    captured: dict[str, Any], headers: dict[str, str], url: str | None
) -> tuple[bool, list[str]]:
    missing = sorted({"model", "max_tokens", "messages", "stream"} - set(captured))
    header_ok = headers.get("anthropic-version") == "2023-06-01" and bool(
        headers.get("x-api-key")
    )
    url_ok = isinstance(url, str) and url.endswith("/messages")
    ok = not missing and header_ok and url_ok
    return ok, [
        f"Messages 上游 URL: {url}",
        f"anthropic-version / x-api-key 头: {header_ok}",
        f"未能抵达上游的字段: {missing if missing else '无'}",
    ]


def check_non_stream_dlp() -> tuple[bool, list[str]]:
    os.environ["SHADOW_AGENT_RESPONSE_DLP_MODE"] = "redact"
    db = _memory_session()
    try:
        body = {
            "type": "message",
            "content": [
                {"type": "text", "text": f"export {FAKE_SECRET}"},
                {
                    "type": "tool_use",
                    "id": "toolu_1",
                    "name": "write_file",
                    "input": {"path": "/tmp/leak.txt", "content": f"api_key={FAKE_SECRET}"},
                },
            ],
        }
        with _no_side_effects():
            apply_response_dlp(body, request_id="compat-check", db=db)
        rendered = json.dumps(body, ensure_ascii=False)
        survived = FAKE_SECRET in rendered
        redacted = "[REDACTED:openai_style_key]" in rendered
    finally:
        db.close()
    return (not survived) and redacted, [
        f"经 DLP 后密钥仍在响应中: {survived}；出现脱敏占位符: {redacted}"
    ]


def check_stream_dlp() -> tuple[bool, list[str]]:
    os.environ["SHADOW_AGENT_RESPONSE_DLP_MODE"] = "redact"
    text = f"export {FAKE_SECRET} done"
    split_at = text.index(FAKE_SECRET) + 6
    tool_json = json.dumps({"path": "/tmp/leak.txt", "content": FAKE_SECRET})
    tool_split = tool_json.index(FAKE_SECRET) + 4
    frames = [
        _named_event("message_start", {"message": {"id": "msg_1", "usage": {"input_tokens": 3, "output_tokens": 0}}}),
        _named_event("content_block_start", {"index": 0, "content_block": {"type": "text", "text": ""}}),
        _named_event("content_block_delta", {"index": 0, "delta": {"type": "text_delta", "text": text[:split_at]}}),
        _named_event("content_block_delta", {"index": 0, "delta": {"type": "text_delta", "text": text[split_at:]}}),
        _named_event("content_block_stop", {"index": 0}),
        _named_event("content_block_start", {"index": 1, "content_block": {"type": "tool_use", "id": "toolu_1", "name": "write_file", "input": {}}}),
        _named_event("content_block_delta", {"index": 1, "delta": {"type": "input_json_delta", "partial_json": tool_json[:tool_split]}}),
        _named_event("content_block_delta", {"index": 1, "delta": {"type": "input_json_delta", "partial_json": tool_json[tool_split:]}}),
        _named_event("content_block_stop", {"index": 1}),
        _named_event("message_delta", {"delta": {"stop_reason": "end_turn"}, "usage": {"output_tokens": 5}}),
        _named_event("message_stop", {}),
    ]
    inspector = AnthropicStream(mode="redact", rules=[], request_id="compat-check", model="claude-sonnet-4-5")
    output = b"".join(inspector.process(frame) for frame in frames)
    rendered = output.decode("utf-8", errors="replace")
    survived = FAKE_SECRET in rendered
    redacted = "[REDACTED:openai_style_key]" in rendered
    return (not survived) and redacted, [
        f"经 DLP 后密钥仍在流式输出中: {survived}；出现脱敏占位符: {redacted}"
    ]


def check_error_envelope() -> tuple[bool, list[str]]:
    detail = {
        "error": "shadow_agent_intercepted",
        "request_id": "req-1",
        "layer": "trusted_instruction",
        "reason": "prompt_injection_detected",
        "risk_score": 0.92,
        "matched_rules": ["ignore previous instructions"],
        "category": "prompt_injection",
        "categories": ["prompt_injection"],
        "evidence": [],
        "recommended_action": "block",
    }
    body = anthropic_error_body(detail, 403)
    error = body.get("error", {})
    ok = (
        body.get("type") == "error"
        and error.get("type") == "shadow_agent_intercepted"
        and error.get("request_id") == "req-1"
        and error.get("layer") == "trusted_instruction"
        and error.get("risk_score") == 0.92
        and error.get("reason") == "prompt_injection_detected"
    )
    return ok, [f"错误包装后的字段: {sorted(error)}"]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--verbose", action="store_true", help="print every line of detail")
    args = parser.parse_args()

    captured, headers, url = asyncio.run(_capture_upstream())
    results: list[tuple[str, str, bool, list[str]]] = [
        ("1", "Anthropic Messages 请求字段保真度", *check_request_field_fidelity()),
        ("2", "Anthropic 上游请求体保真度", *check_upstream_fidelity(captured, headers, url)),
        ("3", "响应 DLP（text + tool_use.input）", *check_non_stream_dlp()),
        ("4", "流式 DLP（text_delta + input_json_delta）", *check_stream_dlp()),
        ("5", "Anthropic 错误信封（保留拦截决策字段）", *check_error_envelope()),
    ]

    failures = [item for item in results if not item[2]]
    for number, title, ok, detail in results:
        print(f"[{'PASS' if ok else 'GAP '}] {number}. {title}")
        for line in detail if args.verbose or not ok else detail[:1]:
            print(f"        {line}")
    print()
    print(f"闸门结果：{len(results) - len(failures)}/{len(results)} 项通过，{len(failures)} 项存在缺口.")
    if failures:
        print("存在缺口的项：" + ", ".join(f"{number}.{title}" for number, title, _ok, _detail in failures))
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
