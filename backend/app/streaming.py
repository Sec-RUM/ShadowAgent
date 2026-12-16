"""SSE framing and response inspection for streamed chat completions."""

from __future__ import annotations

import json
from collections.abc import AsyncIterable, AsyncIterator
from typing import Any

from app.dlp import StreamingDlpScanner
from models import CustomRule


async def sse_frames(chunks: AsyncIterable[bytes]) -> AsyncIterator[bytes]:
    """Read whole events without decoding partial UTF-8 or waiting for EOF.

    A CR at a network boundary terminates the line immediately. If an LF
    follows in the next chunk, it belongs to that same terminator.
    """
    pending = bytearray()
    trailing_cr = False
    async for chunk in chunks:
        if not chunk:
            continue
        if trailing_cr and chunk.startswith(b"\n"):
            chunk = chunk[1:]
        trailing_cr = chunk.endswith(b"\r")
        start = max(0, len(pending) - 1)
        pending.extend(chunk.replace(b"\r\n", b"\n").replace(b"\r", b"\n"))
        offset = 0
        while (end := pending.find(b"\n\n", start)) >= 0:
            if end > offset:
                yield bytes(pending[offset:end])
            offset = start = end + 2
        if offset:
            del pending[:offset]
    if pending:
        yield bytes(pending).rstrip(b"\n")


def _event(payload: dict[str, Any]) -> bytes:
    return b"data: " + json.dumps(payload, ensure_ascii=False).encode("utf-8") + b"\n\n"


async def simulated_events(completion: dict[str, Any]) -> AsyncIterator[bytes]:
    """Use the normal completion text, with independent role/content/stop frames."""
    header = {**completion, "object": "chat.completion.chunk"}
    content = completion["choices"][0]["message"]["content"]
    for delta, reason in (({"role": "assistant"}, None), ({"content": content}, None), ({}, "stop")):
        yield _event({**header, "choices": [{"index": 0, "delta": delta, "finish_reason": reason}]})
    yield b"data: [DONE]\n\n"


def _index(item: dict[str, Any], position: int) -> int:
    index = item.get("index")
    return index if isinstance(index, int) else position


class CompletionStream:
    """Keep separate hold-back windows for each choice and tool call."""

    def __init__(
        self,
        *,
        mode: str,
        rules: list[CustomRule],
        request_id: str,
        model: str,
        org_id: int | None,
    ) -> None:
        self.mode = mode
        self.rules = rules
        self.request_id = request_id
        self.model = model
        self.org_id = org_id
        self.finished = False
        self._scanners: dict[tuple[int, int | None], StreamingDlpScanner] = {}
        self._metadata: dict[str, Any] = {}

    def _scanner(self, choice: int, call: int | None = None) -> StreamingDlpScanner:
        key = (choice, call)
        if key not in self._scanners:
            scope = "content" if call is None else f"tool_calls[{call}].function.arguments"
            self._scanners[key] = StreamingDlpScanner(
                mode=self.mode,
                rules=self.rules,
                request_id=self.request_id,
                org_id=self.org_id,
                details={
                    "mode": "proxy-stream",
                    "model": self.model,
                    "stream_scope": scope,
                    "choice_index": choice,
                },
            )
        return self._scanners[key]

    def _scan(
        self, choice: int, delta: dict[str, Any]
    ) -> StreamingDlpScanner | None:
        content = delta.get("content")
        if isinstance(content, str) and content:
            scanner = self._scanner(choice)
            delta["content"] = scanner.feed(content)
            if scanner.blocked:
                return scanner

        calls = delta.get("tool_calls")
        if isinstance(calls, list):
            for position, call in enumerate(calls):
                if not isinstance(call, dict):
                    continue
                function = call.get("function")
                if not isinstance(function, dict):
                    continue
                arguments = function.get("arguments")
                if isinstance(arguments, str) and arguments:
                    scanner = self._scanner(choice, _index(call, position))
                    function["arguments"] = scanner.feed(arguments)
                    if scanner.blocked:
                        return scanner
        return None

    def _flush(self, index: int, delta: dict[str, Any]) -> None:
        """Attach a choice's withheld text before its finish_reason reaches the client."""
        for (choice, call), scanner in self._scanners.items():
            if choice != index or not (tail := scanner.finish()):
                continue
            if call is None:
                delta["content"] = (delta.get("content") or "") + tail
                continue
            calls = delta.get("tool_calls")
            if not isinstance(calls, list):
                calls = delta["tool_calls"] = []
            for pos, item in enumerate(calls):
                if isinstance(item, dict) and _index(item, pos) == call:
                    function = item.get("function")
                    if isinstance(function, dict):
                        function["arguments"] = (function.get("arguments") or "") + tail
                        break
            else:
                calls.append({"index": call, "function": {"arguments": tail}})

    def _finish(self) -> bytes:
        # Some providers omit finish_reason. Each JSON payload and [DONE]
        # must be a distinct SSE event for standards-based clients.
        choices = []
        for index in sorted({choice for choice, _ in self._scanners}):
            delta: dict[str, Any] = {}
            self._flush(index, delta)
            if delta:
                choices.append({"index": index, "delta": delta, "finish_reason": None})
        tail = _event({**self._metadata, "choices": choices}) if choices else b""
        self.finished = True
        return tail + b"data: [DONE]\n\n"

    def process(self, frame: bytes) -> bytes:
        """Preserve comments, event IDs, usage reports and provider extensions."""
        lines = frame.split(b"\n")
        data = b"\n".join(line[5:].lstrip(b" ") for line in lines if line.startswith(b"data:"))
        if not data:
            return frame + b"\n\n"
        fields = b"".join(line + b"\n" for line in lines if not line.startswith(b"data:"))
        if data.strip() == b"[DONE]":
            return fields + self._finish()
        if self.mode == "off":
            return frame + b"\n\n"
        try:
            event = json.loads(data)
        except ValueError:
            return frame + b"\n\n"
        choices = event.get("choices") if isinstance(event, dict) else None
        if not isinstance(choices, list) or not choices:
            return frame + b"\n\n"
        for key in ("id", "object", "model", "created", "system_fingerprint"):
            if key in event:
                self._metadata[key] = event[key]
        for position, choice in enumerate(choices):
            if not isinstance(choice, dict):
                continue
            index = _index(choice, position)
            delta = choice.get("delta")
            if not isinstance(delta, dict):
                if choice.get("finish_reason") is None:
                    continue
                delta = choice["delta"] = {}
            blocked = self._scan(index, delta)
            if blocked is not None:
                self.finished = True
                return _event({"error": blocked.blocked_payload()}) + b"data: [DONE]\n\n"
            if choice.get("finish_reason") is not None:
                self._flush(index, delta)
        return fields + _event(event)

    def finalize_logging(self) -> None:
        for scanner in self._scanners.values():
            scanner.finalize_logging()
