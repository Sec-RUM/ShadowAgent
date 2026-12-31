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


def _named_event(event_type: str, payload: dict[str, Any]) -> bytes:
    """Encode one Responses-API SSE event (named ``event:`` line + JSON data)."""
    body = {"type": event_type, **payload}
    return (
        b"event: " + event_type.encode("utf-8") + b"\n"
        b"data: " + json.dumps(body, ensure_ascii=False).encode("utf-8") + b"\n\n"
    )


async def simulated_responses_events(
    response: dict[str, Any],
) -> AsyncIterator[bytes]:
    """Minimal, valid Responses-API event sequence for local demos/tests."""
    message = response["output"][0]
    item_id = message["id"]
    full_text = message["content"][0]["text"]
    in_progress_item = {
        "id": item_id,
        "type": "message",
        "status": "in_progress",
        "role": "assistant",
        "content": [],
    }
    created = {**response, "status": "in_progress", "output": [], "usage": None}
    yield _named_event("response.created", {"response": created})
    yield _named_event("response.in_progress", {"response": created})
    yield _named_event(
        "response.output_item.added", {"output_index": 0, "item": in_progress_item}
    )
    yield _named_event(
        "response.content_part.added",
        {
            "item_id": item_id,
            "output_index": 0,
            "content_index": 0,
            "part": {"type": "output_text", "text": "", "annotations": []},
        },
    )
    yield _named_event(
        "response.output_text.delta",
        {
            "item_id": item_id,
            "output_index": 0,
            "content_index": 0,
            "delta": full_text,
        },
    )
    yield _named_event(
        "response.output_text.done",
        {
            "item_id": item_id,
            "output_index": 0,
            "content_index": 0,
            "text": full_text,
        },
    )
    yield _named_event(
        "response.content_part.done",
        {
            "item_id": item_id,
            "output_index": 0,
            "content_index": 0,
            "part": message["content"][0],
        },
    )
    yield _named_event("response.output_item.done", {"output_index": 0, "item": message})
    yield _named_event("response.completed", {"response": response})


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
        self.usage: dict[str, Any] | None = None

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
        if isinstance(event, dict) and isinstance(event.get("usage"), dict):
            # Final usage chunk (stream_options.include_usage) carries an empty
            # choices list; capture it before the choices short-circuit below.
            self.usage = event["usage"]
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


_RESPONSES_TERMINAL_EVENTS = frozenset(
    {"response.completed", "response.incomplete", "response.failed"}
)
_RESPONSES_DELTA_FOR_DONE = {
    "response.output_text.done": "response.output_text.delta",
    "response.function_call_arguments.done": "response.function_call_arguments.delta",
}


class ResponsesStream:
    """Streaming DLP inspector for OpenAI Responses API SSE events.

    Deltas (``response.output_text.delta`` /
    ``response.function_call_arguments.delta``) go through the same hold-back
    scanner as chat completions. Because the Responses protocol *repeats* the
    full text in terminal events (``*.done`` and
    ``response.completed.response.output``), those payloads are rewritten with
    the sanitized accumulated text — otherwise redaction applied to the deltas
    would be undone by the final event, which is exactly the leak shape this
    class exists to prevent.
    """

    def __init__(
        self,
        *,
        mode: str,
        rules: list[CustomRule],
        request_id: str,
        model: str,
        org_id: int | None = None,
    ) -> None:
        self.mode = mode
        self.rules = rules
        self.request_id = request_id
        self.model = model
        self.org_id = org_id
        self.finished = False
        self.usage: dict[str, Any] | None = None
        self._scanners: dict[tuple[str, int, int], StreamingDlpScanner] = {}
        self._texts: dict[tuple[str, int, int], str] = {}

    # -- keys ----------------------------------------------------------------

    @staticmethod
    def _content_key(event: dict[str, Any]) -> tuple[str, int, int]:
        output_index = event.get("output_index")
        content_index = event.get("content_index")
        return (
            "content",
            output_index if isinstance(output_index, int) else 0,
            content_index if isinstance(content_index, int) else 0,
        )

    @staticmethod
    def _args_key(event: dict[str, Any]) -> tuple[str, int, int]:
        output_index = event.get("output_index")
        return ("args", output_index if isinstance(output_index, int) else 0, 0)

    # -- scanners ------------------------------------------------------------

    def _scanner(
        self, key: tuple[str, int, int], scope_label: str
    ) -> StreamingDlpScanner:
        scanner = self._scanners.get(key)
        if scanner is None:
            scanner = StreamingDlpScanner(
                mode=self.mode,
                rules=self.rules,
                request_id=self.request_id,
                org_id=self.org_id,
                details={
                    "mode": "proxy-stream",
                    "model": self.model,
                    "stream_scope": scope_label,
                    "output_index": key[1],
                },
            )
            self._scanners[key] = scanner
        return scanner

    def _capture_usage(self, event: dict[str, Any]) -> None:
        response = event.get("response")
        if isinstance(response, dict) and isinstance(response.get("usage"), dict):
            self.usage = dict(response["usage"])

    def _block_frame(self, scanner: StreamingDlpScanner) -> bytes:
        self.finished = True
        payload = {"type": "error", "error": scanner.blocked_payload()}
        return (
            b"event: error\ndata: "
            + json.dumps(payload, ensure_ascii=False).encode("utf-8")
            + b"\n\n"
        )

    # -- event handlers ------------------------------------------------------

    def _handle_delta(
        self,
        event: dict[str, Any],
        fields: bytes,
        key: tuple[str, int, int],
        scope_label: str,
    ) -> bytes:
        text = event.get("delta")
        if not isinstance(text, str) or not text:
            return fields + _event(event)
        scanner = self._scanner(key, scope_label)
        emitted = scanner.feed(text)
        if scanner.blocked:
            return self._block_frame(scanner)
        event["delta"] = emitted
        self._texts[key] = self._texts.get(key, "") + emitted
        return fields + _event(event)

    def _handle_done(
        self,
        event: dict[str, Any],
        fields: bytes,
        key: tuple[str, int, int],
        scope_label: str,
        field: str,
    ) -> bytes:
        scanner = self._scanners.get(key)
        synthetic = b""
        if scanner is None:
            # Provider skipped deltas: scan the complete field directly.
            text = event.get(field)
            if isinstance(text, str) and text:
                scanner = self._scanner(key, scope_label)
                emitted = scanner.feed(text)
                if scanner.blocked:
                    return self._block_frame(scanner)
                emitted += scanner.finish()
                self._texts[key] = emitted
                event[field] = emitted
            return fields + _event(event)

        tail = scanner.finish()
        accumulated = self._texts.get(key, "") + tail
        self._texts[key] = accumulated
        if tail:
            meta = {
                name: event[name]
                for name in ("item_id", "output_index", "content_index", "sequence_number")
                if name in event
            }
            synthetic = _named_event(
                _RESPONSES_DELTA_FOR_DONE[event["type"]],
                {**meta, "delta": tail},
            )
        if isinstance(event.get(field), str) or tail:
            event[field] = accumulated
        return synthetic + fields + _event(event)

    def _inline_sanitize(
        self, key: tuple[str, int, int], scope_label: str, text: str
    ) -> tuple[str, StreamingDlpScanner]:
        """Scan a segment the deltas never carried; returns (text, scanner)."""
        scanner = self._scanner(key, scope_label)
        emitted = scanner.feed(text)
        if scanner.blocked:
            return "", scanner
        emitted += scanner.finish()
        self._texts[key] = emitted
        return emitted, scanner

    def _handle_terminal(self, event: dict[str, Any], fields: bytes) -> bytes:
        # Flush any scanner whose provider never sent a matching *.done event.
        for key, scanner in self._scanners.items():
            tail = scanner.finish()
            if tail:
                self._texts[key] = self._texts.get(key, "") + tail

        response = event.get("response")
        if isinstance(response, dict):
            output = response.get("output")
            if isinstance(output, list):
                for output_index, item in enumerate(output):
                    if not isinstance(item, dict):
                        continue
                    content = item.get("content")
                    if isinstance(content, list):
                        for content_index, part in enumerate(content):
                            if not isinstance(part, dict) or not isinstance(
                                part.get("text"), str
                            ):
                                continue
                            text = part["text"]
                            if not text:
                                continue
                            key = ("content", output_index, content_index)
                            if key in self._texts:
                                part["text"] = self._texts[key]
                            else:
                                sanitized, scanner = self._inline_sanitize(
                                    key, "content", text
                                )
                                if scanner.blocked:
                                    return self._block_frame(scanner)
                                part["text"] = sanitized
                    if item.get("type") == "function_call":
                        arguments = item.get("arguments")
                        if not isinstance(arguments, str) or not arguments:
                            continue
                        key = ("args", output_index, 0)
                        if key in self._texts:
                            item["arguments"] = self._texts[key]
                        else:
                            sanitized, scanner = self._inline_sanitize(
                                key, "tool_arguments", arguments
                            )
                            if scanner.blocked:
                                return self._block_frame(scanner)
                            item["arguments"] = sanitized
        return fields + _event(event)

    def process(self, frame: bytes) -> bytes:
        """Sanitize one Responses SSE frame; pass unknown events through."""
        lines = frame.split(b"\n")
        data = b"\n".join(
            line[5:].lstrip(b" ") for line in lines if line.startswith(b"data:")
        )
        if not data:
            return frame + b"\n\n"
        fields = b"".join(
            line + b"\n" for line in lines if not line.startswith(b"data:")
        )
        try:
            event = json.loads(data)
        except ValueError:
            return frame + b"\n\n"
        if not isinstance(event, dict):
            return frame + b"\n\n"
        event_type = event.get("type")
        if event_type in _RESPONSES_TERMINAL_EVENTS:
            self._capture_usage(event)
        if self.mode == "off":
            return frame + b"\n\n"

        if event_type == "response.output_text.delta":
            return self._handle_delta(event, fields, self._content_key(event), "content")
        if event_type == "response.function_call_arguments.delta":
            return self._handle_delta(
                event, fields, self._args_key(event), "tool_arguments"
            )
        if event_type == "response.output_text.done":
            return self._handle_done(
                event, fields, self._content_key(event), "content", "text"
            )
        if event_type == "response.function_call_arguments.done":
            return self._handle_done(
                event, fields, self._args_key(event), "tool_arguments", "arguments"
            )
        if event_type in _RESPONSES_TERMINAL_EVENTS:
            return self._handle_terminal(event, fields)
        return frame + b"\n\n"

    def finalize_logging(self) -> None:
        for scanner in self._scanners.values():
            scanner.finalize_logging()


async def simulated_anthropic_events(message: dict[str, Any]) -> AsyncIterator[bytes]:
    """Minimal, valid Anthropic Messages event sequence for local demos/tests."""
    start_message = {
        **message,
        "content": [],
        "stop_reason": None,
        "stop_sequence": None,
        "usage": {"input_tokens": 0, "output_tokens": 0},
    }
    full_text = message["content"][0]["text"]
    yield _named_event("message_start", {"message": start_message})
    yield _named_event(
        "content_block_start",
        {"index": 0, "content_block": {"type": "text", "text": ""}},
    )
    yield _named_event(
        "content_block_delta",
        {"index": 0, "delta": {"type": "text_delta", "text": full_text}},
    )
    yield _named_event("content_block_stop", {"index": 0})
    yield _named_event(
        "message_delta",
        {
            "delta": {
                "stop_reason": message.get("stop_reason", "end_turn"),
                "stop_sequence": None,
            },
            "usage": {"output_tokens": 0},
        },
    )
    yield _named_event("message_stop", {})


_ANTHROPIC_DELTA_FIELD = {
    "text_delta": "text",
    "input_json_delta": "partial_json",
}


class AnthropicStream:
    """Streaming DLP inspector for Anthropic Messages API SSE events.

    Text deltas (``text_delta.text``) and tool-argument deltas
    (``input_json_delta.partial_json``) pass through the hold-back scanner.
    A withheld tail is emitted as one synthetic ``content_block_delta`` right
    before ``content_block_stop``; Anthropic never repeats a completed block's
    text in terminal events, so there is no trailing payload to rewrite.
    """

    def __init__(
        self,
        *,
        mode: str,
        rules: list[CustomRule],
        request_id: str,
        model: str,
        org_id: int | None = None,
    ) -> None:
        self.mode = mode
        self.rules = rules
        self.request_id = request_id
        self.model = model
        self.org_id = org_id
        self.finished = False
        self.usage: dict[str, int] = {}
        self._scanners: dict[int, StreamingDlpScanner] = {}
        self._kinds: dict[int, str] = {}
        self._texts: dict[int, str] = {}

    def _scanner(self, index: int, kind: str) -> StreamingDlpScanner:
        scanner = self._scanners.get(index)
        if scanner is None:
            scope = "content" if kind == "text_delta" else "tool_arguments"
            scanner = StreamingDlpScanner(
                mode=self.mode,
                rules=self.rules,
                request_id=self.request_id,
                org_id=self.org_id,
                details={
                    "mode": "proxy-stream",
                    "model": self.model,
                    "stream_scope": scope,
                    "content_block_index": index,
                },
            )
            self._scanners[index] = scanner
            self._kinds[index] = kind
        return scanner

    def _block_frame(self, scanner: StreamingDlpScanner) -> bytes:
        self.finished = True
        payload = {"type": "error", "error": scanner.blocked_payload()}
        return (
            b"event: error\ndata: "
            + json.dumps(payload, ensure_ascii=False).encode("utf-8")
            + b"\n\n"
        )

    def _capture_usage(self, event: dict[str, Any]) -> None:
        event_type = event.get("type")
        if event_type == "message_start":
            message = event.get("message")
            usage = message.get("usage") if isinstance(message, dict) else None
        elif event_type == "message_delta":
            usage = event.get("usage")
        else:
            usage = None
        if isinstance(usage, dict):
            for key in ("input_tokens", "output_tokens"):
                value = usage.get(key)
                if isinstance(value, int):
                    self.usage[key] = value

    def process(self, frame: bytes) -> bytes:
        """Sanitize one Anthropic SSE frame; pass unknown events through."""
        lines = frame.split(b"\n")
        data = b"\n".join(
            line[5:].lstrip(b" ") for line in lines if line.startswith(b"data:")
        )
        if not data:
            return frame + b"\n\n"
        fields = b"".join(
            line + b"\n" for line in lines if not line.startswith(b"data:")
        )
        try:
            event = json.loads(data)
        except ValueError:
            return frame + b"\n\n"
        if not isinstance(event, dict):
            return frame + b"\n\n"
        event_type = event.get("type")
        self._capture_usage(event)
        if self.mode == "off":
            return frame + b"\n\n"

        if event_type == "content_block_delta":
            delta = event.get("delta")
            index = event.get("index")
            if not isinstance(delta, dict) or not isinstance(index, int):
                return fields + _event(event)
            kind = delta.get("type")
            field = _ANTHROPIC_DELTA_FIELD.get(kind)
            if field is None:
                return fields + _event(event)
            text = delta.get(field)
            if not isinstance(text, str) or not text:
                return fields + _event(event)
            scanner = self._scanner(index, kind)
            emitted = scanner.feed(text)
            if scanner.blocked:
                return self._block_frame(scanner)
            delta[field] = emitted
            self._texts[index] = self._texts.get(index, "") + emitted
            return fields + _event(event)

        if event_type == "content_block_stop":
            index = event.get("index")
            if not isinstance(index, int):
                return frame + b"\n\n"
            scanner = self._scanners.get(index)
            synthetic = b""
            if scanner is not None:
                tail = scanner.finish()
                if tail:
                    kind = self._kinds.get(index, "text_delta")
                    field = _ANTHROPIC_DELTA_FIELD.get(kind, "text")
                    synthetic = _named_event(
                        "content_block_delta",
                        {
                            "index": index,
                            "delta": {"type": kind, field: tail},
                        },
                    )
                    self._texts[index] = self._texts.get(index, "") + tail
            return synthetic + fields + _event(event)

        return frame + b"\n\n"

    def finalize_logging(self) -> None:
        for scanner in self._scanners.values():
            scanner.finalize_logging()
