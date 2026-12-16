"""Transport framing and per-choice inspection without an external model."""

import asyncio
import json

import pytest

from app.streaming import CompletionStream, sse_frames


def _stream(mode: str = "redact") -> CompletionStream:
    return CompletionStream(mode=mode, rules=[], request_id="fixture", model="fixture", org_id=None)


def _data(*choices: dict) -> bytes:
    return b"data: " + json.dumps({"id": "fixture", "choices": choices}).encode()


def _events(wire: bytes) -> list:
    """Interpret blank lines, not individual data lines, as SSE boundaries."""
    assert wire.endswith(b"\n\n")
    result = []
    for block in wire.split(b"\n\n"):
        lines = [part[5:].strip() for part in block.split(b"\n") if part.startswith(b"data:")]
        if lines:
            data = b"\n".join(lines)
            result.append("done" if data == b"[DONE]" else json.loads(data))
    return result


@pytest.mark.parametrize("ending", [b"\n", b"\r", b"\r\n"])
@pytest.mark.parametrize("width", [1, 2, 7, 4096])
def test_transport_framing_handles_every_split(ending: bytes, width: int) -> None:
    frames = [": keep-alive".encode(), 'data: {"text":"一\u2028二"}'.encode(), b"data: [DONE]"]
    stream = (ending * 2).join(frames) + ending * 2

    async def chunks():
        for start in range(0, len(stream), width):
            yield stream[start : start + width]

    async def collect():
        return [frame async for frame in sse_frames(chunks())]

    assert asyncio.run(collect()) == frames


def test_does_not_wait_for_next_network_read() -> None:
    async def chunks():
        yield b"data: {}\r\n\r"
        raise AssertionError("the complete first frame should already be visible")

    async def receive():
        frames = sse_frames(chunks())
        try:
            return await anext(frames)
        finally:
            await frames.aclose()

    assert asyncio.run(receive()) == b"data: {}"


def test_separate_choices_and_tool_argument_windows() -> None:
    inspector = _stream()
    delta = {
        "content": "first",
        "tool_calls": [
            {"index": 1, "id": "call_1", "function": {"name": "read", "arguments": "arg1"}},
            {"index": 0, "id": "call_0", "function": {"name": "read", "arguments": "arg0"}},
        ],
    }
    initial = inspector.process(_data(
        {"index": 0, "delta": delta},
        {"index": 1, "delta": {"content": "second"}},
    ))
    assert _events(initial)[0]["choices"][0]["delta"]["tool_calls"][0]["id"] == "call_1"
    assert b"first" not in initial and b"arg1" not in initial
    final = inspector.process(b"data: [DONE]")
    event, done = _events(final)
    assert done == "done" and inspector.finished and event["id"] == "fixture"
    first, second = event["choices"]
    assert first["delta"]["content"] == "first"
    assert second["delta"]["content"] == "second"
    calls = first["delta"]["tool_calls"]
    assert {call["index"]: call["function"]["arguments"] for call in calls} == {0: "arg0", 1: "arg1"}


def test_finish_reason_arrives_with_the_last_text_exactly_once() -> None:
    inspector = _stream()
    inspector.process(_data({"index": 0, "delta": {"content": "前一段"}}))
    final = inspector.process(_data({"index": 0, "delta": {"content": "后一段"}, "finish_reason": "stop"}))
    choice = _events(final)[0]["choices"][0]
    assert choice["finish_reason"] == "stop"
    assert choice["delta"]["content"] == "前一段后一段"
    assert _events(inspector.process(b"data: [DONE]")) == ["done"]


def test_multiline_data_is_inspected_while_event_fields_are_preserved() -> None:
    inspector = _stream()
    wire = inspector.process(
        b'id: abc\nevent: message\ndata: {"choices":[\ndata: {"delta":{"content":"hello"}}]}'
    )
    assert wire.startswith(b"id: abc\nevent: message\n")
    assert b"hello" not in wire
    assert b"hello" in inspector.process(b"data: [DONE]")


def test_second_choice_is_inspected_and_error_is_its_own_event(monkeypatch) -> None:
    monkeypatch.setattr("app.dlp._log_dlp_event", lambda **kwargs: None)
    inspector = _stream("block")
    inspector.process(_data({"index": 1, "delta": {"content": "AKIAIOSFODN"}}))
    wire = inspector.process(_data(
        {"index": 0, "delta": {"content": "normal"}},
        {"index": 1, "delta": {"content": "N7EXAMPLE"}},
    ))
    event, done = _events(wire)
    assert done == "done" and inspector.finished
    assert event["error"]["layer"] == "response_dlp"
    assert b"EXAMPLE" not in wire


@pytest.mark.parametrize("frame", [b": ping", b'data: {"usage":{"total_tokens":3},"choices":[]}', b"data: [provider]"])
def test_passthrough_extensions(frame: bytes) -> None:
    assert _stream().process(frame) == frame + b"\n\n"
