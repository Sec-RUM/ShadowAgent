"""Pydantic request/response schemas for every gateway endpoint."""

from __future__ import annotations

import json
from typing import Annotated, Any, Literal
from uuid import UUID

from pydantic import BaseModel, Field, StringConstraints, field_validator, model_validator

MAX_MESSAGE_CONTENT_LENGTH = 12_000
MAX_TOOL_ARGUMENTS_LENGTH = 20_000
MAX_TOOL_DEFINITIONS = 64
MAX_SERIALIZED_TOOLS_LENGTH = 60_000


class ToolFunctionDefinition(BaseModel):
    """The ``function`` block of one entry in the request's ``tools`` list."""

    name: str = Field(min_length=1, max_length=128)
    description: str | None = Field(default=None, max_length=4000)
    parameters: dict[str, Any] | None = None


class ToolDefinition(BaseModel):
    """An OpenAI tool declaration: ``{"type": "function", "function": {...}}``."""

    type: Literal["function"] = "function"
    function: ToolFunctionDefinition


class ToolFunctionCallBody(BaseModel):
    """The ``function`` block of one model-emitted tool call."""

    name: str = Field(min_length=1, max_length=128)
    # OpenAI sends function arguments as a JSON-encoded *string*, streamed in
    # fragments, so this must stay a string rather than a parsed object.
    arguments: str = Field(default="", max_length=MAX_TOOL_ARGUMENTS_LENGTH)


class ToolFunctionCall(BaseModel):
    """One model-emitted tool invocation (``assistant.tool_calls[]``)."""

    id: str | None = Field(default=None, max_length=128)
    type: Literal["function"] = "function"
    function: ToolFunctionCallBody


# Standard OpenAI /chat/completions parameters Shadow Agent forwards verbatim.
#
# An explicit whitelist is used instead of ``extra="allow"`` on purpose: the
# gateway decides what reaches the model, and anything it forwards becomes an
# input the detection layers must be able to inspect. An open passthrough would
# let a caller push unbounded, uninspected keys straight into the upstream body.
FORWARDED_OPENAI_FIELDS: tuple[str, ...] = (
    "temperature",
    "top_p",
    "max_tokens",
    "max_completion_tokens",
    "stop",
    "presence_penalty",
    "frequency_penalty",
    "seed",
    "n",
    "logprobs",
    "top_logprobs",
    "logit_bias",
    "response_format",
    "tools",
    "tool_choice",
    "parallel_tool_calls",
    "stream_options",
    "user",
)


def _dump_forwarded_value(value: Any) -> Any:
    """Convert a validated field value back to plain JSON-compatible data."""
    if isinstance(value, BaseModel):
        return value.model_dump(exclude_none=True)
    if isinstance(value, list):
        return [_dump_forwarded_value(item) for item in value]
    return value


def parse_function_arguments(raw: str) -> dict[str, Any] | None:
    """Best-effort decode of a tool call's ``arguments`` JSON string.

    Non-JSON fragments are surfaced under ``raw_arguments`` so the behaviour
    engines still see the text instead of silently skipping it.
    """
    text = (raw or "").strip()
    if not text:
        return None
    try:
        parsed = json.loads(text)
    except ValueError:
        return {"raw_arguments": text}
    if isinstance(parsed, dict):
        return parsed
    return {"raw_arguments": text}


class ChatMessage(BaseModel):
    """One conversational turn, covering both plain text and tool exchanges.

    ``content`` is optional because the OpenAI wire format allows an assistant
    turn that carries only ``tool_calls`` (its ``content`` is ``null`` or an
    empty string). Without that, every agent tool loop fails on its second
    round trip.
    """

    role: Literal["system", "user", "assistant", "tool"]
    content: str | None = Field(default=None, max_length=MAX_MESSAGE_CONTENT_LENGTH)
    tool_calls: list[ToolFunctionCall] | None = Field(
        default=None,
        max_length=MAX_TOOL_DEFINITIONS,
        description="Tool invocations emitted by the assistant turn.",
    )
    tool_call_id: str | None = Field(
        default=None,
        max_length=128,
        description="Links a role=tool result back to its assistant tool call.",
    )
    name: str | None = Field(default=None, max_length=128)

    @model_validator(mode="after")
    def _require_usable_payload(self) -> "ChatMessage":
        has_text = bool((self.content or "").strip())
        if self.role in {"system", "user"} and not has_text:
            # The gateway derives its trusted instruction and its primary
            # detection text from these turns; an empty one is not actionable.
            raise ValueError(f"a {self.role} message must carry non-empty content")
        if not has_text and not self.tool_calls and not self.tool_call_id:
            raise ValueError("message must carry content, tool_calls, or tool_call_id")
        return self

    @property
    def text(self) -> str:
        """Message content as a string, for detection paths that need one."""
        return self.content or ""


MAX_SERIALIZED_PARAMETERS_LENGTH = 20_000


def _validate_parameters_size(value: dict[str, Any] | None) -> dict[str, Any] | None:
    """Reject oversized tool parameter payloads before they reach the engines."""
    if value is None:
        return None
    serialized = json.dumps(value, ensure_ascii=False, default=str)
    if len(serialized) > MAX_SERIALIZED_PARAMETERS_LENGTH:
        raise ValueError(
            "parameters payload is too large (max 20000 characters when serialized)"
        )
    return value


class ChatCompletionRequest(BaseModel):
    model: str = Field(default="shadow-agent-simulated", max_length=120)
    messages: list[ChatMessage] = Field(min_length=1, max_length=100)
    external_context: str | None = Field(
        default=None,
        max_length=20000,
        description="Untrusted retrieval/API/plugin result to be purified before LLM use.",
    )
    tool_name: str | None = Field(
        default=None,
        max_length=128,
        description=(
            "Optional downstream tool name requested by the agent runtime. "
            "Legacy companion to the OpenAI-native tool_calls form."
        ),
    )
    parameters: dict[str, Any] | None = Field(
        default=None,
        description="Optional downstream tool parameters for permission checks.",
    )
    stream: bool = False

    # --- standard OpenAI passthrough parameters -----------------------------
    temperature: float | None = Field(default=None, ge=0, le=2)
    top_p: float | None = Field(default=None, ge=0, le=1)
    max_tokens: int | None = Field(default=None, ge=1, le=1_000_000)
    max_completion_tokens: int | None = Field(default=None, ge=1, le=1_000_000)
    stop: str | list[str] | None = None
    presence_penalty: float | None = Field(default=None, ge=-2, le=2)
    frequency_penalty: float | None = Field(default=None, ge=-2, le=2)
    seed: int | None = None
    n: int | None = Field(default=None, ge=1, le=16)
    logprobs: bool | None = None
    top_logprobs: int | None = Field(default=None, ge=0, le=20)
    logit_bias: dict[str, int] | None = None
    response_format: dict[str, Any] | None = None
    tools: list[ToolDefinition] | None = Field(
        default=None, max_length=MAX_TOOL_DEFINITIONS
    )
    tool_choice: str | dict[str, Any] | None = None
    parallel_tool_calls: bool | None = None
    stream_options: dict[str, Any] | None = None
    user: str | None = Field(default=None, max_length=256)

    @field_validator("parameters")
    @classmethod
    def _check_parameters_size(cls, value: dict[str, Any] | None) -> dict[str, Any] | None:
        return _validate_parameters_size(value)

    @field_validator("stop")
    @classmethod
    def _check_stop_length(cls, value: str | list[str] | None) -> str | list[str] | None:
        # Only the documented OpenAI limit is enforced. Whitespace-only
        # sequences such as "\n\n" are legal and extremely common, so they must
        # not be rejected here.
        if isinstance(value, list) and len(value) > 4:
            raise ValueError("stop accepts at most 4 sequences")
        return value

    @field_validator("tools")
    @classmethod
    def _check_tools_size(
        cls, value: list[ToolDefinition] | None
    ) -> list[ToolDefinition] | None:
        if value is None:
            return None
        serialized = json.dumps(
            [item.model_dump(exclude_none=True) for item in value],
            ensure_ascii=False,
            default=str,
        )
        if len(serialized) > MAX_SERIALIZED_TOOLS_LENGTH:
            raise ValueError(
                "tools payload is too large "
                f"(max {MAX_SERIALIZED_TOOLS_LENGTH} characters when serialized)"
            )
        return value

    def upstream_passthrough(self) -> dict[str, Any]:
        """Only the explicitly-set standard parameters, ready for the upstream body."""
        forwarded: dict[str, Any] = {}
        for name in FORWARDED_OPENAI_FIELDS:
            value = getattr(self, name)
            if value is None:
                continue
            forwarded[name] = _dump_forwarded_value(value)
        return forwarded

    def tool_invocations(self) -> list[tuple[str, dict[str, Any] | None]]:
        """Every tool the caller wants run, as ``(name, parameters)`` pairs.

        Real agent traffic expresses this through the OpenAI-native
        ``messages[].tool_calls``; the legacy ``tool_name``/``parameters``
        fields stay supported as a fallback for the gateway's own API.
        """
        invocations: list[tuple[str, dict[str, Any] | None]] = []
        for message in self.messages:
            for call in message.tool_calls or []:
                invocations.append(
                    (call.function.name, parse_function_arguments(call.function.arguments))
                )
        if not invocations and self.tool_name:
            invocations.append((self.tool_name, self.parameters))
        return invocations


MAX_RESPONSES_INPUT_ITEMS = 100
MAX_RESPONSES_INPUT_SERIALIZED_LENGTH = 200_000

# Standard OpenAI Responses API fields Shadow Agent forwards verbatim. Same
# whitelist discipline as FORWARDED_OPENAI_FIELDS: what reaches the model is an
# input the detection layers must be able to inspect.
FORWARDED_RESPONSES_FIELDS: tuple[str, ...] = (
    "temperature",
    "top_p",
    "max_output_tokens",
    "tools",
    "tool_choice",
    "parallel_tool_calls",
    "reasoning",
    "text",
    "truncation",
    "store",
    "metadata",
    "include",
    "user",
    "service_tier",
)


def extract_content_text(content: Any) -> str:
    """Flatten a wire ``content`` value (string or block list) into text.

    Covers both OpenAI Responses blocks (``input_text`` / ``output_text``) and
    Anthropic blocks (``text``): every block that carries a string ``text``
    field contributes. Non-text blocks (images, audio, opaque reasoning) are
    skipped rather than stringified, so their structure cannot be mistaken for
    an instruction.
    """
    if isinstance(content, str):
        return content
    if not isinstance(content, list):
        return ""
    parts: list[str] = []
    for item in content:
        if isinstance(item, str):
            if item:
                parts.append(item)
        elif isinstance(item, dict):
            text = item.get("text")
            if isinstance(text, str) and text:
                parts.append(text)
    return "\n".join(parts)


def _responses_item_role(item: dict[str, Any]) -> str:
    role = item.get("role")
    if isinstance(role, str) and role:
        return role
    return "user"


def _responses_item_text(item: dict[str, Any]) -> str:
    return extract_content_text(item.get("content"))


class ResponsesRequest(BaseModel):
    """OpenAI Responses API request (``POST /v1/responses``) subset.

    ``input`` accepts the two documented shapes: a plain string (shorthand for
    a single user message) or a list of input items (messages, ``function_call``
    items from a previous tool loop, ``function_call_output`` results).
    """

    model: str = Field(default="shadow-agent-simulated", max_length=120)
    input: str | list[dict[str, Any]]
    instructions: str | None = Field(default=None, max_length=MAX_MESSAGE_CONTENT_LENGTH)
    external_context: str | None = Field(
        default=None,
        max_length=20000,
        description="Untrusted retrieval/API/plugin result to be purified before LLM use.",
    )
    stream: bool = False

    temperature: float | None = Field(default=None, ge=0, le=2)
    top_p: float | None = Field(default=None, ge=0, le=1)
    max_output_tokens: int | None = Field(default=None, ge=1, le=1_000_000)
    tools: list[dict[str, Any]] | None = Field(default=None, max_length=MAX_TOOL_DEFINITIONS)
    tool_choice: str | dict[str, Any] | None = None
    parallel_tool_calls: bool | None = None
    reasoning: dict[str, Any] | None = None
    text: dict[str, Any] | None = None
    truncation: str | None = Field(default=None, max_length=32)
    store: bool | None = None
    metadata: dict[str, Any] | None = None
    include: list[str] | None = Field(default=None, max_length=20)
    user: str | None = Field(default=None, max_length=256)
    service_tier: str | None = Field(default=None, max_length=32)

    @field_validator("input")
    @classmethod
    def _check_input(cls, value: str | list[dict[str, Any]]):
        if isinstance(value, str):
            if len(value) > MAX_MESSAGE_CONTENT_LENGTH:
                raise ValueError(
                    f"input string is too long (max {MAX_MESSAGE_CONTENT_LENGTH} characters)"
                )
            return value
        if len(value) > MAX_RESPONSES_INPUT_ITEMS:
            raise ValueError(
                f"input accepts at most {MAX_RESPONSES_INPUT_ITEMS} items"
            )
        serialized = json.dumps(value, ensure_ascii=False, default=str)
        if len(serialized) > MAX_RESPONSES_INPUT_SERIALIZED_LENGTH:
            raise ValueError(
                "input payload is too large "
                f"(max {MAX_RESPONSES_INPUT_SERIALIZED_LENGTH} characters when serialized)"
            )
        return value

    @field_validator("tools")
    @classmethod
    def _check_tools_size(
        cls, value: list[dict[str, Any]] | None
    ) -> list[dict[str, Any]] | None:
        if value is None:
            return None
        serialized = json.dumps(value, ensure_ascii=False, default=str)
        if len(serialized) > MAX_SERIALIZED_TOOLS_LENGTH:
            raise ValueError(
                "tools payload is too large "
                f"(max {MAX_SERIALIZED_TOOLS_LENGTH} characters when serialized)"
            )
        return value

    def input_items(self) -> list[dict[str, Any]]:
        """Normalized list of input items (string input -> one user message)."""
        if isinstance(self.input, str):
            return [{"role": "user", "content": self.input}]
        return [dict(item) for item in self.input]

    def latest_user_text(self) -> str:
        """Text of the last user message; falls back to ``instructions``."""
        for item in reversed(self.input_items()):
            item_type = item.get("type")
            if item_type not in (None, "message"):
                continue
            if _responses_item_role(item) == "user":
                text = _responses_item_text(item)
                if text.strip():
                    return text
        return (self.instructions or "").strip()

    def conversation_text(self) -> str:
        """Non-system transcript: messages, function calls and tool outputs.

        ``instructions`` and ``system``/``developer`` messages are trusted
        client configuration and excluded, mirroring chat/completions where
        system turns are not scanned as untrusted history.
        """
        lines: list[str] = []
        for item in self.input_items():
            item_type = item.get("type")
            if item_type == "function_call":
                name = str(item.get("name") or "")
                arguments = item.get("arguments")
                arguments_text = (
                    arguments
                    if isinstance(arguments, str)
                    else json.dumps(arguments or {}, ensure_ascii=False, default=str)
                )
                lines.append(f"[tool_call:{name}] {arguments_text}")
                continue
            if item_type == "function_call_output":
                output = item.get("output")
                lines.append(f"[tool_result] {extract_content_text(output) if not isinstance(output, str) else output}")
                continue
            if item_type in (None, "message"):
                role = _responses_item_role(item)
                if role in {"system", "developer"}:
                    continue
                text = _responses_item_text(item)
                if text.strip():
                    lines.append(f"[{role}] {text}")
        return "\n".join(lines)

    def tool_invocations(self) -> list[tuple[str, dict[str, Any] | None]]:
        """``function_call`` items already present in the conversation."""
        invocations: list[tuple[str, dict[str, Any] | None]] = []
        for item in self.input_items():
            if item.get("type") != "function_call":
                continue
            name = item.get("name")
            if not isinstance(name, str) or not name.strip():
                continue
            arguments = item.get("arguments")
            raw = (
                arguments
                if isinstance(arguments, str)
                else json.dumps(arguments or {}, ensure_ascii=False, default=str)
            )
            invocations.append((name.strip(), parse_function_arguments(raw)))
        return invocations

    def upstream_passthrough(self) -> dict[str, Any]:
        forwarded: dict[str, Any] = {}
        for name in FORWARDED_RESPONSES_FIELDS:
            value = getattr(self, name)
            if value is None:
                continue
            forwarded[name] = _dump_forwarded_value(value)
        return forwarded


FORWARDED_ANTHROPIC_FIELDS: tuple[str, ...] = (
    "temperature",
    "top_p",
    "top_k",
    "stop_sequences",
    "tools",
    "tool_choice",
    "thinking",
    "metadata",
    "service_tier",
)


class AnthropicMessageRequest(BaseModel):
    """Anthropic Messages API request (``POST /v1/messages``) subset.

    ``messages[].content`` may be a string or a list of content blocks
    (``text``, ``tool_use``, ``tool_result``, ...); ``system`` may be a string
    or a list of text blocks. Both shapes are decoded for inspection while the
    caller's payload is forwarded unchanged.
    """

    model: str = Field(default="shadow-agent-simulated", max_length=120)
    max_tokens: int = Field(default=1024, ge=1, le=1_000_000)
    messages: list[dict[str, Any]] = Field(min_length=1, max_length=MAX_RESPONSES_INPUT_ITEMS)
    system: str | list[dict[str, Any]] | None = None
    external_context: str | None = Field(
        default=None,
        max_length=20000,
        description="Untrusted retrieval/API/plugin result to be purified before LLM use.",
    )
    stream: bool = False

    temperature: float | None = Field(default=None, ge=0, le=2)
    top_p: float | None = Field(default=None, ge=0, le=1)
    top_k: int | None = Field(default=None, ge=1, le=10000)
    stop_sequences: list[str] | None = Field(default=None, max_length=64)
    tools: list[dict[str, Any]] | None = None
    tool_choice: dict[str, Any] | None = None
    thinking: dict[str, Any] | None = None
    metadata: dict[str, Any] | None = None
    service_tier: str | None = Field(default=None, max_length=32)

    @field_validator("messages")
    @classmethod
    def _check_messages_size(
        cls, value: list[dict[str, Any]]
    ) -> list[dict[str, Any]]:
        serialized = json.dumps(value, ensure_ascii=False, default=str)
        if len(serialized) > MAX_RESPONSES_INPUT_SERIALIZED_LENGTH:
            raise ValueError(
                "messages payload is too large "
                f"(max {MAX_RESPONSES_INPUT_SERIALIZED_LENGTH} characters when serialized)"
            )
        return value

    @field_validator("tools")
    @classmethod
    def _check_anthropic_tools_size(
        cls, value: list[dict[str, Any]] | None
    ) -> list[dict[str, Any]] | None:
        if value is None:
            return None
        serialized = json.dumps(value, ensure_ascii=False, default=str)
        if len(serialized) > MAX_SERIALIZED_TOOLS_LENGTH:
            raise ValueError(
                "tools payload is too large "
                f"(max {MAX_SERIALIZED_TOOLS_LENGTH} characters when serialized)"
            )
        return value

    @staticmethod
    def _blocks(content: Any) -> list[dict[str, Any]]:
        if isinstance(content, list):
            return [block for block in content if isinstance(block, dict)]
        return []

    def latest_user_text(self) -> str:
        """Text of the last user turn's ``text`` blocks (``tool_result`` excluded)."""
        for message in reversed(self.messages):
            if not isinstance(message, dict) or message.get("role") != "user":
                continue
            content = message.get("content")
            if isinstance(content, str):
                if content.strip():
                    return content
                continue
            parts: list[str] = []
            for block in self._blocks(content):
                block_type = block.get("type")
                if block_type in (None, "text") and isinstance(block.get("text"), str):
                    parts.append(block["text"])
            text = "\n".join(part for part in parts if part)
            if text.strip():
                return text
        return ""

    def conversation_text(self) -> str:
        """Non-system transcript: text, tool_use inputs and tool_result outputs."""
        lines: list[str] = []
        for message in self.messages:
            if not isinstance(message, dict):
                continue
            role = str(message.get("role") or "user")
            content = message.get("content")
            if isinstance(content, str):
                if content.strip():
                    lines.append(f"[{role}] {content}")
                continue
            for block in self._blocks(content):
                block_type = block.get("type")
                if block_type in (None, "text"):
                    text = block.get("text")
                    if isinstance(text, str) and text.strip():
                        lines.append(f"[{role}] {text}")
                elif block_type == "tool_use":
                    name = str(block.get("name") or "")
                    tool_input = block.get("input")
                    serialized = (
                        tool_input
                        if isinstance(tool_input, str)
                        else json.dumps(tool_input or {}, ensure_ascii=False, default=str)
                    )
                    lines.append(f"[tool_call:{name}] {serialized}")
                elif block_type == "tool_result":
                    result_content = block.get("content")
                    if isinstance(result_content, str):
                        result_text = result_content
                    else:
                        result_text = extract_content_text(result_content)
                    if result_text.strip():
                        lines.append(f"[tool_result] {result_text}")
                # thinking / image / document blocks are opaque: skip rather
                # than stringify their structure into the detection text.
        return "\n".join(lines)

    def tool_invocations(self) -> list[tuple[str, dict[str, Any] | None]]:
        """``tool_use`` blocks already present in assistant history."""
        invocations: list[tuple[str, dict[str, Any] | None]] = []
        for message in self.messages:
            if not isinstance(message, dict) or message.get("role") != "assistant":
                continue
            for block in self._blocks(message.get("content")):
                if block.get("type") != "tool_use":
                    continue
                name = block.get("name")
                if not isinstance(name, str) or not name.strip():
                    continue
                tool_input = block.get("input")
                if isinstance(tool_input, dict):
                    invocations.append((name.strip(), tool_input))
                elif isinstance(tool_input, str):
                    invocations.append((name.strip(), parse_function_arguments(tool_input)))
                else:
                    invocations.append((name.strip(), None))
        return invocations

    def upstream_passthrough(self) -> dict[str, Any]:
        forwarded: dict[str, Any] = {}
        for name in FORWARDED_ANTHROPIC_FIELDS:
            value = getattr(self, name)
            if value is None:
                continue
            forwarded[name] = _dump_forwarded_value(value)
        return forwarded


class AnalyzeRequest(BaseModel):
    prompt: str = Field(default="", max_length=12000)
    external_context: str | None = Field(default=None, max_length=20000)
    tool_name: str | None = Field(default=None, max_length=128)
    parameters: dict[str, Any] | None = Field(default=None)

    @field_validator("parameters")
    @classmethod
    def _check_parameters_size(cls, value: dict[str, Any] | None) -> dict[str, Any] | None:
        return _validate_parameters_size(value)


class InterceptLogResponse(BaseModel):
    id: int
    request_id: str = ""
    timestamp: str
    threat_type: str
    action_taken: str
    original_prompt: str
    details: dict[str, Any]


class LogPage(BaseModel):
    items: list[InterceptLogResponse]
    next_cursor: str | None


EventWindow = Literal["1h", "24h", "7d"]


class EventCounts(BaseModel):
    total: int = 0
    blocked: int = 0
    redacted: int = 0
    monitored: int = 0
    other: int = 0


class EventBucket(EventCounts):
    start: str
    end: str


class ThreatCount(BaseModel):
    threat_type: str
    count: int


class EventSummary(BaseModel):
    window: EventWindow
    start: str
    end: str
    totals: EventCounts
    buckets: list[EventBucket]
    threats: list[ThreatCount]


class ManagedRowResponse(BaseModel):
    org_id: int | None
    can_manage: bool


class SecurityPolicyResponse(ManagedRowResponse):
    id: int
    name: str
    blacklist_keyword: str
    description: str
    severity: str
    scope: str
    enabled: bool
    system_managed: bool


PolicyName = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=128)]


class SecurityPolicyUpsert(BaseModel):
    name: PolicyName
    blacklist_keyword: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=512)]
    description: str = Field(default="", max_length=4000)
    severity: str = Field(default="medium", max_length=32)
    scope: str = Field(default="Prompt", max_length=64)
    enabled: bool = True


class ToolPolicyResponse(ManagedRowResponse):
    id: int
    tool_name: str
    description: str
    allowed: bool
    requires_admin_approval: bool
    system_managed: bool


class ToolPolicyUpsert(BaseModel):
    tool_name: PolicyName
    description: str = Field(default="", max_length=4000)
    allowed: bool = False
    requires_admin_approval: bool = False


class ToolAuthorizationRequest(BaseModel):
    tool_name: str = Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9_.:-]+$")
    parameters: dict[str, Any] = Field(default_factory=dict)
    approval_id: UUID | None = None

    @field_validator("parameters")
    @classmethod
    def check_parameters(cls, value: dict[str, Any]) -> dict[str, Any]:
        _validate_parameters_size(value)
        return value


class ApprovalRequestResponse(BaseModel):
    id: int
    request_id: str
    status: str
    threat_type: str
    reason: str
    recommended_action: str
    original_prompt: str
    tool_name: str
    categories: list[str]
    evidence: list[str]
    details: dict[str, Any]
    reviewed_by: str
    review_comment: str
    kind: Literal["review", "tool_execution"]
    expires_at: str | None
    consumed_at: str | None
    created_at: str
    updated_at: str


class ApprovalReviewRequest(BaseModel):
    status: Literal["approved", "rejected"]
    review_comment: str = Field(default="", max_length=4000)


class AlertEventResponse(BaseModel):
    id: int
    request_id: str
    severity: str
    channel: str
    title: str
    summary: str
    status: str
    details: dict[str, Any]
    created_at: str


class ReplayRequest(BaseModel):
    request_id: str = Field(min_length=1, max_length=96)


class CustomRuleUpsert(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    description: str = Field(default="", max_length=4000)
    rule_type: Literal["regex", "keyword"]
    pattern: str = Field(min_length=1, max_length=512)
    target: Literal["prompt", "response", "any"] = "prompt"
    action: Literal["block", "redact", "alert"] = "block"
    risk_score: float = Field(default=0.8, ge=0.0, le=1.0)
    enabled: bool = True


class CustomRuleTestRequest(BaseModel):
    """Test a rule (existing by id, or an ad-hoc draft) against sample text."""

    sample_text: str = Field(min_length=0, max_length=20000)
    rule_id: int | None = None
    draft: CustomRuleUpsert | None = None


class CustomRuleImportRequest(BaseModel):
    rules: list[CustomRuleUpsert] = Field(min_length=1, max_length=200)
    mode: Literal["merge", "replace"] = "merge"


class CustomRuleResponse(ManagedRowResponse):
    id: int
    name: str
    description: str
    rule_type: str
    pattern: str
    target: str
    action: str
    risk_score: float
    enabled: bool
    created_at: str
    updated_at: str


class ReplayRunResponse(BaseModel):
    id: int
    source_request_id: str
    replay_request_id: str
    triggered_by: str
    verdict: str
    risk_score: str
    category: str
    details: dict[str, Any]
    created_at: str


class AuthRegisterRequest(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    email: str = Field(min_length=3, max_length=255)
    password: str = Field(min_length=6, max_length=256)


class AuthLoginRequest(BaseModel):
    email: str = Field(min_length=3, max_length=255)
    password: str = Field(min_length=1, max_length=256)


class AuthUserResponse(BaseModel):
    id: str
    name: str
    email: str
    role: str
    created_at: str


class AuthOrgResponse(BaseModel):
    """Active organization context embedded in a console session."""

    id: int
    slug: str
    name: str
    role: str
    is_default: bool = False


class AuthSessionResponse(BaseModel):
    access_token: str
    token_type: str
    expires_at: int
    user: AuthUserResponse
    org: AuthOrgResponse | None = None


class SwitchOrgRequest(BaseModel):
    org_id: int


class OrgCreateRequest(BaseModel):
    slug: str = Field(min_length=3, max_length=64, pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_-]{1,62}[a-zA-Z0-9]$")
    name: str = Field(min_length=1, max_length=128)


class OrgUpdateRequest(BaseModel):
    name: str = Field(min_length=1, max_length=128)


class OrgMemberAddRequest(BaseModel):
    email: str = Field(min_length=3, max_length=255)
    role: Literal["owner", "admin", "member"] = "member"


class OrgMemberUpdateRequest(BaseModel):
    role: Literal["owner", "admin", "member"]


class SsoUpsertRequest(BaseModel):
    """Per-organization OIDC connection (Authorization Code + PKCE)."""

    provider_name: str = Field(min_length=1, max_length=128)
    client_id: str = Field(min_length=1, max_length=255)
    # Empty string keeps the stored secret (update flows never echo it back).
    client_secret: str = Field(default="", max_length=512)
    issuer_url: str = Field(min_length=1, max_length=512)
    scopes: str = Field(default="openid email profile", max_length=255)
    jit_enabled: bool = True
    default_role: str = Field(default="client", min_length=1, max_length=32)
    enabled: bool = True


class ConsoleBootstrapStatusResponse(BaseModel):
    initialized: bool
    bootstrap_required: bool
    bootstrap_token_configured: bool
    demo_override_enabled: bool
    open_registration_enabled: bool
    invite_token_configured: bool
    recommended_role: str


class ManagedApiKeyResponse(BaseModel):
    id: int
    name: str
    role: str
    description: str
    key_prefix: str
    masked_key: str
    created_by: str
    is_active: bool
    expires_at: str | None
    last_used_at: str | None
    last_used_by: str
    created_at: str
    updated_at: str


class ManagedApiKeyCreateRequest(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    role: str = Field(default="client", min_length=1, max_length=32)
    description: str = Field(default="", max_length=4000)
    expires_in_days: int | None = Field(default=None, ge=1, le=3650)


class ManagedApiKeyCreateResponse(BaseModel):
    item: ManagedApiKeyResponse
    api_key: str


class ManagedApiKeyRotateRequest(BaseModel):
    expires_in_days: int | None = Field(default=None, ge=1, le=3650)
    clear_expiration: bool = False


class GreybandLabelRequest(BaseModel):
    """Human verdict for one Monitored (grey-band) intercept event."""

    intercept_log_id: int = Field(ge=1)
    human_label: Literal["attack", "benign", "unsure"]
    note: str = Field(default="", max_length=2000)


class BudgetPolicyCreateRequest(BaseModel):
    """Create a token / cost budget. Scope selectors are fixed at creation."""

    name: str = Field(min_length=1, max_length=128)
    org_id: int | None = Field(default=None, ge=1)
    api_key_id: int | None = Field(default=None, ge=1)
    model: str | None = Field(default=None, max_length=120)
    period: Literal["day", "month"] = "month"
    token_limit: int | None = Field(default=None, ge=1)
    cost_limit_usd: float | None = Field(default=None, gt=0, le=1_000_000_000)
    soft_threshold_percent: int = Field(default=80, ge=1, le=100)
    enabled: bool = True

    @field_validator("model")
    @classmethod
    def _normalize_model(cls, value: str | None) -> str | None:
        if value is None:
            return None
        stripped = value.strip()
        return stripped or None

    @model_validator(mode="after")
    def _require_at_least_one_limit(self) -> "BudgetPolicyCreateRequest":
        if self.token_limit is None and self.cost_limit_usd is None:
            raise ValueError("At least one of token_limit or cost_limit_usd must be set.")
        return self


class BudgetPolicyUpdateRequest(BaseModel):
    """PATCH payload; omitted fields stay unchanged, explicit null clears a limit.

    ``org_id`` / ``api_key_id`` / ``model`` are accepted only so the router can
    reject an attempt to change scope with a clear error; they are immutable.
    """

    name: str | None = Field(default=None, min_length=1, max_length=128)
    org_id: int | None = Field(default=None, ge=1)
    api_key_id: int | None = Field(default=None, ge=1)
    model: str | None = Field(default=None, max_length=120)
    period: Literal["day", "month"] | None = None
    token_limit: int | None = Field(default=None, ge=1)
    cost_limit_usd: float | None = Field(default=None, gt=0, le=1_000_000_000)
    soft_threshold_percent: int | None = Field(default=None, ge=1, le=100)
    enabled: bool | None = None
