"""Gateway core: /analyze inspection and /chat/completions enforcement."""

from __future__ import annotations

import logging
import time
import uuid
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Session

from app.audit import _decision_payload
from app.config import (
    _allow_simulated_responses,
    _env_text,
    _unknown_tool_allowed,
    _upstream_proxy_enabled,
)
from app.controls import (
    Principal,
    sanitize_request_id,
)
from app.custom_rules import custom_prompt_check
from app.dlp import apply_response_dlp
from app.pipeline import enforce_request_security, require_model_input
from app.rate_limits import enforce_data_plane_rate_limit
from app.schemas import AnalyzeRequest, ChatCompletionRequest, ChatMessage
from app.security import (
    behavior_risk_check,
    inspect_prompt,
    permission_control,
    semantic_intent_check,
    separate_instruction_and_data,
)
from app.streaming import simulated_events
from app.upstream import (
    _attach_shadow_agent_metadata,
    _forward_to_upstream,
    _resolved_upstream_model,
    _stream_upstream_response,
)
from app.usage import identity_for_principal, record_usage
from database import get_db

logger = logging.getLogger("shadow_agent.gateway")

router = APIRouter(prefix="/api/v1", tags=["gateway"])


def _conversation_text(messages: list[ChatMessage]) -> str:
    """Build the non-system conversation transcript for history-wide auditing.

    System messages are treated as trusted client-side configuration; user,
    assistant, and tool history can carry smuggled injection payloads that
    last-user-message checks alone would miss. Assistant ``tool_calls`` belong
    to that same untrusted history: their arguments are the text the agent
    runtime is about to execute, so omitting them would leave a blind spot.
    """
    lines: list[str] = []
    for message in messages:
        if message.role == "system":
            continue
        lines.append(f"[{message.role}] {message.text}")
        for call in message.tool_calls or []:
            lines.append(
                f"[tool_call:{call.function.name}] {call.function.arguments}"
            )
    return "\n".join(lines)


def _latest_user_prompt(messages: list[ChatMessage]) -> str:
    for message in reversed(messages):
        if message.role == "user":
            return message.text
    raise HTTPException(
        status_code=400,
        detail={
            "error": "missing_user_message",
            "message": "At least one user message is required.",
        },
    )


@router.post("/analyze")
async def analyze_request(
    payload: AnalyzeRequest,
    principal: Principal = Depends(enforce_data_plane_rate_limit),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    separated = separate_instruction_and_data(payload.prompt, payload.external_context)
    org_id = principal.org_id

    checks = {
        "prompt_blacklist": _decision_payload(
            inspect_prompt(separated["trusted_instruction"], db, org_id)
        ),
        "external_blacklist": _decision_payload(
            inspect_prompt(separated["untrusted_data"], db, org_id)
        ),
        "semantic_prompt": _decision_payload(
            semantic_intent_check(separated["trusted_instruction"])
        ),
        "semantic_external": _decision_payload(
            semantic_intent_check(separated["untrusted_data"])
        ),
        "permission_control": _decision_payload(
            permission_control(
                payload.tool_name,
                payload.parameters,
                db,
                org_id,
                unknown_tool_allowed=_unknown_tool_allowed(),
            )
        ),
        "behavior_risk": _decision_payload(
            behavior_risk_check(
                payload.prompt,
                payload.external_context,
                payload.tool_name,
                payload.parameters,
            )
        ),
        "custom_rules": _decision_payload(
            custom_prompt_check(
                f"{payload.prompt}\n{payload.external_context or ''}".strip(), db, org_id
            )
        ),
    }

    blocked_checks = [
        {"name": name, **decision}
        for name, decision in checks.items()
        if not bool(decision["allowed"])
    ]
    final_score = max([0.0, *[float(item["risk_score"]) for item in checks.values()]])
    final_category = blocked_checks[0]["category"] if blocked_checks else "none"
    final_recommended_action = (
        blocked_checks[0]["recommended_action"] if blocked_checks else "allow"
    )

    return {
        "decision": "blocked" if blocked_checks else "allowed",
        "risk_score": final_score,
        "category": final_category,
        "recommended_action": final_recommended_action,
        "blocked_checks": blocked_checks,
        "checks": checks,
        "separation": separated,
    }


@router.get("/models")
async def list_models(
    principal: Principal = Depends(enforce_data_plane_rate_limit),
) -> dict[str, Any]:
    """OpenAI-compatible model listing so SDKs can point base_url here.

    Returns the configured upstream model plus the simulated model when
    simulated responses are enabled; de-duplicated and order-stable.
    """
    candidates: list[str] = []
    upstream_model = _env_text("SHADOW_AGENT_UPSTREAM_MODEL")
    if upstream_model:
        candidates.append(upstream_model)
    if _allow_simulated_responses():
        candidates.append("shadow-agent-simulated")

    seen: set[str] = set()
    data: list[dict[str, Any]] = []
    for model in candidates:
        if model in seen:
            continue
        seen.add(model)
        data.append(
            {
                "id": model,
                "object": "model",
                "created": 0,
                "owned_by": "shadow-agent",
            }
        )
    return {"object": "list", "data": data}


@router.post(
    "/chat/completions",
    response_model=None,
    responses={200: {"content": {"text/event-stream": {"schema": {"type": "string"}}}}},
)
async def chat_completions(
    payload: ChatCompletionRequest,
    request: Request,
    principal: Principal = Depends(enforce_data_plane_rate_limit),
    db: Session = Depends(get_db),
) -> dict[str, Any] | StreamingResponse:
    request_id = (
        sanitize_request_id(request.headers.get("x-request-id")) or str(uuid.uuid4())
    )
    started_at = time.perf_counter()
    org_id = principal.org_id
    prompt = _latest_user_prompt(payload.messages)
    conversation_text = _conversation_text(payload.messages)

    require_model_input(prompt, conversation_text)
    tool_source = (
        "tool_calls"
        if any(message.tool_calls for message in payload.messages)
        else "legacy_fields"
    )
    separated = enforce_request_security(
        request_id=request_id,
        model=payload.model,
        principal=principal,
        db=db,
        prompt=prompt,
        conversation_text=conversation_text,
        external_context=payload.external_context,
        tool_invocations=payload.tool_invocations(),
        tool_source=tool_source,
    )

    latency_ms = round((time.perf_counter() - started_at) * 1000, 3)
    logger.info(
        "ShadowAgent allowed request_id=%s latency_ms=%.3f model=%s",
        request_id,
        latency_ms,
        payload.model,
    )

    if payload.stream:
        if _upstream_proxy_enabled():
            usage_identity = identity_for_principal(
                principal,
                request_id=request_id,
                endpoint="chat",
                model=_resolved_upstream_model(payload.model),
            )
            return await _stream_upstream_response(
                payload,
                request_id=request_id,
                separated=separated,
                db=db,
                org_id=org_id,
                usage_identity=usage_identity,
            )
        if not _allow_simulated_responses():
            raise HTTPException(
                status_code=503,
                detail={
                    "error": "streaming_requires_upstream",
                    "message": "Streaming mode requires a configured upstream LLM provider.",
                },
            )

    if _upstream_proxy_enabled():
        upstream_model = _resolved_upstream_model(payload.model)
        upstream_response = await _forward_to_upstream(
            payload,
            request_id=request_id,
            separated=separated,
        )
        apply_response_dlp(
            upstream_response,
            request_id=request_id,
            db=db,
            details={"model": payload.model, "principal": principal.subject, "mode": "proxy"},
            org_id=org_id,
        )
        record_usage(
            identity_for_principal(
                principal,
                request_id=request_id,
                endpoint="chat",
                model=upstream_model,
            ),
            upstream_response.get("usage"),
        )
        return _attach_shadow_agent_metadata(
            upstream_response,
            request_id=request_id,
            latency_ms=latency_ms,
            upstream_model=upstream_model,
        )

    if not _allow_simulated_responses():
        raise HTTPException(
            status_code=503,
            detail={
                "error": "upstream_not_configured",
                "message": (
                    "Configure SHADOW_AGENT_UPSTREAM_BASE_URL or "
                    "SHADOW_AGENT_UPSTREAM_CHAT_COMPLETIONS_URL to enable real LLM proxying. "
                    "Set SHADOW_AGENT_ALLOW_SIMULATED_RESPONSES=true only for local demos."
                ),
            },
        )

    completion = {
        "id": f"chatcmpl-shadow-{request_id}",
        "object": "chat.completion",
        "created": int(time.time()),
        "model": payload.model,
        "shadow_agent": {
            "request_id": request_id,
            "decision": "allowed",
            "mode": "simulated",
            "latency_ms": latency_ms,
            "checks": {
                "instruction_data_separation": "applied",
                "semantic_intent": "allowed",
                "permission_control": "allowed",
                "behavior_risk": "allowed",
            },
        },
        "choices": [
            {
                "index": 0,
                "message": {
                    "role": "assistant",
                    "content": "ShadowAgent allowed this request. This is a simulated response. No upstream model was called.",
                },
                "finish_reason": "stop",
            }
        ],
    }
    if payload.stream:
        return StreamingResponse(
            simulated_events(completion),
            media_type="text/event-stream",
            headers={"X-Shadow-Agent-Mode": "simulated", "Cache-Control": "no-cache"},
        )
    return completion
