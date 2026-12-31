"""OpenAI Responses API compatibility: ``POST /api/v1/responses``.

Clients that speak the Responses API (``base_url = http://host/api/v1``) get
the exact same request-side pipeline as chat completions — injection detection,
custom rules, tool permission/behaviour checks — plus response-side DLP over
``output[].content[].text`` and ``function_call.arguments``, both for buffered
responses and for SSE streams (including the ``*.done`` / ``response.completed``
events that repeat the full text).
"""

from __future__ import annotations

import logging
import time
import uuid
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Session

from app.config import _allow_simulated_responses, _upstream_proxy_enabled
from app.controls import Principal, sanitize_request_id
from app.dlp import apply_response_dlp
from app.pipeline import enforce_request_security, require_model_input
from app.rate_limits import enforce_data_plane_rate_limit
from app.schemas import ResponsesRequest
from app.streaming import simulated_responses_events
from app.upstream import (
    _attach_shadow_agent_metadata,
    _forward_responses_to_upstream,
    _resolved_upstream_model,
    _stream_responses_upstream,
)
from app.usage import identity_for_principal, record_usage
from database import get_db

logger = logging.getLogger("shadow_agent.gateway")

router = APIRouter(prefix="/api/v1", tags=["gateway"])

SIMULATED_RESPONSE_TEXT = (
    "ShadowAgent allowed this request. This is a simulated response. "
    "No upstream model was called."
)


def _simulated_response(
    payload: ResponsesRequest, *, request_id: str, latency_ms: float
) -> dict[str, Any]:
    return {
        "id": f"resp-shadow-{request_id}",
        "object": "response",
        "created_at": int(time.time()),
        "status": "completed",
        "model": payload.model,
        "output": [
            {
                "id": f"msg-shadow-{request_id}",
                "type": "message",
                "status": "completed",
                "role": "assistant",
                "content": [
                    {
                        "type": "output_text",
                        "text": SIMULATED_RESPONSE_TEXT,
                        "annotations": [],
                    }
                ],
            }
        ],
        "usage": {"input_tokens": 0, "output_tokens": 0, "total_tokens": 0},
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
    }


@router.post(
    "/responses",
    response_model=None,
    responses={200: {"content": {"text/event-stream": {"schema": {"type": "string"}}}}},
)
async def create_response(
    payload: ResponsesRequest,
    request: Request,
    principal: Principal = Depends(enforce_data_plane_rate_limit),
    db: Session = Depends(get_db),
) -> dict[str, Any] | StreamingResponse:
    request_id = (
        sanitize_request_id(request.headers.get("x-request-id")) or str(uuid.uuid4())
    )
    started_at = time.perf_counter()
    org_id = principal.org_id
    prompt = payload.latest_user_text()
    conversation_text = payload.conversation_text()
    require_model_input(prompt, conversation_text)

    tool_invocations = payload.tool_invocations()
    separated = enforce_request_security(
        request_id=request_id,
        model=payload.model,
        principal=principal,
        db=db,
        prompt=prompt,
        conversation_text=conversation_text,
        external_context=payload.external_context,
        tool_invocations=tool_invocations,
        tool_source="function_call_items" if tool_invocations else "none",
    )

    latency_ms = round((time.perf_counter() - started_at) * 1000, 3)
    logger.info(
        "ShadowAgent allowed request_id=%s latency_ms=%.3f model=%s endpoint=responses",
        request_id,
        latency_ms,
        payload.model,
    )

    if payload.stream:
        if _upstream_proxy_enabled():
            usage_identity = identity_for_principal(
                principal,
                request_id=request_id,
                endpoint="responses",
                model=_resolved_upstream_model(payload.model),
            )
            return await _stream_responses_upstream(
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
        return StreamingResponse(
            simulated_responses_events(
                _simulated_response(payload, request_id=request_id, latency_ms=latency_ms)
            ),
            media_type="text/event-stream",
            headers={"X-Shadow-Agent-Mode": "simulated", "Cache-Control": "no-cache"},
        )

    if _upstream_proxy_enabled():
        upstream_model = _resolved_upstream_model(payload.model)
        upstream_response = await _forward_responses_to_upstream(
            payload,
            request_id=request_id,
            separated=separated,
        )
        apply_response_dlp(
            upstream_response,
            request_id=request_id,
            db=db,
            details={
                "model": payload.model,
                "principal": principal.subject,
                "mode": "proxy",
                "endpoint": "responses",
            },
            org_id=org_id,
        )
        record_usage(
            identity_for_principal(
                principal,
                request_id=request_id,
                endpoint="responses",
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
                    "SHADOW_AGENT_UPSTREAM_RESPONSES_URL to enable Responses API proxying. "
                    "Set SHADOW_AGENT_ALLOW_SIMULATED_RESPONSES=true only for local demos."
                ),
            },
        )

    return _simulated_response(payload, request_id=request_id, latency_ms=latency_ms)
