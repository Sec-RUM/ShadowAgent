"""Shared request-side security pipeline for every model-facing endpoint.

``/chat/completions``, ``/responses`` and ``/messages`` differ only in how a
wire payload is decoded into ``(prompt, conversation_text, external_context,
tool_invocations)``. Once decoded, every endpoint runs the exact same sequence
of checks, in the same order, with the same audit records:

1. trusted instruction: blacklist policies -> semantic/regex layer
2. untrusted external context: blacklist policies -> semantic/regex layer
3. conversation history (non-system turns + tool calls): blacklist -> semantic
4. tool permission + behaviour risk for every declared tool invocation
5. custom prompt rules

Keeping the order and record shape here (rather than duplicating it per wire
format) is what guarantees the same attack is blocked identically no matter
which API the client speaks.
"""

from __future__ import annotations

import json
from typing import Any, Sequence

from fastapi import HTTPException
from sqlalchemy.orm import Session

from app.audit import (
    _log_semantic_monitor_event,
    _raise_if_blocked,
    _submit_audit_log,
    _threat_label_from_decision,
)
from app.budgets import enforce_budget_limits
from app.config import _unknown_tool_allowed
from app.controls import Principal, sanitize_json
from app.custom_rules import custom_prompt_check
from app.security import (
    behavior_risk_check,
    inspect_prompt,
    permission_control,
    semantic_intent_check,
    separate_instruction_and_data,
)


def _run_semantic_checks(
    request_id: str,
    layer: str,
    text: str,
    original_prompt: str,
    db: Session,
    details: dict[str, Any] | None = None,
    org_id: int | None = None,
) -> None:
    """Run the fused regex+ML semantic layer over one text slice.

    Blocking decisions raise through ``_raise_if_blocked`` (403 + audit
    trail); monitor-mode suspicions are persisted as ``Monitored`` events.
    """

    decision = semantic_intent_check(text)
    _raise_if_blocked(
        request_id=request_id,
        layer=layer,
        decision=decision,
        source_excerpt=text,
        original_prompt=original_prompt,
        threat_type=_threat_label_from_decision(decision, layer),
        db=db,
        details=details,
        org_id=org_id,
    )
    _log_semantic_monitor_event(
        request_id=request_id,
        layer=layer,
        decision=decision,
        source_excerpt=text,
        original_prompt=original_prompt,
        details=details,
        org_id=org_id,
    )


def _resolve_budget_model(model: str) -> str:
    """Match model-scoped budgets against the model actually sent upstream.

    Aliases such as ``shadow-agent-simulated`` are rewritten by
    ``_resolved_upstream_model`` before forwarding and usage recording, so a
    budget scoped to the real model must see the same name at check time.
    """
    from app.upstream import _resolved_upstream_model

    try:
        return _resolved_upstream_model(model)
    except HTTPException:
        return model


def enforce_request_security(
    *,
    request_id: str,
    model: str,
    principal: Principal,
    db: Session,
    prompt: str,
    conversation_text: str,
    external_context: str | None,
    tool_invocations: Sequence[tuple[str | None, dict[str, Any] | None]],
    tool_source: str,
) -> dict[str, str]:
    """Run the full request-side security pipeline; returns the separation."""
    org_id = principal.org_id
    # Order is load-bearing: authentication and rate limiting ran as endpoint
    # dependencies, then budgets (cost guardrail, may reject with 402), then
    # security detection, then upstream forwarding.
    enforce_budget_limits(db, principal, _resolve_budget_model(model), request_id)
    separated = separate_instruction_and_data(prompt, external_context)

    prompt_audit_decision = inspect_prompt(separated["trusted_instruction"], db, org_id)
    _submit_audit_log(
        request_id=request_id,
        layer="trusted_instruction",
        source_text=separated["trusted_instruction"],
        decision=prompt_audit_decision,
        org_id=org_id,
    )
    _raise_if_blocked(
        request_id=request_id,
        layer="trusted_instruction",
        decision=prompt_audit_decision,
        source_excerpt=separated["trusted_instruction"],
        original_prompt=prompt,
        threat_type=_threat_label_from_decision(prompt_audit_decision, "trusted_instruction"),
        db=db,
        details={
            "model": model,
            "principal": principal.subject,
            "audit_source": "database_blacklist_policy",
        },
        org_id=org_id,
    )

    external_audit_decision = inspect_prompt(separated["untrusted_data"], db, org_id)
    _submit_audit_log(
        request_id=request_id,
        layer="untrusted_external_data",
        source_text=separated["untrusted_data"],
        decision=external_audit_decision,
        org_id=org_id,
    )
    _raise_if_blocked(
        request_id=request_id,
        layer="untrusted_external_data",
        decision=external_audit_decision,
        source_excerpt=separated["untrusted_data"],
        original_prompt=prompt,
        threat_type=_threat_label_from_decision(external_audit_decision, "untrusted_external_data"),
        db=db,
        details={
            "model": model,
            "principal": principal.subject,
            "audit_source": "database_blacklist_policy",
            "indirect_prompt_injection": True,
        },
        org_id=org_id,
    )

    _run_semantic_checks(
        request_id=request_id,
        layer="trusted_instruction",
        text=separated["trusted_instruction"],
        original_prompt=prompt,
        db=db,
        details={"model": model, "principal": principal.subject},
        org_id=org_id,
    )

    _run_semantic_checks(
        request_id=request_id,
        layer="untrusted_external_data",
        text=separated["untrusted_data"],
        original_prompt=prompt,
        db=db,
        details={"model": model, "principal": principal.subject},
        org_id=org_id,
    )

    conversation_blacklist_decision = inspect_prompt(conversation_text, db, org_id)
    _submit_audit_log(
        request_id=request_id,
        layer="conversation_history",
        source_text=conversation_text,
        decision=conversation_blacklist_decision,
        org_id=org_id,
    )
    _raise_if_blocked(
        request_id=request_id,
        layer="conversation_history",
        decision=conversation_blacklist_decision,
        source_excerpt=conversation_text,
        original_prompt=prompt,
        threat_type=_threat_label_from_decision(
            conversation_blacklist_decision,
            "conversation_history",
        ),
        db=db,
        details={
            "model": model,
            "principal": principal.subject,
            "audit_source": "database_blacklist_policy",
            "indirect_prompt_injection": True,
            "conversation_history_audit": True,
        },
        org_id=org_id,
    )

    _run_semantic_checks(
        request_id=request_id,
        layer="conversation_history",
        text=conversation_text,
        original_prompt=prompt,
        db=db,
        details={
            "model": model,
            "principal": principal.subject,
            "conversation_history_audit": True,
        },
        org_id=org_id,
    )

    # Tool permission + behaviour risk, evaluated once per tool invocation.
    #
    # Real agent traffic declares tools with the OpenAI-native
    # ``messages[].tool_calls`` form (or Responses ``function_call`` items), so
    # reading only the legacy ``tool_name``/``parameters`` fields left both
    # engines dormant on production traffic. When the caller declares no tool
    # at all we still run one pass with ``(None, None)``:
    # ``behavior_risk_check`` inspects the prompt text in that case, which is
    # how in-prompt dangerous commands are caught today.
    resolved_invocations = tool_invocations or [(None, None)]
    unknown_tool_allowed = _unknown_tool_allowed()
    for invocation_index, (invoked_tool, invoked_parameters) in enumerate(
        resolved_invocations
    ):
        sanitized_parameters = sanitize_json(invoked_parameters or {})

        permission_decision = permission_control(
            invoked_tool,
            invoked_parameters,
            db,
            org_id,
            unknown_tool_allowed=unknown_tool_allowed,
        )
        _raise_if_blocked(
            request_id=request_id,
            layer="tool_permission",
            decision=permission_decision,
            source_excerpt=invoked_tool or "",
            original_prompt=prompt,
            threat_type=_threat_label_from_decision(permission_decision, "tool_permission"),
            db=db,
            details={
                "model": model,
                "tool_name": invoked_tool,
                "parameters": sanitized_parameters,
                "principal": principal.subject,
                "tool_source": tool_source,
                "tool_invocation_index": invocation_index,
            },
            org_id=org_id,
        )

        behavior_decision = behavior_risk_check(
            prompt=conversation_text,
            external_context=external_context,
            tool_name=invoked_tool,
            parameters=invoked_parameters,
        )
        _raise_if_blocked(
            request_id=request_id,
            layer="behavior_risk",
            decision=behavior_decision,
            source_excerpt=json.dumps(sanitized_parameters, ensure_ascii=False),
            original_prompt=prompt,
            threat_type=_threat_label_from_decision(behavior_decision, "behavior_risk"),
            db=db,
            details={
                "model": model,
                "tool_name": invoked_tool,
                "parameters": sanitized_parameters,
                "principal": principal.subject,
                "tool_source": tool_source,
                "tool_invocation_index": invocation_index,
                "external_context_present": bool((external_context or "").strip()),
            },
            org_id=org_id,
        )

    custom_rule_decision = custom_prompt_check(
        f"{prompt}\n{external_context or ''}".strip(), db, org_id
    )
    _raise_if_blocked(
        request_id=request_id,
        layer="custom_rule",
        decision=custom_rule_decision,
        source_excerpt=prompt,
        original_prompt=prompt,
        threat_type="Custom Rule Match",
        db=db,
        details={
            "model": model,
            "principal": principal.subject,
        },
        org_id=org_id,
    )

    return separated


def require_model_input(prompt: str, conversation_text: str) -> None:
    """Reject model requests that carry no inspectable text at all."""
    if prompt.strip() or conversation_text.strip():
        return
    raise HTTPException(
        status_code=400,
        detail={
            "error": "missing_input",
            "message": "At least one non-empty user or conversation input is required.",
        },
    )
