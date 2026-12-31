"""Token usage accounting and estimated cost per model / key / organization.

Usage is extracted from successful upstream responses (buffered and streamed)
for every protocol the gateway proxies — chat completions, OpenAI Responses,
Anthropic Messages — and stored as one ``UsageRecord`` per response. Only
identifiers are persisted (org, key id + prefix, endpoint, model); prompts and
completions are never stored here.

Costs are priced from ``SHADOW_AGENT_MODEL_PRICING`` (JSON::

    {"gpt-4o": {"input_per_million": 2.5, "output_per_million": 10.0}}

, USD per million tokens). A model without a configured price gets
``estimated_cost = NULL`` — "unknown", never "free". Blocked / failed requests
are not recorded (no upstream completion was delivered).
"""

from __future__ import annotations

import json
import logging
import math
import os
from dataclasses import dataclass
from typing import Any

from app.controls import Principal
from app.metrics import record_usage_metrics
from database import SessionLocal
from models import UsageRecord

logger = logging.getLogger("shadow_agent.usage")

USAGE_ENDPOINTS = ("chat", "responses", "messages")
_MAX_MODEL_CHARS = 120
_MAX_KEY_PREFIX_CHARS = 64


@dataclass(frozen=True, slots=True)
class UsageIdentity:
    request_id: str
    org_id: int | None
    endpoint: str
    model: str
    api_key_id: int | None = None
    key_prefix: str = ""


def identity_for_principal(
    principal: Principal,
    *,
    request_id: str,
    endpoint: str,
    model: str,
) -> UsageIdentity:
    return UsageIdentity(
        request_id=request_id,
        org_id=principal.org_id,
        endpoint=endpoint if endpoint in USAGE_ENDPOINTS else "chat",
        model=(model or "")[:_MAX_MODEL_CHARS],
        api_key_id=principal.api_key_id,
        key_prefix=(principal.key_prefix or "")[:_MAX_KEY_PREFIX_CHARS],
    )


def _non_negative_int(value: Any) -> int | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if not math.isfinite(value) or value < 0:
        return None
    return int(value)


def normalize_usage(
    endpoint: str, usage: Any
) -> tuple[int, int, int] | None:
    """Map a provider usage object to ``(prompt, completion, total)`` tokens.

    - chat: ``prompt_tokens`` / ``completion_tokens`` / ``total_tokens``
    - responses: ``input_tokens`` / ``output_tokens`` / ``total_tokens``
    - messages: ``input_tokens`` / ``output_tokens`` (total = input + output)
    """
    if not isinstance(usage, dict):
        return None
    if endpoint == "chat":
        prompt = _non_negative_int(usage.get("prompt_tokens"))
        completion = _non_negative_int(usage.get("completion_tokens"))
        total = _non_negative_int(usage.get("total_tokens"))
    else:
        prompt = _non_negative_int(usage.get("input_tokens"))
        completion = _non_negative_int(usage.get("output_tokens"))
        total = _non_negative_int(usage.get("total_tokens"))
    if prompt is None and completion is None and total is None:
        return None
    prompt = prompt or 0
    completion = completion or 0
    total = total if total is not None else prompt + completion
    if total < prompt + completion:
        total = prompt + completion
    return prompt, completion, total


def model_pricing() -> dict[str, dict[str, float]]:
    """Parse ``SHADOW_AGENT_MODEL_PRICING``; invalid input is ignored loudly."""
    raw = os.getenv("SHADOW_AGENT_MODEL_PRICING", "").strip()
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
    except ValueError:
        logger.warning("Invalid SHADOW_AGENT_MODEL_PRICING (not JSON); no costs estimated.")
        return {}
    if not isinstance(parsed, dict):
        logger.warning("Invalid SHADOW_AGENT_MODEL_PRICING (expected an object); ignored.")
        return {}
    pricing: dict[str, dict[str, float]] = {}
    for model, entry in parsed.items():
        if not isinstance(entry, dict):
            continue
        try:
            input_price = float(entry.get("input_per_million", 0) or 0)
            output_price = float(entry.get("output_per_million", 0) or 0)
        except (TypeError, ValueError):
            logger.warning("Invalid pricing entry for model %r; skipped.", model)
            continue
        if not (math.isfinite(input_price) and math.isfinite(output_price)):
            logger.warning("Non-finite pricing entry for model %r; skipped.", model)
            continue
        pricing[str(model)] = {
            "input_per_million": max(0.0, input_price),
            "output_per_million": max(0.0, output_price),
        }
    return pricing


def estimate_cost_usd(
    model: str, prompt_tokens: int, completion_tokens: int
) -> float | None:
    """Estimated USD cost, or ``None`` when the model has no configured price."""
    price = model_pricing().get(model)
    if price is None:
        return None
    cost = (
        prompt_tokens / 1_000_000 * price["input_per_million"]
        + completion_tokens / 1_000_000 * price["output_per_million"]
    )
    return round(cost, 8)


def record_usage(
    identity: UsageIdentity | None,
    usage: Any,
    *,
    endpoint: str | None = None,
) -> None:
    """Persist one usage row and bump Prometheus counters. Never raises."""
    if identity is None:
        return
    resolved_endpoint = endpoint or identity.endpoint
    try:
        normalized = normalize_usage(resolved_endpoint, usage)
        if normalized is None:
            return
        prompt_tokens, completion_tokens, total_tokens = normalized
        cost = estimate_cost_usd(identity.model, prompt_tokens, completion_tokens)
        record_usage_metrics(
            endpoint=resolved_endpoint,
            model=identity.model,
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            estimated_cost=cost,
        )
        db = SessionLocal()
        try:
            db.add(
                UsageRecord(
                    org_id=identity.org_id,
                    request_id=identity.request_id[:96],
                    api_key_id=identity.api_key_id,
                    key_prefix=identity.key_prefix,
                    endpoint=resolved_endpoint,
                    model=identity.model[:_MAX_MODEL_CHARS],
                    prompt_tokens=prompt_tokens,
                    completion_tokens=completion_tokens,
                    total_tokens=total_tokens,
                    estimated_cost=cost,
                )
            )
            db.commit()
        finally:
            db.close()
        # Budget aggregates are cached per process; drop them so the next
        # budget check on this replica sees the freshly recorded usage.
        from app.budgets import invalidate_budget_cache

        invalidate_budget_cache()
    except Exception:
        # Accounting must never turn a delivered model response into a 500.
        logger.exception(
            "Failed to record usage for request_id=%s endpoint=%s",
            identity.request_id,
            resolved_endpoint,
        )
