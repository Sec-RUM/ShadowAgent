"""Budget and quota governance: soft-threshold alerts and hard-limit rejection.

A ``BudgetPolicy`` matches traffic by optional organization / API key / model
selectors (``NULL`` = any) and caps usage per UTC day or calendar month on
tokens and/or estimated USD cost. ``enforce_budget_limits`` runs inside the
request pipeline *after* authentication and rate limiting and *before* the
security detection layers and upstream forwarding:

- reaching a hard limit rejects the request with ``BudgetExceeded`` (HTTP 402,
  ``dimension="budget"``), writes an ``AuditLog`` row and bumps the rejection
  metric;
- crossing ``soft_threshold_percent`` emits one alert per budget per period
  (``AlertEvent`` + webhook). The claim is an atomic conditional UPDATE on
  ``budget_policies.last_soft_alert_period`` so concurrent replicas cannot both
  alert for the same period.

Aggregates read ``usage_records`` for the current period through a short
in-process TTL cache (``SHADOW_AGENT_BUDGET_CACHE_SECONDS``, default 5s, ``0``
disables); ``record_usage`` and budget CRUD invalidate it locally.

Consistency boundary: usage is accounted *after* a model response is delivered,
and each replica caches aggregates for up to the TTL. A request can therefore
overshoot a hard limit by one response (or roughly TTL worth of concurrent
traffic on other replicas) before the next check rejects. Budgets are a cost
guardrail with eventual enforcement, not an exact pre-charge ledger.
"""

from __future__ import annotations

import json
import logging
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import case, func, or_
from sqlalchemy.orm import Session

from app.alerts import enqueue_alert
from app.config import _budget_cache_seconds
from app.controls import Principal, redact_text, sanitize_json
from app.metrics import (
    record_budget_rejected,
    record_budget_soft_alert,
    record_budget_usage_ratio,
)
from app.utils import _utc_timestamp, utc_now
from models import AlertEvent, AuditLog, BudgetPolicy, UsageRecord

logger = logging.getLogger("shadow_agent.budgets")

_PERIODS = frozenset({"day", "month"})
_SOFT_ALERT_TITLE = "Budget threshold reached"


@dataclass(frozen=True, slots=True)
class BudgetUsage:
    tokens: int
    cost_usd: float | None
    unpriced_requests: int


@dataclass(frozen=True, slots=True)
class BudgetStatus:
    period_key: str
    period_start: datetime
    period_end: datetime
    tokens_used: int
    cost_usd_used: float | None
    unpriced_requests: int
    token_usage_percent: float | None
    cost_usage_percent: float | None
    soft_threshold_reached: bool
    hard_limit_exceeded: bool


class BudgetExceeded(Exception):
    """Raised when a request would exceed a budget's hard limit."""

    def __init__(
        self,
        *,
        policy: BudgetPolicy,
        limit_dimension: str,
        used: float,
        limit: float,
        retry_after_seconds: int,
        period: str,
        period_key: str,
        reset_at: datetime,
        request_id: str,
    ) -> None:
        self.retry_after_seconds = max(1, int(retry_after_seconds))
        self.budget_id = policy.id
        self.budget_name = policy.name
        self.limit_dimension = limit_dimension
        self.used = used
        self.limit = limit
        self.period = period
        self.period_key = period_key
        self.reset_at = reset_at
        self.request_id = request_id
        self.detail: dict[str, Any] = {
            "error": "budget_exceeded",
            "message": (
                f"Budget '{policy.name}' has reached its {period} {limit_dimension} limit."
            ),
            "dimension": "budget",
            "budget_id": policy.id,
            "budget_name": policy.name,
            "limit_dimension": limit_dimension,
            "used": used,
            "limit": limit,
            "period": period,
            "period_key": period_key,
            "reset_at": _utc_timestamp(reset_at),
            "request_id": request_id,
        }
        super().__init__(self.detail["message"])


def _utc_now() -> datetime:
    """Current naive UTC time (monkeypatch point for period rollover tests)."""
    return utc_now()


def period_bounds(period: str, now: datetime) -> tuple[str, datetime, datetime]:
    """Return ``(period_key, start, end)`` for the UTC day/month containing ``now``."""
    if period == "day":
        start = now.replace(hour=0, minute=0, second=0, microsecond=0)
        end = start + timedelta(days=1)
        return f"day:{start.strftime('%Y-%m-%d')}", start, end
    if period == "month":
        start = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
        if start.month == 12:
            end = start.replace(year=start.year + 1, month=1)
        else:
            end = start.replace(month=start.month + 1)
        return f"month:{start.strftime('%Y-%m')}", start, end
    raise ValueError(f"Unsupported budget period: {period!r}")


# --- short-TTL aggregate cache ----------------------------------------------

_cache_lock = threading.Lock()
_usage_cache: dict[
    tuple[int | None, int | None, str | None, str], tuple[float, BudgetUsage]
] = {}


def invalidate_budget_cache() -> None:
    """Drop every cached period aggregate (called on usage writes / CRUD)."""
    with _cache_lock:
        _usage_cache.clear()


def _aggregate_usage(
    db: Session,
    *,
    org_id: int | None,
    api_key_id: int | None,
    model: str | None,
    start: datetime,
    end: datetime,
) -> BudgetUsage:
    """Sum tokens and priced cost of matching usage rows in ``[start, end)``."""
    query = (
        db.query(
            func.coalesce(func.sum(UsageRecord.total_tokens), 0),
            func.sum(UsageRecord.estimated_cost),
            func.coalesce(
                func.sum(case((UsageRecord.estimated_cost.is_(None), 1), else_=0)),
                0,
            ),
        )
        .filter(
            UsageRecord.created_at >= start,
            UsageRecord.created_at < end,
        )
    )
    if org_id is not None:
        query = query.filter(UsageRecord.org_id == org_id)
    if api_key_id is not None:
        query = query.filter(UsageRecord.api_key_id == api_key_id)
    if model:
        query = query.filter(UsageRecord.model == model)
    tokens, cost, unpriced = query.one()
    return BudgetUsage(
        tokens=int(tokens or 0),
        cost_usd=round(float(cost), 8) if cost is not None else None,
        unpriced_requests=int(unpriced or 0),
    )


def _period_usage(
    db: Session,
    policy: BudgetPolicy,
    period_key: str,
    start: datetime,
    end: datetime,
) -> BudgetUsage:
    cache_key = (policy.org_id, policy.api_key_id, policy.model, period_key)
    ttl = _budget_cache_seconds()
    if ttl > 0:
        now_monotonic = time.monotonic()
        with _cache_lock:
            cached = _usage_cache.get(cache_key)
            if cached is not None and cached[0] > now_monotonic:
                return cached[1]
    usage = _aggregate_usage(
        db,
        org_id=policy.org_id,
        api_key_id=policy.api_key_id,
        model=policy.model,
        start=start,
        end=end,
    )
    if ttl > 0:
        with _cache_lock:
            _usage_cache[cache_key] = (time.monotonic() + ttl, usage)
    return usage


# --- policy evaluation -------------------------------------------------------


def budget_scope_label(policy: BudgetPolicy) -> str:
    """Stable low-cardinality label for the usage-ratio metric."""
    parts: list[str] = []
    if policy.org_id is not None:
        parts.append(f"org:{policy.org_id}")
    if policy.api_key_id is not None:
        parts.append(f"key:{policy.api_key_id}")
    if policy.model:
        parts.append(f"model:{policy.model}")
    return "+".join(parts) or "global"


def _matching_policies(
    db: Session, principal: Principal, model: str
) -> list[BudgetPolicy]:
    org_filter = (
        BudgetPolicy.org_id.is_(None)
        if principal.org_id is None
        else or_(
            BudgetPolicy.org_id.is_(None),
            BudgetPolicy.org_id == principal.org_id,
        )
    )
    key_filter = (
        BudgetPolicy.api_key_id.is_(None)
        if principal.api_key_id is None
        else or_(
            BudgetPolicy.api_key_id.is_(None),
            BudgetPolicy.api_key_id == principal.api_key_id,
        )
    )
    normalized_model = (model or "").strip()
    model_filter = (
        BudgetPolicy.model.is_(None)
        if not normalized_model
        else or_(
            BudgetPolicy.model.is_(None),
            BudgetPolicy.model == normalized_model,
        )
    )
    return (
        db.query(BudgetPolicy)
        .filter(
            BudgetPolicy.enabled.is_(True),
            org_filter,
            key_filter,
            model_filter,
        )
        .order_by(BudgetPolicy.id.asc())
        .all()
    )


def _soft_candidate(
    policy: BudgetPolicy, usage: BudgetUsage
) -> tuple[str, float, float, float] | None:
    """Highest-ratio limit that crossed the soft threshold, or None."""
    candidates: list[tuple[str, float, float, float]] = []
    if policy.token_limit is not None and policy.token_limit > 0:
        candidates.append(
            (
                "tokens",
                float(usage.tokens),
                float(policy.token_limit),
                usage.tokens / policy.token_limit,
            )
        )
    if (
        policy.cost_limit_usd is not None
        and policy.cost_limit_usd > 0
        and usage.cost_usd is not None
    ):
        candidates.append(
            (
                "cost_usd",
                float(usage.cost_usd),
                float(policy.cost_limit_usd),
                usage.cost_usd / policy.cost_limit_usd,
            )
        )
    threshold = max(1, min(100, int(policy.soft_threshold_percent))) / 100.0
    crossed = [candidate for candidate in candidates if candidate[3] >= threshold]
    if not crossed:
        return None
    return max(crossed, key=lambda candidate: candidate[3])


def compute_budget_status(
    db: Session,
    policy: BudgetPolicy,
    *,
    now: datetime | None = None,
) -> BudgetStatus:
    """Current-period usage and thresholds for a policy (read-only)."""
    current = now or _utc_now()
    period_key, start, end = period_bounds(policy.period, current)
    usage = _period_usage(db, policy, period_key, start, end)
    token_percent: float | None = None
    if policy.token_limit is not None and policy.token_limit > 0:
        token_percent = round(usage.tokens / policy.token_limit * 100.0, 2)
    cost_percent: float | None = None
    if (
        policy.cost_limit_usd is not None
        and policy.cost_limit_usd > 0
        and usage.cost_usd is not None
    ):
        cost_percent = round(usage.cost_usd / policy.cost_limit_usd * 100.0, 2)

    soft_reached = False
    hard_exceeded = False
    threshold = max(1, min(100, int(policy.soft_threshold_percent)))
    if token_percent is not None:
        soft_reached = soft_reached or token_percent >= threshold
        hard_exceeded = hard_exceeded or usage.tokens >= int(policy.token_limit or 0)
    if cost_percent is not None and policy.cost_limit_usd is not None and usage.cost_usd is not None:
        soft_reached = soft_reached or cost_percent >= threshold
        hard_exceeded = hard_exceeded or usage.cost_usd >= policy.cost_limit_usd
    return BudgetStatus(
        period_key=period_key,
        period_start=start,
        period_end=end,
        tokens_used=usage.tokens,
        cost_usd_used=usage.cost_usd,
        unpriced_requests=usage.unpriced_requests,
        token_usage_percent=token_percent,
        cost_usage_percent=cost_percent,
        soft_threshold_reached=soft_reached,
        hard_limit_exceeded=hard_exceeded,
    )


def _record_rejection(
    db: Session,
    *,
    policy: BudgetPolicy,
    principal: Principal,
    request_id: str,
    limit_dimension: str,
    used: float,
    limit: float,
    period_key: str,
    usage: BudgetUsage,
) -> None:
    db.add(
        AuditLog(
            org_id=principal.org_id,
            request_id=request_id,
            original_instruction=redact_text(f"budget_exceeded {policy.name}"),
            risk_level="info",
            triggered_rule_name="budget_exceeded",
            intercept_reason=json.dumps(
                sanitize_json(
                    {
                        "error": "budget_exceeded",
                        "budget_id": policy.id,
                        "budget_name": policy.name,
                        "limit_dimension": limit_dimension,
                        "used": used,
                        "limit": limit,
                        "period": policy.period,
                        "period_key": period_key,
                        "tokens_used": usage.tokens,
                        "cost_usd_used": usage.cost_usd,
                        "unpriced_requests": usage.unpriced_requests,
                    }
                ),
                ensure_ascii=False,
            ),
        )
    )
    db.commit()


def _maybe_emit_soft_alert(
    db: Session,
    *,
    policy: BudgetPolicy,
    principal: Principal,
    request_id: str,
    period_key: str,
    usage: BudgetUsage,
) -> None:
    candidate = _soft_candidate(policy, usage)
    if candidate is None:
        return
    limit_dimension, used, limit, ratio = candidate
    # Atomic claim: only the first request (or replica) for this period wins.
    claimed = (
        db.query(BudgetPolicy)
        .filter(
            BudgetPolicy.id == policy.id,
            or_(
                BudgetPolicy.last_soft_alert_period.is_(None),
                BudgetPolicy.last_soft_alert_period != period_key,
            ),
        )
        .update(
            {BudgetPolicy.last_soft_alert_period: period_key},
            synchronize_session=False,
        )
    )
    if not claimed:
        # Release the write lock SQLite/PostgreSQL took for the conditional
        # UPDATE even though it matched no row; the request session stays open
        # until the response is delivered and record_usage writes on its own
        # connection.
        db.commit()
        return

    usage_percent = round(ratio * 100.0, 2)
    details = sanitize_json(
        {
            "budget_id": policy.id,
            "budget_name": policy.name,
            "dimension": "budget",
            "limit_dimension": limit_dimension,
            "period": policy.period,
            "period_key": period_key,
            "used": used,
            "limit": limit,
            "usage_percent": usage_percent,
            "soft_threshold_percent": int(policy.soft_threshold_percent),
            "unpriced_requests": usage.unpriced_requests,
        }
    )
    summary = (
        f"Budget '{policy.name}' reached {usage_percent:g}% of its "
        f"{policy.period} {limit_dimension} limit."
    )
    db.add(
        AlertEvent(
            org_id=principal.org_id,
            request_id=request_id,
            severity="medium",
            channel="console",
            title=_SOFT_ALERT_TITLE,
            summary=summary,
            status="triggered",
            details=json.dumps(details, ensure_ascii=False),
        )
    )
    db.commit()
    record_budget_soft_alert()
    logger.warning(
        "ShadowAgent budget soft threshold request_id=%s budget_id=%s name=%s "
        "dimension=%s period=%s used=%s limit=%s percent=%.2f",
        request_id,
        policy.id,
        policy.name,
        limit_dimension,
        policy.period,
        used,
        limit,
        usage_percent,
    )
    enqueue_alert(
        {
            "type": "budget_threshold",
            "alert_id": f"budget-soft:{policy.id}:{period_key}",
            "org_id": principal.org_id,
            "request_id": request_id,
            "threat_type": "Budget Threshold",
            "category": "budget",
            "layer": "budget",
            "action_taken": "Alerted",
            "reason": summary,
            "budget_id": policy.id,
            "budget_name": policy.name,
            "dimension": "budget",
            "limit_dimension": limit_dimension,
            "period": policy.period,
            "period_key": period_key,
            "used": used,
            "limit": limit,
            "usage_percent": usage_percent,
            "ts": time.time(),
        }
    )


def enforce_budget_limits(
    db: Session,
    principal: Principal,
    model: str,
    request_id: str,
) -> None:
    """Reject or alert on every budget policy matching this request's identity."""
    policies = _matching_policies(db, principal, model)
    if not policies:
        return
    now = _utc_now()
    for policy in policies:
        period_key, start, end = period_bounds(policy.period, now)
        usage = _period_usage(db, policy, period_key, start, end)
        scope = budget_scope_label(policy)
        if policy.token_limit is not None and policy.token_limit > 0:
            record_budget_usage_ratio(
                budget_id=policy.id,
                scope=scope,
                period=policy.period,
                dimension="tokens",
                ratio=usage.tokens / policy.token_limit,
            )
        if (
            policy.cost_limit_usd is not None
            and policy.cost_limit_usd > 0
            and usage.cost_usd is not None
        ):
            record_budget_usage_ratio(
                budget_id=policy.id,
                scope=scope,
                period=policy.period,
                dimension="cost_usd",
                ratio=usage.cost_usd / policy.cost_limit_usd,
            )

        exceeded: tuple[str, float, float] | None = None
        if policy.token_limit is not None and usage.tokens >= policy.token_limit:
            exceeded = ("tokens", float(usage.tokens), float(policy.token_limit))
        elif (
            policy.cost_limit_usd is not None
            and usage.cost_usd is not None
            and usage.cost_usd >= policy.cost_limit_usd
        ):
            exceeded = ("cost_usd", float(usage.cost_usd), float(policy.cost_limit_usd))

        if exceeded is not None:
            limit_dimension, used, limit = exceeded
            record_budget_rejected(dimension=limit_dimension)
            _record_rejection(
                db,
                policy=policy,
                principal=principal,
                request_id=request_id,
                limit_dimension=limit_dimension,
                used=used,
                limit=limit,
                period_key=period_key,
                usage=usage,
            )
            raise BudgetExceeded(
                policy=policy,
                limit_dimension=limit_dimension,
                used=used,
                limit=limit,
                retry_after_seconds=max(1, int((end - now).total_seconds())),
                period=policy.period,
                period_key=period_key,
                reset_at=end,
                request_id=request_id,
            )

        _maybe_emit_soft_alert(
            db,
            policy=policy,
            principal=principal,
            request_id=request_id,
            period_key=period_key,
            usage=usage,
        )
