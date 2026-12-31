"""Usage & cost reporting: ``GET /api/v1/usage/summary``.

Aggregates ``usage_records`` written by ``app.usage.record_usage``. Tenant
isolation is strict: platform principals see every organization, an
org-scoped principal only sees rows owned by its own organization (platform
``org_id IS NULL`` traffic is not folded into a tenant's totals).

``estimated_cost_usd`` is ``NULL`` when no priced usage exists for a group;
``unpriced_requests`` counts responses whose model has no configured price, so
a partial total is never mistaken for a complete one (unpriced is unknown, not
free).
"""

from __future__ import annotations

import csv
import io
from datetime import datetime, timedelta
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response
from sqlalchemy import case, func
from sqlalchemy.orm import Session

from app.controls import Principal, require_admin
from app.monitoring import database_time
from app.tenancy import org_owned_query
from app.utils import _utc_timestamp, utc_now
from database import get_db
from models import UsageRecord

router = APIRouter(prefix="/api/v1/usage", tags=["usage"])

_DEFAULT_WINDOW_DAYS = 7
_EXPORT_ROW_LIMIT = 50_000
_EXPORT_COLUMNS = (
    "created_at",
    "request_id",
    "org_id",
    "api_key_id",
    "key_prefix",
    "endpoint",
    "model",
    "prompt_tokens",
    "completion_tokens",
    "total_tokens",
    "estimated_cost_usd",
)


def _sum_columns() -> tuple[Any, ...]:
    return (
        func.count(UsageRecord.id),
        func.coalesce(func.sum(UsageRecord.prompt_tokens), 0),
        func.coalesce(func.sum(UsageRecord.completion_tokens), 0),
        func.coalesce(func.sum(UsageRecord.total_tokens), 0),
        func.sum(UsageRecord.estimated_cost),
        func.coalesce(
            func.sum(case((UsageRecord.estimated_cost.is_(None), 1), else_=0)), 0
        ),
    )


def _aggregate(row: Any) -> dict[str, Any]:
    requests, prompt, completion, total, cost, unpriced = row
    return {
        "requests": int(requests or 0),
        "prompt_tokens": int(prompt or 0),
        "completion_tokens": int(completion or 0),
        "total_tokens": int(total or 0),
        "estimated_cost_usd": round(float(cost), 8) if cost is not None else None,
        "unpriced_requests": int(unpriced or 0),
    }


@router.get("/summary")
def usage_summary(
    since: datetime | None = None,
    until: datetime | None = None,
    group_limit: Annotated[int, Query(ge=1, le=200)] = 50,
    principal: Principal = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Token and cost totals for a time window, grouped by model/key/organization."""
    end = database_time(until) if until is not None else utc_now()
    start = (
        database_time(since)
        if since is not None
        else end - timedelta(days=_DEFAULT_WINDOW_DAYS)
    )
    if start >= end:
        raise HTTPException(422, detail="since must be earlier than until.")

    query = org_owned_query(db, UsageRecord, principal).filter(
        UsageRecord.created_at >= start,
        UsageRecord.created_at < end,
    )
    totals_row = query.with_entities(*_sum_columns()).one()

    model_rows = (
        query.with_entities(UsageRecord.model, *_sum_columns())
        .group_by(UsageRecord.model)
        .order_by(func.sum(UsageRecord.total_tokens).desc(), UsageRecord.model.asc())
        .limit(group_limit)
        .all()
    )
    key_rows = (
        query.with_entities(UsageRecord.api_key_id, UsageRecord.key_prefix, *_sum_columns())
        .group_by(UsageRecord.api_key_id, UsageRecord.key_prefix)
        .order_by(func.sum(UsageRecord.total_tokens).desc(), UsageRecord.api_key_id.asc())
        .limit(group_limit)
        .all()
    )
    org_rows = (
        query.with_entities(UsageRecord.org_id, *_sum_columns())
        .group_by(UsageRecord.org_id)
        .order_by(func.sum(UsageRecord.total_tokens).desc(), UsageRecord.org_id.asc())
        .limit(group_limit)
        .all()
    )

    return {
        "window": {"since": _utc_timestamp(start), "until": _utc_timestamp(end)},
        "currency": "USD",
        "totals": _aggregate(totals_row),
        "by_model": [
            {"model": row[0], **_aggregate(row[1:])} for row in model_rows
        ],
        "by_key": [
            {
                "api_key_id": row[0],
                "key_prefix": row[1],
                **_aggregate(row[2:]),
            }
            for row in key_rows
        ],
        "by_org": [
            {"org_id": row[0], **_aggregate(row[1:])} for row in org_rows
        ],
    }


@router.get("/export")
def export_usage_csv(
    since: datetime | None = None,
    until: datetime | None = None,
    principal: Principal = Depends(require_admin),
    db: Session = Depends(get_db),
) -> Response:
    """Per-request usage rows as CSV for the same tenant-scoped time window.

    Bounded to ``_EXPORT_ROW_LIMIT`` rows (newest rows beyond the limit are
    omitted and ``X-Shadow-Agent-Truncated: true`` is set). Unpriced rows keep
    ``estimated_cost_usd`` empty rather than ``0`` — unknown is not free.
    """
    end = database_time(until) if until is not None else utc_now()
    start = (
        database_time(since)
        if since is not None
        else end - timedelta(days=_DEFAULT_WINDOW_DAYS)
    )
    if start >= end:
        raise HTTPException(422, detail="since must be earlier than until.")

    rows = (
        org_owned_query(db, UsageRecord, principal)
        .filter(
            UsageRecord.created_at >= start,
            UsageRecord.created_at < end,
        )
        .order_by(UsageRecord.created_at.asc(), UsageRecord.id.asc())
        .limit(_EXPORT_ROW_LIMIT + 1)
        .all()
    )
    truncated = len(rows) > _EXPORT_ROW_LIMIT
    if truncated:
        rows = rows[:_EXPORT_ROW_LIMIT]

    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(_EXPORT_COLUMNS)
    for row in rows:
        writer.writerow(
            [
                _utc_timestamp(row.created_at) or "",
                row.request_id,
                "" if row.org_id is None else row.org_id,
                "" if row.api_key_id is None else row.api_key_id,
                row.key_prefix,
                row.endpoint,
                row.model,
                row.prompt_tokens,
                row.completion_tokens,
                row.total_tokens,
                ""
                if row.estimated_cost is None
                else f"{float(row.estimated_cost):.8f}",
            ]
        )

    filename = (
        f"shadow-agent-usage-{start.strftime('%Y%m%d')}-{end.strftime('%Y%m%d')}.csv"
    )
    headers = {
        "Content-Disposition": f'attachment; filename="{filename}"',
    }
    if truncated:
        headers["X-Shadow-Agent-Truncated"] = "true"
    return Response(
        content=buffer.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers=headers,
    )
