"""Console monitoring: intercept logs, approval workflow, alert events, SSE stream."""

from __future__ import annotations

import asyncio
import json
from datetime import datetime
from typing import Annotated, Any, AsyncIterator

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import StreamingResponse
from sqlalchemy import or_, update
from sqlalchemy.orm import Session

from app.approvals import APPROVAL_TTL
from app.audit import _record_admin_action
from app.auth_helpers import _principal_label
from app.events import subscribe, unsubscribe
from app.monitoring import database_time, descending_page, event_summary
from app.schemas import (
    ApprovalReviewRequest,
    EventSummary,
    EventWindow,
    InterceptLogResponse,
    LogPage,
)
from app.semantic import semantic_status
from app.serializers import _serialize_alert_event, _serialize_approval_request
from app.tenancy import scoped_query
from app.utils import _json_loads_safe, _utc_timestamp, utc_now
from database import get_db
from models import AlertEvent, ApprovalRequest, InterceptLog
from security_controls import Principal, require_admin

router = APIRouter(prefix="/api/v1", tags=["monitoring"])

_SSE_HEARTBEAT_SECONDS = 15.0


@router.get("/semantic-status")
async def get_semantic_status(
    principal: Principal = Depends(require_admin),
) -> dict[str, Any]:
    """Request-side semantic detection runtime status (mode/threshold/model)."""
    return semantic_status()


def _event_visible_to(principal: Principal, event: dict[str, Any]) -> bool:
    """Tenant visibility for live SSE events.

    Platform principals see everything. Org principals see their own
    organization's events plus platform-scope events (``org_id`` None) —
    mirroring ``scoped_query`` semantics for stored rows.
    """
    if principal.org_id is None:
        return True
    event_org = event.get("org_id")
    return event_org is None or event_org == principal.org_id


async def _sse_event_stream(principal: Principal) -> AsyncIterator[str]:
    """Yield `text/event-stream` frames: replay history, then live events."""
    queue = subscribe()
    try:
        while True:
            try:
                event = await asyncio.wait_for(queue.get(), timeout=_SSE_HEARTBEAT_SECONDS)
                if not _event_visible_to(principal, event):
                    continue
                payload = json.dumps(event, ensure_ascii=False, separators=(",", ":"))
                yield f"event: {event.get('type', 'message')}\ndata: {payload}\n\n"
            except asyncio.TimeoutError:
                yield ": ping\n\n"
    finally:
        unsubscribe(queue)


@router.get("/events/stream")
async def stream_security_events(
    principal: Principal = Depends(require_admin),
) -> StreamingResponse:
    """Server-Sent Events stream of real-time intercepts (admin only).

    Clients should use `fetch()` with header-based auth (EventSource cannot
    send Authorization headers). Frames: `event: intercept` with a JSON
    payload; `: ping` comments every 15s as heartbeat.
    """
    return StreamingResponse(
        _sse_event_stream(principal),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",  # disable proxy buffering
        },
    )


@router.get("/logs/summary")
def summarize_intercept_logs(
    window: EventWindow = "24h",
    principal: Principal = Depends(require_admin),
    db: Session = Depends(get_db),
) -> EventSummary:
    """Counts of recorded security events in a rolling UTC window, scoped like /logs."""
    return event_summary(db, principal, window)


@router.get("/logs")
def list_intercept_logs(
    limit: int = 20,
    cursor: Annotated[str | None, Query(max_length=64)] = None,
    since: datetime | None = None,
    until: datetime | None = None,
    action: Annotated[str | None, Query(max_length=32)] = None,
    threat_type: Annotated[str | None, Query(max_length=64)] = None,
    request_id: Annotated[str | None, Query(max_length=96)] = None,
    principal: Principal = Depends(require_admin),
    db: Session = Depends(get_db),
) -> LogPage:
    """Newest first. All filters, including the half-open time range, compose."""
    query = scoped_query(db, InterceptLog, principal)
    if since is not None:
        since = database_time(since)
        query = query.filter(InterceptLog.timestamp >= since)
    if until is not None:
        until = database_time(until)
        query = query.filter(InterceptLog.timestamp < until)
    if since is not None and until is not None and since >= until:
        raise HTTPException(422, detail="since must be earlier than until.")
    if action:
        query = query.filter(InterceptLog.action_taken == action)
    if threat_type:
        query = query.filter(InterceptLog.threat_type == threat_type)
    if request_id:
        query = query.filter(InterceptLog.request_id == request_id)

    logs, next_cursor = descending_page(query, InterceptLog.timestamp, InterceptLog.id, limit, cursor)
    items = []
    for log in logs:
        details = _json_loads_safe(log.details, {})
        items.append(
            InterceptLogResponse(
                id=log.id,
                request_id=log.request_id or "",
                timestamp=_utc_timestamp(log.timestamp) or "",
                threat_type=log.threat_type,
                action_taken=log.action_taken,
                original_prompt=log.original_prompt,
                details=details if isinstance(details, dict) else {},
            )
        )
    return LogPage(items=items, next_cursor=next_cursor)


@router.get("/approvals")
def list_approval_requests(
    status: str | None = None,
    actionable_only: bool = False,
    cursor: Annotated[str | None, Query(max_length=64)] = None,
    limit: int = 100,
    principal: Principal = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    query = scoped_query(db, ApprovalRequest, principal)
    if status:
        query = query.filter(ApprovalRequest.status == status)
    if actionable_only:
        query = query.filter(
            ApprovalRequest.status == "pending",
            or_(ApprovalRequest.execution_binding.is_(None), ApprovalRequest.created_at > utc_now() - APPROVAL_TTL),
        )
    total = query.count()
    rows, next_cursor = descending_page(query, ApprovalRequest.created_at, ApprovalRequest.id, limit, cursor)
    return {
        "items": [_serialize_approval_request(item) for item in rows],
        "next_cursor": next_cursor,
        "total": total,
    }


@router.post("/approvals/{approval_id}/review")
def review_approval_request(
    approval_id: int,
    payload: ApprovalReviewRequest,
    principal: Principal = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    item = (
        scoped_query(db, ApprovalRequest, principal)
        .filter(ApprovalRequest.id == approval_id)
        .one_or_none()
    )
    if item is None:
        raise HTTPException(
            status_code=404,
            detail={"error": "approval_not_found", "message": "Approval request does not exist."},
        )
    result = db.execute(
        update(ApprovalRequest)
        .where(ApprovalRequest.id == item.id, ApprovalRequest.status == "pending")
        .values(
            status=payload.status,
            reviewed_by=_principal_label(principal, db),
            review_comment=payload.review_comment.strip(),
        )
    )
    if result.rowcount != 1:
        raise HTTPException(
            status_code=409,
            detail={
                "error": "approval_already_reviewed",
                "message": "Approval request has already been reviewed.",
            },
        )

    _record_admin_action(
        db,
        action="approval_reviewed",
        target=f"approval:{item.request_id}",
        principal=principal,
        details={"status": payload.status},
    )
    db.commit()
    db.refresh(item)
    return {"item": _serialize_approval_request(item)}


@router.get("/alerts")
def list_alert_events(
    principal: Principal = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    items = (
        scoped_query(db, AlertEvent, principal)
        .order_by(AlertEvent.created_at.desc(), AlertEvent.id.desc())
        .limit(100)
        .all()
    )
    return {"items": [_serialize_alert_event(item) for item in items]}
