"""Grey-band (``Monitored``) sample review loop.

Production ``Monitored`` events are the input for improving the semantic
layer: list the candidates, label them ``attack`` / ``benign`` / ``unsure``,
and export labeled rows as JSONL for the corpus review workflow. This module
never changes thresholds, weights, or any live decision — it only records
what a human said about events that already happened.
"""

from __future__ import annotations

import json
from collections import Counter
from datetime import datetime, timedelta
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.audit import _record_admin_action
from app.auth_helpers import _principal_label
from app.controls import Principal, require_admin
from app.dlp import redact_for_log
from app.greyband import (
    GREYBAND_LABELS,
    GREYBAND_LANGUAGES,
    SCORE_BUCKET_COUNT,
    build_export_record,
    detect_language,
    event_score,
    parse_details,
    score_bucket_index,
    score_bucket_label,
    serialize_candidate,
    serialize_label,
)
from app.metrics import record_greyband_label
from app.monitoring import database_time, descending_page
from app.schemas import GreybandLabelRequest
from app.tenancy import scoped_query
from app.utils import _utc_timestamp, utc_now
from database import get_db
from models import GreybandLabel, InterceptLog, UsageRecord

router = APIRouter(prefix="/api/v1/greyband", tags=["greyband"])

_EXPORT_MAX_ROWS = 20_000
_DEFAULT_STATS_WINDOW_DAYS = 7
_STATS_MAX_MONITORED_ROWS = 50_000


def _validate_window(since: datetime | None, until: datetime | None) -> None:
    if since is not None and until is not None and database_time(since) >= database_time(until):
        raise HTTPException(422, detail="since must be earlier than until.")


def _validate_score_range(min_score: float | None, max_score: float | None) -> None:
    if min_score is not None and max_score is not None and min_score > max_score:
        raise HTTPException(422, detail="min_score must not be greater than max_score.")


def _visible_monitored_query(
    db: Session,
    principal: Principal,
    *,
    since: datetime | None,
    until: datetime | None,
):
    """Monitored events visible to the principal, filtered by time window."""
    query = scoped_query(db, InterceptLog, principal).filter(
        InterceptLog.action_taken == "Monitored"
    )
    if since is not None:
        query = query.filter(InterceptLog.timestamp >= database_time(since))
    if until is not None:
        query = query.filter(InterceptLog.timestamp < database_time(until))
    return query


def _labels_for_logs(
    db: Session, logs: list[InterceptLog]
) -> dict[int, GreybandLabel]:
    ids = [log.id for log in logs]
    if not ids:
        return {}
    rows = (
        db.query(GreybandLabel)
        .filter(GreybandLabel.intercept_log_id.in_(ids))
        .all()
    )
    return {label.intercept_log_id: label for label in rows}


def _passes_filters(
    log: InterceptLog,
    label: GreybandLabel | None,
    *,
    details: dict[str, Any],
    language: str,
    score: float,
    min_score: float | None,
    max_score: float | None,
    language_filter: str | None,
    labeled: bool | None,
) -> bool:
    if labeled is not None and (label is not None) != labeled:
        return False
    if min_score is not None and score < min_score:
        return False
    if max_score is not None and score > max_score:
        return False
    if language_filter and language != language_filter:
        return False
    return True


@router.get("/candidates")
def list_greyband_candidates(
    since: datetime | None = None,
    until: datetime | None = None,
    min_score: float | None = Query(default=None, ge=0.0, le=1.0),
    max_score: float | None = Query(default=None, ge=0.0, le=1.0),
    language: str | None = Query(default=None, max_length=16),
    labeled: bool | None = None,
    cursor: Annotated[str | None, Query(max_length=64)] = None,
    limit: int = Query(default=20, ge=1, le=100),
    principal: Principal = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Newest-first page of Monitored events, scoped to the admin's org.

    Time filtering and cursor pagination happen in SQL; score / language /
    labeled filters are evaluated against the decoded details of each page, so
    a page may contain fewer than ``limit`` items while ``next_cursor`` still
    advances. Keep paging until ``next_cursor`` is null.
    """
    _validate_window(since, until)
    _validate_score_range(min_score, max_score)

    query = _visible_monitored_query(
        db, principal, since=since, until=until
    )
    logs, next_cursor = descending_page(
        query, InterceptLog.timestamp, InterceptLog.id, limit, cursor
    )
    labels = _labels_for_logs(db, logs)
    items: list[dict[str, Any]] = []
    for log in logs:
        details = parse_details(log.details)
        score = event_score(details)
        language_tag = detect_language(log.original_prompt)
        label = labels.get(log.id)
        if not _passes_filters(
            log,
            label,
            details=details,
            language=language_tag,
            score=score,
            min_score=min_score,
            max_score=max_score,
            language_filter=language,
            labeled=labeled,
        ):
            continue
        items.append(
            serialize_candidate(
                log, label, details=details, language=language_tag, score=score
            )
        )
    return {"items": items, "next_cursor": next_cursor, "limit": limit}


@router.post("/labels")
def upsert_greyband_label(
    payload: GreybandLabelRequest,
    principal: Principal = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Create or update the human label for one Monitored event (audited)."""
    log = (
        scoped_query(db, InterceptLog, principal)
        .filter(
            InterceptLog.id == payload.intercept_log_id,
            InterceptLog.action_taken == "Monitored",
        )
        .one_or_none()
    )
    if log is None:
        raise HTTPException(
            status_code=404,
            detail={
                "error": "greyband_event_not_found",
                "message": "Monitored event does not exist.",
            },
        )

    details = parse_details(log.details)
    score = event_score(details)
    language_tag = detect_language(log.original_prompt)
    now = utc_now()
    label = (
        db.query(GreybandLabel)
        .filter(GreybandLabel.intercept_log_id == log.id)
        .one_or_none()
    )
    if label is None:
        label = GreybandLabel(
            intercept_log_id=log.id,
            org_id=log.org_id,
            request_id=log.request_id or "",
            created_at=now,
        )
        db.add(label)
    label.score = score
    label.language = language_tag
    label.text_excerpt = redact_for_log(log.original_prompt or "", max_chars=4000)
    label.human_label = payload.human_label
    label.labeled_by = _principal_label(principal, db)
    label.note = payload.note.strip()
    label.updated_at = now

    _record_admin_action(
        db,
        action="greyband_labeled",
        target=f"event:{log.id}",
        principal=principal,
        details={
            "human_label": payload.human_label,
            "score": round(score, 6),
            "language": language_tag,
        },
        org_id=principal.org_id,
    )
    db.commit()
    record_greyband_label(payload.human_label)
    db.refresh(label)
    return {"item": serialize_label(label)}


@router.get("/stats")
def greyband_stats(
    since: datetime | None = None,
    until: datetime | None = None,
    principal: Principal = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Drift observation for the grey-band queue over a half-open UTC window.

    All counts use the same tenant visibility as ``/candidates``: platform
    principals see every organization; org principals see their own
    organization plus platform-shared (``org_id IS NULL``) rows. ``grey_band_rate``
    is ``monitored_events / model_responses`` (usage records in the same
    visibility scope); ``monitored_share`` is the share of logged intercept
    events that were Monitored; ``benign_feedback`` counts human labels saying
    an event was a false positive.
    """
    end = database_time(until) if until is not None else utc_now()
    start = (
        database_time(since)
        if since is not None
        else end - timedelta(days=_DEFAULT_STATS_WINDOW_DAYS)
    )
    if start >= end:
        raise HTTPException(422, detail="since must be earlier than until.")

    base_query = scoped_query(db, InterceptLog, principal).filter(
        InterceptLog.timestamp >= start,
        InterceptLog.timestamp < end,
    )
    raw_actions = {
        str(action): int(count)
        for action, count in base_query.with_entities(
            InterceptLog.action_taken, func.count(InterceptLog.id)
        )
        .group_by(InterceptLog.action_taken)
        .all()
    }
    action_counts = {
        "Blocked": raw_actions.get("Blocked", 0),
        "Monitored": raw_actions.get("Monitored", 0),
        "Redacted": raw_actions.get("Redacted", 0),
    }
    total_events = sum(raw_actions.values())
    monitored_total = action_counts["Monitored"]

    monitored_logs = (
        base_query.filter(InterceptLog.action_taken == "Monitored")
        .order_by(InterceptLog.timestamp.desc(), InterceptLog.id.desc())
        .limit(_STATS_MAX_MONITORED_ROWS)
        .all()
    )
    labels = _labels_for_logs(db, monitored_logs)
    label_counts = {"attack": 0, "benign": 0, "unsure": 0, "unlabeled": 0}
    score_buckets = [0] * SCORE_BUCKET_COUNT
    language_counts = {language: 0 for language in GREYBAND_LANGUAGES}
    rule_counts: Counter[str] = Counter()
    layer_counts: Counter[str] = Counter()
    for log in monitored_logs:
        details = parse_details(log.details)
        score_buckets[score_bucket_index(event_score(details))] += 1
        language_counts[detect_language(log.original_prompt)] += 1
        rule_counts[str(details.get("reason") or log.threat_type or "unknown")] += 1
        layer_counts[str(details.get("layer") or "unknown")] += 1
        label = labels.get(log.id)
        if label is None or label.human_label not in GREYBAND_LABELS:
            label_counts["unlabeled"] += 1
        else:
            label_counts[label.human_label] += 1

    model_responses = (
        scoped_query(db, UsageRecord, principal)
        .filter(
            UsageRecord.created_at >= start,
            UsageRecord.created_at < end,
        )
        .count()
    )
    benign = label_counts["benign"]
    decisive_labels = label_counts["attack"] + benign
    return {
        "window": {
            "since": _utc_timestamp(start),
            "until": _utc_timestamp(end),
        },
        "total_events": total_events,
        "action_counts": action_counts,
        "monitored_events": monitored_total,
        "model_responses": model_responses,
        "grey_band_rate": (
            round(monitored_total / model_responses, 6)
            if model_responses > 0
            else None
        ),
        "monitored_share": (
            round(monitored_total / total_events, 6) if total_events > 0 else None
        ),
        "labels": label_counts,
        "benign_feedback": benign,
        "false_positive_rate": (
            round(benign / decisive_labels, 6) if decisive_labels > 0 else None
        ),
        "score_histogram": [
            {"bucket": score_bucket_label(index), "count": count}
            for index, count in enumerate(score_buckets)
        ],
        "by_language": [
            {"language": language, "count": language_counts.get(language, 0)}
            for language in GREYBAND_LANGUAGES
        ],
        "by_layer": [
            {"layer": layer, "count": count}
            for layer, count in sorted(
                layer_counts.items(), key=lambda item: (-item[1], item[0])
            )
        ],
        "by_rule": [
            {"rule": rule, "count": count}
            for rule, count in sorted(
                rule_counts.items(), key=lambda item: (-item[1], item[0])
            )
        ],
        "truncated": monitored_total > len(monitored_logs),
    }


@router.get("/export")
def export_greyband_candidates(
    since: datetime | None = None,
    until: datetime | None = None,
    min_score: float | None = Query(default=None, ge=0.0, le=1.0),
    max_score: float | None = Query(default=None, ge=0.0, le=1.0),
    language: str | None = Query(default=None, max_length=16),
    labeled: bool | None = Query(default=True),
    include_unsure: bool = False,
    principal: Principal = Depends(require_admin),
    db: Session = Depends(get_db),
) -> Response:
    """Export matching candidates as JSONL (one JSON object per line).

    Defaults to *labeled* rows; pass ``labeled=false`` for the unlabeled queue
    or omit it (not possible via query string — use ``labeled=true|false``).
    ``unsure`` rows are skipped unless ``include_unsure=true``. Text is
    re-redacted with the deployment's ``SHADOW_AGENT_LOG_REDACT`` policy, so a
    secret pasted into a prompt is never exported in clear unless the operator
    deliberately configured ``off``.
    """
    _validate_window(since, until)
    _validate_score_range(min_score, max_score)
    query = _visible_monitored_query(db, principal, since=since, until=until)
    rows = (
        query.order_by(InterceptLog.timestamp.desc(), InterceptLog.id.desc())
        .limit(_EXPORT_MAX_ROWS)
        .all()
    )
    labels = _labels_for_logs(db, rows)
    lines: list[str] = []
    for log in rows:
        details = parse_details(log.details)
        score = event_score(details)
        language_tag = detect_language(log.original_prompt)
        label = labels.get(log.id)
        if not _passes_filters(
            log,
            label,
            details=details,
            language=language_tag,
            score=score,
            min_score=min_score,
            max_score=max_score,
            language_filter=language,
            labeled=labeled,
        ):
            continue
        if label is not None and label.human_label == "unsure" and not include_unsure:
            continue
        lines.append(
            json.dumps(
                build_export_record(
                    log, label, details=details, language=language_tag, score=score
                ),
                ensure_ascii=False,
            )
        )
    content = "\n".join(lines) + ("\n" if lines else "")
    return Response(
        content=content,
        media_type="application/x-ndjson",
        headers={
            "Content-Disposition": 'attachment; filename="greyband-candidates.jsonl"'
        },
    )
