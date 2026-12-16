"""Read-side queries for the console. Keep prompts out of aggregate queries."""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import TypeVar

from fastapi import HTTPException
from sqlalchemy import and_, case, func, or_
from sqlalchemy.orm import InstrumentedAttribute, Query, Session

from app.schemas import EventBucket, EventCounts, EventSummary, EventWindow, ThreatCount
from app.tenancy import scoped_query
from app.utils import _utc_timestamp, utc_now
from models import InterceptLog
from security_controls import Principal

# Each window has an exact duration and a bounded number of equal-width bins.
_WINDOWS: dict[EventWindow, tuple[int, timedelta]] = {
    "1h": (30, timedelta(minutes=2)),
    "24h": (24, timedelta(hours=1)),
    "7d": (28, timedelta(hours=6)),
}
_ACTIONS = {"Blocked": "blocked", "Redacted": "redacted", "Monitored": "monitored"}
_Row = TypeVar("_Row")


def database_time(value: datetime) -> datetime:
    """Accept UTC or explicit offsets, converting to the store's naive UTC."""
    if value.tzinfo is None:
        return value
    try:
        return value.astimezone(timezone.utc).replace(tzinfo=None)
    except (ValueError, OverflowError) as exc:
        raise HTTPException(422, detail="Time is out of range.") from exc


def descending_page(
    query: Query[_Row],
    timestamp: InstrumentedAttribute[datetime],
    row_id: InstrumentedAttribute[int],
    limit: int,
    cursor: str | None,
    *,
    maximum: int = 100,
) -> tuple[list[_Row], str | None]:
    """Page a scoped query without duplicates when newer rows arrive.

    The cursor is just a position, never an authorization token or a row
    lookup. Deleting the last row of a previous page cannot invalidate it.
    """
    if cursor is not None:
        try:
            stamp, raw_id = cursor.split("|")
            at = datetime.fromisoformat(stamp)
            pk = int(raw_id)
            if at.tzinfo is not None or not 0 < pk < 2**63:
                raise ValueError
        except (ValueError, OverflowError) as exc:
            raise HTTPException(422, detail="Invalid page cursor.") from exc
        query = query.filter(or_(timestamp < at, and_(timestamp == at, row_id < pk)))

    size = max(1, min(limit, maximum))
    rows = query.order_by(timestamp.desc(), row_id.desc()).limit(size + 1).all()
    if len(rows) <= size:
        return rows, None
    last = rows[size - 1]
    return rows[:size], f"{getattr(last, timestamp.key).isoformat()}|{getattr(last, row_id.key)}"


def event_summary(db: Session, principal: Principal, window: EventWindow) -> EventSummary:
    """Group recorded events over [start, end) without reading the log page."""
    count, step = _WINDOWS[window]
    end = utc_now()
    start = end - count * step
    bounds = [start + i * step for i in range(count + 1)]
    buckets = [
        EventBucket(start=_utc_timestamp(left), end=_utc_timestamp(right))
        for left, right in zip(bounds, bounds[1:])
    ]
    # CASE keeps the indexed timestamp range intact and works on SQLite
    # and PostgreSQL without dialect-specific timestamp rounding.
    ts = InterceptLog.timestamp
    bucket = case(
        *((ts < boundary, i) for i, boundary in enumerate(bounds[1:-1])),
        else_=count - 1,
    ).label("bucket_index")
    groups = (
        scoped_query(db, InterceptLog, principal)
        .filter(ts >= start, ts < end)
        .with_entities(bucket, InterceptLog.action_taken, InterceptLog.threat_type, func.count())
        .group_by("bucket_index", InterceptLog.action_taken, InterceptLog.threat_type)
    )
    totals = EventCounts()
    threats: Counter[str] = Counter()
    for index, action, threat, n in groups:
        field = _ACTIONS.get(action, "other")
        for target in (buckets[index], totals):
            target.total += n
            setattr(target, field, getattr(target, field) + n)
        threats[threat] += n

    return EventSummary(
        window=window,
        start=buckets[0].start,
        end=buckets[-1].end,
        totals=totals,
        buckets=buckets,
        threats=[
            ThreatCount(threat_type=name, count=n)
            for name, n in sorted(threats.items(), key=lambda pair: (-pair[1], pair[0]))
        ],
    )
