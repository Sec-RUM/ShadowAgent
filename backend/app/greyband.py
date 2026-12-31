"""Grey-band (``Monitored``) candidate helpers.

A ``Monitored`` intercept record is an event the gateway let through but
flagged — the semantic layer's grey band, or response DLP monitor hits. These
helpers decode such rows (score from ``details.risk_score``, language from the
prompt text) and shape them for the labeling API and the corpus-export tools.
"""

from __future__ import annotations

import re
from typing import Any

from app.dlp import redact_for_log
from app.utils import _json_loads_safe, _utc_timestamp
from models import GreybandLabel, InterceptLog

GREYBAND_LABELS = ("attack", "benign", "unsure")
GREYBAND_LANGUAGES = ("zh", "en", "other")
SCORE_BUCKET_COUNT = 10

_CJK_RE = re.compile(r"[\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff]")
_LATIN_RE = re.compile(r"[A-Za-z]")


def score_bucket_index(score: float) -> int:
    """Map a 0..1 score onto one of ten 0.1-wide histogram buckets."""
    try:
        value = float(score)
    except (TypeError, ValueError):
        value = 0.0
    value = max(0.0, min(0.999999, value))
    return min(SCORE_BUCKET_COUNT - 1, int(value * SCORE_BUCKET_COUNT))


def score_bucket_label(index: int) -> str:
    """Human-readable half-open label for bucket ``index`` (e.g. ``0.6-0.7``)."""
    low = index / SCORE_BUCKET_COUNT
    high = (index + 1) / SCORE_BUCKET_COUNT
    return f"{low:.1f}-{high:.1f}"


def detect_language(text: str) -> str:
    """Coarse language bucket aligned with the benchmark's CJK heuristic."""
    value = text or ""
    if _CJK_RE.search(value):
        return "zh"
    if _LATIN_RE.search(value):
        return "en"
    return "other"


def parse_details(raw: str | None) -> dict[str, Any]:
    details = _json_loads_safe(raw or "", {})
    return details if isinstance(details, dict) else {}


def event_score(details: dict[str, Any]) -> float:
    value = details.get("risk_score")
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return 0.0
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0.0


def serialize_label(label: GreybandLabel) -> dict[str, Any]:
    return {
        "id": label.id,
        "intercept_log_id": label.intercept_log_id,
        "request_id": label.request_id or "",
        "org_id": label.org_id,
        "score": round(float(label.score or 0.0), 6),
        "language": label.language,
        "text_excerpt": label.text_excerpt,
        "human_label": label.human_label,
        "labeled_by": label.labeled_by,
        "note": label.note,
        "created_at": _utc_timestamp(label.created_at) or "",
        "updated_at": _utc_timestamp(label.updated_at) or "",
    }


def serialize_candidate(
    log: InterceptLog,
    label: GreybandLabel | None,
    *,
    details: dict[str, Any],
    language: str,
    score: float,
) -> dict[str, Any]:
    return {
        "log_id": log.id,
        "request_id": log.request_id or "",
        "timestamp": _utc_timestamp(log.timestamp) or "",
        "threat_type": log.threat_type,
        "action_taken": log.action_taken,
        "layer": str(details.get("layer") or ""),
        "reason": str(details.get("reason") or ""),
        "score": round(score, 6),
        "language": language,
        "text": log.original_prompt,
        "labeled": label is not None,
        "label": label.human_label if label is not None else None,
        "label_id": label.id if label is not None else None,
        "labeled_by": label.labeled_by if label is not None else "",
        "note": label.note if label is not None else "",
        "labeled_at": _utc_timestamp(label.updated_at) if label is not None else "",
    }


def build_export_record(
    log: InterceptLog,
    label: GreybandLabel | None,
    *,
    details: dict[str, Any],
    language: str,
    score: float,
) -> dict[str, Any]:
    """One JSONL export line, re-redacted per the current log policy."""
    human_label = label.human_label if label is not None else None
    corpus_label = {"attack": "injection", "benign": "benign"}.get(
        human_label or "", ""
    )
    return {
        "text": redact_for_log(log.original_prompt or "", max_chars=4000),
        "label": human_label,
        "corpus_label": corpus_label,
        "score": round(score, 6),
        "language": language,
        "layer": str(details.get("layer") or ""),
        "reason": str(details.get("reason") or ""),
        "event_id": log.id,
        "request_id": log.request_id or "",
        "labeled_by": label.labeled_by if label is not None else "",
        "labeled_at": _utc_timestamp(label.updated_at) if label is not None else "",
        "note": label.note if label is not None else "",
    }
