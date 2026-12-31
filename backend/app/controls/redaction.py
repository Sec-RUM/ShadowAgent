"""Redaction and sanitisation helpers for logs, audit payloads and responses."""

from __future__ import annotations

import re
from typing import Any

SENSITIVE_KEYS = {
    "access_token",
    "api_key",
    "authorization",
    "cookie",
    "password",
    "refresh_token",
    "secret",
    "token",
}
SENSITIVE_TEXT_PATTERNS = [
    re.compile(
        r"(?i)\b(api[_-]?key|access[_-]?token|refresh[_-]?token|secret|password)"
        r"\s*[:=]\s*['\"]?([^\s,'\"}]+)"
    ),
    re.compile(r"(?i)\bbearer\s+[a-z0-9._~+/=-]{12,}"),
]
REQUEST_ID_PATTERN = re.compile(r"[^a-zA-Z0-9_.:-]")


def sanitize_request_id(value: str | None) -> str:
    if not value:
        return ""
    return REQUEST_ID_PATTERN.sub("-", value)[:96]


def redact_sensitive_assignments(value: str) -> str:
    """Mask ``key=value`` credential assignments and ``Bearer <token>``.

    Only the two ``SENSITIVE_TEXT_PATTERNS`` shapes; no truncation. Split out of
    :func:`redact_text` so a caller that composes further redaction (see
    ``app.dlp.redact_for_log``) can reuse the exact same substitution instead of
    re-implementing it.
    """
    redacted = value
    for pattern in SENSITIVE_TEXT_PATTERNS:
        redacted = pattern.sub(
            lambda match: (
                f"{match.group(1)}=<redacted>"
                if match.lastindex
                else "Bearer <redacted>"
            ),
            redacted,
        )
    return redacted


def redact_text(value: str, max_chars: int = 4000) -> str:
    redacted = redact_sensitive_assignments(value)
    if len(redacted) > max_chars:
        return redacted[:max_chars] + "...[truncated]"
    return redacted


def sanitize_json(value: Any, depth: int = 0) -> Any:
    if depth > 4:
        return "<max_depth>"
    if isinstance(value, str):
        return redact_text(value, max_chars=1000)
    if isinstance(value, dict):
        sanitized: dict[str, Any] = {}
        for key, item in value.items():
            key_text = str(key)
            if key_text.lower() in SENSITIVE_KEYS:
                sanitized[key_text] = "<redacted>"
            else:
                sanitized[key_text] = sanitize_json(item, depth + 1)
        return sanitized
    if isinstance(value, list):
        return [sanitize_json(item, depth + 1) for item in value[:50]]
    return value
