"""Anthropic-style error envelopes for the Messages API compatibility endpoint.

Errors on ``/api/v1/messages`` follow the Anthropic wire shape
(``{"type": "error", "error": {"type": ..., "message": ...}}``) so Anthropic
SDKs raise their native exception types. For ShadowAgent security decisions
the original decision fields (``request_id``, ``layer``, ``reason``,
``risk_score``, ``matched_rules``, ...) are preserved inside ``error`` so
callers keep the full decision payload they rely on for chat completions.
"""

from __future__ import annotations

from typing import Any

ANTHROPIC_MESSAGE_PATHS = frozenset({"/api/v1/messages"})

_DEFAULT_CODES = {
    400: "invalid_request_error",
    401: "authentication_error",
    403: "permission_error",
    404: "not_found_error",
    409: "invalid_request_error",
    422: "invalid_request_error",
    429: "rate_limit_error",
    500: "api_error",
    502: "api_error",
    503: "overloaded_error",
    504: "api_error",
}


def is_anthropic_message_path(path: str) -> bool:
    return path.rstrip("/") in ANTHROPIC_MESSAGE_PATHS


def _default_code(status_code: int) -> str:
    return _DEFAULT_CODES.get(status_code, "api_error")


def anthropic_error_body(detail: Any, status_code: int) -> dict[str, Any]:
    """Render an HTTPException/validation detail in the Anthropic error shape."""
    if isinstance(detail, dict):
        code = str(detail.get("error") or _default_code(status_code))
        message = str(detail.get("message") or detail.get("reason") or code)
        extra = {
            key: value
            for key, value in detail.items()
            if key not in {"error", "message"}
        }
        return {
            "type": "error",
            "error": {"type": code, "message": message, **extra},
        }
    message = str(detail) if detail is not None else _default_code(status_code)
    return {
        "type": "error",
        "error": {"type": _default_code(status_code), "message": message},
    }
