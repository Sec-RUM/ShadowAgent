"""Authentication, rate limiting, redaction and principal helpers.

Split from the former monolithic ``security_controls.py``:

* :mod:`app.controls.principal` — ``Principal`` and role sets
* :mod:`app.controls.rate_limit` — IP limiter, login throttle, Redis shared state
* :mod:`app.controls.auth` — env keys, managed API keys, JWT, password hashing
* :mod:`app.controls.redaction` — log/audit redaction + JSON sanitisation

``backend/security_controls.py`` remains as a compatibility alias. Private
helpers that tests/tools import from the legacy module (``_api_key_pepper``,
``_build_rate_limiter``, ``_build_login_throttle``, …) are re-exported here too.
"""

from __future__ import annotations

from .auth import (
    MANAGED_API_KEY_PREFIX,
    PASSWORD_HASH_ITERATIONS,
    _api_key_pepper,
    _api_key_pepper_not_configured,
    _auth_not_configured,
    _authenticate,
    _env_secret,
    _forbidden,
    _hash_managed_api_key,
    _jwt_secret,
    _looks_like_jwt,
    _managed_api_keys_configured,
    _request_source_label,
    _unauthorized,
    _verify_api_key,
    _verify_console_user_active,
    _verify_jwt,
    _verify_managed_api_key,
    create_jwt,
    generate_managed_api_key,
    hash_password,
    require_admin,
    require_client,
    verify_password,
)
from .principal import ADMIN_ROLES, CLIENT_ROLES, Principal
from .rate_limit import (
    DATA_PLANE_PATHS,
    InMemoryLoginThrottle,
    InMemoryRateLimiter,
    RedisLoginThrottle,
    RedisRateLimiter,
    _build_login_throttle,
    _build_rate_limiter,
    _get_shared_redis_client,
    _normalize_source_host,
    client_ip_for_rate_limit,
    login_throttle,
    rate_limit_middleware,
    rate_limiter,
    shared_state_backend,
)
from .redaction import (
    REQUEST_ID_PATTERN,
    SENSITIVE_KEYS,
    SENSITIVE_TEXT_PATTERNS,
    redact_sensitive_assignments,
    redact_text,
    sanitize_json,
    sanitize_request_id,
)

__all__ = [
    "ADMIN_ROLES",
    "CLIENT_ROLES",
    "DATA_PLANE_PATHS",
    "InMemoryLoginThrottle",
    "InMemoryRateLimiter",
    "MANAGED_API_KEY_PREFIX",
    "PASSWORD_HASH_ITERATIONS",
    "Principal",
    "REQUEST_ID_PATTERN",
    "RedisLoginThrottle",
    "RedisRateLimiter",
    "SENSITIVE_KEYS",
    "SENSITIVE_TEXT_PATTERNS",
    "_api_key_pepper",
    "_api_key_pepper_not_configured",
    "_auth_not_configured",
    "_authenticate",
    "_build_login_throttle",
    "_build_rate_limiter",
    "_env_secret",
    "_forbidden",
    "_get_shared_redis_client",
    "_hash_managed_api_key",
    "_jwt_secret",
    "_looks_like_jwt",
    "_managed_api_keys_configured",
    "_normalize_source_host",
    "_request_source_label",
    "_unauthorized",
    "_verify_api_key",
    "_verify_console_user_active",
    "_verify_jwt",
    "_verify_managed_api_key",
    "client_ip_for_rate_limit",
    "create_jwt",
    "generate_managed_api_key",
    "hash_password",
    "login_throttle",
    "rate_limit_middleware",
    "rate_limiter",
    "redact_sensitive_assignments",
    "redact_text",
    "require_admin",
    "require_client",
    "sanitize_json",
    "sanitize_request_id",
    "shared_state_backend",
    "verify_password",
]
