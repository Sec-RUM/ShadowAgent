"""Per-key / per-organization rate limiting for data-plane endpoints.

Control-plane routes stay on the IP+path middleware in ``security_controls``
(``rate_limit_middleware``). Model traffic is authenticated, so it is limited
by the identity that actually spends upstream budget:

- every managed API key gets its own rolling 60 s request budget
  (``SHADOW_AGENT_KEY_RATE_LIMIT_PER_MINUTE``, falling back to the historical
  ``SHADOW_AGENT_RATE_LIMIT_PER_MINUTE``);
- when the key belongs to an organization, an optional second budget caps the
  aggregate of all its keys (``SHADOW_AGENT_ORG_RATE_LIMIT_PER_MINUTE``,
  default ``0`` = disabled).

The check runs as a FastAPI dependency *after* ``require_client`` so the
limiter keys off the verified principal rather than a client-supplied header.
Rejections surface as a ``RateLimitExceeded`` exception rendered by the handler
in ``main.py`` with the same JSON shape the middleware returns
(``error``/``message``/``retry_after_seconds`` plus ``dimension``).
"""

from __future__ import annotations

from fastapi import Depends

from app.config import _key_rate_limit_per_minute, _org_rate_limit_per_minute
from app.controls import Principal, rate_limiter, require_client
from app.metrics import record_rate_limited

_RATE_WINDOW_SECONDS = 60


class RateLimitExceeded(Exception):
    """Raised when a data-plane request exceeds its key or org budget."""

    def __init__(self, retry_after: int, dimension: str) -> None:
        self.retry_after_seconds = max(1, int(retry_after))
        self.dimension = dimension
        super().__init__(f"rate limited ({dimension})")


def _key_bucket(principal: Principal) -> str:
    """Stable bucket name per credential, independent across keys and JWT users."""
    return f"key:{principal.auth_method}:{principal.subject}"


async def enforce_data_plane_rate_limit(
    principal: Principal = Depends(require_client),
) -> Principal:
    """Dependency for model-facing routes: authenticate, then enforce quota."""
    key_limit = _key_rate_limit_per_minute()
    allowed, retry_after = rate_limiter.check(
        _key_bucket(principal), max(1, key_limit), _RATE_WINDOW_SECONDS
    )
    if not allowed:
        record_rate_limited(dimension="key")
        raise RateLimitExceeded(retry_after, "key")

    org_limit = _org_rate_limit_per_minute()
    if principal.org_id is not None and org_limit > 0:
        allowed, retry_after = rate_limiter.check(
            f"org:{principal.org_id}", org_limit, _RATE_WINDOW_SECONDS
        )
        if not allowed:
            record_rate_limited(dimension="org")
            raise RateLimitExceeded(retry_after, "org")
    return principal
