"""Shared contract for optional pre-dispatch approval and console review."""

import hmac
import json
from datetime import timedelta
from typing import Any

from security_controls import Principal

APPROVAL_TTL = timedelta(minutes=15)


def canonical_parameters(parameters: dict[str, Any]) -> str:
    return json.dumps(parameters, sort_keys=True, separators=(",", ":"), allow_nan=False)


def execution_binding(principal: Principal, tool_name: str, arguments: str, pepper: str) -> str:
    """Keep the v1 encoding stable for approvals issued before an upgrade."""
    data = json.dumps(["tool-execution-v1", principal.subject, principal.org_id, tool_name, arguments])
    return hmac.digest(pepper.encode(), data.encode(), "sha256").hex()
