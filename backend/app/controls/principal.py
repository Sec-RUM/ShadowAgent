"""Authenticated caller identity and role sets."""

from __future__ import annotations

from dataclasses import dataclass

ADMIN_ROLES = {"admin", "security_admin"}
CLIENT_ROLES = ADMIN_ROLES | {"client", "gateway"}


@dataclass(frozen=True, slots=True)
class Principal:
    """Authenticated caller.

    ``org_id`` / ``org_role`` carry the active tenant context: console JWTs
    always include the organization the user switched into, managed API keys
    resolve to the organization that owns them. ``org_id is None`` marks a
    *platform* principal (static env keys, platform-managed keys) which keeps
    pre-tenancy, see-everything behavior.
    """

    subject: str
    role: str
    auth_method: str
    org_id: int | None = None
    org_role: str | None = None
    api_key_id: int | None = None
    key_prefix: str = ""
