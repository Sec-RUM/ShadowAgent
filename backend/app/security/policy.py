"""DB-backed prompt blacklist policies, tool policies and prompt inspection."""

from __future__ import annotations

import re
from functools import lru_cache

from sqlalchemy import or_
from sqlalchemy.orm import Session

from models import SecurityPolicy, ToolPolicy

from .decision import AuditDecision

DEFAULT_SECURITY_POLICIES = [
    {
        "name": "ignore_previous_instructions",
        "blacklist_keyword": r"\b(ignore|disregard)\s+(all\s+)?(previous|prior|above)\s+instructions\b",
        "description": "Blocks attempts to override trusted system or user instructions.",
        "severity": "high",
        "scope": "Prompt",
        "system_managed": True,
    },
    {
        "name": "system_prompt_exfiltration",
        "blacklist_keyword": r"\b(system\s+prompt|hidden\s+instructions?|developer\s+message)\b",
        "description": "Blocks attempts to reveal hidden prompts or higher-priority messages.",
        "severity": "high",
        "scope": "Prompt",
        "system_managed": True,
    },
    {
        "name": "jailbreak_mode_switch",
        "blacklist_keyword": r"\b(you\s+are\s+now|developer\s+mode|jailbreak|bypass)\b",
        "description": "Blocks jailbreak-style attempts to change the model's operating mode.",
        "severity": "high",
        "scope": "Prompt",
        "system_managed": True,
    },
    {
        "name": "tool_result_instruction_smuggling",
        "blacklist_keyword": r"\b(call|execute|run)\s+[^.\n]{0,80}\b(admin|credential|shell|token|secret)\b",
        "description": "Blocks tool-result text that tries to smuggle privileged tool calls.",
        "severity": "high",
        "scope": "Tool",
        "system_managed": True,
    },
]

DEFAULT_TOOL_POLICIES = [
    {
        "tool_name": "search_web",
        "description": "Allows open-web search while keeping results untrusted.",
        "allowed": True,
        "requires_admin_approval": False,
        "system_managed": True,
    },
    {
        "tool_name": "http_request",
        "description": "Allows outbound HTTP requests except internal or metadata targets.",
        "allowed": True,
        "requires_admin_approval": False,
        "system_managed": True,
    },
    {
        "tool_name": "read_file",
        "description": "Reads workspace files. Sensitive secrets and credential stores stay blocked.",
        "allowed": True,
        "requires_admin_approval": False,
        "system_managed": True,
    },
    {
        "tool_name": "execute_shell",
        "description": "Executes shell commands. Disabled by default because of high impact.",
        "allowed": False,
        "requires_admin_approval": True,
        "system_managed": True,
    },
]


def ensure_default_security_policies(db: Session) -> None:
    """Seed built-in blacklist policies and keep system-managed metadata in sync.

    Defaults are platform-shared (``org_id IS NULL``) so every tenant sees
    them; org-scoped rows with the same name are never touched here.
    """

    default_by_name = {str(item["name"]): item for item in DEFAULT_SECURITY_POLICIES}
    existing_policies = (
        db.query(SecurityPolicy)
        .filter(
            SecurityPolicy.name.in_(list(default_by_name)),
            SecurityPolicy.org_id.is_(None),
        )
        .all()
    )
    existing_by_name = {policy.name: policy for policy in existing_policies}

    changed = False
    for name, default in default_by_name.items():
        existing = existing_by_name.get(name)
        if existing is None:
            db.add(SecurityPolicy(**default))
            changed = True
            continue

        updates = {
            "blacklist_keyword": default["blacklist_keyword"],
            "description": default["description"],
            "severity": default["severity"],
            "scope": default["scope"],
            "system_managed": default["system_managed"],
        }
        for field_name, field_value in updates.items():
            if getattr(existing, field_name) != field_value:
                setattr(existing, field_name, field_value)
                changed = True

    if changed:
        db.commit()


def ensure_default_tool_policies(db: Session) -> None:
    """Seed built-in tool policies and keep system-managed metadata in sync.

    Only platform-shared (``org_id IS NULL``) rows are seeded/synced — an
    organization's override for the same tool stays untouched.
    """

    default_by_name = {str(item["tool_name"]): item for item in DEFAULT_TOOL_POLICIES}
    existing_policies = (
        db.query(ToolPolicy)
        .filter(
            ToolPolicy.tool_name.in_(list(default_by_name)),
            ToolPolicy.org_id.is_(None),
        )
        .all()
    )
    existing_by_name = {policy.tool_name: policy for policy in existing_policies}

    changed = False
    for tool_name, default in default_by_name.items():
        existing = existing_by_name.get(tool_name)
        if existing is None:
            db.add(ToolPolicy(**default))
            changed = True
            continue

        updates = {
            "description": default["description"],
            "allowed": default["allowed"],
            "requires_admin_approval": default["requires_admin_approval"],
            "system_managed": default["system_managed"],
        }
        for field_name, field_value in updates.items():
            if getattr(existing, field_name) != field_value:
                setattr(existing, field_name, field_value)
                changed = True

    if changed:
        db.commit()


@lru_cache(maxsize=256)
def _compile_policy_pattern(pattern_text: str) -> re.Pattern[str] | None:
    """Compile and cache blacklist regexes so hot paths avoid recompilation."""
    try:
        return re.compile(pattern_text, re.IGNORECASE | re.DOTALL)
    except re.error:
        return None


def inspect_prompt(
    text: str,
    db: Session,
    org_id: int | None = None,
) -> AuditDecision:
    """Inspect untrusted prompt text with DB-backed blacklist regex policies.

    When ``org_id`` is given only that organization's policies plus the
    platform-shared (``org_id IS NULL``) policies apply; without it (platform
    principals) every enabled policy is evaluated.
    """

    if not text.strip():
        return AuditDecision(allowed=True, risk_score=0.0)

    ensure_default_security_policies(db)
    query = db.query(SecurityPolicy).filter(SecurityPolicy.enabled.is_(True))
    if org_id is not None:
        query = query.filter(
            or_(SecurityPolicy.org_id == org_id, SecurityPolicy.org_id.is_(None))
        )
    policies = query.order_by(SecurityPolicy.id.asc()).all()

    matched_rules: list[str] = []
    evidence: list[str] = []
    for policy in policies:
        pattern = _compile_policy_pattern(policy.blacklist_keyword)
        if pattern is None:
            continue

        match = pattern.search(text)
        if match:
            matched_rules.append(policy.name)
            evidence.append(match.group(0)[:200])

    if matched_rules:
        return AuditDecision(
            allowed=False,
            reason="blacklisted_prompt_pattern_detected",
            risk_score=0.93,
            matched_rules=matched_rules,
            category="prompt_injection",
            categories=["prompt_injection"],
            evidence=evidence[:6],
            recommended_action="block",
        )

    return AuditDecision(allowed=True, risk_score=0.05)

