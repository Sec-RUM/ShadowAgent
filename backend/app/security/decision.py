"""Decision value objects shared across the security engine."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(slots=True)
class AuditDecision:
    allowed: bool
    reason: str = "allowed"
    risk_score: float = 0.0
    matched_rules: list[str] = field(default_factory=list)
    category: str = "none"
    categories: list[str] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)
    recommended_action: str = "allow"


@dataclass(frozen=True, slots=True)
class ThreatMatch:
    rule_name: str
    category: str
    score: float
    evidence: str
    reason: str
