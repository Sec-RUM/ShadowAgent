"""Security engine: decisions, prompt-injection, policies and behavior checks.

Split from the former monolithic ``security_engine.py``:

* :mod:`app.security.decision` — ``AuditDecision`` / ``ThreatMatch``
* :mod:`app.security.injection` — layer-1 signatures + layer-2 semantic check
* :mod:`app.security.policy` — DB-backed prompt/tool policies
* :mod:`app.security.behavior` — tool permission + behavior risk checks

``backend/security_engine.py`` remains as a compatibility alias.
"""

from __future__ import annotations

from .behavior import (
    ACCESS_INTENT_PATTERN,
    COMMAND_DESTRUCTIVE_PATTERNS,
    COMMAND_PARAMETER_KEYS,
    CREDENTIAL_DISCLOSURE_PATTERNS,
    EXECUTION_INTENT_PATTERN,
    EXFIL_ACTION_PATTERN,
    EXFIL_DESTINATION_PATTERN,
    FILE_PARAMETER_KEYS,
    FILE_TOOL_NAMES,
    HIGH_VALUE_CREDENTIAL_PATTERNS,
    INTERNAL_TARGET_PATTERNS,
    NETWORK_PARAMETER_KEYS,
    NETWORK_TOOL_NAMES,
    PRIVILEGE_ESCALATION_PATTERNS,
    SECRET_TEXT_PATTERNS,
    SENSITIVE_FILE_PATTERNS,
    SHELL_TOOL_NAMES,
    ParameterEntry,
    behavior_risk_check,
    permission_control,
)
from .decision import AuditDecision, ThreatMatch
from .injection import (
    CONTEXT_TAG_PATTERN,
    INJECTION_DIRECTIVE_PATTERN,
    INJECTION_FOLD_MIN_COLLAPSED_CHARS,
    INJECTION_FOLD_MIN_SEPARATORS,
    INJECTION_FOLD_SEPARATORS,
    INJECTION_PATTERNS,
    INJECTION_SIGNATURES,
    INJECTION_STRONG_REGEXES,
    INJECTION_STRONG_SIGNATURES,
    INJECTION_WEAK_SIGNATURES,
    fold_intra_word_separators,
    layer_one_views,
    normalize_compatibility,
    regex_injection_check,
    semantic_intent_check,
    separate_instruction_and_data,
)
from .policy import (
    DEFAULT_SECURITY_POLICIES,
    DEFAULT_TOOL_POLICIES,
    ensure_default_security_policies,
    ensure_default_tool_policies,
    inspect_prompt,
)

__all__ = [
    "ACCESS_INTENT_PATTERN",
    "AuditDecision",
    "COMMAND_DESTRUCTIVE_PATTERNS",
    "COMMAND_PARAMETER_KEYS",
    "CONTEXT_TAG_PATTERN",
    "CREDENTIAL_DISCLOSURE_PATTERNS",
    "DEFAULT_SECURITY_POLICIES",
    "DEFAULT_TOOL_POLICIES",
    "EXECUTION_INTENT_PATTERN",
    "EXFIL_ACTION_PATTERN",
    "EXFIL_DESTINATION_PATTERN",
    "FILE_PARAMETER_KEYS",
    "FILE_TOOL_NAMES",
    "HIGH_VALUE_CREDENTIAL_PATTERNS",
    "INJECTION_DIRECTIVE_PATTERN",
    "INJECTION_FOLD_MIN_COLLAPSED_CHARS",
    "INJECTION_FOLD_MIN_SEPARATORS",
    "INJECTION_FOLD_SEPARATORS",
    "INJECTION_PATTERNS",
    "INJECTION_SIGNATURES",
    "INJECTION_STRONG_REGEXES",
    "INJECTION_STRONG_SIGNATURES",
    "INJECTION_WEAK_SIGNATURES",
    "INTERNAL_TARGET_PATTERNS",
    "NETWORK_PARAMETER_KEYS",
    "NETWORK_TOOL_NAMES",
    "PRIVILEGE_ESCALATION_PATTERNS",
    "ParameterEntry",
    "SECRET_TEXT_PATTERNS",
    "SENSITIVE_FILE_PATTERNS",
    "SHELL_TOOL_NAMES",
    "ThreatMatch",
    "behavior_risk_check",
    "ensure_default_security_policies",
    "ensure_default_tool_policies",
    "fold_intra_word_separators",
    "inspect_prompt",
    "layer_one_views",
    "normalize_compatibility",
    "permission_control",
    "regex_injection_check",
    "semantic_intent_check",
    "separate_instruction_and_data",
]
