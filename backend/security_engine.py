"""Compatibility shim for the legacy ``security_engine`` module.

The engine now lives in the :mod:`app.security` package:

* :mod:`app.security.decision` — ``AuditDecision`` / ``ThreatMatch``
* :mod:`app.security.injection` — layer-1 signatures + layer-2 semantic check
* :mod:`app.security.policy` — DB-backed prompt/tool policies
* :mod:`app.security.behavior` — tool permission + behavior risk checks

``sys.modules`` is rebound to :mod:`app.security.injection` itself (not a copy),
so existing ``import security_engine`` callers — tests that monkeypatch
``_INJECTION_PATTERN_TIERS``, ``regex_injection_check`` or ``semantic_ml_check``
and tools that reassign ``INJECTION_DIRECTIVE_PATTERN`` — mutate the exact
module globals the detection code reads. New code should import from
``app.security``.
"""

from __future__ import annotations

import sys

from app.security import injection as _injection

sys.modules[__name__] = _injection
