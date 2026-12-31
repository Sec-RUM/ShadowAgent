"""Compatibility shim for the legacy ``security_controls`` module.

The helpers now live in the :mod:`app.controls` package:

* :mod:`app.controls.principal` — ``Principal`` and role sets
* :mod:`app.controls.rate_limit` — IP limiter, login throttle, Redis shared state
* :mod:`app.controls.auth` — env keys, managed API keys, JWT, password hashing
* :mod:`app.controls.redaction` — log/audit redaction + JSON sanitisation

``sys.modules`` is rebound to :mod:`app.controls` so existing imports (tests,
tools) and monkeypatching keep resolving to the same module object. New code
should import from ``app.controls``.
"""

from __future__ import annotations

import sys

from app import controls as _controls

sys.modules[__name__] = _controls
