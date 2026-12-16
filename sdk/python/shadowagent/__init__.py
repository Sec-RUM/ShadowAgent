"""Shadow Agent Python SDK — thin client for the security gateway.

Synchronous and asynchronous clients with OpenAI-style chat completions,
risk analysis, and model listing. Blocked requests raise
``ShadowAgentBlockedError`` carrying the full security decision.
"""

from shadowagent.client import (
    ApprovalUnavailableError,
    AsyncShadowAgentClient,
    ShadowAgentBlockedError,
    ShadowAgentClient,
    ShadowAgentError,
    ToolAuthorization,
)

__all__ = [
    "ApprovalUnavailableError",
    "AsyncShadowAgentClient",
    "ShadowAgentBlockedError",
    "ShadowAgentClient",
    "ShadowAgentError",
    "ToolAuthorization",
]
__version__ = "0.4.1"
