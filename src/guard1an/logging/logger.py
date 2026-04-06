"""Guard1an structured logger — logs all guard events in a structured format."""

from __future__ import annotations

import json
import logging
import sys
import time
from typing import Any

from guard1an.core.context import AgentContext
from guard1an.core.result import GuardAction, GuardResult

logger = logging.getLogger("guard1an")

# ── Emoji mapping for terminal output ─────────────────────────────────────
_ACTION_EMOJI = {
    GuardAction.ALLOW: "✅",
    GuardAction.BLOCK: "🚫",
    GuardAction.WARN: "⚠️",
    GuardAction.REDACT: "🔒",
    GuardAction.THROTTLE: "🐢",
    GuardAction.ESCALATE: "🔔",
    GuardAction.MODIFY: "✏️",
}

_ACTION_COLOR = {
    GuardAction.ALLOW: "\033[32m",   # Green
    GuardAction.BLOCK: "\033[31m",   # Red
    GuardAction.WARN: "\033[33m",    # Yellow
    GuardAction.REDACT: "\033[35m",  # Magenta
    GuardAction.THROTTLE: "\033[36m",  # Cyan
    GuardAction.ESCALATE: "\033[33m",  # Yellow
    GuardAction.MODIFY: "\033[34m",  # Blue
}
_RESET = "\033[0m"


class Guard1anLogger:
    """Structured logger for Guard1an events.

    Outputs events in both human-readable (terminal) and structured (JSON) formats.
    """

    def __init__(self, config: dict[str, Any] | None = None) -> None:
        config = config or {}
        self._level = config.get("level", "standard")
        self._destination = config.get("destination", "stdout")
        self._webhook_url = config.get("webhook_url", "")

        self._setup_logger()

    def _setup_logger(self) -> None:
        """Configure the Python logger."""
        if not logger.handlers:
            handler = logging.StreamHandler(sys.stdout)
            handler.setFormatter(logging.Formatter("%(message)s"))
            logger.addHandler(handler)

        level_map = {
            "minimal": logging.WARNING,
            "standard": logging.INFO,
            "verbose": logging.DEBUG,
        }
        logger.setLevel(level_map.get(self._level, logging.INFO))

    def log_guard_result(
        self,
        event_type: str,
        context: AgentContext,
        result: GuardResult,
    ) -> None:
        """Log a guard evaluation result."""
        # Human-readable terminal output
        self._log_terminal(event_type, context, result)

        # Structured JSON (for file/webhook export)
        if self._level == "verbose":
            self._log_structured(event_type, context, result)

    def _log_terminal(
        self,
        event_type: str,
        context: AgentContext,
        result: GuardResult,
    ) -> None:
        """Human-readable terminal log line."""
        emoji = _ACTION_EMOJI.get(result.action, "❓")
        color = _ACTION_COLOR.get(result.action, "")

        timestamp = time.strftime("%H:%M:%S")
        action_str = result.action.value.upper()

        msg = (
            f"{color}[{timestamp}] {emoji} {action_str:<8}{_RESET} "
            f"({result.guard_name}) {result.reason}"
        )

        if result.risk_score > 0 and result.action != GuardAction.ALLOW:
            msg += f" [risk: {result.risk_score:.2f}]"

        if result.is_blocked:
            logger.warning(msg)
        elif result.action == GuardAction.WARN:
            logger.warning(msg)
        else:
            logger.info(msg)

    def _log_structured(
        self,
        event_type: str,
        context: AgentContext,
        result: GuardResult,
    ) -> None:
        """Structured JSON log entry."""
        entry = {
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
            "event_type": event_type,
            "agent": context.agent_name,
            "session_id": context.session_id,
            "guard": result.guard_name,
            "action": result.action.value,
            "risk_score": result.risk_score,
            "reason": result.reason,
            "triggered_rules": result.triggered_rules,
            "details": result.details,
        }

        logger.debug(f"GUARD1AN_EVENT: {json.dumps(entry)}")

    def log_session_start(self, context: AgentContext) -> None:
        """Log session start."""
        logger.info(
            f"\033[36m🛡️ Guard1an session started | "
            f"Agent: {context.agent_name} | "
            f"Session: {context.session_id} | "
            f"Framework: {context.framework}\033[0m"
        )

    def log_session_end(self, context: AgentContext) -> None:
        """Log session end with summary."""
        duration = context.duration_seconds
        logger.info(
            f"\033[36m🛡️ Guard1an session complete | "
            f"Duration: {duration:.1f}s | "
            f"Tools called: {context.tool_call_count} | "
            f"Tokens: {context.total_tokens:,} | "
            f"Cost: ${context.estimated_cost_usd:.4f}\033[0m"
        )
