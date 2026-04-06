"""Rate & Cost Guard — prevents runaway costs, loops, and resource abuse."""

from __future__ import annotations

import time
from collections import defaultdict
from typing import Any

from guard1an.core.context import AgentContext, ToolCallContext
from guard1an.core.result import GuardResult
from guard1an.guards.base import BaseGuard


class RateGuard(BaseGuard):
    """Evaluates session-level limits: tokens, cost, duration, loops.

    Prevents:
    - Token budget overruns
    - Cost ceiling breaches
    - Infinite execution loops
    - Denial-of-wallet attacks
    """

    def __init__(self, config: dict[str, Any] | None = None) -> None:
        super().__init__(config)
        self._max_tokens = self._config.get("max_tokens_per_session", 200000)
        self._max_duration = self._config.get("max_session_duration_seconds", 600)
        self._max_cost = self._config.get("max_cost_per_session_usd", 10.0)

        loop_config = self._config.get("loop_detection", {})
        self._loop_enabled = loop_config.get("enabled", True)
        self._loop_threshold = loop_config.get("threshold", 5)

        # Track repeated tool calls for loop detection
        self._recent_calls: dict[str, list[str]] = defaultdict(list)

    @property
    def name(self) -> str:
        return "rate_guard"

    def evaluate_tool_call(
        self, context: AgentContext, tool_call: ToolCallContext
    ) -> GuardResult:
        """Check for loops during tool calls."""
        if not self._loop_enabled:
            return GuardResult.allow(self.name)

        # Build a signature for this call
        call_sig = f"{tool_call.tool_name}:{_stable_hash(tool_call.tool_params)}"
        session_calls = self._recent_calls[context.session_id]
        session_calls.append(call_sig)

        # Check for repeated identical calls
        if len(session_calls) >= self._loop_threshold:
            recent = session_calls[-self._loop_threshold :]
            if len(set(recent)) == 1:
                return GuardResult.block(
                    guard_name=self.name,
                    reason=(
                        f"Loop detected: '{tool_call.tool_name}' called "
                        f"{self._loop_threshold} times with identical params"
                    ),
                    risk_score=0.85,
                    details={
                        "tool": tool_call.tool_name,
                        "consecutive_identical_calls": self._loop_threshold,
                    },
                    triggered_rules=["loop_detection"],
                )

        return GuardResult.allow(self.name)

    def evaluate_session(self, context: AgentContext) -> GuardResult:
        """Check session-level limits: tokens, cost, duration."""

        # 1. Token budget
        if context.total_tokens > self._max_tokens:
            return GuardResult.block(
                guard_name=self.name,
                reason=f"Token budget exceeded ({context.total_tokens:,} / {self._max_tokens:,})",
                risk_score=0.7,
                details={
                    "total_tokens": context.total_tokens,
                    "limit": self._max_tokens,
                },
                triggered_rules=["max_tokens_per_session"],
            )

        # 2. Cost ceiling
        if context.estimated_cost_usd > self._max_cost:
            return GuardResult.block(
                guard_name=self.name,
                reason=f"Cost ceiling exceeded (${context.estimated_cost_usd:.2f} / ${self._max_cost:.2f})",
                risk_score=0.8,
                details={
                    "estimated_cost": context.estimated_cost_usd,
                    "limit": self._max_cost,
                },
                triggered_rules=["max_cost_per_session"],
            )

        # 3. Duration limit
        duration = context.duration_seconds
        if duration > self._max_duration:
            return GuardResult.block(
                guard_name=self.name,
                reason=f"Session duration exceeded ({duration:.0f}s / {self._max_duration}s)",
                risk_score=0.6,
                details={
                    "duration_seconds": duration,
                    "limit": self._max_duration,
                },
                triggered_rules=["max_session_duration"],
            )

        # Warn if approaching limits (>80%)
        warnings = []
        if context.total_tokens > self._max_tokens * 0.8:
            warnings.append(f"tokens at {context.total_tokens/self._max_tokens:.0%}")
        if context.estimated_cost_usd > self._max_cost * 0.8:
            warnings.append(f"cost at {context.estimated_cost_usd/self._max_cost:.0%}")
        if duration > self._max_duration * 0.8:
            warnings.append(f"duration at {duration/self._max_duration:.0%}")

        if warnings:
            return GuardResult.warn(
                guard_name=self.name,
                reason=f"Approaching limits: {', '.join(warnings)}",
                risk_score=0.4,
                details={"warnings": warnings},
            )

        return GuardResult.allow(self.name)


def _stable_hash(d: dict) -> str:
    """Create a stable string representation for dict comparison."""
    return str(sorted(d.items())) if d else ""
