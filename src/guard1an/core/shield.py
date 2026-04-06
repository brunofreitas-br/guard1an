"""Guard1an — the main entry point. The Shield that protects your agents."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

from guard1an.core.context import AgentContext, ToolCallContext
from guard1an.core.result import GuardAction, GuardResult
from guard1an.guards.base import BaseGuard
from guard1an.guards.content_guard import ContentGuard
from guard1an.guards.input_guard import InputGuard
from guard1an.guards.output_guard import OutputGuard
from guard1an.guards.rate_guard import RateGuard
from guard1an.guards.tool_guard import ToolGuard
from guard1an.logging.logger import Guard1anLogger
from guard1an.policies.engine import PolicyEngine
from guard1an.policies.loader import load_policy

logger = logging.getLogger("guard1an")


class Guard1an:
    """Main Guard1an shield — intercepts, evaluates, decides, and logs.

    Usage:
        # With policy file
        shield = Guard1an.from_file("guard1an.yaml")

        # With defaults (all guards enabled, moderate sensitivity)
        shield = Guard1an()

        # Evaluate input
        result = shield.evaluate_input(context)

        # Evaluate tool call
        result = shield.evaluate_tool_call(context, tool_call)

        # Evaluate output
        result = shield.evaluate_output(context)
    """

    def __init__(
        self,
        policy: dict[str, Any] | None = None,
        guards: list[BaseGuard] | None = None,
    ) -> None:
        self._policy_engine = PolicyEngine(policy or {})
        self._logger = Guard1anLogger(
            config=self._policy_engine.get_logging_config()
        )

        if guards is not None:
            self._guards = {g.name: g for g in guards}
        else:
            self._guards = self._build_default_guards()

        active = [n for n, g in self._guards.items() if g.enabled]
        logger.info(
            "Guard1an v0.1.0 initialized | Guards active: %s | Mode: %s",
            ", ".join(active) or "none",
            self._policy_engine.global_mode,
        )

    @classmethod
    def from_file(cls, path: str | Path) -> Guard1an:
        """Create Guard1an from a YAML policy file."""
        policy = load_policy(Path(path))
        return cls(policy=policy)

    def _build_default_guards(self) -> dict[str, BaseGuard]:
        guards_config = self._policy_engine.guards_config
        return {
            "input_guard": InputGuard(config=guards_config.get("input", {})),
            "tool_guard": ToolGuard(config=guards_config.get("tools", {})),
            "output_guard": OutputGuard(config=guards_config.get("output", {})),
            "rate_guard": RateGuard(config=guards_config.get("rate_and_cost", {})),
            "content_guard": ContentGuard(config=guards_config.get("content", {})),
        }

    # ── Evaluation Methods ────────────────────────────────────────────

    def evaluate_input(self, context: AgentContext) -> GuardResult:
        """Evaluate agent input through all applicable guards."""
        guard = self._guards.get("input_guard")
        if not guard or not guard.enabled:
            return GuardResult.allow("input_guard")

        result = guard.evaluate_input(context)
        self._logger.log_guard_result("input", context, result)

        if result.is_blocked and self._policy_engine.global_mode == "enforce":
            return result
        elif result.is_blocked and self._policy_engine.global_mode == "monitor":
            return GuardResult.warn(
                guard_name=result.guard_name,
                reason=f"[MONITOR MODE] Would block: {result.reason}",
                risk_score=result.risk_score,
                details=result.details,
            )

        return result

    def evaluate_tool_call(
        self, context: AgentContext, tool_call: ToolCallContext
    ) -> GuardResult:
        """Evaluate a tool call through tool guard and rate guard."""
        results: list[GuardResult] = []

        # Tool Guard
        tool_guard = self._guards.get("tool_guard")
        if tool_guard and tool_guard.enabled:
            result = tool_guard.evaluate_tool_call(context, tool_call)
            self._logger.log_guard_result("tool_call", context, result)
            results.append(result)

        # Rate Guard (check per-tool rate limits)
        rate_guard = self._guards.get("rate_guard")
        if rate_guard and rate_guard.enabled:
            result = rate_guard.evaluate_tool_call(context, tool_call)
            self._logger.log_guard_result("rate_check", context, result)
            results.append(result)

        return self._merge_results(results)

    def evaluate_output(self, context: AgentContext) -> GuardResult:
        """Evaluate agent output through output guard."""
        guard = self._guards.get("output_guard")
        if not guard or not guard.enabled:
            return GuardResult.allow("output_guard")

        result = guard.evaluate_output(context)
        self._logger.log_guard_result("output", context, result)

        if result.is_blocked and self._policy_engine.global_mode == "monitor":
            return GuardResult.warn(
                guard_name=result.guard_name,
                reason=f"[MONITOR MODE] Would block: {result.reason}",
                risk_score=result.risk_score,
                details=result.details,
            )

        return result

    def evaluate_session(self, context: AgentContext) -> GuardResult:
        """Evaluate overall session limits (cost, tokens, duration)."""
        guard = self._guards.get("rate_guard")
        if not guard or not guard.enabled:
            return GuardResult.allow("rate_guard")

        result = guard.evaluate_session(context)
        self._logger.log_guard_result("session", context, result)
        return result

    # ── Convenience: Full Pipeline ────────────────────────────────────

    def check_input(self, text: str, agent_name: str = "unnamed-agent") -> GuardResult:
        """Quick check for input text without full context."""
        ctx = AgentContext(agent_name=agent_name, input_text=text)
        return self.evaluate_input(ctx)

    def check_output(self, text: str, agent_name: str = "unnamed-agent") -> GuardResult:
        """Quick check for output text without full context."""
        ctx = AgentContext(agent_name=agent_name, output_text=text)
        return self.evaluate_output(ctx)

    def evaluate_content(
        self,
        content: str,
        source: str = "unknown",
        agent_name: str = "unnamed-agent",
    ) -> GuardResult:
        """Evaluate content consumed by the agent (RAG docs, tool responses, etc.)

        Detects indirect injection — malicious instructions hidden in data
        that flows into the agent from external sources.

        Args:
            content: The content to scan.
            source: Where it came from ("rag", "tool_response", "api", "document").
            agent_name: Agent name for logging.

        Returns:
            GuardResult with threat assessment.
        """
        guard = self._guards.get("content_guard")
        if not guard or not guard.enabled:
            return GuardResult.allow("content_guard")

        ctx = AgentContext(agent_name=agent_name)
        result = guard.evaluate_content(ctx, content, source=source)
        self._logger.log_guard_result("content", ctx, result)

        if result.is_blocked and self._policy_engine.global_mode == "monitor":
            return GuardResult.warn(
                guard_name=result.guard_name,
                reason=f"[MONITOR MODE] Would block: {result.reason}",
                risk_score=result.risk_score,
                details=result.details,
            )

        return result

    @staticmethod
    def scan(
        policy: dict[str, Any] | None = None,
        categories: list | None = None,
        intensity: str = "standard",
    ) -> Any:
        """Run an automated security scan against the current shield configuration.

        Tests the shield with a curated library of attack payloads and generates
        a vulnerability report.

        Args:
            policy: Optional policy dict (uses defaults if None).
            categories: Filter to specific attack categories (None = all).
            intensity: "quick" (critical only), "standard" (all), "thorough" (all + extra).

        Returns:
            ScanReport with vulnerabilities, score, and remediation advice.

        Usage:
            report = Guard1an.scan()
            print(report.summary())
            print(report.full())
        """
        from guard1an.scanner.report import ScanReport
        from guard1an.scanner.runner import ScanRunner

        shield = Guard1an(policy=policy) if policy else Guard1an()
        runner = ScanRunner(shield)
        result = runner.run(categories=categories, intensity=intensity)
        return ScanReport(result)

    # ── Internal ──────────────────────────────────────────────────────

    def _merge_results(self, results: list[GuardResult]) -> GuardResult:
        """Merge multiple guard results — most restrictive wins."""
        if not results:
            return GuardResult.allow("guard1an")

        blocked = [r for r in results if r.is_blocked]
        if blocked:
            worst = max(blocked, key=lambda r: r.risk_score)
            if self._policy_engine.global_mode == "monitor":
                return GuardResult.warn(
                    guard_name=worst.guard_name,
                    reason=f"[MONITOR MODE] Would block: {worst.reason}",
                    risk_score=worst.risk_score,
                    details=worst.details,
                )
            return worst

        warned = [r for r in results if r.action == GuardAction.WARN]
        if warned:
            return max(warned, key=lambda r: r.risk_score)

        return results[0]

    @property
    def guards(self) -> dict[str, BaseGuard]:
        return self._guards

    @property
    def policy_engine(self) -> PolicyEngine:
        return self._policy_engine
