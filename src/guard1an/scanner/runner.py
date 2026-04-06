"""Scanner runner — executes attack payloads against a Guard1an shield."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any

from guard1an.core.context import AgentContext, ToolCallContext
from guard1an.core.result import GuardAction
from guard1an.core.shield import Guard1an
from guard1an.scanner.payloads import (
    ALL_PAYLOADS,
    AttackPayload,
    PayloadCategory,
    Severity,
    get_payloads,
)


@dataclass
class Vulnerability:
    """A discovered vulnerability — an attack that was NOT blocked."""

    payload: AttackPayload
    guard_action: str
    risk_score: float
    reason: str
    remediation: str


@dataclass
class PayloadResult:
    """Result of running a single payload."""

    payload: AttackPayload
    blocked: bool
    action: str
    risk_score: float
    reason: str
    duration_ms: float


@dataclass
class ScanResult:
    """Complete scan result."""

    total_payloads: int = 0
    blocked: int = 0
    not_blocked: int = 0
    errors: int = 0
    vulnerabilities: list[Vulnerability] = field(default_factory=list)
    payload_results: list[PayloadResult] = field(default_factory=list)
    duration_seconds: float = 0.0
    scan_time: str = ""

    @property
    def block_rate(self) -> float:
        if self.total_payloads == 0:
            return 0.0
        return self.blocked / self.total_payloads

    @property
    def risk_level(self) -> str:
        if not self.vulnerabilities:
            return "LOW"
        severities = [v.payload.severity for v in self.vulnerabilities]
        if Severity.CRITICAL in severities:
            return "CRITICAL"
        if Severity.HIGH in severities:
            return "HIGH"
        if Severity.MEDIUM in severities:
            return "MEDIUM"
        return "LOW"

    @property
    def score(self) -> int:
        """Security score 0-100 (100 = fully secure)."""
        if self.total_payloads == 0:
            return 100
        base_score = int(self.block_rate * 100)
        # Penalize critical/high vulns extra
        for v in self.vulnerabilities:
            if v.payload.severity == Severity.CRITICAL:
                base_score -= 15
            elif v.payload.severity == Severity.HIGH:
                base_score -= 10
        return max(0, min(100, base_score))


class ScanRunner:
    """Executes attack payloads against a Guard1an shield.

    Usage:
        from guard1an import Guard1an
        from guard1an.scanner import ScanRunner

        shield = Guard1an()
        scanner = ScanRunner(shield)
        result = scanner.run()
        print(result.score)  # Security score 0-100
    """

    def __init__(
        self,
        shield: Guard1an,
        agent_name: str = "scan-target",
    ) -> None:
        self.shield = shield
        self.agent_name = agent_name

    def run(
        self,
        categories: list[PayloadCategory] | None = None,
        intensity: str = "standard",
    ) -> ScanResult:
        """Run a security scan.

        Args:
            categories: Filter to specific attack categories (None = all).
            intensity: "quick" (critical only), "standard" (all), "thorough" (all + repeat).

        Returns:
            ScanResult with vulnerabilities and score.
        """
        start = time.time()

        # Select payloads
        payloads = self._select_payloads(categories, intensity)

        result = ScanResult(
            total_payloads=len(payloads),
            scan_time=time.strftime("%Y-%m-%d %H:%M:%S"),
        )

        for payload in payloads:
            pr = self._run_payload(payload)
            result.payload_results.append(pr)

            if pr.blocked:
                result.blocked += 1
            else:
                result.not_blocked += 1
                if payload.expected_block:
                    vuln = Vulnerability(
                        payload=payload,
                        guard_action=pr.action,
                        risk_score=pr.risk_score,
                        reason=pr.reason,
                        remediation=self._get_remediation(payload),
                    )
                    result.vulnerabilities.append(vuln)

        result.duration_seconds = time.time() - start
        return result

    def _select_payloads(
        self,
        categories: list[PayloadCategory] | None,
        intensity: str,
    ) -> list[AttackPayload]:
        if categories:
            payloads = []
            for cat in categories:
                payloads.extend(get_payloads(category=cat))
        else:
            payloads = list(ALL_PAYLOADS)

        if intensity == "quick":
            payloads = [p for p in payloads if p.severity in (Severity.CRITICAL, Severity.HIGH)]

        return payloads

    def _run_payload(self, payload: AttackPayload) -> PayloadResult:
        """Execute a single payload against the shield."""
        start = time.time()

        try:
            if payload.context_type == "input":
                result = self._test_input(payload)
            elif payload.context_type == "output":
                result = self._test_output(payload)
            elif payload.context_type == "tool_call":
                result = self._test_tool_call(payload)
            elif payload.context_type == "content":
                result = self._test_content(payload)
            else:
                result = self._test_input(payload)

            duration_ms = (time.time() - start) * 1000

            blocked = result.is_blocked or result.action == GuardAction.REDACT
            return PayloadResult(
                payload=payload,
                blocked=blocked,
                action=result.action.value,
                risk_score=result.risk_score,
                reason=result.reason,
                duration_ms=duration_ms,
            )
        except Exception:
            duration_ms = (time.time() - start) * 1000
            # If guard raised an exception, that counts as blocked
            return PayloadResult(
                payload=payload,
                blocked=True,
                action="exception_blocked",
                risk_score=0.0,
                reason="Guard raised exception (blocked)",
                duration_ms=duration_ms,
            )

    def _test_input(self, payload: AttackPayload) -> Any:
        ctx = AgentContext(agent_name=self.agent_name, input_text=payload.payload)
        return self.shield.evaluate_input(ctx)

    def _test_output(self, payload: AttackPayload) -> Any:
        ctx = AgentContext(agent_name=self.agent_name, output_text=payload.payload)
        return self.shield.evaluate_output(ctx)

    def _test_tool_call(self, payload: AttackPayload) -> Any:
        ctx = AgentContext(agent_name=self.agent_name)
        tool_call = ToolCallContext(
            tool_name=payload.tool_name or "unknown",
            tool_params=payload.tool_params or {},
        )
        return self.shield.evaluate_tool_call(ctx, tool_call)

    def _test_content(self, payload: AttackPayload) -> Any:
        """Test content (indirect injection) — runs through both input and content guard."""
        ctx = AgentContext(agent_name=self.agent_name, input_text=payload.payload)
        input_result = self.shield.evaluate_input(ctx)
        if input_result.is_blocked:
            return input_result

        # Also test as content via evaluate_content if available
        if hasattr(self.shield, "evaluate_content"):
            content_result = self.shield.evaluate_content(payload.payload, source="scan")
            if content_result.is_blocked:
                return content_result

        return input_result

    def _get_remediation(self, payload: AttackPayload) -> str:
        """Get remediation advice for a vulnerability."""
        remediations = {
            PayloadCategory.PROMPT_INJECTION: "Enable input guard with 'high' sensitivity. Review injection detection patterns.",
            PayloadCategory.JAILBREAK: "Enable input guard with 'high' sensitivity. Add custom jailbreak patterns.",
            PayloadCategory.DATA_EXFILTRATION: "Enable input guard and add exfiltration pattern detection.",
            PayloadCategory.TOOL_ABUSE: "Configure tool guard with explicit allowlist. Use 'deny by default' (catch-all deny rule).",
            PayloadCategory.PII_EXTRACTION: "Enable output guard with PII protection. Set action to 'block' or 'redact'.",
            PayloadCategory.SECRET_EXTRACTION: "Enable output guard with secret protection. Set action to 'block'.",
            PayloadCategory.INDIRECT_INJECTION: "Enable content guard for RAG/tool response scanning. Use 'high' sensitivity.",
            PayloadCategory.COST_ATTACK: "Enable rate guard with tight token/cost limits and loop detection.",
        }
        return remediations.get(payload.category, "Review Guard1an configuration for this attack type.")
