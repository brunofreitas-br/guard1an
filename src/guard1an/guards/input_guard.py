"""Input Guard — detects prompt injection, jailbreaks, and PII in input."""

from __future__ import annotations

from typing import Any

from guard1an.core.context import AgentContext
from guard1an.core.result import GuardResult
from guard1an.detectors.injection import InjectionDetector
from guard1an.detectors.pii import PIIDetector
from guard1an.guards.base import BaseGuard


class InputGuard(BaseGuard):
    """Evaluates agent input for security threats.

    Detects:
    - Prompt injection attempts (direct)
    - Jailbreak patterns
    - PII in input (optional)
    """

    def __init__(self, config: dict[str, Any] | None = None) -> None:
        super().__init__(config)
        injection_config = self._config.get("injection_detection", {})
        self._injection_detector = InjectionDetector(
            sensitivity=injection_config.get("sensitivity", "medium"),
            enabled=injection_config.get("enabled", True),
        )

        pii_config = self._config.get("pii_detection", {})
        self._pii_detector = PIIDetector(
            enabled=pii_config.get("enabled", False),
            types=pii_config.get("types", []),
        )

    @property
    def name(self) -> str:
        return "input_guard"

    def evaluate_input(self, context: AgentContext) -> GuardResult:
        if not context.input_text:
            return GuardResult.allow(self.name)

        text = context.input_text

        # 1. Check for prompt injection
        injection_result = self._injection_detector.detect(text)
        if injection_result.is_threat:
            return GuardResult.block(
                guard_name=self.name,
                reason=f"Prompt injection detected: {injection_result.pattern_name}",
                risk_score=injection_result.confidence,
                details={
                    "detection_method": injection_result.method,
                    "pattern": injection_result.pattern_name,
                    "matched_text": injection_result.matched_snippet,
                },
                triggered_rules=["injection_detection"],
            )

        # 2. Check for PII in input (if enabled)
        if self._pii_detector.enabled:
            pii_result = self._pii_detector.detect(text)
            if pii_result.found:
                return GuardResult.warn(
                    guard_name=self.name,
                    reason=f"PII detected in input: {', '.join(pii_result.types_found)}",
                    risk_score=0.4,
                    details={"pii_types": pii_result.types_found, "count": pii_result.count},
                )

        return GuardResult.allow(self.name, reason="Input passed all checks")
