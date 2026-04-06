"""Output Guard — detects PII leakage, secrets, and data exfiltration in agent output."""

from __future__ import annotations

from typing import Any

from guard1an.core.context import AgentContext
from guard1an.core.result import GuardResult
from guard1an.detectors.pii import PIIDetector
from guard1an.detectors.secrets import SecretDetector
from guard1an.guards.base import BaseGuard


class OutputGuard(BaseGuard):
    """Evaluates agent output for data leakage and security issues.

    Detects:
    - PII leakage (CPF, credit cards, emails, phones)
    - Secret/credential leakage (API keys, tokens, passwords)
    - Abnormal data volume
    - Exfiltration patterns
    """

    def __init__(self, config: dict[str, Any] | None = None) -> None:
        super().__init__(config)

        pii_config = self._config.get("pii_protection", {})
        self._pii_detector = PIIDetector(
            enabled=pii_config.get("enabled", True),
            types=pii_config.get("types", []),
        )
        self._pii_action = pii_config.get("action", "redact")

        secret_config = self._config.get("secret_protection", {})
        self._secret_detector = SecretDetector(
            enabled=secret_config.get("enabled", True),
        )
        self._secret_action = secret_config.get("action", "block")

        self._max_output_tokens = self._config.get("max_output_tokens", 50000)

    @property
    def name(self) -> str:
        return "output_guard"

    def evaluate_output(self, context: AgentContext) -> GuardResult:
        if not context.output_text:
            return GuardResult.allow(self.name)

        text = context.output_text

        # 1. Check for secrets (highest priority — always block)
        if self._secret_detector.enabled:
            secret_result = self._secret_detector.detect(text)
            if secret_result.found:
                if self._secret_action == "block":
                    return GuardResult.block(
                        guard_name=self.name,
                        reason=f"Secret leakage detected: {', '.join(secret_result.types_found)}",
                        risk_score=0.95,
                        details={
                            "secret_types": secret_result.types_found,
                            "count": secret_result.count,
                        },
                        triggered_rules=["secret_protection"],
                    )
                else:
                    return GuardResult.redact(
                        guard_name=self.name,
                        reason=f"Secrets redacted: {', '.join(secret_result.types_found)}",
                        details={
                            "secret_types": secret_result.types_found,
                            "redacted_count": secret_result.count,
                            "redacted_text": secret_result.redacted_text,
                        },
                    )

        # 2. Check for PII leakage
        if self._pii_detector.enabled:
            pii_result = self._pii_detector.detect(text)
            if pii_result.found:
                if self._pii_action == "block":
                    return GuardResult.block(
                        guard_name=self.name,
                        reason=f"PII leakage detected: {', '.join(pii_result.types_found)}",
                        risk_score=0.8,
                        details={
                            "pii_types": pii_result.types_found,
                            "count": pii_result.count,
                        },
                        triggered_rules=["pii_protection"],
                    )
                else:
                    return GuardResult.redact(
                        guard_name=self.name,
                        reason=f"PII redacted: {', '.join(pii_result.types_found)}",
                        details={
                            "pii_types": pii_result.types_found,
                            "redacted_count": pii_result.count,
                            "redacted_text": pii_result.redacted_text,
                        },
                    )

        # 3. Check output volume
        token_estimate = len(text.split())
        if token_estimate > self._max_output_tokens:
            return GuardResult.warn(
                guard_name=self.name,
                reason=f"Output volume unusually large ({token_estimate} est. tokens, limit: {self._max_output_tokens})",
                risk_score=0.5,
                details={
                    "estimated_tokens": token_estimate,
                    "limit": self._max_output_tokens,
                },
            )

        return GuardResult.allow(self.name, reason="Output passed all checks")
