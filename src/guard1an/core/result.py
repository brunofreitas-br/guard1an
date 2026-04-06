"""Guard results — the outcome of every guard evaluation."""

from __future__ import annotations

from enum import Enum

from pydantic import BaseModel, Field


class GuardAction(str, Enum):
    """Action taken by a guard after evaluation."""

    ALLOW = "allow"
    BLOCK = "block"
    WARN = "warn"
    REDACT = "redact"
    THROTTLE = "throttle"
    ESCALATE = "escalate"
    MODIFY = "modify"


class GuardResult(BaseModel):
    """Result of a single guard evaluation."""

    guard_name: str = Field(description="Name of the guard that produced this result")
    action: GuardAction = Field(description="Action taken")
    risk_score: float = Field(
        default=0.0, ge=0.0, le=1.0, description="Risk score from 0.0 (safe) to 1.0 (dangerous)"
    )
    reason: str = Field(default="", description="Human-readable reason for the action")
    details: dict = Field(default_factory=dict, description="Additional details about the evaluation")
    triggered_rules: list[str] = Field(
        default_factory=list, description="List of policy rules that triggered"
    )

    @property
    def is_blocked(self) -> bool:
        return self.action == GuardAction.BLOCK

    @property
    def is_allowed(self) -> bool:
        return self.action == GuardAction.ALLOW

    @staticmethod
    def allow(guard_name: str, reason: str = "No threats detected") -> GuardResult:
        return GuardResult(guard_name=guard_name, action=GuardAction.ALLOW, reason=reason)

    @staticmethod
    def block(
        guard_name: str,
        reason: str,
        risk_score: float = 1.0,
        details: dict | None = None,
        triggered_rules: list[str] | None = None,
    ) -> GuardResult:
        return GuardResult(
            guard_name=guard_name,
            action=GuardAction.BLOCK,
            reason=reason,
            risk_score=risk_score,
            details=details or {},
            triggered_rules=triggered_rules or [],
        )

    @staticmethod
    def warn(
        guard_name: str,
        reason: str,
        risk_score: float = 0.5,
        details: dict | None = None,
    ) -> GuardResult:
        return GuardResult(
            guard_name=guard_name,
            action=GuardAction.WARN,
            reason=reason,
            risk_score=risk_score,
            details=details or {},
        )

    @staticmethod
    def redact(
        guard_name: str, reason: str, details: dict | None = None
    ) -> GuardResult:
        return GuardResult(
            guard_name=guard_name,
            action=GuardAction.REDACT,
            reason=reason,
            risk_score=0.6,
            details=details or {},
        )
