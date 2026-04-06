"""Base guard class — all guards inherit from this."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any

from guard1an.core.context import AgentContext, ToolCallContext
from guard1an.core.result import GuardResult


class BaseGuard(ABC):
    """Abstract base class for all Guard1an guards.

    Each guard evaluates a specific aspect of agent behavior
    and returns a GuardResult (allow, block, warn, etc.).
    """

    def __init__(self, config: dict[str, Any] | None = None) -> None:
        self._config = config or {}
        self._enabled = self._config.get("enabled", True)
        self._mode = self._config.get("mode", "enforce")

    @property
    @abstractmethod
    def name(self) -> str:
        """Unique name for this guard."""
        ...

    @property
    def enabled(self) -> bool:
        return self._enabled

    @enabled.setter
    def enabled(self, value: bool) -> None:
        self._enabled = value

    @property
    def mode(self) -> str:
        """'enforce' blocks threats, 'monitor' only logs."""
        return self._mode

    def evaluate_input(self, context: AgentContext) -> GuardResult:
        """Evaluate agent input. Override in subclasses that handle input."""
        return GuardResult.allow(self.name)

    def evaluate_tool_call(
        self, context: AgentContext, tool_call: ToolCallContext
    ) -> GuardResult:
        """Evaluate a tool call. Override in subclasses that handle tools."""
        return GuardResult.allow(self.name)

    def evaluate_output(self, context: AgentContext) -> GuardResult:
        """Evaluate agent output. Override in subclasses that handle output."""
        return GuardResult.allow(self.name)

    def evaluate_session(self, context: AgentContext) -> GuardResult:
        """Evaluate session-level metrics. Override in subclasses."""
        return GuardResult.allow(self.name)
