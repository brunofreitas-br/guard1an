"""CrewAI integration — protect CrewAI agents with Guard1an."""

from __future__ import annotations

import logging
from typing import Any

from guard1an.core.context import AgentContext, ToolCallContext
from guard1an.core.shield import Guard1an

logger = logging.getLogger("guard1an.crewai")

try:
    from crewai import Agent as CrewAgent

    _CREWAI_AVAILABLE = True
except ImportError:
    _CREWAI_AVAILABLE = False


class Guard1anCrewAIWrapper:
    """Wraps CrewAI tool execution with Guard1an protection.

    Usage:
        from guard1an import Guard1an
        from guard1an.integrations.crewai import shield_crew_tool

        shield = Guard1an.from_file("guard1an.yaml")

        # Wrap individual tools
        protected_tool = shield_crew_tool(my_tool, shield)
    """

    def __init__(self, tool: Any, shield: Guard1an, agent_name: str = "crewai-agent") -> None:
        self._tool = tool
        self._shield = shield
        self._context = AgentContext(agent_name=agent_name, framework="crewai")

    def __call__(self, *args: Any, **kwargs: Any) -> Any:
        tool_name = getattr(self._tool, "name", str(self._tool))
        tool_params = {"args": args, "kwargs": kwargs}

        tool_call = ToolCallContext(tool_name=tool_name, tool_params=tool_params)
        self._context.add_tool_call(tool_name, tool_params)

        # Evaluate tool call
        result = self._shield.evaluate_tool_call(self._context, tool_call)
        if result.is_blocked:
            raise Guard1anCrewAIBlockedError(
                f"🛡️ Guard1an blocked tool '{tool_name}': {result.reason}"
            )

        # Execute the actual tool
        output = self._tool(*args, **kwargs)

        # Check output
        if isinstance(output, str):
            self._context.output_text = output
            out_result = self._shield.evaluate_output(self._context)
            if out_result.is_blocked:
                raise Guard1anCrewAIBlockedError(
                    f"🛡️ Guard1an blocked output from '{tool_name}': {out_result.reason}"
                )
            if out_result.action.value == "redact":
                return out_result.details.get("redacted_text", output)

        return output

    def __getattr__(self, name: str) -> Any:
        return getattr(self._tool, name)


class Guard1anCrewAIBlockedError(Exception):
    """Raised when Guard1an blocks a CrewAI action."""
    pass


def shield_crew_tool(tool: Any, shield: Guard1an, agent_name: str = "crewai-agent") -> Guard1anCrewAIWrapper:
    """Wrap a CrewAI tool with Guard1an protection.

    Args:
        tool: A CrewAI tool (any callable with a 'name' attribute).
        shield: Guard1an instance.
        agent_name: Name for logging/tracking.

    Returns:
        Wrapped tool with Guard1an protection.
    """
    return Guard1anCrewAIWrapper(tool=tool, shield=shield, agent_name=agent_name)
