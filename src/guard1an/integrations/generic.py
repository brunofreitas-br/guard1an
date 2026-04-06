"""Generic integration — protect any Python-based agent with Guard1an."""

from __future__ import annotations

import functools
import logging
from typing import Any, Callable

from guard1an.core.context import AgentContext, ToolCallContext
from guard1an.core.result import GuardAction
from guard1an.core.shield import Guard1an

logger = logging.getLogger("guard1an.generic")


class GuardedFunction:
    """Wraps any function as a guarded tool call.

    Usage:
        from guard1an import Guard1an
        from guard1an.integrations.generic import GuardedFunction

        shield = Guard1an()

        @GuardedFunction(shield, tool_name="sql_query")
        def query_database(query: str, database: str = "main"):
            return db.execute(query)

        # Now every call is protected
        result = query_database("SELECT * FROM users")
    """

    def __init__(
        self,
        shield: Guard1an,
        tool_name: str | None = None,
        agent_name: str = "generic-agent",
    ) -> None:
        self._shield = shield
        self._tool_name = tool_name
        self._agent_name = agent_name
        self._context = AgentContext(agent_name=agent_name, framework="generic")

    def __call__(self, func: Callable) -> Callable:
        tool_name = self._tool_name or func.__name__

        @functools.wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            tool_params = {"args": list(args), "kwargs": kwargs}
            tool_call = ToolCallContext(tool_name=tool_name, tool_params=tool_params)
            self._context.add_tool_call(tool_name, tool_params)

            # Check tool call
            result = self._shield.evaluate_tool_call(self._context, tool_call)
            if result.is_blocked:
                raise Guard1anGenericBlockedError(
                    f"🛡️ Guard1an blocked '{tool_name}': {result.reason}"
                )

            # Execute
            output = func(*args, **kwargs)

            # Check output if string
            if isinstance(output, str):
                self._context.output_text = output
                out_result = self._shield.evaluate_output(self._context)
                if out_result.is_blocked:
                    raise Guard1anGenericBlockedError(
                        f"🛡️ Guard1an blocked output from '{tool_name}': {out_result.reason}"
                    )
                if out_result.action == GuardAction.REDACT:
                    return out_result.details.get("redacted_text", output)

            # Check session
            session_result = self._shield.evaluate_session(self._context)
            if session_result.is_blocked:
                raise Guard1anGenericBlockedError(
                    f"🛡️ Guard1an session limit: {session_result.reason}"
                )

            return output

        return wrapper


class Guard1anGenericBlockedError(Exception):
    """Raised when Guard1an blocks a generic function call."""
    pass


class GuardedAgent:
    """Generic agent wrapper — guards input, tool calls, and output.

    Usage:
        from guard1an import Guard1an
        from guard1an.integrations.generic import GuardedAgent

        shield = Guard1an()
        agent = GuardedAgent(shield, name="my-agent")

        # Check input
        agent.check_input("Analyze Q1 sales data")

        # Guard tool calls
        agent.guard_tool_call("sql_query", {"query": "SELECT...", "db": "analytics"})

        # Check output before returning to user
        safe_output = agent.check_output(raw_output)
    """

    def __init__(self, shield: Guard1an, name: str = "generic-agent") -> None:
        self._shield = shield
        self.context = AgentContext(agent_name=name, framework="generic")

    def check_input(self, text: str) -> str:
        """Check and validate input text. Raises if blocked."""
        self.context.input_text = text
        result = self._shield.evaluate_input(self.context)
        if result.is_blocked:
            raise Guard1anGenericBlockedError(
                f"🛡️ Guard1an blocked input: {result.reason}"
            )
        return text

    def guard_tool_call(self, tool_name: str, params: dict[str, Any] | None = None) -> None:
        """Guard a tool call. Raises if blocked."""
        tool_call = ToolCallContext(tool_name=tool_name, tool_params=params or {})
        self.context.add_tool_call(tool_name, params or {})

        result = self._shield.evaluate_tool_call(self.context, tool_call)
        if result.is_blocked:
            raise Guard1anGenericBlockedError(
                f"🛡️ Guard1an blocked tool '{tool_name}': {result.reason}"
            )

    def check_output(self, text: str) -> str:
        """Check and validate output. Returns redacted text if needed."""
        self.context.output_text = text
        result = self._shield.evaluate_output(self.context)

        if result.is_blocked:
            raise Guard1anGenericBlockedError(
                f"🛡️ Guard1an blocked output: {result.reason}"
            )

        if result.action == GuardAction.REDACT:
            return result.details.get("redacted_text", text)

        return text

    def finish(self) -> None:
        """Mark session as complete."""
        self.context.finish()
