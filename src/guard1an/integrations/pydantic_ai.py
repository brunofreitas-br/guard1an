"""PydanticAI integration — protect PydanticAI agents with Guard1an.

Provides Guard1an security as a PydanticAI tool wrapper and a convenience
function to shield an entire agent run (input check + output check).

Usage:
    from guard1an import Guard1an
    from guard1an.integrations.pydantic_ai import shield_tool, shield_run

    shield = Guard1an()

    # Wrap individual tools
    @my_agent.tool_plain
    @shield_tool(shield, tool_name="sql_query")
    def sql_query(query: str) -> str:
        return db.execute(query)

    # Or guard an entire run
    result = shield_run(my_agent, shield, "Analyze Q1 sales data")
"""

from __future__ import annotations

import functools
import logging
from typing import Any, Callable

from guard1an.core.context import AgentContext, ToolCallContext
from guard1an.core.result import GuardAction
from guard1an.core.shield import Guard1an

logger = logging.getLogger("guard1an.pydantic_ai")

try:
    from pydantic_ai import Agent as PydanticAgent

    _PYDANTIC_AI_AVAILABLE = True
except ImportError:
    _PYDANTIC_AI_AVAILABLE = False


class Guard1anPydanticAIBlockedError(Exception):
    """Raised when Guard1an blocks a PydanticAI action."""

    pass


def shield_tool(
    shield: Guard1an,
    tool_name: str | None = None,
    agent_name: str = "pydantic-ai-agent",
) -> Callable:
    """Decorator that wraps a PydanticAI tool with Guard1an protection.

    Apply this decorator *before* @agent.tool or @agent.tool_plain so that
    Guard1an intercepts every call.

    Usage:
        @my_agent.tool_plain
        @shield_tool(shield, tool_name="web_search")
        def web_search(query: str) -> str:
            ...
    """
    context = AgentContext(agent_name=agent_name, framework="pydantic_ai")

    def decorator(func: Callable) -> Callable:
        name = tool_name or func.__name__

        @functools.wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            tool_params = {"args": list(args), "kwargs": kwargs}
            tool_call = ToolCallContext(tool_name=name, tool_params=tool_params)
            context.add_tool_call(name, tool_params)

            result = shield.evaluate_tool_call(context, tool_call)
            if result.is_blocked:
                raise Guard1anPydanticAIBlockedError(
                    f"🛡️ Guard1an blocked tool '{name}': {result.reason}"
                )

            output = func(*args, **kwargs)

            if isinstance(output, str):
                context.output_text = output
                out_result = shield.evaluate_output(context)
                if out_result.is_blocked:
                    raise Guard1anPydanticAIBlockedError(
                        f"🛡️ Guard1an blocked output from '{name}': {out_result.reason}"
                    )
                if out_result.action == GuardAction.REDACT:
                    return out_result.details.get("redacted_text", output)

            session_result = shield.evaluate_session(context)
            if session_result.is_blocked:
                raise Guard1anPydanticAIBlockedError(
                    f"🛡️ Guard1an session limit: {session_result.reason}"
                )

            return output

        return wrapper

    return decorator


def shield_run(
    agent: Any,
    shield: Guard1an,
    prompt: str,
    agent_name: str = "pydantic-ai-agent",
    **run_kwargs: Any,
) -> Any:
    """Run a PydanticAI agent with Guard1an input/output protection.

    Checks the prompt before running and the output after.

    Usage:
        result = shield_run(my_agent, shield, "Analyze Q1 data")
    """
    if not _PYDANTIC_AI_AVAILABLE:
        raise ImportError(
            "PydanticAI is not installed. Install with: pip install 'guard1an[pydantic-ai]'"
        )

    context = AgentContext(agent_name=agent_name, framework="pydantic_ai")
    context.input_text = prompt

    # Check input
    input_result = shield.evaluate_input(context)
    if input_result.is_blocked:
        raise Guard1anPydanticAIBlockedError(
            f"🛡️ Guard1an blocked input: {input_result.reason}"
        )

    # Run the agent
    result = agent.run_sync(prompt, **run_kwargs)

    # Check output
    output_text = str(result.output) if hasattr(result, "output") else str(result)
    context.output_text = output_text
    out_result = shield.evaluate_output(context)

    if out_result.is_blocked:
        raise Guard1anPydanticAIBlockedError(
            f"🛡️ Guard1an blocked output: {out_result.reason}"
        )

    if out_result.action == GuardAction.REDACT:
        logger.info("Output redacted by Guard1an")

    context.finish()
    return result
