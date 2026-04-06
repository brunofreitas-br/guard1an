"""Agno integration — protect Agno agents with Guard1an.

Provides Guard1an security as an Agno tool wrapper that intercepts
tool calls and validates input/output.

Usage:
    from agno.agent import Agent
    from guard1an import Guard1an
    from guard1an.integrations.agno import shield_tool, shield_agent_run

    shield = Guard1an()

    # Wrap individual tools
    protected_tool = shield_tool(get_weather, shield)
    agent = Agent(model=..., tools=[protected_tool])

    # Or guard input/output around a run
    response = shield_agent_run(agent, shield, "Analyze Q1 data")
"""

from __future__ import annotations

import functools
import logging
from typing import Any, Callable

from guard1an.core.context import AgentContext, ToolCallContext
from guard1an.core.result import GuardAction
from guard1an.core.shield import Guard1an

logger = logging.getLogger("guard1an.agno")

try:
    from agno.agent import Agent as AgnoAgent

    _AGNO_AVAILABLE = True
except ImportError:
    _AGNO_AVAILABLE = False


class Guard1anAgnoBlockedError(Exception):
    """Raised when Guard1an blocks an Agno action."""

    pass


def shield_tool(
    tool_func: Callable,
    shield: Guard1an,
    tool_name: str | None = None,
    agent_name: str = "agno-agent",
) -> Callable:
    """Wrap an Agno tool function with Guard1an protection.

    Args:
        tool_func: The tool function to protect.
        shield: Guard1an instance.
        tool_name: Override name for the tool (defaults to function name).
        agent_name: Name for logging/tracking.

    Returns:
        Wrapped function with Guard1an protection.

    Usage:
        def get_weather(city: str) -> str:
            return f"Sunny in {city}"

        protected = shield_tool(get_weather, shield)
        agent = Agent(model=..., tools=[protected])
    """
    context = AgentContext(agent_name=agent_name, framework="agno")
    name = tool_name or getattr(tool_func, "__name__", "unknown_tool")

    @functools.wraps(tool_func)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        # Filter out Agno built-in params for Guard1an tracking
        tool_params = {
            k: v
            for k, v in kwargs.items()
            if k not in ("agent", "team", "run_context", "images", "videos", "audio", "files")
        }
        if args:
            tool_params["args"] = list(args)

        tool_call = ToolCallContext(tool_name=name, tool_params=tool_params)
        context.add_tool_call(name, tool_params)

        # Evaluate tool call
        result = shield.evaluate_tool_call(context, tool_call)
        if result.is_blocked:
            raise Guard1anAgnoBlockedError(
                f"🛡️ Guard1an blocked tool '{name}': {result.reason}"
            )

        # Execute the actual tool
        output = tool_func(*args, **kwargs)

        # Check output
        if isinstance(output, str):
            context.output_text = output
            out_result = shield.evaluate_output(context)
            if out_result.is_blocked:
                raise Guard1anAgnoBlockedError(
                    f"🛡️ Guard1an blocked output from '{name}': {out_result.reason}"
                )
            if out_result.action == GuardAction.REDACT:
                return out_result.details.get("redacted_text", output)

        # Check session limits
        session_result = shield.evaluate_session(context)
        if session_result.is_blocked:
            raise Guard1anAgnoBlockedError(
                f"🛡️ Guard1an session limit: {session_result.reason}"
            )

        return output

    # Preserve docstring for Agno tool schema generation
    wrapper.__doc__ = tool_func.__doc__
    return wrapper


def shield_agent_run(
    agent: Any,
    shield: Guard1an,
    prompt: str,
    agent_name: str = "agno-agent",
    **run_kwargs: Any,
) -> Any:
    """Run an Agno agent with Guard1an input/output protection.

    Checks the prompt before running and the response after.

    Usage:
        from agno.agent import Agent
        from agno.models.openai import OpenAIResponses

        agent = Agent(model=OpenAIResponses(id="gpt-4o"))
        response = shield_agent_run(agent, shield, "Analyze sales data")
    """
    if not _AGNO_AVAILABLE:
        raise ImportError(
            "Agno is not installed. Install with: pip install 'guard1an[agno]'"
        )

    context = AgentContext(agent_name=agent_name, framework="agno")
    context.input_text = prompt

    # Check input
    input_result = shield.evaluate_input(context)
    if input_result.is_blocked:
        raise Guard1anAgnoBlockedError(
            f"🛡️ Guard1an blocked input: {input_result.reason}"
        )

    # Run the agent
    response = agent.run(prompt, **run_kwargs)

    # Check output
    output_text = ""
    if hasattr(response, "content"):
        output_text = str(response.content)
    elif isinstance(response, str):
        output_text = response
    else:
        output_text = str(response)

    context.output_text = output_text
    out_result = shield.evaluate_output(context)

    if out_result.is_blocked:
        raise Guard1anAgnoBlockedError(
            f"🛡️ Guard1an blocked output: {out_result.reason}"
        )

    if out_result.action == GuardAction.REDACT:
        logger.info("Output redacted by Guard1an")

    context.finish()
    return response
