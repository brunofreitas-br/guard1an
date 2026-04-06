"""OpenAI Agents SDK integration — protect OpenAI agents with Guard1an.

Provides Guard1an security as native OpenAI Agents SDK guardrails
(input_guardrail, output_guardrail, tool wrappers) and lifecycle hooks.

Usage:
    from agents import Agent, Runner
    from guard1an import Guard1an
    from guard1an.integrations.openai_agents import (
        guard1an_input_guardrail,
        guard1an_output_guardrail,
        shield_tool,
    )

    shield = Guard1an()

    agent = Agent(
        name="My Agent",
        input_guardrails=[guard1an_input_guardrail(shield)],
        output_guardrails=[guard1an_output_guardrail(shield)],
        tools=[shield_tool(my_tool, shield)],
    )
"""

from __future__ import annotations

import functools
import logging
from typing import Any, Callable

from guard1an.core.context import AgentContext, ToolCallContext
from guard1an.core.result import GuardAction
from guard1an.core.shield import Guard1an

logger = logging.getLogger("guard1an.openai_agents")

try:
    from agents import (
        Agent as OpenAIAgent,
        GuardrailFunctionOutput,
        RunContextWrapper,
        TResponseInputItem,
        input_guardrail,
        output_guardrail,
    )

    _OPENAI_AGENTS_AVAILABLE = True
except ImportError:
    _OPENAI_AGENTS_AVAILABLE = False


class Guard1anOpenAIAgentsBlockedError(Exception):
    """Raised when Guard1an blocks an OpenAI Agents SDK action."""

    pass


def guard1an_input_guardrail(
    shield: Guard1an,
    agent_name: str = "openai-agent",
) -> Any:
    """Create an OpenAI Agents SDK input guardrail powered by Guard1an.

    Checks user input for prompt injection, jailbreaks, and PII.

    Usage:
        shield = Guard1an()
        agent = Agent(
            name="My Agent",
            input_guardrails=[guard1an_input_guardrail(shield)],
        )
    """
    if not _OPENAI_AGENTS_AVAILABLE:
        raise ImportError(
            "OpenAI Agents SDK is not installed. Install with: "
            "pip install 'guard1an[openai-agents]'"
        )

    @input_guardrail
    async def _guard1an_input_check(
        ctx: RunContextWrapper,
        agent: OpenAIAgent,
        input: str | list[TResponseInputItem],
    ) -> GuardrailFunctionOutput:
        context = AgentContext(agent_name=agent_name, framework="openai_agents")

        # Extract text from input
        if isinstance(input, str):
            input_text = input
        elif isinstance(input, list):
            parts = []
            for item in input:
                if isinstance(item, str):
                    parts.append(item)
                elif isinstance(item, dict):
                    content = item.get("content", "")
                    if isinstance(content, str):
                        parts.append(content)
                    elif isinstance(content, list):
                        for part in content:
                            if isinstance(part, dict):
                                parts.append(part.get("text", ""))
            input_text = " ".join(parts)
        else:
            input_text = str(input)

        context.input_text = input_text
        result = shield.evaluate_input(context)

        return GuardrailFunctionOutput(
            output_info={
                "guard": "guard1an_input",
                "action": result.action.value,
                "reason": result.reason,
                "risk_score": result.risk_score,
            },
            tripwire_triggered=result.is_blocked,
        )

    return _guard1an_input_check


def guard1an_output_guardrail(
    shield: Guard1an,
    agent_name: str = "openai-agent",
) -> Any:
    """Create an OpenAI Agents SDK output guardrail powered by Guard1an.

    Checks agent output for PII leakage, secrets, and data exfiltration.

    Usage:
        shield = Guard1an()
        agent = Agent(
            name="My Agent",
            output_guardrails=[guard1an_output_guardrail(shield)],
        )
    """
    if not _OPENAI_AGENTS_AVAILABLE:
        raise ImportError(
            "OpenAI Agents SDK is not installed. Install with: "
            "pip install 'guard1an[openai-agents]'"
        )

    @output_guardrail
    async def _guard1an_output_check(
        ctx: RunContextWrapper,
        agent: OpenAIAgent,
        output: Any,
    ) -> GuardrailFunctionOutput:
        context = AgentContext(agent_name=agent_name, framework="openai_agents")

        output_text = str(output)
        context.output_text = output_text
        result = shield.evaluate_output(context)

        return GuardrailFunctionOutput(
            output_info={
                "guard": "guard1an_output",
                "action": result.action.value,
                "reason": result.reason,
                "risk_score": result.risk_score,
                "redacted": result.action == GuardAction.REDACT,
            },
            tripwire_triggered=result.is_blocked,
        )

    return _guard1an_output_check


def shield_tool(
    tool_func: Callable,
    shield: Guard1an,
    tool_name: str | None = None,
    agent_name: str = "openai-agent",
) -> Callable:
    """Wrap an OpenAI Agents SDK tool with Guard1an protection.

    Intercepts tool calls for allowlist/denylist, parameter validation,
    and rate limiting before execution.

    Usage:
        from agents import function_tool

        @function_tool
        def sql_query(query: str, database: str) -> str:
            return db.execute(query)

        # Wrap it
        protected = shield_tool(sql_query, shield)
        agent = Agent(tools=[protected])
    """
    context = AgentContext(agent_name=agent_name, framework="openai_agents")
    name = tool_name or getattr(tool_func, "name", getattr(tool_func, "__name__", "unknown_tool"))

    @functools.wraps(tool_func)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        tool_params = {"args": list(args), "kwargs": kwargs} if args else dict(kwargs)
        tool_call = ToolCallContext(tool_name=name, tool_params=tool_params)
        context.add_tool_call(name, tool_params)

        result = shield.evaluate_tool_call(context, tool_call)
        if result.is_blocked:
            raise Guard1anOpenAIAgentsBlockedError(
                f"🛡️ Guard1an blocked tool '{name}': {result.reason}"
            )

        output = tool_func(*args, **kwargs)

        if isinstance(output, str):
            context.output_text = output
            out_result = shield.evaluate_output(context)
            if out_result.is_blocked:
                raise Guard1anOpenAIAgentsBlockedError(
                    f"🛡️ Guard1an blocked output from '{name}': {out_result.reason}"
                )
            if out_result.action == GuardAction.REDACT:
                return out_result.details.get("redacted_text", output)

        return output

    # Preserve tool metadata for OpenAI SDK
    for attr in ("name", "description", "params_json_schema", "__tool_params__"):
        if hasattr(tool_func, attr):
            setattr(wrapper, attr, getattr(tool_func, attr))

    return wrapper
