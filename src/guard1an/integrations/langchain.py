"""LangChain integration — protect LangChain agents with Guard1an."""

from __future__ import annotations

import logging
from typing import Any

from guard1an.core.context import AgentContext, ToolCallContext
from guard1an.core.result import GuardAction
from guard1an.core.shield import Guard1an

logger = logging.getLogger("guard1an.langchain")

try:
    from langchain_core.callbacks import BaseCallbackHandler

    _LANGCHAIN_AVAILABLE = True
except ImportError:
    _LANGCHAIN_AVAILABLE = False

    class BaseCallbackHandler:  # type: ignore[no-redef]
        """Stub when langchain is not installed."""
        pass


class Guard1anLangChainHandler(BaseCallbackHandler):
    """LangChain callback handler that integrates Guard1an security.

    Intercepts all LangChain agent events and runs them through
    Guard1an guards in real-time.

    Usage:
        from guard1an import Guard1an
        from guard1an.integrations.langchain import Guard1anLangChainHandler

        shield = Guard1an()
        handler = Guard1anLangChainHandler(shield)

        # Add to any LangChain agent
        agent.invoke({"input": "..."}, config={"callbacks": [handler]})
    """

    def __init__(self, shield: Guard1an, agent_name: str = "langchain-agent") -> None:
        if not _LANGCHAIN_AVAILABLE:
            raise ImportError(
                "LangChain is not installed. Install with: pip install 'guard1an[langchain]'"
            )
        super().__init__()
        self.shield = shield
        self.context = AgentContext(agent_name=agent_name, framework="langchain")
        self._blocked = False

    @property
    def is_blocked(self) -> bool:
        return self._blocked

    def on_chain_start(
        self,
        serialized: dict[str, Any],
        inputs: dict[str, Any],
        **kwargs: Any,
    ) -> None:
        """Called when agent chain starts."""
        input_text = inputs.get("input", str(inputs))
        self.context.input_text = input_text

        result = self.shield.evaluate_input(self.context)
        if result.is_blocked:
            self._blocked = True
            raise Guard1anBlockedError(
                f"🛡️ Guard1an blocked input: {result.reason}"
            )

    def on_tool_start(
        self,
        serialized: dict[str, Any],
        input_str: str,
        **kwargs: Any,
    ) -> None:
        """Called when agent invokes a tool."""
        if self._blocked:
            return

        tool_name = serialized.get("name", kwargs.get("name", "unknown_tool"))

        # Parse tool params
        tool_params: dict[str, Any] = {}
        if isinstance(input_str, str):
            tool_params = {"input": input_str}
        elif isinstance(input_str, dict):
            tool_params = input_str

        tool_call = ToolCallContext(tool_name=tool_name, tool_params=tool_params)
        self.context.add_tool_call(tool_name, tool_params)

        result = self.shield.evaluate_tool_call(self.context, tool_call)
        if result.is_blocked:
            self._blocked = True
            raise Guard1anBlockedError(
                f"🛡️ Guard1an blocked tool call '{tool_name}': {result.reason}"
            )

    def on_tool_end(self, output: str, **kwargs: Any) -> None:
        """Called when a tool returns."""
        if self._blocked:
            return

        # Check session limits after each tool call
        session_result = self.shield.evaluate_session(self.context)
        if session_result.is_blocked:
            self._blocked = True
            raise Guard1anBlockedError(
                f"🛡️ Guard1an blocked session: {session_result.reason}"
            )

    def on_llm_start(
        self,
        serialized: dict[str, Any],
        prompts: list[str],
        **kwargs: Any,
    ) -> None:
        """Called when LLM is invoked."""
        if self._blocked:
            return

    def on_llm_end(self, response: Any, **kwargs: Any) -> None:
        """Called when LLM returns."""
        if self._blocked:
            return

        # Track token usage
        if hasattr(response, "llm_output") and response.llm_output:
            usage = response.llm_output.get("token_usage", {})
            total = usage.get("total_tokens", 0)
            if total:
                self.context.add_tokens(total)

    def on_chain_end(self, outputs: dict[str, Any], **kwargs: Any) -> None:
        """Called when agent chain ends."""
        if self._blocked:
            return

        output_text = outputs.get("output", str(outputs))
        self.context.output_text = output_text

        result = self.shield.evaluate_output(self.context)
        if result.action == GuardAction.REDACT:
            # Replace output with redacted version
            redacted = result.details.get("redacted_text", output_text)
            outputs["output"] = redacted
            logger.info("Output redacted by Guard1an")
        elif result.is_blocked:
            raise Guard1anBlockedError(
                f"🛡️ Guard1an blocked output: {result.reason}"
            )

        self.context.finish()

    def on_chain_error(self, error: BaseException, **kwargs: Any) -> None:
        """Called when chain errors."""
        self.context.finish()


class Guard1anBlockedError(Exception):
    """Raised when Guard1an blocks an agent action."""
    pass


def shield_agent(agent: Any, shield: Guard1an, agent_name: str = "langchain-agent") -> _GuardedAgent:
    """Wrap a LangChain agent with Guard1an protection.

    Usage:
        shield = Guard1an()
        protected = shield_agent(my_agent, shield)
        result = protected.invoke("What are Q1 sales?")
    """
    if not _LANGCHAIN_AVAILABLE:
        raise ImportError(
            "LangChain is not installed. Install with: pip install 'guard1an[langchain]'"
        )
    return _GuardedAgent(agent=agent, shield=shield, agent_name=agent_name)


class _GuardedAgent:
    """Wrapper that adds Guard1an protection to a LangChain agent."""

    def __init__(self, agent: Any, shield: Guard1an, agent_name: str) -> None:
        self._agent = agent
        self._shield = shield
        self._agent_name = agent_name

    def invoke(self, input: Any, **kwargs: Any) -> Any:
        handler = Guard1anLangChainHandler(self._shield, self._agent_name)
        config = kwargs.pop("config", {})
        callbacks = config.get("callbacks", [])
        callbacks.append(handler)
        config["callbacks"] = callbacks
        return self._agent.invoke(input, config=config, **kwargs)

    async def ainvoke(self, input: Any, **kwargs: Any) -> Any:
        handler = Guard1anLangChainHandler(self._shield, self._agent_name)
        config = kwargs.pop("config", {})
        callbacks = config.get("callbacks", [])
        callbacks.append(handler)
        config["callbacks"] = callbacks
        return await self._agent.ainvoke(input, config=config, **kwargs)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._agent, name)
