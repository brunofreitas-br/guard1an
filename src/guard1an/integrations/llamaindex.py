"""LlamaIndex integration — protect LlamaIndex agents with Guard1an.

Provides a LlamaIndex callback handler that intercepts agent events
and runs them through Guard1an guards.

Usage:
    from guard1an import Guard1an
    from guard1an.integrations.llamaindex import Guard1anCallbackHandler

    shield = Guard1an()
    handler = Guard1anCallbackHandler(shield)

    # Use with LlamaIndex callback manager
    from llama_index.core.callbacks import CallbackManager
    callback_manager = CallbackManager([handler])

    # Pass to your agent/query engine
    agent = ReActAgent.from_tools(tools, callback_manager=callback_manager)
"""

from __future__ import annotations

import logging
from typing import Any

from guard1an.core.context import AgentContext, ToolCallContext
from guard1an.core.result import GuardAction
from guard1an.core.shield import Guard1an

logger = logging.getLogger("guard1an.llamaindex")

try:
    from llama_index.core.callbacks.base_handler import BaseCallbackHandler
    from llama_index.core.callbacks.schema import CBEventType, EventPayload

    _LLAMAINDEX_AVAILABLE = True
except ImportError:
    _LLAMAINDEX_AVAILABLE = False

    class BaseCallbackHandler:  # type: ignore[no-redef]
        """Stub when llama_index is not installed."""

        pass

    class CBEventType:  # type: ignore[no-redef]
        QUERY = "query"
        LLM = "llm"
        FUNCTION_CALL = "function_call"

    class EventPayload:  # type: ignore[no-redef]
        pass


class Guard1anLlamaIndexBlockedError(Exception):
    """Raised when Guard1an blocks a LlamaIndex action."""

    pass


class Guard1anCallbackHandler(BaseCallbackHandler):
    """LlamaIndex callback handler that integrates Guard1an security.

    Intercepts query start, tool calls, and LLM responses.

    Usage:
        from llama_index.core.callbacks import CallbackManager

        shield = Guard1an()
        handler = Guard1anCallbackHandler(shield)
        callback_manager = CallbackManager([handler])
    """

    def __init__(
        self,
        shield: Guard1an,
        agent_name: str = "llamaindex-agent",
    ) -> None:
        if not _LLAMAINDEX_AVAILABLE:
            raise ImportError(
                "LlamaIndex is not installed. Install with: "
                "pip install 'guard1an[llamaindex]'"
            )
        self.shield = shield
        self.context = AgentContext(agent_name=agent_name, framework="llamaindex")
        self._blocked = False
        super().__init__(event_starts_to_ignore=[], event_ends_to_ignore=[])

    def on_event_start(
        self,
        event_type: Any,
        payload: dict[str, Any] | None = None,
        event_id: str = "",
        parent_id: str = "",
        **kwargs: Any,
    ) -> str:
        """Called when an event starts."""
        if self._blocked:
            return event_id

        payload = payload or {}
        event_name = getattr(event_type, "value", str(event_type))

        # Check input on query start
        if event_name == "query":
            query_str = payload.get("query_str", "")
            if query_str:
                self.context.input_text = query_str
                result = self.shield.evaluate_input(self.context)
                if result.is_blocked:
                    self._blocked = True
                    raise Guard1anLlamaIndexBlockedError(
                        f"🛡️ Guard1an blocked input: {result.reason}"
                    )

        # Check tool calls
        elif event_name == "function_call":
            tool_name = payload.get("tool", payload.get("function_call", "unknown_tool"))
            if isinstance(tool_name, dict):
                tool_name = tool_name.get("name", "unknown_tool")
            tool_params = payload.get("function_call_args", payload.get("arguments", {}))
            if isinstance(tool_params, str):
                tool_params = {"input": tool_params}

            tool_call = ToolCallContext(tool_name=str(tool_name), tool_params=tool_params)
            self.context.add_tool_call(str(tool_name), tool_params)

            result = self.shield.evaluate_tool_call(self.context, tool_call)
            if result.is_blocked:
                self._blocked = True
                raise Guard1anLlamaIndexBlockedError(
                    f"🛡️ Guard1an blocked tool '{tool_name}': {result.reason}"
                )

        return event_id

    def on_event_end(
        self,
        event_type: Any,
        payload: dict[str, Any] | None = None,
        event_id: str = "",
        **kwargs: Any,
    ) -> None:
        """Called when an event ends."""
        if self._blocked:
            return

        payload = payload or {}
        event_name = getattr(event_type, "value", str(event_type))

        # Track token usage from LLM responses
        if event_name == "llm":
            token_usage = payload.get("token_usage", {})
            if isinstance(token_usage, dict):
                total = token_usage.get("total_tokens", 0)
                if total:
                    self.context.add_tokens(total)

        # Check output on query end
        elif event_name == "query":
            response = payload.get("response", "")
            output_text = str(response) if response else ""
            if output_text:
                self.context.output_text = output_text
                result = self.shield.evaluate_output(self.context)
                if result.is_blocked:
                    raise Guard1anLlamaIndexBlockedError(
                        f"🛡️ Guard1an blocked output: {result.reason}"
                    )
                if result.action == GuardAction.REDACT:
                    logger.info("Output redacted by Guard1an")

            # Check session limits
            session_result = self.shield.evaluate_session(self.context)
            if session_result.is_blocked:
                raise Guard1anLlamaIndexBlockedError(
                    f"🛡️ Guard1an session limit: {session_result.reason}"
                )

            self.context.finish()

    def start_trace(self, trace_id: str | None = None) -> None:
        """Called when a trace starts."""
        pass

    def end_trace(
        self,
        trace_id: str | None = None,
        trace_map: dict[str, list[str]] | None = None,
    ) -> None:
        """Called when a trace ends."""
        pass
