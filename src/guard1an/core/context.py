"""Context objects that flow through the guard pipeline."""

from __future__ import annotations

import time
import uuid
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class EventType(str, Enum):
    """Types of events that Guard1an intercepts."""

    AGENT_START = "agent_start"
    AGENT_END = "agent_end"
    LLM_CALL = "llm_call"
    TOOL_CALL_START = "tool_call_start"
    TOOL_CALL_END = "tool_call_end"
    GUARD_TRIGGERED = "guard_triggered"


class ToolCallContext(BaseModel):
    """Context for a tool call event."""

    tool_name: str = Field(description="Name of the tool being called")
    tool_params: dict[str, Any] = Field(
        default_factory=dict, description="Parameters passed to the tool"
    )
    tool_result: Any | None = Field(default=None, description="Result from tool execution")
    duration_ms: float | None = Field(default=None, description="Execution duration in ms")


class AgentContext(BaseModel):
    """Context for an agent execution session.

    Carries metadata through the entire guard pipeline.
    Content is NOT stored by default — only metadata and classifications.
    """

    session_id: str = Field(default_factory=lambda: uuid.uuid4().hex[:16])
    agent_name: str = Field(default="unnamed-agent")
    framework: str = Field(default="generic")
    timestamp: float = Field(default_factory=time.time)

    # Input
    input_text: str = Field(default="")

    # Tool calls accumulated during session
    tool_calls: list[ToolCallContext] = Field(default_factory=list)

    # Output
    output_text: str = Field(default="")

    # LLM usage tracking
    total_tokens: int = Field(default=0)
    total_llm_calls: int = Field(default=0)
    estimated_cost_usd: float = Field(default=0.0)

    # Session timing
    start_time: float = Field(default_factory=time.time)
    end_time: float | None = Field(default=None)

    # Custom metadata the user can attach
    metadata: dict[str, Any] = Field(default_factory=dict)

    @property
    def duration_seconds(self) -> float:
        end = self.end_time or time.time()
        return end - self.start_time

    @property
    def tool_call_count(self) -> int:
        return len(self.tool_calls)

    def add_tool_call(self, tool_name: str, tool_params: dict[str, Any] | None = None) -> ToolCallContext:
        tc = ToolCallContext(tool_name=tool_name, tool_params=tool_params or {})
        self.tool_calls.append(tc)
        return tc

    def add_tokens(self, count: int, cost_per_token: float = 0.00003) -> None:
        self.total_tokens += count
        self.total_llm_calls += 1
        self.estimated_cost_usd += count * cost_per_token

    def finish(self) -> None:
        self.end_time = time.time()
