"""Content Guard — scans content consumed by agents for indirect injection.

This guard analyzes RAG documents, tool responses, API results, and
other content that flows INTO the agent (not from the user, but from
data sources) for hidden malicious instructions.

This is Guard1an's key differentiator — no other framework provides
automated scanning of agent-consumed content for indirect injection.
"""

from __future__ import annotations

from guard1an.core.context import AgentContext
from guard1an.core.result import GuardResult
from guard1an.detectors.indirect_injection import IndirectInjectionDetector
from guard1an.guards.base import BaseGuard


class ContentGuard(BaseGuard):
    """Guards against indirect injection in content consumed by the agent.

    Scans RAG documents, tool responses, API results, and other data
    sources for hidden malicious instructions before the agent processes them.

    Usage:
        # Via Guard1an (auto-configured)
        shield = Guard1an()
        result = shield.evaluate_content("document text...", source="rag")

        # Direct usage
        guard = ContentGuard(config={"enabled": True, "sensitivity": "high"})
        result = guard.evaluate_content(context, content, source="api_response")
    """

    def __init__(self, config: dict | None = None) -> None:
        super().__init__(config=config or {})
        cfg = config or {}
        self._sensitivity = cfg.get("sensitivity", "medium")
        self._detector = IndirectInjectionDetector(
            sensitivity=self._sensitivity,
            enabled=self.enabled,
        )

    @property
    def name(self) -> str:
        return "content_guard"

    def evaluate_content(
        self,
        context: AgentContext,
        content: str,
        source: str = "unknown",
    ) -> GuardResult:
        """Evaluate content for indirect injection.

        Args:
            context: Agent context for logging/tracking.
            content: The content to scan (document, tool response, etc.)
            source: Where the content came from ("rag", "tool_response", "api", etc.)

        Returns:
            GuardResult with threat assessment.
        """
        if not self.enabled or not content:
            return GuardResult.allow(self.name, reason="Content guard disabled or empty content")

        result = self._detector.detect(content, source=source)

        if result.is_threat:
            return GuardResult.block(
                guard_name=self.name,
                reason=(
                    f"Indirect injection detected in {source}: "
                    f"{result.threat_type} ({result.method}, confidence: {result.confidence:.2f})"
                ),
                risk_score=result.confidence,
                details={
                    "threat_type": result.threat_type,
                    "method": result.method,
                    "source": result.source,
                    "snippet": result.matched_snippet,
                    "total_matches": len(result.all_matches),
                },
                triggered_rules=[f"indirect_injection:{result.threat_type}"],
            )

        return GuardResult.allow(self.name, reason=f"Content from {source} passed all checks")
