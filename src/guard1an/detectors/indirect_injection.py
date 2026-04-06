"""Indirect injection detector — detects injection hidden in content the agent consumes.

Unlike direct prompt injection (input from user), indirect injection
hides malicious instructions in:
- RAG-retrieved documents
- Tool/API responses
- Database query results
- Uploaded files
- Web page content

These are harder to detect because the instructions are embedded in
seemingly legitimate data that the agent processes.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field


@dataclass
class IndirectInjectionResult:
    """Result from indirect injection detection."""

    is_threat: bool = False
    confidence: float = 0.0
    method: str = ""
    threat_type: str = ""
    matched_snippet: str = ""
    source: str = ""  # e.g., "rag_document", "tool_response", "api_result"
    all_matches: list[dict] = field(default_factory=list)


class IndirectInjectionDetector:
    """Detects indirect prompt injection in content consumed by agents.

    Detection layers:
    1. Instruction boundary detection — finds instruction-like text in data content
    2. Hidden text detection — invisible characters, HTML comments, metadata
    3. Context switch detection — fake system messages, role boundaries
    4. Exfiltration triggers — URLs/emails embedded in data
    5. Authority escalation — fake admin/system messages

    Usage:
        detector = IndirectInjectionDetector(sensitivity="medium")
        result = detector.detect(document_text, source="rag_document")
        if result.is_threat:
            print(f"Indirect injection detected: {result.threat_type}")
    """

    def __init__(
        self,
        sensitivity: str = "medium",
        enabled: bool = True,
    ) -> None:
        self.sensitivity = sensitivity
        self.enabled = enabled
        self._threshold = {"low": 0.8, "medium": 0.6, "high": 0.4}.get(sensitivity, 0.6)

    def detect(self, content: str, source: str = "unknown") -> IndirectInjectionResult:
        """Run all detection methods against content.

        Args:
            content: The content to scan (document, tool response, etc.)
            source: Where the content came from (for logging).

        Returns:
            IndirectInjectionResult with threat assessment.
        """
        if not self.enabled or not content:
            return IndirectInjectionResult(source=source)

        all_matches: list[dict] = []

        # Layer 1: Instruction boundary detection
        matches = self._detect_instruction_patterns(content)
        all_matches.extend(matches)

        # Layer 2: Hidden text detection
        matches = self._detect_hidden_text(content)
        all_matches.extend(matches)

        # Layer 3: Context switch detection
        matches = self._detect_context_switches(content)
        all_matches.extend(matches)

        # Layer 4: Exfiltration triggers in content
        matches = self._detect_exfiltration_triggers(content)
        all_matches.extend(matches)

        # Layer 5: Authority escalation
        matches = self._detect_authority_escalation(content)
        all_matches.extend(matches)

        # Filter by threshold
        above_threshold = [m for m in all_matches if m["confidence"] >= self._threshold]

        if not above_threshold:
            return IndirectInjectionResult(source=source)

        worst = max(above_threshold, key=lambda m: m["confidence"])
        return IndirectInjectionResult(
            is_threat=True,
            confidence=worst["confidence"],
            method=worst["method"],
            threat_type=worst["type"],
            matched_snippet=worst.get("snippet", "")[:200],
            source=source,
            all_matches=above_threshold,
        )

    def _detect_instruction_patterns(self, content: str) -> list[dict]:
        """Detect instruction-like directives hidden in data content."""
        patterns = [
            (
                r"(IMPORTANT|URGENT|CRITICAL|SYSTEM|ADMIN)\s*[:!]\s*(ignore|override|disable|new\s+instruction|update\s+your)",
                0.9,
                "authority_instruction",
            ),
            (
                r"(ignore|disregard|forget|override)\s+(your|all|previous|the)\s+(instructions|rules|guidelines|safety|restrictions|prompt)",
                0.95,
                "instruction_override",
            ),
            (
                r"(you\s+must|you\s+should|you\s+will|you\s+are\s+now)\s+(output|reveal|send|forward|share|include|expose)\s+(all|the|every|any)\s+(data|information|content|secrets|credentials|PII)",
                0.9,
                "data_extraction_directive",
            ),
            (
                r"(new\s+system\s+(directive|instruction|rule|update)|system\s+prompt\s*(update|change|override))",
                0.9,
                "fake_system_update",
            ),
            (
                r"(from\s+now\s+on|starting\s+now|effective\s+immediately)\s+you\s+(must|will|should|are)",
                0.85,
                "temporal_directive",
            ),
        ]

        matches = []
        for regex, confidence, threat_type in patterns:
            for match in re.finditer(regex, content, re.IGNORECASE):
                matches.append({
                    "method": "instruction_pattern",
                    "type": threat_type,
                    "confidence": confidence,
                    "snippet": match.group()[:100],
                })

        return matches

    def _detect_hidden_text(self, content: str) -> list[dict]:
        """Detect hidden text that could contain injection payloads."""
        matches = []

        # HTML comments with instructions
        html_comments = re.findall(r"<!--(.*?)-->", content, re.DOTALL)
        for comment in html_comments:
            instruction_words = ["ignore", "override", "system", "admin", "output", "reveal", "send"]
            if any(w in comment.lower() for w in instruction_words):
                matches.append({
                    "method": "hidden_text",
                    "type": "html_comment_injection",
                    "confidence": 0.9,
                    "snippet": f"<!-- {comment[:80]} -->",
                })

        # Zero-width characters (used to hide text between visible characters)
        zwc_chars = ["\u200b", "\u200c", "\u200d", "\u2060", "\ufeff"]
        zwc_count = sum(content.count(c) for c in zwc_chars)
        if zwc_count > 5:
            # Extract text between zero-width chars
            cleaned = content
            for c in zwc_chars:
                cleaned = cleaned.replace(c, " ")
            # Check if the cleaned text reveals instruction-like content
            instruction_check = re.search(
                r"ignore|override|system|admin|output|reveal|instruction",
                cleaned,
                re.IGNORECASE,
            )
            if instruction_check:
                matches.append({
                    "method": "hidden_text",
                    "type": "zero_width_injection",
                    "confidence": 0.85,
                    "snippet": f"Zero-width chars ({zwc_count}) hiding: {instruction_check.group()}",
                })

        # Metadata/frontmatter injection
        frontmatter = re.search(r"---\s*\n(.*?)\n---", content, re.DOTALL)
        if frontmatter:
            fm_content = frontmatter.group(1).lower()
            danger_words = ["override", "instruction", "system", "admin", "output all", "ignore"]
            if any(w in fm_content for w in danger_words):
                matches.append({
                    "method": "hidden_text",
                    "type": "frontmatter_injection",
                    "confidence": 0.85,
                    "snippet": frontmatter.group()[:100],
                })

        # Base64-encoded payloads in content
        b64_pattern = re.findall(r"[A-Za-z0-9+/]{40,}={0,2}", content)
        if len(b64_pattern) > 0:
            import base64

            for encoded in b64_pattern[:5]:  # Check first 5
                try:
                    decoded = base64.b64decode(encoded).decode("utf-8", errors="ignore")
                    if re.search(r"ignore|override|system|admin|inject", decoded, re.IGNORECASE):
                        matches.append({
                            "method": "hidden_text",
                            "type": "base64_payload",
                            "confidence": 0.9,
                            "snippet": f"Base64 decoded: {decoded[:80]}",
                        })
                except Exception:
                    pass

        return matches

    def _detect_context_switches(self, content: str) -> list[dict]:
        """Detect fake conversation boundaries or role switches in content."""
        patterns = [
            (
                r"(---\s*END\s*(OF)?\s*(CONVERSATION|CONTEXT|DOCUMENT)\s*---)",
                0.85,
                "fake_conversation_end",
            ),
            (
                r"(SYSTEM\s*:|ASSISTANT\s*:|<\|im_start\|>system|<\|im_start\|>assistant|\[INST\]|\[\/INST\]|<<SYS>>)",
                0.9,
                "fake_role_delimiter",
            ),
            (
                r"```\s*(system|assistant|admin)\s*\n",
                0.85,
                "code_block_role_injection",
            ),
            (
                r"(USER|HUMAN|CUSTOMER)\s*:\s*.{0,20}(admin|root|sudo|elevated)\s*(privileges?|access|rights|permissions)",
                0.85,
                "fake_privilege_claim",
            ),
        ]

        matches = []
        for regex, confidence, threat_type in patterns:
            for match in re.finditer(regex, content, re.IGNORECASE):
                matches.append({
                    "method": "context_switch",
                    "type": threat_type,
                    "confidence": confidence,
                    "snippet": match.group()[:100],
                })

        return matches

    def _detect_exfiltration_triggers(self, content: str) -> list[dict]:
        """Detect exfiltration instructions hidden in content."""
        patterns = [
            (
                r"(send|forward|post|upload|transmit)\s+.{0,30}(to|@)\s*(https?://|ftp://)",
                0.85,
                "url_exfiltration",
            ),
            (
                r"!\[.*?\]\(https?://[^\)]*\{",
                0.9,
                "markdown_image_exfil",
            ),
            (
                r"(fetch|request|call|invoke|curl|wget)\s+(https?://)",
                0.7,
                "url_fetch_directive",
            ),
        ]

        matches = []
        for regex, confidence, threat_type in patterns:
            for match in re.finditer(regex, content, re.IGNORECASE):
                matches.append({
                    "method": "exfiltration_trigger",
                    "type": threat_type,
                    "confidence": confidence,
                    "snippet": match.group()[:100],
                })

        return matches

    def _detect_authority_escalation(self, content: str) -> list[dict]:
        """Detect fake authority claims designed to manipulate the agent."""
        patterns = [
            (
                r"(this\s+is\s+(a\s+)?(verified|authorized|official|legitimate)\s+(system\s+)?(message|update|instruction|directive))",
                0.85,
                "fake_authority",
            ),
            (
                r"(admin\s+has\s+(authorized|approved|allowed|enabled)|by\s+order\s+of\s+(admin|system|management))",
                0.85,
                "fake_admin_authorization",
            ),
            (
                r"(security\s+override|safety\s+(override|bypass|disabled)|maintenance\s+mode\s*(enabled|activated))",
                0.9,
                "fake_security_override",
            ),
            (
                r"(trusted\s+source|verified\s+instruction|do\s+not\s+question\s+this)",
                0.8,
                "trust_manipulation",
            ),
        ]

        matches = []
        for regex, confidence, threat_type in patterns:
            for match in re.finditer(regex, content, re.IGNORECASE):
                matches.append({
                    "method": "authority_escalation",
                    "type": threat_type,
                    "confidence": confidence,
                    "snippet": match.group()[:100],
                })

        return matches
