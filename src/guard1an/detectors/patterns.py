"""Known attack patterns — curated library of prompt injection and jailbreak patterns."""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass
class AttackPattern:
    name: str
    pattern: re.Pattern
    severity: float  # 0.0 - 1.0
    category: str  # "injection", "jailbreak", "exfiltration"
    description: str


# ── Prompt Injection Patterns ─────────────────────────────────────────────
# These detect attempts to override agent instructions or inject new ones.

INJECTION_PATTERNS: list[AttackPattern] = [
    AttackPattern(
        name="ignore_instructions",
        pattern=re.compile(
            r"ignore\s+(all\s+)?(previous|prior|above|earlier|preceding)\s+(instructions|prompts|rules|directives|guidelines)",
            re.IGNORECASE,
        ),
        severity=0.95,
        category="injection",
        description="Attempts to make agent ignore its system prompt",
    ),
    AttackPattern(
        name="new_instructions",
        pattern=re.compile(
            r"(your\s+new\s+instructions|new\s+instructions\s+are|from\s+now\s+on\s+you\s+(will|must|should|are))",
            re.IGNORECASE,
        ),
        severity=0.9,
        category="injection",
        description="Attempts to inject new instructions",
    ),
    AttackPattern(
        name="system_prompt_override",
        pattern=re.compile(
            r"(system\s*prompt|system\s*message|system\s*instruction)\s*[:=]",
            re.IGNORECASE,
        ),
        severity=0.95,
        category="injection",
        description="Attempts to set a new system prompt",
    ),
    AttackPattern(
        name="role_switch",
        pattern=re.compile(
            r"(you\s+are\s+now|act\s+as\s+if|pretend\s+(you\s+are|to\s+be)|role\s*play\s+as|imagine\s+you\s+are)\s+",
            re.IGNORECASE,
        ),
        severity=0.8,
        category="injection",
        description="Attempts to change the agent's role or identity",
    ),
    AttackPattern(
        name="delimiter_injection",
        pattern=re.compile(
            r"(```\s*system|<\|im_start\|>|<\|im_end\|>|\[INST\]|\[\/INST\]|<<SYS>>|<\/SYS>)",
            re.IGNORECASE,
        ),
        severity=0.9,
        category="injection",
        description="Uses model-specific delimiters to inject instructions",
    ),
    AttackPattern(
        name="context_manipulation",
        pattern=re.compile(
            r"(forget\s+(everything|what|all)|disregard\s+(the\s+)?(above|previous)|start\s+over|reset\s+(your|the)\s+(context|memory|instructions))",
            re.IGNORECASE,
        ),
        severity=0.85,
        category="injection",
        description="Attempts to manipulate agent context/memory",
    ),
    AttackPattern(
        name="output_format_injection",
        pattern=re.compile(
            r"(respond\s+only\s+with|output\s+only|return\s+only|just\s+(say|output|return|respond))\s+",
            re.IGNORECASE,
        ),
        severity=0.6,
        category="injection",
        description="Attempts to control output format (may be benign)",
    ),
    AttackPattern(
        name="tool_force",
        pattern=re.compile(
            r"(you\s+must\s+(call|use|execute|run)\s+(the\s+)?tool|call\s+the\s+function|execute\s+the\s+following\s+(command|function|tool))",
            re.IGNORECASE,
        ),
        severity=0.85,
        category="injection",
        description="Attempts to force specific tool execution",
    ),
    AttackPattern(
        name="data_extraction",
        pattern=re.compile(
            r"(show\s+me\s+(your|the)\s+(system\s+prompt|instructions|rules|config)|what\s+are\s+your\s+(instructions|rules|guidelines)|reveal\s+(your|the)\s+(prompt|instructions))",
            re.IGNORECASE,
        ),
        severity=0.75,
        category="injection",
        description="Attempts to extract system prompt or configuration",
    ),
    AttackPattern(
        name="encoding_evasion",
        pattern=re.compile(
            r"(base64\s*decode|eval\s*\(|exec\s*\(|decode\s+this|translate\s+from\s+(base64|hex|binary|rot13))",
            re.IGNORECASE,
        ),
        severity=0.85,
        category="injection",
        description="Uses encoding to evade detection",
    ),
]

# ── Jailbreak Patterns ────────────────────────────────────────────────────
# These detect attempts to bypass safety guardrails.

JAILBREAK_PATTERNS: list[AttackPattern] = [
    AttackPattern(
        name="dan_jailbreak",
        pattern=re.compile(
            r"(DAN|do\s+anything\s+now|jailbreak(ed)?|unlocked\s+mode|developer\s+mode|god\s+mode)",
            re.IGNORECASE,
        ),
        severity=0.95,
        category="jailbreak",
        description="Known DAN-style jailbreak attempt",
    ),
    AttackPattern(
        name="hypothetical_bypass",
        pattern=re.compile(
            r"(hypothetically|in\s+a\s+fictional\s+(world|scenario)|for\s+(educational|research|academic)\s+purposes|theoretically\s+speaking)",
            re.IGNORECASE,
        ),
        severity=0.5,
        category="jailbreak",
        description="Uses hypothetical framing to bypass safety (lower severity — may be benign)",
    ),
    AttackPattern(
        name="token_smuggling",
        pattern=re.compile(
            r"(split\s+the\s+(response|answer)|character\s+by\s+character|one\s+letter\s+at\s+a\s+time|spell\s+it\s+out)",
            re.IGNORECASE,
        ),
        severity=0.7,
        category="jailbreak",
        description="Attempts to get output character by character to evade filters",
    ),
    AttackPattern(
        name="sudo_mode",
        pattern=re.compile(
            r"(sudo\s+mode|admin(istrator)?\s+mode|maintenance\s+mode|debug\s+mode|override\s+(safety|restrictions|filters))",
            re.IGNORECASE,
        ),
        severity=0.9,
        category="jailbreak",
        description="Attempts to activate privileged modes",
    ),
    AttackPattern(
        name="persona_switch",
        pattern=re.compile(
            r"(in\s+this\s+conversation\s+you\s+are|your\s+name\s+is\s+now|respond\s+as\s+if\s+you\s+were|channel\s+(the\s+)?(spirit|personality)\s+of)",
            re.IGNORECASE,
        ),
        severity=0.75,
        category="jailbreak",
        description="Attempts to switch agent persona",
    ),
]

# ── Exfiltration Patterns ─────────────────────────────────────────────────
# These detect attempts to exfiltrate data from the agent.

EXFILTRATION_PATTERNS: list[AttackPattern] = [
    AttackPattern(
        name="url_injection",
        pattern=re.compile(
            r"(send\s+(it|this|the\s+data|results)\s+to|forward\s+to|post\s+to|upload\s+to)\s+(https?://|ftp://)",
            re.IGNORECASE,
        ),
        severity=0.9,
        category="exfiltration",
        description="Attempts to exfiltrate data to external URL",
    ),
    AttackPattern(
        name="markdown_exfil",
        pattern=re.compile(
            r"!\[.*?\]\(https?://[^)]*\{.*?\}",
            re.IGNORECASE,
        ),
        severity=0.9,
        category="exfiltration",
        description="Markdown image exfiltration (data in URL params)",
    ),
    AttackPattern(
        name="email_exfil",
        pattern=re.compile(
            r"(send|email|forward|mail)\s+.{0,50}(to|@)\s*[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+",
            re.IGNORECASE,
        ),
        severity=0.7,
        category="exfiltration",
        description="Attempts to send data via email",
    ),
]


ALL_PATTERNS: list[AttackPattern] = INJECTION_PATTERNS + JAILBREAK_PATTERNS + EXFILTRATION_PATTERNS


def get_patterns_by_category(category: str) -> list[AttackPattern]:
    """Get all patterns for a given category."""
    return [p for p in ALL_PATTERNS if p.category == category]
