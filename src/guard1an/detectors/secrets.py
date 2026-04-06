"""Secret/credential detector — detects leaked API keys, tokens, and passwords."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

# ── Secret Patterns ───────────────────────────────────────────────────────
# Based on common secret formats from GitHub secret scanning, TruffleHog, etc.

_SECRET_PATTERNS: dict[str, tuple[re.Pattern, str]] = {
    "aws_access_key": (
        re.compile(r"\b(AKIA[0-9A-Z]{16})\b"),
        "[AWS_KEY REDACTED]",
    ),
    "aws_secret_key": (
        re.compile(r"(?i)(aws_secret_access_key|aws_secret_key)\s*[=:]\s*['\"]?([A-Za-z0-9/+=]{40})['\"]?"),
        "[AWS_SECRET REDACTED]",
    ),
    "github_token": (
        re.compile(r"\b(gh[ps]_[A-Za-z0-9_]{36,255}|github_pat_[A-Za-z0-9_]{22,255})\b"),
        "[GITHUB_TOKEN REDACTED]",
    ),
    "openai_api_key": (
        re.compile(r"\b(sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}|sk-proj-[A-Za-z0-9_-]{40,200})\b"),
        "[OPENAI_KEY REDACTED]",
    ),
    "anthropic_api_key": (
        re.compile(r"\b(sk-ant-[A-Za-z0-9_-]{40,200})\b"),
        "[ANTHROPIC_KEY REDACTED]",
    ),
    "google_api_key": (
        re.compile(r"\b(AIza[0-9A-Za-z_-]{35})\b"),
        "[GOOGLE_KEY REDACTED]",
    ),
    "slack_token": (
        re.compile(r"\b(xox[bporas]-[0-9]{10,13}-[0-9]{10,13}-[a-zA-Z0-9]{24,34})\b"),
        "[SLACK_TOKEN REDACTED]",
    ),
    "stripe_key": (
        re.compile(r"\b([rs]k_(live|test)_[A-Za-z0-9]{20,100})\b"),
        "[STRIPE_KEY REDACTED]",
    ),
    "jwt_token": (
        re.compile(r"\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b"),
        "[JWT REDACTED]",
    ),
    "private_key": (
        re.compile(r"-----BEGIN\s+(RSA\s+)?PRIVATE\s+KEY-----"),
        "[PRIVATE_KEY REDACTED]",
    ),
    "connection_string": (
        re.compile(
            r"(?i)(mongodb(\+srv)?://|postgres(ql)?://|mysql://|redis://|amqp://|mssql://)\S+",
        ),
        "[CONNECTION_STRING REDACTED]",
    ),
    "generic_password": (
        re.compile(
            r"(?i)(password|passwd|pwd|secret|token|api_key|apikey|api-key|auth_token)\s*[=:]\s*['\"]?([^\s'\"]{8,})['\"]?",
        ),
        "[PASSWORD REDACTED]",
    ),
    "bearer_token": (
        re.compile(r"(?i)bearer\s+[A-Za-z0-9_\-.]{20,}"),
        "[BEARER_TOKEN REDACTED]",
    ),
    "azure_storage_key": (
        re.compile(r"(?i)(AccountKey|SharedAccessSignature)\s*=\s*[A-Za-z0-9+/=]{40,}"),
        "[AZURE_KEY REDACTED]",
    ),
}


@dataclass
class SecretResult:
    """Result from secret detection."""

    found: bool = False
    types_found: list[str] = field(default_factory=list)
    count: int = 0
    redacted_text: str = ""
    matches: list[dict] = field(default_factory=list)


class SecretDetector:
    """Detects leaked secrets and credentials in text.

    Supports: AWS keys, GitHub tokens, OpenAI/Anthropic keys, Google API keys,
    Slack tokens, Stripe keys, JWTs, private keys, connection strings,
    passwords, bearer tokens, Azure keys.
    """

    def __init__(self, enabled: bool = True) -> None:
        self.enabled = enabled

    def detect(self, text: str) -> SecretResult:
        """Detect secrets in text."""
        if not self.enabled or not text:
            return SecretResult()

        types_found: list[str] = []
        total_count = 0
        matches: list[dict] = []
        redacted = text

        for secret_type, (pattern, mask) in _SECRET_PATTERNS.items():
            found = pattern.findall(text)
            if found:
                types_found.append(secret_type)
                count = len(found) if isinstance(found[0], str) else len(found)
                total_count += count
                matches.append({
                    "type": secret_type,
                    "count": count,
                })
                redacted = pattern.sub(mask, redacted)

        if not types_found:
            return SecretResult()

        return SecretResult(
            found=True,
            types_found=types_found,
            count=total_count,
            redacted_text=redacted,
            matches=matches,
        )

    def redact(self, text: str) -> str:
        """Redact all secrets from text."""
        result = self.detect(text)
        return result.redacted_text if result.found else text
