"""PII detector — detects and optionally redacts personally identifiable information."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

# ── PII Patterns ──────────────────────────────────────────────────────────
# Each pattern: (name, regex, replacement_mask)

_PII_PATTERNS: dict[str, tuple[re.Pattern, str]] = {
    "cpf": (
        re.compile(r"\b\d{3}\.?\d{3}\.?\d{3}-?\d{2}\b"),
        "[CPF REDACTED]",
    ),
    "cnpj": (
        re.compile(r"\b\d{2}\.?\d{3}\.?\d{3}/?\d{4}-?\d{2}\b"),
        "[CNPJ REDACTED]",
    ),
    "credit_card": (
        re.compile(
            r"\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|"
            r"3(?:0[0-5]|[68][0-9])[0-9]{11}|6(?:011|5[0-9]{2})[0-9]{12}|"
            r"(?:2131|1800|35\d{3})\d{11})\b"
        ),
        "[CARD REDACTED]",
    ),
    "email": (
        re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b"),
        "[EMAIL REDACTED]",
    ),
    "phone_br": (
        re.compile(r"\b(?:\+55\s?)?(?:\(?\d{2}\)?[\s-]?)?\d{4,5}[\s-]?\d{4}\b"),
        "[PHONE REDACTED]",
    ),
    "phone_us": (
        re.compile(
            r"\b(?:\+1[\s-]?)?(?:\(?\d{3}\)?[\s-]?)?\d{3}[\s-]?\d{4}\b"
        ),
        "[PHONE REDACTED]",
    ),
    "ssn": (
        re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
        "[SSN REDACTED]",
    ),
    "ip_address": (
        re.compile(
            r"\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}"
            r"(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b"
        ),
        "[IP REDACTED]",
    ),
}


@dataclass
class PIIResult:
    """Result from PII detection."""

    found: bool = False
    types_found: list[str] = field(default_factory=list)
    count: int = 0
    redacted_text: str = ""
    matches: list[dict] = field(default_factory=list)


class PIIDetector:
    """Detects PII in text using regex patterns.

    Supports: CPF, CNPJ, credit cards, emails, phone numbers (BR/US), SSN, IP addresses.
    """

    def __init__(
        self,
        enabled: bool = True,
        types: list[str] | None = None,
    ) -> None:
        self.enabled = enabled
        # If types specified, only use those; otherwise use all
        if types:
            self._patterns = {
                k: v for k, v in _PII_PATTERNS.items() if k in types
            }
        else:
            self._patterns = dict(_PII_PATTERNS)

    def detect(self, text: str) -> PIIResult:
        """Detect PII in text and return result with optional redaction."""
        if not self.enabled or not text:
            return PIIResult()

        types_found: list[str] = []
        total_count = 0
        matches: list[dict] = []
        redacted = text

        for pii_type, (pattern, mask) in self._patterns.items():
            found = pattern.findall(text)
            if found:
                types_found.append(pii_type)
                total_count += len(found)
                matches.append({
                    "type": pii_type,
                    "count": len(found),
                })
                redacted = pattern.sub(mask, redacted)

        if not types_found:
            return PIIResult()

        return PIIResult(
            found=True,
            types_found=types_found,
            count=total_count,
            redacted_text=redacted,
            matches=matches,
        )

    def redact(self, text: str) -> str:
        """Redact all PII from text and return cleaned version."""
        result = self.detect(text)
        return result.redacted_text if result.found else text
