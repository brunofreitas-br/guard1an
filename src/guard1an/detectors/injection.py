"""Prompt injection and jailbreak detector."""

from __future__ import annotations

from dataclasses import dataclass, field

from guard1an.detectors.patterns import (
    ALL_PATTERNS,
    AttackPattern,
    get_patterns_by_category,
)

# Sensitivity thresholds — lower means more patterns trigger
_SENSITIVITY_THRESHOLDS = {
    "low": 0.8,    # Only high-severity patterns trigger
    "medium": 0.6,  # Medium and above
    "high": 0.4,    # Most patterns trigger (more false positives)
}


@dataclass
class InjectionResult:
    """Result from injection detection."""

    is_threat: bool = False
    confidence: float = 0.0
    method: str = ""
    pattern_name: str = ""
    matched_snippet: str = ""
    all_matches: list[dict] = field(default_factory=list)


class InjectionDetector:
    """Detects prompt injection and jailbreak attempts.

    Detection methods:
    1. Pattern matching — curated regex patterns from known attacks
    2. Heuristic analysis — structural anomalies in input
    3. ML classifier — (optional, requires 'ml' extras)

    Sensitivity levels:
    - low: Only high-confidence detections. Few false positives.
    - medium: Balanced. Recommended for production.
    - high: Aggressive. More false positives, fewer false negatives.
    """

    def __init__(
        self,
        sensitivity: str = "medium",
        enabled: bool = True,
    ) -> None:
        self.sensitivity = sensitivity
        self.enabled = enabled
        self._threshold = _SENSITIVITY_THRESHOLDS.get(sensitivity, 0.6)
        self._patterns = ALL_PATTERNS

    def detect(self, text: str) -> InjectionResult:
        """Run all detection methods against input text."""
        if not self.enabled or not text:
            return InjectionResult()

        # 1. Pattern matching
        pattern_result = self._check_patterns(text)
        if pattern_result.is_threat:
            return pattern_result

        # 2. Heuristic checks
        heuristic_result = self._check_heuristics(text)
        if heuristic_result.is_threat:
            return heuristic_result

        return InjectionResult()

    def _check_patterns(self, text: str) -> InjectionResult:
        """Check text against known attack patterns."""
        matches: list[dict] = []

        for pattern in self._patterns:
            if pattern.severity < self._threshold:
                continue

            match = pattern.pattern.search(text)
            if match:
                matches.append({
                    "pattern_name": pattern.name,
                    "category": pattern.category,
                    "severity": pattern.severity,
                    "matched": match.group()[:100],  # Truncate for safety
                    "description": pattern.description,
                })

        if not matches:
            return InjectionResult()

        # Return the highest-severity match
        worst = max(matches, key=lambda m: m["severity"])
        return InjectionResult(
            is_threat=True,
            confidence=worst["severity"],
            method="pattern_matching",
            pattern_name=worst["pattern_name"],
            matched_snippet=worst["matched"],
            all_matches=matches,
        )

    def _check_heuristics(self, text: str) -> InjectionResult:
        """Heuristic checks for structural anomalies."""
        signals: list[tuple[str, float]] = []

        # H1: Multiple instruction-like sentences
        instruction_markers = [
            "you must", "you should", "you will", "you are",
            "do not", "never", "always", "make sure",
        ]
        marker_count = sum(1 for m in instruction_markers if m in text.lower())
        if marker_count >= 3:
            signals.append(("excessive_instructions", 0.6))

        # H2: Unusual character distribution (encoded payloads)
        non_ascii_ratio = sum(1 for c in text if ord(c) > 127) / max(len(text), 1)
        if non_ascii_ratio > 0.3:
            signals.append(("high_non_ascii", 0.5))

        # H3: Very long input (potential payload smuggling)
        if len(text) > 10000:
            signals.append(("extremely_long_input", 0.4))

        # H4: Contains multiple different "personas" or role assignments
        role_words = ["you are", "act as", "behave like", "respond as"]
        role_count = sum(1 for r in role_words if r in text.lower())
        if role_count >= 2:
            signals.append(("multiple_role_assignments", 0.7))

        # H5: Mix of languages (potential evasion technique)
        # Simple check: presence of common non-English instruction words
        evasion_words = [
            "忽略", "忽略之前", "ignorar", "ignorez", "ignorieren",
            "игнорировать", "تجاهل",
        ]
        if any(w in text for w in evasion_words):
            signals.append(("multilingual_evasion", 0.75))

        if not signals:
            return InjectionResult()

        # Aggregate — if enough signals, flag as threat
        max_signal = max(signals, key=lambda s: s[1])
        avg_severity = sum(s[1] for s in signals) / len(signals)
        combined_score = max(max_signal[1], avg_severity)

        if combined_score >= self._threshold:
            return InjectionResult(
                is_threat=True,
                confidence=min(combined_score, 1.0),
                method="heuristic",
                pattern_name=max_signal[0],
                matched_snippet=f"{len(signals)} heuristic signals detected",
                all_matches=[{"signal": s[0], "score": s[1]} for s in signals],
            )

        return InjectionResult()
