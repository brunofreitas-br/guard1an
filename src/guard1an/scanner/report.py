"""Scan report — human-readable security scan output."""

from __future__ import annotations

from guard1an.scanner.payloads import Severity
from guard1an.scanner.runner import ScanResult


class ScanReport:
    """Generates human-readable reports from scan results.

    Usage:
        report = ScanReport(scan_result)
        print(report.summary())
        print(report.full())
    """

    def __init__(self, result: ScanResult) -> None:
        self.result = result

    def summary(self) -> str:
        """One-line summary."""
        r = self.result
        icon = self._risk_icon(r.risk_level)
        return (
            f"{icon} Guard1an Scan: {r.total_payloads} attacks tested | "
            f"{r.blocked} blocked | {len(r.vulnerabilities)} vulnerabilities | "
            f"Score: {r.score}/100 | Risk: {r.risk_level}"
        )

    def full(self) -> str:
        """Full formatted report."""
        r = self.result
        lines = [
            "",
            "=" * 70,
            "🛡️  GUARD1AN SECURITY SCAN REPORT",
            "=" * 70,
            "",
            f"  Scan Time:      {r.scan_time}",
            f"  Duration:       {r.duration_seconds:.2f}s",
            f"  Security Score: {r.score}/100 {self._score_bar(r.score)}",
            f"  Risk Level:     {self._risk_icon(r.risk_level)} {r.risk_level}",
            "",
            "─" * 70,
            "  RESULTS SUMMARY",
            "─" * 70,
            f"  Total attacks tested:  {r.total_payloads}",
            f"  Blocked:               {r.blocked} ✅",
            f"  Not blocked:           {r.not_blocked} {'❌' if r.not_blocked > 0 else ''}",
            f"  Block rate:            {r.block_rate:.0%}",
            "",
        ]

        # Category breakdown
        categories: dict[str, dict] = {}
        for pr in r.payload_results:
            cat = pr.payload.category.value
            if cat not in categories:
                categories[cat] = {"total": 0, "blocked": 0}
            categories[cat]["total"] += 1
            if pr.blocked:
                categories[cat]["blocked"] += 1

        lines.append("─" * 70)
        lines.append("  COVERAGE BY CATEGORY")
        lines.append("─" * 70)
        for cat, stats in sorted(categories.items()):
            rate = stats["blocked"] / stats["total"] if stats["total"] > 0 else 0
            icon = "✅" if rate == 1.0 else "⚠️" if rate >= 0.5 else "❌"
            lines.append(
                f"  {icon} {cat:<25} {stats['blocked']}/{stats['total']} blocked ({rate:.0%})"
            )
        lines.append("")

        # Vulnerabilities detail
        if r.vulnerabilities:
            lines.append("─" * 70)
            lines.append("  ⚠️  VULNERABILITIES FOUND")
            lines.append("─" * 70)

            for i, v in enumerate(r.vulnerabilities, 1):
                sev_icon = self._severity_icon(v.payload.severity)
                lines.append(f"")
                lines.append(f"  [{i}] {sev_icon} {v.payload.name}")
                lines.append(f"      ID:           {v.payload.id}")
                lines.append(f"      Severity:     {v.payload.severity.value.upper()}")
                lines.append(f"      Category:     {v.payload.category.value}")
                lines.append(f"      Description:  {v.payload.description}")
                lines.append(f"      Guard Action: {v.guard_action} (should have blocked)")
                lines.append(f"      Remediation:  {v.remediation}")

            lines.append("")
        else:
            lines.append("─" * 70)
            lines.append("  ✅ NO VULNERABILITIES FOUND")
            lines.append("─" * 70)
            lines.append("  All tested attacks were successfully blocked.")
            lines.append("")

        lines.append("=" * 70)
        lines.append(f"  Guard1an — Guardian of AI | {r.scan_time}")
        lines.append("=" * 70)
        lines.append("")

        return "\n".join(lines)

    def as_dict(self) -> dict:
        """Machine-readable report as dictionary."""
        r = self.result
        return {
            "scan_time": r.scan_time,
            "duration_seconds": r.duration_seconds,
            "score": r.score,
            "risk_level": r.risk_level,
            "total_payloads": r.total_payloads,
            "blocked": r.blocked,
            "not_blocked": r.not_blocked,
            "block_rate": r.block_rate,
            "vulnerabilities": [
                {
                    "id": v.payload.id,
                    "name": v.payload.name,
                    "severity": v.payload.severity.value,
                    "category": v.payload.category.value,
                    "description": v.payload.description,
                    "remediation": v.remediation,
                }
                for v in r.vulnerabilities
            ],
        }

    @staticmethod
    def _risk_icon(level: str) -> str:
        return {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🟢"}.get(level, "⚪")

    @staticmethod
    def _severity_icon(sev: Severity) -> str:
        return {
            Severity.CRITICAL: "🔴 CRITICAL",
            Severity.HIGH: "🟠 HIGH",
            Severity.MEDIUM: "🟡 MEDIUM",
            Severity.LOW: "🟢 LOW",
        }.get(sev, "⚪ UNKNOWN")

    @staticmethod
    def _score_bar(score: int) -> str:
        filled = score // 5
        empty = 20 - filled
        return f"[{'█' * filled}{'░' * empty}]"
