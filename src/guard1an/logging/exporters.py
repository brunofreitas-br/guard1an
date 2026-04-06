"""Log exporters — send Guard1an events to external destinations."""

from __future__ import annotations

import json
import logging
import time
from pathlib import Path
from typing import Any

logger = logging.getLogger("guard1an.exporters")


class FileExporter:
    """Export Guard1an events to a JSON lines file with automatic rotation."""

    def __init__(
        self,
        filepath: str | Path = "guard1an_events.jsonl",
        max_size_mb: int = 100,
    ) -> None:
        self._filepath = Path(filepath)
        self._max_size = max_size_mb * 1024 * 1024

    def export(self, event: dict[str, Any]) -> None:
        """Append event to file."""
        # Rotate if needed
        if self._filepath.exists() and self._filepath.stat().st_size > self._max_size:
            rotated = self._filepath.with_suffix(
                f".{int(time.time())}.jsonl"
            )
            self._filepath.rename(rotated)

        with self._filepath.open("a", encoding="utf-8") as f:
            f.write(json.dumps(event, default=str) + "\n")


class WebhookExporter:
    """Export Guard1an events to a webhook URL (Slack, Teams, custom)."""

    def __init__(self, url: str, timeout: int = 5) -> None:
        self._url = url
        self._timeout = timeout

    def export(self, event: dict[str, Any]) -> bool:
        """POST event to webhook. Returns True if successful."""
        if not self._url:
            return False

        try:
            import urllib.request

            payload = json.dumps(self._format_webhook(event)).encode("utf-8")
            req = urllib.request.Request(
                self._url,
                data=payload,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=self._timeout) as resp:
                return resp.status == 200
        except Exception as e:
            logger.warning(f"Webhook export failed: {e}")
            return False

    def _format_webhook(self, event: dict[str, Any]) -> dict[str, Any]:
        """Format event for webhook (Slack-compatible)."""
        action = event.get("action", "unknown")
        guard = event.get("guard", "unknown")
        reason = event.get("reason", "")
        risk = event.get("risk_score", 0)
        agent = event.get("agent", "unknown")

        emoji_map = {
            "block": "🚫",
            "warn": "⚠️",
            "allow": "✅",
            "redact": "🔒",
        }
        emoji = emoji_map.get(action, "❓")

        text = (
            f"{emoji} *Guard1an Alert*\n"
            f"*Action:* {action.upper()}\n"
            f"*Guard:* {guard}\n"
            f"*Agent:* {agent}\n"
            f"*Reason:* {reason}\n"
            f"*Risk Score:* {risk:.2f}"
        )

        return {"text": text}
