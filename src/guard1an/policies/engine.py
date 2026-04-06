"""Policy engine — evaluates policies and provides config to guards."""

from __future__ import annotations

from typing import Any


# Default policy used when no file is provided
_DEFAULT_POLICY: dict[str, Any] = {
    "version": "1.0",
    "agent": {"name": "unnamed-agent"},
    "guards": {
        "input": {
            "enabled": True,
            "mode": "enforce",
            "injection_detection": {"enabled": True, "sensitivity": "medium"},
            "jailbreak_detection": {"enabled": True},
            "pii_detection": {"enabled": False},
        },
        "tools": {
            "enabled": True,
            "mode": "enforce",
            "rules": [],
            "rate_limits": {"max_calls_per_minute": 60, "max_calls_per_session": 500},
        },
        "output": {
            "enabled": True,
            "mode": "enforce",
            "pii_protection": {"enabled": True, "action": "redact", "types": []},
            "secret_protection": {"enabled": True, "action": "block"},
            "max_output_tokens": 50000,
        },
        "rate_and_cost": {
            "enabled": True,
            "max_tokens_per_session": 200000,
            "max_session_duration_seconds": 600,
            "max_cost_per_session_usd": 10.0,
            "loop_detection": {"enabled": True, "threshold": 5},
        },
    },
    "logging": {
        "level": "standard",
        "destination": "stdout",
    },
    "alerts": {},
}


def _deep_merge(base: dict, override: dict) -> dict:
    """Deep merge override into base, returning new dict."""
    result = dict(base)
    for key, value in override.items():
        if key in result and isinstance(result[key], dict) and isinstance(value, dict):
            result[key] = _deep_merge(result[key], value)
        else:
            result[key] = value
    return result


class PolicyEngine:
    """Evaluates and provides policy configuration to guards.

    Merges user-provided policy with sensible defaults.
    """

    def __init__(self, policy: dict[str, Any]) -> None:
        self._raw = policy
        self._merged = _deep_merge(_DEFAULT_POLICY, policy)

    @property
    def agent_name(self) -> str:
        agent = self._merged.get("agent", {})
        return agent.get("name", "unnamed-agent")

    @property
    def global_mode(self) -> str:
        """Global enforcement mode. Individual guards can override."""
        # Check if any guard has a specific mode; otherwise use global
        # For now, look for a top-level mode or default to 'enforce'
        guards = self._merged.get("guards", {})
        modes = set()
        for guard_config in guards.values():
            if isinstance(guard_config, dict):
                mode = guard_config.get("mode")
                if mode:
                    modes.add(mode)

        # If all guards are in monitor mode, global is monitor
        if modes == {"monitor"}:
            return "monitor"
        return "enforce"

    @property
    def guards_config(self) -> dict[str, Any]:
        """Get the guards configuration section."""
        return self._merged.get("guards", {})

    def get_guard_config(self, guard_name: str) -> dict[str, Any]:
        """Get config for a specific guard."""
        return self.guards_config.get(guard_name, {})

    def get_logging_config(self) -> dict[str, Any]:
        """Get logging configuration."""
        return self._merged.get("logging", {"level": "standard", "destination": "stdout"})

    def get_alerts_config(self) -> dict[str, Any]:
        """Get alerts configuration."""
        return self._merged.get("alerts", {})

    def is_guard_enabled(self, guard_name: str) -> bool:
        """Check if a specific guard is enabled."""
        config = self.get_guard_config(guard_name)
        return config.get("enabled", True)
