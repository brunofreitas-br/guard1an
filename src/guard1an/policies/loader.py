"""Policy loader — loads and validates YAML policy files."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

# Valid top-level keys in a policy file
_VALID_TOP_KEYS = {"version", "agent", "guards", "logging", "alerts"}

# Valid guard names
_VALID_GUARD_NAMES = {"input", "tools", "output", "rate_and_cost"}


class PolicyLoadError(Exception):
    """Raised when a policy file cannot be loaded or is invalid."""

    def __init__(self, message: str, filepath: str = "", line: int | None = None) -> None:
        self.filepath = filepath
        self.line = line
        detail = f"\n   File: {filepath}" if filepath else ""
        if line:
            detail += f", Line {line}"
        detail += f"\n   Error: {message}"
        detail += "\n\n   Docs: https://docs.guard1an.com/policies"
        super().__init__(f"Guard1an Policy Error:{detail}")


def load_policy(path: Path) -> dict[str, Any]:
    """Load a YAML policy file and validate its structure.

    Args:
        path: Path to the YAML policy file.

    Returns:
        Validated policy dict.

    Raises:
        PolicyLoadError: If file not found, invalid YAML, or invalid structure.
    """
    if not path.exists():
        raise PolicyLoadError(
            f"Policy file not found: '{path}'",
            filepath=str(path),
        )

    if path.suffix not in (".yaml", ".yml"):
        raise PolicyLoadError(
            f"Expected .yaml or .yml file, got '{path.suffix}'",
            filepath=str(path),
        )

    try:
        text = path.read_text(encoding="utf-8")
    except OSError as e:
        raise PolicyLoadError(
            f"Cannot read file: {e}",
            filepath=str(path),
        ) from e

    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as e:
        raise PolicyLoadError(
            f"Invalid YAML syntax: {e}",
            filepath=str(path),
        ) from e

    if not isinstance(data, dict):
        raise PolicyLoadError(
            "Policy file must contain a YAML mapping (dict) at the top level",
            filepath=str(path),
        )

    _validate_structure(data, str(path))

    return data


def _validate_structure(data: dict, filepath: str) -> None:
    """Validate the policy structure and provide helpful error messages."""

    # Check for unknown top-level keys
    unknown = set(data.keys()) - _VALID_TOP_KEYS
    if unknown:
        raise PolicyLoadError(
            f"Unknown top-level keys: {unknown}. Valid keys: {_VALID_TOP_KEYS}",
            filepath=filepath,
        )

    # Check version
    version = data.get("version")
    if version and str(version) not in ("1.0", "1"):
        raise PolicyLoadError(
            f"Unsupported policy version '{version}'. Supported: '1.0'",
            filepath=filepath,
        )

    # Validate guards section
    guards = data.get("guards", {})
    if guards:
        if not isinstance(guards, dict):
            raise PolicyLoadError(
                "'guards' must be a mapping (dict)",
                filepath=filepath,
            )
        unknown_guards = set(guards.keys()) - _VALID_GUARD_NAMES
        if unknown_guards:
            raise PolicyLoadError(
                f"Unknown guard names: {unknown_guards}. "
                f"Valid guards: {_VALID_GUARD_NAMES}",
                filepath=filepath,
            )

    # Validate tool rules if present
    tools = guards.get("tools", {})
    if isinstance(tools, dict):
        rules = tools.get("rules", [])
        if rules and not isinstance(rules, list):
            raise PolicyLoadError(
                "'guards.tools.rules' must be a list of rule objects",
                filepath=filepath,
            )
        for i, rule in enumerate(rules):
            if not isinstance(rule, dict):
                raise PolicyLoadError(
                    f"Tool rule at index {i} must be a mapping (dict)",
                    filepath=filepath,
                )
            if "tool" not in rule:
                raise PolicyLoadError(
                    f"Tool rule at index {i} is missing required 'tool' field",
                    filepath=filepath,
                )
            if "allow" not in rule:
                raise PolicyLoadError(
                    f"Tool rule at index {i} is missing required 'allow' field (true/false)",
                    filepath=filepath,
                )
