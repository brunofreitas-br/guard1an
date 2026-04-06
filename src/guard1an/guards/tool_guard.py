"""Tool Guard — validates and controls tool calls made by agents."""

from __future__ import annotations

import fnmatch
import time
from collections import defaultdict
from typing import Any

from guard1an.core.context import AgentContext, ToolCallContext
from guard1an.core.result import GuardResult
from guard1an.guards.base import BaseGuard


class ToolGuard(BaseGuard):
    """Evaluates tool calls against policy rules.

    Enforces:
    - Tool allowlist/denylist
    - Parameter constraints
    - Rate limits per tool
    - Sensitive action flagging
    """

    def __init__(self, config: dict[str, Any] | None = None) -> None:
        super().__init__(config)
        self._rules: list[dict[str, Any]] = self._config.get("rules", [])

        rate_config = self._config.get("rate_limits", {})
        self._max_calls_per_minute = rate_config.get("max_calls_per_minute", 60)
        self._max_calls_per_session = rate_config.get("max_calls_per_session", 500)

        # Track call counts for rate limiting
        self._call_timestamps: dict[str, list[float]] = defaultdict(list)
        self._session_call_counts: dict[str, int] = defaultdict(int)

    @property
    def name(self) -> str:
        return "tool_guard"

    def evaluate_tool_call(
        self, context: AgentContext, tool_call: ToolCallContext
    ) -> GuardResult:
        tool_name = tool_call.tool_name

        # 1. Check explicit deny rules first
        deny_result = self._check_deny_rules(tool_name, tool_call)
        if deny_result is not None:
            return deny_result

        # 2. Check allow rules and constraints
        allow_result = self._check_allow_rules(tool_name, tool_call)
        if allow_result is not None:
            return allow_result

        # 3. Check if there's a catch-all rule
        catchall_result = self._check_catchall(tool_name)
        if catchall_result is not None:
            return catchall_result

        # 4. Check rate limits
        rate_result = self._check_rate_limits(context.session_id, tool_name)
        if rate_result is not None:
            return rate_result

        # 5. No rules matched — default allow (if no rules defined) or block (if rules defined)
        if self._rules:
            return GuardResult.block(
                guard_name=self.name,
                reason=f"Tool '{tool_name}' not covered by any policy rule",
                risk_score=0.7,
                triggered_rules=["no_matching_rule"],
            )

        return GuardResult.allow(self.name)

    def _check_deny_rules(
        self, tool_name: str, tool_call: ToolCallContext
    ) -> GuardResult | None:
        for rule in self._rules:
            if rule.get("allow") is not False:
                continue
            pattern = rule.get("tool", "")
            if pattern == "*":
                continue  # Catch-all handled separately
            if fnmatch.fnmatch(tool_name, pattern):
                on_violation = rule.get("on_violation", "block_and_alert")
                return GuardResult.block(
                    guard_name=self.name,
                    reason=f"Tool '{tool_name}' is denied by policy (pattern: '{pattern}')",
                    risk_score=0.9,
                    details={"rule_pattern": pattern, "on_violation": on_violation},
                    triggered_rules=[f"deny:{pattern}"],
                )
        return None

    def _check_allow_rules(
        self, tool_name: str, tool_call: ToolCallContext
    ) -> GuardResult | None:
        for rule in self._rules:
            if rule.get("allow") is not True:
                continue
            pattern = rule.get("tool", "")
            if not fnmatch.fnmatch(tool_name, pattern):
                continue

            # Tool is allowed — now check constraints
            constraints = rule.get("constraints", {})
            constraint_result = self._check_constraints(
                tool_name, tool_call, constraints
            )
            if constraint_result is not None:
                return constraint_result

            # Approval required?
            if constraints.get("require_approval", False):
                return GuardResult(
                    guard_name=self.name,
                    action="escalate",
                    reason=f"Tool '{tool_name}' requires human approval",
                    risk_score=0.5,
                    details={"tool": tool_name, "params": tool_call.tool_params},
                    triggered_rules=[f"require_approval:{pattern}"],
                )

            return GuardResult.allow(self.name, reason=f"Tool '{tool_name}' allowed by policy")

        return None

    def _check_catchall(self, tool_name: str) -> GuardResult | None:
        for rule in self._rules:
            if rule.get("tool") == "*":
                if rule.get("allow") is False:
                    return GuardResult.block(
                        guard_name=self.name,
                        reason=f"Tool '{tool_name}' blocked by catch-all deny rule",
                        risk_score=0.8,
                        triggered_rules=["deny:*"],
                    )
                return GuardResult.allow(self.name)
        return None

    def _check_constraints(
        self,
        tool_name: str,
        tool_call: ToolCallContext,
        constraints: dict[str, Any],
    ) -> GuardResult | None:
        params = tool_call.tool_params

        # Database constraint
        allowed_dbs = constraints.get("databases", [])
        if allowed_dbs:
            db = params.get("database", params.get("db", ""))
            if db and db not in allowed_dbs:
                return GuardResult.block(
                    guard_name=self.name,
                    reason=f"Tool '{tool_name}' attempted to access database '{db}' (allowed: {allowed_dbs})",
                    risk_score=0.9,
                    details={"database": db, "allowed": allowed_dbs},
                    triggered_rules=[f"constraint:databases:{tool_name}"],
                )

        # SQL operation constraint
        allowed_ops = constraints.get("operations", [])
        if allowed_ops:
            query = str(params.get("query", "")).strip().upper()
            for op in ["SELECT", "INSERT", "UPDATE", "DELETE", "DROP", "ALTER", "CREATE", "TRUNCATE"]:
                if query.startswith(op) and op not in [o.upper() for o in allowed_ops]:
                    return GuardResult.block(
                        guard_name=self.name,
                        reason=f"Tool '{tool_name}' attempted '{op}' operation (allowed: {allowed_ops})",
                        risk_score=0.95,
                        details={"operation": op, "allowed": allowed_ops},
                        triggered_rules=[f"constraint:operations:{tool_name}"],
                    )

        # Max rows constraint
        max_rows = constraints.get("max_rows")
        if max_rows is not None:
            query = str(params.get("query", ""))
            # Simple check — if no LIMIT or LIMIT > max, modify
            if "LIMIT" not in query.upper():
                tool_call.tool_params["query"] = f"{query} LIMIT {max_rows}"

        # Domain constraint (for email/HTTP tools)
        allowed_domains = constraints.get("to_domains", [])
        if allowed_domains:
            to_addr = str(params.get("to", params.get("url", "")))
            if not any(to_addr.endswith(d) for d in allowed_domains):
                return GuardResult.block(
                    guard_name=self.name,
                    reason=f"Tool '{tool_name}' targeted domain not in allowlist",
                    risk_score=0.85,
                    details={"target": to_addr, "allowed_domains": allowed_domains},
                    triggered_rules=[f"constraint:domains:{tool_name}"],
                )

        return None

    def _check_rate_limits(
        self, session_id: str, tool_name: str
    ) -> GuardResult | None:
        now = time.time()
        key = f"{session_id}:{tool_name}"

        # Per-minute rate limit
        self._call_timestamps[key].append(now)
        recent = [t for t in self._call_timestamps[key] if now - t < 60]
        self._call_timestamps[key] = recent

        if len(recent) > self._max_calls_per_minute:
            return GuardResult.block(
                guard_name=self.name,
                reason=f"Tool '{tool_name}' exceeded rate limit ({self._max_calls_per_minute}/min)",
                risk_score=0.7,
                details={"calls_in_last_minute": len(recent), "limit": self._max_calls_per_minute},
                triggered_rules=["rate_limit:per_minute"],
            )

        # Per-session limit
        session_key = f"{session_id}:total"
        self._session_call_counts[session_key] += 1
        if self._session_call_counts[session_key] > self._max_calls_per_session:
            return GuardResult.block(
                guard_name=self.name,
                reason=f"Session exceeded total tool call limit ({self._max_calls_per_session})",
                risk_score=0.8,
                details={
                    "total_calls": self._session_call_counts[session_key],
                    "limit": self._max_calls_per_session,
                },
                triggered_rules=["rate_limit:per_session"],
            )

        return None
