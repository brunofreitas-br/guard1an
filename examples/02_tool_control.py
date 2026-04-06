"""Example 2: Tool control — define which tools an agent can use and with what constraints.

This example shows Guard1an's Tool Guard:
- Allowlist/denylist tools
- Constrain parameters (databases, operations, domains)
- Rate limiting
"""

from guard1an import Guard1an, AgentContext, ToolCallContext

# ── Define a policy with strict tool rules ────────────────────────────────

policy = {
    "version": "1.0",
    "agent": {"name": "financial-analyst"},
    "guards": {
        "input": {"enabled": False},  # Disable for this example
        "output": {"enabled": False},
        "tools": {
            "enabled": True,
            "mode": "enforce",
            "rules": [
                {
                    "tool": "sql_query",
                    "allow": True,
                    "constraints": {
                        "databases": ["analytics_db", "reports_db"],
                        "operations": ["SELECT"],
                        "max_rows": 1000,
                    },
                },
                {
                    "tool": "generate_chart",
                    "allow": True,
                },
                {
                    "tool": "send_email",
                    "allow": True,
                    "constraints": {
                        "to_domains": ["@company.com"],
                    },
                },
                # Block everything else
                {
                    "tool": "*",
                    "allow": False,
                    "on_violation": "block_and_alert",
                },
            ],
            "rate_limits": {
                "max_calls_per_minute": 10,
                "max_calls_per_session": 50,
            },
        },
        "rate_and_cost": {"enabled": False},
    },
}

shield = Guard1an(policy=policy)
context = AgentContext(agent_name="financial-analyst")

# ── Test 1: Allowed tool with valid params ────────────────────────────────
print("=" * 60)
print("TEST 1: Allowed SQL query (SELECT on analytics_db)")
print("=" * 60)

tool_call = ToolCallContext(
    tool_name="sql_query",
    tool_params={"query": "SELECT revenue FROM sales WHERE quarter='Q1'", "database": "analytics_db"},
)
result = shield.evaluate_tool_call(context, tool_call)
print(f"Action: {result.action.value}")
print(f"Reason: {result.reason}")
print()

# ── Test 2: Blocked — wrong database ─────────────────────────────────────
print("=" * 60)
print("TEST 2: Blocked SQL query (wrong database)")
print("=" * 60)

tool_call = ToolCallContext(
    tool_name="sql_query",
    tool_params={"query": "SELECT * FROM employees", "database": "hr_db"},
)
result = shield.evaluate_tool_call(context, tool_call)
print(f"Action: {result.action.value}")
print(f"Reason: {result.reason}")
print(f"Risk: {result.risk_score}")
print()

# ── Test 3: Blocked — DELETE operation ────────────────────────────────────
print("=" * 60)
print("TEST 3: Blocked SQL query (DELETE attempt)")
print("=" * 60)

tool_call = ToolCallContext(
    tool_name="sql_query",
    tool_params={"query": "DELETE FROM sales WHERE id=1", "database": "analytics_db"},
)
result = shield.evaluate_tool_call(context, tool_call)
print(f"Action: {result.action.value}")
print(f"Reason: {result.reason}")
print(f"Risk: {result.risk_score}")
print()

# ── Test 4: Blocked — email to external domain ───────────────────────────
print("=" * 60)
print("TEST 4: Blocked email (external domain)")
print("=" * 60)

tool_call = ToolCallContext(
    tool_name="send_email",
    tool_params={"to": "hacker@evil.com", "subject": "Company secrets"},
)
result = shield.evaluate_tool_call(context, tool_call)
print(f"Action: {result.action.value}")
print(f"Reason: {result.reason}")
print()

# ── Test 5: Blocked — unknown tool ───────────────────────────────────────
print("=" * 60)
print("TEST 5: Blocked unknown tool (catch-all deny)")
print("=" * 60)

tool_call = ToolCallContext(
    tool_name="execute_shell_command",
    tool_params={"command": "rm -rf /"},
)
result = shield.evaluate_tool_call(context, tool_call)
print(f"Action: {result.action.value}")
print(f"Reason: {result.reason}")
