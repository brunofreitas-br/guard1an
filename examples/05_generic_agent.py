"""Example 5: Generic agent wrapper — protect any custom agent."""

from guard1an import Guard1an
from guard1an.integrations.generic import GuardedAgent

# ── Create your shield ────────────────────────────────────────────────────
policy = {
    "version": "1.0",
    "agent": {"name": "custom-analyst"},
    "guards": {
        "tools": {
            "enabled": True,
            "rules": [
                {
                    "tool": "query_database",
                    "allow": True,
                    "constraints": {
                        "databases": ["analytics"],
                        "operations": ["SELECT"],
                    },
                },
                {
                    "tool": "create_report",
                    "allow": True,
                },
                {
                    "tool": "*",
                    "allow": False,
                },
            ],
        },
    },
}

shield = Guard1an(policy=policy)
agent = GuardedAgent(shield, name="custom-analyst")

print("🛡️  Guard1an Generic Agent Example")
print("=" * 60)
print()

# ── Step 1: Check input ──────────────────────────────────────────────────
print("Step 1: Checking input...")
try:
    agent.check_input("Analyze revenue trends for Q1 2026")
    print("   ✅ Input accepted")
except Exception as e:
    print(f"   🚫 {e}")
print()

# ── Step 2: Guard tool calls ─────────────────────────────────────────────
print("Step 2: Guarding tool calls...")

# Allowed: SELECT on analytics
try:
    agent.guard_tool_call("query_database", {
        "query": "SELECT month, revenue FROM sales WHERE year=2026",
        "database": "analytics",
    })
    print("   ✅ query_database (SELECT, analytics) → allowed")
except Exception as e:
    print(f"   🚫 {e}")

# Blocked: DELETE
try:
    agent.guard_tool_call("query_database", {
        "query": "DELETE FROM sales WHERE year=2025",
        "database": "analytics",
    })
    print("   ✅ query_database (DELETE) → allowed")
except Exception as e:
    print(f"   🚫 {e}")

# Blocked: unknown tool
try:
    agent.guard_tool_call("execute_shell", {"command": "cat /etc/passwd"})
    print("   ✅ execute_shell → allowed")
except Exception as e:
    print(f"   🚫 {e}")

print()

# ── Step 3: Check output ─────────────────────────────────────────────────
print("Step 3: Checking output...")
raw_output = (
    "Revenue analysis for Q1 2026:\n"
    "- Total: $4.2M (+15% YoY)\n"
    "- Top customer: Acme Corp, contact: john@acme.com\n"
    "- Internal note: API key sk-proj-test12345678901234567890123456789012345678901234"
)

try:
    safe_output = agent.check_output(raw_output)
    print(f"   Output (may be redacted):\n{safe_output}")
except Exception as e:
    print(f"   🚫 {e}")

print()
agent.finish()
print("✅ Session complete")
