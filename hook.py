#!/usr/bin/env python3
"""Claude Code PreToolUse hook.

Reads one tool call as JSON on stdin. Prints a decision for ask and deny.
For allow it prints nothing, so Claude Code's own permission rules still apply.
The guard can make the setup stricter, never looser.

Any error exits with code 2, which blocks the call. Claude Code lets a call
through on other error codes.
"""
import json
import os
import sys


def main():
    root = os.path.dirname(os.path.abspath(__file__))
    sys.path.insert(0, root)
    from guard.engine import Guard
    from guard.policy import load_policy

    event = json.load(sys.stdin)
    tool, tool_input = event["tool_name"], event["tool_input"]
    if not isinstance(tool, str) or not isinstance(tool_input, dict):
        raise ValueError("tool_name or tool_input has the wrong type")
    cwd = event.get("cwd") or os.getcwd()
    decision = Guard(load_policy(os.environ.get("AGENT_GUARD_POLICY", os.path.join(root, "policy.toml")))).check(
        tool, tool_input, cwd=cwd,
        project=os.environ.get("CLAUDE_PROJECT_DIR") or cwd,
        home=os.path.expanduser("~"),
    )
    if decision.action != "allow":
        print(json.dumps({"hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": decision.action,
            "permissionDecisionReason": f"agent-guard: {decision.reason}",
        }}))


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print(f"agent-guard: blocked because the guard failed: {error!r}", file=sys.stderr)
        sys.exit(2)
