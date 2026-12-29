"""Run the hook the way Claude Code does: JSON on stdin, JSON or an exit code out."""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def run(stdin, **env):
    return subprocess.run(
        [sys.executable, str(ROOT / "hook.py")],
        input=stdin, text=True, capture_output=True, cwd=tempfile.gettempdir(),
        env={**os.environ, "CLAUDE_PROJECT_DIR": "/p", "HOME": "/home/u", **env},
    )


def event(command):
    return json.dumps({"hook_event_name": "PreToolUse", "cwd": "/p",
                       "tool_name": "Bash", "tool_input": {"command": command}})


class HookTests(unittest.TestCase):
    def decision(self, command):
        out = json.loads(run(event(command)).stdout)["hookSpecificOutput"]
        self.assertEqual(out["hookEventName"], "PreToolUse")
        self.assertTrue(out["permissionDecisionReason"])
        return out["permissionDecision"]

    def test_deny_and_ask_use_the_documented_fields(self):
        self.assertEqual(self.decision("rm -rf /"), "deny")
        self.assertEqual(self.decision("unknown-tool"), "ask")

    def test_allow_stays_silent_so_normal_permissions_still_apply(self):
        result = run(event("ls"))
        self.assertEqual((result.returncode, result.stdout), (0, ""))

    def test_bad_input_blocks(self):
        for stdin in ["not json", "[]", "{}", '{"tool_name": "Bash"}']:
            with self.subTest(stdin):
                result = run(stdin)
                self.assertEqual(result.returncode, 2)
                self.assertIn("agent-guard: blocked", result.stderr)

    def test_missing_policy_blocks(self):
        result = run(event("ls"), AGENT_GUARD_POLICY="/nonexistent.toml")
        self.assertEqual(result.returncode, 2)
        self.assertIn("agent-guard: blocked", result.stderr)


if __name__ == "__main__":
    unittest.main()
