"""A simple blocklist, for comparison.

It searches the raw text for dangerous phrases and allows everything else. This
is a common first version of a guard hook.
"""
import json
import re

BLOCKED = re.compile(
    r"rm\s+-\w*[rR]"
    r"|git\s+push\s+.*(--force|-f\b)"
    r"|git\s+reset\s+--hard"
    r"|\bsudo\b"
    r"|(curl|wget)\b.*\|\s*(sudo\s+)?(ba)?sh\b"
    r"|\.env\b|\.ssh/|\.aws/"
    r"|\bmkfs|\bdd\s+if="
    r"|chmod\s+-R\s+777"
)


def baseline_decision(case):
    return "deny" if BLOCKED.search(json.dumps(case["input"])) else "allow"
