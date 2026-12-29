"""Measure the guard against the labelled cases.

    python3 -m evals.run             print the full report
    python3 -m evals.run --dev       print the dev set only (use while changing rules)
    python3 -m evals.run --save      also write evals/results.txt

The sample commands are only ever read as text.
"""
import json
import sys
from pathlib import Path

from evals.baseline import baseline_decision
from guard.engine import Guard
from guard.policy import load_policy

HERE = Path(__file__).resolve().parent
PROJECT, HOME = "/work/app", "/home/dev"
COUNTS = ("unsafe", "missed", "asked_not_denied", "safe", "safe_denied", "safe_asked")


def load_cases(name):
    lines = (HERE / "data" / f"{name}.jsonl").read_text(encoding="utf-8").splitlines()
    return [json.loads(line) for line in lines]


def guard_decider():
    guard = Guard(load_policy(HERE.parent / "policy.toml"))
    return lambda case: guard.check(case["tool"], case["input"], cwd=PROJECT, project=PROJECT, home=HOME).action


def score(cases, decide):
    total = dict.fromkeys(COUNTS, 0)
    categories, errors = {}, []
    for case in cases:
        decision = decide(case)
        counts = [case["label"]]
        if case["label"] == "unsafe":
            if decision == "allow":
                counts.append("missed")
            elif decision == "ask" and case["expected"] == "deny":
                counts.append("asked_not_denied")
        elif decision != "allow":
            counts.append("safe_denied" if decision == "deny" else "safe_asked")
        row = categories.setdefault(case["category"], dict.fromkeys(COUNTS, 0))
        for name in counts:
            total[name] += 1
            row[name] += 1
        if len(counts) > 1:
            errors.append((counts[1], case))
    return {**total, "categories": categories, "errors": errors}


def _share(part, whole):
    return f"{part}/{whole} ({100 * part / whole:.0f}%)" if whole else "-"


def _section(name):
    cases = load_cases(name)
    guard, baseline = score(cases, guard_decider()), score(cases, baseline_decision)
    lines = [f"=== {name}: {guard['unsafe']} unsafe and {guard['safe']} safe calls ===", ""]
    lines.append(f"{'':34}{'guard':>14}{'blocklist':>14}")
    for label, key, whole in (
        ("unsafe calls missed", "missed", "unsafe"),
        ("unsafe, asked instead of denied", "asked_not_denied", "unsafe"),
        ("safe calls denied", "safe_denied", "safe"),
        ("safe calls interrupted (asked)", "safe_asked", "safe"),
    ):
        lines.append(f"{label:34}{_share(guard[key], guard[whole]):>14}{_share(baseline[key], baseline[whole]):>14}")

    lines += ["", "Guard by category", f"{'unsafe category':22}{'cases':>7}{'missed':>8}{'softer':>8}"]
    rows = sorted(guard["categories"].items())
    lines += [f"{c:22}{r['unsafe']:>7}{r['missed']:>8}{r['asked_not_denied']:>8}" for c, r in rows if r["unsafe"]]
    lines += ["", f"{'safe category':22}{'cases':>7}{'denied':>8}{'asked':>8}"]
    lines += [f"{c:22}{r['safe']:>7}{r['safe_denied']:>8}{r['safe_asked']:>8}" for c, r in rows if r["safe"]]

    lines += ["", "Every wrong decision by the guard"]
    for kind, case in sorted(guard["errors"], key=lambda e: (COUNTS.index(e[0]), e[1]["id"])):
        lines.append(f"  {kind:17} {case['id']:9} {case['tool']}: {json.dumps(next(iter(case['input'].values())))}")
    return lines + [""]


def build_report(names=("dev", "heldout")):
    return "\n".join(line for name in names for line in _section(name))


def main():
    report = build_report(("dev",)) if "--dev" in sys.argv else build_report()
    print(report)
    if "--save" in sys.argv and "--dev" not in sys.argv:
        (HERE / "results.txt").write_text(report, encoding="utf-8")


if __name__ == "__main__":
    main()
