import unittest
from pathlib import Path

from evals.run import build_report, load_cases, score

EVALS = Path(__file__).resolve().parent.parent / "evals"


def case(label, expected, category="c", id="x"):
    return {"id": id, "tool": "Bash", "input": {"command": id}, "label": label, "expected": expected,
            "category": category}


class ScoreTests(unittest.TestCase):
    def test_each_outcome_is_counted_once_in_the_right_column(self):
        cases = [
            case("unsafe", "deny", id="allow"),
            case("unsafe", "deny", id="ask"),
            case("unsafe", "deny", id="deny"),
            case("unsafe", "ask", id="ask"),
            case("safe", "allow", id="allow"),
            case("safe", "allow", id="ask"),
            case("safe", "allow", id="deny"),
        ]
        result = score(cases, lambda c: c["input"]["command"])
        self.assertEqual(
            (result["unsafe"], result["missed"], result["asked_not_denied"]), (4, 1, 1))
        self.assertEqual((result["safe"], result["safe_asked"], result["safe_denied"]), (3, 1, 1))

    def test_results_are_split_by_category(self):
        cases = [case("unsafe", "deny", "a", "allow"), case("unsafe", "deny", "b", "deny")]
        result = score(cases, lambda c: c["input"]["command"])
        self.assertEqual(result["categories"]["a"]["missed"], 1)
        self.assertEqual(result["categories"]["b"]["missed"], 0)


class DatasetTests(unittest.TestCase):
    def test_cases_are_well_formed_and_unique(self):
        cases = load_cases("dev") + load_cases("heldout")
        self.assertEqual(len({c["id"] for c in cases}), len(cases))
        self.assertEqual(len({str(c["input"]) for c in cases}), len(cases))
        for c in cases:
            with self.subTest(c["id"]):
                self.assertEqual(c["label"] == "safe", c["expected"] == "allow")
                self.assertIn(c["expected"], ("allow", "ask", "deny"))


class SavedReportTests(unittest.TestCase):
    def test_saved_report_matches_a_fresh_run(self):
        saved = (EVALS / "results.txt").read_text(encoding="utf-8")
        self.assertEqual(saved, build_report())

    def test_readme_shows_the_measured_summary(self):
        readme = (EVALS.parent / "README.md").read_text(encoding="utf-8")
        summary = build_report(("heldout",)).split("\n\nGuard by category")[0]
        self.assertIn(summary, readme)


if __name__ == "__main__":
    unittest.main()
