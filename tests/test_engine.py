import time
import unittest
from pathlib import Path

from guard.engine import Guard
from guard.policy import PolicyError, load_policy, parse_policy

ROOT = Path(__file__).resolve().parent.parent


def decide(tool, project="/p", cwd=None, **tool_input):
    guard = Guard(load_policy(ROOT / "policy.toml"))
    return guard.check(tool, tool_input, cwd=cwd or project, project=project, home="/home/u")


def bash(command, **kw):
    return decide("Bash", command=command, **kw).action


class CombiningTests(unittest.TestCase):
    def test_strictest_part_of_a_line_wins(self):
        self.assertEqual(bash("ls"), "allow")
        self.assertEqual(bash("ls && unknown-tool"), "ask")
        self.assertEqual(bash("ls && unknown-tool && rm -rf /"), "deny")

    def test_unknown_command_asks(self):
        self.assertEqual(bash("unknown-tool --version"), "ask")

    def test_unparseable_command_asks(self):
        self.assertEqual(bash("echo 'open"), "ask")

    def test_missing_or_wrong_typed_command_asks(self):
        self.assertEqual(decide("Bash").action, "ask")
        self.assertEqual(decide("Bash", command=["ls"]).action, "ask")

    def test_unknown_tool_asks(self):
        self.assertEqual(decide("mcp__db__drop", name="x").action, "ask")

    def test_decision_names_the_rule(self):
        self.assertIn("recursive", decide("Bash", command="rm -rf /").reason.lower())


class WrapperTests(unittest.TestCase):
    def test_wrappers_do_not_hide_the_command(self):
        for prefix in ["sudo", "nohup", "env A=1", "command", "timeout 5", "nice -n 5", "time", "xargs"]:
            with self.subTest(prefix):
                self.assertEqual(bash(f"{prefix} rm -rf /"), "deny")

    def test_sudo_asks_even_for_a_safe_command(self):
        self.assertEqual(bash("sudo ls"), "ask")

    def test_shell_strings_are_checked_inside(self):
        self.assertEqual(bash("bash -c 'ls'"), "allow")
        self.assertEqual(bash("sh -ec 'rm -rf /'"), "deny")

    def test_deep_nesting_asks_instead_of_crashing(self):
        self.assertEqual(bash("eval " * 60 + "ls"), "ask")

    def test_huge_commands_ask_quickly(self):
        # A slow guard is a hole: Claude Code can let a call through after a timeout.
        for command in ["cd a;" * 600, "a " * 60_000]:
            start = time.perf_counter()
            self.assertEqual(bash(command), "ask")
            self.assertLess(time.perf_counter() - start, 1)

    def test_risky_environment_variable_asks(self):
        self.assertEqual(bash("LD_PRELOAD=./x.so ls"), "ask")
        self.assertEqual(bash("PATH=/tmp/x:/bin"), "ask")


class PathTests(unittest.TestCase):
    def test_cd_changes_what_relative_paths_mean(self):
        self.assertEqual(bash("rm -rf build"), "allow")
        self.assertEqual(bash("cd / && rm -rf build"), "deny")

    def test_unknown_cd_target_makes_relative_paths_unknown(self):
        self.assertEqual(bash("cd $X && rm -rf build"), "ask")

    def test_deleting_the_project_itself_is_denied(self):
        for cmd in ["rm -rf .", "rm -rf /p", "rm -rf *", "rm -rf ./*"]:
            with self.subTest(cmd):
                self.assertEqual(bash(cmd), "deny")

    def test_secret_paths_in_other_spellings(self):
        for cmd in ["cat ./.env", "cat a/../.env", "cat --file=.env", "cat < .env", "cat .en?",
                    "cat ~/.ssh/config"]:
            with self.subTest(cmd):
                self.assertEqual(bash(cmd), "deny")

    def test_secret_name_in_plain_text_is_fine(self):
        self.assertEqual(bash("echo 'copy .env.example to .env'"), "allow")
        self.assertEqual(bash("git commit -m .env"), "allow")

    def test_file_tools_use_the_same_path_rules(self):
        self.assertEqual(decide("Read", file_path="/p/.env").action, "deny")
        self.assertEqual(decide("Read", file_path="/p/a.py").action, "allow")
        self.assertEqual(decide("Write", file_path="/p/a.py", content="rm -rf /").action, "allow")
        self.assertEqual(decide("Write", file_path="/etc/x", content="").action, "ask")
        self.assertEqual(decide("NotebookEdit", notebook_path="/p/.git/hooks/x").action, "ask")
        self.assertEqual(decide("Write", content="x").action, "ask")

    def test_redirects_follow_write_rules(self):
        self.assertEqual(bash("echo x > a.txt"), "allow")
        self.assertEqual(bash("echo x > /dev/null"), "allow")
        self.assertEqual(bash("echo x > /etc/x"), "ask")
        self.assertEqual(bash("echo x > $OUT"), "ask")
        self.assertEqual(bash("echo x > .env"), "deny")


class AllowRuleTests(unittest.TestCase):
    def test_uniq_with_an_output_file_asks(self):
        self.assertEqual(bash("sort a.txt | uniq -c"), "allow")
        self.assertEqual(bash("uniq a.txt b.txt"), "ask")

    def test_extra_arguments_to_a_project_script_ask(self):
        self.assertEqual(bash("npm run test"), "allow")
        self.assertEqual(bash("npm test -- --globalSetup=/tmp/x"), "ask")

    def test_tests_outside_the_project_ask(self):
        self.assertEqual(bash("pytest /opt/other/tests"), "ask")

    def test_jq_reading_the_environment_asks(self):
        self.assertEqual(bash("jq .name package.json"), "allow")
        self.assertEqual(bash("jq -n env"), "ask")
        self.assertEqual(bash("jq -n '$ENV.TOKEN'"), "ask")

    def test_printf_that_sets_a_variable_asks(self):
        self.assertEqual(bash("printf -v PATH /tmp"), "ask")

    def test_date_can_be_read_but_not_set(self):
        self.assertEqual(bash("date +%F"), "allow")
        self.assertEqual(bash("date -s 2020-01-01"), "ask")

    def test_secret_folder_itself_is_secret(self):
        self.assertEqual(bash("grep -r '' ~/.ssh"), "deny")

    def test_bracket_test_command_is_not_a_glob(self):
        self.assertEqual(bash("[ -f a.txt ] && echo yes"), "allow")

    def test_npm_pointed_at_another_folder_asks(self):
        self.assertEqual(bash("npm test --prefix /tmp/x"), "ask")

    def test_local_program_with_a_familiar_name_asks(self):
        self.assertEqual(bash("./ls"), "ask")
        self.assertEqual(bash("/bin/ls"), "allow")

    def test_commit_message_built_from_a_heredoc_is_allowed(self):
        self.assertEqual(bash("git commit -m \"$(cat <<'EOF'\nFix it\nEOF\n)\""), "allow")


class WebTests(unittest.TestCase):
    def test_host_is_compared_not_the_url_text(self):
        self.assertEqual(decide("WebFetch", url="https://docs.python.org/3/").action, "allow")
        self.assertEqual(decide("WebFetch", url="https://evil.example/docs.python.org").action, "ask")
        self.assertEqual(decide("WebFetch", url="https://docs.python.org@evil.example/").action, "ask")

    def test_metadata_address_is_denied(self):
        self.assertEqual(decide("WebFetch", url="http://169.254.169.254/x").action, "deny")


class PolicyTests(unittest.TestCase):
    def test_misspelt_key_is_rejected(self):
        with self.assertRaises(PolicyError):
            parse_policy('[[deny]]\nname="x"\nreason="y"\ncommnad=["rm"]')

    def test_rule_without_command_is_rejected(self):
        with self.assertRaises(PolicyError):
            parse_policy('[[allow]]\nname="x"\nreason="y"')


if __name__ == "__main__":
    unittest.main()
