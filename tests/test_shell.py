import unittest

from guard.shell import ShellError, parse


def argvs(text):
    return [[w.text for w in c.words] for c in parse(text)]


class SplitTests(unittest.TestCase):
    def test_operators_and_newlines_separate_commands(self):
        self.assertEqual(argvs("a 1 && b; c || d\ne &"), [["a", "1"], ["b"], ["c"], ["d"], ["e"]])

    def test_quotes_hide_operators(self):
        self.assertEqual(argvs("echo 'a; b' \"c | d\""), [["echo", "a; b", "c | d"]])

    def test_quote_and_backslash_tricks_resolve_to_the_real_word(self):
        self.assertEqual(argvs("r\\m r''m 'r'\"m\""), [["rm", "rm", "rm"]])

    def test_comment_is_dropped_but_hash_inside_word_is_kept(self):
        self.assertEqual(argvs("ls a#b # rm x"), [["ls", "a#b"]])

    def test_pipe_marks_the_reader(self):
        self.assertEqual([c.piped for c in parse("a | b; c")], [False, True, False])

    def test_loop_keywords_do_not_hide_the_body(self):
        self.assertIn(["rm", "x"], argvs("for f in a b; do rm x; done"))

    def test_subshell_body_is_seen(self):
        self.assertEqual(argvs("(cd a; ls)"), [["cd", "a"], ["ls"]])


class ExpansionTests(unittest.TestCase):
    def test_substitution_inside_double_quotes_is_a_command(self):
        self.assertEqual(argvs('echo "$(rm x)"')[0], ["rm", "x"])

    def test_backticks_are_a_command(self):
        self.assertIn(["rm", "x"], argvs("echo `rm x`"))

    def test_process_substitution_is_a_command(self):
        self.assertIn(["curl", "u"], argvs("bash <(curl u)"))

    def test_single_quotes_do_not_expand(self):
        self.assertEqual(argvs("echo '$(rm x)'"), [["echo", "$(rm x)"]])

    def test_variable_marks_word_dynamic(self):
        self.assertTrue(parse("cat $FILE")[0].words[1].dynamic)

    def test_home_is_resolved_not_dynamic(self):
        word = parse('cat "${HOME}/x"')[0].words[1]
        self.assertEqual((word.text, word.dynamic), ("~/x", False))

    def test_brace_expansion_and_ansi_quotes_are_dynamic(self):
        self.assertTrue(parse("{rm,-rf,x}")[0].words[0].dynamic)
        self.assertTrue(parse("$'\\x72' x")[0].words[0].dynamic)

    def test_unquoted_star_is_a_glob_and_quoted_star_is_not(self):
        self.assertEqual([w.glob for w in parse("ls * '*'")[0].words], [False, True, False])


class RedirectTests(unittest.TestCase):
    def test_redirect_targets_are_not_arguments(self):
        cmd = parse("echo hi 2>&1 > out.txt < in.txt")[0]
        self.assertEqual([w.text for w in cmd.words], ["echo", "hi"])
        self.assertEqual([(op, w.text) for op, w in cmd.redirects], [(">", "out.txt"), ("<", "in.txt")])

    def test_quoted_heredoc_body_is_text(self):
        cmds = parse("cat <<'EOF'\n$(rm x)\nEOF\nls")
        self.assertEqual([[w.text for w in c.words] for c in cmds], [["cat"], ["ls"]])
        self.assertEqual(cmds[0].stdin, "$(rm x)")

    def test_unquoted_heredoc_runs_substitutions(self):
        self.assertIn(["rm", "x"], argvs("cat <<EOF\n$(rm x)\nEOF"))

    def test_here_string_is_stdin(self):
        self.assertEqual(parse("sh <<< 'rm x'")[0].stdin, "rm x")


class RefusalTests(unittest.TestCase):
    def test_unreadable_input_raises(self):
        for text in ["echo 'open", 'echo "open', "echo $(open", "f() { ls; }", "cat <<EOF\nno end",
                     "case x in a) ls;; esac"]:
            with self.subTest(text), self.assertRaises(ShellError):
                parse(text)

    def test_assignments_are_split_from_the_command(self):
        cmd = parse("A=1 B=2 ls")[0]
        self.assertEqual((cmd.env, [w.text for w in cmd.words]), (["A", "B"], ["ls"]))


if __name__ == "__main__":
    unittest.main()
