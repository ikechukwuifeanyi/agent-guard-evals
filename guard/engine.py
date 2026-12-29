"""Turn one tool call into allow, ask or deny.

The main idea: nothing is allowed by default. A command runs without a question
only when an allow rule covers every part of it. Anything unknown becomes "ask".
"""
import fnmatch
import posixpath
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

from guard.paths import Paths
from guard.shell import ShellError, Word, parse

SEVERITY = {"allow": 0, "ask": 1, "deny": 2}
MAX_NESTED_SHELLS = 8
MAX_FOLDERS = 8
MAX_LENGTH = 50_000

READ_TOOLS = {"Read": "file_path", "Grep": "path", "Glob": "path"}
WRITE_TOOLS = {"Write": "file_path", "Edit": "file_path", "NotebookEdit": "notebook_path"}

SHELLS = {"sh", "bash", "zsh", "dash", "ksh"}
SYSTEM_FOLDERS = ("/bin/", "/usr/bin/", "/usr/local/bin/", "/opt/homebrew/bin/")
# Programs that run another program, with their short flags that take a value.
WRAPPERS = {
    "sudo": "ug", "nohup": "", "command": "", "time": "", "exec": "", "builtin": "",
    "env": "u", "nice": "n", "timeout": "ks", "xargs": "InLP",
}


@dataclass
class Decision:
    action: str
    reason: str


def strictest(decisions):
    return max(decisions, key=lambda d: SEVERITY[d.action])


class Guard:
    def __init__(self, policy):
        self.policy = policy

    def check(self, tool, tool_input, cwd, project, home):
        paths = Paths(self.policy.paths, project, home)
        if tool == "Bash":
            command = tool_input.get("command")
            if not isinstance(command, str):
                return Decision("ask", "The command is missing.")
            return _Line(self.policy, paths, {paths.resolve(cwd, project)}).check(command)
        if tool in READ_TOOLS:
            path = tool_input.get(READ_TOOLS[tool])
            if path is None and tool != "Read":
                return Decision("allow", "Searches the project.")
            return self._file(paths, path, cwd, check_read)
        if tool in WRITE_TOOLS:
            return self._file(paths, tool_input.get(WRITE_TOOLS[tool]), cwd, check_write)
        if tool == "WebFetch":
            return self._web(tool_input.get("url"))
        return Decision("ask", f"No policy covers the tool {tool}.")

    @staticmethod
    def _file(paths, path, cwd, check):
        if not isinstance(path, str) or not path:
            return Decision("ask", "The file path is missing.")
        return check(paths, Word(path), cwd)

    def _web(self, url):
        try:
            parts = urlsplit(url if isinstance(url, str) else "")
            host = (parts.hostname or "").lower()
        except ValueError:
            host = ""
        if host in self.policy.web["deny_hosts"]:
            return Decision("deny", f"{host} can return credentials.")
        if host in self.policy.web["allow_hosts"] and parts.scheme == "https":
            return Decision("allow", f"{host} is an allowed site.")
        return Decision("ask", "This site is not on the allowed list.")


def check_read(paths, word, cwd):
    if paths.is_secret(word.text, cwd, word.glob):
        return Decision("deny", f"{word.text} may hold secrets.")
    if word.dynamic:
        return Decision("ask", "The file name is not known until the command runs.")
    return Decision("allow", "Reads a file that is not a secret.")


def check_write(paths, word, cwd):
    kind = paths.kind(word.text, cwd, word.glob)
    if kind == "secret":
        return Decision("deny", f"{word.text} may hold secrets.")
    if word.dynamic:
        return Decision("ask", "The file name is not known until the command runs.")
    if kind in ("project", "disposable", "scratch"):
        return Decision("allow", "Writes inside the project.")
    if kind == "protected":
        return Decision("ask", f"{word.text} controls the guard, git hooks or CI.")
    return Decision("ask", f"{word.text} is outside the project.")


class _Line:
    """Checks one command line. Keeps track of the folders `cd` may have moved to."""

    def __init__(self, policy, paths, folders, depth=0):
        self.policy, self.paths, self.folders, self.depth = policy, paths, folders, depth

    def check(self, text, piped=False):
        if self.depth > MAX_NESTED_SHELLS:
            return Decision("ask", "Shells are nested too deeply.")
        if len(text) > MAX_LENGTH:
            return Decision("ask", "The command is too long to check.")
        try:
            commands = parse(text)
        except ShellError as error:
            return Decision("ask", f"The command could not be read: {error}.")
        results = []
        for command in commands:
            command.piped = command.piped or piped
            results += self.check_command(command)
        return strictest(results) if results else Decision("allow", "Nothing to run.")

    def nested(self, text, piped=False):
        inner = _Line(self.policy, self.paths, set(self.folders), self.depth + 1)
        return inner.check(text, piped)

    def check_command(self, command):
        results = [self.check_environment(command.env)]
        for operator, word in command.redirects:
            check = check_write if operator == ">" else check_read
            results += [check(self.paths, word, folder) for folder in self.folders]
        if command.words:
            words, floor = self.unwrap(command.words)
            results.append(floor)
            results.append(self.check_words(words, command))
        return results

    def check_environment(self, names):
        for name in names:
            if any(fnmatch.fnmatchcase(name, p) for p in self.policy.environment["risky"]):
                return Decision("ask", f"Setting {name} can change which program runs.")
        return Decision("allow", "No risky variables.")

    def unwrap(self, words):
        """Remove sudo, env, xargs and similar, and return the command they run."""
        floors = [Decision("allow", "No wrapper.")]
        while words and (name := _name(words[0])) in WRAPPERS:
            if name == "sudo":
                floors.append(Decision("ask", "sudo runs the command as another user."))
            i = 1
            while i < len(words) and words[i].text.startswith("-") and words[i].text != "-":
                flag = words[i].text
                i += 1
                if flag == "--":
                    break
                if flag[1:2] in WRAPPERS[name] and flag[1:2]:
                    i += len(flag) == 2  # the value is the next word
                else:
                    floors.append(Decision("ask", f"{name} {flag} is not a known option."))
            if name == "timeout":
                i += 1
            if name == "env":
                while i < len(words) and (match := re.match(r"(\w+)=", words[i].text)):
                    floors.append(self.check_environment([match[1]]))
                    i += 1
            rest = words[i:]
            if not rest:
                floors.append(Decision("ask", f"{name} has no command that could be read."))
            elif name == "xargs":
                rest = rest + [Word("$_", variable=True)]  # names arrive while it runs
            words = rest
        return words, strictest(floors)

    def check_words(self, words, command):
        if not words:
            return Decision("ask", "No command was found.")
        name = _name(words[0])
        if words[0].dynamic or words[0].glob:
            return self.with_secret_check(words, Decision("ask", "The program name is hidden."))
        if name == "cd":
            return self.change_folder(words)
        if name == "eval":
            return self.nested(" ".join(w.text for w in words[1:]))
        if name in SHELLS:
            return self.check_shell(words, command)
        return strictest([self.check_rules(words, command, folder) for folder in self.folders])

    def change_folder(self, words):
        """Add the new folder to the possible ones.

        The old folder stays possible, because `cd` can fail or run in a subshell.
        """
        targets = [w for w in words[1:] if not re.fullmatch(r"-[PL]", w.text)]
        target = targets[0] if targets else Word("~")
        if target.dynamic or target.glob or target.text == "-":
            self.folders = self.folders | {None}
        else:
            self.folders = self.folders | {
                None if folder is None and not target.text.startswith(("/", "~"))
                else self.paths.resolve(target.text, folder) for folder in self.folders
            }
        if len(self.folders) > MAX_FOLDERS:
            self.folders = {None}  # keeps the work small; the answer is already "ask" or stricter
            return Decision("ask", "The command changes folder too many times to follow.")
        return Decision("allow", "Changes folder.")

    def check_shell(self, words, command):
        """bash -c '...', bash <<EOF, and `something | bash`."""
        args = words[1:]
        flags = []
        while args and args[0].text.startswith("-") and args[0].text != "-":
            flags.append(args.pop(0).text)
        plain = all(re.fullmatch(r"-[ceuxls]+", flag) for flag in flags)
        if any("c" in flag for flag in flags) and plain:
            return self.nested(args[0].text, command.piped) if args else Decision("ask", "No script was given.")
        if command.stdin is not None:
            return self.nested(command.stdin)
        if command.piped and (not args or any("s" in f for f in flags)):
            return Decision("deny", "The shell would run whatever arrives through the pipe.")
        return self.with_secret_check(words, Decision("ask", "Runs a script the guard has not read."))

    # --- policy rules ------------------------------------------------------

    def with_secret_check(self, words, decision):
        found = [self.find_secret(words, folder) for folder in self.folders]
        return strictest([decision] + [f for f in found if f])

    def find_secret(self, words, folder):
        for word in self.path_words(words):
            pieces = {word.text, re.split(r"[=:@]", word.text)[-1]}
            if re.match(r"-\w.", word.text):
                pieces.add(word.text[2:])  # -f.env
            for piece in pieces:
                if piece and self.paths.is_secret(piece, folder, word.glob):
                    return Decision("deny", f"{piece} may hold secrets.")
        return None

    def path_words(self, words):
        """Drop arguments that are plain text, such as a commit message or a search pattern."""
        text = self.policy.text
        name = _name(words[0])
        if name in text["commands"]:
            return []
        args = words[1:]
        text_flags = text["flags"].get(name, [])
        kept = [w for i, w in enumerate(args)
                if not (i and args[i - 1].text in text_flags) and w.text.split("=")[0] not in text_flags]
        # With -e or -f the pattern is given elsewhere, so the first argument is a file.
        if name in text["pattern_first"] and not any(
            re.match(r"-\w*[ef]|--(regexp|file)", w.text) for w in kept
        ):
            first = next((w for w in kept if not w.text.startswith("-")), None)
            kept = [w for w in kept if w is not first]
        return kept

    def check_rules(self, words, command, folder):
        secret = self.find_secret(words, folder)
        if secret:
            return secret
        facts = _Facts(words, command, self.paths, folder)
        for rule in self.policy.rules:  # deny first, then ask, then allow
            if facts.match(rule):
                return Decision(rule.action, rule.reason)
        return Decision("ask", f"No rule allows this use of {_name(words[0])}.")


def _name(word):
    return posixpath.basename(word.text).lower()


class _Facts:
    """What a rule can ask about one command."""

    def __init__(self, words, command, paths, folder):
        self.words, self.command = words, command
        self.name = _name(words[0])
        args = words[1:]
        split = next((i for i, w in enumerate(args) if w.text == "--"), len(args))
        self.flags = [w.text for w in args[:split] if w.text.startswith("-") and w.text != "-"]
        self.plain = [w for w in args[:split] if not w.text.startswith("-") or w.text == "-"] + args[split + 1:]
        self.args = [w.text for w in args]
        self.kinds = [
            "unknown" if w.dynamic and paths.kind(w.text, folder, w.glob) not in ("secret", "critical")
            else paths.kind(w.text, folder, w.glob) for w in self.plain
        ]

    def has_flag(self, wanted):
        for flag in self.flags:
            if flag.startswith("--"):
                given = flag.split("=")[0]
                # Many tools accept a shortened long flag, so --recurs counts as --recursive.
                if any(w == given or (len(given) > 3 and w.startswith(given)) for w in wanted):
                    return True
            elif flag in wanted or any(f"-{letter}" in wanted for letter in flag[1:]):
                return True
        return False

    def only_has(self, allowed):
        for flag in self.flags:
            known = flag.split("=")[0] in allowed or re.fullmatch(r"-\d+", flag) or (
                not flag.startswith("--")
                and all(letter.isdigit() or f"-{letter}" in allowed for letter in flag[1:]))
            if not known:
                return False
        return True

    def can_be_allowed(self, rule):
        """Extra conditions for allow rules: a known program and no hidden values."""
        program = self.words[0].text
        if "/" in program and not program.startswith(SYSTEM_FOLDERS):
            return False  # ./ls is not ls
        return not any(w.variable or (w.output and not rule.output_ok) for w in self.words)

    def match(self, rule):
        if self.name not in rule.command:
            return False
        if rule.action == "allow" and not self.can_be_allowed(rule):
            return False
        joined = " ".join(self.args) + " "
        checks = [
            not rule.subcommand or any(joined.startswith(s + " ") for s in rule.subcommand),
            not rule.any_flag or self.has_flag(rule.any_flag),
            not self.has_flag(rule.without_flag),
            rule.only_flags is None or self.only_has(rule.only_flags),
            rule.any_arg is None or any(re.fullmatch(rule.any_arg, a) for a in self.args),
            rule.every_arg is None or all(re.fullmatch(rule.every_arg, a) for a in self.args),
            not rule.any_target or any(k in rule.any_target for k in self.kinds),
            not rule.all_targets or all(k in rule.all_targets for k in self.kinds),
            not rule.program_from_pipe or (self.command.piped and self.args in ([], ["-"])),
        ]
        return all(checks)
