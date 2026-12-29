"""Read a shell command line without running it.

This turns text such as `cd x && r''m -rf "$D"` into a list of simple commands
with quotes removed, so rules see the words the shell would see. It covers the
common parts of sh and bash. Anything it does not understand raises ShellError,
and the caller treats that as "ask a person".
"""
import re
from dataclasses import dataclass, field

MAX_DEPTH = 20
SPACE = " \t"
WORD_END = " \t\n|&;()<>"
REDIRECT = re.compile(r"\d*(&>>|&>|>>|>\||>&|<<<|<<-|<<|<&|<>|>|<)")
ASSIGNMENT = re.compile(r"([A-Za-z_]\w*)\+?=")
VARIABLE = re.compile(r"[A-Za-z_]\w*|[0-9@*?#$!-]")

# These words introduce another command, so they are removed and the rest is kept.
LEADING_KEYWORDS = {"if", "then", "elif", "else", "while", "until", "do", "!", "{", "}", "done", "fi"}
UNSUPPORTED_KEYWORDS = {"case", "function", "[[", "coproc", "select"}
# Parameters that hold a number, never user data.
NUMERIC_PARAMETERS = {"?", "#", "$", "!"}


class ShellError(ValueError):
    """The command uses syntax this reader does not support."""


@dataclass
class Word:
    text: str
    variable: bool = False  # contains a value we cannot know, such as $FILE
    output: bool = False    # contains the output of another command, such as $(date)
    glob: bool = False      # contains an unquoted *, ? or [

    @property
    def dynamic(self):
        return self.variable or self.output


@dataclass
class Command:
    words: list = field(default_factory=list)
    env: list = field(default_factory=list)        # names set by NAME=value before the command
    redirects: list = field(default_factory=list)  # (">" or "<", Word)
    piped: bool = False                            # reads another command's output
    stdin: str | None = None                       # heredoc or here-string text


def parse(text, depth=0):
    """Return every simple command in `text`, including those inside $( ) and ` `."""
    reader = _Reader(text, depth)
    reader.read_list(close=None)
    return reader.commands


class _Reader:
    def __init__(self, text, depth):
        if depth > MAX_DEPTH:
            raise ShellError("commands are nested too deeply")
        self.text, self.pos, self.depth = text, 0, depth
        self.commands = []
        self.heredocs = []  # (command, delimiter, quoted, strip_tabs) waiting for a newline

    def peek(self, length=1):
        return self.text[self.pos:self.pos + length]

    # --- lists of commands -------------------------------------------------

    def read_list(self, close, piped=False):
        self.depth += 1
        if self.depth > MAX_DEPTH:
            raise ShellError("commands are nested too deeply")
        current = Command(piped=piped)
        while True:
            char = self.peek()
            if char == "":
                if close or self.heredocs:
                    raise ShellError("the command is incomplete")
                self.finish(current)
                break
            if char in SPACE:
                self.pos += 1
            elif self.peek(2) == "\\\n":
                self.pos += 2
            elif char == "\n":
                self.pos += 1
                self.finish(current)
                self.read_heredocs()
                current = Command()
            elif char == "#":
                end = self.text.find("\n", self.pos)
                self.pos = len(self.text) if end < 0 else end
            elif char == ")":
                if not close:
                    raise ShellError("unexpected )")
                self.pos += 1
                self.finish(current)
                break
            elif char == "(":
                if current.words or current.env or self.peek(2) == "((":
                    raise ShellError("functions, arrays and arithmetic commands are not supported")
                self.pos += 1
                self.read_list(close=")", piped=current.piped)
            elif self.peek(2) not in ("<(", ">(") and REDIRECT.match(self.text, self.pos):
                self.read_redirect(current)
            elif char in ";&|":
                operator = self.peek(2) if self.peek(2) in ("&&", "||", "|&", ";;") else char
                if operator == ";;":
                    raise ShellError("case statements are not supported")
                self.pos += len(operator)
                self.finish(current)
                current = Command(piped=operator in ("|", "|&"))
            else:
                self.add_word(current, self.read_word())
        self.depth -= 1

    def add_word(self, command, word):
        if not command.words:
            if word.text in UNSUPPORTED_KEYWORDS:
                raise ShellError(f"{word.text} is not supported")
            if word.text in LEADING_KEYWORDS:
                return
            assignment = ASSIGNMENT.match(word.text)
            if assignment:
                command.env.append(assignment[1])
                return
        command.words.append(word)

    def finish(self, command):
        if command.words and command.words[0].text == "for":
            # `for x in a b` runs nothing itself. The body follows as its own command.
            command.words = []
        if command.words or command.env or command.redirects:
            self.commands.append(command)

    # --- redirects ---------------------------------------------------------

    def read_redirect(self, command):
        match = REDIRECT.match(self.text, self.pos)
        operator = match[1]
        self.pos = match.end()
        while self.peek() and self.peek() in SPACE:
            self.pos += 1
        start = self.pos
        word = self.read_word()
        if not self.text[start:self.pos]:
            raise ShellError("a redirect has no target")
        if operator in ("<<", "<<-"):
            quoted = any(c in self.text[start:self.pos] for c in "'\"\\")
            self.heredocs.append((command, word.text, quoted, operator == "<<-"))
        elif operator == "<<<":
            command.stdin = word.text
        elif operator in (">&", "<&") and re.fullmatch(r"\d+|-", word.text):
            pass  # 2>&1 joins two streams and touches no file
        else:
            command.redirects.append((">" if ">" in operator else "<", word))

    def read_heredocs(self):
        waiting, self.heredocs = self.heredocs, []
        for command, delimiter, quoted, strip_tabs in waiting:
            lines = []
            while True:
                if self.pos >= len(self.text):
                    raise ShellError("a heredoc is not closed")
                line, _, _ = self.text[self.pos:].partition("\n")
                self.pos += len(line) + 1
                if strip_tabs:
                    line = line.lstrip("\t")
                if line == delimiter:
                    break
                lines.append(line)
            command.stdin = "\n".join(lines)
            if not quoted:
                # The shell expands $( ) and ` ` in this body before the command runs.
                body = _Reader(command.stdin, self.depth + 1)
                body.read_double_quoted(Word(""), end=None)
                self.commands.extend(body.commands)

    # --- words -------------------------------------------------------------

    def read_word(self):
        word = Word("")
        while (char := self.peek()) != "":
            if self.peek(2) in ("<(", ">("):
                self.pos += 2
                self.read_list(close=")")
                word.output = True
                word.text += "$_"
            elif char in WORD_END:
                if char == "(" and word.text:
                    raise ShellError("functions and arrays are not supported")
                break
            elif char == "\\":
                if self.peek(2) != "\\\n":
                    word.text += self.text[self.pos + 1:self.pos + 2]
                self.pos += 2
            elif char == "'":
                end = self.text.find("'", self.pos + 1)
                if end < 0:
                    raise ShellError("a quote is not closed")
                word.text += self.text[self.pos + 1:end]
                self.pos = end + 1
            elif char == '"':
                self.pos += 1
                self.read_double_quoted(word, end='"')
            elif char == "$":
                self.read_dollar(word, quoted=False)
            elif char == "`":
                self.read_backticks(word)
            else:
                if char in "*?[":
                    word.glob = True
                if char == "{" and self.text[self.pos + 1:self.pos + 2] not in ("", "}", " ", "\t", "\n"):
                    word.variable = True  # brace expansion can produce several words
                word.text += char
                self.pos += 1
        if word.text == "[":
            word.glob = False  # the test command, as in `[ -f x ]`
        return word

    def read_double_quoted(self, word, end):
        """Read up to `end`, or to the end of the text when `end` is None (heredocs)."""
        while True:
            char = self.peek()
            if char == "":
                if end:
                    raise ShellError("a quote is not closed")
                return
            if char == end:
                self.pos += 1
                return
            if char == "\\":
                following = self.text[self.pos + 1:self.pos + 2]
                if following in ("$", "`", '"', "\\"):
                    word.text += following
                elif following != "\n":
                    word.text += char + following
                self.pos += 2
            elif char == "$":
                self.read_dollar(word, quoted=True)
            elif char == "`":
                self.read_backticks(word)
            else:
                word.text += char
                self.pos += 1

    def read_dollar(self, word, quoted):
        """Handle everything that starts with $. Unknown values become `$_` in the text."""
        self.pos += 1
        char = self.peek()
        if self.peek(2) == "((":
            end = self.text.find("))", self.pos)
            inside = self.text[self.pos:end]
            if end < 0 or "$(" in inside or "`" in inside:
                raise ShellError("arithmetic is too complex")
            self.pos = end + 2
            word.variable = True
            word.text += "$_"
        elif char == "(":
            self.pos += 1
            self.read_list(close=")")
            word.output = True
            word.text += "$_"
        elif char == "{":
            end = self.text.find("}", self.pos)
            name = self.text[self.pos + 1:end]
            if end < 0 or "$" in name or "`" in name:
                raise ShellError("variable expansion is too complex")
            self.pos = end + 1
            self.add_variable(word, name)
        elif char == "'" and not quoted:
            # $'\x72' can spell any character. Skip it and mark the word unknown.
            match = re.compile(r"'(?:[^'\\]|\\.)*'", re.S).match(self.text, self.pos)
            if not match:
                raise ShellError("a quote is not closed")
            self.pos = match.end()
            word.variable = True
            word.text += "$_"
        elif match := VARIABLE.match(self.text, self.pos):
            self.pos = match.end()
            self.add_variable(word, match[0])
        else:
            word.text += "$"

    def add_variable(self, word, name):
        if name == "HOME":
            word.text += "~"
        elif name == "PWD":
            word.text += "."
        elif name in NUMERIC_PARAMETERS:
            word.text += "0"
        else:
            word.variable = True
            word.text += "$_"

    def read_backticks(self, word):
        match = re.compile(r"`((?:[^`\\]|\\.)*)`", re.S).match(self.text, self.pos)
        if not match:
            raise ShellError("a backtick is not closed")
        self.pos = match.end()
        self.commands.extend(parse(re.sub(r"\\([`$\\])", r"\1", match[1]), self.depth + 1))
        word.output = True
        word.text += "$_"
