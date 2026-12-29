"""Decide what kind of place a path points to.

Paths are compared as text. The file system is never read, so results do not
depend on the machine, but a symbolic link can point somewhere else (see README).
"""
import fnmatch
import posixpath
import re

UNKNOWN_FOLDER = "/<unknown>"


def _to_regex(pattern):
    """Turn a glob into a regex. `**` crosses folders and `*` does not."""
    out = ""
    i = 0
    while i < len(pattern):
        if pattern.startswith("**/", i):
            out, i = out + "(?:.*/)?", i + 3
        elif pattern.startswith("**", i):
            out, i = out + ".*", i + 2
        elif pattern[i] == "*":
            out, i = out + "[^/]*", i + 1
        else:
            out, i = out + re.escape(pattern[i]), i + 1
    # macOS file systems usually ignore case, so .ENV opens .env there.
    return re.compile(out, re.IGNORECASE)


class Paths:
    def __init__(self, settings, project, home):
        self.project = posixpath.normpath(project)
        self.home = posixpath.normpath(home)
        self.patterns = {kind: [_to_regex(self._absolute(p)) for p in globs] for kind, globs in settings.items()}
        # Hidden names inside secret patterns, used to test globs such as `.e*`.
        self.hidden_secrets = {
            part for glob in settings["secret"] for part in glob.split("/")
            if part.startswith(".") and "*" not in part
        }

    def _absolute(self, pattern):
        if pattern.startswith("~/"):
            return self.home + pattern[1:]
        if pattern.startswith(("/", "**")):
            return pattern
        return f"{self.project}/{pattern}"

    def resolve(self, text, cwd):
        """Make a path absolute. `cwd` is None when the current folder is not known."""
        if text == "~" or text.startswith("~/"):
            text = self.home + text[1:]
        path = posixpath.normpath(posixpath.join(cwd or UNKNOWN_FOLDER, text))
        return "/" + path.lstrip("/")

    def _is(self, kind, path):
        return any(p.fullmatch(path) for p in self.patterns[kind])

    def is_secret(self, text, cwd, glob=False):
        path = self.resolve(text, cwd)
        if self._is("secret", path) and not self._is("secret_exceptions", path):
            return True
        return glob and any(
            part.startswith(".") and fnmatch.fnmatchcase(name, part)
            for part in path.split("/") if re.search(r"[*?\[]", part)
            for name in self.hidden_secrets
        )

    def kind(self, text, cwd, glob=False):
        if self.is_secret(text, cwd, glob):
            return "secret"
        path = self.resolve(text, cwd)
        if self._is("protected", path):
            return "protected"
        if self._is("scratch", path):
            return "scratch"
        if path.startswith(UNKNOWN_FOLDER):
            return "unknown"
        if glob:
            path = re.sub(r"(/\*+)+$", "", path) or "/"  # `x/*` means everything in x
        if path in ("/", self.home) or (self.project + "/").startswith(path + "/"):
            return "critical"
        if not path.startswith(self.project + "/"):
            return "outside"
        return "disposable" if self._is("disposable", path) else "project"
