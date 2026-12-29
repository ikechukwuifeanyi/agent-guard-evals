"""Load policy.toml and reject anything misspelt.

A typo in a security rule should stop the guard, not quietly switch the rule off.
"""
import re
import tomllib
from dataclasses import dataclass, field

TARGET_KINDS = {"project", "disposable", "scratch", "protected", "secret", "critical", "outside", "unknown"}
SECTIONS = {
    "paths": {"secret", "secret_exceptions", "protected", "disposable", "scratch"},
    "environment": {"risky"},
    "web": {"allow_hosts", "deny_hosts"},
    "text": {"commands", "pattern_first", "flags"},
}


class PolicyError(ValueError):
    pass


@dataclass
class Rule:
    action: str
    name: str
    reason: str
    command: list
    subcommand: list = field(default_factory=list)     # first words after the command
    any_flag: list = field(default_factory=list)       # at least one of these flags is present
    without_flag: list = field(default_factory=list)   # none of these flags is present
    only_flags: list | None = None                     # no flag outside this list is present
    any_arg: str | None = None                         # regex that one argument matches in full
    every_arg: str | None = None                       # regex that all arguments match in full
    any_target: list = field(default_factory=list)     # at least one path is of this kind
    all_targets: list = field(default_factory=list)    # every path is of this kind
    program_from_pipe: bool = False                    # reads its program from a pipe
    output_ok: bool = False                            # allow $(...) in arguments


@dataclass
class Policy:
    rules: list
    paths: dict
    environment: dict
    web: dict
    text: dict


def parse_policy(source):
    try:
        data = tomllib.loads(source)
    except tomllib.TOMLDecodeError as error:
        raise PolicyError(f"policy is not valid TOML: {error}") from error

    unknown = set(data) - set(SECTIONS) - {"allow", "ask", "deny"}
    if unknown:
        raise PolicyError(f"unknown section: {sorted(unknown)}")

    rules = [_rule(action, entry) for action in ("deny", "ask", "allow") for entry in data.get(action, [])]
    sections = {}
    for name, keys in SECTIONS.items():
        section = data.get(name, {})
        if set(section) - keys:
            raise PolicyError(f"unknown key in [{name}]: {sorted(set(section) - keys)}")
        sections[name] = {key: section.get(key, {} if key == "flags" else []) for key in keys}
    return Policy(rules, **sections)


def load_policy(path):
    with open(path, encoding="utf-8") as file:
        return parse_policy(file.read())


def _rule(action, entry):
    try:
        rule = Rule(action=action, **entry)
    except TypeError as error:
        raise PolicyError(f"bad {action} rule {entry.get('name', '?')!r}: {error}") from error
    if not isinstance(rule.command, list) or not rule.command:
        raise PolicyError(f"rule {rule.name!r}: command must be a non-empty list")
    if set(rule.any_target + rule.all_targets) - TARGET_KINDS:
        raise PolicyError(f"rule {rule.name!r}: unknown target kind")
    for pattern in (rule.any_arg, rule.every_arg):
        if pattern is not None:
            try:
                re.compile(pattern)
            except re.error as error:
                raise PolicyError(f"rule {rule.name!r}: bad pattern: {error}") from error
    return rule
