#!/usr/bin/env python3
"""Passive SKILL.md linter. Only the supplied document is read."""

import json
import os
import re
import stat
import sys


HELP = """Usage: skill-forge [--json] SKILL.md|-
Read one regular SKILL.md in a trusted directory or use - for stdin.
UTF-8, at most 256 KiB. No commands or referenced paths are followed.

---
name: check-index
description: Check the sample index.
---
## Write scope
- `out/index.json`
## Verification
Run the offline checks and stop on failure.

Use only name (lowercase slug, 1-64) and description (one line, 1-1024).
Declare None or 1-16 distinct relative files with extensions, 240 bytes each.
Use ASCII letters, digits, underscores, dots and hyphens. No hidden paths.
Start a verification line with Run, Check, Verify, Test, Assert, Confirm,
Compare, Validate or Ensure and say what to check. Avoid secrets and home paths.
JSON exits with 0 for PASS, 1 for FAIL or 2 for ERROR. Issues are fixed codes."""

LIMIT = 256 * 1024
PLACEHOLDERS = {"", "todo", "tbd", "none", "n/a", "null", "true", "false", "skip", "nothing", "later"}
ACTIONS = {"run", "check", "verify", "test", "assert", "confirm", "compare", "validate", "ensure"}
ASCII_LOWER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")


def frontmatter(lines):
    # ponytail: accept the forge's two scalar fields. Use a YAML parser for richer profiles.
    if not lines or lines[0] != "---":
        return False, lines
    try:
        end = lines.index("---", 1)
    except ValueError:
        return False, lines
    body = lines[end + 1:]
    fields = {}
    for line in lines[1:end]:
        key, sep, value = line.partition(": ")
        value = value.strip()
        if not sep or key not in ("name", "description") or key in fields or not value:
            return False, body
        if value[0] in "'\"":
            if len(value) < 2 or value[-1] != value[0] or value[0] in value[1:-1]:
                return False, body
            value = value[1:-1]
            if value != value.strip() or "\\" in value:
                return False, body
        elif (value[0] in "#[]{}!&*|>@`%~-?,:" or value.endswith(":")
              or ": " in value or " #" in value):
            return False, body
        fields[key] = value
    name = fields.get("name", "")
    description = fields.get("description", "")
    valid = (len(name) <= 64 and re.fullmatch(r"[a-z][a-z0-9]*(?:-[a-z0-9]+)*", name)
             and name not in PLACEHOLDERS and len(description) <= 1024 and any(map(str.isalpha, description))
             and description.translate(ASCII_LOWER).strip(" .!…") not in PLACEHOLDERS)
    return bool(valid), body


def uncomment(raw, hidden):
    """Keep visible text on both sides of each comment, even across lines."""
    parts = []
    start = 0
    while True:
        marker = "-->" if hidden else "<!--"
        end = raw.find(marker, start)
        if not hidden:
            parts.append(raw[start:] if end < 0 else raw[start:end])
        if end < 0:
            return " ".join(parts), hidden
        start = end + len(marker)
        hidden = not hidden


def sections(lines):
    """Keep distinct sections so a second declaration cannot override a first."""
    writes, gates = [], []
    current = None
    fence = ""
    comment = False
    for raw in lines:
        line = raw.strip()
        if fence:
            if line.startswith(fence) and not line.strip(fence[0]):
                fence = ""
            continue
        if comment or "<!--" in line:
            raw, comment = uncomment(raw, comment)
            line = raw.strip()
        if not line:
            continue
        if raw.startswith(("    ", "\t")):
            if writes and current is writes[-1]:
                current.append(raw)  # Ambiguous nested scope entries must fail closed.
            continue
        if line.startswith(("```", "~~~")):
            fence = line[:len(line) - len(line.lstrip(line[0]))]
            continue
        line = line.translate(ASCII_LOWER)
        if line.startswith(("# ", "## ")):
            current = None
            if line == "## write scope":
                current = []
                writes.append(current)
            elif line in ("## verification", "## verification gate"):
                current = []
                gates.append(current)
        elif current is not None:
            current.append(line)
    return writes, gates


def bounded(entries):
    if entries in (["none"], ["- none"]):
        return True
    if not 1 <= len(entries) <= 16:
        return False
    seen = set()
    for line in entries:
        if not line.startswith("- "):
            return False
        path = line[2:].strip()
        if path.startswith("`") and path.endswith("`"):
            path = path[1:-1]
        parts = path.split("/")
        if (len(path) > 240 or path in seen or "." not in parts[-1]
                or any(not re.fullmatch(r"[a-z0-9_][a-z0-9_.-]*", p) or p.endswith(".")
                       for p in parts)):
            return False
        seen.add(path)
    return True


def check_line(line):
    action, _, target = line.removeprefix("- ").partition(" ")
    target = target.strip(" .!`…")
    return action in ACTIONS and target not in PLACEHOLDERS and any(c.isalnum() for c in target)


def leaks(text):
    # Scan the original content, including examples, comments and malformed headers.
    lower = text.translate(ASCII_LOWER)
    paths = lower.replace("\\", "/")
    home = any(prefix in paths for prefix in (
        "/" + "users/", "/" + "home/", "/root/", "~/", "$home/", "${home}/", "%userprofile%/"))
    sensitive = re.search(
        r"-----begin [a-z0-9 ]*private key-----|\b(?:akia|asia)[a-z0-9]{16}"
        r"|\b(?:gh[pousr]_|github_pat_|sk-|xox[baprs]-)[a-z0-9_.-]{16,}"
        r"|\bbearer[ \t]+[a-z0-9_./+=-]{8,}"
        r"|(?:api[ _-]?key|access[ _-]?key|private[ _-]?key|token|password|passwd|secret)"
        r"""['"]?[ \t]*[:=][ \t]*(?:['"][ \t]*)?[^\s'"]""", lower, re.ASCII)
    return bool(sensitive), home


def lint(text):
    valid, body = frontmatter(text.split("\n"))
    writes, gates = sections(body)
    sensitive, home = leaks(text)
    issues = []
    if not valid:
        issues.append("FRONTMATTER")
    if len(writes) != 1 or not bounded(writes[0]):
        issues.append("WRITE_SCOPE")
    if sensitive:
        issues.append("SECRET")
    if home:
        issues.append("HOME_PATH")
    if len(gates) != 1 or not any(map(check_line, gates[0])):
        issues.append("VERIFICATION")
    return issues


def read_document(source):
    if source == "-":
        return sys.stdin.buffer.read(LIMIT + 1)
    if os.path.basename(source) != "SKILL.md":
        raise ValueError
    info = os.lstat(source)
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError
    with open(source, "rb", opener=lambda p, f: os.open(p, f | os.O_NOFOLLOW | os.O_NONBLOCK)) as doc:
        if not os.path.samestat(info, os.fstat(doc.fileno())):
            raise ValueError
        return doc.read(LIMIT + 1)


def report(status, issues):
    print(json.dumps({"status": status, "issues": issues}, separators=(",", ":")))
    return {"PASS": 0, "FAIL": 1, "ERROR": 2}[status]


def main(args):
    if args in (["--help"], ["-h"]):
        print(HELP)
        return 0
    if args[:1] == ["--json"]:
        args = args[1:]
    if len(args) != 1 or (args[0] != "-" and args[0].startswith("-")):
        return report("ERROR", ["USAGE"])
    try:
        data = read_document(args[0])
    except (OSError, ValueError):
        return report("ERROR", ["INPUT"])
    if len(data) > LIMIT:
        return report("ERROR", ["TOO_LARGE"])
    try:
        text = data.decode("utf-8").replace("\r\n", "\n")
    except UnicodeDecodeError:
        return report("ERROR", ["INVALID_TEXT"])
    if re.search(r"[\x00-\x08\x0b-\x1f\x7f]", text):
        return report("ERROR", ["INVALID_TEXT"])
    issues = lint(text)
    return report("FAIL" if issues else "PASS", issues)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
