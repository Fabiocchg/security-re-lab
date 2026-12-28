"""Run both trusted offline gates on a private copy of a direct local folder.

Use python3 -IBS dual_gate.py [--parity-check] FOLDER. Only a joint PASS
returns 0. REVIEW returns 2, BLOCK 3, and any missing or invalid result 4.
"""

import argparse
from contextlib import ExitStack
import hashlib
from itertools import islice
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unicodedata


HERE = Path(__file__).resolve().parent
GATES = HERE.parent / "pre-install-gate"
PYTHON = GATES / "skill_gate.py"
RUST = GATES / "rust-gate" / "target" / "debug" / "rust-gate"
RELEASE = RUST.parents[1] / "release" / "rust-gate"
CODES = {"PASS": 0, "REVIEW": 2, "BLOCK": 3, "ERROR": 4}
MAX_ENTRIES, MAX_DEPTH, MAX_BYTES = 512, 8, 64 * 1024 * 1024
TREE_HASH_EXCLUDES = ["extended_attributes", "resource_forks"]
FINANCE_SKIP = "finance scope: skipped, not checked"


class UnsafeTarget(Exception):
    """The target cannot be inspected as a bounded tree of ordinary files."""


class FinanceSkipped(Exception):
    """Refuse the entire request without opening or naming a restricted path."""


def check_name(name, *, directory=False):
    base = unicodedata.normalize("NFKC", name).casefold()
    if base.startswith("fin-"):
        raise FinanceSkipped
    example = not directory and base in (".env.example", ".env.sample", ".env.template")
    if base in ("..", ".env", ".ssh", ".aws") or (base.startswith(".env.") and not example):
        raise UnsafeTarget


def check_path(path):
    if not path.name:
        raise UnsafeTarget
    for part in path.parts[:-1]:
        check_name(part, directory=True)
    check_name(path.name)


def rust_binary():
    """Keep the original dual gate's debug build first. Only absence allows fallback."""
    for path in (RUST, RELEASE):
        try:
            path.lstat()
        except FileNotFoundError:
            continue
        return path
    return None


def checked_target(path, rust, allow_file):
    check_path(path)
    ancestors = []
    for parent in reversed(path.parents):
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode):
            raise UnsafeTarget
        ancestors.append(info)
    root = path.lstat()
    if not stat.S_ISDIR(root.st_mode) and not (allow_file and stat.S_ISREG(root.st_mode)):
        raise UnsafeTarget
    # Compare identities in both directions. Alternate mount paths and case
    # aliases must not place the sample inside a scanner or vice versa.
    for trusted in (GATES, PYTHON, rust, HERE / "dual_gate.py", HERE.parent / "sec_lab.py",
                    HERE.parent / "quarantine-runner" / "quarantine_runner.py",
                    HERE.parent / "static-triage-v2"):
        if trusted is None:
            continue
        try:
            info = trusted.lstat()
        except FileNotFoundError:
            continue
        if (any(os.path.samestat(info, item) for item in (*ancestors, root))
                or any(os.path.samestat(root, parent.lstat()) for parent in trusted.parents)):
            raise UnsafeTarget
    return root


def tree_entries(target, expected=None):
    """Read once per entry, relative to opened directories. Never follow a link."""
    remaining, entries = MAX_BYTES, MAX_ENTRIES
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK

    def visit(name, parent_fd, relative, depth):
        nonlocal entries, remaining
        check_name(name)
        info = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
        directory = stat.S_ISDIR(info.st_mode)
        if depth == 0 and expected is not None and not os.path.samestat(info, expected):
            raise OSError
        if info.st_mode & (stat.S_ISUID | stat.S_ISGID):
            raise UnsafeTarget
        if directory:
            check_name(name, directory=True)
            if depth > MAX_DEPTH:
                raise UnsafeTarget
        elif not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > remaining:
            raise UnsafeTarget
        fd = os.open(name, flags | (os.O_DIRECTORY if directory else 0), dir_fd=parent_fd)
        try:
            if not os.path.samestat(info, os.fstat(fd)):
                raise OSError
            if directory:
                yield b"D", relative, b""
                with os.scandir(fd) as children:
                    names = sorted(os.fsencode(e.name) for e in islice(children, entries + 1))
                entries -= len(names)
                if entries < 0:
                    raise UnsafeTarget
                for child in names:
                    key = relative + b"/" + child if relative else child
                    yield from visit(os.fsdecode(child), fd, key, depth + 1)
            else:
                with os.fdopen(fd, "rb", closefd=False) as stream:
                    data = stream.read(info.st_size + 1)
                if len(data) != info.st_size:
                    raise OSError
                remaining -= len(data)
                yield b"X" if info.st_mode & 0o111 else b"F", relative or os.fsencode(name), data
            if os.fstat(fd).st_ctime_ns != info.st_ctime_ns:
                raise OSError
        finally:
            os.close(fd)

    path = Path(target).absolute()
    check_path(path)
    with ExitStack() as stack:
        parent_fd = None
        for part in path.parts[:-1]:
            parent_fd = os.open(part, flags | os.O_DIRECTORY, dir_fd=parent_fd)
            stack.callback(os.close, parent_fd)
        yield from visit(path.name, parent_fd, b"", 0)


def tree_sha256(target, expected=None):
    """Quarantine v1 framing binds names, entry types, execute flags and bytes."""
    digest = hashlib.sha256(b"quarantine-tree-v1\0")
    for kind, relative, data in tree_entries(target, expected):
        digest.update(kind + len(relative).to_bytes(4, "big") + relative)
        if kind != b"D":
            digest.update(len(data).to_bytes(8, "big"))
            digest.update(data)
    return digest.hexdigest()


def snapshot(target, root, scratch):
    single = stat.S_ISREG(root.st_mode)
    copy = scratch / (target.name if single else "sample")
    for kind, relative, data in tree_entries(target, root):
        dest = copy if single else copy / os.fsdecode(relative)
        if kind == b"D":
            dest.mkdir(mode=0o700)
        else:
            with dest.open("xb") as stream:
                stream.write(data)
            dest.chmod(0o500 if kind == b"X" else 0o400)
    return copy


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise ValueError("ARGUMENTS")


def unique_object(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("DUPLICATE_KEY")
    return obj


def invalid_number(value):
    raise ValueError("NONFINITE_NUMBER")


def count(value):
    return type(value) is int and value >= 0


def verdict(process, target, rust):
    """Validate each scanner's own JSON contract before trusting its verdict."""
    data = json.loads(process.stdout.decode("utf-8"), object_pairs_hook=unique_object,
                      parse_constant=invalid_number)
    name, code = data["verdict"], data["exit_code"]
    if type(data.get("files_scanned")) is int and data["files_scanned"] == 0:
        return {"verdict": "ERROR", "exit_code": 4, "reason": "NO_FILES_SCANNED"}
    if name == "ERROR" or not count(code) or code != CODES[name] or code != process.returncode:
        raise ValueError("GATE_FAILURE")
    files, findings = data["files_scanned"], data["finding_count"]
    if not count(files) or not count(findings) or (findings == 0) != (name == "PASS"):
        raise ValueError("GATE_FAILURE")

    fields = {"verdict", "exit_code", "files_scanned", "finding_count"}
    if rust:
        fields.add("status")
        if data["status"] != name:
            raise ValueError("GATE_FAILURE")
        if findings:
            fields.add("FIRST_FAIL")
            if not isinstance(data["FIRST_FAIL"], str) or not data["FIRST_FAIL"].isupper():
                raise ValueError("GATE_FAILURE")
    else:
        fields.update(("target", "items", "findings"))
        items, rows = data["items"], data["findings"]
        expected = "sha256:" + hashlib.sha256(os.fsencode(target)).hexdigest()
        if (data["target"] != expected or not isinstance(items, list) or len(items) != files
                or not isinstance(rows, list) or len(rows) != findings):
            raise ValueError("GATE_FAILURE")
        for item in items:
            if (not isinstance(item, dict) or item.keys() != {"path", "bytes", "entropy", "header"}
                    or not isinstance(item["path"], str) or not count(item["bytes"])
                    or type(item["entropy"]) not in (int, float) or not 0 <= item["entropy"] <= 8
                    or not isinstance(item["header"], dict)
                    or not all(isinstance(item["header"][k], str) for k in ("format", "state"))):
                raise ValueError("GATE_FAILURE")
        for row in rows:
            if (not isinstance(row, dict) or row.keys() != {"severity", "path", "rule", "detail"}
                    or not all(isinstance(v, str) for v in row.values())
                    or row["severity"] not in ("REVIEW", "BLOCK")):
                raise ValueError("GATE_FAILURE")
        if max((row["severity"] for row in rows), key=CODES.get, default="PASS") != name:
            raise ValueError("GATE_FAILURE")
    if data.keys() != fields:
        raise ValueError("GATE_FAILURE")
    return {"verdict": name, "exit_code": code, "files_scanned": files, "finding_count": findings}


def gate_sha256(gate):
    if gate.resolve(strict=True) != gate or not gate.is_file():
        raise OSError
    with gate.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def launch(target, rust, gate):
    command = [gate, "--summary-only"] if rust else [sys.executable, "-IBS", gate]
    return subprocess.run(
        [*command, "--json", target], cwd=GATES, env={}, timeout=15, check=False,
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
    )


def scan(target, gate, *, rust):
    error = {"verdict": "ERROR", "exit_code": 4, "sha256": None}
    if gate is None:
        return {**error, "reason": "NOT_BUILT"}
    try:
        digest = gate_sha256(gate)
        process = launch(target, rust, gate)
        if gate_sha256(gate) != digest:
            return {**error, "reason": "GATE_CHANGED"}
        error["sha256"] = digest
        return {**verdict(process, target, rust), "sha256": digest}
    except subprocess.TimeoutExpired:
        return {**error, "reason": "TIMEOUT"}
    except (OSError, subprocess.SubprocessError, ValueError, TypeError, KeyError, RuntimeError):
        return {**error, "reason": "GATE_FAILURE"}


def evaluate(value, *, allow_file=False):
    """Both entry points use exactly this snapshot, gate selection and merge."""
    try:
        if not value:
            raise ValueError
        path = Path(value).absolute()
        rust = rust_binary()
        root = checked_target(path, rust, allow_file)
        temp = Path(tempfile.gettempdir()).resolve()
        if any(os.path.samestat(root, item.stat()) for item in (temp, *temp.parents)):
            raise UnsafeTarget
        with tempfile.TemporaryDirectory(dir=temp) as scratch:
            copy = snapshot(path, root, Path(scratch))
            digest = tree_sha256(copy)
            gates = {"python": scan(str(copy), PYTHON, rust=False),
                     "rust": scan(str(copy), rust, rust=True)}
            try:
                if tree_sha256(copy) != digest or tree_sha256(path, root) != digest:
                    raise OSError
            except (OSError, UnsafeTarget):
                return {"exit_code": 4, "reason": "TARGET_CHANGED_OR_UNREADABLE"}
        return {"gates": gates, "tree_sha256": digest,
                "exit_code": max(gate["exit_code"] for gate in gates.values())}
    except FinanceSkipped:
        return {"exit_code": 4, "reason": FINANCE_SKIP}
    except UnsafeTarget:
        return {"exit_code": 3 if allow_file else 4, "reason": "UNSAFE_TARGET"}
    except (OSError, ValueError, RuntimeError):
        return {"exit_code": 4, "reason": "INPUT_ERROR"}


def main(argv=None):
    parser = Parser(allow_abbrev=False, description=__doc__)
    parser.add_argument("--parity-check", action="count", default=0,
                        help="flag a parity violation when either gate returns BLOCK and the other returns PASS")
    parser.add_argument("folder")
    parity = False
    try:
        args = parser.parse_args(argv)
        parity = args.parity_check == 1
        if args.parity_check > 1:
            raise ValueError("ARGUMENTS")
        result = evaluate(args.folder)
    except (ValueError, KeyboardInterrupt):
        result = {"exit_code": 4, "reason": "ARGUMENTS"}

    gates = result.get("gates", {})
    python = gates.get("python", {}).get("verdict", "ERROR")
    rust = gates.get("rust", {}).get("verdict", "ERROR")
    merged = max(python, rust, key=CODES.get)
    report = {
        "python_verdict": python, "rust_verdict": rust, "merged_verdict": merged,
        "exit_code": result["exit_code"],
        "python_sha256": gates.get("python", {}).get("sha256"),
        "rust_sha256": gates.get("rust", {}).get("sha256"),
        "tree_sha256": result.get("tree_sha256"), "tree_hash_excludes": TREE_HASH_EXCLUDES,
        "parity_disagreements": [] if python == rust else [f"PYTHON_{python}_RUST_{rust}"],
    }
    if "reason" in result:
        report["reason"] = result["reason"]
    if parity:
        report["parity_violation"] = {python, rust} == {"BLOCK", "PASS"}
    try:
        print(json.dumps(report, sort_keys=True, separators=(",", ":")), flush=True)
    except OSError:
        # Prevent a failed flush at interpreter shutdown from replacing exit 4.
        with open(os.devnull, "w") as sink:
            os.dup2(sink.fileno(), sys.stdout.fileno())
        return 4
    return report["exit_code"]


if __name__ == "__main__":
    sys.exit(main())
