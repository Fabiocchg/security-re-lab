"""Quarantine Airlock. Offline static checks and an inert Docker template.

Run python3 -IBS quarantine_runner.py [--dry-run] TARGET from a trusted checkout.
Use a stable local POSIX tree without concurrent writers. No target, image or
container is started. PASS describes scanner findings only.
"""

import argparse
import importlib.util
import json
import os
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[1]
DUAL = ROOT / "dual-gate-runner" / "dual_gate.py"
VERDICTS = {0: "PASS", 2: "REVIEW", 3: "BLOCK", 4: "ERROR"}
DOCKER_SPEC = {
    "argv": [
        "docker", "run", "--rm", "--init", "--pull=never", "--network=none", "--read-only",
        "--user=1000", "--cap-drop=ALL", "--security-opt=no-new-privileges",
        "--pids-limit=512", "--memory=4g", "--cpus=2", "--workdir=/tmp",
        "--tmpfs=/tmp:size=1g", "--env=HOME=/tmp", "--mount",
        "type=bind,source={target},target=/quarantine/input,readonly", "{image}",
    ],
    "env": {},
}


# Load only the sibling composer, even when Python runs in isolated mode.
try:
    if DUAL.resolve(strict=True) != DUAL or not DUAL.is_file():
        raise ImportError
    spec = importlib.util.spec_from_file_location("dual_gate", DUAL)
    dual_gate = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(dual_gate)
    tree_sha256 = dual_gate.tree_sha256
except (ImportError, OSError, RuntimeError, SyntaxError):
    dual_gate = None


def receipt(exit_code, *, tree_sha256=None, gates=None, reason=None):
    result = {
        "schema": "quarantine-receipt/v1", "dry_run": True, "executed": False,
        "docker_spec": DOCKER_SPEC, "tree_sha256": tree_sha256, "gates": gates or {},
        "tree_hash_excludes": dual_gate.TREE_HASH_EXCLUDES if dual_gate else [],
        "verdict": VERDICTS[exit_code], "exit_code": exit_code,
    }
    if reason:
        result["reason"] = reason
    return result


def quarantine(target):
    if not target:
        return receipt(4, reason="INVALID_TARGET")
    if dual_gate is None:
        return receipt(4, reason="GATE_FAILURE")
    # Docker parses the bind specification as CSV, even in a single argv item.
    path = Path(target).absolute()
    if any(char in str(path) for char in ",\"'\r\n"):
        return receipt(3, reason="UNSAFE_TARGET")
    return receipt(**dual_gate.evaluate(path, allow_file=True))


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise ValueError


def main(argv=None):
    parser = Parser(description=__doc__, allow_abbrev=False, epilog=(
        "Exit codes are 0 PASS, 2 REVIEW, 3 BLOCK and 4 ERROR. Missing Rust and "
        "empty scans are errors. Limits are 512 entries, "
        "8 directory levels and 64 MiB total."))
    parser.add_argument("--dry-run", action="store_true", help="emit an inert spec (default and only mode)")
    parser.add_argument("target", help="one stable file or directory with no links")
    try:
        args = parser.parse_args(argv)
    except ValueError:
        result = receipt(4, reason="USAGE")
    else:
        try:
            result = quarantine(args.target)
        except (Exception, KeyboardInterrupt):
            result = receipt(4, reason="INTERNAL_ERROR")
    try:
        print(json.dumps(result, sort_keys=True), flush=True)
    except OSError:
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return 4
    return result["exit_code"]


if __name__ == "__main__":
    sys.exit(main())
