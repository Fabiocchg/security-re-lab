"""Offline contract tests. Only the inert text fixture reaches real scanners."""

from contextlib import redirect_stderr, redirect_stdout
import hashlib
from io import StringIO
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


HERE = Path(__file__).resolve().parent
FOLDER = HERE / "fixtures" / "inert skill"
CODES = {"PASS": 0, "REVIEW": 2, "BLOCK": 3, "ERROR": 4}
sys.path.insert(0, str(HERE))
import dual_gate
sys.path.pop(0)


def result(verdict, *, rust=False, **changes):
    """Mirror the Python full report and Rust summary without scanning samples."""
    data = {"verdict": verdict, "exit_code": CODES[verdict]}
    if rust:
        data["status"] = verdict
        if verdict != "PASS":
            data["FIRST_FAIL"] = "SYNTHETIC"
    if verdict == "ERROR":
        if not rust:
            data["error"] = "private diagnostic"
    else:
        data.update(files_scanned=1, finding_count=int(verdict != "PASS"))
        if not rust:
            item = {"path": "note", "bytes": 1, "entropy": 0.0,
                    "header": {"format": "unknown", "state": "unrecognized"}}
            finding = {"path": "note", "severity": verdict, "rule": "synthetic",
                       "detail": "private diagnostic"}
            data.update(target="SNAPSHOT", items=[item],
                        findings=[] if verdict == "PASS" else [finding])
    data.update(changes)
    return subprocess.CompletedProcess([], CODES[verdict], json.dumps(data).encode())


class DualGateTests(unittest.TestCase):
    def test_real_scanners_produce_repeatable_path_free_json(self):
        command = [sys.executable, "-IBS", str(HERE / "dual_gate.py"), str(FOLDER)]
        runs = [subprocess.run(command, env={"TMPDIR": str(HERE)}, capture_output=True, timeout=40)
                for _ in range(2)]
        for run in runs:
            self.assertEqual(run.returncode, 0)
            self.assertEqual(run.stderr, b"")
            self.assertEqual(len(run.stdout.splitlines()), 1)
            self.assertNotIn(os.fsencode(HERE), run.stdout)
            data = json.loads(run.stdout)
            self.assertEqual(data.pop("python_sha256"), hashlib.sha256(dual_gate.PYTHON.read_bytes()).hexdigest())
            self.assertRegex(data.pop("rust_sha256"), r"^[a-f0-9]{64}$")
            self.assertRegex(data.pop("tree_sha256"), r"^[a-f0-9]{64}$")
            self.assertEqual(data.pop("tree_hash_excludes"), ["extended_attributes", "resource_forks"])
            self.assertEqual(data, {
                "python_verdict": "PASS", "rust_verdict": "PASS",
                "merged_verdict": "PASS", "exit_code": 0, "parity_disagreements": [],
            })
        self.assertEqual(runs[0].stdout, runs[1].stdout)

    def invoke(self, responses, *args):
        pair = iter(responses)

        def respond(target, rust, *unused):
            process = next(pair)
            if isinstance(process, Exception):
                raise process
            # Only the correct target in a full report should follow the snapshot.
            if not rust:
                token = "sha256:" + hashlib.sha256(os.fsencode(target)).hexdigest()
                process.stdout = process.stdout.replace(b'"SNAPSHOT"', json.dumps(token).encode())
            return process

        out, err = StringIO(), StringIO()
        with patch.object(dual_gate, "launch", side_effect=respond), \
                redirect_stdout(out), redirect_stderr(err):
            code = dual_gate.main(list(args))
        self.assertEqual(err.getvalue(), "")
        self.assertEqual(len(out.getvalue().splitlines()), 1)
        self.assertNotIn("private", out.getvalue())
        self.assertNotIn(str(FOLDER), out.getvalue())
        report = json.loads(out.getvalue())
        self.assertEqual(report["exit_code"], code)
        return report

    def assert_joint_block(self, content):
        with tempfile.TemporaryDirectory(dir=HERE) as tmp:
            (Path(tmp) / "note").write_text(content)
            proc = subprocess.run([sys.executable, "-IBS", str(HERE / "dual_gate.py"), "--parity-check", tmp],
                                  capture_output=True, timeout=40, text=True)
            self.assertFalse(any(s in proc.stdout + proc.stderr for s in ("withheld", tmp)))
            self.assertEqual(proc.returncode, 3)
            report = json.loads(proc.stdout)
            self.assertEqual((report["python_verdict"], report["rust_verdict"]), ("BLOCK", "BLOCK"))
            self.assertEqual(report["parity_disagreements"], [])
            self.assertFalse(report["parity_violation"])

    def test_negative_f1_p2_both_gates_block_a_literal(self):
        self.assert_joint_block("password: " + "withheld")

    def test_negative_f1_p3_both_gates_block_an_escape(self):
        self.assert_joint_block("open('../../../withheld')")

    def test_all_ordered_pairs_and_symmetric_parity_flag(self):
        # Columns are Rust PASS, REVIEW, BLOCK, ERROR, in that order.
        rows = {
            "PASS":   ("PASS", "REVIEW", "BLOCK", "ERROR"),
            "REVIEW": ("REVIEW", "REVIEW", "BLOCK", "ERROR"),
            "BLOCK":  ("BLOCK", "BLOCK", "BLOCK", "ERROR"),
            "ERROR":  ("ERROR", "ERROR", "ERROR", "ERROR"),
        }
        for python, row in rows.items():
            for rust, expected in zip(CODES, row, strict=True):
                with self.subTest(python=python, rust=rust):
                    pair = [result(python), result(rust, rust=True)]
                    report = self.invoke(pair, "--parity-check", str(FOLDER))
                    self.assertEqual({k: v for k, v in report.items()
                                      if not k.endswith("_sha256") and k != "tree_hash_excludes"}, {
                        "python_verdict": python, "rust_verdict": rust,
                        "merged_verdict": expected, "exit_code": CODES[expected],
                        "parity_disagreements": [] if python == rust else
                            [f"PYTHON_{python}_RUST_{rust}"],
                        "parity_violation": (python, rust) in (("BLOCK", "PASS"), ("PASS", "BLOCK")),
                    })

    def test_negative_zero_file_success_is_rejected_for_either_gate(self):
        for rust in (True, False):
            pair = [result("PASS"), result("PASS", rust=True)]
            pair[int(rust)] = result("PASS", rust=rust, files_scanned=0, **({} if rust else {"items": []}))
            with self.subTest(rust=rust):
                report = self.invoke(pair, str(FOLDER))
                self.assertEqual(report["rust_verdict" if rust else "python_verdict"], "ERROR")
                self.assertEqual(report["exit_code"], 4)

    def test_negative_finance_names_stop_before_scanning(self):
        with tempfile.TemporaryDirectory(dir=HERE) as tmp:
            root = Path(tmp)
            (root / "note").touch()
            (root / "FiN-withheld").symlink_to("missing")
            for path in (root, root / "fin-withheld" / "child"):
                report = self.invoke([], str(path))
                self.assertEqual(report["exit_code"], 4)
                self.assertEqual(report.get("reason"), "finance scope: skipped, not checked")
                self.assertNotIn("withheld", json.dumps(report))

    def test_negative_source_swap_does_not_change_either_scanners_input(self):
        with tempfile.TemporaryDirectory(dir=HERE) as tmp:
            source = Path(tmp) / "note"
            source.write_bytes(b"original")
            source.chmod(0o700)
            seen = []
            launch = dual_gate.launch

            def observe(target, rust, *args):
                source.write_bytes(b"different")
                try:
                    copy = Path(target) / "note"
                    seen.append(copy)
                    self.assertFalse(copy.samefile(source))
                    self.assertEqual(copy.read_bytes(), b"original")
                    self.assertTrue(copy.stat().st_mode & 0o111)
                    self.assertEqual(copy.parent.parent.stat().st_mode & 0o077, 0)
                    return launch(target, rust, *args)
                finally:
                    source.write_bytes(b"original")

            with patch.object(dual_gate, "launch", side_effect=observe), redirect_stdout(StringIO()) as out:
                code = dual_gate.main([tmp])
            self.assertEqual(code, 0)
            self.assertEqual(len(seen), 2)
            self.assertEqual(seen[0], seen[1])
            self.assertFalse(seen[0].exists())
            self.assertEqual(json.loads(out.getvalue())["tree_sha256"], dual_gate.tree_sha256(Path(tmp)))

    def test_default_mode_cannot_weaken_a_block(self):
        pair = [result("BLOCK"), result("PASS", rust=True)]
        report = self.invoke(pair, str(FOLDER))
        self.assertEqual(report["merged_verdict"], "BLOCK")
        self.assertEqual(report["exit_code"], 3)
        self.assertEqual(report["parity_disagreements"], ["PYTHON_BLOCK_RUST_PASS"])
        self.assertNotIn("parity_violation", report)

    def test_missing_crashed_or_malformed_gate_never_passes(self):
        raw = result("PASS").stdout
        faults = [
            FileNotFoundError("private"), PermissionError("private"),
            subprocess.TimeoutExpired("private", 15),
            subprocess.CompletedProcess([], -9, raw),
            subprocess.CompletedProcess([], 0, b"private"),
            subprocess.CompletedProcess([], 0, b"\xff"),
            subprocess.CompletedProcess([], 0, b"[]"),
            subprocess.CompletedProcess([], 0, b'{"verdict":"PASS","exit_code":0}'),
            subprocess.CompletedProcess([], 0, b'{"verdict":"BLOCK",' + raw[1:]),
            subprocess.CompletedProcess([], 0, raw.replace(b'"PASS"', b'"UNKNOWN"')),
            subprocess.CompletedProcess([], 0, raw.replace(b'0.0', b'NaN')),
            result("PASS", exit_code=False), result("PASS", exit_code=3),
            result("PASS", finding_count=1), result("PASS", target="different"),
            result("PASS", items=[]), result("PASS", files_scanned=-1),
            result("PASS", items=[{"path": "note", "bytes": 1, "entropy": 0, "header": {}}]),
            result("BLOCK", findings=[]),
        ]
        for index, bad in enumerate(faults):
            with self.subTest(fault=index):
                report = self.invoke([bad, result("PASS", rust=True)], str(FOLDER))
                self.assertEqual(report["python_verdict"], "ERROR")
                self.assertEqual(report["rust_verdict"], "PASS")
                self.assertEqual(report["merged_verdict"], "ERROR")
                self.assertEqual(report["exit_code"], 4)

    def test_rust_failure_outranks_block_and_is_not_a_parity_violation(self):
        for bad in (FileNotFoundError(), result("PASS", rust=True, status="BLOCK"),
                    result("PASS", rust=True, finding_count=1),
                    result("BLOCK", rust=True, FIRST_FAIL=""),
                    result("PASS", rust=True, exit_code=2)):
            with self.subTest(bad=bad):
                report = self.invoke([result("BLOCK"), bad], "--parity-check", str(FOLDER))
                self.assertEqual(report["python_verdict"], "BLOCK")
                self.assertEqual(report["rust_verdict"], "ERROR")
                self.assertEqual(report["merged_verdict"], "ERROR")
                self.assertEqual(report["exit_code"], 4)
                self.assertFalse(report["parity_violation"])

    def test_scanner_cannot_be_inside_the_target(self):
        for gate in ("PYTHON", "RUST"):
            with self.subTest(gate=gate), patch.object(dual_gate, gate, FOLDER / "SKILL.md"):
                report = self.invoke([result("PASS"), result("PASS", rust=True)], str(FOLDER))
                self.assertEqual(report["merged_verdict"], "ERROR")
                self.assertEqual(report["exit_code"], 4)

    def test_negative_scanner_directory_alias_is_rejected_by_identity(self):
        original = Path.lstat

        def alias(path):
            # Model a second mount spelling on systems without filesystem aliases.
            return original(dual_gate.GATES if path == FOLDER else path)

        with patch.object(Path, "lstat", alias):
            report = self.invoke([], str(FOLDER))
        self.assertEqual(report.get("reason"), "UNSAFE_TARGET")
        self.assertIsNone(report["tree_sha256"])

    def test_negative_missing_and_competing_builds_identify_the_selected_bytes(self):
        with tempfile.TemporaryDirectory(dir=HERE) as tmp:
            debug, release = Path(tmp) / "development", Path(tmp) / "optimized"
            with patch.object(dual_gate, "RUST", debug), patch.object(dual_gate, "RELEASE", release):
                missing = self.invoke([result("PASS")], str(FOLDER))
                self.assertEqual((missing["exit_code"], missing["rust_verdict"], missing["rust_sha256"]),
                                 (4, "ERROR", None))
                for path, data in ((release, b"old"), (debug, b"current")):
                    path.write_bytes(data)
                    report = self.invoke([result("PASS"), result("PASS", rust=True)], str(FOLDER))
                    self.assertEqual(report["exit_code"], 0)
                    self.assertEqual(report["rust_sha256"], hashlib.sha256(data).hexdigest())

    def test_negative_changed_gate_is_not_attested(self):
        with tempfile.TemporaryDirectory(dir=HERE) as tmp:
            gate = Path(tmp) / "synthetic"
            gate.write_bytes(b"first")

            def replace(target, rust, path):
                path.write_bytes(b"second")
                return result("PASS", rust=True)

            with patch.object(dual_gate, "launch", side_effect=replace):
                row = dual_gate.scan(str(FOLDER), gate, rust=True)
            self.assertEqual((row["exit_code"], row["reason"], row["sha256"]), (4, "GATE_CHANGED", None))

    def test_invalid_requests_are_private_errors_without_starting_a_scan(self):
        for args in ([], [""], [str(FOLDER / "SKILL.md")], [str(FOLDER / "missing")],
                     ["--private", str(FOLDER)], ["--parity", str(FOLDER)],
                     ["--parity-check", "--parity-check", str(FOLDER)]):
            with self.subTest(args=args):
                report = self.invoke([], *args)
                self.assertEqual(report["merged_verdict"], "ERROR")
                self.assertEqual(report["exit_code"], 4)


if __name__ == "__main__":
    unittest.main()
