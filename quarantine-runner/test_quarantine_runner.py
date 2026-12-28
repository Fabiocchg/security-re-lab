"""Offline tests. Run python3 -IBS -m unittest discover -s quarantine-runner -v."""

import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import quarantine_runner as runner
sys.path.pop(0)
HAS_RUST = runner.dual_gate.rust_binary() is not None


def report(code, **changes):
    data = {"verdict": runner.VERDICTS[code], "status": runner.VERDICTS[code], "exit_code": code,
            "files_scanned": 1, "finding_count": int(code != 0)}
    data.update(changes)
    return subprocess.CompletedProcess([], code, json.dumps(data).encode())


class QuarantineTest(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory(dir=HERE)
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.target = self.root / "sample"
        self.target.mkdir()
        self.file = self.target / "file.py"
        self.file.write_bytes(b"# inert\n")

    def cli(self, expected, *args):
        proc = subprocess.run([sys.executable, "-IBS", str(HERE / "quarantine_runner.py"), *args],
                              stdin=subprocess.DEVNULL, capture_output=True, timeout=40, env={"TMPDIR": str(HERE)})
        self.assertEqual(proc.stderr, b"")
        self.assertEqual(proc.returncode, expected, proc.stdout)
        self.assertNotIn(os.fsencode(self.root), proc.stdout)
        self.assertNotIn(b"withheld", proc.stdout)
        receipt = json.loads(proc.stdout)
        self.assertEqual(receipt["exit_code"], expected)
        self.assertEqual(receipt["verdict"], runner.VERDICTS[expected])
        self.assertEqual(proc.stdout, (json.dumps(receipt, sort_keys=True) + "\n").encode())
        return receipt

    def test_real_file_and_dry_run_default(self):
        target = self.root / "-withheld ; $(echo ignored).py"
        target.write_text("from pathlib import Path\nPath(__file__).with_suffix('.ran').touch()\n")
        result = self.cli(0 if HAS_RUST else 4, target)
        self.assertEqual(result, self.cli(0 if HAS_RUST else 4, "--dry-run", target))
        self.assertFalse(target.with_suffix(".ran").exists())
        self.assertEqual(result["gates"]["python"]["verdict"], "PASS")
        self.assertEqual(result["gates"]["rust"]["verdict"], "PASS" if HAS_RUST else "ERROR")
        self.assertEqual(result["tree_hash_excludes"], ["extended_attributes", "resource_forks"])
        self.assertTrue(result["dry_run"])
        self.assertFalse(result["executed"])
        spec = result["docker_spec"]
        self.assertEqual(spec["env"], {})
        self.assertEqual(spec["argv"], [
            "docker", "run", "--rm", "--init", "--pull=never", "--network=none", "--read-only",
            "--user=1000", "--cap-drop=ALL", "--security-opt=no-new-privileges",
            "--pids-limit=512", "--memory=4g", "--cpus=2", "--workdir=/tmp",
            "--tmpfs=/tmp:size=1g", "--env=HOME=/tmp", "--mount",
            "type=bind,source={target},target=/quarantine/input,readonly", "{image}",
        ])

    def test_real_directory_and_strictest_gate(self):
        self.file.write_bytes(b"\0")
        review = self.cli(2 if HAS_RUST else 4, self.target)
        self.assertEqual(review["gates"]["python"]["verdict"], "PASS")
        self.assertEqual(review["gates"]["rust"]["verdict"], "REVIEW" if HAS_RUST else "ERROR")
        modules = self.target / "node_modules"
        modules.mkdir()
        (modules / "withheld").write_bytes(b"sample")
        block = self.cli(3 if HAS_RUST else 4, self.target)
        self.assertEqual(block["gates"]["python"]["verdict"], "BLOCK")
        self.assertEqual(block["gates"]["rust"]["verdict"], "BLOCK" if HAS_RUST else "ERROR")
        self.assertNotEqual(review["tree_sha256"], block["tree_sha256"])

    def test_bad_arguments_missing_input_and_no_run_switch(self):
        for args in ((), ("",), (self.root / "withheld",), ("--run", self.file),
                     ("--scanner=withheld", self.file), (self.file, self.target)):
            self.assertIsNone(self.cli(4, *args)["tree_sha256"])

    def test_empty_directory_is_not_clearance(self):
        empty = self.root / "empty"
        empty.mkdir()
        for folder in (empty, empty / "child"):
            folder.mkdir(exist_ok=True)
            gates = self.cli(4, empty)["gates"]
            for name in ("python", "rust"):
                # Hardened scanners can emit ERROR directly without a reason.
                self.assertEqual((gates[name]["verdict"], gates[name]["exit_code"]), ("ERROR", 4))

    def test_negative_mount_and_sensitive_ancestors_are_refused(self):
        for name in ("withheld,source=other", 'with"held', "with'held",
                     ".ssh", ".AWS", ".env", ".env.example.local", ".env.example"):
            parent = self.root / name
            parent.mkdir()
            path = parent / "note"
            path.touch()
            with self.subTest(name=name), patch.object(subprocess, "run") as run:
                for target in (parent, path):
                    receipt = runner.quarantine(target)
                    self.assertEqual(receipt["exit_code"], 3)
                    self.assertIsNone(receipt["tree_sha256"])
                run.assert_not_called()

    def test_negative_finance_never_reaches_scanners(self):
        (self.target / "fin-withheld").symlink_to("missing")
        with patch.object(subprocess, "run") as run:
            for target in (self.target, self.root / "FIN-withheld" / "child"):
                receipt = runner.quarantine(target)
                self.assertEqual(receipt["exit_code"], 4)
                self.assertEqual(receipt.get("reason"), "finance scope: skipped, not checked")
                self.assertNotIn("withheld", json.dumps(receipt))
            run.assert_not_called()

    def test_negative_setid_bits_block_even_on_an_inert_file(self):
        # Some filesystems strip these bits on chmod. Model the reported mode
        # without creating a privileged executable.
        original, sample = os.stat, self.file.stat()

        def setid_stat(*args, **kwargs):
            info = original(*args, **kwargs)
            if os.path.samestat(info, sample):
                return os.stat_result((info.st_mode | stat.S_ISUID, *info[1:]))
            return info

        with patch.object(os, "stat", setid_stat), patch.object(subprocess, "run") as run:
            self.assertEqual(runner.quarantine(self.file)["exit_code"], 3)
            run.assert_not_called()

    def test_env_examples_are_scanned_and_both_runners_bind_the_same_bytes(self):
        for name in (".env.example", ".env.template", ".env.sample"):
            (self.target / name).write_bytes(b"# inert\n")
        proc = subprocess.run([sys.executable, "-IBS", str(HERE.parent / "dual-gate-runner" / "dual_gate.py"),
                               str(self.target)], capture_output=True, timeout=40, env={"TMPDIR": str(HERE)})
        dual = json.loads(proc.stdout)
        # Pass the original names through both gates. Some Rust builds block
        # every .env.* file, and the runner must preserve that stricter result.
        self.assertIn(proc.returncode, (0, 3) if HAS_RUST else (4,))
        receipt = self.cli(proc.returncode, self.target)
        self.assertEqual(receipt["gates"]["python"]["verdict"], "PASS")
        self.assertEqual(receipt["gates"]["python"]["files_scanned"], 4)
        self.assertEqual(receipt["gates"]["rust"]["exit_code"], proc.returncode)
        self.assertEqual(dual["tree_sha256"], receipt["tree_sha256"])
        for name in ("python", "rust"):
            self.assertEqual(receipt["gates"][name]["sha256"], dual[name + "_sha256"])
            self.assertEqual(receipt["gates"][name]["verdict"], dual[name + "_verdict"])

    def test_negative_scanner_file_and_linked_parent_without_hardlinks(self):
        link = self.root / "alias"
        link.symlink_to(self.target)
        with patch.object(subprocess, "run") as run:
            for target in (link / self.file.name, HERE / "quarantine_runner.py",
                           HERE.parent / "pre-install-gate" / "skill_gate.py"):
                self.assertEqual(runner.quarantine(target)["exit_code"], 3)
            run.assert_not_called()

    def test_digest_frames_names_modes_bytes_and_empty_directories(self):
        other = self.root / "other"
        other.mkdir()
        (other / "z").mkdir()
        (other / self.file.name).write_bytes(self.file.read_bytes())
        original = runner.tree_sha256(self.target)
        (self.target / "z").mkdir()
        self.assertNotEqual(original, runner.tree_sha256(self.target))
        self.assertEqual(runner.tree_sha256(other), runner.tree_sha256(self.target))
        hashes = [runner.tree_sha256(other)]
        changed = other / self.file.name
        changed.write_bytes(b"different")
        hashes.append(runner.tree_sha256(other))
        changed.chmod(0o700)
        hashes.append(runner.tree_sha256(other))
        changed.rename(other / "new")
        hashes.append(runner.tree_sha256(other))
        self.assertEqual(len(set(hashes)), len(hashes))
        self.assertEqual(len(bytes.fromhex(original)), hashlib.sha256().digest_size)

    def test_unsafe_input_never_reaches_a_scanner(self):
        linked = self.root / "linked"
        linked.symlink_to(self.target)
        fifo = self.root / "pipe"
        os.mkfifo(fifo)
        hard = self.root / "hard"
        os.link(self.file, hard)
        (self.target / "link").symlink_to(self.root / "absent")
        with patch.object(subprocess, "run") as run:
            for path in (linked, linked / "file.py", fifo, hard, self.target, self.target / ".."):
                result = runner.quarantine(path)
                self.assertEqual(result["exit_code"], 3)
                self.assertIsNone(result["tree_sha256"])
            run.assert_not_called()

    def test_input_limits_never_yield_a_partial_digest(self):
        (self.target / "folder").mkdir()
        for bound in ("MAX_BYTES", "MAX_DEPTH", "MAX_ENTRIES"):
            with patch.object(runner.dual_gate, bound, 0), patch.object(subprocess, "run") as run:
                result = runner.quarantine(self.target)
                self.assertEqual(result["verdict"], "BLOCK")
                self.assertIsNone(result["tree_sha256"])
                run.assert_not_called()

    def test_both_trusted_commands_even_after_block(self):
        self.file.write_bytes(b"# eval(dummy)\n")
        with patch.object(subprocess, "run", wraps=subprocess.run) as run:
            result = runner.quarantine(self.file)
        self.assertEqual(result["gates"]["python"]["verdict"], "BLOCK")
        if not HAS_RUST:
            self.assertEqual(result["exit_code"], 4)
            return
        self.assertEqual(result["exit_code"], 3)
        self.assertEqual(run.call_count, 2)
        python, rust = run.call_args_list
        copy = Path(python.args[0][-1])
        self.assertEqual(copy.name, self.file.name)
        self.assertNotEqual(copy, self.file)
        self.assertFalse(copy.exists())
        self.assertEqual(list(map(str, python.args[0])), [sys.executable, "-IBS", str(HERE.parent / "pre-install-gate" / "skill_gate.py"),
                                                         "--json", str(copy)])
        self.assertEqual(list(map(str, rust.args[0])), [str(runner.dual_gate.rust_binary()), "--summary-only",
                                                       "--json", str(copy)])
        for call in run.call_args_list:
            self.assertEqual(call.kwargs["env"], {})
            self.assertFalse(call.kwargs.get("shell", False))
            self.assertGreater(call.kwargs["timeout"], 0)

    def test_absent_rust_never_passes(self):
        with patch.object(runner.dual_gate, "rust_binary", return_value=None):
            with patch.object(subprocess, "run", wraps=subprocess.run) as run:
                result = runner.quarantine(self.file)
        run.assert_called_once()
        self.assertEqual(result["gates"]["python"]["verdict"], "PASS")
        self.assertEqual(result["exit_code"], 4)
        self.assertEqual(result["gates"]["rust"]["verdict"], "ERROR")
        self.assertEqual(result["gates"]["rust"]["exit_code"], 4)
        self.assertIsNone(result["gates"]["rust"]["sha256"])

    def with_rust_result(self, outcome):
        launch = runner.dual_gate.launch

        def respond(target, rust, gate):
            if not rust:
                return launch(target, rust, gate)
            if isinstance(outcome, Exception):
                raise outcome
            return outcome

        with patch.object(runner.dual_gate, "rust_binary", return_value=Path(__file__).resolve()), \
                patch.object(runner.dual_gate, "launch", side_effect=respond):
            return runner.quarantine(self.target)

    def test_bad_evidence_dominates_even_a_block_and_leaks_nothing(self):
        self.file.write_bytes(b"# eval(dummy)\n")
        self.assertEqual(self.with_rust_result(report(0))["exit_code"], 3)
        duplicate = report(0)
        duplicate.stdout = b'{"verdict":"BLOCK",' + duplicate.stdout[1:]
        for failure in (report(0, exit_code=False), report(0, verdict="REVIEW"),
                        report(0, finding_count=1), report(0, files_scanned=0),
                        report(0, status="ERROR"), report(4, error="withheld"),
                        report(0, error="withheld"), report(0, skipped=True),
                        report(0, FIRST_FAIL="withheld"), duplicate,
                        subprocess.CompletedProcess([], 0, b"withheld"),
                        subprocess.CompletedProcess([], -9, b"{}"),
                        subprocess.TimeoutExpired("withheld", 1), OSError("withheld")):
            with self.subTest(failure=failure):
                result = self.with_rust_result(failure)
                self.assertEqual(result["exit_code"], 4)
                self.assertEqual(result["gates"]["python"]["verdict"], "BLOCK")
                self.assertEqual(result["gates"]["rust"]["verdict"], "ERROR")
                self.assertNotIn("withheld", json.dumps(result))

    def test_broken_rust_is_an_error_not_an_optional_skip(self):
        result = self.with_rust_result(PermissionError())
        self.assertEqual(result["gates"]["python"]["verdict"], "PASS")
        self.assertEqual(result["exit_code"], 4)
        self.assertEqual(result["gates"]["rust"]["verdict"], "ERROR")

    def test_target_change_invalidates_receipt(self):
        launch = runner.dual_gate.launch

        def mutate(*args, **kwargs):
            self.file.write_bytes(b"changed")
            return launch(*args, **kwargs)
        with patch.object(runner.dual_gate, "launch", side_effect=mutate):
            result = runner.quarantine(self.file)
        self.assertEqual(result["exit_code"], 4)
        self.assertEqual(result["reason"], "TARGET_CHANGED_OR_UNREADABLE")
        self.assertIsNone(result["tree_sha256"])

    def test_negative_new_link_during_scan_invalidates_the_receipt(self):
        launch = runner.dual_gate.launch

        def mutate(target, rust, gate):
            if not rust:
                (self.target / "link").symlink_to("missing")
            return launch(target, rust, gate)

        with patch.object(runner.dual_gate, "launch", side_effect=mutate):
            result = runner.quarantine(self.target)
        self.assertEqual(result["exit_code"], 4)
        self.assertIsNone(result["tree_sha256"])

    def test_scanner_links_are_never_executed(self):
        (self.root / "skill_gate.py").symlink_to(self.file)
        (self.root / "rust-gate").symlink_to(self.target)
        with patch.object(runner.dual_gate, "PYTHON", self.root / "skill_gate.py"), \
                patch.object(runner.dual_gate, "rust_binary", return_value=self.root / "rust-gate"), \
                patch.object(subprocess, "run") as run:
            result = runner.quarantine(self.file)
        self.assertEqual(result["exit_code"], 4)
        run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
