"""Local regression checks. Run with python3 -B -m unittest -v."""

import asyncio
import json
import re
import subprocess
import sys
import unittest
from unittest.mock import patch

import mcp_fuzzer as f


def cli(*args):
    return subprocess.run([sys.executable, "-B", "mcp_fuzzer.py", *args],
                          capture_output=True, text=True, timeout=15)


class FixtureCases(unittest.TestCase):
    def exercise(self, name):
        case, = [c for c in f.cases("sample") if c.name == name]
        self.assertNotIn(b"\n", case.data)
        asyncio.run(f.run(2, case=case))
        return case.data

    def test_truncated_object(self):
        data = self.exercise("malformed-json")
        with self.assertRaises(json.JSONDecodeError):
            json.loads(data)
        self.assertEqual(json.loads(data + b"}")["method"], "ping")

    def test_wrong_params_type(self):
        self.assertIs(json.loads(self.exercise("wrong-types"))["params"], False)

    def test_nested_object(self):
        value = json.loads(self.exercise("deep-object"))["params"]
        depth = 0
        while isinstance(value, dict):
            value = value["item"]
            depth += 1
        self.assertIn(depth, range(64, 128))
        self.assertIsInstance(value, str)

    def test_large_string(self):
        value = json.loads(self.exercise("huge-string"))["params"]["text"]
        self.assertTrue(65536 <= len(value) < 81920)

    def test_literal_nul(self):
        self.assertIn(b"\x00", self.exercise("null-byte"))

    def test_invalid_utf8(self):
        with self.assertRaises(UnicodeDecodeError):
            self.exercise("invalid-unicode").decode("utf-8")

    def test_repeated_key_on_wire(self):
        pairs = json.loads(self.exercise("duplicate-keys"), object_pairs_hook=list)
        self.assertEqual([key for key, _ in pairs].count("method"), 2)

    def test_notification_needs_no_response(self):
        self.assertNotIn("id", json.loads(self.exercise("missing-id")))

    def test_single_bounded_batch(self):
        batch = json.loads(self.exercise("batch-flood"))
        self.assertIn(len(batch), range(17, 33))
        self.assertEqual(len({entry["id"] for entry in batch}), len(batch))

    def test_unknown_tool(self):
        request = json.loads(self.exercise("unexpected-tool"))
        self.assertEqual(request["method"], "tools/call")
        self.assertTrue(request["params"]["name"].startswith("unknown_"))


class Faults(unittest.TestCase):
    def fault(self, mode, reason, timeout=2):
        case = next(f.cases("sample"))
        with self.assertRaisesRegex(f.Failure, "^" + re.escape(reason) + "$"):
            asyncio.run(f.run(timeout, case=case, fault=mode))

    def test_crash_includes_status(self):
        self.fault("crash", "crash (7)")

    def test_premature_successful_exit(self):
        self.fault("exit", "early-exit")

    def test_timeout_kills_and_reaps_child(self):
        process = asyncio.subprocess.Process
        with patch.object(process, "kill", autospec=True, side_effect=process.kill) as kill:
            self.fault("hang", "timeout", timeout=0.5)
        kill.assert_called_once()
        child, = kill.call_args.args
        self.assertIsNotNone(child.returncode)
        self.assertNotEqual(child.returncode, 0)

    def test_trace_on_stderr(self):
        self.fault("trace", "stack-trace")

    def test_invalid_stdout(self):
        self.fault("invalid", "invalid-json")

    def test_ping_does_not_mask_lost_reply(self):
        self.fault("silent", "unexpected-response")

    def test_excess_output_fails_without_blocking(self):
        for stream in ("stdout", "stderr"):
            script = f"import sys; sys.{stream}.buffer.write(b'x' * (2**20))"
            command = [sys.executable, "-B", "-c", script]
            with self.subTest(stream=stream), self.assertRaisesRegex(f.Failure, stream + "-limit"):
                asyncio.run(asyncio.wait_for(f.run(2, command=command), 4))


class Validation(unittest.TestCase):
    def test_no_trace_content_in_diagnostic(self):
        data = f.encode({"jsonrpc": "2.0", "id": "test", "result": {
            "detail": "Stack trace: example diagnostic"}})
        with self.assertRaisesRegex(f.Failure, "^stack-trace$"):
            f.decode(data)

    def test_strict_json(self):
        for data in (b'{"id":1,"id":2}', b'{"value":NaN}', b'{"x":"\xff"}'):
            with self.subTest(data=data), self.assertRaisesRegex(f.Failure, "invalid-json"):
                f.decode(data)

    def test_version_required(self):
        for data in (b'[]', b'{"id":1}', b'{"jsonrpc":"1.0"}'):
            with self.subTest(data=data), self.assertRaisesRegex(f.Failure, "invalid-envelope"):
                f.decode(data)

    def test_result_error_exclusive(self):
        message = {"id": "a", "result": {}, "error": {"code": -32600, "message": "bad"}}
        for code in (None, -32600):
            with self.subTest(code=code), self.assertRaises(f.Failure):
                f.validate(message, "a", code)

    def test_error_code_and_message(self):
        for error in ({"code": -32700}, {"code": -32600, "message": "bad"},
                      {"code": -32700.0, "message": "bad"}):
            with self.subTest(error=error), self.assertRaisesRegex(f.Failure, "invalid-error"):
                f.validate({"id": None, "error": error}, None, -32700)

    def test_null_id_must_be_explicit(self):
        with self.assertRaisesRegex(f.Failure, "unexpected-response"):
            f.validate({"error": {"code": -32700, "message": "bad"}}, None, -32700)

    def test_custom_command_excludes_cases(self):
        with self.assertRaisesRegex(ValueError, "smoke"):
            asyncio.run(f.run(2, case=next(f.cases("sample")), command=["unused"]))


class ReplayAndCli(unittest.TestCase):
    def test_byte_replay_across_interpreters(self):
        data = b"\n".join(c.data for c in f.cases("replay"))
        script = ("import sys, mcp_fuzzer as f; "
                  "sys.stdout.buffer.write(b'\\n'.join(c.data for c in f.cases('replay')))")
        replay = subprocess.check_output([sys.executable, "-B", "-c", script], timeout=5)
        self.assertEqual(replay, data)

    def test_seed_varies_every_case(self):
        first, second = list(f.cases("one")), list(f.cases("two"))
        self.assertEqual(len({c.name for c in first}), 10)
        for a, b in zip(first, second, strict=True):
            self.assertEqual(a.name, b.name)
            self.assertNotEqual(a.data, b.data)

    def test_printed_seed_replays(self):
        generated = cli()
        self.assertEqual(generated.returncode, 0, generated.stderr)
        seed = re.search(r"seed=([0-9a-f]{64}) ", generated.stdout).group(1)
        replay = cli("--cmd", "dummy_mcp.py", "--seed", seed)
        self.assertEqual(replay.returncode, 0, replay.stderr)
        self.assertEqual(replay.stdout, generated.stdout)
        self.assertEqual(replay.stdout.count("PASS "), 10)

    def test_smoke_command(self):
        result = cli("--cmd", "python3 -B dummy_mcp.py", "--seed", "sample")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("mode=smoke cases=0", result.stdout)
        self.assertIn("PASS initialize+ping", result.stdout)

    def test_failure_is_nonzero_and_redacted(self):
        result = cli("--cmd", "python3 -B dummy_mcp.py --fault trace")
        self.assertEqual(result.returncode, 1)
        self.assertIn("FAIL initialize+ping stack-trace", result.stdout)
        self.assertNotIn("Traceback", result.stdout + result.stderr)

    def test_invalid_options(self):
        for option, value in (("--timeout", "nan"), ("--timeout", "0"), ("--timeout", "inf"),
                              ("--cmd", " "), ("--cmd", "'"), ("--seed", "bad\nseed")):
            with self.subTest(value=value):
                self.assertEqual(cli(option, value).returncode, 2)


if __name__ == "__main__":
    unittest.main()
