"""Synthetic release chains, policy changes and real descriptor-based CLI calls."""

import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import unittest
from unittest.mock import patch

from manifest_signer import Rejected, manifest_hash, sign, verify


def manifest(version="1.0.0"):
    return {"version": version, "tools": [
        {"name": "lookup", "description": "Read a sample record.",
         "inputSchema": {"type": "object", "properties": {
             "mode": {"type": "string", "enum": ["brief", "full"]}}},
         "permissions": ["data:read", "cache:read"]},
        {"name": "list", "inputSchema": {"type": "object", "properties": {}},
         "permissions": ["data:list"]},
    ]}


def change(digest):
    return ("0" if digest[0] != "0" else "1") + digest[1:]


class Chain(unittest.TestCase):
    def setUp(self):
        self.key = secrets.token_bytes(32)
        self.base = manifest()
        self.head = sign(self.base, self.key)
        self.next = manifest("1.0.1")

    def test_detached_genesis(self):
        self.assertTrue(verify(self.base, self.head, self.key))
        self.assertEqual(self.head["sequence"], 1)
        self.assertEqual(self.head["previous_sha256"], "0" * 64)
        self.assertEqual(self.head["manifest_sha256"], manifest_hash(self.base))
        self.assertRegex(self.head["mac"], "^[a-f0-9]{64}$")
        self.assertNotIn("lookup", json.dumps(self.head))

    def test_canonical_reordering(self):
        equivalent = manifest()
        equivalent["tools"][0]["permissions"].reverse()
        equivalent["tools"].reverse()
        equivalent = json.loads(json.dumps(equivalent, sort_keys=True, indent=2))
        self.assertEqual(sign(equivalent, self.key), self.head)

    def test_schema_arrays_keep_order(self):
        before = manifest_hash(self.base)
        self.base["tools"][0]["inputSchema"]["properties"]["mode"]["enum"].reverse()
        self.assertNotEqual(before, manifest_hash(self.base))

    def test_link_covers_entire_prior_record(self):
        link = sign(self.next, self.key, self.head)
        raw = json.dumps(self.head, sort_keys=True, separators=(",", ":")).encode()
        self.assertEqual(link["previous_sha256"], hashlib.sha256(raw).hexdigest())
        self.assertEqual(link["sequence"], 2)
        self.assertTrue(verify(self.next, link, self.key, self.head))

    def test_numeric_version_order(self):
        old = sign(manifest("1.9.9"), self.key)
        new = manifest("1.10.0")
        self.assertTrue(verify(new, sign(new, self.key, old), self.key, old))

    def test_downgrade(self):
        with self.assertRaises(Rejected):
            sign(manifest("0.99.99"), self.key, self.head)

    def test_replay_at_current_head(self):
        link = sign(self.next, self.key, self.head)
        with self.assertRaises(Rejected):
            verify(self.next, link, self.key, link)

    def test_reissue_same_version(self):
        with self.assertRaises(Rejected):
            sign(self.base, self.key, self.head)

    def test_wrong_predecessor(self):
        other = sign(manifest("0.9.0"), self.key)
        link = sign(self.next, self.key, self.head)
        with self.assertRaises(Rejected):
            verify(self.next, link, self.key, other)

    def test_previous_record_must_authenticate(self):
        bad = dict(self.head, mac=change(self.head["mac"]))
        with self.assertRaises(Rejected):
            sign(self.next, self.key, bad)

    def test_wrong_key(self):
        with self.assertRaises(Rejected):
            verify(self.base, self.head, secrets.token_bytes(32))

    def test_constant_time_tag_comparison(self):
        bad = dict(self.head, mac=change(self.head["mac"]))
        with patch.object(hmac, "compare_digest", wraps=hmac.compare_digest) as compare:
            with self.assertRaises(Rejected):
                verify(self.base, bad, self.key)
        forms = (bad["mac"], bad["mac"].encode(), bytes.fromhex(bad["mac"]))
        self.assertTrue(any(arg in forms for call in compare.call_args_list for arg in call.args))

    def test_detached_content_mismatch(self):
        self.base["tools"][0]["description"] = "Replacement description."
        with self.assertRaises(Rejected):
            verify(self.base, self.head, self.key)

    def test_manifest_digest_tamper(self):
        altered = dict(self.head, manifest_sha256=change(self.head["manifest_sha256"]))
        with self.assertRaises(Rejected):
            verify(self.base, altered, self.key)

    def test_schema_drift(self):
        self.next["tools"][1]["inputSchema"]["properties"]["limit"] = {"type": "integer"}
        with self.assertRaises(Rejected):
            sign(self.next, self.key, self.head)

    def test_description_drift(self):
        self.next["tools"][0]["description"] = "Publish a sample record."
        with self.assertRaises(Rejected):
            sign(self.next, self.key, self.head)

    def test_permission_rug_pull(self):
        self.next["tools"][0]["permissions"].append("data:write")
        replacement = sign(self.next, self.key)
        with self.assertRaises(Rejected):
            verify(self.next, replacement, self.key, self.head)
        with self.assertRaises(Rejected):
            sign(self.next, self.key, self.head)

    def test_authenticated_successor_still_needs_authorization(self):
        def wire(obj):
            return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()

        self.next["tools"][0]["permissions"].append("data:write")
        body = sign(self.next, self.key)
        body.pop("mac")
        body.update(sequence=2, previous_sha256=hashlib.sha256(wire(self.head)).hexdigest())
        record = dict(body, mac=hmac.digest(self.key, wire(body), "sha256").hex())
        with self.assertRaisesRegex(Rejected, "^permission_escalation$"):
            verify(self.next, record, self.key, self.head)

    def test_moving_a_grant_between_tools(self):
        first, second = self.next["tools"]
        second["permissions"].append(first["permissions"].pop())
        with self.assertRaises(Rejected):
            sign(self.next, self.key, self.head)

    def test_revoke_then_regrant(self):
        self.next["tools"][0]["permissions"].pop()
        reduced = sign(self.next, self.key, self.head)
        self.assertTrue(verify(self.next, reduced, self.key, self.head))
        with self.assertRaises(Rejected):
            sign(manifest("1.0.2"), self.key, reduced)

    def test_duplicate_tool(self):
        self.base["tools"].append(self.base["tools"][0])
        with self.assertRaises(ValueError):
            sign(self.base, self.key)

    def test_duplicate_permission(self):
        self.base["tools"][0]["permissions"].append("data:read")
        with self.assertRaises(ValueError):
            sign(self.base, self.key)

    def test_traversal_in_identifiers(self):
        for field in ("name", "permissions"):
            tool = manifest()
            bad = os.path.join("..", "sample")
            tool["tools"][0][field] = bad if field == "name" else [bad]
            with self.subTest(field=field), self.assertRaises(ValueError):
                sign(tool, self.key)

    def test_nested_schema_reference_escape(self):
        prop = self.base["tools"][0]["inputSchema"]["properties"]
        encoded = "".join(f"%25{byte:02x}" for byte in (46, 46, 47))
        for ref in (os.path.join("..", "other"), "#.." + chr(47) + "other", "#" + encoded + "other"):
            prop["other"] = {"$ref": ref}
            with self.assertRaises(ValueError):
                sign(self.base, self.key)

    def test_invalid_version(self):
        for version in ("1.2", "1.02.0", "1.0.0-rc", "1.0.0\n"):
            with self.subTest(version=version), self.assertRaises(ValueError):
                sign(manifest(version), self.key)


class CommandLine(unittest.TestCase):
    def setUp(self):
        self.key = secrets.token_hex(16).encode()

    def invoke(self, mode, payload, expected, *, previous=None, key=None):
        def pipe(data):
            read_fd, write_fd = os.pipe()
            self.addCleanup(os.close, read_fd)
            try:
                self.assertLess(len(data), 2048)
                self.assertEqual(os.write(write_fd, data), len(data))
            finally:
                os.close(write_fd)
            return read_fd

        key = self.key if key is None else key
        descriptors = [pipe(key)]
        command = [sys.executable, "-B", "manifest_signer.py", mode,
                   "--key-fd", str(descriptors[0])]
        if previous is not None:
            descriptors.append(pipe(json.dumps(previous).encode()))
            command.extend(["--previous-fd", str(descriptors[-1])])
        data = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
        proc = subprocess.run(command, cwd=Path(__file__).parent, pass_fds=tuple(descriptors),
                              input=data, capture_output=True, timeout=5)
        for marker in (key, key.hex().encode(), b"private-canary"):
            self.assertFalse(marker in proc.stdout + proc.stderr)
        self.assertEqual(proc.returncode, expected)
        self.assertEqual(len(proc.stderr), 0)
        return json.loads(proc.stdout)

    def test_cli_round_trip_and_key_non_echo(self):
        request = {"manifest": manifest()}
        request["record"] = self.invoke("sign", request, 0)
        self.assertEqual(self.invoke("verify", request, 0), {"status": "ok"})

    def test_cli_chain_and_replay(self):
        head = sign(manifest(), self.key)
        request = {"manifest": manifest("1.0.1")}
        link = self.invoke("sign", request, 0, previous=head)
        request["record"] = link
        self.assertEqual(self.invoke("verify", request, 0, previous=head), {"status": "ok"})
        self.invoke("verify", request, 1, previous=link)

    def test_cli_bad_authentication(self):
        original = manifest()
        record = sign(original, self.key)
        record["mac"] = change(record["mac"])
        self.invoke("verify", {"manifest": original, "record": record}, 1)

    def test_cli_invalid_key_sizes(self):
        for key in (self.key[:-1], self.key + b"x"):
            self.invoke("sign", {"manifest": manifest()}, 2, key=key)

    def test_cli_ambiguous_json(self):
        body = json.dumps(manifest()).encode()
        self.invoke("sign", b'{"manifest":"private-canary","manifest":' + body + b'}', 2)


if __name__ == "__main__":
    unittest.main()
