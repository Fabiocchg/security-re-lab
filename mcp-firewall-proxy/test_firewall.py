"""Black-box checks over a live client -> proxy -> server stdio connection."""

import asyncio
import json
from pathlib import Path
import sys
import unittest


COMMAND = (sys.executable, "-B", "mcp_firewall.py", "--config", "policy.example.json",
           "--", sys.executable, "-B", "echo_dummy_mcp.py")
MARKER = "fixture-canary"


def request(method, params=None, ident=1):
    frame = {"jsonrpc": "2.0", "method": method}
    if params is not None:
        frame["params"] = params
    if ident is not None:
        frame["id"] = ident
    return frame


def call(args=None, name="echo", ident=1):
    return request("tools/call", {"name": name, "arguments": {} if args is None else args}, ident)


def emit(sample, ident=1):
    return call({"sample": sample}, "emit", ident)


def wire(frames):
    return b"".join((f if isinstance(f, bytes) else json.dumps(f).encode()) + b"\n"
                    for f in frames)


async def exchange(frames, first, pause):
    pipe = asyncio.subprocess.PIPE
    child = await asyncio.create_subprocess_exec(*COMMAND, cwd=Path(__file__).parent,
                                                 stdin=pipe, stdout=pipe, stderr=pipe)

    async def talk():
        before = bytearray()
        if first:
            child.stdin.write(wire(first))
            await child.stdin.drain()
            for _ in first:
                before.extend(await child.stdout.readline())
            if pause:
                await asyncio.sleep(pause)
        out, audit = await child.communicate(wire(frames))
        return child.returncode, bytes(before) + out, audit

    try:
        return await asyncio.wait_for(talk(), timeout=10)
    finally:
        if child.returncode is None:
            child.kill()
            await child.wait()


class FirewallTests(unittest.TestCase):
    def send(self, *frames, first=(), pause=0, fault=False):
        status, output, audit = asyncio.run(exchange(frames, first, pause))
        self.assertFalse(MARKER.encode() in output + audit, "sensitive value escaped")
        if not fault:
            self.assertEqual(status, 0)
        self.audit = [json.loads(line) for line in audit.splitlines()]
        self.assertTrue(self.audit and all("event" in e for e in self.audit))
        messages = [json.loads(line) for line in output.splitlines()]
        self.assertTrue(all(m["jsonrpc"] == "2.0" for m in messages))
        return messages

    def one(self, frame, **options):
        messages = self.send(frame, **options)
        self.assertEqual(len(messages), 1)
        return messages[0]

    def error(self, frame, code, **options):
        response = self.one(frame, **options)
        self.assertNotIn("result", response)
        self.assertEqual(response["error"]["code"], code)
        return response

    def scrubbed(self, sample):
        result = self.one(emit(sample))["result"]
        self.assertIn("[REDACTED]", json.dumps(result))

    def test_handshake_and_ping(self):
        init = request("initialize", {"protocolVersion": "2025-03-26", "capabilities": {}})
        replies = self.send(init, request("notifications/initialized", ident=None),
                            request("ping", ident=0))
        self.assertEqual(len(replies), 2)
        results = {m["id"]: m["result"] for m in replies}
        self.assertIn("serverInfo", results[1])
        self.assertEqual(results[1]["protocolVersion"], "2025-03-26")
        self.assertEqual(results[0], {})

    def test_allowed_unicode_roundtrip(self):
        args = {"caption": "café", "values": [True, None, {"count": 3}]}
        message = self.one(call(args, ident="query-7"))
        self.assertEqual(message["id"], "query-7")
        self.assertEqual(message["result"]["structuredContent"], args)

    def test_inventory_filtered(self):
        tools = self.one(request("tools/list"))["result"]["tools"]
        self.assertEqual({tool["name"] for tool in tools}, {"echo", "emit", "crash"})

    def test_deny_unlisted(self):
        self.assertEqual(self.error(call(name="hidden"), -32001)["id"], 1)
        self.assertTrue(any(e["event"] == "block" for e in self.audit))

    def test_case_sensitive_allowlist(self):
        self.error(call(name="Echo"), -32001)

    def test_utf8_byte_boundary(self):
        exact = {"x": "é" * 124}
        self.assertEqual(self.one(call(exact))["result"]["structuredContent"], exact)
        self.error(call({"x": exact["x"] + "x"}), -32002)

    def test_mixed_container_depth_boundary(self):
        exact = {"x": [{"y": [1]}]}
        self.assertEqual(self.one(call(exact))["result"]["structuredContent"], exact)
        self.error(call({"x": [{"y": [[1]]}]}), -32002)

    def test_non_object_arguments(self):
        self.error(call([1]), -32602)

    def test_missing_tool_name(self):
        self.error(request("tools/call", {"arguments": {}}), -32602)

    def test_nested_credential_key(self):
        self.error(call({"entries": [{"api_key": MARKER}]}), -32003)

    def test_bearer_in_free_text(self):
        self.error(call({"text": "Bearer " + MARKER}), -32003)

    def test_traversal(self):
        self.error(call({"file": ".." + chr(47) + MARKER}), -32003)

    def test_encoded_traversal(self):
        value = "%2e" * 2 + "%2f" + MARKER
        self.error(call({"file": value}), -32003)

    def test_non_tool_request_checked(self):
        self.error(request("ping", {"password": MARKER}), -32003)

    def test_rate_is_scoped_to_tool(self):
        replies = self.send(*(call(ident=i) for i in range(4)), emit("stderr", 4))
        self.assertEqual(len(replies), 5)
        by_id = {r["id"]: r for r in replies}
        self.assertEqual(by_id[3]["error"]["code"], -32004)
        self.assertTrue(all("result" in by_id[i] for i in (0, 1, 2, 4)))

    def test_rate_recovers_in_same_session(self):
        first = [call(ident=i) for i in range(4)]
        replies = self.send(call(ident=4), first=first, pause=2)
        by_id = {r["id"]: r for r in replies}
        self.assertEqual(by_id[3]["error"]["code"], -32004)
        self.assertIn("result", by_id[4])

    def test_parse_error_then_recovery(self):
        replies = self.send(b"{", request("ping"))
        by_id = {r["id"]: r for r in replies}
        self.assertEqual(by_id[None]["error"]["code"], -32700)
        self.assertEqual(by_id[1]["result"], {})

    def test_duplicate_keys_cannot_override_tool(self):
        raw = b'{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"hidden","name":"echo"}}'
        self.error(raw, -32700)

    def test_unsafe_response_field_is_blocked(self):
        self.error(emit("field"), -32003)

    def test_invalid_protocol_version(self):
        self.error(dict(request("ping"), jsonrpc="1.0"), -32600)

    def test_denied_notification_is_silent(self):
        messages = self.send(call(name="hidden", ident=None), request("ping"))
        self.assertEqual(messages, [{"jsonrpc": "2.0", "id": 1, "result": {}}])

    def test_response_bearer(self):
        self.scrubbed("secret")

    def test_response_credential_key(self):
        self.scrubbed("key")

    def test_response_path(self):
        self.scrubbed("path")

    def test_embedded_json_secret(self):
        self.scrubbed("embedded")

    def test_error_message_and_data(self):
        error = self.error(emit("error"), -32603)["error"]
        self.assertTrue(isinstance(error["message"], str))

    def test_server_notification(self):
        messages = self.send(emit("notification"))
        self.assertEqual(len(messages), 2)
        note, = [m for m in messages if "method" in m]
        self.assertEqual(note["method"], "notifications/message")
        self.assertIn("[REDACTED]", json.dumps(note["params"]))

    def test_server_request_and_client_response(self):
        answer = {"jsonrpc": "2.0", "id": "check", "result": {}}
        ping, result = self.send(answer, first=[emit("request")])
        self.assertEqual((ping["method"], ping["id"]), ("ping", "check"))
        self.assertEqual(result["id"], 1)
        self.assertIn("result", result)

    def test_downstream_faults_are_bounded(self):
        for frame in (emit("malformed"), call(name="crash")):
            with self.subTest(tool=frame["params"]["name"]):
                self.assertEqual(self.error(frame, -32005, fault=True)["id"], 1)

    def test_audit_has_no_raw_values(self):
        messages = self.send(call({"value": "audit-payload"}, ident="audit-id"),
                             call(name="audit-unknown", ident=2), emit("stderr", 3))
        self.assertEqual(len(messages), 3)
        events = {e["event"] for e in self.audit}
        self.assertTrue({"allow", "block"} <= events)
        text = json.dumps(self.audit)
        self.assertFalse(any(v in text for v in ("audit-payload", "audit-id", "audit-unknown")))


if __name__ == "__main__":
    unittest.main()
