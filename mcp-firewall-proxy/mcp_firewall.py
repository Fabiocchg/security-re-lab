"""Bidirectional, newline-framed MCP filter. No shell, network or disk log."""

import asyncio
from collections import defaultdict, deque
import json
import os
from pathlib import Path
import re
import stat
import sys
import time
import unicodedata
from urllib.parse import unquote

FRAME = 4 * 1024 * 1024
CLIENT, SERVER, PROXY = 0, 1, 2
MASK = "[REDACTED]"
ERRORS = {
    -32700: "Parse error", -32600: "Invalid request", -32602: "Invalid params",
    -32001: "Tool denied", -32002: "Argument limit exceeded",
    -32003: "Unsafe content", -32004: "Rate limit exceeded",
    -32005: "Downstream unavailable", -32006: "Too many pending requests",
}


def encode(obj):
    return json.dumps(obj, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode()


def unique(items):
    result = dict(items)
    if len(result) != len(items):
        raise ValueError
    return result


def decode(raw):
    obj = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    encode(obj)  # Reject non-finite numbers and lone surrogates before routing.
    return obj


def audit(event, side, reason):
    # Only local codes reach stderr. Never log peer-controlled values.
    record = {"time_ns": time.time_ns(), "event": event, "reason": reason,
              "source": ("client", "server", "proxy")[side]}
    sys.stderr.buffer.write(encode(record) + b"\n")
    sys.stderr.buffer.flush()


def error(key, code):
    return {"jsonrpc": "2.0", "id": key, "error": {"code": code, "message": ERRORS[code]}}


def policy_from(path):
    policy = decode(Path(path).read_bytes())
    if not isinstance(policy, dict) or set(policy) != {"tools", "max_argument_bytes",
                                                       "max_argument_depth"}:
        raise ValueError
    for field, cap in (("max_argument_depth", 128), ("max_argument_bytes", FRAME)):
        if type(policy[field]) is not int or not 1 <= policy[field] <= cap:
            raise ValueError
    if not isinstance(policy["tools"], dict):
        raise ValueError
    for name, rule in policy["tools"].items():
        if not name.strip() or not isinstance(rule, dict) or set(rule) != {"max_calls", "window_seconds"}:
            raise ValueError
        if not all(type(v) is int and v > 0 for v in rule.values()):
            raise ValueError
    return policy


CREDENTIAL = re.compile(
    r"\b(?:bearer|basic)\s+\S+|-----BEGIN [A-Z ]*PRIVATE KEY-----"
    r"|\b(?:sk[-_]|gh[pousr]_|github_pat_|xox[baprs]-|AKIA)[a-z0-9_-]{8,}"
    r"|\beyJ[\w-]+\.[\w-]+\.[\w-]+"
    r"|(?:password|passwd|secret|api[-_ ]?key|token|authorization|cookie|private[-_ ]?key)"
    r"""['"]?\s*[:=]\s*\S""", re.I)
SENSITIVE = ("password", "passwd", "secret", "apikey", "token", "authorization",
             "privatekey", "credential", "credentials", "cookie", "sessionkey")


def normalized(text):
    for _ in range(3):
        value = unquote(text)
        if value == text:
            break
        text = value
    text = re.sub(r"\\u([a-fA-F0-9]{4})", lambda m: chr(int(m[1], 16)), text)
    return unicodedata.normalize("NFKC", text)


def unsafe(text):
    value = normalized(text)
    return bool(CREDENTIAL.search(value) or re.search(r"\.\.[/\\]|(?:^|[/\\])\.\.$", value))


def sensitive(key):
    compact = re.sub("[^a-z0-9]", "", normalized(key).casefold())
    return compact != "progresstoken" and compact.endswith(SENSITIVE)


def scrub(value):
    if isinstance(value, str):
        return MASK if unsafe(value) else value
    if isinstance(value, list):
        return [scrub(v) for v in value]
    if isinstance(value, dict):
        if any(unsafe(k) for k in value):
            return MASK
        return {k: MASK if sensitive(k) else scrub(v) for k, v in value.items()}
    return value


def too_deep(obj, remaining):
    if not isinstance(obj, (dict, list)):
        return False
    values = obj.values() if isinstance(obj, dict) else obj
    return remaining == 0 or any(too_deep(v, remaining - 1) for v in values)


def valid(msg):
    if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
        return False
    if "id" in msg and type(msg["id"]) not in (int, str):
        return False
    if "method" in msg:
        return (isinstance(msg["method"], str) and bool(msg["method"])
                and not ("result" in msg or "error" in msg)
                and isinstance(msg.get("params", {}), (dict, list)))
    if "id" not in msg or "params" in msg or ("result" in msg) == ("error" in msg):
        return False
    if "error" in msg:
        err = msg["error"]
        return (isinstance(err, dict) and type(err.get("code")) is int
                and isinstance(err.get("message"), str))
    return True


class DownstreamFault(Exception):
    pass


class Firewall:
    def __init__(self, policy):
        self.policy = policy
        self.windows = defaultdict(deque)
        # A server request may legitimately reuse a live client id.
        self.pending = ({}, {})

    def check_call(self, params):
        if not isinstance(params, dict):
            return -32602
        name, args = params.get("name"), params.get("arguments", {})
        if not isinstance(name, str) or not name or not isinstance(args, dict):
            return -32602
        rule = self.policy["tools"].get(name)
        if rule is None:
            return -32001
        if (len(encode(args)) > self.policy["max_argument_bytes"]
                or too_deep(args, self.policy["max_argument_depth"])):
            return -32002
        now = time.monotonic_ns()
        cutoff = now - rule["window_seconds"] * 1_000_000_000
        recent = self.windows[name]
        while recent and recent[0] <= cutoff:
            recent.popleft()
        if len(recent) >= rule["max_calls"]:
            return -32004
        recent.append(now)
        return None

    def route(self, raw, side):
        """Return a destination and message, or None for a silent drop."""
        other = 1 - side
        try:
            msg = decode(raw)
        except (ValueError, RecursionError):
            if side == SERVER:
                raise DownstreamFault from None
            audit("block", side, -32700)
            return side, error(None, -32700)
        if not valid(msg):
            if side == SERVER:
                raise DownstreamFault
            audit("block", side, -32600)
            return side, error(None, -32600)

        key = msg.get("id")
        notification = "id" not in msg
        bad_id = isinstance(key, str) and unsafe(key)

        if "method" not in msg and key not in self.pending[other]:
            audit("block", side, -32600)
            return None

        def reject(code):
            audit("block", side, code)
            if "method" not in msg:
                # A rejected reply still completes the original caller's request.
                self.pending[other].pop(key)
                return other, error(key, code)
            if not notification:
                return side, error(None if bad_id else key, code)

        if bad_id:
            return reject(-32003)
        try:
            cleaned = scrub(msg)
            changed = cleaned != msg
        except RecursionError:
            if side == SERVER:
                raise DownstreamFault from None
            return reject(-32002)
        if not isinstance(cleaned, dict):
            return reject(-32003)
        if "method" in msg:
            method = msg["method"]
            if changed and (side == CLIENT or not notification or method == "tools/call"
                            or cleaned["method"] != method):
                return reject(-32003)
            if not notification:
                if key in self.pending[side]:
                    audit("block", side, -32600)
                    return side, error(None, -32600)
                if len(self.pending[side]) >= 1024:
                    return reject(-32006)
            if method == "tools/call":
                code = self.check_call(msg.get("params"))
                if code:
                    return reject(code)
            if not notification:
                self.pending[side][key] = method == "tools/list"
        else:
            listed = self.pending[other].pop(key)
            if listed and "result" in cleaned:
                result = cleaned["result"]
                if not isinstance(result, dict) or not isinstance(result.get("tools"), list):
                    audit("block", side, -32005)
                    return other, error(key, -32005)
                tools = result["tools"]
                result["tools"] = [t for t in tools if isinstance(t, dict)
                                   and isinstance(t.get("name"), str)
                                   and t["name"] in self.policy["tools"]]
                changed |= len(tools) != len(result["tools"])
        reason = "tool" if msg.get("method") == "tools/call" else "message"
        audit("redact" if changed else "allow", side, reason)
        return other, cleaned


def reply(obj):
    sys.stdout.buffer.write(encode(obj) + b"\n")
    sys.stdout.buffer.flush()


async def proxy(policy, command):
    firewall = Firewall(policy)
    source = sys.stdin.buffer
    transport = None
    if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
        reader = asyncio.StreamReader(limit=FRAME)
        transport, _ = await asyncio.get_running_loop().connect_read_pipe(
            lambda: asyncio.StreamReaderProtocol(reader), source)

    child = await asyncio.create_subprocess_exec(
        *command, stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL, limit=FRAME)

    async def pump(side):
        while True:
            try:
                if side == SERVER:
                    line = await child.stdout.readline()
                elif transport is not None:
                    line = await reader.readline()
                else:
                    line = source.readline(FRAME + 1)
                    if len(line) > FRAME:
                        raise ValueError
            except ValueError:
                if side == CLIENT:
                    reply(error(None, -32002))
                raise DownstreamFault from None
            if not line:
                return
            outgoing = firewall.route(line, side)
            if outgoing is None:
                continue
            destination, msg = outgoing
            if destination == CLIENT:
                reply(msg)
            else:
                child.stdin.write(encode(msg) + b"\n")
                await child.stdin.drain()

    upstream = asyncio.create_task(pump(CLIENT))
    downstream = asyncio.create_task(pump(SERVER))
    tasks = (upstream, downstream)
    status = 0
    try:
        done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for task in done:
            task.result()
        if upstream in done:
            child.stdin.close()
            await asyncio.wait_for(downstream, 3)
        if await asyncio.wait_for(child.wait(), 1) != 0 or upstream not in done:
            status = 1
    except (DownstreamFault, ConnectionError, asyncio.TimeoutError):
        status = 1
    finally:
        if transport is not None:
            transport.close()
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        if child.returncode is None:
            try:
                child.terminate()
                await asyncio.wait_for(child.wait(), 1)
            except asyncio.TimeoutError:
                child.kill()
                await child.wait()
            except ProcessLookupError:
                pass
    for key in firewall.pending[CLIENT]:
        reply(error(key, -32005))
        status = 1
    audit("exit", PROXY, status)
    return status


def main(args):
    if len(args) < 4 or args[0] != "--config" or args[2] != "--":
        audit("exit", PROXY, "usage")
        return 2
    try:
        policy = policy_from(args[1])
    except (ValueError, OSError, RecursionError):
        audit("exit", PROXY, "config")
        return 2
    try:
        return asyncio.run(proxy(policy, args[3:]))
    except (KeyboardInterrupt, OSError, ValueError, RuntimeError):
        audit("exit", PROXY, "transport")
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
