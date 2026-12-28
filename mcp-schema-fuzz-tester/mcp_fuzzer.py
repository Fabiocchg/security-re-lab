"""Replay seeded JSON-RPC cases on the bundled fixture, or smoke-test local stdio."""

import argparse
import asyncio
import hashlib
import hmac
import json
import math
from pathlib import Path
import re
import secrets
import shlex
import sys
from typing import NamedTuple

from dummy_mcp import reject_constant, unique_object


VERSION = "2025-06-18"
FIXTURE = Path(__file__).with_name("dummy_mcp.py")
LIMIT = 256 * 1024
TRACE = re.compile(
    rb"traceback \(most recent call last\)|stack (?:back)?trace:|"
    rb"\bat [\w.$<>]+ \([^()\r\n]+:\d+(?::\d+)?\)", re.I
)


class Failure(Exception):
    """A diagnostic safe to print without copying child output."""


class Case(NamedTuple):
    name: str
    data: bytes
    # None means no reply. A pair specifies the response id and optional error code.
    expected: tuple | None


def encode(value):
    return json.dumps(value, separators=(",", ":"), allow_nan=False).encode()


def rpc(method, **fields):
    return {"jsonrpc": "2.0", "method": method, **fields}


def draw(seed):
    return hmac.digest(seed.encode(), b"fixture-v1", "sha256")


def cases(seed):
    bits = draw(seed)
    tag = bits.hex()
    ident = tag[:16]
    ping = rpc("ping", id=ident)
    raw = encode(ping)
    nested = tag
    for _ in range(64 + bits[0] % 64):
        nested = {"item": nested}
    text = tag * (1024 + bits[1])
    bad_string = encode(dict(ping, params={"text": "!tag!"}))
    batch = [rpc("ping", id=f"{ident}-{i}") for i in range(17 + bits[2] % 16)]
    tool = rpc("tools/call", id=ident, params={"name": "unknown_" + ident, "arguments": {}})
    yield Case("malformed-json", raw[:-1], (None, -32700))
    yield Case("wrong-types", encode(dict(ping, params=False)), (ident, -32602))
    yield Case("deep-object", encode(dict(ping, params=nested)), (ident, None))
    yield Case("huge-string", encode(dict(ping, params={"text": text})), (ident, None))
    yield Case("null-byte", bad_string.replace(b"!tag!", b"\x00"), (None, -32700))
    yield Case("invalid-unicode", bad_string.replace(b"!tag!", b"\xff"), (None, -32700))
    yield Case("duplicate-keys", raw[:-1] + b',"method":"ping"}', (None, -32700))
    yield Case("missing-id", encode(rpc("ping", params={"tag": ident})), None)
    yield Case("batch-flood", encode(batch), (None, -32600))
    yield Case("unexpected-tool", encode(tool), (ident, -32602))


def check_trace(data):
    if TRACE.search(data):
        raise Failure("stack-trace")


def decode(data):
    check_trace(data)
    try:
        message = json.loads(data.decode("utf-8"), object_pairs_hook=unique_object,
                             parse_constant=reject_constant)
    except (ValueError, RecursionError):
        raise Failure("invalid-json") from None
    if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
        raise Failure("invalid-envelope")
    return message


def validate(message, ident, code):
    if "id" not in message or message["id"] != ident or "method" in message:
        raise Failure("unexpected-response")
    if code is None:
        if "error" in message or not isinstance(message.get("result"), dict):
            raise Failure("invalid-result")
        return message["result"]
    err = message.get("error")
    if ("result" in message or not isinstance(err, dict) or type(err.get("code")) is not int
            or err["code"] != code or not isinstance(err.get("message"), str)):
        raise Failure("invalid-error")


async def read_stderr(stream):
    data = bytearray()
    while chunk := await stream.read(8192):
        data.extend(chunk)
        if len(data) > LIMIT:
            raise Failure("stderr-limit")
    check_trace(data)


async def session(child, case, probe):
    async def receive(expected):
        while line := await child.stdout.readline():
            msg = decode(line)
            if "id" not in msg and isinstance(msg.get("method"), str):
                continue  # Server notifications do not satisfy a request.
            if expected is None:
                raise Failure("extra-response")
            return validate(msg, *expected)
        status = await child.wait()
        if status:
            raise Failure(f"crash ({status})")
        if expected is not None:
            raise Failure("early-exit")

    init = rpc("initialize", id="init", params={
        "protocolVersion": VERSION, "capabilities": {},
        "clientInfo": {"name": "tester", "version": "1"},
    })
    child.stdin.write(encode(init) + b"\n")
    await child.stdin.drain()
    result = await receive(("init", None))
    info = result.get("serverInfo")
    if (result.get("protocolVersion") != VERSION or not isinstance(result.get("capabilities"), dict)
            or not isinstance(info, dict) or not isinstance(info.get("name"), str)
            or not isinstance(info.get("version"), str)):
        raise Failure("invalid-initialize")
    child.stdin.write(encode(rpc("notifications/initialized")) + b"\n")
    if case is not None:
        child.stdin.write(case.data + b"\n")
    child.stdin.write(encode(rpc("ping", id=probe)) + b"\n")
    await child.stdin.drain()
    if case is not None and case.expected is not None:
        await receive(case.expected)
    await receive((probe, None))
    child.stdin.close()
    await receive(None)


async def run(timeout, *, case=None, fault=None, command=None, probe="probe"):
    if command is None:
        command = [sys.executable, "-I", "-B", str(FIXTURE)]
        if fault:
            command.extend(["--fault", fault])
    elif case is not None or fault is not None:
        raise ValueError("Custom commands support smoke checks only")
    pipe = asyncio.subprocess.PIPE
    child = await asyncio.create_subprocess_exec(*command, stdin=pipe, stdout=pipe,
                                                 stderr=pipe, limit=LIMIT)
    tasks = [asyncio.create_task(session(child, case, probe)),
             asyncio.create_task(read_stderr(child.stderr))]
    try:
        await asyncio.wait_for(asyncio.gather(*tasks), timeout)
    except asyncio.TimeoutError:
        raise Failure("timeout") from None
    except (BrokenPipeError, ConnectionResetError):
        raise Failure("closed-pipe") from None
    except ValueError:
        raise Failure("stdout-limit") from None
    finally:
        for task in tasks:
            task.cancel()
        if child.returncode is None:
            try:
                child.kill()
            except ProcessLookupError:
                pass
        await asyncio.gather(*tasks, return_exceptions=True)
        if child.returncode is None:
            # Drain paused pipes while reaping a killed child.
            try:
                await asyncio.wait_for(child.communicate(), 1)
            except asyncio.TimeoutError:
                raise Failure("cleanup-timeout") from None


async def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", help="replay token (generated by default)")
    parser.add_argument("--timeout", type=float, default=2.0, help="seconds per session")
    parser.add_argument("--cmd", default=FIXTURE.name,
                        help="dummy_mcp.py (default) or quoted local command for smoke checks")
    args = parser.parse_args()
    if not math.isfinite(args.timeout) or args.timeout <= 0:
        parser.error("timeout must be finite and positive")
    seed = args.seed if args.seed is not None else secrets.token_hex(32)
    if not re.fullmatch(r"[a-zA-Z0-9._-]{1,128}", seed):
        parser.error("use 1 to 128 letters, digits, dots, underscores or dashes for the seed")
    probe = "probe-" + draw(seed).hex()[-16:]
    command = None
    if args.cmd != FIXTURE.name:
        try:
            command = shlex.split(args.cmd)
        except ValueError:
            parser.error("invalid command quoting")
        if not command:
            parser.error("empty command")
        print(f"mode=smoke cases=0 seed={seed}", flush=True)
        suite = [None]
    else:
        suite = list(cases(seed))
        print(f"mode=fixture seed={seed} cases={len(suite)}", flush=True)
    for case in suite:
        name = "initialize+ping" if case is None else (
            case.name + " " + hashlib.sha256(case.data).hexdigest()[:12])
        try:
            await run(args.timeout, case=case, command=command, probe=probe)
        except (Failure, OSError) as exc:
            reason = str(exc) if isinstance(exc, Failure) else type(exc).__name__
            print(f"FAIL {name} {reason}")
            return 1
        print(f"PASS {name}")
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
