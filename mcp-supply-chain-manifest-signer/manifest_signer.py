"""Detached, authenticated release records for MCP tool manifests."""

import hashlib
import hmac
import json
import os
import re
import sys
import unicodedata
from urllib.parse import unquote

FORMAT = "mcp-tool-manifest-v1"
ZERO = "0" * 64
MAX_INPUT = 1024 * 1024
HEX = re.compile(r"[0-9a-f]{64}")
VERSION = re.compile(r"(?:0|[1-9][0-9]{0,8})(?:\.(?:0|[1-9][0-9]{0,8})){2}")
NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}")
GRANT = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.:-]{0,127}")
TOOL_FIELDS = {"name", "permissions", "inputSchema"}
OPTIONAL = {"title", "description", "outputSchema", "annotations"}
RECORD_FIELDS = {"format", "version", "sequence", "previous_sha256",
                 "manifest_sha256", "schema_sha256", "grants", "mac"}


class Rejected(ValueError):
    """Authentication, integrity or release policy failed."""


def _require(ok):
    if not ok:
        raise ValueError("invalid input")


def _canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
                      allow_nan=False).encode("utf-8")


def _digest(value):
    return hashlib.sha256(_canonical(value)).hexdigest()


def _version(text):
    _require(type(text) is str and VERSION.fullmatch(text))
    return tuple(map(int, text.split(".")))


def _check_json(value, depth=0):
    _require(depth <= 64)
    if type(value) is dict:
        for key, child in value.items():
            _require(type(key) is str)
            _check_json(key, depth + 1)
            if key in ("$ref", "$dynamicRef", "$recursiveRef"):
                _require(type(child) is str and child.startswith("#"))
            _check_json(child, depth + 1)
    elif type(value) is list:
        for child in value:
            _check_json(child, depth + 1)
    elif type(value) is str:
        # Inspect decoded path segments without rewriting the signed text.
        text = unicodedata.normalize("NFKC", value)
        for _ in range(3):
            decoded = unicodedata.normalize("NFKC", unquote(text, errors="strict"))
            if decoded == text:
                break
            text = decoded
        _require("\x00" not in text and not re.search(r"%[a-fA-F0-9]{2}", text))
        _require(".." not in text.lstrip("#").replace("\\", "/").split("/"))
    else:
        _require(value is None or type(value) in (bool, int, float))


def _normalize(manifest):
    _require(type(manifest) is dict and set(manifest) == {"version", "tools"})
    _version(manifest["version"])
    _require(type(manifest["tools"]) is list and manifest["tools"])
    _check_json(manifest)
    tools = {}
    for tool in manifest["tools"]:
        _require(type(tool) is dict and TOOL_FIELDS <= tool.keys() <= TOOL_FIELDS | OPTIONAL)
        name = tool["name"]
        _require(type(name) is str and NAME.fullmatch(name) and name not in tools)
        for field in ("inputSchema", "outputSchema"):
            if field in tool:
                schema = tool[field]
                _require(type(schema) is dict and schema.get("type") == "object")
                _require(type(schema.get("properties", {})) is dict)
        _require(type(tool.get("annotations", {})) is dict)
        _require(all(type(tool.get(k, "")) is str for k in ("description", "title")))
        grants = tool["permissions"]
        _require(type(grants) is list and all(type(g) is str and GRANT.fullmatch(g) for g in grants))
        _require(len(grants) == len(set(grants)))
        tools[name] = dict(tool, permissions=sorted(grants))
    return {"version": manifest["version"], "tools": [tools[k] for k in sorted(tools)]}


def manifest_hash(manifest):
    """Hash the normalized manifest without changing the caller's objects."""
    return _digest(_normalize(manifest))


def _summary(manifest):
    normalized = _normalize(manifest)
    tools = normalized["tools"]
    schemas = [{k: v for k, v in t.items() if k != "permissions"} for t in tools]
    grants = [_digest([t["name"], p]) for t in tools for p in t["permissions"]]
    return {"version": normalized["version"], "manifest_sha256": _digest(normalized),
            "schema_sha256": _digest(schemas), "grants": sorted(grants)}


def _key(key):
    _require(type(key) is bytes and len(key) == 32)


def _mac(body, key):
    return hmac.new(key, _canonical(body), hashlib.sha256).hexdigest()


def _authenticate(record, key):
    _require(type(record) is dict and set(record) == RECORD_FIELDS)
    _require(type(record["sequence"]) is int and record["sequence"] > 0)
    _version(record["version"])
    _require(type(record["grants"]) is list)
    for value in (record["mac"], record["previous_sha256"], record["manifest_sha256"],
                  record["schema_sha256"], *record["grants"]):
        _require(type(value) is str and HEX.fullmatch(value))
    if record["format"] != FORMAT:
        raise Rejected("unsupported_format")
    body = {k: v for k, v in record.items() if k != "mac"}
    if not hmac.compare_digest(record["mac"], _mac(body, key)):
        raise Rejected("authentication_failed")
    _require(record["grants"] == sorted(set(record["grants"])))
    _require((record["sequence"] == 1) == (record["previous_sha256"] == ZERO))


def _check_scope(candidate, trusted):
    if not set(candidate["grants"]).issubset(trusted["grants"]):
        raise Rejected("permission_escalation")
    if not hmac.compare_digest(candidate["schema_sha256"], trusted["schema_sha256"]):
        raise Rejected("schema_drift")


def _link(candidate, key, previous):
    if previous is None:
        return 1, ZERO
    _authenticate(previous, key)
    before, after = _version(previous["version"]), _version(candidate["version"])
    if after < before:
        raise Rejected("downgrade")
    if after == before:
        raise Rejected("replay")
    _check_scope(candidate, previous)
    return previous["sequence"] + 1, _digest(previous)


def sign(manifest, key, previous=None):
    """Create a detached record. Supply the trusted head for every successor."""
    _key(key)
    summary = _summary(manifest)
    sequence, parent = _link(summary, key, previous)
    body = dict(summary, format=FORMAT, sequence=sequence, previous_sha256=parent)
    return dict(body, mac=_mac(body, key))


def verify(manifest, record, key, previous=None):
    """Return True on acceptance. Raise Rejected or ValueError on failure."""
    _key(key)
    _authenticate(record, key)
    actual = _summary(manifest)
    _check_scope(actual, record)
    if (actual["version"] != record["version"] or actual["grants"] != record["grants"]
            or not hmac.compare_digest(actual["manifest_sha256"], record["manifest_sha256"])):
        raise Rejected("manifest_mismatch")
    sequence, parent = _link(actual, key, previous)
    if record["sequence"] != sequence or not hmac.compare_digest(record["previous_sha256"], parent):
        raise Rejected("chain_mismatch")
    return True


def _unique(items):
    result = dict(items)
    _require(len(result) == len(items))
    return result


def _read_json(stream):
    raw = stream.read(MAX_INPUT + 1)
    _require(len(raw) <= MAX_INPUT)
    return json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)


def _run(args):
    _require(len(args) in (3, 5) and args[0] in ("sign", "verify"))
    flags = {args[i]: args[i + 1] for i in range(1, len(args), 2)}
    _require(len(flags) == len(args) // 2 and "--key-fd" in flags
             and set(flags) <= {"--key-fd", "--previous-fd"})
    descriptors = {k: int(v) for k, v in flags.items()}
    _require(all(fd >= 3 for fd in descriptors.values()))
    _require(len(set(descriptors.values())) == len(descriptors))
    with os.fdopen(descriptors["--key-fd"], "rb") as stream:
        key = stream.read(33)
    _key(key)
    previous = None
    if "--previous-fd" in descriptors:
        with os.fdopen(descriptors["--previous-fd"], "rb") as stream:
            previous = _read_json(stream)
        _require(type(previous) is dict)
    request = _read_json(sys.stdin.buffer)
    _require(type(request) is dict)
    if args[0] == "sign":
        _require(set(request) == {"manifest"})
        return sign(request["manifest"], key, previous)
    _require(set(request) == {"manifest", "record"})
    verify(request["manifest"], request["record"], key, previous)
    return {"status": "ok"}


def main(args):
    try:
        result = _run(args)
    except Rejected as err:
        print(json.dumps({"status": "rejected", "reason": str(err)}))
        return 1
    except (ValueError, TypeError, OSError, OverflowError, RecursionError):
        print('{"status":"error","reason":"invalid_input"}')
        return 2
    print(_canonical(result).decode("utf-8"))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
