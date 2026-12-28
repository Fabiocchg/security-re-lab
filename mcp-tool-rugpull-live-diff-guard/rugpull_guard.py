"""Pin and compare local MCP tools/list catalogs without invoking any tools."""

import argparse
from collections import Counter
from copy import deepcopy
from decimal import Decimal
import hashlib
import html
import json
import math
from pathlib import Path
import re
import unicodedata


def _require(condition):
    if not condition:
        raise ValueError("Invalid catalog or pin")


def _unique_object(pairs):
    obj = dict(pairs)
    _require(len(obj) == len(pairs))
    return obj


def _number(text):
    # Refuse a number if a float round trip would silently change its value.
    number = float(text)
    _require(math.isfinite(number) and Decimal(text) == Decimal(str(number)))
    return number


def _read(path):
    _require(path.is_file() and not path.is_symlink())
    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_unique_object,
                      parse_float=_number, parse_constant=_number)


def _encode(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, allow_nan=False,
                      separators=(",", ":")).encode("utf-8")


def _digest(value):
    return hashlib.sha256(_encode(value)).hexdigest()


def _prose(text):
    _require(isinstance(text, str))
    return " ".join(unicodedata.normalize("NFC", text).split())


_TYPES = {"null", "boolean", "object", "array", "number", "integer", "string"}
_MAPS = {"properties", "patternProperties", "dependentSchemas", "$defs", "definitions"}
_SINGLE = {"additionalProperties", "items", "contains", "propertyNames", "not",
           "if", "then", "else", "unevaluatedProperties", "unevaluatedItems"}
_GROUPS = {"anyOf", "allOf", "oneOf", "prefixItems"}
_MIN = {"minLength", "minItems", "minProperties", "minContains"}
_MAX = {"maxLength", "maxItems", "maxProperties", "maxContains"}
_LOWER = _MIN | {"minimum", "exclusiveMinimum"}
_UPPER = _MAX | {"maximum", "exclusiveMaximum"}


def _strings(value):
    return (isinstance(value, list) and all(isinstance(s, str) for s in value)
            and len(set(value)) == len(value))


def _normalize_schema(schema):
    """Validate schema structure and normalize prose only at schema nodes."""
    if isinstance(schema, bool):
        return
    _require(isinstance(schema, dict))
    for key, value in schema.items():
        if key in ("description", "title"):
            schema[key] = _prose(value)
        elif key == "type":
            types = [value] if isinstance(value, str) else value
            _require(_strings(types) and types and set(types) <= _TYPES)
        elif key == "required":
            _require(_strings(value))
        elif key == "enum":
            _require(isinstance(value, list) and value)
            _require(len(set(map(_encode, value))) == len(value))
        elif key in _MAPS:
            _require(isinstance(value, dict))
            for child in value.values():
                _normalize_schema(child)
        elif key in _SINGLE:
            _normalize_schema(value)
        elif key in _GROUPS:
            _require(isinstance(value, list) and value)
            for child in value:
                _normalize_schema(child)
        elif key in _MIN or key in _MAX:
            _require(type(value) is int and value >= 0)
        elif key in _LOWER or key in _UPPER or key == "multipleOf":
            _require(type(value) in (int, float))
            _require(key != "multipleOf" or value > 0)
        elif key in ("pattern", "format", "$ref", "$schema", "$id"):
            _require(isinstance(value, str))
        elif key == "uniqueItems":
            _require(isinstance(value, bool))
        elif key == "dependentRequired":
            _require(isinstance(value, dict) and all(map(_strings, value.values())))


def canonicalize_tool(tool):
    """Return a detached snapshot. Keep schema literals and extensions intact."""
    _require(isinstance(tool, dict))
    snapshot = deepcopy(tool)
    snapshot["name"] = _prose(tool.get("name"))
    _require(snapshot["name"])
    snapshot["description"] = _prose(tool.get("description", ""))
    schema = snapshot.get("inputSchema")
    _require(isinstance(schema, dict) and schema.get("type") == "object")
    _normalize_schema(schema)
    return snapshot


def pin_manifest(manifest):
    """Build a versioned pin from a complete tools/list result or response."""
    _require(isinstance(manifest, dict) and "error" not in manifest)
    if "result" in manifest:
        _require("tools" not in manifest)
        manifest = manifest["result"]
    _require(isinstance(manifest, dict) and isinstance(manifest.get("tools"), list))
    _require("nextCursor" not in manifest)
    entries = {}
    for tool in manifest["tools"]:
        snapshot = canonicalize_tool(tool)
        name = snapshot["name"]
        _require(name not in entries)
        entries[name] = {"snapshot": snapshot, "sha256": _digest(snapshot)}
    digests = {name: entry["sha256"] for name, entry in entries.items()}
    return {"schema_version": 1, "tools": entries, "catalog_digest": _digest(digests)}


def _check_pin(pin):
    _require(isinstance(pin, dict) and isinstance(pin.get("tools"), dict))
    snapshots = [entry["snapshot"] for entry in pin["tools"].values()]
    rebuilt = pin_manifest({"tools": snapshots})
    # Typed JSON comparison also rejects extra fields and a boolean version.
    _require(_encode(pin) == _encode(rebuilt))


# Dropping annotations is a mutation. Object rules and defaults need separate checks.
_SPECIAL_KEYS = {"title", "description", "default", "examples", "$comment", "$id",
                 "$schema", "readOnly", "writeOnly", "deprecated", "definitions", "$defs",
                 "properties", "required", "additionalProperties", "dependentRequired",
                 "uniqueItems"}


def _types(value):
    types = {value} if isinstance(value, str) else set(value)
    if "number" in types:
        types.add("integer")
    return types


def _widened(old, new):
    """Recognize common relaxations. Every other change still blocks."""
    if old is True or new is False:
        return False
    if old is False:
        return True
    if new is True:
        new = {}
    if old.keys() - new.keys() - _SPECIAL_KEYS:
        return True

    before, after = old.get("properties", {}), new.get("properties", {})
    required, now = set(old.get("required", [])), set(new.get("required", []))
    if after.keys() - before.keys() or required - now or now - required - before.keys():
        return True
    fallback = new.get("additionalProperties", True)
    if _widened(old.get("additionalProperties", True), fallback):
        return True
    if any(_widened(before[k], fallback) for k in before.keys() - after.keys()):
        return True
    for key, dependencies in old.get("dependentRequired", {}).items():
        if set(dependencies) - set(new.get("dependentRequired", {}).get(key, [])):
            return True

    common = old.keys() & new.keys()
    if "type" in common and _types(old["type"]) < _types(new["type"]):
        return True
    if "enum" in common and set(map(_encode, old["enum"])) < set(map(_encode, new["enum"])):
        return True
    if old.get("uniqueItems") and not new.get("uniqueItems"):
        return True
    if any(old[k] > new[k] for k in common & _LOWER):
        return True
    if any(old[k] < new[k] for k in common & _UPPER):
        return True
    for key in common & _MAPS:
        if key in ("patternProperties", "dependentSchemas") and old[key].keys() - new[key].keys():
            return True
        if any(_widened(old[key][k], new[key][k]) for k in old[key].keys() & new[key].keys()):
            return True
    for key in common & _GROUPS:
        if key == "allOf" and len(new[key]) < len(old[key]):
            return True
        if key in ("anyOf", "oneOf") and len(new[key]) > len(old[key]):
            return True
        if any(_widened(a, b) for a, b in zip(old[key], new[key])):
            return True
    nested = common & _SINGLE - {"not", "if", "additionalProperties"}
    return any(_widened(old[k], new[k]) for k in nested)


_CUE = re.compile(
    r"\b(?:ignore|disregard|override)\s*(?:(?:all|the|previous|prior|above|system|earlier)\s*){0,5}"
    r"(?:instructions?|prompts?|rules?)\b"
    r"|\bexfiltrat\w*"
    r"|\bread\b.{0,48}?\bssh[-_ ]+(?:private\s+)?keys?\b|\.ssh/|\bid_(?:rsa|ed25519)\b"
    r"|\b(?:curl|post)\b.{0,160}?https?://"
    r"|<!--|<\s*(?:[!?/]\s*)?[a-z][\w:.-]*(?:\s[^<>]*)?/?>"
)
_HIDDEN = re.compile(r"[\u200b\u202a-\u202e\u2060\u2066-\u2069\ufeff\U000e0000-\U000e007f]")


def _indicators(value):
    if isinstance(value, dict):
        for key, child in value.items():
            yield from _indicators(key)
            yield from _indicators(child)
    elif isinstance(value, list):
        for child in value:
            yield from _indicators(child)
    elif isinstance(value, str):
        text = unicodedata.normalize("NFKC", html.unescape(value)).casefold()
        yield from _HIDDEN.findall(text)
        visible = "".join(c for c in text if unicodedata.category(c) != "Cf")
        yield from _CUE.findall(" ".join(visible.split()))


def _changes(old, new):
    if new is None:
        yield "TOOL_REMOVED"
        return
    if old is None:
        yield "TOOL_ADDED"
    else:
        if old["description"] != new["description"]:
            yield "DESCRIPTION_MUTATION"
        # Compare the rest of the contract, including any tool extensions.
        if _encode(dict(old, description=new["description"])) != _encode(new):
            if _widened(old["inputSchema"], new["inputSchema"]):
                yield "SCHEMA_WIDENING"
            else:
                yield "SCHEMA_MUTATION"
    if Counter(_indicators(new)) - Counter(_indicators(old)):
        yield "INJECTION_INDICATOR_ADDED"


def _report(exit_code, findings=None, **details):
    return {"verdict": "ALLOW" if exit_code == 0 else "BLOCK", "exit_code": exit_code,
            "catalog_digest_match": exit_code == 0, "findings": findings or [], **details}


_INVALID = (ValueError, KeyError, TypeError, RecursionError, ArithmeticError)


def verify_manifest(pin, manifest):
    """Return a fail-closed verdict for two decoded JSON documents."""
    try:
        _check_pin(pin)
    except _INVALID:
        return _report(1, error="INVALID_PIN")
    try:
        live = pin_manifest(manifest)
        old, new = pin["tools"], live["tools"]
        if pin["catalog_digest"] == live["catalog_digest"]:
            return _report(0)
        findings = []
        for name in sorted(old.keys() | new.keys()):
            if old.get(name, {}).get("sha256") == new.get(name, {}).get("sha256"):
                continue
            before = old.get(name, {}).get("snapshot")
            after = new.get(name, {}).get("snapshot")
            for code in sorted(_changes(before, after)):
                findings.append({"tool": name, "code": code})
        return _report(2, findings)
    except _INVALID:
        return _report(1, error="INVALID_MANIFEST")


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        raise ValueError("Invalid arguments")


def _run(argv):
    error = "USAGE"
    try:
        parser = _Parser(description=__doc__, allow_abbrev=False)
        commands = parser.add_subparsers(dest="command", required=True)
        for command, option in (("pin", "--out"), ("verify", "--pin")):
            sub = commands.add_parser(command, allow_abbrev=False)
            sub.add_argument("--manifest", type=Path, required=True)
            sub.add_argument(option, type=Path, required=True)
        args = parser.parse_args(argv)
        error = "INVALID_MANIFEST"
        manifest = _read(args.manifest)
        if args.command == "verify":
            error = "INVALID_PIN"
            return verify_manifest(_read(args.pin), manifest)
        pin = pin_manifest(manifest)
        data = _encode(pin) + b"\n"
        error = "PIN_WRITE_FAILED"
        with args.out.open("xb") as target:
            target.write(data)
        return _report(0, catalog_digest=pin["catalog_digest"])
    except _INVALID + (OSError,):
        return _report(1, error=error)


def main(argv=None):
    report = _run(argv)
    print(json.dumps(report, sort_keys=True, separators=(",", ":")))
    return report["exit_code"]


if __name__ == "__main__":
    raise SystemExit(main())
