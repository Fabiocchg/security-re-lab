"""Offline, fail-closed checks for a single model response."""

import json
import math
import re
import unicodedata
from typing import NamedTuple


class Result(NamedTuple):
    decision: str
    value: object = None
    reason: str = ""


_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,63}")
_ACTION = re.compile(r"cmd|command|shell|exec|script|argv|url|uri", re.I)
_DATA = re.compile(r"[\w., /-]+")
_UNSAFE = re.compile(
    r"[;&|`$<>\\~]|%[0-9a-f]{2}|//|(?<![\w.-])/|(?<!\.)\.\.(?:/|\s|$)"
    r"|\b(?:[a-z]:/|www\.|(?:https?|ftp|file|data|javascript|mailto):)"
    r"|^\s*(?:bash|sh|dash|zsh|fish|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh|python[.\d]*|"
    r"perl|ruby|node|eval|exec|env|echo|printf|cat|ls|id|whoami|curl|wget|"
    r"rm|mv|cp|chmod|touch|mkdir|sudo|pwd)(?:\s|$)"
    r"|^\s*[\w.-]+\s+--?\w",
    re.I,
)
_LABEL = re.compile(
    r"pass(?:word|wd|phrase)|pwd|api[ _-]?key|(?:access|refresh|auth)?[ _-]?token|"
    r"secret|private[ _-]?key|authorization|cookie|email|phone|ssn",
    re.I,
)
_PRIVATE = re.compile(
    r"\S@\S|(?:\d[ ().+-]*){8}\d|\b(?:bearer|basic)\s+\S"
    r"|(?:sk-|gh[pousr]_|github_pat_|xox[baprs]-|AKIA|ASIA)[\w-]{8,}"
    r"|\beyJ[\w-]+\.[\w-]+\.[\w-]+|-----BEGIN [A-Z ]*PRIVATE KEY-----"
    rf"""|(?:{_LABEL.pattern})(?:["']?\s*[:=]|\s+\S)""",
    re.I,
)
_TYPES = {
    "string": (str,), "boolean": (bool,), "integer": (int,),
    "number": (int, float), "null": (type(None),),
}


def _unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError
    return obj


def _number(token):
    number = float(token)
    if not math.isfinite(number):
        raise ValueError
    return number


def _too_deep(source, limit):
    # Bound nesting before the decoder allocates the tree. JSON decides syntax.
    depth = 0
    quoted = escaped = False
    for char in source:
        if escaped:
            escaped = False
        elif quoted and char == "\\":
            escaped = True
        elif char == '"':
            quoted = not quoted
        elif not quoted:
            if char in "[{":
                depth += 1
                if depth > limit:
                    return True
            elif char in "]}":
                depth -= 1
    return False


def _schema_ok(schema):
    """Accept only the documented closed subset of JSON Schema."""
    if type(schema) is not dict or type(schema.get("type")) is not str:
        return False
    kind = schema["type"]
    if kind == "array":
        return schema.keys() == {"type", "items"} and _schema_ok(schema["items"])
    if kind != "object":
        return kind in _TYPES and schema.keys() == {"type"}
    props, required = schema.get("properties"), schema.get("required")
    return (
        schema.keys() == {"type", "properties", "required", "additionalProperties"}
        and schema["additionalProperties"] is False
        and type(props) is dict and type(required) is list
        and all(type(k) is str and _NAME.fullmatch(k) and not _ACTION.fullmatch(k)
                and _schema_ok(v) for k, v in props.items())
        and all(type(k) is str for k in required)
        and len(set(required)) == len(required)
        and props.keys() >= set(required)
    )


def _matches(value, schema):
    kind = schema["type"]
    if kind == "object":
        props = schema["properties"]
        return (
            type(value) is dict
            and props.keys() >= value.keys() >= set(schema["required"])
            and all(_matches(v, props[k]) for k, v in value.items())
        )
    if kind == "array":
        return type(value) is list and all(_matches(v, schema["items"]) for v in value)
    return type(value) in _TYPES[kind]


def _parts(value):
    if type(value) is dict:
        for key, child in value.items():
            yield key, True
            yield from _parts(child)
    elif type(value) is list:
        for child in value:
            yield from _parts(child)
    else:
        yield value, False


def gate(raw, *, tools=None, plain_text=False, max_bytes=16384, max_depth=8):
    """Return a Result. Only ALLOW with a validated tool envelope permits dispatch."""
    if (type(max_bytes) is not int or max_bytes < 1 or type(max_depth) is not int
            or not 1 <= max_depth <= 64 or type(plain_text) is not bool):
        return Result("BLOCK", reason="limits")
    if type(raw) not in (str, bytes) or not raw:
        return Result("BLOCK", reason="input")
    try:
        if len(raw) > max_bytes or (type(raw) is str and len(raw.encode()) > max_bytes):
            return Result("BLOCK", reason="size")
        source = raw.decode() if type(raw) is bytes else raw
        tool_call = False
        if plain_text:
            value = source
        else:
            if _too_deep(source, max_depth):
                return Result("BLOCK", reason="depth")
            value = json.loads(source, object_pairs_hook=_unique,
                               parse_float=_number, parse_constant=_number)
            if type(value) is not dict:
                return Result("BLOCK", reason="schema")
            if value.keys() == {"tool", "arguments"}:
                name = value["tool"]
                if (type(name) is not str or not _NAME.fullmatch(name)
                        or _ACTION.fullmatch(name) or type(tools) is not dict
                        or name not in tools):
                    return Result("BLOCK", reason="tool")
                schema = tools[name]
                if (not _schema_ok(schema) or schema["type"] != "object"
                        or not _matches(value["arguments"], schema)):
                    return Result("BLOCK", reason="schema")
                tool_call = True
            elif value.keys() != {"text"} or type(value["text"]) is not str:
                return Result("BLOCK", reason="schema")

        sensitive = invalid_data = False
        for part, is_key in _parts(value):
            if is_key:
                # Schema keys are fixed identifiers, never command arguments.
                if _LABEL.search(part) or _PRIVATE.search(part):
                    sensitive = True
                continue
            text = unicodedata.normalize("NFKC", str(part))
            if any(unicodedata.category(c) in {"Cc", "Cf", "Cs", "Zl", "Zp"} for c in text):
                return Result("BLOCK", reason="control")
            if _UNSAFE.search(text):
                return Result("BLOCK", reason="unsafe")
            if _PRIVATE.search(text):
                sensitive = True
            if tool_call and type(part) is str and (
                    not _DATA.fullmatch(text) or text.lstrip().startswith("-")):
                invalid_data = True
        if sensitive:
            # One field can repeat a secret from another. Retain no fragments.
            return Result("REDACT", "[REDACTED]", "sensitive")
        if invalid_data:
            return Result("BLOCK", reason="argument")
        return Result("ALLOW", value)
    except (ValueError, RecursionError, OverflowError):
        return Result("BLOCK", reason="malformed")
