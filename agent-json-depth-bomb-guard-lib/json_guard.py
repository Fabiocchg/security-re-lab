"""Strict, bounded JSON decoding using only the Python standard library."""

import json
import math
import re

__all__ = ["JSONGuardError", "loads"]

_SPACE = re.compile(r"[ \t\r\n]*")
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_SURROGATE = re.compile(r"[\ud800-\udfff]")


class JSONGuardError(ValueError):
    """A fixed rejection reason with no input text or decoder exception."""


def _number(token):
    if len(token) > 1024:
        raise JSONGuardError("number too long")
    if token.lstrip("-").isdigit():
        return int(token)
    value = float(token)
    if not math.isfinite(value):
        raise JSONGuardError("non-finite number")
    return value


_SCALAR = json.JSONDecoder(parse_int=_number, parse_float=_number, parse_constant=_number)


def _decode(payload, limit):
    if type(payload) is bytearray:
        # Check and decode the same bounded snapshot even if the caller resizes it.
        payload = payload[:limit + 1]
    elif type(payload) is not str and type(payload) is not bytes:
        raise JSONGuardError("invalid input type")
    # Check the cheap lower bound before making any encoding or decoding copy.
    if len(payload) > limit:
        raise JSONGuardError("payload too large")
    if type(payload) is str:
        if len(payload.encode("utf-8")) > limit:
            raise JSONGuardError("payload too large")
        return payload
    return payload.decode("utf-8")


def _parse(text, max_depth, max_string_length, max_array_items, max_object_keys):
    def skip(pos):
        return _SPACE.match(text, pos).end()

    def expect(pos, delimiter):
        if not text.startswith(delimiter, pos):
            raise JSONGuardError("invalid JSON")
        return skip(pos + 1)

    def read_value(pos, depth):
        # Only scalars reach the standard decoder. Never recurse into containers.
        if text.startswith(("[", "{"), pos):
            if depth >= max_depth:
                raise JSONGuardError("nesting too deep")
            return ([] if text[pos] == "[" else {}), pos + 1
        value, end = _SCALAR.raw_decode(text, pos)
        if isinstance(value, str):
            if len(value) > max_string_length:
                raise JSONGuardError("string too long")
            if _SURROGATE.search(value):
                raise JSONGuardError("invalid Unicode")
        return value, end

    root, pos = read_value(skip(0), 0)
    stack = [root] if isinstance(root, (list, dict)) else []
    while stack:
        parent = stack[-1]
        is_object = isinstance(parent, dict)
        pos = skip(pos)
        if text.startswith("}" if is_object else "]", pos):
            stack.pop()
            pos += 1
            continue
        if parent:
            pos = expect(pos, ",")

        if is_object:
            if len(parent) >= max_object_keys:
                raise JSONGuardError("too many keys")
            if not text.startswith('"', pos):
                raise JSONGuardError("invalid JSON")
            key, pos = read_value(pos, len(stack))
            if _CONTROL.search(key):
                raise JSONGuardError("control character in key")
            if key in parent:
                raise JSONGuardError("duplicate key")
            pos = expect(skip(pos), ":")
        elif len(parent) >= max_array_items:
            raise JSONGuardError("too many items")

        child, pos = read_value(pos, len(stack))
        if is_object:
            parent[key] = child
        else:
            parent.append(child)
        if isinstance(child, (list, dict)):
            stack.append(child)

    if skip(pos) != len(text):
        raise JSONGuardError("trailing data")
    return root


def loads(payload, *, max_bytes=1_048_576, max_depth=64, max_string_length=16_384,
          max_array_items=10_000, max_object_keys=1_000):
    """Decode one UTF-8 document. Limits are inclusive, nonnegative integers."""
    limits = (max_bytes, max_depth, max_string_length, max_array_items, max_object_keys)
    try:
        if any(type(n) is not int or n < 0 for n in limits):
            raise JSONGuardError("invalid limit")
        return _parse(_decode(payload, max_bytes), *limits[1:])
    except JSONGuardError as exc:
        reason = exc.args[0]
    except (ValueError, OverflowError, RecursionError):
        reason = "invalid JSON"
    # Leave the handler before raising. Decoder exceptions can retain the document
    # through __context__ even when exception chaining is suppressed.
    del payload
    raise JSONGuardError(reason)
