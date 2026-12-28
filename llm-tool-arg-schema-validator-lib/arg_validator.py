"""Strict, closed schemas for JSON tool arguments. Uses only the standard library."""

import json
import math
import re


class ValidationError(ValueError):
    """A fixed reason code with no argument data."""


_TYPES = {
    "object": (dict,),
    "array": (list,),
    "string": (str,),
    "integer": (int,),
    "number": (int, float),
    "boolean": (bool,),
    "null": (type(None),),
}
_OPTIONS = {
    "object": {"properties", "required", "additionalProperties"},
    "array": {"items"},
    "string": {"minLength", "maxLength", "pattern", "enum"},
}
_UNSAFE = re.compile(r"[\x00-\x1f\x7f-\x9f\ud800-\udfff]")


def _clean_string(value):
    return type(value) is str and not _UNSAFE.search(value)


def _check_schema(rule):
    """Check all branches, including absent properties and empty array items."""
    kind = rule.get("type") if type(rule) is dict else None
    if type(kind) is not str or kind not in _TYPES:
        raise ValidationError("invalid_schema")
    if rule.keys() - {"type"} - _OPTIONS.get(kind, set()):
        raise ValidationError("invalid_schema")

    if kind == "object":
        props = rule.get("properties", {})
        required = rule.get("required", [])
        if (rule.get("additionalProperties") is not False
                or type(props) is not dict or not all(map(_clean_string, props))
                or type(required) is not list or not all(map(_clean_string, required))
                or len(set(required)) != len(required) or set(required) - props.keys()):
            raise ValidationError("invalid_schema")
        for child in props.values():
            _check_schema(child)
    elif kind == "array":
        _check_schema(rule.get("items"))
    elif kind == "string":
        low = rule.get("minLength", 0)
        high = rule.get("maxLength", low)
        if type(low) is not int or type(high) is not int or not 0 <= low <= high:
            raise ValidationError("invalid_schema")
        if "enum" in rule:
            choices = rule["enum"]
            if (type(choices) is not list or not choices or not all(map(_clean_string, choices))
                    or len(set(choices)) != len(choices)):
                raise ValidationError("invalid_schema")
        if "pattern" in rule:
            if type(rule["pattern"]) is not str:
                raise ValidationError("invalid_schema")
            re.compile(rule["pattern"])


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if not _clean_string(key):
            raise ValidationError("invalid_string")
        if key in result:
            raise ValidationError("duplicate_key")
        result[key] = value
    return result


def _finite(token):
    number = float(token)
    if not math.isfinite(number):
        raise ValidationError("non_finite")
    return number


def _check_depth(text, limit):
    # Bound nesting before the recursive decoder runs. Leave syntax to json.loads.
    depth = 0
    quoted = escaped = False
    for char in text:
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
                    raise ValidationError("too_deep")
            elif char in "]}":
                depth -= 1


def _check_value(value, rule):
    kind = rule["type"]
    if type(value) not in _TYPES[kind]:
        raise ValidationError("type_mismatch")
    if kind == "object":
        props = rule.get("properties", {})
        if value.keys() - props.keys():
            raise ValidationError("unexpected_property")
        if set(rule.get("required", [])) - value.keys():
            raise ValidationError("missing_property")
        for key, child in value.items():
            _check_value(child, props[key])
    elif kind == "array":
        for child in value:
            _check_value(child, rule["items"])
    elif kind == "string":
        if not _clean_string(value):
            raise ValidationError("invalid_string")
        if not rule.get("minLength", 0) <= len(value) <= rule.get("maxLength", math.inf):
            raise ValidationError("string_length")
        if "enum" in rule and value not in rule["enum"]:
            raise ValidationError("enum_mismatch")
        if "pattern" in rule and re.fullmatch(rule["pattern"], value) is None:
            raise ValidationError("pattern_mismatch")


def _decode(raw, max_bytes, max_depth):
    if type(raw) not in (str, bytes):
        raise ValidationError("invalid_input")
    if len(raw) > max_bytes:
        raise ValidationError("too_large")
    try:
        if type(raw) is bytes:
            raw = raw.decode("utf-8")
        elif len(raw.encode("utf-8")) > max_bytes:
            raise ValidationError("too_large")
        _check_depth(raw, max_depth)
        return json.loads(raw, object_pairs_hook=_unique_object,
                          parse_constant=_finite, parse_float=_finite)
    except ValidationError:
        raise
    except (ValueError, RecursionError, OverflowError):
        # Decoder errors may retain the entire input. Raise outside the handler.
        pass
    raise ValidationError("invalid_json")


def validate_args(raw, schema, *, max_bytes=16_384, max_depth=16):
    """Return a validated dict or raise ValidationError. The root counts as depth 1."""
    if any(type(n) is not int or n < 1 for n in (max_bytes, max_depth)):
        raise ValidationError("invalid_limits")
    value = _decode(raw, max_bytes, max_depth)
    try:
        _check_schema(schema)
        if schema["type"] != "object":
            raise ValidationError("invalid_schema")
        _check_value(value, schema)
        return value
    except ValidationError:
        raise
    except (re.error, ValueError, RecursionError, OverflowError):
        pass
    raise ValidationError("invalid_schema")
