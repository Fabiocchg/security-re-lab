# Strict JSON tool arguments

Validate raw LLM tool arguments before calling a tool. Python standard library only.
Pass JSON text or UTF-8 bytes so the decoder can detect duplicate keys.

```python
from arg_validator import validate_args

schema = {
    "type": "object",
    "additionalProperties": False,
    "properties": {
        "label": {"type": "string", "maxLength": 24, "pattern": "[a-z]+"},
        "count": {"type": "integer"},
    },
    "required": ["label"],
}
args = validate_args('{"label":"oak","count":2}', schema)
assert args == {"label": "oak", "count": 2}
```

Success returns a dictionary. On refusal, `ValidationError` carries a fixed reason
code without argument names or values. Defaults are `max_bytes=16384` (UTF-8)
and `max_depth=16` (objects and arrays, root object at depth 1).

Every schema needs a `type`. Objects require `additionalProperties: false`
and support `properties` and `required`. Arrays require one `items` schema.
Strings support `minLength` and `maxLength` in Unicode code points, exact
`enum` membership and Python `pattern` full matches. Use trusted schemas with
bounded patterns. Python regular expressions have no match timeout.

Other types are `integer`, `number`, `boolean` and `null`. Booleans never count
as numbers. Integers require integer syntax. Unsupported keywords, non-finite
numbers, control characters in keys or strings, and lone surrogates fail validation.

Run `python3 -B -m unittest test_arg_validator`.

MIT/Apache-2.0 TBD owner selection
