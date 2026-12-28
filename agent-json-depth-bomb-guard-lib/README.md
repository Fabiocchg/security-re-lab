# JSON Guard

Decode one JSON document with Python's standard library. Pass a `str`, UTF-8
`bytes`, or UTF-8 `bytearray`. Rejections raise `JSONGuardError` (a `ValueError`)
with a fixed reason and no input text.

```python
from json_guard import JSONGuardError, loads

try:
    record = loads(b'{"items":[1,2]}', max_depth=4, max_array_items=20)
except JSONGuardError:
    record = None
```

| Keyword | Inclusive default | What counts |
| --- | ---: | --- |
| `max_bytes` | 1,048,576 | Entire UTF-8 input, including whitespace |
| `max_depth` | 64 | Open arrays and objects, with scalars alone at depth 0 |
| `max_string_length` | 16,384 | Decoded code points per string, including keys |
| `max_array_items` | 10,000 | Elements per array |
| `max_object_keys` | 1,000 | Keys per object |

Use nonnegative integer limits. The parser checks depth and container sizes
before reading another child. It decodes individual strings within the input
byte budget before checking their length. Number tokens are capped at 1,024
characters. Duplicate decoded keys, control characters in keys, unpaired
surrogates, non-finite numbers, and trailing data are rejected.

Run `python3 -B -m unittest test_json_guard`.

License — MIT/Apache-2.0 TBD owner selection
