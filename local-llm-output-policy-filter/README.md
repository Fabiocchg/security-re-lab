# Local output gate

Check one model response before handing it to a tool. Python standard library
only. The gate never logs input or executes a tool.

```python
from output_gate import gate

tools = {
    "lookup": {
        "type": "object",
        "properties": {"query": {"type": "string"}},
        "required": ["query"],
        "additionalProperties": False,
    }
}
raw = '{"tool":"lookup","arguments":{"query":"blue book"}}'
result = gate(raw, tools=tools)
assert result.decision == "ALLOW"
assert result.value["arguments"] == {"query": "blue book"}
```

Only dispatch an `ALLOW` result containing a tool call. Use the returned
object directly. A `REDACT` result replaces the entire value with
`[REDACTED]` to cover repeated secrets. A `BLOCK` result has no payload.
Both return a fixed reason code. Keep the original input out of logs.

- Pass a string or UTF-8 bytes. Defaults are `max_bytes=16384` and
  `max_depth=8` (1–64, counting the root object and each nested container).
- JSON must contain exactly `tool` and `arguments`, or just `text` with a
  string value. Use `plain_text=True` only for display. Parsing never falls
  back to text. Duplicate keys and nonfinite numbers are rejected.
- Supply a trusted, case-sensitive tool map. By default no tools are allowed.
  The JSON Schema subset supports closed objects as shown, arrays with
  `items`, and `string`, `integer`, `number`, `boolean`, and `null` types.
  Unsupported keywords fail closed. Use simple identifiers for names.
- Checks cover common commands, shell operators, URLs, path escapes,
  credential labels, token formats, email addresses and long digit patterns.
  Tool strings allow letters, numbers, underscores, spaces, dots, commas,
  slashes and hyphens, with no leading option flags.

Pattern checks can miss sensitive data or reject harmless text. Use
data-only tools, keep arguments out of shells and enforce filesystem
boundaries in the tool itself.

Run `python3 -B -S -m unittest test_output_gate`.

## License

MIT/Apache-2.0 TBD owner selection
