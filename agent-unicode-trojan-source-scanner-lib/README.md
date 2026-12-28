# Unicode Guard

A Python standard-library scanner for suspicious characters in source text.
It checks the entire input, including comments and strings.

```python
from unicode_guard import MAX_BYTES, scan

for hit in scan("p\u0430y\u200b"):
    print(hit.line, hit.col, hit.codepoint)
# 1 2 U+0430
# 1 4 U+200B
```

Findings contain only the one-based line, column and original code point.
Columns count Unicode code points, including one per tab. CR, LF and CRLF
each start a new line.

`scan` accepts text or strict UTF-8 bytes. The default and maximum size is
1 MiB. Lower it with `max_bytes`. Invalid encoding, an invalid limit or
oversized input raises `ValueError` before the iterator is returned.
For a binary stream, pass `stream.read(MAX_BYTES + 1)` to detect overflow.

The scanner flags bidi overrides and isolates (Trojan Source, CVE-2021-42574),
zero-width characters, variation selectors, format controls,
line and paragraph separators, and control characters except tab, CR and LF.
It also flags selected Greek and Cyrillic lookalikes in Python-style
identifiers mixing Latin, Greek or Cyrillic. This heuristic can miss other
lookalikes. Legitimate text, including emoji, can trigger findings.

Run tests with `python3 -B -m unittest test_unicode_guard`.

## License

MIT/Apache-2.0 TBD owner selection
