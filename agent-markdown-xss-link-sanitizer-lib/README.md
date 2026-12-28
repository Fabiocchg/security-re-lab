# Markdown link sanitizer

Filter Markdown with inline HTML using only the Python standard library.

```python
from md_sanitizer import sanitize

assert sanitize("Read [this](data:text/plain,hidden).") == "Read this."
assert sanitize("<script>hidden</script>Hello") == "Hello"
```

`sanitize(text)` accepts a string up to 65,536 UTF-8 bytes. Invalid Unicode
or excess size raises `ValueError`. Other input types raise `TypeError`.

The filter keeps simple `https://` links and rebuilds HTML anchors with only
their approved destination. It drops other tags, event handlers, and the
contents of scripts, frames, objects, styles, templates, SVG and MathML.
Blocked links normally keep their labels. Malformed markup can discard the
remaining text. If removal creates new unsafe markup, the result is empty.

This is a conservative Markdown subset. Titles, relative links and complex
markup can lose formatting. Plain text and labels remain visible. Apply
output sanitization after rendering if you serve HTML.

Run `python3 -B -m unittest test_md_sanitizer` to check the filter.

MIT/Apache-2.0 TBD owner selection
