# XML guard

`parse_xml` accepts XML 1.0 as UTF-8 bytes or Python text. It returns an
ElementTree root or raises `XMLGuardError` without quoting the input.
It uses only the Python standard library.

```python
from xml_guard import parse_xml

root = parse_xml(b"<order><qty>3</qty></order>", max_bytes=4096, max_depth=8)
assert root.findtext("qty") == "3"
```

The defaults are 256 KiB and 64 levels, counting the root as level 1.
Callers can lower either limit. Namespace identifiers are limited to
256 characters to bound the cost of expanding prefixed names.

The parser rejects DTDs before entity expansion, XInclude namespace
declarations, processing instructions, and attributes named
`schemaLocation` or `noNamespaceSchemaLocation` in any namespace.
It never fetches external resources. Treat links in ordinary text and
attributes as untrusted if another component uses them later.

Run `python3 -EBS -m unittest test_xml_guard` to check the guard.

MIT/Apache-2.0 TBD owner selection
