# MCP manifest signer

Pin a reviewed tool set and check later releases using Python's standard
library. The detached record contains hashes, a version and a sequence
number. It carries no raw schemas, permission names or key.

```python
import secrets
from manifest_signer import sign, verify

key = secrets.token_bytes(32)
tool = {
    "name": "lookup",
    "inputSchema": {"type": "object", "properties": {}},
    "permissions": ["data:read"],
}
base = {"version": "1.0.0", "tools": [tool]}
head = sign(base, key)
verify(base, head, key)

update = {"version": "1.0.1", "tools": [dict(tool, permissions=[])]}
record = sign(update, key, previous=head)
verify(update, record, key, previous=head)
head = record
```

**Trust the first release separately.** Supply the last accepted record
from trusted storage for every successor. Advance it atomically only after
verification. Without that state, an old first release can be replayed.
Protect the same 32-byte key for the life of the chain. Anyone holding
it can sign. Start a separately reviewed chain for a new key or schema.

## What is checked

- Versions use three unsigned decimal components of up to nine digits
  each, without leading zeros. Each link must increase the version.
- Tools require a unique name, an object input schema and an explicit
  permissions list. Optional title, description, annotations and output
  schema are covered. Only local fragment references are accepted.
- Compact UTF-8 JSON uses sorted object keys, tools sorted by name and
  sorted grants per tool. Schema arrays retain order. SHA-256 binds the
  manifest and the complete preceding record. HMAC-SHA256 covers all
  record fields except the MAC itself.
- Grants can shrink. New or transferred grants, tool changes and schema
  drift are rejected. This checks declarations only. It cannot establish
  what a running server actually does.

## CLI

On POSIX, pass the raw key through inherited descriptor 3 and close the
writer. For successors, add `--previous-fd 4` with the trusted JSON record
on a separate descriptor. Never pass the key as a command argument.

```sh
python3 -B manifest_signer.py sign --key-fd 3
python3 -B manifest_signer.py verify --key-fd 3
```

Feed one JSON object on stdin with a `manifest` field. Verification also
requires `record`. Each JSON input is limited to 1 MiB. Exit 0 returns
the detached record or verification success, 1 means rejection and
2 means invalid input. The API raises `Rejected` or `ValueError`.

Run `python3 -B -m unittest -q test_manifest_signer` for the tests.

## License

MIT/Apache-2.0 TBD owner selection
