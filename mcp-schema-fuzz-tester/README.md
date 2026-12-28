# MCP JSON-RPC robustness tests

Python 3.10+ and the standard library. Run from this directory.

```sh
python3 -B mcp_fuzzer.py
python3 -B mcp_fuzzer.py --cmd dummy_mcp.py --seed sample --timeout 2
python3 -B -m unittest -v test_fuzzer
```

The default target, `dummy_mcp.py`, runs ten cases in fresh processes.
They cover malformed JSON, wrong types, deep objects, large strings, raw
NUL bytes, invalid UTF-8, duplicate keys, a missing ID, a single batch
of 17–32 requests, and an unknown tool. The fixture has no tools.

Omit `--seed` for a random 256-bit seed. Replay with the printed seed to
reproduce the input bytes and their short SHA-256 hashes. Each case checks
the expected reply or silence, a follow-up ping, and clean shutdown.

## Local compatibility check

```sh
python3 -B mcp_fuzzer.py --cmd "python3 -B dummy_mcp.py" --seed sample
```

Only the exact built-in name `dummy_mcp.py` selects the ten cases. A quoted
command runs a smoke check with MCP initialization (2025-06-18) and a
seeded ping. It runs directly without a shell. Use a trusted command.

The two-second default applies per session. A timeout kills the direct
child. The tester flags malformed replies, unexpected exits, and common
stack trace markers on either stream. A pass covers the observed run only.
Exit codes are 0 for success, 1 for a failed check, and 2 for invalid options.

## License

MIT/Apache-2.0 TBD owner selection
