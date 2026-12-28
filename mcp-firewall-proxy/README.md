# MCP firewall proxy

Wrap a trusted stdio MCP server with a local policy. Use Python 3.10+ on
a POSIX system. Only the standard library is needed.

## Run the demo

```sh
python3 -B mcp_firewall.py --config policy.example.json -- python3 -B echo_dummy_mcp.py
```

Send one UTF-8 JSON-RPC object per line. Try this call in the demo.

```json
{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"value":"hello"}}}
```

For another server, replace everything after `--` with its executable and
arguments. The proxy launches it directly. Keep stdout for MCP traffic and
collect stderr separately for JSONL audit events. Events carry a timestamp,
direction, decision and fixed reason. Raw identifiers, tool names, payloads
and child diagnostics are omitted.

## Policy

Start with an empty `tools` object and allow exact names as needed. The
example includes deliberate test failures. Replace its entries before use.
The proxy filters discovery and enforces each call, including notifications.

- `max_argument_bytes` counts compact UTF-8 JSON, including braces.
- `max_argument_depth` counts nested objects and arrays. The root counts as one.
- Each tool gets `max_calls` per sliding `window_seconds` in this process.
  Both are positive integers. Restarting clears the counters.

The proxy blocks suspicious requests and masks sensitive reply values.
It checks credential fields, common token patterns and traversal strings,
including percent-encoded forms. Detection is heuristic and can miss secrets
or mask legitimate content. Other MCP methods pass through content checks
without tool authorization. The child retains its environment and OS rights.

Use string or integer IDs. Batches are unsupported. Frames are capped at
4 MiB, with up to 1,024 pending requests per direction. A broken server
fails pending calls with `-32005`. After client EOF the proxy permits three
seconds for remaining replies.

Run the real subprocess tests with `python3 -B -m unittest -q test_firewall`.

## License

MIT/Apache-2.0 TBD owner selection
