"""Local test peer. Its deliberate failures exercise the proxy boundary."""

import json
import sys


def send(**fields):
    print(json.dumps({"jsonrpc": "2.0", **fields}, ensure_ascii=False), flush=True)


def content(text):
    return {"content": [{"type": "text", "text": text}]}


def main():
    waiting = None
    marker = "fixture-canary"
    for line in sys.stdin.buffer:
        msg = json.loads(line)
        if "id" not in msg:
            continue
        key = msg["id"]
        method = msg.get("method")
        params = msg.get("params", {})
        if method is None:
            if key == "check" and waiting is not None:
                send(id=waiting, result=content("ack" if "result" in msg else "rejected"))
                waiting = None
            continue
        if method == "initialize":
            result = {"protocolVersion": params.get("protocolVersion", "2025-03-26"),
                      "capabilities": {"tools": {}},
                      "serverInfo": {"name": "fixture", "version": "1"}}
        elif method == "ping":
            result = {}
        elif method == "tools/list":
            result = {"tools": [{"name": name, "inputSchema": {"type": "object"}}
                                for name in ("echo", "emit", "crash", "hidden")]}
        elif method == "tools/call":
            name = params["name"]
            args = params.get("arguments", {})
            if name == "crash":
                print(marker, file=sys.stderr)
                return 7
            if name == "echo":
                result = dict(content(json.dumps(args, ensure_ascii=False)), structuredContent=args)
            elif name == "emit":
                sample = args.get("sample")
                secret = "Bearer " + marker
                result = content("ok")
                if sample == "secret":
                    result = content(secret)
                elif sample == "path":
                    result = content(".." + chr(47) + marker)
                elif sample == "key":
                    result["structuredContent"] = {"api_key": marker}
                elif sample == "embedded":
                    result = content(json.dumps({"password": marker}))
                elif sample == "field":
                    send(id=key, result=result, **{secret: marker})
                    continue
                elif sample == "notification":
                    send(method="notifications/message", params={"level": "info", "data": secret})
                elif sample == "error":
                    send(id=key, error={"code": -32603, "message": secret,
                                       "data": {"accessToken": marker}})
                    continue
                elif sample == "stderr":
                    print(marker, file=sys.stderr, flush=True)
                elif sample == "malformed":
                    print("{" + marker, flush=True)
                    continue
                elif sample == "request":
                    waiting = key
                    send(id="check", method="ping")
                    continue
            else:
                result = content("unlisted")
        else:
            send(id=key, error={"code": -32601, "message": "Method not found"})
            continue
        send(id=key, result=result)
    return 0


if __name__ == "__main__":
    sys.exit(main())
