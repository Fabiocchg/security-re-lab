"""Line-oriented MCP fixture with no tools or external actions."""

import argparse
import json
import sys
import time


def unique_object(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("Duplicate key")
    return obj


def reject_constant(token):
    raise ValueError("Invalid number")


def error(code, message, request_id=None):
    return {"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": message}}


def respond(request):
    if (not isinstance(request, dict) or request.get("jsonrpc") != "2.0"
            or not isinstance(request.get("method"), str)):
        return error(-32600, "Invalid Request")
    if "id" not in request:
        return None
    ident = request["id"]
    if type(ident) not in (int, str):
        return error(-32600, "Invalid Request")
    method = request["method"]
    params = request.get("params", {})
    if not isinstance(params, dict):
        return error(-32602, "Invalid params", ident)
    if method == "initialize":
        version = params.get("protocolVersion")
        if not isinstance(version, str) or not version:
            return error(-32602, "Invalid params", ident)
        result = {
            "protocolVersion": version,
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "dummy", "version": "1"},
        }
    elif method == "ping":
        result = {}
    elif method == "tools/list":
        result = {"tools": []}
    elif method == "tools/call":
        return error(-32602, "Unknown tool", ident)
    else:
        return error(-32601, "Method not found", ident)
    return {"jsonrpc": "2.0", "id": ident, "result": result}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fault", choices=("crash", "hang", "trace", "invalid", "exit", "silent"))
    fault = parser.parse_args().fault
    armed = False
    for line in sys.stdin.buffer:
        if armed:
            armed = False
            mode, fault = fault, None
            if mode == "crash":
                return 7
            if mode == "exit":
                return 0
            if mode == "hang":
                time.sleep(3600)
            if mode == "trace":
                print("Traceback (most recent call last):", file=sys.stderr, flush=True)
            if mode == "invalid":
                print("invalid response", flush=True)
                continue
            if mode == "silent":
                continue
        try:
            request = json.loads(line.decode("utf-8"), object_pairs_hook=unique_object,
                                 parse_constant=reject_constant)
        except (ValueError, RecursionError):
            reply = error(-32700, "Parse error")
        else:
            reply = respond(request)
            if reply is None:
                armed = bool(fault and request["method"] == "notifications/initialized")
                continue
        print(json.dumps(reply), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
