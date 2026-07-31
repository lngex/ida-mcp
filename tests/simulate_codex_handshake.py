# -*- coding: utf-8 -*-
"""
Simulate the Codex streamable HTTP MCP handshake over a single kept-alive
connection, to reproduce the 'Transport channel closed' failure.
"""

import http.client
import json
import sys

PORT = 13337

conn = http.client.HTTPConnection("127.0.0.1", PORT, timeout=15)


def post(payload, accept="application/json, text/event-stream"):
    body = json.dumps(payload)
    headers = {
        "Content-Type": "application/json",
        "Accept": accept,
        "MCP-Protocol-Version": "2025-06-18",
        "Content-Length": str(len(body)),
    }
    conn.request("POST", "/mcp", body=body, headers=headers)
    resp = conn.getresponse()
    data = resp.read()
    print("STEP status=%s headers=%s" % (resp.status, dict(resp.getheaders())))
    print("STEP body=%s" % data[:400])
    return resp.status, data


def main():
    status, data = post({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "codex-sim", "version": "1"},
        },
    })
    print("INITIALIZE status=%d" % status)

    status, data = post({"jsonrpc": "2.0", "method": "notifications/initialized"})
    print("INITIALIZED status=%d" % status)

    status, data = post({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    print("TOOLS status=%d ok=%s" % (status, b'"tools"' in data))

    conn.close()
    print("HANDSHAKE-DONE")


main()
