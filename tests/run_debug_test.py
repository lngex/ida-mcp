# -*- coding: utf-8 -*-
"""Debug tools test in idat headless mode.

idat -A cannot drive the local Windows debugger's event pump, so starting a
live debug session is not possible here. We verify what works statically
(breakpoint set/remove, process listing) and confirm the debugger-dependent
tools fail with a clear error instead of a crash.
"""

import json
import os
import sys
PLUGIN_DIR = os.path.join(os.environ.get("APPDATA", ""), "Hex-Rays", "IDA Pro", "plugins")
if os.path.isdir(PLUGIN_DIR):
    sys.path.insert(0, PLUGIN_DIR)

import ida_dbg  # noqa: E402
import ida_ida  # noqa: E402
import ida_mcp  # noqa: E402

passed = 0
failed = 0


def check(name, cond, extra=""):
    global passed, failed
    if cond:
        passed += 1
        print("PASS %s" % name)
    else:
        failed += 1
        print("FAIL %s %s" % (name, extra))


def call_tool(name, arguments):
    payload = {
        "jsonrpc": "2.0",
        "id": 99,
        "method": "tools/call",
        "params": {"name": name, "arguments": arguments},
    }
    resp = ida_mcp._process_payload(payload)[0]
    assert "result" in resp, resp
    is_error = resp["result"].get("isError", False)
    content = resp["result"].get("content") or []
    text = content[0]["text"] if content else "{}"
    if is_error:
        return True, {"error": text}
    return False, json.loads(text)


def main():
    ea = ida_ida.inf_get_start_ea()

    # attach_process with no target lists running processes (works headless).
    err, procs = call_tool("attach_process", {})
    check("attach_process list", (not err) and isinstance(procs.get("processes"), list), repr(procs)[:200])

    # set_breakpoint works statically (IDA supports software breakpoints offline).
    err, bp = call_tool("set_breakpoint", {"ea": ea, "action": "set"})
    check("set_breakpoint", (not err) and bp.get("ok"), repr(bp)[:200])
    err, bp_rm = call_tool("set_breakpoint", {"ea": ea, "action": "remove"})
    check("set_breakpoint remove", (not err) and bp_rm.get("ok"), repr(bp_rm)[:200])

    # Debugger-dependent tools must fail cleanly (not crash) in headless mode.
    err, regs = call_tool("read_registers", {})
    check("read_registers clean error", err, repr(regs)[:200])

    err, mem = call_tool("read_debugger_memory", {"ea": ea, "size": 8})
    check("read_debugger_memory clean error", err, repr(mem)[:200])

    print("RESULT passed=%d failed=%d" % (passed, failed))
    sys.exit(1 if failed else 0)


main()
