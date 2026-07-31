# -*- coding: utf-8 -*-
"""
Headless end-to-end test: started by idat.exe with -S. Loads the plugin,
talks to the MCP HTTP endpoint like a real client, and prints PASS/FAIL.
"""

import json
import os
import socket
import sys
import urllib.request

PLUGIN_DIR = os.environ.get(
    "IDA_MCP_PLUGIN_DIR",
    os.path.join(os.environ.get("APPDATA", ""), "Hex-Rays", "IDA Pro", "plugins"),
)
def _probe(port):
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.5) as s:
            s.sendall(b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            return b'"ok": true' in s.recv(4096)
    except Exception:
        return False


if PLUGIN_DIR and os.path.isdir(PLUGIN_DIR):
    sys.path.insert(0, PLUGIN_DIR)
import ida_mcp  # noqa: E402

port = ida_mcp.start_server()
BASE = "http://127.0.0.1:%d" % port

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


def rpc(method, params=None, rid=1):
    payload = {"jsonrpc": "2.0", "id": rid, "method": method}
    if params is not None:
        payload["params"] = params
    req = urllib.request.Request(
        BASE + "/mcp",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "Accept": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=60) as resp:
        return json.loads(resp.read().decode("utf-8"))


def call_tool(name, arguments):
    # tools run on IDA's main thread (execute_sync); call the JSON-RPC layer
    # directly from the main thread to avoid blocking the event loop.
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
    # health probe
    try:
        req = urllib.request.Request(BASE + "/health")
        with urllib.request.urlopen(req, timeout=10) as resp:
            health = json.loads(resp.read().decode("utf-8"))
        check("health endpoint", bool(health.get("ok")), repr(health))
    except Exception as exc:
        check("health endpoint", False, repr(exc))

    # MCP handshake
    init = rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "test", "version": "1"}})
    check("initialize", init.get("result", {}).get("serverInfo", {}).get("name") == "ida-mcp", repr(init))

    # tools/list
    listing = rpc("tools/list")
    tools = {t["name"] for t in listing["result"]["tools"]}
    check("tools/list count", len(tools) >= 15, str(len(tools)))
    for needed in ("disassemble", "decompile_function", "list_functions", "resolve_name"):
        check("tool present: " + needed, needed in tools)

    # tools/call
    err, root = call_tool("get_root_info", {})
    check("get_root_info", (not err) and root.get("function_count", 0) >= 3, repr(root)[:200])

    err, funcs = call_tool("list_functions", {"sorted": True})
    names = [f["name"] for f in funcs["functions"]]
    check("list_functions", (not err) and len(names) >= 3 and "main" in names, repr(names)[:200])

    err, main_fn = call_tool("resolve_name", {"name": "main"})
    main_ea = main_fn["ea"]

    err, fn = call_tool("get_function", {"ea": main_ea})
    check("get_function", (not err) and fn["size"] > 0 and len(fn.get("disassembly", [])) > 0, repr(fn)[:200])

    err, add_fn = call_tool("get_function", {"ea": main_ea, "with_disassembly": False})
    check("get_function no disasm", (not err) and add_fn["size"] > 0 and "disassembly" not in add_fn, repr(add_fn)[:200])

    err, dis = call_tool("disassemble", {"ea": main_ea, "count": 5})
    check("disassemble", (not err) and len(dis["lines"]) >= 2 and dis["lines"][0]["ea"] == add_fn["start_ea"], repr(dis)[:300])

    err, dec = call_tool("decompile_function", {"ea": main_ea})
    check("decompile_function", (not err) and len(dec.get("pseudocode", "")) > 0 and "from_open_window" in dec, repr(dec)[:300])

    err, wild = call_tool("lookup_funcs", {"queries": ["*main*", "*idamcp*"]})
    check("lookup_funcs wildcard", (not err) and len(wild.get("functions", [])) >= 2, repr(wild)[:300])

    err, clean = call_tool("decompile_function", {"ea": main_ea})
    pseudo = clean.get("pseudocode", "")
    check("pseudocode clean", (not err) and "(0000000000000000" not in pseudo and "callcnv_" not in pseudo, repr(pseudo)[:300])

    err, il = call_tool("il2cpp_lookup_method", {"name": "idamcp_add"})
    check("il2cpp_lookup_method", not err, repr(il)[:300])

    err, windows = call_tool("list_open_windows", {})
    check("list_open_windows", not err and windows.get("count", -1) >= 0, repr(windows)[:300])

    err, local_types = call_tool("list_local_types", {})
    check("list_local_types", not err and local_types.get("count", 0) > 0, repr(local_types)[:200])

    err, structs = call_tool("list_structures", {})
    check("list_structures", not err and structs.get("count", 0) > 0, repr(structs)[:200])

    err, structs = call_tool("list_structures", {})
    struct_name = None
    for s in structs.get("structures", []):
        if "point" in s["name"].lower():
            struct_name = s["name"]
            break
    if struct_name is None and structs.get("structures"):
        struct_name = structs["structures"][0]["name"]
    err, point = call_tool("get_structure", {"name": struct_name})
    check("get_structure", (not err) and point.get("field_count", 0) >= 1 and all(
        "name" in f and "offset_bits" in f and "size_bits" in f for f in point.get("fields", [])
    ), repr(point)[:300])

    err, lookup = call_tool("lookup_funcs", {"queries": ["main", hex(main_ea)]})
    check("lookup_funcs", (not err) and lookup.get("count", 0) == 2 and lookup["functions"][0]["name"] == "main", repr(lookup)[:300])

    err, conv = call_tool("int_convert", {"inputs": [255, "0x1A", 65]})
    check("int_convert", (not err) and conv.get("count", 0) == 3 and conv["conversions"][0]["hex"] == "0xFF", repr(conv)[:300])

    err, funcs_page = call_tool("list_funcs", {"page": 1, "page_size": 3})
    check("list_funcs paging", (not err) and len(funcs_page.get("functions", [])) <= 3 and funcs_page.get("total", 0) >= 3, repr(funcs_page)[:200])

    err, globs = call_tool("list_globals", {})
    check("list_globals", not err and globs.get("count", 0) > 0, repr(globs)[:200])

    err, imps = call_tool("imports", {"offset": 0, "count": 10})
    check("imports", not err and "total" in imps, repr(imps)[:200])

    err, dec = call_tool("decompile", {"addr": main_ea})
    check("decompile", (not err) and len(dec.get("pseudocode", "")) > 0, repr(dec)[:300])

    err, dis = call_tool("disasm", {"addr": main_ea})
    check("disasm details", (not err) and "stack" in dis and "disassembly" in dis and len(dis["disassembly"]) > 0, repr(dis)[:300])

    err, xto = call_tool("xrefs_to", {"addrs": [main_ea]})
    check("xrefs_to", not err and xto.get("count", 0) == 1, repr(xto)[:300])

    err, callees = call_tool("callees", {"addrs": [main_ea]})
    check("callees", not err and callees.get("count", 0) >= 1, repr(callees)[:300])

    err, xfield = call_tool("xrefs_to_field", {"queries": ["Point.x"]})
    check("xrefs_to_field", not err, repr(xfield)[:300])

    err, segs = call_tool("get_segments", {})
    seg_names = [s["name"] for s in segs["segments"]]
    check("get_segments", (not err) and any(".text" in n or ".text" == n for n in seg_names), repr(seg_names)[:200])

    err, strs = call_tool("get_strings", {"min_length": 5})
    check("get_strings", (not err) and strs["count"] > 0 and all(
        "ea" in s and "value" in s and "size" in s for s in strs["strings"]
    ), repr(strs)[:200])

    check("resolve_name main", (not err) and main_ea > 0 and main_fn.get("is_code"), repr(main_fn))

    err, xrefs = call_tool("get_xrefs", {"ea": main_ea, "direction": "to"})
    check("get_xrefs", not err, repr(xrefs)[:200])

    err, mem = call_tool("read_memory", {"ea": main_ea, "size": 8})
    check("read_memory", (not err) and len(mem.get("hex", "")) > 0, repr(mem)[:200])

    err, graph = call_tool("get_function_graph", {"ea": main_ea})
    check("get_function_graph", (not err) and len(graph.get("nodes", [])) >= 1, repr(graph)[:200])

    err, exports = call_tool("get_exports", {})
    check("get_exports", not err, repr(exports)[:200])

    err, imports = call_tool("get_imports", {})
    check("get_imports", not err, repr(imports)[:200])

    # rename + comment round-trip
    err, renamed = call_tool("rename", {"ea": main_ea, "new_name": "main_renamed"})
    check("rename", (not err) and renamed.get("new_name") == "main_renamed", repr(renamed))
    err, resolved2 = call_tool("resolve_name", {"name": "main_renamed"})
    check("rename resolvable", (not err) and resolved2["ea"] > 0, repr(resolved2))

    err, cmt = call_tool("set_comment", {"ea": fn["start_ea"], "comment": "hello from test"})
    import idc

    check("set_comment", (not err) and idc.get_cmt(fn["start_ea"], 0) == "hello from test", repr(cmt))

    # byte search using a pattern taken from memory we just read (guaranteed present)
    hex_bytes = mem["hex"].split(" ")[:4]
    err, found = call_tool("search_bytes", {"pattern": " ".join(hex_bytes)})
    check("search_bytes", (not err) and len(found["matches"]) >= 1, repr(found))

    # error path: unknown tool
    resp = rpc("tools/call", {"name": "no_such_tool", "arguments": {}})
    check("unknown tool error", resp.get("error", {}).get("code") == -32000 or resp.get("result", {}).get("isError"), repr(resp))

    # legacy SSE endpoint: should hand out an endpoint event immediately
    try:
        with urllib.request.urlopen(BASE + "/sse", timeout=5) as resp:
            first = resp.readline().decode("utf-8").strip()
        check("sse endpoint event", first == "event: endpoint", repr(first))
    except Exception as exc:
        check("sse endpoint event", False, repr(exc))

    print("RESULT passed=%d failed=%d" % (passed, failed))
    sys.exit(1 if failed else 0)


main()
