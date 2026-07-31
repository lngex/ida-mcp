# -*- coding: utf-8 -*-
"""Debugger integration: breakpoints, registers, debug memory, process attach."""

from .common import *
import ida_dbg


def tool_set_breakpoint(params):
    """Set or remove a breakpoint at an address."""
    ea = _resolve_ea(params)
    action = params.get("action", "set")
    if action == "remove":
        ok = ida_dbg.del_bpt(ea)
    else:
        ok = ida_dbg.add_bpt(ea)
    return {"ea": ea, "action": action, "ok": bool(ok)}


























def tool_read_registers(params):
    """Read CPU registers when the debugger is active."""
    if not ida_dbg.is_debugger_on():
        raise MCPError("debugger is not running")
    names = params.get("registers")
    if not names:
        names = ["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "rip", "eflags"]
    if isinstance(names, str):
        names = _normalize_queries(names)
    regs = {}
    for name in names:
        try:
            val = ida_dbg.get_reg_val(name)
            regs[name] = val
        except Exception:
            regs[name] = None
    return {"registers": regs}


























def tool_read_debugger_memory(params):
    """Read memory from the debugged process."""
    if not ida_dbg.is_debugger_on():
        raise MCPError("debugger is not running")
    ea = _resolve_ea(params)
    size = min(int(params.get("size", 16)), 0x10000)
    buf = bytearray(size)
    try:
        n = ida_dbg.read_dbg_memory(ea, buf, size)
    except Exception:
        n = 0
    data = bytes(buf[:max(0, n)])
    return {
        "ea": ea,
        "read": len(data),
        "hex": data.hex(" "),
        "ascii": "".join(chr(b) if 32 <= b < 127 else "." for b in data),
    }


























def tool_attach_process(params):
    """List running processes or attach to one by pid/name."""
    import ida_idd

    target = params.get("pid") or params.get("name")
    procs = ida_idd.procinfo_vec_t()
    count = ida_dbg.get_processes(procs)
    listing = []
    for i in range(max(0, count)):
        p = procs[i]
        listing.append({"pid": p.pid, "name": p.name})
    if target is None:
        return {"processes": listing, "count": len(listing)}
    pid = None
    if isinstance(target, int):
        pid = target
    else:
        for p in listing:
            if p["name"] and target.lower() in p["name"].lower():
                pid = p["pid"]
                break
    if pid is None:
        raise MCPError("process not found: %r" % target)
    ok = ida_dbg.attach_process(pid)
    return {"pid": pid, "attached": bool(ok), "processes": listing}


# ---------------------------------------------------------------------------
# Metadata: PE/ELF headers, FLIRT, PDB
# ---------------------------------------------------------------------------






TOOLS = [
{
        "name": "set_breakpoint",
        "description": "Set or remove a debugger breakpoint at an address.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "ea": {"type": "integer"},
                "name": {"type": "string"},
                "action": {"type": "string"},
            },
        },
    },
{
        "name": "read_registers",
        "description": "Read CPU registers when the debugger is active.",
        "inputSchema": {
            "type": "object",
            "properties": {"registers": {"type": "array", "items": {"type": "string"}}},
        },
    },
{
        "name": "read_debugger_memory",
        "description": "Read memory from the debugged process.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "ea": {"type": "integer"},
                "name": {"type": "string"},
                "size": {"type": "integer"},
            },
        },
    },
{
        "name": "attach_process",
        "description": "List running processes, or attach to one by pid/name.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "pid": {"type": "integer"},
                "name": {"type": "string"},
            },
        },
    }
]


TOOL_IMPL = {
    "set_breakpoint": tool_set_breakpoint,
    "read_registers": tool_read_registers,
    "read_debugger_memory": tool_read_debugger_memory,
    "attach_process": tool_attach_process,
}


import idaapi


class _InertDebugPlugin(idaapi.plugin_t):
    flags = 0
    comment = "ida-mcp helper module (not a plugin)"
    help = ""
    wanted_name = "ida-mcp-debug"
    wanted_hotkey = ""

    def init(self):
        return idaapi.PLUGIN_SKIP

    def run(self, arg):
        pass

    def term(self):
        pass


def PLUGIN_ENTRY():
    return _InertDebugPlugin()
