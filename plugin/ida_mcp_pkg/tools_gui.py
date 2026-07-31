# -*- coding: utf-8 -*-
"""GUI collaboration: open windows, cursor position, active function, plugin message output."""

from .common import *


def tool_list_open_windows(params):
    """List currently open IDA windows (titles, types, decompiled functions)."""
    import ida_kernwin

    result = []
    for w in _iter_widgets():
        try:
            title = ida_kernwin.get_widget_title(w) or ""
        except Exception:
            title = ""
        try:
            wtype = ida_kernwin.get_widget_type(w)
        except Exception:
            wtype = None
        entry = {
            "title": title,
            "type": str(wtype) if wtype is not None else "unknown",
        }
        if HAS_HEXRAYS:
            try:
                vdui = ida_hexrays.get_widget_vdui(w)
            except Exception:
                vdui = None
            if vdui is not None and vdui.cfunc is not None:
                ea = getattr(vdui.cfunc, "entry_ea", None)
                entry["kind"] = "pseudocode"
                entry["function_ea"] = ea
                entry["function_name"] = ida_funcs.get_func_name(ea) if ea is not None else ""
        result.append(entry)
    return {"windows": result, "count": len(result)}


























def tool_jump_to_ea(params):
    """Jump to and activate an address in IDA's main disassembly window."""
    ea = _resolve_ea(params)
    try:
        ok = ida_kernwin.jumpto(ea)
    except Exception:
        ok = False
    return {"ea": ea, "jumped": ok}


























def tool_get_current_ea(params):
    """Return the address currently under the cursor in IDA."""
    try:
        ea = ida_kernwin.get_screen_ea()
    except Exception:
        ea = idc.BADADDR
    f = ida_funcs.get_func(ea) if ea != idc.BADADDR else None
    return {
        "ea": ea,
        "name": ida_name.get_name(ea) or "",
        "in_function": f.start_ea if f else None,
        "function_name": ida_funcs.get_func_name(ea) or "" if f else "",
    }


























def tool_get_active_function(params):
    """Return the function containing the current cursor position."""
    try:
        ea = ida_kernwin.get_screen_ea()
    except Exception:
        ea = idc.BADADDR
    f = ida_funcs.get_func(ea) if ea != idc.BADADDR else None
    if not f:
        return {"error": "cursor is not inside a function"}
    info = _func_info(f.start_ea)
    if params.get("with_disassembly", False):
        info["disassembly"] = _disasm_lines(f.start_ea, int(params.get("max_lines", 50)))
    info["cursor_ea"] = ea
    return info


























def tool_get_output(params):
    """Return the last lines from IDA's Output window."""
    limit = int(params.get("max_lines", 50))
    # IDA 9.3 does not expose a console-text reader; keep a rolling buffer of
    # messages emitted by this plugin so callers still get something useful.
    global _msg_log
    lines = list(_msg_log[-limit:])
    return {"lines": lines, "count": len(lines), "note": "plugin message buffer (IDA 9.x has no console reader API)"}


# ---------------------------------------------------------------------------
# Type write operations
# ---------------------------------------------------------------------------






TOOLS = [
{
        "name": "list_open_windows",
        "description": "List IDA windows that are currently open, including open decompiler views and which function each decompiler view shows.",
        "inputSchema": {"type": "object", "properties": {}},
    },
{
        "name": "jump_to_ea",
        "description": "Jump to and activate an address in IDA's main disassembly window.",
        "inputSchema": {
            "type": "object",
            "properties": {"ea": {"type": "integer"}, "name": {"type": "string"}},
        },
    },
{
        "name": "get_current_ea",
        "description": "Return the address under the cursor and the function containing it.",
        "inputSchema": {"type": "object", "properties": {}},
    },
{
        "name": "get_active_function",
        "description": "Return the function containing the cursor, optionally with its disassembly.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "with_disassembly": {"type": "boolean"},
                "max_lines": {"type": "integer"},
            },
        },
    },
{
        "name": "get_output",
        "description": "Return recent plugin messages (IDA 9.x exposes no console reader API).",
        "inputSchema": {
            "type": "object",
            "properties": {"max_lines": {"type": "integer"}},
        },
    }
]


TOOL_IMPL = {
    "list_open_windows": tool_list_open_windows,
    "jump_to_ea": tool_jump_to_ea,
    "get_current_ea": tool_get_current_ea,
    "get_active_function": tool_get_active_function,
    "get_output": tool_get_output,
}


import idaapi


class _InertGuiPlugin(idaapi.plugin_t):
    flags = 0
    comment = "ida-mcp helper module (not a plugin)"
    help = ""
    wanted_name = "ida-mcp-gui"
    wanted_hotkey = ""

    def init(self):
        return idaapi.PLUGIN_SKIP

    def run(self, arg):
        pass

    def term(self):
        pass


def PLUGIN_ENTRY():
    return _InertGuiPlugin()
