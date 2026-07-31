# -*- coding: utf-8 -*-
"""Core tools: file info, functions, disassembly, decompilation, strings, segments, xrefs, memory, imports/exports."""

from .common import *


def tool_get_root_info(params):
    input_path = idc.get_input_file_path() or ""
    md5 = ""
    sha256 = ""
    try:
        md5 = (ida_nalt.retrieve_input_file_md5() or b"").hex()
    except Exception:
        pass
    try:
        sha256 = (ida_nalt.retrieve_input_file_sha256() or b"").hex()
    except Exception:
        pass
    return {
        "input_file": input_path,
        "idb_file": idc.get_idb_path(),
        "md5": md5,
        "sha256": sha256,
        "processor": ida_ida.inf_get_procname(),
        "is_64bit": bool(ida_ida.inf_is_64bit()),
        "min_ea": ida_ida.inf_get_min_ea(),
        "max_ea": ida_ida.inf_get_max_ea(),
        "start_ea": ida_ida.inf_get_start_ea(),
        "function_count": len(list(idautils.Functions())),
        "segment_count": ida_segment.get_segm_qty(),
    }




























def tool_list_functions(params):
    start = int(params.get("start", ida_ida.inf_get_min_ea()))
    end = int(params.get("end", ida_ida.inf_get_max_ea()))
    name_filter = params.get("filter") or params.get("name")
    result = []
    for ea in idautils.Functions(start, end):
        info = _func_info(ea)
        if not info:
            continue
        if name_filter and name_filter.lower() not in info["name"].lower():
            continue
        result.append(info)
    if params.get("sorted"):
        result.sort(key=lambda x: x["start_ea"])
    offset, count = _page_slice(params, len(result))
    page = result[offset:offset + count]
    return {
        "functions": page,
        "count": len(page),
        "total": len(result),
        "offset": offset,
    }




























def tool_get_function(params):
    ea = _resolve_ea(params)
    info = _func_info(ea)
    if not info:
        raise MCPError("no function at 0x%X" % ea)
    if params.get("with_disassembly", True):
        info["disassembly"] = _disasm_lines(info["start_ea"], params.get("max_lines", 100))
    return info




























def tool_disassemble(params):
    ea = _resolve_ea(params)
    count = int(params.get("count", 10))
    return {"start_ea": ea, "lines": _disasm_lines(ea, count), "count": count}




























def tool_decompile_function(params):
    if not HAS_HEXRAYS:
        raise MCPError("Hex-Rays decompiler is not available")
    ea = _resolve_ea(params)
    if not ida_funcs.get_func(ea):
        raise MCPError("no function at 0x%X" % ea)

    # prefer the already-decompiled text from an open pseudocode window
    vdui = _find_pseudocode_vdui(ea)
    if vdui is not None:
        cf = vdui.cfunc
        if cf is not None:
            text = _pseudocode_text(cf)
            result = {
                "name": ida_funcs.get_func_name(ea) or "",
                "start_ea": ea,
                "pseudocode": text,
                "from_open_window": True,
            }
            if params.get("with_vars"):
                result["vars"] = [
                    {"name": v.name, "ea": getattr(v, "ea", None),
                     "type": str(v.type) if getattr(v, "type", None) else ""}
                    for v in cf.get_lvars()
                ]
            return result

    if not ida_hexrays.init_hexrays_plugin():
        raise MCPError("failed to initialise the decompiler")
    cf = ida_hexrays.decompile(ea)
    if not cf:
        raise MCPError("decompilation failed for 0x%X (check function boundaries)" % ea)
    text = _pseudocode_text(cf)
    result = {
        "name": ida_funcs.get_func_name(ea) or "",
        "start_ea": ea,
        "pseudocode": text,
        "from_open_window": False,
    }
    if params.get("with_vars"):
        result["vars"] = [
            {"name": v.name, "ea": getattr(v, "ea", None),
             "type": str(v.type) if getattr(v, "type", None) else ""}
            for v in cf.get_lvars()
        ]
    return result




























def tool_get_strings(params):
    min_length = int(params.get("min_length", 5))
    substring = params.get("filter") or params.get("substring")
    strings = idautils.Strings()
    result = []
    for s in strings:
        if s.length < min_length:
            continue
        try:
            value = str(s)
        except Exception:
            continue
        if substring and substring.lower() not in value.lower():
            continue
        result.append({
            "ea": s.ea,
            "value": value,
            "size": getattr(s, "length", 0),
            "type": s.strtype,
        })
    offset, count = _page_slice(params, len(result))
    page = result[offset:offset + count]
    return {
        "strings": page,
        "count": len(page),
        "total": len(result),
        "offset": offset,
    }




























def tool_get_segments(params):
    result = []
    for i in range(ida_segment.get_segm_qty()):
        seg = ida_segment.getnseg(i)
        try:
            seg_name = ida_segment.get_segm_name(seg)
        except Exception:
            seg_name = ""
        result.append({
            "index": i,
            "name": seg_name,
            "start_ea": seg.start_ea,
            "end_ea": seg.end_ea,
            "size": seg.end_ea - seg.start_ea,
            "type": seg.type,
            "perms": seg.perm,
            "bitness": seg.bitness,
        })
    return {"segments": result, "count": len(result)}




























def tool_get_xrefs(params):
    ea = _resolve_ea(params)
    direction = params.get("direction", "to")
    if direction == "to":
        it = idautils.XrefsTo(ea)
    elif direction == "from":
        it = idautils.XrefsFrom(ea)
    else:
        raise MCPError("direction must be 'to' or 'from'")
    result = []
    for x in it:
        result.append(_xref_entry(x))
    return {"xrefs": result, "count": len(result)}




























def tool_read_memory(params):
    ea = _resolve_ea(params)
    size = min(int(params.get("size", 16)), 0x100000)
    data = ida_bytes.get_bytes(ea, size)
    if data is None:
        raise MCPError("memory at 0x%X is not readable" % ea)
    ascii_repr = "".join(chr(b) if 32 <= b < 127 else "." for b in data)
    return {
        "ea": ea,
        "size": len(data),
        "hex": data.hex(" "),
        "ascii": ascii_repr,
    }




























def tool_get_imports(params):
    result = []
    module_count = ida_nalt.get_import_module_qty()
    for i in range(module_count):
        module_name = ida_nalt.get_import_module_name(i)

        def _on_import(ea, name, ordinal, module_name=module_name):
            result.append({"module": module_name, "ea": ea, "name": name, "ordinal": ordinal})
            return True

        try:
            ida_nalt.enum_import_names(i, _on_import)
        except Exception:
            continue
    return {"imports": result, "count": len(result)}




























def tool_get_exports(params):
    result = []
    for index, ordinal, ea, name in idautils.Entries():
        result.append({
            "ordinal": ordinal,
            "ea": ea,
            "name": name or "",
        })
    return {"exports": result, "count": len(result)}




























def tool_get_function_graph(params):
    ea = _resolve_ea(params)
    f = ida_funcs.get_func(ea)
    if not f:
        raise MCPError("no function at 0x%X" % ea)
    fc = ida_gdl.qflow_chart_t("", f, f.start_ea, f.end_ea, 0)
    nodes = []
    for i in range(fc.size()):
        block = fc[i]
        nodes.append({
            "id": i,
            "start_ea": block.start_ea,
            "end_ea": block.end_ea,
        })
    edges = []
    for i in range(fc.size()):
        for j in range(fc.nsucc(i)):
            edges.append({"from": i, "to": fc.succ(i, j)})
    return {
        "name": ida_funcs.get_func_name(ea) or "",
        "start_ea": f.start_ea,
        "nodes": nodes,
        "edges": edges,
    }




























def tool_resolve_name(params):
    name = params.get("name")
    if not name:
        raise MCPError("parameter 'name' is required")
    ea = idc.get_name_ea_simple(str(name))
    if ea == idc.BADADDR:
        raise MCPError("name not found: %r" % name)
    seg = ida_segment.getseg(ea)
    return {
        "name": ida_name.get_name(ea) or name,
        "ea": ea,
        "segment": seg.name if seg else None,
        "is_code": bool(seg and seg.type == ida_segment.SEG_CODE),
    }




























def tool_search_bytes(params):
    pattern = params.get("pattern")
    if not pattern:
        raise MCPError("parameter 'pattern' is required (hex bytes, e.g. '55 8B EC')")
    pattern = " ".join(str(pattern).split())
    start = int(params.get("start", ida_ida.inf_get_min_ea()))
    end = int(params.get("end", ida_ida.inf_get_max_ea()))
    limit = int(params.get("max_results", 20))
    flags = ida_bytes.BIN_SEARCH_FORWARD | ida_bytes.BIN_SEARCH_NOSHOW
    result = []
    cur = start
    while len(result) < limit and cur < end and cur != idc.BADADDR:
        try:
            ea = ida_bytes.find_bytes(pattern, cur, range_end=end, flags=flags)
        except Exception as exc:
            raise MCPError("invalid pattern %r: %s" % (pattern, exc))
        if ea == idc.BADADDR:
            break
        result.append(ea)
        cur = ea + 1
    return {"pattern": pattern, "matches": result, "count": len(result)}




























def tool_rename(params):
    ea = _resolve_ea(params)
    new_name = params.get("new_name")
    if not new_name:
        raise MCPError("parameter 'new_name' is required")
    ok = ida_name.set_name(ea, str(new_name), ida_name.SN_FORCE)
    if not ok:
        raise MCPError("failed to rename 0x%X to %r" % (ea, new_name))
    return {"ea": ea, "new_name": ida_name.get_name(ea)}




























def tool_set_comment(params):
    ea = _resolve_ea(params)
    comment = params.get("comment", "")
    repeatable = int(bool(params.get("repeatable", False)))
    ok = idc.set_cmt(ea, str(comment), repeatable)
    if not ok:
        raise MCPError("failed to set comment at 0x%X" % ea)
    return {"ea": ea, "comment": comment, "repeatable": bool(repeatable)}


# ---------------------------------------------------------------------------
# Additional tools (lookup / conversion / paging / details)
# ---------------------------------------------------------------------------






TOOLS = [
{
        "name": "get_root_info",
        "description": "Return information about the currently loaded binary: input file, idb path, hashes, processor, bitness, address range, function/segment counts.",
        "inputSchema": {"type": "object", "properties": {}},
    },
{
        "name": "list_functions",
        "description": "List functions in the database, optionally filtered by an address range.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "start": {"type": "integer", "description": "start address (default min_ea)"},
                "end": {"type": "integer", "description": "end address (default max_ea)"},
                "sorted": {"type": "boolean", "description": "sort by start address"},
            },
        },
    },
{
        "name": "get_function",
        "description": "Get a function's metadata by address or name, optionally including its disassembly.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "ea": {"type": "integer"},
                "name": {"type": "string"},
                "with_disassembly": {"type": "boolean", "description": "include disassembled body (default true)"},
                "max_lines": {"type": "integer", "description": "max disassembly lines (default 100)"},
            },
        },
    },
{
        "name": "disassemble",
        "description": "Disassemble a range of instructions starting at an address or named location.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "ea": {"type": "integer"},
                "name": {"type": "string"},
                "count": {"type": "integer", "description": "number of instructions (default 10)"},
            },
            "required": [],
        },
    },
{
        "name": "decompile_function",
        "description": "Return a function's pseudocode: reads the already-decompiled text from an open Hex-Rays window if available, otherwise decompiles on demand.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "ea": {"type": "integer"},
                "name": {"type": "string"},
                "with_vars": {"type": "boolean", "description": "include local variable list"},
            },
        },
    },
{
        "name": "get_strings",
        "description": "List string literals in the database.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "min_length": {"type": "integer", "description": "minimum string length (default 5)"},
            },
        },
    },
{
        "name": "get_segments",
        "description": "List all segments (sections) with their address ranges, permissions and bitness.",
        "inputSchema": {"type": "object", "properties": {}},
    },
{
        "name": "get_xrefs",
        "description": "Get cross-references to or from an address.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "ea": {"type": "integer"},
                "name": {"type": "string"},
                "direction": {"type": "string", "enum": ["to", "from"], "description": "default 'to'"},
            },
        },
    },
{
        "name": "read_memory",
        "description": "Read raw bytes from the database at an address.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "ea": {"type": "integer"},
                "name": {"type": "string"},
                "size": {"type": "integer", "description": "number of bytes (default 16)"},
            },
        },
    },
{
        "name": "get_imports",
        "description": "List imported symbols.",
        "inputSchema": {"type": "object", "properties": {}},
    },
{
        "name": "get_exports",
        "description": "List exported symbols / entry points.",
        "inputSchema": {"type": "object", "properties": {}},
    },
{
        "name": "get_function_graph",
        "description": "Get the control flow graph (basic blocks and edges) of a function.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "ea": {"type": "integer"},
                "name": {"type": "string"},
            },
        },
    },
{
        "name": "resolve_name",
        "description": "Resolve a symbol name to its address and location info.",
        "inputSchema": {
            "type": "object",
            "properties": {"name": {"type": "string"}},
            "required": ["name"],
        },
    },
{
        "name": "search_bytes",
        "description": "Search for a byte pattern (hex string, e.g. '55 8B EC') in the database.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "pattern": {"type": "string"},
                "start": {"type": "integer"},
                "end": {"type": "integer"},
                "max_results": {"type": "integer", "description": "default 20"},
            },
            "required": ["pattern"],
        },
    },
{
        "name": "rename",
        "description": "Rename a location (function, label, ...) by address or current name.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "ea": {"type": "integer"},
                "name": {"type": "string"},
                "new_name": {"type": "string"},
            },
            "required": ["new_name"],
        },
    },
{
        "name": "set_comment",
        "description": "Set (or clear) a comment at an address.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "ea": {"type": "integer"},
                "name": {"type": "string"},
                "comment": {"type": "string"},
                "repeatable": {"type": "boolean"},
            },
            "required": ["comment"],
        },
    }
]


TOOL_IMPL = {
    "get_root_info": tool_get_root_info,
    "list_functions": tool_list_functions,
    "get_function": tool_get_function,
    "disassemble": tool_disassemble,
    "decompile_function": tool_decompile_function,
    "get_strings": tool_get_strings,
    "get_segments": tool_get_segments,
    "get_xrefs": tool_get_xrefs,
    "read_memory": tool_read_memory,
    "get_imports": tool_get_imports,
    "get_exports": tool_get_exports,
    "get_function_graph": tool_get_function_graph,
    "resolve_name": tool_resolve_name,
    "search_bytes": tool_search_bytes,
    "rename": tool_rename,
    "set_comment": tool_set_comment,
}


import idaapi


class _InertCorePlugin(idaapi.plugin_t):
    flags = 0
    comment = "ida-mcp helper module (not a plugin)"
    help = ""
    wanted_name = "ida-mcp-core"
    wanted_hotkey = ""

    def init(self):
        return idaapi.PLUGIN_SKIP

    def run(self, arg):
        pass

    def term(self):
        pass


def PLUGIN_ENTRY():
    return _InertCorePlugin()
