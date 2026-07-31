# -*- coding: utf-8 -*-
"""Query tools: lookups, conversions, paging, xref details, callers/callees, immediate search, call graph, enums."""

from .common import *
from .tools_core import tool_decompile_function


def tool_lookup_funcs(params):
    """Resolve functions by address or name; queries may be a list or CSV string."""
    queries = _normalize_queries(params.get("queries"))
    if not queries:
        raise MCPError("parameter 'queries' is required (list or comma-separated string)")
    limit = int(params.get("max_results", 50))
    result = []
    for q in queries:
        if "*" in q or "?" in q:
            # Glob pattern: match against every function name (IL2CPP friendly).
            import fnmatch

            matches = []
            for ea in idautils.Functions():
                fname = ida_funcs.get_func_name(ea) or ""
                if fnmatch.fnmatchcase(fname.lower(), q.lower()):
                    info = _func_info(ea)
                    if info:
                        info["query"] = q
                        matches.append(info)
                    if len(matches) >= limit:
                        break
            if not matches:
                result.append({"query": q, "error": "no function matches pattern"})
            else:
                result.extend(matches)
            continue
        try:
            ea, name = _parse_addr_or_name(q)
        except MCPError as exc:
            result.append({"query": q, "error": str(exc)})
            continue
        info = _func_info(ea)
        if not info:
            result.append({"query": q, "ea": ea, "error": "no function at this address"})
            continue
        sig = _func_signature(ea)
        if sig:
            info["signature"] = sig
        info["query"] = q
        result.append(info)
    return {"functions": result, "count": len(result)}


























def tool_int_convert(params):
    """Convert numbers between decimal, hex, bytes, ASCII and binary."""
    inputs = params.get("inputs")
    if inputs is None:
        raise MCPError("parameter 'inputs' is required")
    if not isinstance(inputs, (list, tuple)):
        inputs = [inputs]
    result = []
    for item in inputs:
        if isinstance(item, bool):
            raise MCPError("cannot convert a boolean")
        if isinstance(item, (int, float)):
            value = int(item)
        elif isinstance(item, str):
            text = item.strip()
            try:
                value = int(text, 0)
            except ValueError:
                raise MCPError("cannot parse %r as an integer" % item)
        else:
            raise MCPError("unsupported input type: %r" % type(item).__name__)
        if value < 0:
            raise MCPError("negative numbers are not supported")
        if value > 0xFFFFFFFFFFFFFFFF:
            raise MCPError("number too large (max 64-bit unsigned)")
        byte_count = max(1, (value.bit_length() + 7) // 8)
        raw = value.to_bytes(byte_count, "little")
        printable = all(32 <= b < 127 for b in raw) and bool(raw)
        result.append({
            "input": item,
            "decimal": str(value),
            "hex": "0x%X" % value,
            "hex_lower": "0x%x" % value,
            "binary": bin(value),
            "bytes": raw.hex(" "),
            "bytes_le": raw.hex(" "),
            "bytes_be": value.to_bytes(byte_count, "big").hex(" "),
            "ascii": "".join(chr(b) for b in raw) if printable else "",
        })
    return {"conversions": result, "count": len(result)}


























def tool_list_funcs(params):
    """List functions with optional filtering, sorting and paging."""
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
        if params.get("include_signatures"):
            sig = _func_signature(ea)
            if sig:
                info["signature"] = sig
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


























def tool_list_globals(params):
    """List named global (non-function) locations with filtering and paging."""
    name_filter = params.get("filter") or params.get("name")
    result = []
    for ea, name in idautils.Names():
        if not name:
            continue
        if ida_funcs.get_func(ea) is not None:
            continue
        if name_filter and name_filter.lower() not in name.lower():
            continue
        seg = ida_segment.getseg(ea)
        result.append({
            "name": name,
            "ea": ea,
            "segment": seg.name if seg else None,
        })
    if params.get("sorted"):
        result.sort(key=lambda x: x["ea"])
    offset, count = _page_slice(params, len(result))
    page = result[offset:offset + count]
    return {
        "globals": page,
        "count": len(page),
        "total": len(result),
        "offset": offset,
    }


























def tool_imports(params):
    """List imported symbols with their module names (paged)."""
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
    offset, count = _page_slice(params, len(result))
    page = result[offset:offset + count]
    return {
        "imports": page,
        "count": len(page),
        "total": len(result),
        "offset": offset,
    }


























def tool_decompile(params):
    """Decompile the function containing the given address."""
    ea = _resolve_ea(params)
    return tool_decompile_function({"ea": ea, "with_vars": params.get("with_vars", False)})


























def tool_disasm(params):
    """Disassemble a function with full details: signature, stack frame, chunks."""
    ea = _resolve_ea(params)
    info = _func_info(ea)
    if not info:
        raise MCPError("no function at 0x%X" % ea)
    sig = _func_signature(ea)
    if sig:
        info["signature"] = sig
    info["stack"] = _func_stack(ea)
    max_lines = int(params.get("max_lines", 200))
    info["disassembly"] = _disasm_lines(info["start_ea"], max_lines)
    return info


























def tool_xrefs_to(params):
    """Get cross-references to a list of addresses."""
    addrs = params.get("addrs")
    if addrs is None:
        raise MCPError("parameter 'addrs' is required (list of addresses or names)")
    if not isinstance(addrs, (list, tuple)):
        addrs = _normalize_queries(str(addrs))
    result = []
    for item in addrs:
        try:
            ea, _ = _parse_addr_or_name(str(item))
        except MCPError as exc:
            result.append({"query": item, "error": str(exc)})
            continue
        xrefs = [_xref_entry(x) for x in idautils.XrefsTo(ea)]
        result.append({"ea": ea, "xrefs": xrefs, "count": len(xrefs)})
    return {"results": result, "count": len(result)}


























def tool_xrefs_to_field(params):
    """Get cross-references to a struct field, e.g. 'MyStruct.field'."""
    queries = _normalize_queries(params.get("queries"))
    if not queries:
        raise MCPError("parameter 'queries' is required, e.g. 'MyStruct.field'")
    results = []
    for query in queries:
        if "." not in query:
            raise MCPError("query %r should look like 'StructName.fieldName'" % query)
        struct_name, field_name = query.rsplit(".", 1)
        sid = idc.get_struc_id(struct_name)
        if sid == idc.BADADDR:
            results.append({"query": query, "error": "structure not found: %r" % struct_name})
            continue
        offset = idc.get_member_offset(sid, field_name)
        if offset == -1 or offset == idc.BADADDR:
            results.append({"query": query, "error": "field not found: %r" % field_name})
            continue
        xrefs = [_xref_entry(x) for x in idautils.XrefsTo(sid + offset)]
        results.append({
            "query": query,
            "struct": struct_name,
            "field": field_name,
            "offset": offset,
            "xrefs": xrefs,
            "count": len(xrefs),
        })
    return {"results": results, "count": len(results)}


























def tool_callees(params):
    """List functions called from the function(s) at the given addresses."""
    addrs = params.get("addrs")
    if addrs is None:
        raise MCPError("parameter 'addrs' is required")
    if not isinstance(addrs, (list, tuple)):
        addrs = _normalize_queries(str(addrs))
    results = []
    for item in addrs:
        try:
            ea, _ = _parse_addr_or_name(str(item))
        except MCPError as exc:
            results.append({"query": item, "error": str(exc)})
            continue
        f = ida_funcs.get_func(ea)
        if not f:
            results.append({"query": item, "ea": ea, "error": "no function at this address"})
            continue
        callees = []
        seen = set()
        for item_ea in idautils.FuncItems(f.start_ea):
            for x in idautils.XrefsFrom(item_ea, 0):
                if x.type in (ida_xref.fl_CN, ida_xref.fl_CF) and x.to not in seen:
                    seen.add(x.to)
                    target = ida_funcs.get_func(x.to)
                    callees.append({
                        "ea": x.to,
                        "name": ida_funcs.get_func_name(x.to) or "",
                        "is_func": target is not None,
                        "from": x.frm,
                    })
        results.append({"ea": f.start_ea, "name": ida_funcs.get_func_name(f.start_ea) or "", "callees": callees, "count": len(callees)})
    return {"results": results, "count": len(results)}


# ---------------------------------------------------------------------------
# Analysis tools: strings / callers / immediates / batch / call graph / enums
# ---------------------------------------------------------------------------

























def tool_xrefs_to_string(params):
    """Find cross-references to a string literal by its text."""
    value = params.get("value")
    if not value:
        raise MCPError("parameter 'value' is required (string literal text)")
    strings = idautils.Strings()
    matches = []
    for s in strings:
        try:
            text = str(s)
        except Exception:
            continue
        if text == value or (params.get("partial") and value in text):
            xrefs = [_xref_entry(x) for x in idautils.XrefsTo(s.ea)]
            matches.append({"ea": s.ea, "value": text, "size": getattr(s, "length", 0), "xrefs": xrefs, "count": len(xrefs)})
    return {"matches": matches, "count": len(matches)}


























def tool_callers_of(params):
    """List the functions that call the given function(s)."""
    queries = _normalize_queries(params.get("queries"))
    if not queries:
        raise MCPError("parameter 'queries' is required")
    results = []
    for q in queries:
        try:
            ea, _ = _parse_addr_or_name(q)
        except MCPError as exc:
            results.append({"query": q, "error": str(exc)})
            continue
        f = ida_funcs.get_func(ea)
        if not f:
            results.append({"query": q, "ea": ea, "error": "no function at this address"})
            continue
        callers = []
        seen = set()
        for x in idautils.XrefsTo(f.start_ea):
            if not x.iscode:
                continue
            caller = ida_funcs.get_func(x.frm)
            if caller and caller.start_ea not in seen:
                seen.add(caller.start_ea)
                callers.append({
                    "ea": caller.start_ea,
                    "name": ida_funcs.get_func_name(caller.start_ea) or "",
                    "from": x.frm,
                })
        results.append({"ea": f.start_ea, "name": ida_funcs.get_func_name(f.start_ea) or "", "callers": callers, "count": len(callers)})
    return {"results": results, "count": len(results)}


























def tool_search_immediate(params):
    """Search code for instructions referencing an immediate constant."""
    value = params.get("value")
    if value is None:
        raise MCPError("parameter 'value' is required (immediate constant)")
    value = int(value)
    start = int(params.get("start", ida_ida.inf_get_min_ea()))
    end = int(params.get("end", ida_ida.inf_get_max_ea()))
    limit = int(params.get("max_results", 50))
    results = []
    insn = ida_ua.insn_t()
    ea = start
    while ea < end and ea != idc.BADADDR and len(results) < limit:
        length = ida_ua.decode_insn(insn, ea)
        if length:
            for op in insn.ops:
                if op.type in (ida_ua.o_imm, ida_ua.o_near, ida_ua.o_far) and op.value == value:
                    results.append({
                        "ea": ea,
                        "text": ida_lines.generate_disasm_line(ea, 0),
                        "op_type": op.type,
                        "op_value": op.value,
                    })
                    break
            ea = idc.next_head(ea, end)
        else:
            ea += 1
    return {"value": value, "matches": results, "count": len(results)}


























def tool_batch_decompile(params):
    """Decompile multiple functions (list of addresses or names)."""
    queries = params.get("queries") or params.get("addrs")
    if queries is None:
        raise MCPError("parameter 'queries' or 'addrs' is required")
    if not isinstance(queries, (list, tuple)):
        queries = _normalize_queries(str(queries))
    results = []
    for q in queries:
        try:
            ea, _ = _parse_addr_or_name(str(q))
        except MCPError as exc:
            results.append({"query": q, "error": str(exc)})
            continue
        try:
            dec = tool_decompile_function({"ea": ea, "with_vars": bool(params.get("with_vars", False))})
            results.append({"query": q, "ea": ea, "name": dec.get("name", ""), "pseudocode": dec.get("pseudocode", ""), "from_open_window": dec.get("from_open_window", False)})
        except MCPError as exc:
            results.append({"query": q, "ea": ea, "error": str(exc)})
    return {"results": results, "count": len(results)}


























def tool_call_graph(params):
    """Build the global call graph: functions as nodes, calls as edges."""
    max_nodes = int(params.get("max_nodes", 500))
    nodes = []
    edges = []
    seen_funcs = []
    func_to_id = {}
    for ea in idautils.Functions():
        if len(func_to_id) >= max_nodes:
            break
        func_to_id[ea] = len(func_to_id)
        seen_funcs.append(ea)
        nodes.append({
            "id": func_to_id[ea],
            "ea": ea,
            "name": ida_funcs.get_func_name(ea) or "",
        })
    for ea in seen_funcs:
        src = func_to_id[ea]
        for item_ea in idautils.FuncItems(ea):
            for x in idautils.XrefsFrom(item_ea, 0):
                if x.type in (ida_xref.fl_CN, ida_xref.fl_CF) and x.to in func_to_id:
                    edges.append({"from": src, "to": func_to_id[x.to]})
    return {"nodes": nodes, "edges": edges, "node_count": len(nodes), "edge_count": len(edges)}


























def tool_enum_info(params):
    """Get the definition of an enum type: members, values, bitmask."""
    name = params.get("name")
    if not name:
        raise MCPError("parameter 'name' is required")
    import ida_typeinf

    til = ida_typeinf.get_idati()
    tif = til.get_named_type(name)
    if tif is None or not tif.is_enum():
        raise MCPError("enum not found: %r" % name)

    enum_id = idc.get_enum(name)
    members = []
    value = idc.get_first_enum_member(enum_id)
    while value != idc.BADADDR:
        member_id = idc.get_enum_member(enum_id, value, -1)
        members.append({
            "name": idc.get_enum_member_name(member_id),
            "value": value,
            "bmask": idc.get_enum_member_bmask(member_id),
            "comment": idc.get_enum_member_cmt(member_id) or "",
        })
        value = idc.get_next_enum_member(enum_id, value)
    return {
        "name": name,
        "size": tif.get_size(),
        "members": members,
        "member_count": len(members),
    }


# ---------------------------------------------------------------------------
# GUI collaboration tools
# ---------------------------------------------------------------------------






TOOLS = [
{
        "name": "lookup_funcs",
        "description": "Resolve one or more functions by address or name. Accepts a list or a comma-separated string.",
        "inputSchema": {
            "type": "object",
            "properties": {"queries": {"type": "array", "items": {"type": "string"}}},
            "required": ["queries"],
        },
    },
{
        "name": "int_convert",
        "description": "Convert numbers to decimal, hex, binary, bytes and ASCII. Accepts a number, string, or list.",
        "inputSchema": {
            "type": "object",
            "properties": {"inputs": {"type": "array", "items": {}}},
            "required": ["inputs"],
        },
    },
{
        "name": "list_funcs",
        "description": "List functions with name filtering, sorting and paging (page/page_size or offset/count).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "start": {"type": "integer"},
                "end": {"type": "integer"},
                "filter": {"type": "string"},
                "sorted": {"type": "boolean"},
                "include_signatures": {"type": "boolean"},
                "page": {"type": "integer"},
                "page_size": {"type": "integer"},
                "offset": {"type": "integer"},
                "count": {"type": "integer"},
            },
        },
    },
{
        "name": "list_globals",
        "description": "List named global (non-function) locations with filtering and paging.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "filter": {"type": "string"},
                "sorted": {"type": "boolean"},
                "page": {"type": "integer"},
                "page_size": {"type": "integer"},
                "offset": {"type": "integer"},
                "count": {"type": "integer"},
            },
        },
    },
{
        "name": "imports",
        "description": "List imported symbols with their module names (paged).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "page": {"type": "integer"},
                "page_size": {"type": "integer"},
                "offset": {"type": "integer"},
                "count": {"type": "integer"},
            },
        },
    },
{
        "name": "decompile",
        "description": "Decompile the function containing the given address or name.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "addr": {"type": "integer"},
                "name": {"type": "string"},
                "with_vars": {"type": "boolean"},
            },
        },
    },
{
        "name": "disasm",
        "description": "Disassemble a function with full details: signature (args, calling convention), stack frame and disassembly.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "addr": {"type": "integer"},
                "name": {"type": "string"},
                "max_lines": {"type": "integer"},
            },
        },
    },
{
        "name": "xrefs_to",
        "description": "Get cross-references to a list of addresses or names.",
        "inputSchema": {
            "type": "object",
            "properties": {"addrs": {"type": "array", "items": {}}},
            "required": ["addrs"],
        },
    },
{
        "name": "xrefs_to_field",
        "description": "Get cross-references to a struct field, e.g. 'MyStruct.field'. Accepts a list or CSV string.",
        "inputSchema": {
            "type": "object",
            "properties": {"queries": {"type": "array", "items": {"type": "string"}}},
            "required": ["queries"],
        },
    },
{
        "name": "callees",
        "description": "List functions called from the function(s) containing the given addresses.",
        "inputSchema": {
            "type": "object",
            "properties": {"addrs": {"type": "array", "items": {}}},
            "required": ["addrs"],
        },
    },
{
        "name": "xrefs_to_string",
        "description": "Find cross-references to a string literal by its exact or partial text.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "value": {"type": "string"},
                "partial": {"type": "boolean"},
            },
            "required": ["value"],
        },
    },
{
        "name": "callers_of",
        "description": "List functions that call the given function(s), with names and call-site offsets.",
        "inputSchema": {
            "type": "object",
            "properties": {"queries": {"type": "array", "items": {"type": "string"}}},
            "required": ["queries"],
        },
    },
{
        "name": "search_immediate",
        "description": "Search code for instructions referencing an immediate constant.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "value": {"type": "integer"},
                "start": {"type": "integer"},
                "end": {"type": "integer"},
                "max_results": {"type": "integer"},
            },
            "required": ["value"],
        },
    },
{
        "name": "batch_decompile",
        "description": "Decompile multiple functions in one call (list of addresses or names).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "queries": {"type": "array", "items": {}},
                "with_vars": {"type": "boolean"},
            },
        },
    },
{
        "name": "call_graph",
        "description": "Build the global call graph: functions as nodes, calls as edges.",
        "inputSchema": {
            "type": "object",
            "properties": {"max_nodes": {"type": "integer"}},
        },
    },
{
        "name": "enum_info",
        "description": "Get an enum type's definition: members, values, bitmask, comments.",
        "inputSchema": {
            "type": "object",
            "properties": {"name": {"type": "string"}},
            "required": ["name"],
        },
    }
]


TOOL_IMPL = {
    "lookup_funcs": tool_lookup_funcs,
    "int_convert": tool_int_convert,
    "list_funcs": tool_list_funcs,
    "list_globals": tool_list_globals,
    "imports": tool_imports,
    "decompile": tool_decompile,
    "disasm": tool_disasm,
    "xrefs_to": tool_xrefs_to,
    "xrefs_to_field": tool_xrefs_to_field,
    "callees": tool_callees,
    "xrefs_to_string": tool_xrefs_to_string,
    "callers_of": tool_callers_of,
    "search_immediate": tool_search_immediate,
    "batch_decompile": tool_batch_decompile,
    "call_graph": tool_call_graph,
    "enum_info": tool_enum_info,
}


import idaapi


class _InertQueryPlugin(idaapi.plugin_t):
    flags = 0
    comment = "ida-mcp helper module (not a plugin)"
    help = ""
    wanted_name = "ida-mcp-query"
    wanted_hotkey = ""

    def init(self):
        return idaapi.PLUGIN_SKIP

    def run(self, arg):
        pass

    def term(self):
        pass


def PLUGIN_ENTRY():
    return _InertQueryPlugin()
