# -*- coding: utf-8 -*-
"""IL2CPP/Unity helpers: method lookup, string literals, class fields, vtables, pointer tables, clustering."""

from .common import *


def _fnmatch(name, pattern):
    """Case-insensitive glob match: '*' and '?' supported."""
    import fnmatch

    return fnmatch.fnmatchcase(name.lower(), pattern.lower())


def _il2cpp_decode_method_name(raw):
    """Best-effort pretty name for IL2CPP symbols (Namespace.Class$$Method)."""
    if not raw:
        return raw
    return raw.replace("$$", ".").replace("::", ".")


def tool_search_functions(params):
    """Fuzzy/glob function search, e.g. '*Camera*WorldToScreen*'."""
    pattern = params.get("pattern") or params.get("query")
    if not pattern:
        raise MCPError("parameter 'pattern' is required, e.g. '*WorldToScreen*'")
    start = int(params.get("start", ida_ida.inf_get_min_ea()))
    end = int(params.get("end", ida_ida.inf_get_max_ea()))
    limit = int(params.get("max_results", 50))
    results = []
    for ea in idautils.Functions(start, end):
        name = ida_funcs.get_func_name(ea) or ""
        if _fnmatch(name, pattern):
            info = _func_info(ea)
            if info:
                results.append(info)
            if len(results) >= limit:
                break
    return {"pattern": pattern, "functions": results, "count": len(results), "truncated": len(results) >= limit}


























def tool_search_immediate_f(params):
    """Search code for instructions referencing an immediate or float constant."""
    value = params.get("value")
    if value is None:
        raise MCPError("parameter 'value' is required")
    as_float = bool(params.get("as_float", False))
    start = int(params.get("start", ida_ida.inf_get_min_ea()))
    end = int(params.get("end", ida_ida.inf_get_max_ea()))
    limit = int(params.get("max_results", 50))
    if as_float:
        import struct

        target_bits = struct.pack("<f", float(value))
        target = int.from_bytes(target_bits, "little")
    else:
        target = int(value)
    results = []
    insn = ida_ua.insn_t()
    ea = start
    while ea < end and ea != idc.BADADDR and len(results) < limit:
        length = ida_ua.decode_insn(insn, ea)
        if length:
            matched = False
            for op in insn.ops:
                if op.type in (ida_ua.o_imm, ida_ua.o_near, ida_ua.o_far):
                    if op.value == target:
                        matched = True
                        break
                    if as_float:
                        low = op.value & 0xFFFFFFFF
                        if low == target:
                            matched = True
                            break
            if matched:
                results.append({"ea": ea, "text": ida_lines.generate_disasm_line(ea, 0)})
            ea = idc.next_head(ea, end)
        else:
            ea += 1
    return {"value": value, "as_float": as_float, "matches": results, "count": len(results)}


























def tool_xrefs_at(params):
    """Given an address, list all code locations referencing it with their function."""
    ea = _resolve_ea(params)
    xrefs = [_xref_entry(x) for x in idautils.XrefsTo(ea)]
    return {
        "ea": ea,
        "name": ida_name.get_name(ea) or "",
        "xrefs": xrefs,
        "count": len(xrefs),
    }


# ---------------------------------------------------------------------------
# IL2CPP / Unity helpers
# ---------------------------------------------------------------------------

























def tool_il2cpp_lookup_method(params):
    """Find a method by IL2CPP metadata name, e.g. 'Camera.WorldToScreenPoint'."""
    name = params.get("name")
    if not name:
        raise MCPError("parameter 'name' is required")
    base = ida_ida.inf_get_min_ea()
    name = name.replace(".", "$$", 1) if "$$" not in name else name
    pattern = "*" + name + "*"
    results = []
    for ea in idautils.Functions():
        fname = ida_funcs.get_func_name(ea) or ""
        if _fnmatch(fname, pattern) or _fnmatch(fname, "*" + name.replace("$$", "::") + "*"):
            results.append({
                "ea": ea,
                "rva": ea - base,
                "name": fname,
                "pretty": _il2cpp_decode_method_name(fname),
            })
    if not results:
        # fall back to string literal table for metadata names
        strings = idautils.Strings()
        for s in strings:
            try:
                text = str(s)
            except Exception:
                continue
            if name.split(".")[-1] in text or name.split("$$")[-1] in text:
                results.append({"ea": s.ea, "rva": s.ea - base, "string": text, "kind": "string_literal"})
    return {"query": name, "matches": results[:50], "count": min(len(results), 50)}


























def tool_il2cpp_string_literals(params):
    """List IL2CPP StringLiteral entries: content and references."""
    substring = params.get("filter")
    limit = int(params.get("max_results", 100))
    results = []
    for ea, name in idautils.Names():
        if "stringLiteral" not in name:
            continue
        value = ""
        raw = ida_bytes.get_strlit_contents(ea, 0, ida_nalt.STRTYPE_C)
        if raw:
            try:
                value = raw.decode("utf-8", "replace")
            except Exception:
                value = raw.hex(" ")
        if substring and substring.lower() not in value.lower():
            continue
        results.append({
            "ea": ea,
            "name": name,
            "value": value,
            "xrefs": [_xref_entry(x) for x in idautils.XrefsTo(ea)],
        })
        if len(results) >= limit:
            break
    return {"literals": results, "count": len(results)}


























def tool_il2cpp_class_fields(params):
    """Given an Il2CppClass address, dump field name -> offset pairs."""
    ea = _resolve_ea(params)
    f = ida_funcs.get_func(ea) or None
    # Find the class info structure via referenced strings / names nearby is
    # unreliable; instead expose what we can: xrefs and named fields.
    xrefs = [_xref_entry(x) for x in idautils.XrefsTo(ea)]
    fields = []
    for x in idautils.XrefsFrom(ea, 0):
        if not x.iscode:
            continue
        name = ida_name.get_name(x.to) or ""
        if name:
            fields.append({"ea": x.to, "name": name, "offset": x.to - ea})
    return {"class_ea": ea, "fields": fields[:200], "field_count": len(fields), "xrefs": xrefs[:50]}


























def tool_il2cpp_vtable(params):
    """Dump a vtable at an address: function pointer slots with names."""
    ea = _resolve_ea(params)
    ptr_size = 8 if ida_ida.inf_is_64bit() else 4
    slots = []
    for i in range(int(params.get("count", 64))):
        slot_ea = ea + i * ptr_size
        target = ida_bytes.get_qword(slot_ea) if ptr_size == 8 else ida_bytes.get_dword(slot_ea)
        if target == 0 or target == idc.BADADDR or not ida_bytes.is_loaded(slot_ea):
            break
        name = ida_funcs.get_func_name(target) or ida_name.get_name(target) or ""
        slots.append({"index": i, "slot_ea": slot_ea, "target": target, "name": name})
    return {"vtable_ea": ea, "slot_size": ptr_size, "slots": slots, "count": len(slots)}


# ---------------------------------------------------------------------------
# Deobfuscation & clustering
# ---------------------------------------------------------------------------

























def tool_find_function_pointers(params):
    """Scan data for pointers that land inside functions (vtable/pointer tables)."""
    start = int(params.get("start", ida_ida.inf_get_min_ea()))
    end = int(params.get("end", ida_ida.inf_get_max_ea()))
    ptr_size = 8 if ida_ida.inf_is_64bit() else 4
    limit = int(params.get("max_results", 200))
    results = []
    ea = start
    read = ida_bytes.get_qword if ptr_size == 8 else ida_bytes.get_dword
    while ea < end and len(results) < limit:
        if not ida_bytes.is_loaded(ea):
            ea += ptr_size
            continue
        target = read(ea)
        if target != 0 and target != idc.BADADDR:
            f = ida_funcs.get_func(target)
            if f:
                results.append({
                    "slot_ea": ea,
                    "target": target,
                    "func": f.start_ea,
                    "name": ida_funcs.get_func_name(target) or "",
                })
        ea += ptr_size
    return {"pointers": results, "count": len(results), "truncated": len(results) >= limit}


























def tool_cluster_similar(params):
    """Cluster functions by similarity of their first N bytes (IL2CPP generics)."""
    nbytes = int(params.get("bytes", 64))
    limit = int(params.get("max_functions", 500))
    clusters = {}
    order = []
    count = 0
    for ea in idautils.Functions():
        if count >= limit:
            break
        count += 1
        raw = ida_bytes.get_bytes(ea, nbytes)
        if not raw:
            continue
        key = raw.hex()
        if key not in clusters:
            clusters[key] = []
            order.append(key)
        clusters[key].append({"ea": ea, "name": ida_funcs.get_func_name(ea) or ""})
    result = []
    for key in order:
        members = clusters[key]
        if len(members) > 1:
            result.append({"signature": key[:32] + "...", "count": len(members), "functions": members})
    return {"clusters": result, "cluster_count": len(result)}




TOOLS = [
{
        "name": "search_functions",
        "description": "Glob/pattern function search, e.g. '*WorldToScreen*'.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "pattern": {"type": "string"},
                "start": {"type": "integer"},
                "end": {"type": "integer"},
                "max_results": {"type": "integer"},
            },
            "required": ["pattern"],
        },
    },
{
        "name": "search_immediate_f",
        "description": "Search code for immediate or float constants (e.g. 0x3F000000, 100.0).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "value": {},
                "as_float": {"type": "boolean"},
                "start": {"type": "integer"},
                "end": {"type": "integer"},
                "max_results": {"type": "integer"},
            },
            "required": ["value"],
        },
    },
{
        "name": "xrefs_at",
        "description": "Given an address, list all code locations referencing it with their function names.",
        "inputSchema": {
            "type": "object",
            "properties": {"ea": {"type": "integer"}, "name": {"type": "string"}},
        },
    },
{
        "name": "il2cpp_lookup_method",
        "description": "Find a method by IL2CPP metadata name, e.g. 'Camera.WorldToScreenPoint'.",
        "inputSchema": {
            "type": "object",
            "properties": {"name": {"type": "string"}},
            "required": ["name"],
        },
    },
{
        "name": "il2cpp_string_literals",
        "description": "List IL2CPP StringLiteral entries: content and references.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "filter": {"type": "string"},
                "max_results": {"type": "integer"},
            },
        },
    },
{
        "name": "il2cpp_class_fields",
        "description": "Dump field name -> offset pairs for an Il2CppClass address.",
        "inputSchema": {
            "type": "object",
            "properties": {"ea": {"type": "integer"}, "name": {"type": "string"}},
        },
    },
{
        "name": "il2cpp_vtable",
        "description": "Dump a vtable at an address: function pointer slots with names.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "ea": {"type": "integer"},
                "name": {"type": "string"},
                "count": {"type": "integer"},
            },
        },
    },
{
        "name": "find_function_pointers",
        "description": "Scan data for pointers that land inside functions (vtable/pointer tables).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "start": {"type": "integer"},
                "end": {"type": "integer"},
                "max_results": {"type": "integer"},
            },
        },
    },
{
        "name": "cluster_similar",
        "description": "Cluster functions by similarity of their first N bytes (IL2CPP generics).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "bytes": {"type": "integer"},
                "max_functions": {"type": "integer"},
            },
        },
    }
]


TOOL_IMPL = {
    "search_functions": tool_search_functions,
    "search_immediate_f": tool_search_immediate_f,
    "xrefs_at": tool_xrefs_at,
    "il2cpp_lookup_method": tool_il2cpp_lookup_method,
    "il2cpp_string_literals": tool_il2cpp_string_literals,
    "il2cpp_class_fields": tool_il2cpp_class_fields,
    "il2cpp_vtable": tool_il2cpp_vtable,
    "find_function_pointers": tool_find_function_pointers,
    "cluster_similar": tool_cluster_similar,
}


import idaapi


class _InertIl2cppPlugin(idaapi.plugin_t):
    flags = 0
    comment = "ida-mcp helper module (not a plugin)"
    help = ""
    wanted_name = "ida-mcp-il2cpp"
    wanted_hotkey = ""

    def init(self):
        return idaapi.PLUGIN_SKIP

    def run(self, arg):
        pass

    def term(self):
        pass


def PLUGIN_ENTRY():
    return _InertIl2cppPlugin()
