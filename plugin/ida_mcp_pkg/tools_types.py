# -*- coding: utf-8 -*-
"""Local type tools: struct/union/enum listing and creation, structure details, function prototypes, data making."""

from .common import *


def _type_kind(tif):
    """Classify a tinfo_t into a short kind string."""
    try:
        if tif.is_union():
            return "union"
        if tif.is_struct():
            return "struct"
        if tif.is_enum():
            return "enum"
        if tif.is_typedef():
            return "typedef"
        if tif.is_func():
            return "func"
    except Exception:
        pass
    return "other"


def _tinfo_name(tif):
    try:
        name = tif.get_type_name()
        if name:
            return name
    except Exception:
        pass
    try:
        return str(tif)
    except Exception:
        return ""


def _udt_members(tif):
    """Return the udt_type_data_t of a struct/union tinfo, or None."""
    import ida_typeinf

    udt = ida_typeinf.udt_type_data_t()
    try:
        if not tif.get_udt_details(udt):
            return None
    except Exception:
        return None
    return udt


def _iter_udt_members(udt):
    """Iterate udm_t members of a udt_type_data_t."""
    try:
        for i in range(udt.size()):
            try:
                yield udt[i]
            except Exception:
                yield udt.at(i)
    except Exception:
        return


def tool_list_local_types(params):
    """List all named local types in the IDB's type library."""
    import ida_typeinf

    til = ida_typeinf.get_idati()
    result = []
    names = set()
    try:
        for name in til.type_names:
            if name in names:
                continue
            names.add(name)
            try:
                tif = til.get_named_type(name)
            except Exception:
                tif = None
            if tif is None:
                continue
            kind = _type_kind(tif)
            entry = {"name": name, "kind": kind}
            if kind in ("struct", "union"):
                udt = _udt_members(tif)
                if udt is not None:
                    entry["size"] = udt.total_size
                    entry["member_count"] = udt.size()
            result.append(entry)
    except Exception as exc:
        raise MCPError("failed to enumerate local types: %s" % exc)
    result.sort(key=lambda x: (x["kind"], x["name"]))
    return {"types": result, "count": len(result)}


























def tool_list_structures(params):
    """List all struct/union local types with size and member count."""
    import ida_typeinf

    til = ida_typeinf.get_idati()
    result = []
    try:
        for name in til.type_names:
            try:
                tif = til.get_named_type(name)
            except Exception:
                tif = None
            if tif is None:
                continue
            kind = _type_kind(tif)
            if kind not in ("struct", "union"):
                continue
            udt = _udt_members(tif)
            entry = {
                "name": name,
                "kind": kind,
                "size": udt.total_size if udt is not None else None,
                "member_count": udt.size() if udt is not None else 0,
            }
            result.append(entry)
    except Exception as exc:
        raise MCPError("failed to enumerate structures: %s" % exc)
    result.sort(key=lambda x: (x["kind"], x["name"]))
    return {"structures": result, "count": len(result)}


























def tool_get_structure(params):
    """Return the full definition of a struct/union, including fields."""
    import ida_typeinf

    name = params.get("name")
    if not name:
        raise MCPError("parameter 'name' is required (a struct/union type name)")
    til = ida_typeinf.get_idati()
    tif = til.get_named_type(name)
    if tif is None:
        raise MCPError("local type not found: %r" % name)
    kind = _type_kind(tif)
    if kind not in ("struct", "union"):
        raise MCPError("%r is a %s, not a struct/union" % (name, kind))
    udt = _udt_members(tif)
    if udt is None:
        raise MCPError("failed to read layout of %r" % name)
    fields = []
    for m in _iter_udt_members(udt):
        fields.append({
            "name": m.name,
            "offset_bits": m.offset,
            "size_bits": m.size,
            "type": str(m.type),
            "comment": m.cmt or "",
        })
    return {
        "name": name,
        "kind": kind,
        "size": udt.total_size,
        "unpadded_size": udt.unpadded_size,
        "alignment": udt.effalign,
        "fields": fields,
        "field_count": len(fields),
    }


























def tool_create_struct(params):
    """Create a struct/union local type from field definitions."""
    import ida_typeinf

    name = params.get("name")
    if not name:
        raise MCPError("parameter 'name' is required")
    is_union = bool(params.get("is_union", False))
    fields = params.get("fields") or []
    til = ida_typeinf.get_idati()
    if til.get_named_type(name) is not None:
        raise MCPError("type already exists: %r" % name)
    udt = ida_typeinf.udt_type_data_t()
    udt.is_union = is_union
    for f in fields:
        fname = f.get("name", "")
        ftype = f.get("type", "int")
        ftif = ida_typeinf.tinfo_t()
        err = ida_typeinf.parse_decl(ftif, til, ftype, 0)
        if err:
            raise MCPError("cannot parse field type %r: %s" % (ftype, err))
        udm = udt.push_back()
        udm.name = fname
        udm.type = ftif
    tif = ida_typeinf.tinfo_t()
    if not tif.create_udt(udt, ida_typeinf.BTF_STRUCT if not is_union else ida_typeinf.BTF_UNION):
        raise MCPError("failed to create %s" % name)
    ok = tif.set_numbered_type(til, -1, ida_typeinf.NTF_TYPE, name)
    if ok != ida_typeinf.TERR_OK:
        raise MCPError("failed to add local type %r" % name)
    return {"name": name, "kind": "union" if is_union else "struct", "field_count": len(fields)}


























def tool_add_enum(params):
    """Create an enum with named members."""
    name = params.get("name")
    if not name:
        raise MCPError("parameter 'name' is required")
    members = params.get("members") or []
    enum_id = idc.add_enum(-1, name, 0)
    if enum_id == idc.BADADDR:
        raise MCPError("failed to create enum %r" % name)
    added = 0
    for m in members:
        mname = m.get("name")
        mvalue = int(m.get("value", 0))
        ok = idc.add_enum_member(enum_id, mname, mvalue, -1)
        if ok in (0, 1):
            added += 1
    return {"name": name, "enum_id": enum_id, "members_added": added}


























def tool_set_func_prototype(params):
    """Set or replace a function's prototype (signature) via a C declaration."""
    ea = _resolve_ea(params)
    proto = params.get("prototype") or params.get("type")
    if not proto:
        raise MCPError("parameter 'prototype' is required (C declaration)")
    ok = idc.apply_type(ea, proto)
    return {"ea": ea, "prototype": proto, "applied": bool(ok)}


























def tool_make_data(params):
    """Define the item at an address as data of a given type."""
    ea = _resolve_ea(params)
    kind = params.get("kind", "byte")
    size = int(params.get("size", 1))
    flags = {
        "byte": ida_bytes.FF_BYTE,
        "word": ida_bytes.FF_WORD,
        "dword": ida_bytes.FF_DWORD,
        "qword": ida_bytes.FF_QWORD,
        "oword": ida_bytes.FF_OWORD,
        "float": ida_bytes.FF_FLOAT,
        "double": ida_bytes.FF_DOUBLE,
        "tbyte": ida_bytes.FF_TBYTE,
        "packreal": ida_bytes.FF_PACKREAL,
        "string": ida_bytes.FF_ASCII,
        "struct": ida_bytes.FF_STRUCT,
    }.get(kind)
    if flags is None:
        raise MCPError("unknown data kind %r" % kind)
    ok = ida_bytes.create_data(ea, flags, size, idc.BADADDR)
    return {"ea": ea, "kind": kind, "size": size, "created": bool(ok)}


























def tool_create_function(params):
    """Create a function at the given address range."""
    start = _resolve_ea(params)
    end = int(params.get("end") or params.get("size") or 0)
    if end == 0:
        raise MCPError("parameter 'end' or 'size' is required")
    if params.get("size"):
        end = start + end
    ok = ida_funcs.add_func(start, end)
    return {"start_ea": start, "end_ea": end, "created": bool(ok)}


# ---------------------------------------------------------------------------
# Debugger integration
# ---------------------------------------------------------------------------






TOOLS = [
{
        "name": "list_local_types",
        "description": "List all named local types in the IDB (structs, unions, enums, typedefs, function types) with their kind and, for structs/unions, size and member count.",
        "inputSchema": {"type": "object", "properties": {}},
    },
{
        "name": "list_structures",
        "description": "List all struct/union local types with their size and member count.",
        "inputSchema": {"type": "object", "properties": {}},
    },
{
        "name": "get_structure",
        "description": "Get the full definition of a struct/union by name, including every field's name, bit offset, bit size, type and comment.",
        "inputSchema": {
            "type": "object",
            "properties": {"name": {"type": "string"}},
            "required": ["name"],
        },
    },
{
        "name": "create_struct",
        "description": "Create a struct/union local type from field definitions.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "name": {"type": "string"},
                "is_union": {"type": "boolean"},
                "fields": {"type": "array", "items": {"type": "object"}},
            },
            "required": ["name"],
        },
    },
{
        "name": "add_enum",
        "description": "Create an enum with named members.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "name": {"type": "string"},
                "bitfield": {"type": "boolean"},
                "members": {"type": "array", "items": {"type": "object"}},
            },
            "required": ["name"],
        },
    },
{
        "name": "set_func_prototype",
        "description": "Set or replace a function's prototype via a C declaration.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "ea": {"type": "integer"},
                "name": {"type": "string"},
                "prototype": {"type": "string"},
            },
            "required": ["prototype"],
        },
    },
{
        "name": "make_data",
        "description": "Define the item at an address as data of a given kind (byte, word, dword, qword, float, string, ...).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "ea": {"type": "integer"},
                "name": {"type": "string"},
                "kind": {"type": "string"},
                "size": {"type": "integer"},
            },
            "required": ["kind"],
        },
    },
{
        "name": "create_function",
        "description": "Create a function at the given address range.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "ea": {"type": "integer"},
                "end": {"type": "integer"},
                "size": {"type": "integer"},
            },
        },
    }
]


TOOL_IMPL = {
    "list_local_types": tool_list_local_types,
    "list_structures": tool_list_structures,
    "get_structure": tool_get_structure,
    "create_struct": tool_create_struct,
    "add_enum": tool_add_enum,
    "set_func_prototype": tool_set_func_prototype,
    "make_data": tool_make_data,
    "create_function": tool_create_function,
}


import idaapi


class _InertTypesPlugin(idaapi.plugin_t):
    flags = 0
    comment = "ida-mcp helper module (not a plugin)"
    help = ""
    wanted_name = "ida-mcp-types"
    wanted_hotkey = ""

    def init(self):
        return idaapi.PLUGIN_SKIP

    def run(self, arg):
        pass

    def term(self):
        pass


def PLUGIN_ENTRY():
    return _InertTypesPlugin()
