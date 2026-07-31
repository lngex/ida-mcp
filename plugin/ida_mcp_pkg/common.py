# -*- coding: utf-8 -*-
"""Shared helpers for the ida-mcp plugin."""

import json
import re

import idaapi
import ida_bytes
import ida_funcs
import ida_gdl
import ida_ida
import ida_lines
import ida_name
import ida_nalt
import ida_segment
import ida_ua
import ida_xref
import idautils
import idc
import ida_kernwin


try:
    import ida_hexrays
    HAS_HEXRAYS = True
except Exception:
    HAS_HEXRAYS = False

class MCPError(Exception):
    """Raised when a tool fails in a way that should be reported to the client."""


_msg_log = []


# IDA scans every .py in the plugins dir and requires a PLUGIN_ENTRY symbol.
# This module is a helper, not a plugin; return an inert plugin so IDA skips it.
class InertPlugin(idaapi.plugin_t):
    flags = 0
    comment = "ida-mcp helper module (not a plugin)"
    help = ""
    wanted_name = "ida-mcp-inert"
    wanted_hotkey = ""

    def init(self):
        return idaapi.PLUGIN_SKIP

    def run(self, arg):
        pass

    def term(self):
        pass


def PLUGIN_ENTRY():
    return InertPlugin()



def _resolve_ea(params):
    """Resolve an address from an 'ea' int or a 'name' string."""
    ea = params.get("ea", params.get("addr"))
    name = params.get("name")
    if ea is not None:
        return int(ea)
    if name:
        resolved = idc.get_name_ea_simple(str(name))
        if resolved != idc.BADADDR:
            return resolved
        # fall back to a scan of all named locations
        for cand in idautils.Names():
            if cand[1] == name:
                return cand[0]
        raise MCPError("name not found: %r" % name)
    raise MCPError("tool needs an 'ea' or 'name' parameter")




def _func_info(ea):
    f = ida_funcs.get_func(ea)
    if not f:
        return None
    chunks = [(c[0], c[1]) for c in idautils.Chunks(ea)]
    return {
        "start_ea": f.start_ea,
        "end_ea": f.end_ea,
        "size": f.end_ea - f.start_ea,
        "name": ida_funcs.get_func_name(ea) or "",
        "flags": f.flags,
        "chunks": chunks,
    }




def _disasm_lines(start_ea, count):
    lines = []
    ea = start_ea
    max_ea = ida_ida.inf_get_max_ea()
    for _ in range(max(1, min(int(count), 500))):
        if ea == idc.BADADDR or ea >= max_ea:
            break
        insn = ida_ua.insn_t()
        length = ida_ua.decode_insn(insn, ea)
        size = insn.size if length and insn.size else (length or 1)
        text = ida_lines.generate_disasm_line(ea, 0)
        raw = ida_bytes.get_bytes(ea, size)
        lines.append({
            "ea": ea,
            "size": size,
            "bytes": raw.hex(" ") if raw else "",
            "text": text,
        })
        ea = idc.next_head(ea, max_ea)
    return lines




def _iter_widgets():
    """Yield open IDA widgets, best-effort across IDA versions."""
    import ida_kernwin

    yielded = set()
    try:
        w = ida_kernwin.get_current_widget()
        if w is not None:
            yielded.add(w)
            yield w
    except Exception:
        pass
    for name in ("get_widget_list", "get_widgets", "get_all_widgets"):
        fn = getattr(ida_kernwin, name, None)
        if fn is None:
            continue
        try:
            for w in fn():
                if w is not None and w not in yielded:
                    yielded.add(w)
                    yield w
        except Exception:
            continue




def _find_pseudocode_vdui(func_ea=None):
    """Return the vdui_t of an open pseudocode window for the function, if any."""
    if not HAS_HEXRAYS:
        return None
    candidates = []
    try:
        candidates.append(ida_kernwin.get_current_widget())
    except Exception:
        pass
    try:
        candidates.extend(_iter_widgets())
    except Exception:
        pass
    if func_ea is not None:
        try:
            fname = ida_funcs.get_func_name(func_ea)
            if fname:
                w = ida_kernwin.find_widget(fname)
                if w is not None:
                    candidates.append(w)
        except Exception:
            pass
    for w in candidates:
        if w is None:
            continue
        try:
            vdui = ida_hexrays.get_widget_vdui(w)
        except Exception:
            continue
        if vdui is None or vdui.cfunc is None:
            continue
        entry_ea = getattr(vdui.cfunc, "entry_ea", None)
        if func_ea is not None and entry_ea != func_ea:
            continue
        return vdui
    return None




def _pseudocode_text(cf):
    """Return pseudocode text from a cfunc, tolerating 9.x strvec_t variants."""
    try:
        lines = []
        for item in cf.get_pseudocode():
            line = getattr(item, "line", None)
            lines.append(str(line) if line is not None else str(item))
        if lines:
            text = "\n".join(lines)
            return _clean_pseudocode(text)
    except Exception:
        pass
    return _clean_pseudocode(str(cf))




def _clean_pseudocode(text):
    """Strip Hex-Rays markup and noise for pure, C-like text output."""
    import re

    if not text:
        return text
    # Remove Hex-Rays color/address markup (\x01\x02 tags, (0000...) labels,
    # '!' type markers) using IDA's own tag stripper when available.
    try:
        text = ida_lines.tag_remove(text)
    except Exception:
        text = re.sub(r"[\x01-\x1f]", "", text)
        text = re.sub(r"\([0-9A-Fa-f]{8,16}\)", "", text)
        text = text.replace("!", "")
    # Drop stray calling-convention markers shown in cast/type positions.
    text = re.sub(r"callcnv_\w+", "", text)
    # Remove redundant int casts like (int)foo, (char)bar, (__int64)x.
    text = re.sub(r"\((?:int|char|short|__int8|__int16|__int32|__int64|signed __int8|signed __int16|signed __int32|signed __int64|unsigned __int8|unsigned __int16|unsigned __int32|unsigned __int64|__int64|long|float|double)\)", "", text)
    return text.strip("\n")




def _xref_entry(x):
    """Build a human-friendly xref entry with the containing function name."""
    try:
        type_name = idautils.XrefTypeName(x.type)
    except Exception:
        type_name = str(x.type)
    frm_func = ida_funcs.get_func(x.frm)
    to_func = ida_funcs.get_func(x.to)
    return {
        "from": x.frm,
        "from_name": ida_funcs.get_func_name(x.frm) or ida_name.get_name(x.frm) or "",
        "from_func": frm_func.start_ea if frm_func else None,
        "to": x.to,
        "to_name": ida_funcs.get_func_name(x.to) or ida_name.get_name(x.to) or "",
        "to_func": to_func.start_ea if to_func else None,
        "type": x.type,
        "type_name": type_name,
        "is_code": bool(x.iscode),
    }


# ---------------------------------------------------------------------------
# MCP tools
# ---------------------------------------------------------------------------



def _normalize_queries(queries):
    """Accept a list or a comma-separated string and return a list of strings."""
    if queries is None:
        return []
    if isinstance(queries, str):
        return [q.strip() for q in queries.split(",") if q.strip()]
    if isinstance(queries, (list, tuple)):
        return [str(q).strip() for q in queries if str(q).strip()]
    return [str(queries)]




def _parse_addr_or_name(query):
    """Return (ea, name) for a query that is an address or a symbol name."""
    try:
        return int(query, 0), None
    except (ValueError, TypeError):
        pass
    try:
        ea = idc.get_name_ea_simple(query)
        if ea != idc.BADADDR:
            return ea, query
    except Exception:
        pass
    raise MCPError("could not resolve %r as an address or name" % query)




def _func_signature(ea):
    """Return argument names/types and calling convention for a function."""
    import ida_typeinf

    f = ida_funcs.get_func(ea)
    if not f:
        return None
    tif = ida_typeinf.tinfo_t()
    if not ida_nalt.get_tinfo(tif, ea):
        return None
    fi = ida_typeinf.func_type_data_t()
    if not tif.get_func_details(fi):
        return None
    args = []
    for arg in fi:
        args.append({
            "name": arg.name,
            "type": str(arg.type),
            "argloc": str(arg.argloc),
        })
    return {
        "cc": str(fi.get_cc()),
        "rettype": str(fi.rettype),
        "args": args,
        "nargs": len(args),
    }




def _func_stack(ea):
    """Return stack frame details for a function."""
    import ida_frame

    f = ida_funcs.get_func(ea)
    if not f:
        return None
    return {
        "frame_size": ida_frame.get_frame_size(f),
        "frame_retsize": ida_frame.get_frame_retsize(f),
        "argsize": f.argsize,
        "frsize": f.frsize,
        "frregs": f.frregs,
        "fpd": f.fpd,
    }




def _page_slice(params, total):
    """Apply page/page_size or offset/count paging, return a slice range."""
    offset = params.get("offset")
    count = params.get("count")
    page = params.get("page")
    page_size = params.get("page_size")
    if offset is None and page is not None:
        size = int(page_size or 20)
        page = max(1, int(page))
        offset = (page - 1) * size
        count = size
    offset = int(offset or 0)
    count = int(count or 0)
    if count <= 0:
        count = total
    return offset, min(count, max(0, total - offset))





__all__ = [
    "MCPError",
    "HAS_HEXRAYS",
    "_msg_log",
    "_resolve_ea",
    "_func_info",
    "_disasm_lines",
    "_iter_widgets",
    "_find_pseudocode_vdui",
    "_pseudocode_text",
    "_clean_pseudocode",
    "_xref_entry",
    "_normalize_queries",
    "_parse_addr_or_name",
    "_func_signature",
    "_func_stack",
    "_page_slice",
    "ida_bytes",
    "ida_funcs",
    "ida_gdl",
    "ida_ida",
    "ida_lines",
    "ida_name",
    "ida_nalt",
    "ida_segment",
    "ida_ua",
    "ida_xref",
    "idautils",
    "idc",
    "ida_kernwin",
    "ida_hexrays",
    "json",
    "re",
    "PLUGIN_ENTRY",
    "InertPlugin",
]
