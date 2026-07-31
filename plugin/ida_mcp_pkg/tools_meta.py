# -*- coding: utf-8 -*-
"""Metadata tools: PE/ELF headers, FLIRT results, PDB info, asm export, disasm with references."""

from .common import *


def tool_get_pe_info(params):
    """Parse the PE header of the loaded input file."""
    import struct

    dos = _read_file_bytes(0, 0x40)
    if len(dos) < 0x40 or dos[:2] != b"MZ":
        return {"error": "not a PE file (no MZ header)"}
    pe_off = struct.unpack_from("<I", dos, 0x3C)[0]
    pe = _read_file_bytes(pe_off, 0x18 + 0x60)
    if len(pe) < 4 or pe[:4] != b"PE\0\0":
        return {"error": "invalid PE signature"}
    machine, nsects, timestamp, _, _, opt_size, characteristics = struct.unpack_from("<HHIIIHH", pe, 4)
    opt = _read_file_bytes(pe_off + 24, opt_size)
    image_base = 0
    entry_rva = 0
    subsystem = 0
    magic = opt[:2]
    if magic == b"\x0b\x01":  # PE32
        entry_rva, image_base = struct.unpack_from("<II", opt, 16)
        subsystem = struct.unpack_from("<H", opt, 68)[0]
    elif magic == b"\x0b\x02":  # PE32+
        entry_rva = struct.unpack_from("<I", opt, 16)[0]
        image_base = struct.unpack_from("<Q", opt, 24)[0]
        subsystem = struct.unpack_from("<H", opt, 68)[0]
    return {
        "machine": hex(machine),
        "sections": nsects,
        "timestamp": timestamp,
        "characteristics": hex(characteristics),
        "optional_magic": "PE32+" if magic == b"\x0b\x02" else "PE32",
        "image_base": image_base,
        "entry_rva": entry_rva,
        "subsystem": subsystem,
    }


























def tool_get_elf_info(params):
    """Parse the ELF header of the loaded input file."""
    import struct

    eh = _read_file_bytes(0, 0x40)
    if len(eh) < 0x40 or eh[:4] != b"\x7fELF":
        return {"error": "not an ELF file"}
    elf_class = eh[4]
    data = eh[5]
    endian = "<" if data == 1 else ">"
    e_type, e_machine, e_version = struct.unpack_from(endian + "HHI", eh, 16)
    if elf_class == 2:  # ELF64
        e_entry = struct.unpack_from(endian + "Q", eh, 24)[0]
    else:
        e_entry = struct.unpack_from(endian + "I", eh, 24)[0]
    return {
        "class": "ELF64" if elf_class == 2 else "ELF32",
        "endian": "little" if data == 1 else "big",
        "type": e_type,
        "machine": e_machine,
        "version": e_version,
        "entry": e_entry,
    }


























def tool_get_flirt_results(params):
    """List functions recognized as library code by FLIRT signatures."""
    result = []
    for ea in idautils.Functions():
        f = ida_funcs.get_func(ea)
        if f and (f.flags & ida_funcs.FUNC_LIB):
            result.append({"ea": ea, "name": ida_funcs.get_func_name(ea) or ""})
    return {"lib_functions": result, "count": len(result)}


























def tool_get_pdb_info(params):
    """Return PDB/symbol source information for the loaded input file."""
    import os

    path = idc.get_input_file_path()
    pdb = ""
    if path:
        cand = os.path.splitext(path)[0] + ".pdb"
        if os.path.isfile(cand):
            pdb = cand
    return {
        "input_file": path,
        "pdb_candidate": pdb,
        "pdb_exists": bool(pdb),
        "has_imports": ida_nalt.get_import_module_qty() > 0,
    }


# ---------------------------------------------------------------------------
# Convenience / export
# ---------------------------------------------------------------------------

























def tool_disasm_with_refs(params):
    """Disassemble with operand references resolved to names."""
    ea = _resolve_ea(params)
    count = int(params.get("count", 10))
    lines = []
    max_ea = ida_ida.inf_get_max_ea()
    cur = ea
    for _ in range(count):
        if cur == idc.BADADDR or cur >= max_ea:
            break
        insn = ida_ua.insn_t()
        length = ida_ua.decode_insn(insn, cur)
        size = insn.size if length and insn.size else (length or 1)
        text = ida_lines.generate_disasm_line(cur, 0)
        refs = []
        for op in insn.ops:
            target = op.addr if op.addr != idc.BADADDR else 0
            if target and (ida_bytes.is_loaded(target) or ida_segment.getseg(target)):
                refs.append({
                    "op_addr": target,
                    "name": ida_name.get_name(target) or ida_funcs.get_func_name(target) or hex(target),
                })
        lines.append({
            "ea": cur,
            "size": size,
            "text": text,
            "refs": refs,
        })
        cur = idc.next_head(cur, max_ea)
    return {"start_ea": ea, "lines": lines, "count": len(lines)}


























def tool_export_asm(params):
    """Export the disassembly of a function or range as plain text."""
    ea = _resolve_ea(params)
    f = ida_funcs.get_func(ea)
    if f:
        start, end = f.start_ea, f.end_ea
    else:
        start = ea
        end = int(params.get("end") or params.get("size") or (start + 1))
        if params.get("size"):
            end = start + end
    lines = []
    cur = start
    max_ea = ida_ida.inf_get_max_ea()
    while cur < end and cur != idc.BADADDR and cur < max_ea:
        insn = ida_ua.insn_t()
        length = ida_ua.decode_insn(insn, cur)
        size = insn.size if length and insn.size else (length or 1)
        raw = ida_bytes.get_bytes(cur, size)
        text = ida_lines.generate_disasm_line(cur, 0)
        lines.append("%08X  %-24s %s" % (cur, raw.hex(" ") if raw else "", text))
        cur = idc.next_head(cur, max_ea)
    return {
        "start_ea": start,
        "end_ea": end,
        "asm": "\n".join(lines),
        "line_count": len(lines),
    }


# ---------------------------------------------------------------------------
# Search & symbol enhancements (wildcards, floats, string refs)
# ---------------------------------------------------------------------------






TOOLS = [
{
        "name": "get_pe_info",
        "description": "Parse the PE header of the loaded input file.",
        "inputSchema": {"type": "object", "properties": {}},
    },
{
        "name": "get_elf_info",
        "description": "Parse the ELF header of the loaded input file.",
        "inputSchema": {"type": "object", "properties": {}},
    },
{
        "name": "get_flirt_results",
        "description": "List functions recognized as library code by FLIRT signatures.",
        "inputSchema": {"type": "object", "properties": {}},
    },
{
        "name": "get_pdb_info",
        "description": "Return PDB/symbol source information for the loaded input file.",
        "inputSchema": {"type": "object", "properties": {}},
    },
{
        "name": "disasm_with_refs",
        "description": "Disassemble with operand references resolved to names.",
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
        "name": "export_asm",
        "description": "Export the disassembly of a function or range as plain text.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "ea": {"type": "integer"},
                "name": {"type": "string"},
                "end": {"type": "integer"},
                "size": {"type": "integer"},
            },
        },
    }
]


TOOL_IMPL = {
    "get_pe_info": tool_get_pe_info,
    "get_elf_info": tool_get_elf_info,
    "get_flirt_results": tool_get_flirt_results,
    "get_pdb_info": tool_get_pdb_info,
    "disasm_with_refs": tool_disasm_with_refs,
    "export_asm": tool_export_asm,
}


import idaapi


class _InertMetaPlugin(idaapi.plugin_t):
    flags = 0
    comment = "ida-mcp helper module (not a plugin)"
    help = ""
    wanted_name = "ida-mcp-meta"
    wanted_hotkey = ""

    def init(self):
        return idaapi.PLUGIN_SKIP

    def run(self, arg):
        pass

    def term(self):
        pass


def PLUGIN_ENTRY():
    return _InertMetaPlugin()
