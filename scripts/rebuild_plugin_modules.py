# -*- coding: utf-8 -*-
"""Rebuild the ida-mcp plugin modules from clean sources.

* Schemas come from plugin/_schema_source.py (a surviving dump that contains
  all 64 tool schemas).
* Function bodies come from the first matching `def tool_*` block in each
  current module file (the files may contain duplicated TOOLS blocks from
  earlier failed runs, but the function bodies are intact).

The script overwrites every module file with a single clean copy.
"""

import io
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PLUGIN = os.path.join(ROOT, "plugin")


def read(path):
    with io.open(path, "r", encoding="utf-8-sig") as fh:
        return fh.read()


def write(path, text):
    with io.open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


def extract_schemas(text):
    """Return {tool_name: schema_source} for each `{ "name": ... }` entry."""
    anchor = text.find('"name": "get_root_info"')
    if anchor != -1:
        start = text.rfind("{", 0, anchor)
        if start != -1:
            text = text[start:]
    entries = {}
    depth = 0
    buf = []
    for ch in text:
        if ch == "{":
            if depth == 0:
                buf = []
            depth += 1
            buf.append(ch)
        elif ch == "}":
            depth -= 1
            buf.append(ch)
            if depth == 0:
                block = "".join(buf)
                block = block.rstrip().rstrip(",")
                m = re.search(r'"name":\s*"(\w+)"', block)
                if m:
                    entries[m.group(1)] = block
                buf = []
        else:
            if depth > 0:
                buf.append(ch)
    return entries


def extract_def_blocks(text):
    """Return {func_name: source_block} for every top-level `def name(`."""
    lines = text.split("\n")
    starts = []
    for i, ln in enumerate(lines):
        m = re.match(r"^def (\w+)\(", ln)
        if m:
            starts.append((i, m.group(1)))
    # Function bodies live before any module-level data: the first schema
    # entry (`"name":`), TOOLS block or TOOL_IMPL block.
    cutoff = None
    for i, ln in enumerate(lines):
        stripped = ln.strip()
        if stripped in ("TOOLS = [", "TOOL_IMPL = {", "[", "{"):
            cutoff = i
            break
        if '"name": "' in ln:
            cutoff = i
            break
    out = {}
    for idx, (start, name) in enumerate(starts):
        end = starts[idx + 1][0] if idx + 1 < len(starts) else len(lines)
        if cutoff is not None:
            end = min(end, cutoff)
        out[name] = "\n".join(lines[start:end])
    return out


MODULE_FILES = [
    "ida_mcp_tools_core.py",
    "ida_mcp_tools_query.py",
    "ida_mcp_tools_types.py",
    "ida_mcp_tools_gui.py",
    "ida_mcp_tools_debug.py",
    "ida_mcp_tools_meta.py",
    "ida_mcp_tools_il2cpp.py",
]

MODULE_TOOLS = {
    "ida_mcp_tools_core": [
        "get_root_info", "list_functions", "get_function", "disassemble",
        "decompile_function", "get_strings", "get_segments", "get_xrefs",
        "read_memory", "get_imports", "get_exports", "get_function_graph",
        "resolve_name", "search_bytes", "rename", "set_comment",
    ],
    "ida_mcp_tools_query": [
        "lookup_funcs", "int_convert", "list_funcs", "list_globals", "imports",
        "decompile", "disasm", "xrefs_to", "xrefs_to_field", "callees",
        "xrefs_to_string", "callers_of", "search_immediate", "batch_decompile",
        "call_graph", "enum_info",
    ],
    "ida_mcp_tools_types": [
        "list_local_types", "list_structures", "get_structure", "create_struct",
        "add_enum", "set_func_prototype", "make_data", "create_function",
    ],
    "ida_mcp_tools_gui": [
        "list_open_windows", "jump_to_ea", "get_current_ea",
        "get_active_function", "get_output",
    ],
    "ida_mcp_tools_debug": [
        "set_breakpoint", "read_registers", "read_debugger_memory",
        "attach_process",
    ],
    "ida_mcp_tools_meta": [
        "get_pe_info", "get_elf_info", "get_flirt_results", "get_pdb_info",
        "disasm_with_refs", "export_asm",
    ],
    "ida_mcp_tools_il2cpp": [
        "search_functions", "search_immediate_f", "xrefs_at",
        "il2cpp_lookup_method", "il2cpp_string_literals", "il2cpp_class_fields",
        "il2cpp_vtable", "find_function_pointers", "cluster_similar",
    ],
}

MODULE_DESCRIPTIONS = {
    "ida_mcp_tools_core": "Core tools: file info, functions, disassembly, decompilation, strings, segments, xrefs, memory, imports/exports.",
    "ida_mcp_tools_query": "Query tools: lookups, conversions, paging, xref details, callers/callees, immediate search, call graph, enums.",
    "ida_mcp_tools_types": "Local type tools: struct/union/enum listing and creation, structure details, function prototypes, data making.",
    "ida_mcp_tools_gui": "GUI collaboration: open windows, cursor position, active function, plugin message output.",
    "ida_mcp_tools_debug": "Debugger integration: breakpoints, registers, debug memory, process attach.",
    "ida_mcp_tools_meta": "Metadata tools: PE/ELF headers, FLIRT results, PDB info, asm export, disasm with references.",
    "ida_mcp_tools_il2cpp": "IL2CPP/Unity helpers: method lookup, string literals, class fields, vtables, pointer tables, clustering.",
}


def main():
    schemas = extract_schemas(read(os.path.join(PLUGIN, "_schema_source.py")))
    print("schemas:", len(schemas))

    for module, tool_names in MODULE_TOOLS.items():
        defs = extract_def_blocks(read(os.path.join(PLUGIN, module + ".py")))
        funcs = []
        for name in tool_names:
            func = defs.get("tool_" + name)
            if func is None:
                raise SystemExit("missing function tool_%s in %s" % (name, module))
            funcs.append(func)
        schema_blocks = []
        for name in tool_names:
            schema = schemas.get(name)
            if schema is None:
                raise SystemExit("missing schema for %s" % name)
            schema_blocks.append(schema)

        suffix = module.replace("ida_mcp_tools_", "")
        header = (
            "# -*- coding: utf-8 -*-\n"
            '"""%s"""\n\n'
            "from ida_mcp_common import *\n"
            "import idaapi\n\n\n" % MODULE_DESCRIPTIONS[module]
        )
        body = "\n\n\n".join(funcs)
        tools = "TOOLS = [\n" + ",\n".join(schema_blocks) + "\n]\n"
        impl = "TOOL_IMPL = {\n" + "\n".join(
            '    "%s": tool_%s,' % (name, name) for name in tool_names
        ) + "\n}\n"
        inert = (
            "\n\n\nclass _Inert%sPlugin(idaapi.plugin_t):\n"
            "    flags = 0\n"
            '    comment = "ida-mcp helper module (not a plugin)"\n'
            '    help = ""\n'
            '    wanted_name = "ida-mcp-%s"\n'
            '    wanted_hotkey = ""\n\n'
            "    def init(self):\n"
            "        return idaapi.PLUGIN_SKIP\n\n"
            "    def run(self, arg):\n"
            "        pass\n\n"
            "    def term(self):\n"
            "        pass\n\n\n"
            "def PLUGIN_ENTRY():\n"
            "    return _Inert%sPlugin()\n" % (suffix.capitalize(), suffix, suffix.capitalize())
        )
        content = header + body + "\n\n\n" + tools + "\n\n" + impl + inert
        write(os.path.join(PLUGIN, module + ".py"), content)
        print("rebuilt %s (%d tools)" % (module, len(tool_names)))

    print("done")


if __name__ == "__main__":
    main()
