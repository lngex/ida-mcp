# -*- coding: utf-8 -*-
"""ida-mcp plugin package: helper modules behind the entry point."""

from .common import *
from . import tools_core, tools_query, tools_types, tools_gui, tools_debug, tools_meta, tools_il2cpp

TOOLS = (tools_core.TOOLS + tools_query.TOOLS + tools_types.TOOLS
         + tools_gui.TOOLS + tools_debug.TOOLS + tools_meta.TOOLS
         + tools_il2cpp.TOOLS)

TOOL_IMPL = {}
for _m in (tools_core, tools_query, tools_types, tools_gui,
           tools_debug, tools_meta, tools_il2cpp):
    TOOL_IMPL.update(_m.TOOL_IMPL)

__all__ = [
    'TOOLS', 'TOOL_IMPL',
    'MCPError', 'HAS_HEXRAYS', '_msg_log',
    'ida_bytes', 'ida_funcs', 'ida_gdl', 'ida_ida', 'ida_lines',
    'ida_name', 'ida_nalt', 'ida_segment', 'ida_ua', 'ida_xref',
    'idautils', 'idc', 'ida_kernwin', 'ida_hexrays',
]
