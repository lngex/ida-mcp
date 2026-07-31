# Repository Guidelines

Guidelines for contributors working in the `ida-mcp` repository.

## Project Structure & Module Organization

- `plugin/` — the IDA Pro MCP plugin (stdlib only), split into an entry point
  `ida_mcp.py` at the top level and an `ida_mcp_pkg/` package containing
  `common.py` (helpers) and seven tool modules: `tools_core.py`,
  `tools_query.py`, `tools_types.py`, `tools_gui.py`, `tools_debug.py`,
  `tools_meta.py`, `tools_il2cpp.py`. It exposes an MCP server over HTTP on
  `127.0.0.1:13337` with 64 tools across those groups.
- `src/main.rs` — the Rust CLI (`ida-mcp`): install/uninstall the plugin,
  launch/start/stop IDA, probe `/health`, and run a stdio MCP bridge (`serve`).
- `tests/` — headless end-to-end tests (`run_mcp_test.py`), debugger tool
  checks (`run_debug_test.py`) and fixtures under `tests/fixtures/`.
- `scripts/install_ida_mcp.bat` — one-click installer for other machines.
- `README.md` — usage, install, and Codex/Claude configuration.

The plugin must stay dependency-free (IDA's bundled Python stdlib only).

## Build, Test, and Development Commands

```powershell
cargo build                 # compile the Rust CLI
cargo run -- install        # copy plugin into IDA's plugins directory
cargo run -- status         # probe the running MCP server
cargo run -- start <file>   # launch IDA and wait for the MCP server
cargo run -- stop           # gracefully shut down IDA via /shutdown
cargo run -- config         # print Claude Desktop config snippet
rustc -O -o tests\fixtures\sample.exe tests\fixtures\sample.rs
```

Run the headless end-to-end test:

```powershell
& "D:\Program Files\IDA Professional 9.3\idat.exe" -A `
  -S"$PWD\tests\run_mcp_test.py" -L"$PWD\tests\ida_mcp_test.log" `
  tests\fixtures\sample.exe
```

After installing the plugin, IDA must be restarted to load it.

## Coding Style & Naming Conventions

- Python: 4-space indent, PEP 8, ASCII by default. Tool functions are named
  `tool_<name>` and registered in both `TOOLS` and `TOOL_IMPL`.
- Rust: `rustfmt` style, snake_case functions, no external dependencies.
- Tool names and MCP method names use `snake_case` (e.g. `get_structure`,
  `xrefs_to_field`). IDA 9.x APIs are main-thread only: route calls through
  `_run_on_main()` and avoid new global state in the HTTP handler threads.
- Helper modules inside `ida_mcp_pkg/` import each other with relative imports
  (`from .common import *`); only the top-level `ida_mcp.py` is a plugin entry.
- Pseudocode is post-processed by `_clean_pseudocode()` in `common.py`
  (strips Hex-Rays tags via `ida_lines.tag_remove`, `callcnv_*`, int casts);
  keep that function the single place for output cleanup.

## Testing Guidelines

- `tests/run_mcp_test.py` is the primary suite; every tool should get a
  `check()` assertion there (44 checks currently, all passing).
- Use the sample Rust binary as the analysis target; extend it (new structs,
  globals, functions) rather than adding more binaries.
- `tests/run_debug_test.py` covers the debug tools: static breakpoint
  set/remove and process listing work headless; register/memory reads require
  a real debug session and must fail with a clean error otherwise.
- Verify `RESULT passed=N failed=0` in the log. `exit=1` from idat is expected
  when the script calls `sys.exit(0)`.

## Commit & Pull Request Guidelines

The repository has no commits yet. Adopt conventional commits going forward:

```text
feat(plugin): add lookup_funcs and int_convert tools
fix(cli): handle /shutdown gracefully when IDA is absent
```

- Keep commits focused on one change; reference related issues in the body.
- Pull requests need a short description of the change, how it was tested
  (headless test command and `passed/failed` result), and a note if the plugin
  must be reinstalled or IDA restarted.

## Agent-Specific Instructions

- Codex connects to the plugin as `ida`; register via
  `codex mcp add ida --url http://127.0.0.1:13337/mcp`.
- Use `ida-mcp start` before tool calls and `ida-mcp stop` when finished.
- For IL2CPP analysis use `il2cpp_lookup_method` (supports `$$`/`.`/`::` and
  glob patterns, returns RVA), `il2cpp_class_fields` and `il2cpp_vtable`.
- `lookup_funcs` and `search_functions` accept glob patterns
  (`*Camera*WorldToScreen*`); `get_strings` supports `filter` + paging.
