# ida-mcp

IDA Pro + MCP 插件工具链：让 Claude Desktop / Codex 等 MCP 客户端直接调用 IDA 的能力，
获取反汇编、函数信息、反编译伪代码、字符串、导入导出、交叉引用、类型定义和地址解析。

## 架构

- `plugin/`：IDAPython 插件，放进 IDA 的插件目录后自动加载，在 `127.0.0.1:13337`
  起一个 MCP 服务端（仅本机可访问）。
  - `ida_mcp.py`：入口（HTTP 服务、MCP 调度、插件类），放在插件目录顶级
  - `ida_mcp_pkg/`：其余模块统一放在这个子文件夹里
    - `__init__.py`：聚合所有工具的 `TOOLS` / `TOOL_IMPL`
    - `common.py`：公共辅助函数（地址解析、伪代码清理、xref 格式化等）
    - `tools_core.py` / `tools_query.py` / `tools_types.py` / `tools_gui.py` / `tools_debug.py` / `tools_meta.py` / `tools_il2cpp.py`：按职责分组的工具
- `src/main.rs`：Rust 命令行工具，负责安装插件、启动/关闭 IDA、探测服务状态、打印客户端配置。
- `scripts/install_ida_mcp.bat`：目标电脑一键安装脚本。
- `tests/`：无头端到端测试（`run_mcp_test.py`）与调试工具测试（`run_debug_test.py`）。

插件支持两种 MCP 传输：

- streamable HTTP：`POST http://127.0.0.1:13337/mcp`
- 传统 SSE：`GET http://127.0.0.1:13337/sse` + `POST /messages`

## 使用

```powershell
cargo build
cargo run -- install            # 把插件安装到 %APPDATA%\Hex-Rays\IDA Pro\plugins
cargo run -- launch sample.exe  # 启动 IDA（GUI）
cargo run -- start sample.exe   # 启动 IDA 并等待 MCP 服务就绪
cargo run -- stop               # 优雅关闭 IDA（走插件 /shutdown）
cargo run -- status             # 探测 MCP 服务是否在跑
cargo run -- config             # 打印 Claude Desktop 配置片段
```

IDA 安装目录会自动探测（`D:\Program Files\IDA Professional 9.3` 等常见路径），
也可以用 `--ida <dir>` 或环境变量 `IDA_DIR` 指定。

## 在其它电脑上安装（只需要插件文件）

插件只用 IDA 自带的 Python 标准库，不需要第三方依赖，也不需要 Rust 工具链。
把整个仓库拷过去，或在目标电脑上只拷：

- `plugin/ida_mcp.py`（入口）
- `plugin/ida_mcp_pkg/`（整个文件夹）
- `scripts/install_ida_mcp.bat`（可选，一键安装）

### 一键安装（Windows）

```powershell
scripts\install_ida_mcp.bat
```

脚本自动找 IDA 插件目录（优先 `%APPDATA%\Hex-Rays\IDA Pro\plugins`，其次常见安装路径），
找不到时手动指定：

```powershell
scripts\install_ida_mcp.bat "D:\Program Files\IDA Professional 9.3\plugins"
```

### 手动安装

1. 打开 IDA 用户插件目录：`%APPDATA%\Hex-Rays\IDA Pro\plugins`
2. 把 `ida_mcp.py` 复制进去，再复制 `ida_mcp_pkg` 文件夹（保持同级）
3. 启动 IDA 并打开要分析的二进制，插件自动加载
4. 确认服务在跑：浏览器打开 `http://127.0.0.1:13337/health`，应返回 `{"ok": true, ...}`

### 版本要求

- IDA Pro 9.x（本机为 9.3，插件已在 9.3 上验证）
- IDA 自带 IDAPython（无需单独装 Python）
- Codex CLI 0.32+（支持 streamable HTTP MCP，本机为 0.146）

端口默认 `13337`，可在启动 IDA 前用环境变量改：

```powershell
set IDA_MCP_PORT=13337
```

## 客户端配置

### Codex

```powershell
codex mcp add ida --url http://127.0.0.1:13337/mcp
codex mcp list
```

等价于在 `config.toml`（`CODEX_HOME` 下）写入：

```toml
[mcp_servers.ida]
url = "http://127.0.0.1:13337/mcp"
startup_timeout_sec = 3600
tool_timeout_sec = 3600
```

### Claude Desktop

`claude_desktop_config.json`：

```json
{
  "mcpServers": {
    "ida": {
      "type": "sse",
      "url": "http://127.0.0.1:13337/sse"
    }
  }
}
```

或用 streamable HTTP：`"type": "http", "url": "http://127.0.0.1:13337/mcp"`。

## MCP 工具（共 64 个）

### 核心（tools_core，16）

| 工具 | 说明 |
| --- | --- |
| `get_root_info` | 当前载入文件信息：路径、哈希、处理器、位宽、地址范围、函数/段数量 |
| `list_functions` | 列出函数，支持名称筛选和分页 |
| `get_function` | 函数元数据 + 反汇编体（可关掉反汇编只要元数据） |
| `disassemble` | 从地址/名字开始反汇编 N 条指令（含字节 + 助记符） |
| `decompile_function` | 伪代码：优先复用已打开 Hex-Rays 窗口缓存，没有再现场反编译；输出已清理地址前缀、类型标记等噪音 |
| `get_strings` | 字符串字面量，支持 `filter` 子串过滤和分页 |
| `get_segments` | 段/节信息（地址范围、权限、位宽） |
| `get_xrefs` | 到/从某地址的交叉引用（带调用方/目标函数名） |
| `read_memory` | 读取原始字节（hex + ASCII） |
| `get_imports` / `get_exports` | 导入表 / 导出表 |
| `get_function_graph` | 函数控制流图（基本块 + 边） |
| `resolve_name` | 符号名 → 地址、所在段、是否代码 |
| `search_bytes` | 十六进制字节模式搜索 |
| `rename` / `set_comment` | 重命名、设置注释 |

### 查询与分析（tools_query，16）

| 工具 | 说明 |
| --- | --- |
| `lookup_funcs` | 按地址/名称批量解析；支持 `*`/`?` 通配符模糊搜索（如 `*Camera*WorldToScreen*`），带签名 |
| `int_convert` | 数字互转：十进制/十六进制/二进制/字节/ASCII |
| `list_funcs` | 函数列表：名称筛选、排序、分页 |
| `list_globals` | 全局变量列表：筛选、分页 |
| `imports` | 导入符号 + 模块名（分页） |
| `decompile` | 按地址/名称反编译（复用已打开窗口） |
| `disasm` | 函数反汇编 + 完整细节：调用约定、参数、栈帧、返回类型 |
| `xrefs_to` | 批量获取指向一组地址/名称的交叉引用 |
| `xrefs_to_field` | 结构字段交叉引用（`Struct.field` 格式） |
| `callees` | 列出函数调用的所有子函数 |
| `xrefs_to_string` | 按字符串内容找引用它的代码位置 |
| `callers_of` | 反向查「谁调用了这个函数」 |
| `search_immediate` | 搜索引用某立即数常量的指令 |
| `batch_decompile` | 批量反编译多个函数 |
| `call_graph` | 全局调用图（函数为节点、调用为边） |
| `enum_info` | 枚举定义：成员、值、位掩码、注释 |

### 类型（tools_types，8）

| 工具 | 说明 |
| --- | --- |
| `list_local_types` | 列出所有本地类型（struct/union/enum/typedef/func） |
| `list_structures` | 列出所有结构体/联合体（大小、成员数） |
| `get_structure` | 结构体完整定义：字段名、位偏移、位大小、类型、注释 |
| `create_struct` | 从字段定义创建 struct/union |
| `add_enum` | 创建枚举及成员 |
| `set_func_prototype` | 用 C 声明设置/替换函数原型 |
| `make_data` | 把地址定义为指定类型数据 |
| `create_function` | 按地址区间创建函数 |

### GUI 协作（tools_gui，5）

| 工具 | 说明 |
| --- | --- |
| `list_open_windows` | 列出当前打开的所有 IDA 窗口（含反编译视图及对应函数） |
| `jump_to_ea` | 在 IDA 主窗口跳转到指定地址 |
| `get_current_ea` | 读取光标所在地址及所属函数 |
| `get_active_function` | 读取光标所在函数（可带反汇编） |
| `get_output` | 返回插件最近的消息缓冲 |

### 调试（tools_debug，4）

| 工具 | 说明 |
| --- | --- |
| `attach_process` | 列出进程，或按 pid/name 附加 |
| `set_breakpoint` | 设置/删除断点（`action`: set/remove） |
| `read_registers` | 读 CPU 寄存器（需调试会话） |
| `read_debugger_memory` | 读被调试进程内存（需调试会话） |

注意：`read_registers` 与 `read_debugger_memory` 需要 IDA 处于调试会话中（GUI 下启动或附加后）。
`idat` 无头模式不驱动调试器事件泵，无法自动验证这两个工具。

### 元数据（tools_meta，6）

| 工具 | 说明 |
| --- | --- |
| `get_pe_info` | 解析 PE 头（机器类型、节数、入口、镜像基址等） |
| `get_elf_info` | 解析 ELF 头（类别、字节序、入口等） |
| `get_flirt_results` | 列出 FLIRT 识别的库函数 |
| `get_pdb_info` | PDB/符号来源信息 |
| `disasm_with_refs` | 反汇编并把操作数引用解析为符号名 |
| `export_asm` | 把函数/区间反汇编导出为纯文本 |

### IL2CPP/Unity（tools_il2cpp，9）

| 工具 | 说明 |
| --- | --- |
| `search_functions` | 通配符函数搜索（`*WorldToScreen*`） |
| `search_immediate_f` | 立即数/浮点常量搜索（如 `0x3F000000`、`100.0`） |
| `xrefs_at` | 给定地址，列出所有引用它的代码位置 |
| `il2cpp_lookup_method` | 按 metadata 名查方法（`Camera.WorldToScreenPoint`、`$$`/`.`/`::` 分隔、通配符），返回 RVA |
| `il2cpp_string_literals` | 列出 stringLiteral 表：内容 + 引用点 |
| `il2cpp_class_fields` | 给定类地址，dump 字段名 → 偏移 |
| `il2cpp_vtable` | 给定 vtable 地址，dump 函数指针槽 |
| `find_function_pointers` | 扫描指向函数内部的数据指针（指针表） |
| `cluster_similar` | 按函数前 N 字节聚类相似函数（泛型实例化） |

## 无头调试（端到端验证）

IDA 自带 `idat.exe` 批处理模式，可以不带界面跑完整测试：

```powershell
cargo run -- install
rustc -O -o tests\fixtures\sample.exe tests\fixtures\sample.rs
& "D:\Program Files\IDA Professional 9.3\idat.exe" -A `
  -S"$PWD\tests\run_mcp_test.py" -L"$PWD\tests\ida_mcp_test.log" `
  tests\fixtures\sample.exe
Get-Content tests\ida_mcp_test.log
```

`tests/run_mcp_test.py` 会在 IDA 内启动 MCP 服务端，像真实客户端一样
调 `initialize` / `tools/list` / `tools/call`，逐个验证工具输出。
日志末尾 `RESULT passed=N failed=0` 表示全部通过（idat 把脚本 `sys.exit(0)` 记为
Traceback 属正常现象）。

调试工具另有独立测试 `tests/run_debug_test.py`：验证静态断点、进程列表可用，
以及调试器依赖工具在无会话时返回清晰错误。

## 安全说明

服务端只绑定 `127.0.0.1`，不会对外网开放。端口默认 `13337`，
可用环境变量 `IDA_MCP_PORT` 修改（安装前设置即可）。
