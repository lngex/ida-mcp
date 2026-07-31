# -*- coding: utf-8 -*-
"""ida_mcp.py - IDA Pro MCP plugin (entry point)."""

import json
import os
import queue
import threading
import traceback
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs


import idaapi
import ida_kernwin
import ida_pro

from ida_mcp_pkg import *
from ida_mcp_pkg import TOOLS as _PKG_TOOLS, TOOL_IMPL as _PKG_IMPL


DEFAULT_PORT = int(os.environ.get("IDA_MCP_PORT", "13337"))
HOST = "127.0.0.1"
SERVER_NAME = "ida-mcp"
SERVER_VERSION = "0.1.0"
SUPPORTED_PROTOCOLS = ("2024-11-05", "2025-03-26", "2025-06-18")


_server = None
_server_thread = None
_sessions = {}
_sessions_lock = threading.Lock()
_ida_lock = threading.Lock()
_cached_root = {}
_msg_log = []

TOOLS = list(_PKG_TOOLS)
TOOL_IMPL = dict(_PKG_IMPL)















# ---------------------------------------------------------------------------
# JSON-RPC / MCP dispatch
# ---------------------------------------------------------------------------

def _rpc_result(request_id, result):
    return {"jsonrpc": "2.0", "id": request_id, "result": result}


def _rpc_error(request_id, code, message, data=None):
    err = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": request_id, "error": err}


def _run_on_main(fn, write=False):
    """Run fn on IDA's main thread (required by IDA 9.x for most APIs)."""
    box = {}

    def wrapper():
        try:
            box["value"] = fn()
        except Exception as exc:
            box["error"] = exc
        return 0

    reqf = ida_kernwin.MFF_WRITE if write else ida_kernwin.MFF_READ
    ida_kernwin.execute_sync(wrapper, reqf)
    if "error" in box:
        raise box["error"]
    return box.get("value")


def _call_tool(name, arguments):
    if name not in TOOL_IMPL:
        raise MCPError("unknown tool: %s" % name)
    arguments = arguments or {}
    write = name in ("rename", "set_comment")
    with _ida_lock:
        return _run_on_main(lambda: TOOL_IMPL[name](arguments), write=write)


def _handle_request(payload):
    """Handle a single JSON-RPC message, return a response dict or None."""
    request_id = payload.get("id")
    method = payload.get("method")

    if method == "initialize":
        requested = payload.get("params", {}).get("protocolVersion", "")
        version = requested if requested in SUPPORTED_PROTOCOLS else "2025-06-18"
        return _rpc_result(request_id, {
            "protocolVersion": version,
            "capabilities": {"tools": {}},
            "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
            "instructions": (
                "Use the ida-mcp tools to inspect disassembly, functions, decompiled "
                "pseudocode, strings, imports/exports, xrefs and memory of the binary "
                "currently loaded in IDA."
            ),
        })

    if method == "notifications/initialized":
        return None

    if method == "ping":
        return _rpc_result(request_id, {})

    if method == "tools/list":
        return _rpc_result(request_id, {"tools": TOOLS})

    if method == "tools/call":
        params = payload.get("params", {})
        name = params.get("name")
        args = params.get("arguments") or {}
        try:
            result = _call_tool(name, args)
            return _rpc_result(request_id, {
                "content": [{"type": "text", "text": json.dumps(result, ensure_ascii=False, default=str)}],
                "isError": False,
            })
        except MCPError as exc:
            return _rpc_result(request_id, {
                "content": [{"type": "text", "text": str(exc)}],
                "isError": True,
            })
        except Exception:
            tb = traceback.format_exc()
            return _rpc_error(request_id, -32000, "tool crashed", tb)

    if method in ("resources/list", "prompts/list"):
        return _rpc_result(request_id, {})

    if method == "shutdown":
        return _rpc_result(request_id, {})

    return _rpc_error(request_id, -32601, "method not found: %s" % method)


def _process_payload(payload):
    """Returns (response, notifications); response may be None for notifications."""
    if isinstance(payload, list):
        responses = []
        for item in payload:
            resp = _process_payload(item)[0]
            if resp is not None:
                responses.append(resp)
        return (responses if responses else None), []
    if not isinstance(payload, dict):
        return _rpc_error(None, -32600, "invalid request"), []
    try:
        return _handle_request(payload), []
    except Exception:
        return _rpc_error(payload.get("id"), -32603, "internal error", traceback.format_exc()), []


# ---------------------------------------------------------------------------
# HTTP plumbing
# ---------------------------------------------------------------------------

class _Session:
    def __init__(self, sid):
        self.sid = sid
        self.q = queue.Queue()
        self.alive = True


def _health():
    return {
        "ok": True,
        "server": SERVER_NAME,
        "version": SERVER_VERSION,
        "pid": os.getpid(),
        "input_file": _cached_root.get("input_file", ""),
        "idb_file": _cached_root.get("idb_file", ""),
        "tools": len(TOOLS),
    }


class _MCPHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass

    def _cors(self):
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Accept, MCP-Protocol-Version")

    def _read_body(self):
        length = int(self.headers.get("Content-Length", 0))
        if length <= 0:
            return b""
        return self.rfile.read(length)

    def _send_json(self, status, obj):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self._cors()
        self.end_headers()
        self.wfile.write(body)

    def _send_sse_message(self, status, obj):
        body = ("event: message\ndata: %s\n\n" % json.dumps(obj, ensure_ascii=False)).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Content-Length", str(len(body)))
        self._cors()
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Content-Length", "0")
        self.send_header("Connection", "keep-alive")
        self._cors()
        self.end_headers()

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        if path in ("/", "/health"):
            self._send_json(200, _health())
            return
        if path == "/sse":
            self._handle_sse()
            return
        if path == "/mcp" and "text/event-stream" in self.headers.get("Accept", ""):
            self._handle_sse()
            return
        self._send_json(404, {"ok": False, "error": "not found"})

    def _handle_sse(self):
        sid = uuid.uuid4().hex
        session = _Session(sid)
        with _sessions_lock:
            _sessions[sid] = session
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "keep-alive")
        self._cors()
        self.end_headers()
        try:
            endpoint = "/messages?session_id=%s" % sid
            self.wfile.write(("event: endpoint\ndata: %s\n\n" % endpoint).encode("utf-8"))
            self.wfile.flush()
            while session.alive:
                try:
                    message = session.q.get(timeout=15)
                except queue.Empty:
                    try:
                        self.wfile.write(b": keepalive\n\n")
                        self.wfile.flush()
                    except Exception:
                        break
                    continue
                if message is None:
                    break
                try:
                    self.wfile.write(("data: %s\n\n" % json.dumps(message, ensure_ascii=False)).encode("utf-8"))
                    self.wfile.flush()
                except Exception:
                    break
        finally:
            session.alive = False
            with _sessions_lock:
                _sessions.pop(sid, None)

    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path
        if path == "/shutdown":
            self._send_json(200, {"ok": True, "shutting_down": True})
            self.wfile.flush()

            def _quit():
                ida_pro.qexit(0)
                return 0

            threading.Timer(0.5, lambda: _run_on_main(_quit, write=True)).start()
            return
        if path not in ("/mcp", "/messages"):
            self._send_json(404, {"ok": False, "error": "not found"})
            return

        raw = self._read_body()
        try:
            payload = json.loads(raw.decode("utf-8") or "null")
        except Exception:
            self._send_json(400, _rpc_error(None, -32700, "parse error"))
            return

        response, _ = _process_payload(payload)

        if path == "/messages":
            query = parse_qs(parsed.query)
            sid = (query.get("session_id") or [None])[0]
            if sid and sid in _sessions and response is not None:
                with _sessions_lock:
                    _sessions[sid].q.put(response)
                # 202 with the payload for debuggability; SSE clients read the stream.
                self._send_json(202, response)
                return
            if response is None:
                self.send_response(202)
                self.send_header("Content-Length", "0")
                self.send_header("Connection", "keep-alive")
                self._cors()
                self.end_headers()
                return
            self._send_json(200, response)
            return

        # streamable HTTP transport (/mcp)
        # Notifications (no response expected) must be answered with 202 and an
        # empty body per the MCP spec; returning an SSE/JSON body here makes
        # clients like Codex/rmcp tear down the connection.
        if response is None:
            self.send_response(202)
            self.send_header("Content-Length", "0")
            self.send_header("Connection", "keep-alive")
            self._cors()
            self.end_headers()
            return

        accept = self.headers.get("Accept", "")
        if "text/event-stream" in accept:
            self._send_sse_message(200, response)
        else:
            self._send_json(200, response)


def _probe_running(host, port):
    """Return True if something already answers like our server on host:port."""
    import socket
    try:
        with socket.create_connection((host, port), timeout=0.5) as s:
            s.sendall(b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            data = s.recv(4096)
        return b'"ok": true' in data or b'"ok":true' in data
    except Exception:
        return False


def start_server(port=None, host=None):
    global _server, _server_thread
    if _server is not None:
        return _server.server_address[1]
    port = int(port or DEFAULT_PORT)
    host = host or HOST
    _cache_root_info()
    if _probe_running(host, port):
        print("[ida-mcp] server already running on http://%s:%d/mcp" % (host, port))
        return port
    try:
        _server = ThreadingHTTPServer((host, port), _MCPHandler)
        _server.daemon_threads = True
    except OSError as exc:
        print("[ida-mcp] failed to bind %s:%d: %s" % (host, port, exc))
        raise
    _server_thread = threading.Thread(target=_server.serve_forever, daemon=True, name="ida-mcp-http")
    _server_thread.start()
    print("[ida-mcp] MCP server listening on http://%s:%d/mcp" % (host, port))
    return port


def _cache_root_info():
    """Cache static root info; some ida_nalt accessors are main-thread only."""
    try:
        _cached_root["input_file"] = idc.get_input_file_path() or ""
        _cached_root["idb_file"] = idc.get_idb_path()
    except Exception:
        pass


def stop_server():
    global _server, _server_thread
    if _server is not None:
        _server.shutdown()
        _server.server_close()
        _server = None
        _server_thread = None
    with _sessions_lock:
        for session in _sessions.values():
            session.alive = False
        _sessions.clear()


class IDAMCPPlugin(idaapi.plugin_t):
    flags = idaapi.PLUGIN_KEEP
    comment = "IDA MCP server (disassembly / functions / decompilation)"
    help = "Exposes IDA analysis over the Model Context Protocol."
    wanted_name = "IDA MCP"
    wanted_hotkey = "Ctrl-Alt-M"

    def init(self):
        try:
            port = start_server()
            print("[ida-mcp] started, MCP endpoint http://127.0.0.1:%d/mcp" % port)
        except Exception:
            print("[ida-mcp] failed to start server:\n%s" % traceback.format_exc())
        return idaapi.PLUGIN_KEEP

    def run(self, arg):
        if _server is not None:
            print("[ida-mcp] server running at http://127.0.0.1:%d/mcp" % _server.server_address[1])
        else:
            print("[ida-mcp] server is not running (start it from the plugin menu or with start_server())")

    def term(self):
        stop_server()


def PLUGIN_ENTRY():
    return IDAMCPPlugin()


if __name__ == "__main__":
    print("ida_mcp.py: import this inside IDA, or drop it into the plugins directory.")
