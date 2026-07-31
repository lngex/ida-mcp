# -*- coding: utf-8 -*-
"""Probe whether the local Windows debugger can start a process in idat."""

import os
import time

import ida_dbg
import ida_loader

print("load_plugin win32_user ->", ida_loader.load_plugin("win32_user"))
try:
    print("debugger name ->", ida_dbg.get_debugger_name())
except Exception as exc:
    print("debugger name ERR:", exc)
try:
    print("is_debugger_on ->", ida_dbg.is_debugger_on())
except Exception as exc:
    print("is_debugger_on ERR:", exc)

target = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "sample.exe")
rc = ida_dbg.start_process(target)
print("start_process ->", rc)

deadline = time.time() + 10
while time.time() < deadline:
    try:
        code = ida_dbg.wait_for_next_event(ida_dbg.WFNE_SUSP, -1)
    except Exception as exc:
        print("wait ERR:", exc)
        break
    print("event code ->", code)
    if code in (ida_dbg.dbg_process_start, ida_dbg.dbg_process_exit):
        break
    ida_dbg.run_requests()

print("done")
