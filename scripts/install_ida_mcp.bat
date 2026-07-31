@echo off
setlocal enabledelayedexpansion
title ida-mcp installer

REM Source plugin file: prefer ../plugin/ida_mcp.py, fall back to same dir.
set "SRC=%~dp0..\plugin\ida_mcp.py"
if not exist "%SRC%" set "SRC=%~dp0ida_mcp.py"
if not exist "%SRC%" (
  echo [ERROR] ida_mcp.py not found next to this script.
  exit /b 1
)

REM Target: use argument if given, else the user plugins dir, else known IDA dirs.
set "DEST=%~1"
if "%DEST%"=="" (
  if exist "%APPDATA%\Hex-Rays\IDA Pro\plugins" set "DEST=%APPDATA%\Hex-Rays\IDA Pro\plugins"
)
if "%DEST%"=="" (
  for %%D in (
    "C:\Program Files\IDA Professional 9.3\plugins"
    "C:\Program Files\IDA Pro 9.3\plugins"
    "D:\Program Files\IDA Professional 9.3\plugins"
    "D:\Program Files\IDA Pro 9.3\plugins"
    "C:\Program Files\IDA 9.3\plugins"
  ) do (
    if exist %%D set "DEST=%%~D"
  )
)
if "%DEST%"=="" (
  echo [ERROR] IDA plugins directory not found.
  echo Pass it explicitly:
  echo   install_ida_mcp.bat "C:\path\to\IDA\plugins"
  exit /b 1
)

copy /Y "%SRC%" "%DEST%\ida_mcp.py" >nul
if errorlevel 1 (
  echo [ERROR] failed to copy. Try running as Administrator.
  exit /b 1
)
echo [OK] installed: %DEST%\ida_mcp.py
echo.
echo Next steps:
echo   1. Start IDA and open a binary. The MCP server listens on 127.0.0.1:13337
echo   2. Register with Codex:
echo        codex mcp add ida --url http://127.0.0.1:13337/mcp
echo   3. Verify: codex mcp list
echo.
echo Optional: change the port before starting IDA:
echo        set IDA_MCP_PORT=13337
endlocal
