use std::env;
use std::fs;
use std::io::{BufRead, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Command, exit};
use std::thread;
use std::time::{Duration, Instant};

const DEFAULT_PORT: u16 = 13337;

fn main() {
    let args: Vec<String> = env::args().collect();
    let cmd = args.get(1).map(String::as_str).unwrap_or("help");
    match cmd {
        "install" => cmd_install(&args[2..]),
        "uninstall" => cmd_uninstall(),
        "launch" => cmd_launch(&args[2..]),
        "start" => cmd_start(&args[2..]),
        "stop" => cmd_stop(&args[2..]),
        "serve" => cmd_serve(&args[2..]),
        "status" => cmd_status(&args[2..]),
        "find" => cmd_find(),
        "config" => cmd_config(),
        "help" | "--help" | "-h" => cmd_help(),
        other => {
            eprintln!("error: unknown command `{other}`");
            cmd_help();
            exit(2);
        }
    }
}

fn find_ida_dir(args: &[String]) -> Option<PathBuf> {
    for pair in args.windows(2) {
        if pair[0] == "--ida" {
            return Some(PathBuf::from(&pair[1]));
        }
    }
    if let Ok(dir) = env::var("IDA_DIR") {
        if !dir.is_empty() {
            return Some(PathBuf::from(dir));
        }
    }
    let candidates = [
        r"D:\Program Files\IDA Professional 9.3",
        r"C:\Program Files\IDA Professional 9.3",
        r"D:\Program Files\IDA Pro 9.3",
        r"C:\Program Files\IDA Pro 9.3",
        r"C:\Program Files\IDA 9.3",
    ];
    for c in candidates {
        let p = PathBuf::from(c);
        if p.join("ida.exe").exists() {
            return Some(p);
        }
    }
    None
}

fn user_plugins_dir() -> PathBuf {
    let appdata = env::var("APPDATA").unwrap_or_else(|_| r"C:\Users\Default\AppData\Roaming".to_string());
    PathBuf::from(appdata).join("Hex-Rays").join("IDA Pro").join("plugins")
}

fn plugin_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("plugin")
}

fn cmd_install(args: &[String]) {
    let src_dir = plugin_dir();
    let dest_dir = user_plugins_dir();
    if let Err(err) = fs::create_dir_all(&dest_dir) {
        eprintln!("error: cannot create {}: {err}", dest_dir.display());
        exit(1);
    }

    // Entry point goes directly in the plugins dir.
    let entry = src_dir.join("ida_mcp.py");
    let entry_dest = dest_dir.join("ida_mcp.py");
    if let Err(err) = fs::copy(&entry, &entry_dest) {
        eprintln!("error: cannot copy plugin to {}: {err}", entry_dest.display());
        exit(1);
    }
    println!("installed {} -> {}", entry.display(), entry_dest.display());

    // Helper modules live in the ida_mcp_pkg subdirectory.
    let pkg = src_dir.join("ida_mcp_pkg");
    let pkg_dest = dest_dir.join("ida_mcp_pkg");
    if pkg.exists() {
        if let Err(err) = fs::remove_dir_all(&pkg_dest) {
            if err.kind() != std::io::ErrorKind::NotFound {
                eprintln!("error: cannot clear {}: {err}", pkg_dest.display());
                exit(1);
            }
        }
        match copy_dir_all(&pkg, &pkg_dest) {
            Ok(()) => println!("installed {} -> {}", pkg.display(), pkg_dest.display()),
            Err(err) => {
                eprintln!("error: cannot copy plugin package: {err}");
                exit(1);
            }
        }
    }

    if let Some(ida) = find_ida_dir(args) {
        println!("IDA detected at {}", ida.display());
    } else {
        println!("warning: could not auto-detect the IDA install dir (set IDA_DIR or pass --ida <dir>)");
    }
    println!("restart IDA (or reload plugins) to load the plugin; the MCP server listens on 127.0.0.1:{DEFAULT_PORT}");
}

fn cmd_uninstall() {
    let dest_dir = user_plugins_dir();
    let mut removed = 0;
    let entry = dest_dir.join("ida_mcp.py");
    if entry.exists() {
        match fs::remove_file(&entry) {
            Ok(()) => {
                println!("removed {}", entry.display());
                removed += 1;
            }
            Err(err) => {
                eprintln!("error: cannot remove {}: {err}", entry.display());
                exit(1);
            }
        }
    }
    let pkg_dest = dest_dir.join("ida_mcp_pkg");
    if pkg_dest.exists() {
        match fs::remove_dir_all(&pkg_dest) {
            Ok(()) => {
                println!("removed {}", pkg_dest.display());
                removed += 1;
            }
            Err(err) => {
                eprintln!("error: cannot remove {}: {err}", pkg_dest.display());
                exit(1);
            }
        }
    }
    if removed == 0 {
        println!("nothing to remove (plugin not found)");
    }
}

fn copy_dir_all(src: &Path, dst: &Path) -> std::io::Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let path = entry.path();
        let dest = dst.join(entry.file_name());
        if path.is_dir() {
            copy_dir_all(&path, &dest)?;
        } else {
            fs::copy(&path, &dest)?;
        }
    }
    Ok(())
}

fn cmd_launch(args: &[String]) {
    let ida_dir = match find_ida_dir(args) {
        Some(dir) => dir,
        None => {
            eprintln!("error: IDA install dir not found (set IDA_DIR or pass --ida <dir>)");
            exit(1);
        }
    };
    let headless = args.iter().any(|a| a == "--headless" || a == "-A");
    let exe = ida_dir.join(if headless { "idat.exe" } else { "ida.exe" });
    if !exe.exists() {
        eprintln!("error: {} not found", exe.display());
        exit(1);
    }
    let target = args.iter().find(|a| !a.starts_with('-'));
    let mut cmd = Command::new(&exe);
    if headless {
        cmd.arg("-A");
    }
    if let Some(file) = target {
        cmd.arg(file);
    }
    println!("launching {}", exe.display());
    match cmd.spawn() {
        Ok(_) => {}
        Err(err) => {
            eprintln!("error: failed to launch {}: {err}", exe.display());
            exit(1);
        }
    }
}

fn keep_alive_script() -> PathBuf {
    let dir = env::temp_dir();
    let path = dir.join("ida_mcp_keep_alive.py");
    fs::write(
        &path,
        "import time\nprint('[ida-mcp] keep-alive started')\ntime.sleep(86400)\n",
    )
    .expect("failed to write keep-alive script");
    path
}

fn wait_for_health(port: u16, timeout_secs: u64) -> bool {
    let deadline = Instant::now() + Duration::from_secs(timeout_secs);
    while Instant::now() < deadline {
        if let Ok(body) = http_get("127.0.0.1", port, "/health") {
            if body.contains("\"ok\": true") {
                return true;
            }
        }
        thread::sleep(Duration::from_millis(500));
    }
    false
}

fn cmd_start(args: &[String]) {
    let port = parse_port(args);
    if let Ok(body) = http_get("127.0.0.1", port, "/health") {
        if body.contains("\"ok\": true") {
            println!("IDA MCP server already running at http://127.0.0.1:{port}");
            println!("{body}");
            return;
        }
    }
    let ida_dir = match find_ida_dir(args) {
        Some(dir) => dir,
        None => {
            eprintln!("error: IDA install dir not found (set IDA_DIR or pass --ida <dir>)");
            exit(1);
        }
    };
    let headless = args.iter().any(|a| a == "--headless" || a == "-A");
    let target = args.iter().find(|a| !a.starts_with('-'));
    let keep = keep_alive_script();
    let mut cmd = Command::new(ida_dir.join(if headless { "idat.exe" } else { "ida.exe" }));
    if headless {
        cmd.arg("-A")
            .arg(format!("-S\"{}\"", keep.display()))
            .arg(format!("-L\"{}\"", env::temp_dir().join("ida_mcp_ida.log").display()));
    }
    if let Some(file) = target {
        cmd.arg(file);
    }
    match cmd.spawn() {
        Ok(_) => println!(
            "launched {} (waiting up to 120s for the MCP server)",
            if headless { "idat (headless)" } else { "IDA GUI" }
        ),
        Err(err) => {
            eprintln!("error: failed to launch IDA: {err}");
            exit(1);
        }
    }
    if wait_for_health(port, 120) {
        match http_get("127.0.0.1", port, "/health") {
            Ok(body) => println!("IDA MCP server ready at http://127.0.0.1:{port}\n{body}"),
            Err(err) => {
                eprintln!("error: {err}");
                exit(1);
            }
        }
    } else {
        eprintln!("error: timed out waiting for the MCP server on port {port}");
        exit(1);
    }
}

fn cmd_stop(args: &[String]) {
    let port = parse_port(args);
    match http_post("127.0.0.1", port, "/shutdown", "") {
        Ok(body) => {
            println!("shutdown request accepted: {body}");
            println!("waiting for IDA to exit...");
            let deadline = Instant::now() + Duration::from_secs(30);
            loop {
                if http_get("127.0.0.1", port, "/health").is_err() {
                    println!("IDA MCP server stopped");
                    return;
                }
                if Instant::now() >= deadline {
                    eprintln!("warning: server did not stop within 30s");
                    exit(1);
                }
                thread::sleep(Duration::from_millis(500));
            }
        }
        Err(err) => {
            eprintln!("error: {err}");
            eprintln!("Is IDA running with the ida_mcp plugin loaded?");
            exit(1);
        }
    }
}

fn cmd_serve(args: &[String]) {
    let port = parse_port(args);
    let mut started = false;

    // Make sure the IDA MCP server is up. If not, launch IDA headless.
    if http_get("127.0.0.1", port, "/health").is_err() {
        let target = args.iter().find(|a| !a.starts_with('-'));
        if target.is_none() {
            eprintln!(
                "error: no IDA MCP server is running. Either start IDA with a binary loaded, \
                 or pass a binary file to this command: ida-mcap serve <file>"
            );
            exit(1);
        }
        let ida_dir = match find_ida_dir(args) {
            Some(dir) => dir,
            None => {
                eprintln!("error: IDA install dir not found (set IDA_DIR or pass --ida <dir>)");
                exit(1);
            }
        };
        let keep = keep_alive_script();
        let mut cmd = Command::new(ida_dir.join("idat.exe"));
        cmd.arg("-A")
            .arg(format!("-S\"{}\"", keep.display()))
            .arg(format!("-L\"{}\"", env::temp_dir().join("ida_mcp_ida.log").display()));
        if let Some(file) = target {
            cmd.arg(file);
        }
        if let Err(err) = cmd.spawn() {
            eprintln!("error: failed to launch headless IDA: {err}");
            exit(1);
        }
        started = true;
        if !wait_for_health(port, 120) {
            eprintln!("error: timed out waiting for the MCP server on port {port}");
            exit(1);
        }
    }

    // Relay newline-delimited JSON-RPC messages between stdio and the HTTP endpoint.
    let stdin = std::io::stdin();
    for line in stdin.lock().lines() {
        let line = line.unwrap_or_default();
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        match http_post("127.0.0.1", port, "/mcp", trimmed) {
            Ok(resp) => {
                let resp = resp.trim();
                if !resp.is_empty() {
                    println!("{resp}");
                }
            }
            Err(err) => {
                eprintln!("error: {err}");
                break;
            }
        }
    }
    let _ = std::io::stdout().flush();

    // Session ended; if we started IDA, shut it down cleanly.
    if started {
        let _ = http_post("127.0.0.1", port, "/shutdown", "");
    }
}

fn http_post(host: &str, port: u16, path: &str, body: &str) -> Result<String, String> {
    let mut stream = TcpStream::connect((host, port)).map_err(|e| format!("connect to {host}:{port} failed: {e}"))?;
    let request = format!(
        "POST {path} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
        body.len(),
        body
    );
    stream
        .write_all(request.as_bytes())
        .map_err(|e| format!("write failed: {e}"))?;
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).map_err(|e| format!("read failed: {e}"))?;
    let text = String::from_utf8_lossy(&raw);
    let (head, body) = match text.split_once("\r\n\r\n") {
        Some((h, b)) => (h, b),
        None => (text.as_ref(), ""),
    };
    let ok = head.starts_with("HTTP/1.1 200")
        || head.starts_with("HTTP/1.0 200")
        || head.starts_with("HTTP/1.1 202")
        || head.starts_with("HTTP/1.0 202");
    if !ok {
        return Err(format!("unexpected response:\n{head}"));
    }
    Ok(body.to_string())
}

fn cmd_status(args: &[String]) {
    let port = parse_port(args);
    match http_get("127.0.0.1", port, "/health") {
        Ok(body) => {
            println!("IDA MCP server is reachable at http://127.0.0.1:{port}");
            println!("{body}");
        }
        Err(err) => {
            eprintln!("error: {err}");
            eprintln!("Is IDA running with the ida_mcp plugin loaded?");
            exit(1);
        }
    }
}

fn cmd_find() {
    match find_ida_dir(&[]) {
        Some(dir) => println!("{}", dir.display()),
        None => {
            eprintln!("error: IDA install dir not found (set IDA_DIR or pass --ida <dir>)");
            exit(1);
        }
    }
}

fn cmd_config() {
    println!(
        r#"{{
  "mcpServers": {{
    "ida": {{
      "type": "sse",
      "url": "http://127.0.0.1:{DEFAULT_PORT}/sse"
    }}
  }}
}}"#
    );
    println!();
    println!("streamable HTTP alternative:");
    println!("  url: http://127.0.0.1:{DEFAULT_PORT}/mcp  (type: http)");
}

fn cmd_help() {
    println!(
        r#"ida-mcp - IDA Pro MCP plugin toolchain

USAGE:
    ida-mcp <command> [options]

COMMANDS:
    install [--ida <dir>]   copy the ida_mcp.py plugin into IDA's plugins directory
    uninstall               remove the installed plugin
    launch [--headless] [<file>] [--ida <dir>]
                            start IDA (GUI) or idat (headless) with the plugin loaded
    start [--headless] [<file>] [--ida <dir>]
                            start IDA and wait until the MCP server is ready
    stop [--port <n>]       gracefully shut down IDA via the plugin's /shutdown endpoint
    serve [<file>] [--ida <dir>]
                            run as a stdio MCP bridge: auto-start headless IDA on demand,
                            relay MCP messages, and shut IDA down when the session ends.
                            Register with Codex as:  codex mcp add ida -- ida-mcap serve <file>
    status [--port <n>]     probe the running MCP server's /health endpoint
    find                    print the auto-detected IDA install directory
    config                  print an MCP client config snippet (Claude Desktop)
    help                    show this help

ENVIRONMENT:
    IDA_DIR          path to the IDA install directory
    IDA_MCP_PORT     port used by the plugin (default {DEFAULT_PORT})
"#
    );
}

fn parse_port(args: &[String]) -> u16 {
    for pair in args.windows(2) {
        if pair[0] == "--port" {
            return pair[1].parse().unwrap_or(DEFAULT_PORT);
        }
    }
    if let Ok(port) = env::var("IDA_MCP_PORT") {
        if let Ok(p) = port.parse() {
            return p;
        }
    }
    DEFAULT_PORT
}

fn http_get(host: &str, port: u16, path: &str) -> Result<String, String> {
    let mut stream = TcpStream::connect((host, port)).map_err(|e| format!("connect to {host}:{port} failed: {e}"))?;
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\nUser-Agent: ida-mcp\r\n\r\n"
    );
    stream
        .write_all(request.as_bytes())
        .map_err(|e| format!("write failed: {e}"))?;
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).map_err(|e| format!("read failed: {e}"))?;
    let text = String::from_utf8_lossy(&raw);
    let (head, body) = match text.split_once("\r\n\r\n") {
        Some((h, b)) => (h, b),
        None => (text.as_ref(), ""),
    };
    if !head.starts_with("HTTP/1.1 200") && !head.starts_with("HTTP/1.0 200") {
        return Err(format!("unexpected response:\n{head}"));
    }
    Ok(body.to_string())
}
