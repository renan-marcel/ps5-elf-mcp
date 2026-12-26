//! `ps5-elf-mcp` — 100% Pure-Rust PS5 Static ELF64 / SELF / PRX Auditor,
//! Sony PS5 NID Calculator/Resolver, FW Compatibility Checker & Bloat Diff MCP Server.
//!
//! Powered by `renan-marcel/ps5-mcp-core` (Streamable HTTP `2025-03-26` + `--transport stdio`).
//!
//! SPDX-License-Identifier: GPL-3.0-only

use std::env;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::time::{Duration, Instant};

use ps5_elf_core::{
    audit_sections, check_fw_compat, compare_builds, inspect_self, list_imports, lookup_nid,
    VERSION,
};
use ps5_mcp_core::auth::{AuthGuard, AuthOutcome};
use ps5_mcp_core::http::{
    parse_content_length_header, parse_http_request_line, parse_pin_header, send_auth_failure,
    send_cors_preflight, send_http_response, send_pin_required, HttpMethod, HttpWriter,
};
use ps5_mcp_core::mcp::{handle_mcp_http, McpServerInfo, McpToolHandler};
use serde::Deserialize;
use serde_json::{json, Value};

const WEB_UI_HTML: &str = include_str!("web_ui.html");
const DEFAULT_HOST: &str = "127.0.0.1";
const DEFAULT_PORT: u16 = 8804;

const MCP_INSTRUCTIONS: &str = "Pure-Rust PS5 static ELF64/SELF/PRX auditor and NID resolver. Use ps5_elf_audit_sections to verify .text/.data/.bss budgets and zero-heap guarantees, ps5_elf_list_imports to inspect DT_NEEDED libraries and resolve PS5 NIDs, ps5_elf_check_fw_compat to validate compatibility across FW 1.00-14.42, ps5_elf_compare_builds for section and symbol bloat diffs, ps5_elf_nid_lookup to compute or resolve Sony PS5 NIDs, and ps5_elf_inspect_self to inspect PS5 SELF (0x1D3D154F) containers.";

const MCP_TOOLS_JSON: &str = r#"[
{"name":"ps5_elf_audit_sections","description":"Audits a PS5 ELF64 or SELF (0x1D3D154F) binary: measures .text/.rodata/.data/.bss, PT_LOAD segments, W^X stack flags, heap allocator imports, and validates optional byte budgets.","annotations":{"readOnlyHint":true,"destructiveHint":false,"idempotentHint":true,"openWorldHint":false},"inputSchema":{"type":"object","required":["path"],"properties":{"path":{"type":"string","description":"Path to ELF64 or PS5 SELF file."},"max_bss_bytes":{"type":"integer","minimum":0,"description":"Optional .bss byte budget."},"max_data_bytes":{"type":"integer","minimum":0,"description":"Optional .data byte budget."},"forbid_heap_symbols":{"type":"boolean","default":false,"description":"Fail budget_ok if malloc/free/operator new symbols are imported."}}}},
{"name":"ps5_elf_list_imports","description":"Lists DT_NEEDED shared libraries and undefined symbol imports from a PS5 ELF64/SELF, resolving Sony PS5 NIDs against the built-in symbol table.","annotations":{"readOnlyHint":true,"destructiveHint":false,"idempotentHint":true,"openWorldHint":false},"inputSchema":{"type":"object","required":["path"],"properties":{"path":{"type":"string"},"filter":{"type":"string","description":"Optional case-insensitive substring filter."},"limit":{"type":"integer","default":200,"minimum":1,"maximum":2000}}}},
{"name":"ps5_elf_check_fw_compat","description":"Checks a PS5 ELF64/SELF against FW 1.00-14.42 constraints (arch, PIE, libSceAvcap2 >= 4.00, ptrace HV DR/XOM notes on >= 14.00, W^X stack).","annotations":{"readOnlyHint":true,"destructiveHint":false,"idempotentHint":true,"openWorldHint":false},"inputSchema":{"type":"object","required":["path"],"properties":{"path":{"type":"string"},"target_fw":{"type":"string","default":"14.42","description":"Target PS5 firmware (e.g. 4.03, 13.60, 14.42)."}}}},
{"name":"ps5_elf_compare_builds","description":"Computes section-level (.text/.rodata/.data/.bss) and function-level bloat diff between two PS5 ELF64/SELF builds.","annotations":{"readOnlyHint":true,"destructiveHint":false,"idempotentHint":true,"openWorldHint":false},"inputSchema":{"type":"object","required":["path_a","path_b"],"properties":{"path_a":{"type":"string"},"path_b":{"type":"string"},"top_n":{"type":"integer","default":25,"minimum":1,"maximum":200}}}},
{"name":"ps5_elf_nid_lookup","description":"Bidirectional Sony PS5 NID tool: computes the official 11-char NID for any symbol name or resolves an existing NID back to its PS5 symbol and library.","annotations":{"readOnlyHint":true,"destructiveHint":false,"idempotentHint":true,"openWorldHint":false},"inputSchema":{"type":"object","required":["query"],"properties":{"query":{"type":"string","description":"Symbol name (e.g. sceKernelGetDirectMemorySize) or 11-char PS5 NID."}}}},
{"name":"ps5_elf_inspect_self","description":"Inspects a PS5 SELF (0x1D3D154F) container header, segment table, encryption/compression flags, embedded ELF offset, and file SHA-256.","annotations":{"readOnlyHint":true,"destructiveHint":false,"idempotentHint":true,"openWorldHint":false},"inputSchema":{"type":"object","required":["path"],"properties":{"path":{"type":"string"}}}}
]"#;

#[derive(Debug, Deserialize)]
struct AuditArgs {
    path: String,
    max_bss_bytes: Option<u64>,
    max_data_bytes: Option<u64>,
    #[serde(default)]
    forbid_heap_symbols: bool,
}

#[derive(Debug, Deserialize)]
struct ImportsArgs {
    path: String,
    filter: Option<String>,
    #[serde(default = "default_import_limit")]
    limit: usize,
}

#[derive(Debug, Deserialize)]
struct FwCompatArgs {
    path: String,
    target_fw: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CompareArgs {
    path_a: String,
    path_b: String,
    #[serde(default = "default_top_n")]
    top_n: usize,
}

#[derive(Debug, Deserialize)]
struct NidArgs {
    query: String,
}

#[derive(Debug, Deserialize)]
struct SelfArgs {
    path: String,
}

fn default_import_limit() -> usize {
    200
}

fn default_top_n() -> usize {
    25
}

struct ElfHandler;

fn send_mcp_text<W: HttpWriter>(writer: &mut W, id_raw: &str, text: &str, is_error: bool) {
    let id_val: Value = serde_json::from_str(id_raw).unwrap_or(Value::Null);
    let body = json!({
        "jsonrpc": "2.0",
        "id": id_val,
        "result": {
            "content": [{ "type": "text", "text": text }],
            "isError": is_error,
        }
    })
    .to_string();
    send_http_response(writer, "200 OK", "application/json", body.as_bytes(), true);
}

impl McpToolHandler for ElfHandler {
    fn server_info(&self) -> McpServerInfo {
        McpServerInfo {
            name: "ps5-elf-mcp",
            version: VERSION,
            instructions: MCP_INSTRUCTIONS,
            tools_json: MCP_TOOLS_JSON,
        }
    }

    fn call_tool<W: HttpWriter>(
        &mut self,
        name: &str,
        arguments_json: &str,
        id_raw: &str,
        writer: &mut W,
    ) {
        let arg_src = if arguments_json.trim().is_empty() {
            "{}"
        } else {
            arguments_json
        };

        match name {
            "ps5_elf_audit_sections" => {
                let args: AuditArgs = match serde_json::from_str(arg_src) {
                    Ok(a) => a,
                    Err(e) => {
                        return send_mcp_text(writer, id_raw, &format!("Invalid arguments: {e}"), true)
                    }
                };
                match audit_sections(
                    Path::new(&args.path),
                    args.max_bss_bytes,
                    args.max_data_bytes,
                    args.forbid_heap_symbols,
                ) {
                    Ok(rep) => send_mcp_text(
                        writer,
                        id_raw,
                        &serde_json::to_string(&rep).unwrap_or_else(|_| "{}".into()),
                        false,
                    ),
                    Err(e) => send_mcp_text(writer, id_raw, &e, true),
                }
            }
            "ps5_elf_list_imports" => {
                let args: ImportsArgs = match serde_json::from_str(arg_src) {
                    Ok(a) => a,
                    Err(e) => {
                        return send_mcp_text(writer, id_raw, &format!("Invalid arguments: {e}"), true)
                    }
                };
                match list_imports(Path::new(&args.path), args.filter.as_deref(), args.limit) {
                    Ok(rep) => send_mcp_text(
                        writer,
                        id_raw,
                        &serde_json::to_string(&rep).unwrap_or_else(|_| "{}".into()),
                        false,
                    ),
                    Err(e) => send_mcp_text(writer, id_raw, &e, true),
                }
            }
            "ps5_elf_check_fw_compat" => {
                let args: FwCompatArgs = match serde_json::from_str(arg_src) {
                    Ok(a) => a,
                    Err(e) => {
                        return send_mcp_text(writer, id_raw, &format!("Invalid arguments: {e}"), true)
                    }
                };
                match check_fw_compat(Path::new(&args.path), args.target_fw.as_deref()) {
                    Ok(rep) => send_mcp_text(
                        writer,
                        id_raw,
                        &serde_json::to_string(&rep).unwrap_or_else(|_| "{}".into()),
                        false,
                    ),
                    Err(e) => send_mcp_text(writer, id_raw, &e, true),
                }
            }
            "ps5_elf_compare_builds" => {
                let args: CompareArgs = match serde_json::from_str(arg_src) {
                    Ok(a) => a,
                    Err(e) => {
                        return send_mcp_text(writer, id_raw, &format!("Invalid arguments: {e}"), true)
                    }
                };
                match compare_builds(Path::new(&args.path_a), Path::new(&args.path_b), args.top_n) {
                    Ok(rep) => send_mcp_text(
                        writer,
                        id_raw,
                        &serde_json::to_string(&rep).unwrap_or_else(|_| "{}".into()),
                        false,
                    ),
                    Err(e) => send_mcp_text(writer, id_raw, &e, true),
                }
            }
            "ps5_elf_nid_lookup" => {
                let args: NidArgs = match serde_json::from_str(arg_src) {
                    Ok(a) => a,
                    Err(e) => {
                        return send_mcp_text(writer, id_raw, &format!("Invalid arguments: {e}"), true)
                    }
                };
                let rep = lookup_nid(&args.query);
                send_mcp_text(
                    writer,
                    id_raw,
                    &serde_json::to_string(&rep).unwrap_or_else(|_| "{}".into()),
                    false,
                );
            }
            "ps5_elf_inspect_self" => {
                let args: SelfArgs = match serde_json::from_str(arg_src) {
                    Ok(a) => a,
                    Err(e) => {
                        return send_mcp_text(writer, id_raw, &format!("Invalid arguments: {e}"), true)
                    }
                };
                match inspect_self(Path::new(&args.path)) {
                    Ok(rep) => send_mcp_text(
                        writer,
                        id_raw,
                        &serde_json::to_string(&rep).unwrap_or_else(|_| "{}".into()),
                        false,
                    ),
                    Err(e) => send_mcp_text(writer, id_raw, &e, true),
                }
            }
            _ => send_mcp_text(writer, id_raw, &format!("Unknown tool: {name}"), true),
        }
    }
}

struct CaptureWriter(Vec<u8>);

impl HttpWriter for CaptureWriter {
    fn write_all(&mut self, data: &[u8]) -> bool {
        self.0.extend_from_slice(data);
        true
    }
}

fn extract_http_body(raw: &[u8]) -> Option<&[u8]> {
    raw.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|pos| &raw[pos + 4..])
}

fn run_stdio(handler: &mut ElfHandler) -> io::Result<()> {
    let stdin = io::stdin();
    let mut stdout = io::stdout();
    for line in stdin.lock().lines() {
        let line = line?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut cap = CaptureWriter(Vec::new());
        handle_mcp_http(HttpMethod::Post, trimmed, handler, &mut cap);
        if let Some(body) = extract_http_body(&cap.0) {
            if !body.is_empty() {
                stdout.write_all(body)?;
                stdout.write_all(b"\n")?;
                stdout.flush()?;
            }
        }
    }
    Ok(())
}

fn url_decode_query(q: &str) -> String {
    let mut out = Vec::with_capacity(q.len());
    let bytes = q.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Ok(s), Some(v)) = (
                std::str::from_utf8(&bytes[i + 1..i + 3]),
                std::str::from_utf8(&bytes[i + 1..i + 3])
                    .ok()
                    .and_then(|h| u8::from_str_radix(h, 16).ok()),
            ) {
                let _ = s;
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(if bytes[i] == b'+' { b' ' } else { bytes[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn main() {
    let mut transport = env::var("PS5_ELF_TRANSPORT").unwrap_or_else(|_| "http".into());
    let mut host = env::var("PS5_ELF_HOST").unwrap_or_else(|_| DEFAULT_HOST.into());
    let mut port: u16 = env::var("PS5_ELF_PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(DEFAULT_PORT);
    let mut token = env::var("PS5_ELF_PIN")
        .or_else(|_| env::var("PS5_ELF_TOKEN"))
        .ok()
        .filter(|s| !s.is_empty());

    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--transport" => {
                if let Some(v) = args.next() {
                    transport = v;
                }
            }
            "--host" => {
                if let Some(v) = args.next() {
                    host = v;
                }
            }
            "--port" => {
                if let Some(v) = args.next() {
                    if let Ok(p) = v.parse() {
                        port = p;
                    }
                }
            }
            "--token" | "--pin" => {
                if let Some(v) = args.next() {
                    if !v.is_empty() {
                        token = Some(v);
                    }
                }
            }
            "--version" | "-V" => {
                println!("ps5-elf-mcp {VERSION}");
                return;
            }
            "--help" | "-h" => {
                println!("ps5-elf-mcp {VERSION}");
                println!("Usage: ps5-elf-mcp [--transport http|stdio] [--host 127.0.0.1] [--port 8804] [--token PIN]");
                return;
            }
            _ => {}
        }
    }

    let mut handler = ElfHandler;
    if transport == "stdio" {
        if let Err(e) = run_stdio(&mut handler) {
            eprintln!("ps5-elf-mcp stdio error: {e}");
            std::process::exit(1);
        }
        return;
    }

    let mut auth_pin: Option<AuthGuard> = token.as_deref().and_then(|t| {
        if t.len() == 6 && t.bytes().all(|b| b.is_ascii_digit()) {
            let mut arr = [0u8; 6];
            arr.copy_from_slice(t.as_bytes());
            Some(AuthGuard::new(arr))
        } else {
            None
        }
    });

    let bind_addr = format!("{host}:{port}");
    let listener = TcpListener::bind(&bind_addr).unwrap_or_else(|e| {
        eprintln!("Failed to bind {bind_addr}: {e}");
        std::process::exit(1);
    });
    let actual_port = listener.local_addr().map(|a| a.port()).unwrap_or(port);
    let start = Instant::now();

    println!("READY {actual_port}");
    let _ = io::stdout().flush();

    for stream in listener.incoming().flatten() {
        let _ = stream.set_read_timeout(Some(Duration::from_millis(1500)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));
        let Ok(mut writer) = stream.try_clone() else {
            continue;
        };
        let mut reader = BufReader::new(stream);
        let mut first = String::new();
        if reader.read_line(&mut first).unwrap_or(0) == 0 {
            continue;
        }
        let Some(req) = parse_http_request_line(&first) else {
            continue;
        };
        let mut pin_hdr = String::new();
        let mut content_len = 0usize;
        loop {
            let mut h = String::new();
            let n = reader.read_line(&mut h).unwrap_or(0);
            if n == 0 || h == "\r\n" || h == "\n" {
                break;
            }
            if let Some(p) = parse_pin_header(&h) {
                pin_hdr = p.to_string();
            } else if let Some(cl) = parse_content_length_header(&h) {
                content_len = cl;
            }
        }
        let mut body_bytes = vec![0u8; content_len];
        if content_len > 0 && reader.read_exact(&mut body_bytes).is_err() {
            continue;
        }
        let body = String::from_utf8_lossy(&body_bytes).to_string();

        if req.method == HttpMethod::Options {
            send_cors_preflight(&mut writer);
        } else if req.path == "/favicon.ico" {
            send_http_response(&mut writer, "204 No Content", "text/plain", b"", true);
        } else if req.method == HttpMethod::Get && (req.path == "/" || req.path == "/index.html") {
            send_http_response(
                &mut writer,
                "200 OK",
                "text/html; charset=utf-8",
                WEB_UI_HTML.as_bytes(),
                true,
            );
        } else if req.method == HttpMethod::Get && req.path == "/api/status" {
            let resp = json!({
                "ok": true,
                "name": "ps5-elf-mcp",
                "version": VERSION,
                "tools": 6
            })
            .to_string();
            send_http_response(&mut writer, "200 OK", "application/json", resp.as_bytes(), true);
        } else if req.method == HttpMethod::Get && req.path.starts_with("/api/nid?q=") {
            let q = url_decode_query(&req.path["/api/nid?q=".len()..]);
            let rep = lookup_nid(&q);
            let resp = serde_json::to_string(&rep).unwrap_or_else(|_| "{}".into());
            send_http_response(&mut writer, "200 OK", "application/json", resp.as_bytes(), true);
        } else if req.path == "/mcp" || req.path == "/mcp/" {
            if req.method == HttpMethod::Get || req.method == HttpMethod::Delete {
                handle_mcp_http(req.method, "", &mut handler, &mut writer);
                continue;
            }
            if let Some(ref mut guard) = auth_pin {
                if pin_hdr.is_empty() {
                    send_pin_required(&mut writer);
                    continue;
                }
                match guard.verify(pin_hdr.as_bytes(), start.elapsed().as_millis() as u64) {
                    AuthOutcome::Accepted => {}
                    other => {
                        send_auth_failure(&mut writer, other);
                        continue;
                    }
                }
            } else if let Some(ref tok) = token {
                if pin_hdr.is_empty() {
                    send_pin_required(&mut writer);
                    continue;
                }
                if pin_hdr != *tok {
                    send_http_response(
                        &mut writer,
                        "401 Unauthorized",
                        "application/json",
                        b"{\"ok\":false,\"error\":\"invalid_token\"}",
                        true,
                    );
                    continue;
                }
            }
            handle_mcp_http(req.method, &body, &mut handler, &mut writer);
        } else {
            send_http_response(
                &mut writer,
                "404 Not Found",
                "application/json",
                b"{\"ok\":false,\"error\":\"not_found\"}",
                true,
            );
        }
    }
}
