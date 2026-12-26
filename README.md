# ps5-elf-mcp

> **100% Pure-Rust MCP Server for PS5 ELF64 / SELF / PRX Static Auditing, Sony PS5 NID Calculation/Resolution, Multi-FW Compatibility Checks (FW 1.00–14.42) & Build Bloat Diffing.**
>
> Part of the **[PS5 MCP Suite](https://renan-marcel.github.io/ps5-mcp-suite/)** · Powered by [`renan-marcel/ps5-mcp-core`](https://github.com/renan-marcel/ps5-mcp-core).

## Features

- **Single native Rust binary** (Windows & Linux, zero Python/SDK runtime required).
- **Streamable HTTP (`2025-03-26`)** on `:8804/mcp` + embedded Web UI (`/`) with live NID calculator + optional `--transport stdio`.
- **6-digit PIN auth + 30s lockout** (via `ps5-mcp-core`).
- **6 MCP tools:**
  - `ps5_elf_audit_sections` — `.text`/`.rodata`/`.data`/`.bss` budgets, `PT_LOAD` summary, W^X stack check, and zero-heap verification (`forbid_heap_symbols`).
  - `ps5_elf_list_imports` — `DT_NEEDED` libraries and undefined symbols with automatic Sony PS5 NID resolution.
  - `ps5_elf_check_fw_compat` — Multi-firmware checks across FW `1.00–14.42` (`libSceAvcap2 >= 4.00`, `ptrace` HV DR/XOM guidance on `14.xx`, PIE/x86_64).
  - `ps5_elf_compare_builds` — Section-level and function-level bloat diff between two builds.
  - `ps5_elf_nid_lookup` — Official Sony SHA-1 Base64 11-char NID computation and reverse lookup.
  - `ps5_elf_inspect_self` — PS5 SELF (`0x1D3D154F`) header, segment flags, embedded ELF offset, and SHA-256.

## Quick Start

```bash
# Streamable HTTP (default port 8804)
ps5-elf-mcp --host 127.0.0.1 --port 8804 --token 123456

# Or stdio mode
ps5-elf-mcp --transport stdio
```

### Register in MCP Clients

```bash
# Claude Code / Codex (Streamable HTTP)
claude mcp add --transport http ps5-elf http://127.0.0.1:8804/mcp --header "Authorization: Bearer 123456"
```

## Build & Test

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo build --release --bin ps5-elf-mcp
```

## License

[GPL-3.0-only](LICENSE.txt)
