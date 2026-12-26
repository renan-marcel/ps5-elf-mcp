"""Official MCP Python SDK E2E test for ps5-elf-mcp (Streamable HTTP)."""

from __future__ import annotations

import json
import os
import struct
import subprocess
from pathlib import Path

import httpx
import pytest
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

ROOT = Path(__file__).resolve().parent.parent


def _build_elf64(text_len: int, bss_len: int, with_malloc: bool = False) -> bytes:
    buf = bytearray(64)
    buf[0:4] = b"\x7fELF"
    buf[4] = 2
    buf[5] = 1
    buf[6] = 1
    struct.pack_into("<HHIQ", buf, 16, 3, 62, 1, 0x1000)
    struct.pack_into("<H", buf, 52, 64)
    struct.pack_into("<H", buf, 58, 64)

    text_off = len(buf)
    buf.extend(b"\x90" * text_len)
    data_off = len(buf)
    buf.extend(b"\x01\x02\x03\x04\x05\x06\x07\x08")

    strtab_off = len(buf)
    strtab = bytearray(b"\x00")
    fn_off = len(strtab)
    strtab.extend(b"render_frame\x00")
    malloc_off = len(strtab)
    if with_malloc:
        strtab.extend(b"malloc\x00")
    buf.extend(strtab)

    while len(buf) % 8:
        buf.append(0)
    symtab_off = len(buf)
    symtab = bytearray(24)
    s1 = bytearray(24)
    struct.pack_into("<IBBHQQ", s1, 0, fn_off, (1 << 4) | 2, 0, 1, 0x1000, text_len)
    symtab.extend(s1)
    if with_malloc:
        s2 = bytearray(24)
        struct.pack_into("<IBBHQQ", s2, 0, malloc_off, (1 << 4) | 2, 0, 0, 0, 0)
        symtab.extend(s2)
    buf.extend(symtab)

    shstrtab_off = len(buf)
    shstrtab = bytearray(b"\x00")
    offsets = {}
    for name in (".text", ".data", ".bss", ".strtab", ".symtab", ".shstrtab"):
        offsets[name] = len(shstrtab)
        shstrtab.extend(name.encode() + b"\x00")
    buf.extend(shstrtab)

    while len(buf) % 8:
        buf.append(0)
    shoff = len(buf)

    def sh(name_off: int, ty: int, flags: int, addr: int, off: int, sz: int, link: int, entsz: int) -> bytes:
        return struct.pack("<IIQQQQIIQQ", name_off, ty, flags, addr, off, sz, link, 0, 8, entsz)

    shdrs = [
        bytes(64),
        sh(offsets[".text"], 1, 6, 0x1000, text_off, text_len, 0, 0),
        sh(offsets[".data"], 1, 3, 0x2000, data_off, 8, 0, 0),
        sh(offsets[".bss"], 8, 3, 0x3000, data_off + 8, bss_len, 0, 0),
        sh(offsets[".strtab"], 3, 0, 0, strtab_off, len(strtab), 0, 0),
        sh(offsets[".symtab"], 2, 0, 0, symtab_off, len(symtab), 4, 24),
        sh(offsets[".shstrtab"], 3, 0, 0, shstrtab_off, len(shstrtab), 0, 0),
    ]
    for entry in shdrs:
        buf.extend(entry)
    struct.pack_into("<Q", buf, 40, shoff)
    struct.pack_into("<HH", buf, 60, len(shdrs), 6)
    return bytes(buf)


@pytest.mark.asyncio
async def test_ps5_elf_mcp_streamable_http_e2e(tmp_path: Path) -> None:
    pin = "880400"
    elf_a = tmp_path / "build_a.elf"
    elf_b = tmp_path / "build_b.elf"
    self_f = tmp_path / "eboot.bin"
    elf_a.write_bytes(_build_elf64(64, 4096, with_malloc=False))
    elf_b.write_bytes(_build_elf64(256, 32768, with_malloc=True))
    self_hdr = bytearray(32)
    struct.pack_into("<I", self_hdr, 0, 0x1D3D154F)
    self_f.write_bytes(bytes(self_hdr) + elf_a.read_bytes())

    bin_name = "ps5-elf-mcp.exe" if os.name == "nt" else "ps5-elf-mcp"
    exe = ROOT / "target" / "debug" / bin_name
    if not exe.exists():
        subprocess.run(["cargo", "build", "--bin", "ps5-elf-mcp"], cwd=ROOT, check=True)

    proc = subprocess.Popen(
        [str(exe), "--host", "127.0.0.1", "--port", "0", "--token", pin],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        assert proc.stdout is not None
        ready = proc.stdout.readline().strip()
        assert ready.startswith("READY "), f"unexpected startup: {ready}"
        port = int(ready.split()[1])
        url = f"http://127.0.0.1:{port}/mcp"

        async with httpx.AsyncClient() as raw:
            ui = await raw.get(f"http://127.0.0.1:{port}/")
            assert ui.status_code == 200
            assert "ps5-elf-mcp" in ui.text

            unauth = await raw.post(url, json={"jsonrpc": "2.0", "id": 1, "method": "initialize"})
            assert unauth.status_code == 401

        async with httpx.AsyncClient(headers={"Authorization": f"Bearer {pin}"}) as hc:
            async with streamable_http_client(url, http_client=hc) as (r, w):
                async with ClientSession(r, w) as s:
                    init = await s.initialize()
                    assert init.server_info.name == "ps5-elf-mcp"

                    tools = await s.list_tools()
                    names = {t.name for t in tools.tools}
                    assert names == {
                        "ps5_elf_audit_sections",
                        "ps5_elf_list_imports",
                        "ps5_elf_check_fw_compat",
                        "ps5_elf_compare_builds",
                        "ps5_elf_nid_lookup",
                        "ps5_elf_inspect_self",
                    }

                    aud = json.loads(
                        (
                            await s.call_tool(
                                "ps5_elf_audit_sections",
                                {"path": str(elf_a), "max_bss_bytes": 8192, "forbid_heap_symbols": True},
                            )
                        ).content[0].text
                    )
                    assert aud["budget_ok"] is True
                    assert aud["text_bytes"] == 64

                    imp = json.loads(
                        (
                            await s.call_tool(
                                "ps5_elf_list_imports", {"path": str(elf_b), "filter": "malloc"}
                            )
                        ).content[0].text
                    )
                    assert imp["returned_imports"] == 1
                    assert imp["imports"][0]["raw"] == "malloc"

                    fw = json.loads(
                        (
                            await s.call_tool(
                                "ps5_elf_check_fw_compat", {"path": str(elf_a), "target_fw": "14.42"}
                            )
                        ).content[0].text
                    )
                    assert fw["compatible"] is True

                    diff = json.loads(
                        (
                            await s.call_tool(
                                "ps5_elf_compare_builds",
                                {"path_a": str(elf_a), "path_b": str(elf_b)},
                            )
                        ).content[0].text
                    )
                    assert diff["text_delta"] == 192
                    assert diff["bss_delta"] == 28672

                    nid = json.loads(
                        (
                            await s.call_tool(
                                "ps5_elf_nid_lookup", {"query": "sceKernelGetDirectMemorySize"}
                            )
                        ).content[0].text
                    )
                    assert len(nid["computed_nid"]) == 11
                    rev = json.loads(
                        (
                            await s.call_tool("ps5_elf_nid_lookup", {"query": nid["computed_nid"]})
                        ).content[0].text
                    )
                    assert rev["matched_symbol"] == "sceKernelGetDirectMemorySize"

                    si = json.loads(
                        (await s.call_tool("ps5_elf_inspect_self", {"path": str(self_f)})).content[0].text
                    )
                    assert si["is_self"] is True
                    assert si["has_embedded_elf"] is True
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)
