//! `ps5-elf-core` — Pure-Rust static ELF64 / PS5 SELF / PRX auditor,
//! official Sony PS5 NID calculator & resolver, multi-FW compatibility checker,
//! and build bloat differ.
//!
//! SPDX-License-Identifier: GPL-3.0-only

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use object::elf::{
    self, FileHeader64, ProgramHeader64, SectionHeader64, DT_NEEDED, ET_DYN, ET_EXEC,
    PT_GNU_STACK, PT_LOAD, PF_X, SHN_UNDEF,
};
use object::read::elf::{Dyn, ElfFile64, FileHeader, ProgramHeader, SectionHeader, Sym};
use object::Endianness;
use serde::Serialize;
use sha1::{Digest as _, Sha1};
use sha2::Sha256;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// PS5 SELF magic (`0x1D3D154F` in little-endian: `4F 15 3D 1D`).
pub const PS5_SELF_MAGIC: u32 = 0x1D3D_154F;
/// PS4 SELF magic (`0x1D3D154F` is shared by PS4/PS5 Orbis/Prospero SELF containers).
pub const ELF_MAGIC: [u8; 4] = *b"\x7fELF";

/// Official Sony Orbis/Prospero NID suffix key (`518D64A635DED8C1E6B039B1C3E55230`).
const SONY_NID_SUFFIX: [u8; 16] = [
    0x51, 0x8D, 0x64, 0xA6, 0x35, 0xDE, 0xD8, 0xC1, 0xE6, 0xB0, 0x39, 0xB1, 0xC3, 0xE5, 0x52, 0x30,
];

const URLSAFE_B64: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+-";

/// Curated PS5 / libkernel / system module symbols for reverse NID lookup.
const KNOWN_PS5_SYMBOLS: &[(&str, &str)] = &[
    // libkernel / libkernel_sys
    ("sceKernelGetDirectMemorySize", "libkernel"),
    ("sceKernelAllocateDirectMemory", "libkernel"),
    ("sceKernelReleaseDirectMemory", "libkernel"),
    ("sceKernelMapDirectMemory", "libkernel"),
    ("sceKernelAvailableDirectMemorySize", "libkernel"),
    ("sceKernelConfiguredFlexibleMemorySize", "libkernel"),
    ("sceKernelAvailableFlexibleMemorySize", "libkernel"),
    ("sceKernelMapFlexibleMemory", "libkernel"),
    ("sceKernelMunmap", "libkernel"),
    ("sceKernelLoadStartModule", "libkernel"),
    ("sceKernelStopUnloadModule", "libkernel"),
    ("sceKernelDlsym", "libkernel"),
    ("sceKernelSendNotificationRequest", "libkernel"),
    ("sceKernelGetCpuTemperature", "libkernel"),
    ("sceKernelGetSocSensorTemperature", "libkernel"),
    ("sceKernelGetProcessTime", "libkernel"),
    ("sceKernelGetProcessTimeCounter", "libkernel"),
    ("sceKernelGetProcessTimeCounterFrequency", "libkernel"),
    ("sceKernelUsleep", "libkernel"),
    ("sceKernelDebugOutText", "libkernel"),
    ("sceKernelGetAppInfo", "libkernel"),
    ("sceKernelSetAppInfo", "libkernel"),
    ("sceKernelGetCurrentCpu", "libkernel"),
    ("sceKernelGetCpumode", "libkernel"),
    ("sceKernelJitCreateSharedMemory", "libkernel"),
    ("sceKernelJitCreateAliasOfSharedMemory", "libkernel"),
    ("sceKernelJitMapSharedMemory", "libkernel"),
    ("scePthreadCreate", "libkernel"),
    ("scePthreadJoin", "libkernel"),
    ("scePthreadMutexInit", "libkernel"),
    ("scePthreadMutexLock", "libkernel"),
    ("scePthreadMutexUnlock", "libkernel"),
    ("scePthreadSetprio", "libkernel"),
    ("scePthreadSetaffinity", "libkernel"),
    ("scePthreadGetaffinity", "libkernel"),
    // libSceSysmodule
    ("sceSysmoduleLoadModule", "libSceSysmodule"),
    ("sceSysmoduleUnloadModule", "libSceSysmodule"),
    ("sceSysmoduleIsLoaded", "libSceSysmodule"),
    ("sceSysmoduleLoadModuleInternal", "libSceSysmodule"),
    ("sceSysmoduleUnloadModuleInternal", "libSceSysmodule"),
    // libSceVideoOut / libSceAgc
    ("sceVideoOutOpen", "libSceVideoOut"),
    ("sceVideoOutClose", "libSceVideoOut"),
    ("sceVideoOutSetBufferAttribute", "libSceVideoOut"),
    ("sceVideoOutRegisterBuffers", "libSceVideoOut"),
    ("sceVideoOutSubmitFlip", "libSceVideoOut"),
    ("sceVideoOutGetFlipStatus", "libSceVideoOut"),
    ("sceVideoOutGetResolutionStatus", "libSceVideoOut"),
    ("sceVideoOutWaitVblank", "libSceVideoOut"),
    // libSceAudioOut / libSceAudioIn
    ("sceAudioOutInit", "libSceAudioOut"),
    ("sceAudioOutOpen", "libSceAudioOut"),
    ("sceAudioOutOutput", "libSceAudioOut"),
    ("sceAudioOutClose", "libSceAudioOut"),
    ("sceAudioInInit", "libSceAudioIn"),
    ("sceAudioInOpen", "libSceAudioIn"),
    ("sceAudioInInput", "libSceAudioIn"),
    ("sceAudioInClose", "libSceAudioIn"),
    // libSceUserService / libScePad
    ("sceUserServiceInitialize", "libSceUserService"),
    ("sceUserServiceTerminate", "libSceUserService"),
    ("sceUserServiceGetInitialUser", "libSceUserService"),
    ("sceUserServiceGetForegroundUser", "libSceUserService"),
    ("scePadInit", "libScePad"),
    ("scePadOpen", "libScePad"),
    ("scePadClose", "libScePad"),
    ("scePadReadState", "libScePad"),
    // libSceAvcap2 / ResourceArbitrator
    ("sceAvcap2Initialize", "libSceAvcap2"),
    ("sceAvcap2Terminate", "libSceAvcap2"),
    ("sceAvcap2Open", "libSceAvcap2"),
    ("sceAvcap2Close", "libSceAvcap2"),
    ("sceAvcap2Start", "libSceAvcap2"),
    ("sceAvcap2Stop", "libSceAvcap2"),
    ("sceAvcap2ReadVideo", "libSceAvcap2"),
    ("sceAvcap2ReadAudio", "libSceAvcap2"),
    // POSIX / FreeBSD / libc
    ("malloc", "libc"),
    ("calloc", "libc"),
    ("realloc", "libc"),
    ("free", "libc"),
    ("posix_memalign", "libc"),
    ("ptrace", "libkernel"),
    ("sysctl", "libkernel"),
    ("sysctlbyname", "libkernel"),
    ("mmap", "libkernel"),
    ("munmap", "libkernel"),
    ("socket", "libkernel"),
    ("bind", "libkernel"),
    ("listen", "libkernel"),
    ("accept", "libkernel"),
    ("open", "libkernel"),
    ("read", "libkernel"),
    ("write", "libkernel"),
    ("close", "libkernel"),
    ("fsync", "libkernel"),
    ("rename", "libkernel"),
];

const HEAP_SYMBOLS: &[&str] = &[
    "malloc",
    "calloc",
    "realloc",
    "free",
    "posix_memalign",
    "aligned_alloc",
    "_Znwm",
    "_Znam",
    "_ZdlPv",
    "_ZdaPv",
];

/// Compute the official 11-character Sony PS4/PS5 NID for a C symbol name.
pub fn compute_ps5_nid(symbol: &str) -> String {
    let mut hasher = Sha1::new();
    hasher.update(symbol.as_bytes());
    hasher.update(SONY_NID_SUFFIX);
    let digest = hasher.finalize();
    // Sony reverses the first 8 bytes (LE u64 written BE) before Base64 with '+' and '-'.
    let mut rev = [0u8; 8];
    for i in 0..8 {
        rev[i] = digest[7 - i];
    }
    let mut out = String::with_capacity(11);
    let mut bits: u64 = 0;
    let mut count = 0u32;
    for byte in rev {
        bits = (bits << 8) | u64::from(byte);
        count += 8;
        while count >= 6 {
            count -= 6;
            let idx = ((bits >> count) & 0x3F) as usize;
            out.push(URLSAFE_B64[idx] as char);
        }
    }
    if count > 0 {
        let idx = ((bits << (6 - count)) & 0x3F) as usize;
        out.push(URLSAFE_B64[idx] as char);
    }
    out
}

#[derive(Debug, Clone, Serialize)]
pub struct NidLookupResult {
    pub query: String,
    pub mode: String,
    pub computed_nid: Option<String>,
    pub matched_symbol: Option<String>,
    pub matched_library: Option<String>,
    pub known_table_size: usize,
}

/// Bidirectional NID lookup:
/// - If `query` matches a known 11-char NID (or `NID#lib#mod`), resolves to symbol + library.
/// - Otherwise computes the official Sony PS5 NID for the given symbol name and checks if it's in the table.
pub fn lookup_nid(query: &str) -> NidLookupResult {
    let trimmed = query.trim();
    let nid_prefix = trimmed.split('#').next().unwrap_or(trimmed);

    for &(sym, lib) in KNOWN_PS5_SYMBOLS {
        let nid = compute_ps5_nid(sym);
        if nid == nid_prefix {
            return NidLookupResult {
                query: trimmed.to_string(),
                mode: "nid_to_symbol".to_string(),
                computed_nid: Some(nid),
                matched_symbol: Some(sym.to_string()),
                matched_library: Some(lib.to_string()),
                known_table_size: KNOWN_PS5_SYMBOLS.len(),
            };
        }
    }

    let computed = compute_ps5_nid(trimmed);
    let matched_lib = KNOWN_PS5_SYMBOLS
        .iter()
        .find(|&&(sym, _)| sym == trimmed)
        .map(|&(_, lib)| lib.to_string());

    NidLookupResult {
        query: trimmed.to_string(),
        mode: "symbol_to_nid".to_string(),
        computed_nid: Some(computed),
        matched_symbol: if matched_lib.is_some() {
            Some(trimmed.to_string())
        } else {
            None
        },
        matched_library: matched_lib,
        known_table_size: KNOWN_PS5_SYMBOLS.len(),
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut s = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

/// If `bytes` is a PS5 SELF (`0x1D3D154F`), locate the embedded ELF64 header inside it if present.
pub fn extract_elf_slice(bytes: &[u8]) -> Result<(&[u8], bool), String> {
    if bytes.len() >= 4 && bytes[0..4] == ELF_MAGIC {
        return Ok((bytes, false));
    }
    if bytes.len() >= 32 && u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) == PS5_SELF_MAGIC {
        let seg_count = u16::from_le_bytes([bytes[24], bytes[25]]) as usize;
        let expected_elf_off = 32usize.saturating_add(seg_count.saturating_mul(32));
        if expected_elf_off + 64 <= bytes.len() && bytes[expected_elf_off..expected_elf_off + 4] == ELF_MAGIC {
            return Ok((&bytes[expected_elf_off..], true));
        }
        // Fallback scan for embedded \x7fELF header aligned to 4 bytes
        if let Some(pos) = bytes.windows(4).position(|w| w == ELF_MAGIC) {
            return Ok((&bytes[pos..], true));
        }
        return Err("PS5 SELF container detected, but no unencrypted embedded ELF header was found".into());
    }
    Err("File is neither a valid ELF64 binary nor a PS5 SELF (0x1D3D154F)".into())
}

#[derive(Debug, Clone, Serialize)]
pub struct SelfSegmentInfo {
    pub index: usize,
    pub flags: u64,
    pub offset: u64,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
    pub is_blocked: bool,
    pub is_encrypted: bool,
    pub is_compressed: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct SelfInspectReport {
    pub ok: bool,
    pub path: String,
    pub file_size: u64,
    pub sha256: String,
    pub is_self: bool,
    pub magic_hex: String,
    pub version: u8,
    pub mode: u8,
    pub endian: u8,
    pub attributes: u8,
    pub category: u8,
    pub program_type: u8,
    pub header_size: u16,
    pub meta_size: u16,
    pub segment_count: u16,
    pub has_embedded_elf: bool,
    pub embedded_elf_offset: Option<usize>,
    pub segments: Vec<SelfSegmentInfo>,
}

pub fn inspect_self(path: &Path) -> Result<SelfInspectReport, String> {
    let bytes = fs::read(path).map_err(|e| format!("Failed to read '{}': {e}", path.display()))?;
    if bytes.len() < 32 {
        return Err("File too small (< 32 bytes)".into());
    }
    let magic = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let is_self = magic == PS5_SELF_MAGIC;
    let sha = sha256_hex(&bytes);

    if !is_self {
        let is_elf = bytes[0..4] == ELF_MAGIC;
        return Ok(SelfInspectReport {
            ok: is_elf,
            path: path.display().to_string(),
            file_size: bytes.len() as u64,
            sha256: sha,
            is_self: false,
            magic_hex: format!("0x{magic:08x}"),
            version: 0,
            mode: 0,
            endian: 0,
            attributes: 0,
            category: 0,
            program_type: 0,
            header_size: 0,
            meta_size: 0,
            segment_count: 0,
            has_embedded_elf: is_elf,
            embedded_elf_offset: if is_elf { Some(0) } else { None },
            segments: Vec::new(),
        });
    }

    let version = bytes[4];
    let mode = bytes[5];
    let endian = bytes[6];
    let attributes = bytes[7];
    let category = bytes[8];
    let program_type = bytes[9];
    let header_size = u16::from_le_bytes([bytes[12], bytes[13]]);
    let meta_size = u16::from_le_bytes([bytes[14], bytes[15]]);
    let segment_count = u16::from_le_bytes([bytes[24], bytes[25]]);

    let mut segments = Vec::new();
    let max_segs = usize::from(segment_count).min(64);
    for i in 0..max_segs {
        let off = 32 + i * 32;
        if off + 32 > bytes.len() {
            break;
        }
        let flags = u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap());
        let seg_off = u64::from_le_bytes(bytes[off + 8..off + 16].try_into().unwrap());
        let comp_sz = u64::from_le_bytes(bytes[off + 16..off + 24].try_into().unwrap());
        let uncomp_sz = u64::from_le_bytes(bytes[off + 24..off + 32].try_into().unwrap());
        segments.push(SelfSegmentInfo {
            index: i,
            flags,
            offset: seg_off,
            compressed_size: comp_sz,
            uncompressed_size: uncomp_sz,
            is_blocked: (flags & 0x800) != 0,
            is_encrypted: (flags & 0x2) != 0,
            is_compressed: (flags & 0x8) != 0,
        });
    }

    let embedded_off = bytes.windows(4).position(|w| w == ELF_MAGIC);

    Ok(SelfInspectReport {
        ok: true,
        path: path.display().to_string(),
        file_size: bytes.len() as u64,
        sha256: sha,
        is_self: true,
        magic_hex: format!("0x{magic:08x}"),
        version,
        mode,
        endian,
        attributes,
        category,
        program_type,
        header_size,
        meta_size,
        segment_count,
        has_embedded_elf: embedded_off.is_some(),
        embedded_elf_offset: embedded_off,
        segments,
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct SectionSummary {
    pub name: String,
    pub size: u64,
    pub addr: u64,
    pub flags: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditReport {
    pub ok: bool,
    pub path: String,
    pub file_size: u64,
    pub sha256: String,
    pub container: String,
    pub machine: u16,
    pub is_x86_64: bool,
    pub elf_type: String,
    pub is_pie: bool,
    pub entry_point: String,
    pub pt_load_count: usize,
    pub pt_load_filesz_total: u64,
    pub pt_load_memsz_total: u64,
    pub executable_stack: bool,
    pub text_bytes: u64,
    pub rodata_bytes: u64,
    pub data_bytes: u64,
    pub bss_bytes: u64,
    pub heap_symbols_found: Vec<String>,
    pub budget_ok: bool,
    pub warnings: Vec<String>,
    pub sections: Vec<SectionSummary>,
}

fn parse_elf64(elf_bytes: &[u8]) -> Result<ElfFile64<'_, Endianness>, String> {
    ElfFile64::<Endianness>::parse(elf_bytes).map_err(|e| format!("Invalid ELF64: {e}"))
}

pub fn audit_sections(
    path: &Path,
    max_bss_bytes: Option<u64>,
    max_data_bytes: Option<u64>,
    forbid_heap_symbols: bool,
) -> Result<AuditReport, String> {
    let bytes = fs::read(path).map_err(|e| format!("Failed to read '{}': {e}", path.display()))?;
    let sha = sha256_hex(&bytes);
    let (elf_bytes, is_self) = extract_elf_slice(&bytes)?;
    let elf = parse_elf64(elf_bytes)?;
    let endian = elf.endian();
    let hdr: &FileHeader64<Endianness> = elf.elf_header();
    let machine = hdr.e_machine(endian);
    let is_x86_64 = machine == elf::EM_X86_64;
    let e_type = hdr.e_type(endian);
    let elf_type = match e_type {
        ET_EXEC => "ET_EXEC".to_string(),
        ET_DYN => "ET_DYN".to_string(),
        other => format!("0x{other:04x}"),
    };
    let is_pie = e_type == ET_DYN;

    let mut pt_load_count = 0usize;
    let mut pt_load_filesz_total = 0u64;
    let mut pt_load_memsz_total = 0u64;
    let mut executable_stack = false;

    for ph in elf.elf_program_headers() {
        let p_type = ProgramHeader64::p_type(ph, endian);
        if p_type == PT_LOAD {
            pt_load_count += 1;
            pt_load_filesz_total =
                pt_load_filesz_total.saturating_add(ProgramHeader64::p_filesz(ph, endian));
            pt_load_memsz_total =
                pt_load_memsz_total.saturating_add(ProgramHeader64::p_memsz(ph, endian));
        } else if p_type == PT_GNU_STACK && (ProgramHeader64::p_flags(ph, endian) & PF_X) != 0 {
            executable_stack = true;
        }
    }

    let mut text_bytes = 0u64;
    let mut rodata_bytes = 0u64;
    let mut data_bytes = 0u64;
    let mut bss_bytes = 0u64;
    let mut sections = Vec::new();

    let sh_table = elf.elf_section_table();
    for sh in sh_table.iter() {
        let name = sh_table
            .section_name(endian, sh)
            .ok()
            .and_then(|b| std::str::from_utf8(b).ok())
            .unwrap_or("")
            .to_string();
        let size = SectionHeader64::sh_size(sh, endian);
        let addr = SectionHeader64::sh_addr(sh, endian);
        let flags = SectionHeader64::sh_flags(sh, endian);
        if name.is_empty() && size == 0 {
            continue;
        }
        if name == ".text" || name.starts_with(".text.") {
            text_bytes = text_bytes.saturating_add(size);
        } else if name == ".rodata" || name.starts_with(".rodata.") {
            rodata_bytes = rodata_bytes.saturating_add(size);
        } else if name == ".data" || name.starts_with(".data.") {
            data_bytes = data_bytes.saturating_add(size);
        } else if name == ".bss" || name.starts_with(".bss.") {
            bss_bytes = bss_bytes.saturating_add(size);
        }
        sections.push(SectionSummary {
            name,
            size,
            addr,
            flags,
        });
    }

    let imports = collect_undefined_symbols(&elf);
    let mut heap_symbols_found: Vec<String> = imports
        .iter()
        .filter(|sym| {
            let base = sym.split('#').next().unwrap_or(sym);
            HEAP_SYMBOLS.contains(&base)
        })
        .cloned()
        .collect();
    heap_symbols_found.sort();
    heap_symbols_found.dedup();

    let mut warnings = Vec::new();
    let mut budget_ok = true;

    if !is_x86_64 {
        warnings.push(format!("Binary is not x86_64 (e_machine={machine})"));
        budget_ok = false;
    }
    if executable_stack {
        warnings.push("PT_GNU_STACK has PF_X set (executable stack)".to_string());
    }
    if let Some(limit) = max_bss_bytes {
        if bss_bytes > limit {
            warnings.push(format!(
                ".bss ({bss_bytes} B) exceeds budget ({limit} B)"
            ));
            budget_ok = false;
        }
    }
    if let Some(limit) = max_data_bytes {
        if data_bytes > limit {
            warnings.push(format!(
                ".data ({data_bytes} B) exceeds budget ({limit} B)"
            ));
            budget_ok = false;
        }
    }
    if forbid_heap_symbols && !heap_symbols_found.is_empty() {
        warnings.push(format!(
            "Forbidden heap allocator symbols imported: {}",
            heap_symbols_found.join(", ")
        ));
        budget_ok = false;
    }

    Ok(AuditReport {
        ok: true,
        path: path.display().to_string(),
        file_size: bytes.len() as u64,
        sha256: sha,
        container: if is_self {
            "PS5 SELF".to_string()
        } else {
            "ELF64".to_string()
        },
        machine,
        is_x86_64,
        elf_type,
        is_pie,
        entry_point: format!("0x{:x}", hdr.e_entry(endian)),
        pt_load_count,
        pt_load_filesz_total,
        pt_load_memsz_total,
        executable_stack,
        text_bytes,
        rodata_bytes,
        data_bytes,
        bss_bytes,
        heap_symbols_found,
        budget_ok,
        warnings,
        sections,
    })
}

fn collect_needed_libraries(elf: &ElfFile64<'_, Endianness>) -> Vec<String> {
    let endian = elf.endian();
    let sh_table = elf.elf_section_table();
    let mut libs = BTreeSet::new();

    for sh in sh_table.iter() {
        if let Ok(Some((dyns, str_idx))) = sh.dynamic(endian, elf.data()) {
            let Ok(strs) = sh_table.strings(endian, elf.data(), str_idx) else {
                continue;
            };
            for d in dyns {
                if d.d_tag(endian) == u64::from(DT_NEEDED) {
                    if let Ok(raw) = d.string(endian, strs) {
                        if let Ok(s) = std::str::from_utf8(raw) {
                            if !s.is_empty() {
                                libs.insert(s.to_string());
                            }
                        }
                    }
                }
            }
        }
    }
    libs.into_iter().collect()
}

fn collect_undefined_symbols(elf: &ElfFile64<'_, Endianness>) -> Vec<String> {
    let endian = elf.endian();
    let mut syms = BTreeSet::new();

    for table in [elf.elf_dynamic_symbol_table(), elf.elf_symbol_table()] {
        for sym in table.symbols() {
            if sym.st_shndx(endian) == SHN_UNDEF {
                if let Ok(raw) = sym.name(endian, table.strings()) {
                    if let Ok(s) = std::str::from_utf8(raw) {
                        if !s.is_empty() {
                            syms.insert(s.to_string());
                        }
                    }
                }
            }
        }
    }
    syms.into_iter().collect()
}

#[derive(Debug, Clone, Serialize)]
pub struct ResolvedImport {
    pub raw: String,
    pub resolved_symbol: Option<String>,
    pub library_hint: Option<String>,
    pub nid: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ImportsReport {
    pub ok: bool,
    pub path: String,
    pub needed_libraries: Vec<String>,
    pub total_imports: usize,
    pub returned_imports: usize,
    pub imports: Vec<ResolvedImport>,
}

pub fn list_imports(path: &Path, filter: Option<&str>, limit: usize) -> Result<ImportsReport, String> {
    let bytes = fs::read(path).map_err(|e| format!("Failed to read '{}': {e}", path.display()))?;
    let (elf_bytes, _) = extract_elf_slice(&bytes)?;
    let elf = parse_elf64(elf_bytes)?;

    let needed_libraries = collect_needed_libraries(&elf);
    let raw_syms = collect_undefined_symbols(&elf);
    let needle = filter.map(|s| s.to_ascii_lowercase());

    let mut resolved_all = Vec::new();
    for raw in raw_syms {
        let info = lookup_nid(&raw);
        let entry = ResolvedImport {
            raw: raw.clone(),
            resolved_symbol: info.matched_symbol.clone(),
            library_hint: info.matched_library.clone(),
            nid: info.computed_nid.unwrap_or_default(),
        };
        if let Some(ref q) = needle {
            let matches_raw = entry.raw.to_ascii_lowercase().contains(q);
            let matches_sym = entry
                .resolved_symbol
                .as_deref()
                .map(|s| s.to_ascii_lowercase().contains(q))
                .unwrap_or(false);
            let matches_lib = entry
                .library_hint
                .as_deref()
                .map(|s| s.to_ascii_lowercase().contains(q))
                .unwrap_or(false);
            if !(matches_raw || matches_sym || matches_lib) {
                continue;
            }
        }
        resolved_all.push(entry);
    }

    let total_imports = resolved_all.len();
    let max_out = limit.clamp(1, 2000);
    resolved_all.truncate(max_out);

    Ok(ImportsReport {
        ok: true,
        path: path.display().to_string(),
        needed_libraries,
        total_imports,
        returned_imports: resolved_all.len(),
        imports: resolved_all,
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct FwCompatFinding {
    pub severity: String,
    pub category: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct FwCompatReport {
    pub ok: bool,
    pub path: String,
    pub target_fw: String,
    pub min_recommended_fw: String,
    pub max_verified_fw: String,
    pub compatible: bool,
    pub needed_libraries: Vec<String>,
    pub findings: Vec<FwCompatFinding>,
}

fn parse_fw_major_minor(fw: &str) -> Result<(u32, u32), String> {
    let clean = fw.trim().trim_start_matches('v').trim_start_matches("FW").trim();
    let mut parts = clean.split('.');
    let major: u32 = parts
        .next()
        .ok_or_else(|| format!("Invalid firmware string '{fw}'"))?
        .parse()
        .map_err(|_| format!("Invalid firmware major version in '{fw}'"))?;
    let minor_str = parts.next().unwrap_or("0");
    let minor: u32 = minor_str
        .parse()
        .map_err(|_| format!("Invalid firmware minor version in '{fw}'"))?;
    Ok((major, minor))
}

pub fn check_fw_compat(path: &Path, target_fw: Option<&str>) -> Result<FwCompatReport, String> {
    let audit = audit_sections(path, None, None, false)?;
    let bytes = fs::read(path).map_err(|e| format!("Failed to read '{}': {e}", path.display()))?;
    let (elf_bytes, _) = extract_elf_slice(&bytes)?;
    let elf = parse_elf64(elf_bytes)?;
    let libs = collect_needed_libraries(&elf);
    let syms = collect_undefined_symbols(&elf);

    let target_label = target_fw.unwrap_or("14.42").to_string();
    let (major, minor) = parse_fw_major_minor(&target_label)?;
    let target_code = major * 100 + minor;

    let mut findings = Vec::new();
    let mut compatible = true;
    let mut min_fw = (1u32, 0u32);

    if !audit.is_x86_64 {
        compatible = false;
        findings.push(FwCompatFinding {
            severity: "error".into(),
            category: "arch".into(),
            message: format!("Expected x86_64 PS5 binary, got e_machine={}", audit.machine),
        });
    }
    if target_code > 1442 {
        findings.push(FwCompatFinding {
            severity: "warning".into(),
            category: "sdk".into(),
            message: format!(
                "Target FW {target_label} is newer than PS5_PayloadSDK v1.7.2 max verified FW 14.42"
            ),
        });
    }

    let uses_avcap2 = libs.iter().any(|l| l.contains("Avcap2"))
        || syms.iter().any(|s| s.contains("Avcap2"));
    if uses_avcap2 {
        if min_fw < (4, 0) {
            min_fw = (4, 0);
        }
        if target_code < 400 {
            compatible = false;
            findings.push(FwCompatFinding {
                severity: "error".into(),
                category: "avcap2".into(),
                message: "libSceAvcap2 capture structs require FW >= 4.00".into(),
            });
        } else {
            findings.push(FwCompatFinding {
                severity: "info".into(),
                category: "avcap2".into(),
                message: "Uses libSceAvcap2 — ensure multi-FW struct shift table covers 4.xx (0x230) through 13.40–14.42 (0x2e8)".into(),
            });
        }
    }

    let uses_ptrace = syms.iter().any(|s| s == "ptrace" || s.starts_with("ptrace#"));
    if uses_ptrace {
        if min_fw < (3, 0) {
            min_fw = (3, 0);
        }
        if target_code >= 1400 {
            findings.push(FwCompatFinding {
                severity: "warning".into(),
                category: "hypervisor".into(),
                message: "Uses ptrace on FW >= 14.00: must disable PT_SETDBREGS (DR0-DR7) to avoid Sony HV panics and guard XOM sigtramp_alias (0x800000000..0x800004000) to prevent SoC resets".into(),
            });
        }
    }

    if audit.executable_stack {
        findings.push(FwCompatFinding {
            severity: "warning".into(),
            category: "security".into(),
            message: "Executable stack (PT_GNU_STACK PF_X) may be rejected by PS5 W^X / HV policies".into(),
        });
    }

    if !audit.is_pie && audit.container == "PS5 SELF" {
        findings.push(FwCompatFinding {
            severity: "warning".into(),
            category: "relocation".into(),
            message: "PS5 native SELF applications should be linked as PIE (ET_DYN)".into(),
        });
    }

    Ok(FwCompatReport {
        ok: true,
        path: path.display().to_string(),
        target_fw: target_label,
        min_recommended_fw: format!("{}.{:02}", min_fw.0, min_fw.1),
        max_verified_fw: "14.42".to_string(),
        compatible,
        needed_libraries: libs,
        findings,
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct SectionDelta {
    pub name: String,
    pub size_a: u64,
    pub size_b: u64,
    pub delta: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct SymbolDelta {
    pub name: String,
    pub size_a: u64,
    pub size_b: u64,
    pub delta: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct BuildCompareReport {
    pub ok: bool,
    pub path_a: String,
    pub path_b: String,
    pub file_size_a: u64,
    pub file_size_b: u64,
    pub file_size_delta: i64,
    pub identical: bool,
    pub text_delta: i64,
    pub rodata_delta: i64,
    pub data_delta: i64,
    pub bss_delta: i64,
    pub section_deltas: Vec<SectionDelta>,
    pub top_symbol_deltas: Vec<SymbolDelta>,
    pub added_symbols_count: usize,
    pub removed_symbols_count: usize,
}

fn collect_defined_symbol_sizes(elf: &ElfFile64<'_, Endianness>) -> BTreeMap<String, u64> {
    let endian = elf.endian();
    let mut map = BTreeMap::new();
    for table in [elf.elf_symbol_table(), elf.elf_dynamic_symbol_table()] {
        for sym in table.symbols() {
            if sym.st_shndx(endian) == SHN_UNDEF {
                continue;
            }
            let sz = sym.st_size(endian);
            if sz == 0 {
                continue;
            }
            if let Ok(raw) = sym.name(endian, table.strings()) {
                if let Ok(s) = std::str::from_utf8(raw) {
                    if !s.is_empty() {
                        let entry = map.entry(s.to_string()).or_insert(0);
                        if sz > *entry {
                            *entry = sz;
                        }
                    }
                }
            }
        }
    }
    map
}

pub fn compare_builds(path_a: &Path, path_b: &Path, top_n: usize) -> Result<BuildCompareReport, String> {
    let audit_a = audit_sections(path_a, None, None, false)?;
    let audit_b = audit_sections(path_b, None, None, false)?;

    let bytes_a = fs::read(path_a).map_err(|e| format!("Failed to read '{}': {e}", path_a.display()))?;
    let bytes_b = fs::read(path_b).map_err(|e| format!("Failed to read '{}': {e}", path_b.display()))?;
    let (elf_a_bytes, _) = extract_elf_slice(&bytes_a)?;
    let (elf_b_bytes, _) = extract_elf_slice(&bytes_b)?;
    let elf_a = parse_elf64(elf_a_bytes)?;
    let elf_b = parse_elf64(elf_b_bytes)?;

    let mut sec_map: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    for s in &audit_a.sections {
        sec_map.entry(s.name.clone()).or_default().0 += s.size;
    }
    for s in &audit_b.sections {
        sec_map.entry(s.name.clone()).or_default().1 += s.size;
    }
    let mut section_deltas: Vec<SectionDelta> = sec_map
        .into_iter()
        .filter_map(|(name, (a, b))| {
            let delta = b as i64 - a as i64;
            if delta == 0 {
                None
            } else {
                Some(SectionDelta {
                    name,
                    size_a: a,
                    size_b: b,
                    delta,
                })
            }
        })
        .collect();
    section_deltas.sort_by_key(|x| std::cmp::Reverse(x.delta.abs()));

    let syms_a = collect_defined_symbol_sizes(&elf_a);
    let syms_b = collect_defined_symbol_sizes(&elf_b);
    let all_names: BTreeSet<&String> = syms_a.keys().chain(syms_b.keys()).collect();

    let mut added_symbols_count = 0usize;
    let mut removed_symbols_count = 0usize;
    let mut sym_deltas = Vec::new();
    for name in all_names {
        let sa = syms_a.get(name).copied().unwrap_or(0);
        let sb = syms_b.get(name).copied().unwrap_or(0);
        if sa == 0 && sb > 0 {
            added_symbols_count += 1;
        } else if sa > 0 && sb == 0 {
            removed_symbols_count += 1;
        }
        let delta = sb as i64 - sa as i64;
        if delta != 0 {
            sym_deltas.push(SymbolDelta {
                name: name.clone(),
                size_a: sa,
                size_b: sb,
                delta,
            });
        }
    }
    sym_deltas.sort_by_key(|x| std::cmp::Reverse(x.delta.abs()));
    sym_deltas.truncate(top_n.clamp(1, 200));

    Ok(BuildCompareReport {
        ok: true,
        path_a: path_a.display().to_string(),
        path_b: path_b.display().to_string(),
        file_size_a: audit_a.file_size,
        file_size_b: audit_b.file_size,
        file_size_delta: audit_b.file_size as i64 - audit_a.file_size as i64,
        identical: audit_a.sha256 == audit_b.sha256,
        text_delta: audit_b.text_bytes as i64 - audit_a.text_bytes as i64,
        rodata_delta: audit_b.rodata_bytes as i64 - audit_a.rodata_bytes as i64,
        data_delta: audit_b.data_bytes as i64 - audit_a.data_bytes as i64,
        bss_delta: audit_b.bss_bytes as i64 - audit_a.bss_bytes as i64,
        section_deltas,
        top_symbol_deltas: sym_deltas,
        added_symbols_count,
        removed_symbols_count,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a minimal valid ELF64 x86_64 binary with `.text`, `.data`, `.bss`, `.shstrtab`.
    fn build_synthetic_elf(text_len: usize, bss_len: u64, add_malloc_undef: bool) -> Vec<u8> {
        let mut buf = vec![0u8; 64];
        // e_ident
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2; // ELFCLASS64
        buf[5] = 1; // ELFDATA2LSB
        buf[6] = 1; // EV_CURRENT
        // e_type = ET_DYN (3), e_machine = EM_X86_64 (62), e_version = 1
        buf[16..18].copy_from_slice(&3u16.to_le_bytes());
        buf[18..20].copy_from_slice(&62u16.to_le_bytes());
        buf[20..24].copy_from_slice(&1u32.to_le_bytes());
        // e_entry = 0x1000
        buf[24..32].copy_from_slice(&0x1000u64.to_le_bytes());
        // e_ehsize = 64, e_shentsize = 64
        buf[52..54].copy_from_slice(&64u16.to_le_bytes());
        buf[58..60].copy_from_slice(&64u16.to_le_bytes());

        let text_off = buf.len() as u64;
        buf.extend(vec![0x90u8; text_len]);

        let data_off = buf.len() as u64;
        buf.extend_from_slice(&[1u8, 2, 3, 4, 5, 6, 7, 8]);

        // .strtab
        let strtab_off = buf.len() as u64;
        let mut strtab = vec![0u8];
        let foo_name_off = strtab.len() as u32;
        strtab.extend_from_slice(b"my_func\0");
        let malloc_name_off = strtab.len() as u32;
        if add_malloc_undef {
            strtab.extend_from_slice(b"malloc\0");
        }
        buf.extend_from_slice(&strtab);

        // .symtab (Elf64_Sym = 24 bytes each)
        while !buf.len().is_multiple_of(8) {
            buf.push(0);
        }
        let symtab_off = buf.len() as u64;
        let mut symtab = vec![0u8; 24]; // null sym
        // defined func my_func in section 1 (.text)
        let mut s1 = [0u8; 24];
        s1[0..4].copy_from_slice(&foo_name_off.to_le_bytes());
        s1[4] = (1 << 4) | 2; // STB_GLOBAL | STT_FUNC
        s1[6..8].copy_from_slice(&1u16.to_le_bytes()); // shndx = 1
        s1[8..16].copy_from_slice(&0x1000u64.to_le_bytes());
        s1[16..24].copy_from_slice(&(text_len as u64).to_le_bytes());
        symtab.extend_from_slice(&s1);
        if add_malloc_undef {
            let mut s2 = [0u8; 24];
            s2[0..4].copy_from_slice(&malloc_name_off.to_le_bytes());
            s2[4] = (1 << 4) | 2;
            s2[6..8].copy_from_slice(&0u16.to_le_bytes()); // SHN_UNDEF
            symtab.extend_from_slice(&s2);
        }
        buf.extend_from_slice(&symtab);

        // .shstrtab
        let shstrtab_off = buf.len() as u64;
        let mut shstrtab = vec![0u8];
        let n_text = shstrtab.len() as u32;
        shstrtab.extend_from_slice(b".text\0");
        let n_data = shstrtab.len() as u32;
        shstrtab.extend_from_slice(b".data\0");
        let n_bss = shstrtab.len() as u32;
        shstrtab.extend_from_slice(b".bss\0");
        let n_strtab = shstrtab.len() as u32;
        shstrtab.extend_from_slice(b".strtab\0");
        let n_symtab = shstrtab.len() as u32;
        shstrtab.extend_from_slice(b".symtab\0");
        let n_shstrtab = shstrtab.len() as u32;
        shstrtab.extend_from_slice(b".shstrtab\0");
        buf.extend_from_slice(&shstrtab);

        while !buf.len().is_multiple_of(8) {
            buf.push(0);
        }
        let shoff = buf.len() as u64;
        let mut shdrs: Vec<[u8; 64]> = Vec::new();
        let make_sh = |name: u32, ty: u32, flags: u64, addr: u64, off: u64, sz: u64, link: u32, entsz: u64| {
            let mut sh = [0u8; 64];
            sh[0..4].copy_from_slice(&name.to_le_bytes());
            sh[4..8].copy_from_slice(&ty.to_le_bytes());
            sh[8..16].copy_from_slice(&flags.to_le_bytes());
            sh[16..24].copy_from_slice(&addr.to_le_bytes());
            sh[24..32].copy_from_slice(&off.to_le_bytes());
            sh[32..40].copy_from_slice(&sz.to_le_bytes());
            sh[40..44].copy_from_slice(&link.to_le_bytes());
            sh[56..64].copy_from_slice(&entsz.to_le_bytes());
            sh
        };
        shdrs.push([0u8; 64]); // 0: NULL
        shdrs.push(make_sh(n_text, elf::SHT_PROGBITS, 6, 0x1000, text_off, text_len as u64, 0, 0)); // 1
        shdrs.push(make_sh(n_data, elf::SHT_PROGBITS, 3, 0x2000, data_off, 8, 0, 0)); // 2
        shdrs.push(make_sh(n_bss, elf::SHT_NOBITS, 3, 0x3000, data_off + 8, bss_len, 0, 0)); // 3
        shdrs.push(make_sh(n_strtab, elf::SHT_STRTAB, 0, 0, strtab_off, strtab.len() as u64, 0, 0)); // 4
        shdrs.push(make_sh(n_symtab, elf::SHT_SYMTAB, 0, 0, symtab_off, symtab.len() as u64, 4, 24)); // 5
        shdrs.push(make_sh(n_shstrtab, elf::SHT_STRTAB, 0, 0, shstrtab_off, shstrtab.len() as u64, 0, 0)); // 6

        for sh in &shdrs {
            buf.extend_from_slice(sh);
        }
        buf[40..48].copy_from_slice(&shoff.to_le_bytes());
        buf[60..62].copy_from_slice(&(shdrs.len() as u16).to_le_bytes());
        buf[62..64].copy_from_slice(&6u16.to_le_bytes()); // e_shstrndx = 6
        buf
    }

    #[test]
    fn nid_roundtrip_is_deterministic_and_11_chars() {
        let nid = compute_ps5_nid("sceKernelGetDirectMemorySize");
        assert_eq!(nid.len(), 11);
        let rev = lookup_nid(&nid);
        assert_eq!(rev.mode, "nid_to_symbol");
        assert_eq!(
            rev.matched_symbol.as_deref(),
            Some("sceKernelGetDirectMemorySize")
        );
        assert_eq!(rev.matched_library.as_deref(), Some("libkernel"));
    }

    #[test]
    fn audit_and_compare_synthetic_elfs() {
        let tmp = std::env::temp_dir().join("ps5_elf_core_test");
        let _ = fs::create_dir_all(&tmp);
        let p_a = tmp.join("a.elf");
        let p_b = tmp.join("b.elf");
        fs::write(&p_a, build_synthetic_elf(64, 4096, false)).unwrap();
        fs::write(&p_b, build_synthetic_elf(192, 65536, true)).unwrap();

        let rep_a = audit_sections(&p_a, Some(8192), Some(64), true).unwrap();
        assert!(rep_a.is_x86_64);
        assert!(rep_a.budget_ok);
        assert_eq!(rep_a.text_bytes, 64);
        assert_eq!(rep_a.bss_bytes, 4096);

        let rep_b = audit_sections(&p_b, Some(8192), Some(64), true).unwrap();
        assert!(!rep_b.budget_ok);
        assert!(rep_b.heap_symbols_found.contains(&"malloc".to_string()));

        let diff = compare_builds(&p_a, &p_b, 10).unwrap();
        assert!(!diff.identical);
        assert_eq!(diff.text_delta, 128);
        assert_eq!(diff.bss_delta, 61440);
        assert_eq!(diff.top_symbol_deltas[0].name, "my_func");

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn self_container_detection_and_embedded_elf() {
        let tmp = std::env::temp_dir().join("ps5_self_core_test");
        let _ = fs::create_dir_all(&tmp);
        let p_self = tmp.join("eboot.bin");
        let mut data = vec![0u8; 32];
        data[0..4].copy_from_slice(&PS5_SELF_MAGIC.to_le_bytes());
        data[4] = 0x00;
        data[24..26].copy_from_slice(&0u16.to_le_bytes()); // 0 segments -> ELF starts right at 32
        data.extend_from_slice(&build_synthetic_elf(32, 1024, false));
        fs::write(&p_self, &data).unwrap();

        let si = inspect_self(&p_self).unwrap();
        assert!(si.ok);
        assert!(si.is_self);
        assert_eq!(si.embedded_elf_offset, Some(32));

        let au = audit_sections(&p_self, None, None, false).unwrap();
        assert_eq!(au.container, "PS5 SELF");
        assert_eq!(au.text_bytes, 32);

        let _ = fs::remove_dir_all(&tmp);
    }
}
