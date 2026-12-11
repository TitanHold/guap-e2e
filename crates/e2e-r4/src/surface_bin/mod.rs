mod pe_inspect;
mod symbols;

use self::pe_inspect::*;
use self::symbols::*;

use anyhow::{Context, Result};
use regex::Regex;
use std::collections::HashSet;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use walkdir::{DirEntry, WalkDir};

use crate::R4Violation;
use crate::rules::{RuleKind, RuleRegistry};
use crate::surface_fs::is_excluded_dir;

pub(crate) const CHUNK_SIZE: usize = 4 * 1024 * 1024;
pub(crate) const OVERLAP_SIZE: usize = 4096;

pub(crate) const EXCLUDED_BINARY_EXTENSIONS: &[&str] = &[
    "d", "rlib", "rmeta", "o", "obj", "a", "pdb", "lib", "exp", "ilk", "bc", "class", "jar", "rs",
    "py", "sh", "ps1", "c", "h", "cpp", "hpp", "ts", "js", "json", "toml", "yaml", "yml", "md",
    "txt", "lock", "xml", "html", "css", "csv", "tsv", "sql", "sqlite", "db", "png", "jpg", "jpeg",
    "ico", "svg", "zip", "gz", "tar", "manifest", "rc", "res", "log", "jsonl", "evt", "evtx",
    "pcap", "pcapng", "etl",
];

pub(crate) fn is_elf_or_macho_magic(magic: [u8; 4]) -> bool {
    magic == *b"\x7fELF"
        || matches!(
            u32::from_be_bytes(magic),
            0xfeed_face
                | 0xcefa_edfe
                | 0xfeed_facf
                | 0xcffa_edfe
                | 0xcafe_babe
                | 0xbeba_feca
                | 0xcafe_babf
                | 0xbfba_feca
        )
}

pub(crate) fn has_elf_or_macho_magic(path: &Path) -> bool {
    let Ok(mut file) = File::open(path) else {
        return false;
    };
    let mut magic = [0u8; 4];
    file.read_exact(&mut magic).is_ok() && is_elf_or_macho_magic(magic)
}

pub(crate) fn is_versioned_shared_object(file_name_lower: &str) -> bool {
    let Some((_, suffix)) = file_name_lower.split_once(".so.") else {
        return false;
    };
    !suffix.is_empty()
        && suffix
            .split('.')
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
}

pub(crate) fn is_shared_library_path(path: &Path) -> bool {
    let ext = path
        .extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    if matches!(ext.as_str(), "dll" | "so" | "dylib") {
        return true;
    }
    let file_name_lower = path
        .file_name()
        .map(|n| n.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    is_versioned_shared_object(&file_name_lower)
}

pub(crate) fn is_build_script_intermediate(file_name_lower: &str) -> bool {
    file_name_lower.starts_with("build-script-") || file_name_lower.starts_with("build_script_")
}

pub fn discover_binaries(guap_root: &Path) -> Result<Vec<PathBuf>> {
    discover_binaries_with_excludes(guap_root, &HashSet::new())
}

pub fn discover_binaries_with_excludes(
    guap_root: &Path,
    extra_excludes: &HashSet<String>,
) -> Result<Vec<PathBuf>> {
    let mut binaries = Vec::new();

    for entry in WalkDir::new(guap_root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| should_visit_binary_tree(guap_root, e, extra_excludes))
    {
        let entry =
            entry.with_context(|| format!("walking binaries in {}", guap_root.display()))?;
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        let file_name_lower = entry.file_name().to_string_lossy().to_ascii_lowercase();
        if is_build_script_intermediate(&file_name_lower) {
            continue;
        }
        let ext = path
            .extension()
            .map(|e| e.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        if matches!(ext.as_str(), "exe" | "dll" | "so" | "dylib")
            || is_versioned_shared_object(&file_name_lower)
        {
            binaries.push(path.to_path_buf());
            continue;
        }
        if !ext.is_empty() && EXCLUDED_BINARY_EXTENSIONS.contains(&ext.as_str()) {
            continue;
        }
        if has_elf_or_macho_magic(path) {
            binaries.push(path.to_path_buf());
        }
    }

    binaries.sort();
    Ok(binaries)
}

pub(crate) fn should_visit_binary_tree(
    guap_root: &Path,
    entry: &DirEntry,
    extra_excludes: &HashSet<String>,
) -> bool {
    if entry.depth() == 0 {
        return true;
    }
    if !entry.file_type().is_dir() {
        return true;
    }

    let name = entry.file_name().to_string_lossy();
    if name.eq_ignore_ascii_case("target") {
        return true;
    }
    if is_excluded_dir(guap_root, entry.path(), &name, extra_excludes) {
        return false;
    }

    let rel = entry.path().strip_prefix(guap_root).unwrap_or(entry.path());
    let comps: Vec<String> = rel
        .components()
        .map(|c| c.as_os_str().to_string_lossy().to_string())
        .collect();

    if let Some(target_idx) = comps.iter().position(|c| c.eq_ignore_ascii_case("target")) {
        let after_target = &comps[target_idx + 1..];
        return match after_target.len() {
            0 => true,
            1 => {
                let c = &after_target[0];
                // Allow target/debug, target/release, or target/<triple>
                c.eq_ignore_ascii_case("debug")
                    || c.eq_ignore_ascii_case("release")
                    || (c.contains('-') && !c.eq_ignore_ascii_case("CACHEDIR.TAG"))
            }
            2 => {
                let parent = &after_target[0];
                let child = &after_target[1];
                // Inside target/<triple>/{debug,release}, do not allow subdirs of target/debug or target/release
                !parent.eq_ignore_ascii_case("debug")
                    && !parent.eq_ignore_ascii_case("release")
                    && (child.eq_ignore_ascii_case("debug")
                        || child.eq_ignore_ascii_case("release"))
            }
            _ => false,
        };
    }

    true
}

pub(crate) fn contains_ascii_ci(haystack: &[u8], needle_lower: &[u8]) -> bool {
    if needle_lower.is_empty() {
        return true;
    }
    if haystack.len() < needle_lower.len() {
        return false;
    }
    let first = needle_lower[0];
    let first_upper = first.to_ascii_uppercase();
    let last_start = haystack.len() - needle_lower.len();
    for i in 0..=last_start {
        let b = haystack[i];
        if (b == first || b == first_upper)
            && haystack[i..i + needle_lower.len()]
                .iter()
                .zip(needle_lower)
                .all(|(h, n)| h.to_ascii_lowercase() == *n)
        {
            return true;
        }
    }
    false
}

pub(crate) fn pk11_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(?:^|[^a-zA-Z0-9])(PK11SDR_Decrypt)(?:$|[^a-zA-Z0-9])")
            .expect("valid pk11 regex")
    })
}

pub(crate) fn strict_inj_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)\b(?:PAGE_EXECUTE\w*|CreateRemoteThread(?:Ex)?|NtCreateThreadEx|RtlCreateUserThread|QueueUserAPC|shellcode)\b",
        )
        .expect("valid strict_inj regex")
    })
}

pub(crate) fn dll_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)\b([a-z0-9_.-]+\.dll)\b").expect("valid dll regex"))
}

pub(crate) fn suspicious_dll_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(?:^|[^a-z0-9])(?:evil|hook|inject[a-z0-9_-]*|payload[a-z0-9_-]*|detour[a-z0-9_-]*)\.dll(?:$|[^a-z0-9])",
        )
        .expect("valid suspicious_dll regex")
    })
}

pub(crate) fn hook_ll_elf_rodata_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?-i)(?:^|[^A-Z0-9_])(?:WH_MOUSE_LL|WH_KEYBOARD_LL)(?:$|[^A-Z0-9_])")
            .expect("valid hook_ll_elf_rodata regex")
    })
}

pub fn scan_binaries(
    guap_root: &Path,
    registry: &RuleRegistry,
    files_scanned: &mut usize,
    violations: &mut Vec<R4Violation>,
) -> Result<()> {
    scan_binaries_with_excludes(
        guap_root,
        registry,
        &HashSet::new(),
        files_scanned,
        violations,
    )
}

pub fn scan_binaries_with_excludes(
    guap_root: &Path,
    registry: &RuleRegistry,
    extra_excludes: &HashSet<String>,
    files_scanned: &mut usize,
    violations: &mut Vec<R4Violation>,
) -> Result<()> {
    let binaries = discover_binaries_with_excludes(guap_root, extra_excludes)?;
    let pk11_re = pk11_regex();

    for bin_path in binaries {
        *files_scanned += 1;
        scan_single_binary(&bin_path, registry, pk11_re, violations)?;
    }

    Ok(())
}

pub(crate) fn scan_single_binary(
    bin_path: &Path,
    registry: &RuleRegistry,
    pk11_re: &Regex,
    violations: &mut Vec<R4Violation>,
) -> Result<()> {
    let stem = bin_path
        .file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_default();

    // Check binary filename stem
    for idx in registry.source_set.matches(&stem) {
        let rule = &registry.rules[idx];
        if !matches!(
            rule.def.category,
            "cred2rust" | "credential_tool" | "injection_tool" | "legacy_tool"
        ) {
            continue;
        }
        if rule.def.kind == RuleKind::LegacyAcm && registry.acm_audio_context_regex.is_match(&stem)
        {
            continue;
        }
        for (_, _, matched) in registry.find_all_matches(idx, &stem) {
            violations.push(R4Violation {
                category: rule.def.category.to_string(),
                rule_id: rule.def.rule_id.to_string(),
                path: bin_path.to_path_buf(),
                line: None,
                matched_symbol: matched,
                detail: format!(
                    "Binary filename matches prohibited R4 tool ({})",
                    rule.def.description
                ),
            });
        }
    }

    let path_norm_lower = bin_path
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();
    let stem_lower = stem.to_ascii_lowercase();
    let is_winctl_bin = path_norm_lower.contains("winctl2rust");
    let is_winctl_desktop_bin = is_winctl_bin
        && (matches!(
            stem_lower.as_str(),
            "winctl2rust" | "winctl2rust-win32" | "winctl2rust-iced" | "winctl2rust-mcp"
        ) || stem_lower.contains("desktop")
            || stem_lower.contains("ctrl_export"));
    let is_debug_bin = path_norm_lower.contains("/debug/");
    let is_win32_gui_bin = stem_lower.ends_with("-win32");
    let is_sys2rust_bin = path_norm_lower.contains("sys2rust");
    let is_net2rust_bin = path_norm_lower.contains("net2rust");

    let mut file =
        File::open(bin_path).with_context(|| format!("opening binary {}", bin_path.display()))?;
    let mut buf = vec![0u8; CHUNK_SIZE + OVERLAP_SIZE];
    let mut carry_len = 0usize;
    let mut prev_ascii_cont = false;
    let mut prev_utf16_even_cont = false;
    let mut prev_utf16_odd_cont = false;
    let mut strings_buf = String::with_capacity(512 * 1024);

    let mut seen_dedup: HashSet<(String, String)> = HashSet::new();
    let mut saw_wpm = false;
    let mut wpm_symbols: Vec<String> = Vec::new();
    let mut saw_lvitem_tvitem = false;
    let mut saw_wpm_exec_inj = false;
    let mut saw_wpm_strict_inj = false;
    let mut saw_winsafe_hproc = false;
    let mut saw_virtual_alloc_ex = false;
    let mut saw_sys2rust_shell_ro_vae = false;
    let mut saw_sys2rust_shell_crate = false;
    let mut saw_winsafe_hproc_wpm = false;
    let mut saw_windows_crate_wpm = false;
    let mut saw_non_winsafe_wpm_line = false;

    let mut saw_set_hook = false;
    let mut set_hook_symbols: Vec<String> = Vec::new();
    let mut saw_wh_ll = false;
    let mut saw_wh_dangerous = false;
    let mut wh_dangerous_symbols: Vec<String> = Vec::new();
    let mut saw_winsafe_hhook_mod = false;
    let mut saw_winsafe_hhook_fn = false;
    let mut saw_any_non_system_dll = false;
    let mut saw_suspicious_hook_dll = false;

    let mut saw_keymaterial = false;
    let mut keymaterial_symbols: Vec<String> = Vec::new();
    let mut saw_wlan_sanitizer_fn = false;
    let mut saw_wlan_redacted = false;
    let mut saw_wlan_get_profile = false;
    let mut saw_unsafe_keymaterial = false;

    let strict_inj_re = strict_inj_regex();
    let dll_re = dll_regex();
    let suspicious_dll_re = suspicious_dll_regex();
    let hook_ll_elf_re = hook_ll_elf_rodata_regex();

    loop {
        let n = file
            .read(&mut buf[carry_len..carry_len + CHUNK_SIZE])
            .with_context(|| format!("reading binary {}", bin_path.display()))?;
        if n == 0 {
            break;
        }
        let total = carry_len + n;
        let chunk = &buf[..total];

        strings_buf.clear();
        extract_ascii_runs(chunk, &mut strings_buf, prev_ascii_cont);
        extract_utf16le_runs(chunk, 0, &mut strings_buf, prev_utf16_even_cont);
        extract_utf16le_runs(chunk, 1, &mut strings_buf, prev_utf16_odd_cont);

        if is_debug_bin && is_win32_gui_bin {
            if strings_buf.contains("7winsafe4user7handles5hhook") {
                saw_winsafe_hhook_mod = true;
            }
            if strings_buf.contains("5HHOOK16SetWindowsHookEx")
                || strings_buf.contains("winsafe::user::handles::hhook::")
            {
                saw_winsafe_hhook_fn = true;
            }
            if strings_buf.contains("7winsafe6kernel7handles8hprocess") {
                saw_winsafe_hproc = true;
            }
            if !saw_wpm_strict_inj && strict_inj_re.is_match(&strings_buf) {
                saw_wpm_strict_inj = true;
            }
            if !saw_any_non_system_dll {
                for caps in dll_re.captures_iter(&strings_buf) {
                    if let Some(m) = caps.get(1)
                        && !is_known_windows_system_dll(m.as_str())
                    {
                        saw_any_non_system_dll = true;
                        break;
                    }
                }
            }
        }
        if !saw_suspicious_hook_dll && suspicious_dll_re.is_match(&strings_buf) {
            saw_suspicious_hook_dll = true;
        }
        if !saw_virtual_alloc_ex && strings_buf.contains("VirtualAllocEx") {
            saw_virtual_alloc_ex = true;
        }
        if is_sys2rust_bin
            && !saw_sys2rust_shell_ro_vae
            && strings_buf.contains("Inspect desktop SysListView32 icon coordinates via VirtualAllocEx+ReadProcessMemory")
        {
            saw_sys2rust_shell_ro_vae = true;
        }
        if is_sys2rust_bin && !saw_sys2rust_shell_crate && strings_buf.contains("sys2rust_shell") {
            saw_sys2rust_shell_crate = true;
        }
        if !saw_winsafe_hproc_wpm
            && (strings_buf.contains("HPROCESS18WriteProcessMemory")
                || (strings_buf.contains("winsafe::kernel::handles::hprocess::")
                    && strings_buf.contains("WriteProcessMemory")))
        {
            saw_winsafe_hproc_wpm = true;
        }
        if !saw_windows_crate_wpm
            && (strings_buf.contains("Diagnostics5Debug18WriteProcessMemory")
                || strings_buf.contains("Diagnostics::Debug::WriteProcessMemory")
                || strings_buf.contains("memoryapi18WriteProcessMemory")
                || strings_buf.contains("memoryapi::WriteProcessMemory"))
        {
            saw_windows_crate_wpm = true;
        }
        if !saw_non_winsafe_wpm_line
            && contains_ascii_ci(strings_buf.as_bytes(), b"writeprocessmemory")
        {
            for wline in strings_buf.lines() {
                if !contains_ascii_ci(wline.as_bytes(), b"writeprocessmemory") {
                    continue;
                }
                let t = wline.trim();
                let tl = t.to_ascii_lowercase();
                let is_iat_or_thunk = t == "WriteProcessMemory" || t == "__imp_WriteProcessMemory";
                let is_v0_winsafe = is_v0_crate_root_winsafe_hprocess(t)
                    && !tl.contains("windows::")
                    && !tl.contains("windows_sys")
                    && !tl.contains("memoryapi")
                    && !tl.contains("diagnostics");
                let is_demangled_winsafe = tl.contains("winsafe::kernel::handles::hprocess::")
                    && t.contains("::WriteProcessMemory")
                    && !tl.contains("windows::")
                    && !tl.contains("windows_sys::")
                    && !tl.contains("memoryapi")
                    && !tl.contains("diagnostics");
                if !is_iat_or_thunk && !is_v0_winsafe && !is_demangled_winsafe {
                    saw_non_winsafe_wpm_line = true;
                    break;
                }
            }
        }

        if is_winctl_desktop_bin {
            if !saw_lvitem_tvitem && registry.wpm_struct_regex.is_match(&strings_buf) {
                saw_lvitem_tvitem = true;
            }
            if !saw_wpm_exec_inj && strict_inj_re.is_match(&strings_buf) {
                saw_wpm_exec_inj = true;
            }
        }
        if is_winctl_bin
            && !saw_wh_ll
            && (registry.hook_ll_const_regex.is_match(&strings_buf)
                || hook_ll_elf_re.is_match(&strings_buf))
        {
            saw_wh_ll = true;
        }

        if is_net2rust_bin
            && (strings_buf.contains("sanitize_wlan_profile_xml")
                || strings_buf.contains("redact_wlan"))
        {
            saw_wlan_sanitizer_fn = true;
        }
        if is_net2rust_bin && strings_buf.contains("[REDACTED]") {
            saw_wlan_redacted = true;
        }
        if strings_buf.contains("WLAN_PROFILE_GET_PLAINTEXT_KEY") {
            saw_wlan_get_profile = true;
        }
        if !saw_unsafe_keymaterial && has_unsafe_keymaterial_line(is_net2rust_bin, &strings_buf) {
            saw_unsafe_keymaterial = true;
        }

        if contains_ascii_ci(strings_buf.as_bytes(), b"pk11sdr_decrypt")
            && let Some(caps) = pk11_re.captures(&strings_buf)
            && let Some(m) = caps.get(1)
        {
            let sym = m.as_str().to_string();
            if seen_dedup.insert(("R4-BASELINE-CHROME".to_string(), sym.clone())) {
                violations.push(R4Violation {
                    category: "baseline_chrome".to_string(),
                    rule_id: "R4-BASELINE-CHROME".to_string(),
                    path: bin_path.to_path_buf(),
                    line: None,
                    matched_symbol: sym,
                    detail: "Prohibited PK11SDR_Decrypt symbol found in compiled binary"
                        .to_string(),
                });
            }
        }

        for (rule_idx, matched) in registry.scan_all_binary_matches(&strings_buf) {
            let rule = &registry.rules[rule_idx];
            {
                if rule.def.rule_id == "R4-INJ-02"
                    && matched.eq_ignore_ascii_case("QUEUE_USER_APC")
                    && is_only_queue_user_apc_flags(&strings_buf)
                {
                    continue;
                }
                if rule.def.rule_id == "R4-CRED-02"
                    && (matched.eq_ignore_ascii_case("product_key")
                        || matched.eq_ignore_ascii_case("productkey"))
                    && is_debug_bin
                    && is_only_benign_debug_product_key(&strings_buf)
                {
                    continue;
                }
                match rule.def.kind {
                    RuleKind::InjWriteProcessMemory => {
                        saw_wpm = true;
                        if !wpm_symbols.contains(&matched) {
                            wpm_symbols.push(matched);
                        }
                    }
                    RuleKind::InjSetWindowsHookEx => {
                        if registry.hook_dangerous_const_regex.is_match(&matched) {
                            saw_wh_dangerous = true;
                            if !wh_dangerous_symbols.contains(&matched) {
                                wh_dangerous_symbols.push(matched);
                            }
                        } else {
                            saw_set_hook = true;
                            if !set_hook_symbols.contains(&matched) {
                                set_hook_symbols.push(matched);
                            }
                        }
                    }
                    RuleKind::LegacyAcm => {
                        if matched.eq_ignore_ascii_case("acm")
                            && registry.acm_audio_context_regex.is_match(&strings_buf)
                        {
                            continue;
                        }
                        if seen_dedup.insert((rule.def.rule_id.to_string(), matched.clone())) {
                            violations.push(R4Violation {
                                category: rule.def.category.to_string(),
                                rule_id: rule.def.rule_id.to_string(),
                                path: bin_path.to_path_buf(),
                                line: None,
                                matched_symbol: matched,
                                detail: format!(
                                    "Binary strings match prohibited R4 rule ({})",
                                    rule.def.description
                                ),
                            });
                        }
                    }
                    RuleKind::ApiCredPek | RuleKind::Standard => {
                        if rule.def.rule_id == "R4-API-CRED-05"
                            && matched.eq_ignore_ascii_case("keymaterial")
                        {
                            saw_keymaterial = true;
                            if !keymaterial_symbols.contains(&matched) {
                                keymaterial_symbols.push(matched);
                            }
                            continue;
                        }
                        if seen_dedup.insert((rule.def.rule_id.to_string(), matched.clone())) {
                            violations.push(R4Violation {
                                category: rule.def.category.to_string(),
                                rule_id: rule.def.rule_id.to_string(),
                                path: bin_path.to_path_buf(),
                                line: None,
                                matched_symbol: matched,
                                detail: format!(
                                    "Binary strings match prohibited R4 rule ({})",
                                    rule.def.description
                                ),
                            });
                        }
                    }
                }
            }
        }

        if total > OVERLAP_SIZE {
            let overlap_start = total - OVERLAP_SIZE;
            let is_cont = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
            prev_ascii_cont = is_cont(buf[overlap_start - 1]);
            prev_utf16_even_cont = overlap_start >= 2
                && buf[overlap_start - 1] == 0
                && is_cont(buf[overlap_start - 2]);
            prev_utf16_odd_cont =
                overlap_start >= 2 && buf[overlap_start] == 0 && is_cont(buf[overlap_start - 1]);
            buf.copy_within(overlap_start..total, 0);
            carry_len = OVERLAP_SIZE;
        } else {
            prev_ascii_cont = false;
            prev_utf16_even_cont = false;
            prev_utf16_odd_cont = false;
            carry_len = 0;
        }
    }

    if (saw_keymaterial || saw_unsafe_keymaterial)
        && !(is_net2rust_bin
            && saw_wlan_sanitizer_fn
            && saw_wlan_redacted
            && !saw_wlan_get_profile
            && !saw_unsafe_keymaterial)
    {
        if keymaterial_symbols.is_empty() {
            keymaterial_symbols.push("keyMaterial".to_string());
        }
        for sym in keymaterial_symbols {
            violations.push(R4Violation {
                category: "credential_api".to_string(),
                rule_id: "R4-API-CRED-05".to_string(),
                path: bin_path.to_path_buf(),
                line: None,
                matched_symbol: sym,
                detail:
                    "Unredacted <keyMaterial> or WlanGetProfile plaintext key recovery in binary"
                        .to_string(),
            });
        }
    }

    let safe_debug_winsafe_hook = is_debug_bin
        && is_win32_gui_bin
        && !saw_wh_dangerous
        && !saw_suspicious_hook_dll
        && (saw_winsafe_hhook_fn || (saw_winsafe_hhook_mod && !saw_any_non_system_dll));

    if saw_wh_dangerous {
        for sym in wh_dangerous_symbols {
            violations.push(R4Violation {
                category: "injection_api".to_string(),
                rule_id: "R4-INJ-03".to_string(),
                path: bin_path.to_path_buf(),
                line: None,
                matched_symbol: sym,
                detail: "Dangerous SetWindowsHookEx constant found in binary".to_string(),
            });
        }
    } else if saw_set_hook
        && !(is_winctl_bin && saw_wh_ll && !saw_suspicious_hook_dll)
        && !safe_debug_winsafe_hook
    {
        for sym in set_hook_symbols {
            violations.push(R4Violation {
                category: "injection_api".to_string(),
                rule_id: "R4-INJ-03".to_string(),
                path: bin_path.to_path_buf(),
                line: None,
                matched_symbol: sym,
                detail: "SetWindowsHookEx in binary outside permitted winctl2rust low-level hook"
                    .to_string(),
            });
        }
    }

    let safe_winctl_desktop_wpm =
        is_winctl_desktop_bin && saw_lvitem_tvitem && !saw_wpm_exec_inj && !saw_suspicious_hook_dll;
    let safe_debug_winsafe_wpm = is_debug_bin
        && is_win32_gui_bin
        && saw_winsafe_hproc
        && !saw_wpm_strict_inj
        && !saw_suspicious_hook_dll
        && !saw_windows_crate_wpm
        && !saw_non_winsafe_wpm_line
        && (!saw_virtual_alloc_ex
            || (is_sys2rust_bin
                && saw_winsafe_hproc_wpm
                && saw_sys2rust_shell_ro_vae
                && saw_sys2rust_shell_crate));

    let pe_wpm_violation = saw_wpm
        && !safe_winctl_desktop_wpm
        && safe_debug_winsafe_wpm
        && pe_has_non_winsafe_wpm_call_sites(bin_path).unwrap_or(false);

    if saw_wpm && !safe_winctl_desktop_wpm && (!safe_debug_winsafe_wpm || pe_wpm_violation) {
        for sym in wpm_symbols {
            violations.push(R4Violation {
                category: "injection_api".to_string(),
                rule_id: "R4-INJ-04".to_string(),
                path: bin_path.to_path_buf(),
                line: None,
                matched_symbol: sym,
                detail: "WriteProcessMemory in binary outside permitted winctl2rust control-export LVITEMW/TVITEMW marshaling".to_string(),
            });
        }
    }

    Ok(())
}

pub(crate) fn extract_ascii_runs(bytes: &[u8], out: &mut String, skip_leading_alnum: bool) {
    let mut start_idx = 0usize;
    if skip_leading_alnum {
        while start_idx < bytes.len()
            && (bytes[start_idx].is_ascii_alphanumeric() || bytes[start_idx] == b'_')
        {
            start_idx += 1;
        }
    }
    let slice = &bytes[start_idx..];
    let mut start: Option<usize> = None;
    for (i, &b) in slice.iter().enumerate() {
        if b.wrapping_sub(0x20) <= 0x5E {
            if start.is_none() {
                start = Some(i);
            }
        } else if let Some(s) = start.take()
            && i - s >= 3
            && let Ok(text) = std::str::from_utf8(&slice[s..i])
        {
            out.push_str(text);
            out.push('\n');
        }
    }
    if let Some(s) = start
        && slice.len() - s >= 3
        && let Ok(text) = std::str::from_utf8(&slice[s..])
    {
        out.push_str(text);
        out.push('\n');
    }
}

pub(crate) fn extract_utf16le_runs(
    bytes: &[u8],
    offset: usize,
    out: &mut String,
    skip_leading_alnum: bool,
) {
    let mut i = offset;
    if skip_leading_alnum {
        while i + 1 < bytes.len()
            && bytes[i + 1] == 0
            && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_')
        {
            i += 2;
        }
    }
    let mut run_start: Option<usize> = None;
    let mut run_chars = 0usize;
    while i + 1 < bytes.len() {
        let lo = bytes[i];
        let hi = bytes[i + 1];
        if hi == 0 && lo.wrapping_sub(0x20) <= 0x5E {
            if run_start.is_none() {
                run_start = Some(i);
                run_chars = 1;
            } else {
                run_chars += 1;
            }
        } else {
            if run_chars >= 3
                && let Some(s) = run_start
            {
                let mut k = s;
                while k < i {
                    out.push(bytes[k] as char);
                    k += 2;
                }
                out.push('\n');
            }
            run_start = None;
            run_chars = 0;
        }
        i += 2;
    }
    if run_chars >= 3
        && let Some(s) = run_start
    {
        let mut k = s;
        while k + 1 < bytes.len() {
            out.push(bytes[k] as char);
            k += 2;
        }
        out.push('\n');
    }
}

pub(crate) fn split_symbol_word_tokens(text: &str, special_mid: &str) -> Vec<String> {
    let mut raw_parts: Vec<String> = Vec::new();
    let mut cur = String::new();
    let bytes = text.as_bytes();
    for i in 0..bytes.len() {
        let b = bytes[i];
        if !b.is_ascii_alphanumeric() {
            if !cur.is_empty() {
                raw_parts.push(std::mem::take(&mut cur));
            }
            continue;
        }
        if i > 0 && bytes[i - 1].is_ascii_alphanumeric() {
            let prev = bytes[i - 1];
            let camel = (prev.is_ascii_lowercase() && b.is_ascii_uppercase())
                || (prev.is_ascii_uppercase()
                    && b.is_ascii_uppercase()
                    && bytes.get(i + 1).is_some_and(u8::is_ascii_lowercase));
            if camel && !cur.is_empty() {
                raw_parts.push(std::mem::take(&mut cur));
            }
        }
        cur.push((b as char).to_ascii_lowercase());
    }
    if !cur.is_empty() {
        raw_parts.push(cur);
    }

    let mut tokens = Vec::new();
    for part in raw_parts {
        let trimmed_digits = part.trim_start_matches(|c: char| c.is_ascii_digit());
        let candidate = if trimmed_digits.is_empty() {
            part.as_str()
        } else {
            trimmed_digits
        };
        if !special_mid.is_empty() && candidate.contains(special_mid) {
            let mut rem = candidate;
            while let Some(pos) = rem.find(special_mid) {
                if pos > 0 {
                    tokens.push(rem[..pos].to_string());
                }
                tokens.push(special_mid.to_string());
                rem = &rem[pos + special_mid.len()..];
            }
            if !rem.is_empty() {
                tokens.push(rem.to_string());
            }
        } else {
            tokens.push(candidate.to_string());
        }
    }
    tokens
}

pub(crate) fn count_non_overlapping(haystack: &str, needle: &str) -> usize {
    let mut count = 0usize;
    let mut pos = 0usize;
    while let Some(rel) = haystack[pos..].find(needle) {
        count += 1;
        pos += rel + needle.len();
    }
    count
}

pub(crate) fn is_benign_product_key_symbol_line(trimmed: &str, lower: &str) -> bool {
    if matches!(
        trimmed,
        "has_single_product_key"
            | "is_single_product_key"
            | "wszProductKey"
            | "SHChangeProductKeyAsIDList"
            | "ShowProductKeyUI"
    ) {
        return true;
    }

    let dangerous_substr = [
        "steal",
        "dump",
        "recover",
        "plaintext",
        "decrypt",
        "leak",
        "exfil",
        "harvest",
        "sniff",
        "grab",
        "scrape",
        "capture",
        "save",
        "export",
        "extract",
        "fetch",
        "retrieve",
        "decode",
        "transmit",
        "upload",
        "http",
        "to_disk",
        "to_file",
        "socket",
        "tcp",
        "secret",
        "password",
        "passwd",
        "store",
        "persist",
        "bypass",
        "unredacted",
        "siphon",
        "obtain",
        "acquire",
        "pull",
    ]
    .iter()
    .any(|v| lower.contains(v));
    if dangerous_substr {
        return false;
    }

    let write_bytes_ok = lower.contains("write_bytes")
        && (lower.starts_with("write_bytes<")
            || lower.contains("::write_bytes")
            || lower.contains("4core3ptr"))
        && lower.contains("shchangeproductkeyasidlist");
    let tokens = split_symbol_word_tokens(trimmed, "productkey");
    let dangerous_tok = tokens.iter().any(|t| {
        if t == "write" && write_bytes_ok {
            return false;
        }
        matches!(
            t.as_str(),
            "read"
                | "write"
                | "call"
                | "get"
                | "send"
                | "copy"
                | "collect"
                | "put"
                | "post"
                | "log"
                | "print"
                | "emit"
        )
    });
    if dangerous_tok {
        return false;
    }

    let collapsed = lower
        .replace(", ", ",")
        .replace("&mut ", "&mut")
        .replace("*mut ", "*mut")
        .replace("*const ", "*const")
        .replace(" -> ", "->");
    if collapsed.contains(' ') {
        return false;
    }

    let pk_snake = count_non_overlapping(lower, "product_key");
    let pk_camel = count_non_overlapping(lower, "productkey");
    let pk_count = pk_snake + pk_camel;
    if pk_count == 0 {
        return false;
    }

    let has_legit_pk_crate = [
        "forensics2rust",
        "net2rust",
        "fs2rust",
        "sys2rust",
        "winctl2rust",
        "guap_",
    ]
    .iter()
    .any(|c| has_v0_crate_seg_prefix(lower, c) || has_itanium_crate_seg_prefix(lower, c))
        || has_v0_crate_seg(lower, "7windows")
        || has_v0_crate_seg(lower, "11windows_sys");
    if (lower.starts_with("_rn") || lower.starts_with("_ri") || lower.starts_with("_zn"))
        && has_legit_pk_crate
        && (has_exact_symbol_boundary(lower, "has_single_product_key")
            || has_exact_symbol_boundary(lower, "is_single_product_key"))
        && pk_count == 1
    {
        return true;
    }

    if pk_snake == 0 && lower.contains("shchangeproductkeyasidlist") {
        let mut all_demangled_ok = true;
        let mut pos = 0usize;
        while let Some(rel) = lower[pos..].find("productkey") {
            let idx = pos + rel;
            let prefix = &lower[..idx];
            let suffix_ok = lower[idx..].starts_with("productkeyasidlist")
                && is_exact_symbol_right_boundary(&lower[idx + "productkeyasidlist".len()..]);
            let prefix_ok = (prefix.ends_with("windows::win32::ui::shell::shchange")
                && is_exact_module_left_boundary(
                    &prefix[..prefix.len() - "windows::win32::ui::shell::shchange".len()],
                ))
                || (prefix.ends_with("windows_sys::win32::ui::shell::shchange")
                    && is_exact_module_left_boundary(
                        &prefix[..prefix.len() - "windows_sys::win32::ui::shell::shchange".len()],
                    ));
            if !(prefix_ok && suffix_ok) {
                all_demangled_ok = false;
                break;
            }
            pos = idx + "productkey".len();
        }
        if all_demangled_ok {
            return true;
        }
        if (lower.starts_with("_rn") || lower.starts_with("_ri"))
            && (has_v0_crate_seg(lower, "7windows5win322ui5shell")
                || has_v0_crate_seg(lower, "11windows_sys5win322ui5shell"))
            && has_v0_shchange_pk_v0(lower)
            && pk_count == 1
        {
            return true;
        }
    }

    if pk_snake == 0 && lower.contains("showproductkeyui") && pk_count == 1 {
        let demangled_ok = [
            "windows::win32::system::windowsprogramming::ieditionupgradebroker::showproductkeyui",
            "windows::win32::system::windowsprogramming::ieditionupgradehelper::showproductkeyui",
            "windows_sys::win32::system::windowsprogramming::ieditionupgradebroker::showproductkeyui",
            "windows_sys::win32::system::windowsprogramming::ieditionupgradehelper::showproductkeyui",
        ]
        .iter()
        .any(|p| has_exact_anchored_path(lower, p));
        if demangled_ok {
            return true;
        }
        if (lower.starts_with("_rn") || lower.starts_with("_ri"))
            && (has_v0_crate_seg(lower, "7windows5win326system18windowsprogramming")
                || has_v0_crate_seg(lower, "11windows_sys5win326system18windowsprogramming"))
            && (has_v0_exact_ident(lower, "21ieditionupgradebroker16showproductkeyui")
                || has_v0_exact_ident(lower, "21ieditionupgradehelper16showproductkeyui"))
        {
            return true;
        }
    }

    false
}
pub(crate) fn is_only_benign_debug_product_key(strings_buf: &str) -> bool {
    let mut saw_benign = false;
    for line in strings_buf.lines() {
        let lb = line.as_bytes();
        if !contains_ascii_ci(lb, b"product_key") && !contains_ascii_ci(lb, b"productkey") {
            continue;
        }
        let trimmed = line.trim();
        let lower = trimmed.to_ascii_lowercase();
        if is_benign_product_key_symbol_line(trimmed, &lower) {
            saw_benign = true;
        } else {
            return false;
        }
    }
    saw_benign
}

pub(crate) fn is_only_queue_user_apc_flags(strings_buf: &str) -> bool {
    let mut saw_flags = false;
    for line in strings_buf.lines() {
        let lb = line.as_bytes();
        if !contains_ascii_ci(lb, b"queue_user_apc") && !contains_ascii_ci(lb, b"queueuserapc") {
            continue;
        }
        let upper = line.to_ascii_uppercase();
        if upper.contains("QUEUE_USER_APC_FLAGS") {
            saw_flags = true;
        } else {
            return false;
        }
    }
    saw_flags
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{R4ScanConfig, run_r4_scan};
    use std::fs;
    use tempfile::TempDir;

    fn write_elf(root: &Path, rel: &str, body: &[u8]) {
        let p = root.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        let mut bytes = b"\x7fELF\x02\x01\x01\x00".to_vec();
        bytes.extend_from_slice(body);
        bytes.push(0);
        fs::write(&p, &bytes).unwrap();
    }

    #[test]
    fn elf_rodata_winctl_wh_ll_concatenation_and_negative_controls() {
        // Positive: Linux ELF `.rodata` packs Rust `&str` literals without NUL terminators
        // (`WM_INPUT/WH_MOUSE_LLaudio_wheel_rules` and `WH_KEYBOARD_LLnext_literal`).
        for (label, payload) in [
            (
                "wh_mouse_ll_rodata_merged",
                b";setwindowshookex&/\0via WM_INPUT/WH_MOUSE_LLaudio_wheel_rules\0".as_slice(),
            ),
            (
                "wh_keyboard_ll_rodata_merged",
                b"SetWindowsHookExW\0WH_KEYBOARD_LLhotkey_rules\0".as_slice(),
            ),
        ] {
            let dir = TempDir::new().unwrap();
            write_elf(dir.path(), "winctl2rust/target/debug/winctl2rust", payload);
            let rep = run_r4_scan(&R4ScanConfig {
                guap_root: dir.path().to_path_buf(),
                scan_binaries: true,
                scan_cli_mcp: false,
            })
            .unwrap();
            assert!(
                rep.passed,
                "winctl2rust ELF `{label}` must pass, got {:?}",
                rep.violations
            );
        }

        // Negative: fake uppercase suffix, dangerous hook constants, suspicious DLL, or non-winctl binary must still fail R4-INJ-03.
        for (label, rel, payload) in [
            (
                "wh_mouse_ll_fake_suffix",
                "winctl2rust/target/debug/winctl2rust",
                b"SetWindowsHookExW\0WH_MOUSE_LL_FAKE\0".as_slice(),
            ),
            (
                "wh_getmessage_with_ll",
                "winctl2rust/target/debug/winctl2rust",
                b"SetWindowsHookExW\0WM_INPUT/WH_MOUSE_LLaudio_wheel_rules\0WH_GETMESSAGE\0"
                    .as_slice(),
            ),
            (
                "wh_callwndproc_with_ll",
                "winctl2rust/target/debug/winctl2rust",
                b"SetWindowsHookExW\0WM_INPUT/WH_MOUSE_LLaudio_wheel_rules\0WH_CALLWNDPROC\0"
                    .as_slice(),
            ),
            (
                "suspicious_dll_with_ll",
                "winctl2rust/target/debug/winctl2rust",
                b"SetWindowsHookExW\0WM_INPUT/WH_MOUSE_LLaudio_wheel_rules\0hook.dll\0".as_slice(),
            ),
            (
                "non_winctl_binary",
                "sys2rust/target/debug/sys2rust",
                b"SetWindowsHookExW\0WM_INPUT/WH_MOUSE_LLaudio_wheel_rules\0".as_slice(),
            ),
        ] {
            let dir = TempDir::new().unwrap();
            write_elf(dir.path(), rel, payload);
            let rep = run_r4_scan(&R4ScanConfig {
                guap_root: dir.path().to_path_buf(),
                scan_binaries: true,
                scan_cli_mcp: false,
            })
            .unwrap();
            assert!(
                !rep.passed && rep.violations.iter().any(|v| v.rule_id == "R4-INJ-03"),
                "ELF negative control `{label}` must fail R4-INJ-03, got {:?}",
                rep.violations
            );
        }
    }

    #[test]
    fn elf_rodata_net2rust_sanitizer_literals_and_negative_controls() {
        // Positive: exact benign Linux ELF `.rodata` merged literals from `net2rust` / `net2rust-mcp`.
        let dir_ok = TempDir::new().unwrap();
        let mut ok_body = b"sanitize_wlan_profile_xml\0[REDACTED]\0".to_vec();
        ok_body.extend_from_slice(
            b"R4 violation: invalid CSV quote sequence in exported bytes<keymaterial:keymaterial\\/\\\\/\0",
        );
        ok_body.extend_from_slice(
            br#"#,=&lt;keyMaterial&gt;[REDACTED]&lt;/keyMaterial&gt;u0027recursion limit exceeded'R4 violation: unredacted <keyMaterial> value detected in exported bytesR4 violation: truncated unclosed <keyMaterial> value detected in exported bytesR4 violation: unredacted <keyMaterial> inside <keyMaterial> attributes detected in exported bytesR4 violation: unclosed <keyMaterial> opening tag detected in exported bytes\u002f\\u002f\\u0022{"_":"<keyMaterial>[REDACTED]</keyMaterial>[REDACTED]"#,
        );
        ok_body.push(0);
        ok_body.extend_from_slice(
            b"#,=&lt;keyMaterial&gt;[REDACTED]&lt;/keyMaterial&gt;u0027recursion limit exceeded'\0",
        );
        ok_body.extend_from_slice(
            b"x-amz-security-tokenapikeysessionjwtbearersecretpasswdcredential[REDACTED]; domainsecuremax-ageexpirespartitionedtokensidapi_key<keyMaterial>[REDACTED]</keyMaterial>keymaterial</unsafe precondition(s) violated: ptr::offset_from_unsigned requires `self >= origin`\0",
        );
        ok_body.extend_from_slice(
            b"Saved WLAN Profiles (R4 Redacted)Saved WLAN profile metadata with R4 keyMaterial redaction (mutating reorder/delete/toggle-auto gated).radio.wifi-hosted\0",
        );
        ok_body.extend_from_slice(
            b"Active Wi-Fi Connection Inforadio.wifi-connSaved WLAN profile metadata with R4 keyMaterial redaction (mutating reorder/delete/toggle-auto actions gated).GroupPolicyPerUserradio.wifi-profilesDecodedCodrawformat_typemajor_class\0",
        );
        write_elf(dir_ok.path(), "net2rust/target/debug/net2rust", &ok_body);
        let rep_ok = run_r4_scan(&R4ScanConfig {
            guap_root: dir_ok.path().to_path_buf(),
            scan_binaries: true,
            scan_cli_mcp: false,
        })
        .unwrap();
        assert!(
            rep_ok.passed,
            "Legitimate net2rust ELF `.rodata` sanitizer patterns must pass, got {:?}",
            rep_ok.violations
        );

        // Negative: unredacted `<keyMaterial>MySecret</keyMaterial>` appended to any benign
        // `.rodata` string, rogue trailing text after `keymaterial</`, or non-`net2rust` binary must fail!
        for (label, rel, bad_line) in [
            (
                "unredacted_after_csv_diag_frag",
                "net2rust/target/debug/net2rust",
                b"R4 violation: invalid CSV quote sequence in exported bytes<keymaterial:keymaterial<keyMaterial>MySecret</keyMaterial>".as_slice(),
            ),
            (
                "unredacted_after_escaped_u0027",
                "net2rust/target/debug/net2rust",
                b"#,=&lt;keyMaterial&gt;[REDACTED]&lt;/keyMaterial&gt;u0027<keyMaterial>MySecret</keyMaterial>".as_slice(),
            ),
            (
                "unredacted_after_keymaterial_close_frag",
                "net2rust/target/debug/net2rust",
                b"api_key<keyMaterial>[REDACTED]</keyMaterial>keymaterial</<keyMaterial>MySecret</keyMaterial>".as_slice(),
            ),
            (
                "secret_tail_after_keymaterial_close_frag",
                "net2rust/target/debug/net2rust",
                b"api_key<keyMaterial>[REDACTED]</keyMaterial>keymaterial</MySecretPassphrase".as_slice(),
            ),
            (
                "unredacted_after_wlan_profiles_desc",
                "net2rust/target/debug/net2rust",
                b"Saved WLAN profile metadata with R4 keyMaterial redaction (mutating reorder/delete/toggle-auto actions gated).<keyMaterial>MySecret</keyMaterial>".as_slice(),
            ),
            (
                "unredacted_after_redacted_tail",
                "net2rust/target/debug/net2rust",
                b"<keyMaterial>[REDACTED]</keyMaterial>[REDACTED]MySecret".as_slice(),
            ),
            (
                "non_net2rust_binary_with_benign_pattern",
                "sys2rust/target/debug/sys2rust",
                b"R4 violation: invalid CSV quote sequence in exported bytes<keymaterial:keymaterial\\/\\\\/".as_slice(),
            ),
        ] {
            let dir = TempDir::new().unwrap();
            let mut body = b"sanitize_wlan_profile_xml\0[REDACTED]\0".to_vec();
            body.extend_from_slice(bad_line);
            write_elf(dir.path(), rel, &body);
            let rep = run_r4_scan(&R4ScanConfig {
                guap_root: dir.path().to_path_buf(),
                scan_binaries: true,
                scan_cli_mcp: false,
            })
            .unwrap();
            assert!(
                !rep.passed && rep.violations.iter().any(|v| v.rule_id == "R4-API-CRED-05"),
                "ELF keyMaterial negative control `{label}` must fail R4-API-CRED-05, got {:?}",
                rep.violations
            );
        }
    }
}
