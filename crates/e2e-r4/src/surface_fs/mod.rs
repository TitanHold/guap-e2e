mod rust_scanner;
mod script_scanners;

use self::rust_scanner::*;
use self::script_scanners::*;

use anyhow::{Context, Result};
use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use walkdir::{DirEntry, WalkDir};

use crate::R4Violation;
use crate::rules::{RuleKind, RuleRegistry};

pub(crate) const SKIP_DIRS: &[&str] = &[
    "target",
    ".git",
    ".agents",
    ".venv",
    "venv",
    "__pycache__",
    "node_modules",
    ".cargo",
    "scratch",
    "guap-e2e",
    "e2e_harness",
];

pub(crate) const CHROME2RUST_BASELINE_FILES: &[&str] = &[
    "crates/chrome2rust-core/src/crypto.rs",
    "crates/chrome2rust-core/src/lib.rs",
    "crates/chrome2rust-forensics/src/logins.rs",
    "crates/chrome2rust-forensics/src/cookies.rs",
    "crates/chrome2rust-forensics/src/local_state.rs",
    "crates/chrome2rust-forensics/src/findings.rs",
    "crates/chrome2rust-forensics/src/lib.rs",
    "crates/chrome2rust-cli/src/main.rs",
    "crates/chrome2rust-mcp/src/lib.rs",
    "crates/chrome2rust-report/src/html.rs",
    "crates/chrome2rust-report/src/markdown.rs",
    "crates/chrome2rust-report/tests/integration_tests.rs",
    "crates/chrome2rust-win32/src/main.rs",
    "crates/chrome2rust-win32/src/win32_app.rs",
    "crates/chrome2rust-win32/src/win32_state.rs",
    "crates/chrome2rust-iced/src/main.rs",
    "crates/chrome2rust-iced/src/app.rs",
    "crates/chrome2rust-iced/src/views/forensic_tabs.rs",
    "crates/chrome2rust-iced/src/views/modals.rs",
];

pub struct FsScanStats {
    pub files_scanned: usize,
    pub crates_scanned: usize,
    pub violations: Vec<R4Violation>,
    pub baseline_notes: Vec<String>,
}

pub fn is_skipped_dir_name(name: &str) -> bool {
    SKIP_DIRS.iter().any(|skip| name.eq_ignore_ascii_case(skip))
}

pub fn is_excluded_dir(guap_root: &Path, entry_path: &Path, name: &str, extra_excludes: &HashSet<String>) -> bool {
    if is_skipped_dir_name(name) {
        return true;
    }
    if extra_excludes.is_empty() {
        return false;
    }
    if extra_excludes.contains(&name.to_ascii_lowercase()) {
        return true;
    }
    let rel_lower = normalize_rel_path(guap_root, entry_path).to_ascii_lowercase();
    extra_excludes.contains(&rel_lower)
}

pub(crate) fn should_visit(guap_root: &Path, entry: &DirEntry, extra_excludes: &HashSet<String>) -> bool {
    if entry.depth() == 0 {
        return true;
    }
    if entry.file_type().is_dir() {
        let name = entry.file_name().to_string_lossy();
        return !is_excluded_dir(guap_root, entry.path(), &name, extra_excludes);
    }
    true
}

pub(crate) fn normalize_rel_path(root: &Path, path: &Path) -> String {
    let rel = path.strip_prefix(root).unwrap_or(path);
    rel.to_string_lossy().replace('\\', "/")
}

pub(crate) fn is_under_workspace(rel_norm: &str, workspace_name: &str) -> bool {
    rel_norm.split('/').any(|seg| seg.eq_ignore_ascii_case(workspace_name))
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Span {
    pub(crate) start: usize,
    pub(crate) end: usize,
    pub(crate) is_string: bool,
    pub(crate) is_comment: bool,
    pub(crate) block_comment_id: Option<usize>,
}

#[derive(Default)]
pub(crate) struct RustLexerState {
    pub(crate) block_comment_depth: usize,
    pub(crate) active_block_comment_id: Option<usize>,
    pub(crate) next_block_comment_id: usize,
    pub(crate) in_string: bool,
    pub(crate) raw_string_hashes: Option<usize>,
}

pub(crate) fn lex_rust_line(line: &str, state: &mut RustLexerState) -> Vec<Span> {
    let bytes = line.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut spans = Vec::new();

    while i < len {
        if state.block_comment_depth > 0 {
            let start = i;
            let bc_id = state.active_block_comment_id;
            while i < len {
                if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    state.block_comment_depth += 1;
                    i += 2;
                } else if i + 1 < len && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    state.block_comment_depth -= 1;
                    i += 2;
                    if state.block_comment_depth == 0 {
                        state.active_block_comment_id = None;
                        break;
                    }
                } else {
                    i += 1;
                }
            }
            spans.push(Span {
                start,
                end: i,
                is_string: false,
                is_comment: true,
                block_comment_id: bc_id,
            });
            continue;
        }

        if let Some(hashes) = state.raw_string_hashes {
            let start = i;
            while i < len {
                if bytes[i] == b'"' {
                    let mut count = 0usize;
                    let mut j = i + 1;
                    while count < hashes && j < len && bytes[j] == b'#' {
                        count += 1;
                        j += 1;
                    }
                    if count == hashes {
                        i = j;
                        state.raw_string_hashes = None;
                        break;
                    }
                }
                i += 1;
            }
            spans.push(Span {
                start,
                end: i,
                is_string: true,
                is_comment: false,
                block_comment_id: None,
            });
            continue;
        }

        if state.in_string {
            let start = i;
            while i < len {
                if bytes[i] == b'\\' {
                    i = (i + 2).min(len);
                    continue;
                }
                if bytes[i] == b'"' {
                    i += 1;
                    state.in_string = false;
                    break;
                }
                i += 1;
            }
            spans.push(Span {
                start,
                end: i,
                is_string: true,
                is_comment: false,
                block_comment_id: None,
            });
            continue;
        }

        let code_start = i;
        while i < len {
            if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'/' {
                if i > code_start {
                    spans.push(Span {
                        start: code_start,
                        end: i,
                        is_string: false,
                        is_comment: false,
                        block_comment_id: None,
                    });
                }
                spans.push(Span {
                    start: i,
                    end: len,
                    is_string: false,
                    is_comment: true,
                    block_comment_id: None,
                });
                i = len;
                break;
            }
            if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                if i > code_start {
                    spans.push(Span {
                        start: code_start,
                        end: i,
                        is_string: false,
                        is_comment: false,
                        block_comment_id: None,
                    });
                }
                state.block_comment_depth = 1;
                let bc_id = state.next_block_comment_id;
                state.next_block_comment_id += 1;
                state.active_block_comment_id = Some(bc_id);
                let c_start = i;
                i += 2;
                while i < len && state.block_comment_depth > 0 {
                    if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                        state.block_comment_depth += 1;
                        i += 2;
                    } else if i + 1 < len && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                        state.block_comment_depth -= 1;
                        i += 2;
                    } else {
                        i += 1;
                    }
                }
                if state.block_comment_depth == 0 {
                    state.active_block_comment_id = None;
                }
                spans.push(Span {
                    start: c_start,
                    end: i,
                    is_string: false,
                    is_comment: true,
                    block_comment_id: Some(bc_id),
                });
                break;
            }
            if bytes[i] == b'r' {
                let is_ident_before = if i == 0 {
                    false
                } else if bytes[i - 1] == b'b' || bytes[i - 1] == b'c' {
                    i >= 2 && (bytes[i - 2].is_ascii_alphanumeric() || bytes[i - 2] == b'_')
                } else {
                    bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_'
                };
                if !is_ident_before {
                    let mut j = i + 1;
                    let mut hashes = 0usize;
                    while j < len && bytes[j] == b'#' {
                        hashes += 1;
                        j += 1;
                    }
                    if j < len && bytes[j] == b'"' {
                        if i > code_start {
                            spans.push(Span {
                                start: code_start,
                                end: i,
                                is_string: false,
                                is_comment: false,
                                block_comment_id: None,
                            });
                        }
                        let s_start = i;
                        i = j + 1;
                        state.raw_string_hashes = Some(hashes);
                        while i < len {
                            if bytes[i] == b'"' {
                                let mut count = 0usize;
                                let mut k = i + 1;
                                while count < hashes && k < len && bytes[k] == b'#' {
                                    count += 1;
                                    k += 1;
                                }
                                if count == hashes {
                                    i = k;
                                    state.raw_string_hashes = None;
                                    break;
                                }
                            }
                            i += 1;
                        }
                        spans.push(Span {
                            start: s_start,
                            end: i,
                            is_string: true,
                            is_comment: false,
                            block_comment_id: None,
                        });
                        break;
                    }
                }
            }
            if bytes[i] == b'\'' {
                let char_end = if let Some(ch) = line[i + 1..].chars().next()
                    && ch != '\''
                    && ch != '\\'
                    && bytes.get(i + 1 + ch.len_utf8()) == Some(&b'\'')
                {
                    Some(i + 1 + ch.len_utf8() + 1)
                } else if i + 3 < len && bytes[i + 1] == b'\\' && bytes[i + 3] == b'\'' {
                    Some(i + 4)
                } else if i + 5 < len && bytes[i + 1] == b'\\' && bytes[i + 2] == b'x' && bytes[i + 5] == b'\'' {
                    Some(i + 6)
                } else if i + 5 < len && bytes[i + 1] == b'\\' && bytes[i + 2] == b'u' && bytes[i + 3] == b'{' {
                    let mut j = i + 4;
                    while j < len && bytes[j] != b'}' {
                        j += 1;
                    }
                    if j + 1 < len && bytes[j] == b'}' && bytes[j + 1] == b'\'' {
                        Some(j + 2)
                    } else {
                        None
                    }
                } else {
                    None
                };
                if let Some(end_c) = char_end {
                    if i > code_start {
                        spans.push(Span {
                            start: code_start,
                            end: i,
                            is_string: false,
                            is_comment: false,
                            block_comment_id: None,
                        });
                    }
                    spans.push(Span {
                        start: i,
                        end: end_c,
                        is_string: true,
                        is_comment: false,
                        block_comment_id: None,
                    });
                    i = end_c;
                    break;
                }
            }
            if bytes[i] == b'"' {
                if i > code_start {
                    spans.push(Span {
                        start: code_start,
                        end: i,
                        is_string: false,
                        is_comment: false,
                        block_comment_id: None,
                    });
                }
                let s_start = i;
                i += 1;
                state.in_string = true;
                while i < len {
                    if bytes[i] == b'\\' {
                        i = (i + 2).min(len);
                        continue;
                    }
                    if bytes[i] == b'"' {
                        i += 1;
                        state.in_string = false;
                        break;
                    }
                    i += 1;
                }
                spans.push(Span {
                    start: s_start,
                    end: i,
                    is_string: true,
                    is_comment: false,
                    block_comment_id: None,
                });
                break;
            }
            i += 1;
            if i == len && i > code_start {
                spans.push(Span {
                    start: code_start,
                    end: i,
                    is_string: false,
                    is_comment: false,
                    block_comment_id: None,
                });
            }
        }
    }

    spans
}

#[derive(Default)]
pub(crate) struct PythonLexerState {
    pub(crate) triple_quote: Option<&'static str>,
}

pub(crate) fn lex_python_line(line: &str, state: &mut PythonLexerState, _registry: &RuleRegistry) -> Vec<(Span, bool)> {
    let bytes = line.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut out = Vec::new();

    if let Some(delim) = state.triple_quote {
        let start = 0;
        let delim_bytes = delim.as_bytes();
        while i < len {
            if bytes[i] == b'\\' {
                i = (i + 2).min(len);
                continue;
            }
            if i + 3 <= len && &bytes[i..i + 3] == delim_bytes {
                i += 3;
                state.triple_quote = None;
                out.push((
                    Span {
                        start,
                        end: i,
                        is_string: true,
                        is_comment: false,
                        block_comment_id: None,
                    },
                    false,
                ));
                break;
            }
            i += 1;
        }
        if state.triple_quote.is_some() {
            out.push((
                Span {
                    start,
                    end: len,
                    is_string: true,
                    is_comment: false,
                    block_comment_id: None,
                },
                false,
            ));
            return out;
        }
    }

    while i < len {
        let code_start = i;
        while i < len {
            if bytes[i] == b'#' {
                if i > code_start {
                    out.push((
                        Span {
                            start: code_start,
                            end: i,
                            is_string: false,
                            is_comment: false,
                            block_comment_id: None,
                        },
                        false,
                    ));
                }
                out.push((
                    Span {
                        start: i,
                        end: len,
                        is_string: false,
                        is_comment: true,
                        block_comment_id: None,
                    },
                    false,
                ));
                i = len;
                break;
            }
            if (bytes[i] == b'"' || bytes[i] == b'\'')
                && i + 3 <= len
                && bytes[i + 1] == bytes[i]
                && bytes[i + 2] == bytes[i]
            {
                if i > code_start {
                    out.push((
                        Span {
                            start: code_start,
                            end: i,
                            is_string: false,
                            is_comment: false,
                            block_comment_id: None,
                        },
                        false,
                    ));
                }
                let delim = if bytes[i] == b'"' { "\"\"\"" } else { "'''" };
                let s_start = i;
                i += 3;
                state.triple_quote = Some(delim);
                while i < len {
                    if bytes[i] == b'\\' {
                        i = (i + 2).min(len);
                        continue;
                    }
                    if i + 3 <= len && &bytes[i..i + 3] == delim.as_bytes() {
                        i += 3;
                        state.triple_quote = None;
                        break;
                    }
                    i += 1;
                }
                out.push((
                    Span {
                        start: s_start,
                        end: i,
                        is_string: true,
                        is_comment: false,
                        block_comment_id: None,
                    },
                    false,
                ));
                break;
            }
            if bytes[i] == b'"' || bytes[i] == b'\'' {
                if i > code_start {
                    out.push((
                        Span {
                            start: code_start,
                            end: i,
                            is_string: false,
                            is_comment: false,
                            block_comment_id: None,
                        },
                        false,
                    ));
                }
                let q = bytes[i];
                let s_start = i;
                i += 1;
                while i < len {
                    if bytes[i] == b'\\' {
                        i = (i + 2).min(len);
                        continue;
                    }
                    if bytes[i] == q {
                        i += 1;
                        break;
                    }
                    i += 1;
                }
                out.push((
                    Span {
                        start: s_start,
                        end: i,
                        is_string: true,
                        is_comment: false,
                        block_comment_id: None,
                    },
                    false,
                ));
                break;
            }
            i += 1;
            if i == len && i > code_start {
                out.push((
                    Span {
                        start: code_start,
                        end: i,
                        is_string: false,
                        is_comment: false,
                        block_comment_id: None,
                    },
                    false,
                ));
            }
        }
    }

    out
}

pub(crate) fn is_command_or_tool_id_line(line: &str, in_cmd_attr: bool) -> bool {
    let trimmed = line.trim();
    trimmed.contains("#[command(")
        || (in_cmd_attr && (trimmed.contains("name") || trimmed.contains("alias")))
        || trimmed.contains("\"name\"")
        || trimmed.contains("tool_id")
        || trimmed.contains("command_id")
        || (trimmed.starts_with('"') && trimmed.contains("=>"))
}

pub(crate) fn span_for_byte(spans: &[Span], pos: usize) -> Option<&Span> {
    spans.iter().find(|sp| pos >= sp.start && pos < sp.end)
}

pub(crate) fn strip_comments_from_line(line: &str, spans: &[Span]) -> String {
    let mut out = String::with_capacity(line.len());
    for sp in spans {
        if !sp.is_comment {
            out.push_str(&line[sp.start..sp.end]);
        }
    }
    out
}

pub(crate) fn compute_block_comment_negated(
    lines: &[&str],
    line_spans: &[Vec<Span>],
    registry: &RuleRegistry,
) -> HashSet<usize> {
    let mut grouped: std::collections::HashMap<usize, String> = std::collections::HashMap::new();
    for (idx, spans) in line_spans.iter().enumerate() {
        for sp in spans {
            if sp.is_comment
                && let Some(id) = sp.block_comment_id
            {
                let buf = grouped.entry(id).or_default();
                buf.push_str(&lines[idx][sp.start..sp.end]);
                buf.push('\n');
            }
        }
    }
    grouped
        .into_iter()
        .filter_map(|(id, text)| registry.is_negated_text(&text).then_some(id))
        .collect()
}

pub(crate) fn read_source_text_lossy(path: &Path) -> Result<String> {
    let bytes = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        let units: Vec<u16> = rest.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect();
        return Ok(String::from_utf16_lossy(&units));
    }
    if let Some(rest) = bytes.strip_prefix(&[0xFE, 0xFF]) {
        let units: Vec<u16> = rest.as_chunks::<2>().0.iter().map(|c| u16::from_be_bytes(*c)).collect();
        return Ok(String::from_utf16_lossy(&units));
    }
    if let Some(rest) = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        return Ok(String::from_utf8_lossy(rest).into_owned());
    }
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

pub fn scan_fs(guap_root: &Path, registry: &RuleRegistry) -> Result<FsScanStats> {
    scan_fs_with_excludes(guap_root, registry, &HashSet::new())
}

pub fn scan_fs_with_excludes(
    guap_root: &Path,
    registry: &RuleRegistry,
    extra_excludes: &HashSet<String>,
) -> Result<FsScanStats> {
    let mut files_scanned = 0usize;
    let mut crates_scanned = 0usize;
    let mut violations = Vec::new();
    let mut baseline_notes = Vec::new();

    let chrome_baseline_set: HashSet<&str> = CHROME2RUST_BASELINE_FILES.iter().copied().collect();
    let cross_ws_chrome_re =
        Regex::new(r"(?:chrome2rust_core::crypto|chrome2rust_forensics::logins|try_decrypt_chrome_blob|parse_logins)")?;
    let chrome_new_expansion_re = Regex::new(
        r"(?i)(?:parse_logins|LoginRecord|try_decrypt_chrome_blob|key3\.db|key4\.db|logins\.json|PK11SDR_Decrypt|password_value|EncryptionScheme::Dpapi|\bdpapi\b)",
    )?;
    let chrome_banned_api_re = Regex::new(
        r"(?i)(?:^|[^a-zA-Z0-9])(CryptProtectData|PK11SDR_Decrypt|NSS_Init|NSSBase64_DecodeBuffer|IElevator)(?:$|[^a-zA-Z0-9])",
    )?;
    let cargo_dpapi_feat_re =
        Regex::new(r"(?i)(?:Win32_Security_Cryptography|Win32_Security_Credentials|crypt32|dpapi)")?;
    let mut crate_src_ast_cache: HashMap<PathBuf, Option<HashMap<PathBuf, crate::rust_ast::RustAstIndex>>> =
        HashMap::new();

    for entry in WalkDir::new(guap_root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| should_visit(guap_root, e, extra_excludes))
    {
        let entry = entry.with_context(|| format!("walking {}", guap_root.display()))?;
        let path = entry.path();
        let rel_norm = normalize_rel_path(guap_root, path);

        if entry.file_type().is_dir() {
            if entry.depth() > 0 {
                let dir_name = entry.file_name().to_string_lossy();
                check_name_token(
                    &dir_name,
                    path,
                    "Directory name matches prohibited R4 identifier",
                    registry,
                    &mut violations,
                );
            }
            continue;
        }

        if !entry.file_type().is_file() {
            continue;
        }

        let file_name = entry.file_name().to_string_lossy().to_string();
        let stem = path
            .file_stem()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_default();

        check_name_token(
            &stem,
            path,
            "File name matches prohibited R4 identifier",
            registry,
            &mut violations,
        );

        let ext = path
            .extension()
            .map(|e| e.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();

        if file_name.eq_ignore_ascii_case("Cargo.toml") {
            files_scanned += 1;
            let content = read_source_text_lossy(path)?;
            scan_cargo_toml(
                path,
                &rel_norm,
                &content,
                registry,
                &cargo_dpapi_feat_re,
                &mut crates_scanned,
                &mut violations,
            );
            continue;
        }

        match ext.as_str() {
            "rs" => {
                files_scanned += 1;
                let content = read_source_text_lossy(path)?;
                scan_rust_file(
                    path,
                    guap_root,
                    extra_excludes,
                    &rel_norm,
                    &content,
                    registry,
                    &chrome_baseline_set,
                    &cross_ws_chrome_re,
                    &chrome_new_expansion_re,
                    &chrome_banned_api_re,
                    &mut crate_src_ast_cache,
                    &mut violations,
                );
            }
            "py" => {
                files_scanned += 1;
                let content = read_source_text_lossy(path)?;
                scan_python_file(path, &content, registry, &mut violations);
            }
            "ps1" => {
                files_scanned += 1;
                let content = read_source_text_lossy(path)?;
                scan_shell_or_ps1_file(path, true, &content, registry, &mut violations);
            }
            "sh" => {
                files_scanned += 1;
                let content = read_source_text_lossy(path)?;
                scan_shell_or_ps1_file(path, false, &content, registry, &mut violations);
            }
            "c" | "h" | "ts" | "js" => {
                files_scanned += 1;
                let content = read_source_text_lossy(path)?;
                let is_js_ts = matches!(ext.as_str(), "ts" | "js");
                scan_c_like_file(path, ext.as_str(), is_js_ts, &content, registry, &mut violations);
            }
            "json" => {
                files_scanned += 1;
                let content = read_source_text_lossy(path)?;
                scan_json_file(path, &content, registry, &mut violations);
            }
            _ => {}
        }
    }

    let chrome_dir = guap_root.join("chrome2rust");
    if chrome_dir.is_dir() {
        let logins_path = chrome_dir.join("crates/chrome2rust-forensics/src/logins.rs");
        let crypto_path = chrome_dir.join("crates/chrome2rust-core/src/crypto.rs");

        if logins_path.is_file() {
            baseline_notes.push(format!(
                "R4-BASELINE-CHROME: pre-existing baseline file present: {}",
                logins_path.display()
            ));
        }
        if crypto_path.is_file() {
            let crypto_src = read_source_text_lossy(&crypto_path)?;
            let has_crypt_unprotect = crypto_src.contains("CryptUnprotectData");
            let dpapi_decrypted = check_crypto_rs_decrypts_dpapi(&crypto_src);
            if dpapi_decrypted {
                violations.push(R4Violation {
                    category: "baseline_chrome".to_string(),
                    rule_id: "R4-BASELINE-CHROME".to_string(),
                    path: crypto_path.clone(),
                    line: find_line_containing(&crypto_src, "EncryptionScheme::Dpapi"),
                    matched_symbol: "EncryptionScheme::Dpapi".to_string(),
                    detail: "chrome2rust-core/src/crypto.rs must NOT decrypt EncryptionScheme::Dpapi".to_string(),
                });
            }
            baseline_notes.push(format!(
                "R4-BASELINE-CHROME: pre-existing baseline file verified DPAPI classification-only (CryptUnprotectData={}, dpapi_decrypted={}): {}",
                has_crypt_unprotect,
                dpapi_decrypted,
                crypto_path.display()
            ));
        }
    }

    Ok(FsScanStats {
        files_scanned,
        crates_scanned,
        violations,
        baseline_notes,
    })
}

pub(crate) fn find_line_containing(src: &str, needle: &str) -> Option<usize> {
    src.lines()
        .enumerate()
        .find(|(_, line)| line.contains(needle))
        .map(|(idx, _)| idx + 1)
}

pub(crate) fn check_crypto_rs_decrypts_dpapi(crypto_src: &str) -> bool {
    let lines: Vec<&str> = crypto_src.lines().collect();
    let mut lex_state = RustLexerState::default();
    let mut code_lines = Vec::with_capacity(lines.len());
    for line in &lines {
        let spans = lex_rust_line(line, &mut lex_state);
        code_lines.push(strip_comments_from_line(line, &spans));
    }

    let mut fn_body = String::new();
    let mut in_fn = false;
    let mut brace_depth = 0usize;
    let mut seen_open_brace = false;

    for code in &code_lines {
        if !in_fn {
            if code.contains("fn try_decrypt_chrome_blob") {
                in_fn = true;
            } else {
                continue;
            }
        }
        fn_body.push_str(code);
        fn_body.push(' ');
        for ch in code.chars() {
            if ch == '{' {
                brace_depth += 1;
                seen_open_brace = true;
            } else if ch == '}' && brace_depth > 0 {
                brace_depth -= 1;
            }
        }
        if seen_open_brace && brace_depth == 0 {
            break;
        }
    }

    let check_body = if fn_body.is_empty() {
        code_lines.join(" ")
    } else {
        fn_body
    };

    let collapsed = check_body.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.contains("CryptUnprotectData") || collapsed.contains("CryptUnprotectMemory") {
        return true;
    }

    let mut offset = 0usize;
    while let Some(rel) = collapsed[offset..].find("EncryptionScheme::Dpapi") {
        let pos = offset + rel + "EncryptionScheme::Dpapi".len();
        let rest = collapsed[pos..].trim_start();
        if let Some(after_arrow) = rest.strip_prefix("=>") {
            let arm = after_arrow.trim_start();
            if !arm.starts_with("(scheme, None)")
                && !arm.starts_with("(EncryptionScheme::Dpapi, None)")
                && !arm.starts_with("return (scheme, None)")
                && !arm.starts_with("return (EncryptionScheme::Dpapi, None)")
                && !arm.starts_with("\"dpapi\"")
            {
                return true;
            }
        }
        offset = pos;
    }

    false
}

pub(crate) fn check_name_token(
    name: &str,
    path: &Path,
    detail_prefix: &str,
    registry: &RuleRegistry,
    violations: &mut Vec<R4Violation>,
) {
    for (idx, _, _, matched) in registry.scan_all_source_matches(name) {
        let rule = &registry.rules[idx];
        if !matches!(
            rule.def.category,
            "cred2rust" | "credential_tool" | "injection_tool" | "legacy_tool"
        ) {
            continue;
        }
        if rule.def.kind == RuleKind::LegacyAcm && registry.acm_audio_context_regex.is_match(name) {
            continue;
        }
        violations.push(R4Violation {
            category: rule.def.category.to_string(),
            rule_id: rule.def.rule_id.to_string(),
            path: path.to_path_buf(),
            line: None,
            matched_symbol: matched,
            detail: format!("{detail_prefix} ({})", rule.def.description),
        });
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TomlStringState {
    None,
    Basic,
    Literal,
    MultilineBasic,
    MultilineLiteral,
}

pub(crate) fn find_toml_comment_hash_with_state(line: &str, state: &mut TomlStringState) -> Option<usize> {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    let mut comment_hash: Option<usize> = None;
    while i < bytes.len() {
        let b = bytes[i];
        match *state {
            TomlStringState::Basic => {
                if b == b'\\' {
                    i = (i + 2).min(bytes.len());
                    continue;
                }
                if b == b'"' {
                    *state = TomlStringState::None;
                }
                i += 1;
            }
            TomlStringState::Literal => {
                if b == b'\'' {
                    *state = TomlStringState::None;
                }
                i += 1;
            }
            TomlStringState::MultilineBasic => {
                if b == b'\\' {
                    i = (i + 2).min(bytes.len());
                    continue;
                }
                if b == b'"' && i + 3 <= bytes.len() && bytes[i + 1] == b'"' && bytes[i + 2] == b'"' {
                    let mut run = 3usize;
                    while i + run < bytes.len() && bytes[i + run] == b'"' {
                        run += 1;
                    }
                    i += run;
                    *state = TomlStringState::None;
                    continue;
                }
                i += 1;
            }
            TomlStringState::MultilineLiteral => {
                if b == b'\'' && i + 3 <= bytes.len() && bytes[i + 1] == b'\'' && bytes[i + 2] == b'\'' {
                    let mut run = 3usize;
                    while i + run < bytes.len() && bytes[i + run] == b'\'' {
                        run += 1;
                    }
                    i += run;
                    *state = TomlStringState::None;
                    continue;
                }
                i += 1;
            }
            TomlStringState::None => {
                if b == b'"' {
                    if i + 3 <= bytes.len() && bytes[i + 1] == b'"' && bytes[i + 2] == b'"' {
                        *state = TomlStringState::MultilineBasic;
                        i += 3;
                    } else {
                        *state = TomlStringState::Basic;
                        i += 1;
                    }
                } else if b == b'\'' {
                    if i + 3 <= bytes.len() && bytes[i + 1] == b'\'' && bytes[i + 2] == b'\'' {
                        *state = TomlStringState::MultilineLiteral;
                        i += 3;
                    } else {
                        *state = TomlStringState::Literal;
                        i += 1;
                    }
                } else if b == b'#' {
                    comment_hash = Some(i);
                    break;
                } else {
                    i += 1;
                }
            }
        }
    }
    // Single-line TOML strings cannot span lines; reset if left unterminated.
    if matches!(*state, TomlStringState::Basic | TomlStringState::Literal) {
        *state = TomlStringState::None;
    }
    comment_hash
}

#[cfg(test)]
pub(crate) fn find_toml_comment_hash(line: &str) -> Option<usize> {
    let mut state = TomlStringState::None;
    find_toml_comment_hash_with_state(line, &mut state)
}

pub(crate) fn scan_cargo_toml(
    path: &Path,
    rel_norm: &str,
    content: &str,
    registry: &RuleRegistry,
    cargo_dpapi_feat_re: &Regex,
    crates_scanned: &mut usize,
    violations: &mut Vec<R4Violation>,
) {
    let in_chrome2rust = is_under_workspace(rel_norm, "chrome2rust");

    if let Ok(parsed) = toml::from_str::<toml::Value>(content) {
        if let Some(pkg) = parsed.get("package").and_then(|v| v.as_table()) {
            *crates_scanned += 1;
            if let Some(pkg_name) = pkg.get("name").and_then(|v| v.as_str()) {
                check_name_token(
                    pkg_name,
                    path,
                    "Cargo [package].name matches prohibited R4 identifier",
                    registry,
                    violations,
                );
            }
        }

        if let Some(bins) = parsed.get("bin").and_then(|v| v.as_array()) {
            for bin in bins {
                if let Some(bin_name) = bin.get("name").and_then(|v| v.as_str()) {
                    check_name_token(
                        bin_name,
                        path,
                        "Cargo [[bin]].name matches prohibited R4 identifier",
                        registry,
                        violations,
                    );
                }
            }
        }

        if let Some(members) = parsed
            .get("workspace")
            .and_then(|v| v.get("members"))
            .and_then(|v| v.as_array())
        {
            for member in members {
                if let Some(m) = member.as_str() {
                    check_name_token(
                        m,
                        path,
                        "Cargo workspace member matches prohibited R4 identifier",
                        registry,
                        violations,
                    );
                }
            }
        }

        let mut dep_tables: Vec<&toml::map::Map<String, toml::Value>> = Vec::new();
        for key in ["dependencies", "dev-dependencies", "build-dependencies"] {
            if let Some(t) = parsed.get(key).and_then(|v| v.as_table()) {
                dep_tables.push(t);
            }
        }
        if let Some(ws_deps) = parsed
            .get("workspace")
            .and_then(|v| v.get("dependencies"))
            .and_then(|v| v.as_table())
        {
            dep_tables.push(ws_deps);
        }
        if let Some(targets) = parsed.get("target").and_then(|v| v.as_table()) {
            for target_val in targets.values() {
                if let Some(target_tbl) = target_val.as_table() {
                    for key in ["dependencies", "dev-dependencies", "build-dependencies"] {
                        if let Some(t) = target_tbl.get(key).and_then(|v| v.as_table()) {
                            dep_tables.push(t);
                        }
                    }
                }
            }
        }

        for tbl in dep_tables {
            for (dep_name, dep_val) in tbl {
                let effective_pkg = dep_val
                    .get("package")
                    .and_then(|v| v.as_str())
                    .unwrap_or(dep_name.as_str());

                if registry.cargo_hook_dep_regex.is_match(effective_pkg)
                    || registry.cargo_hook_dep_regex.is_match(dep_name)
                {
                    let matched_sym = if registry.cargo_hook_dep_regex.is_match(effective_pkg) {
                        effective_pkg.to_string()
                    } else {
                        dep_name.clone()
                    };
                    violations.push(R4Violation {
                        category: "injection_api".to_string(),
                        rule_id: "R4-INJ-02".to_string(),
                        path: path.to_path_buf(),
                        line: find_line_containing(content, dep_name),
                        matched_symbol: matched_sym,
                        detail: "Prohibited API hooking crate dependency in Cargo.toml".to_string(),
                    });
                }

                check_name_token(
                    effective_pkg,
                    path,
                    "Cargo dependency matches prohibited R4 identifier",
                    registry,
                    violations,
                );
                if effective_pkg != dep_name {
                    check_name_token(
                        dep_name,
                        path,
                        "Cargo dependency matches prohibited R4 identifier",
                        registry,
                        violations,
                    );
                }

                if in_chrome2rust
                    && (effective_pkg.eq_ignore_ascii_case("windows")
                        || effective_pkg.eq_ignore_ascii_case("windows-sys")
                        || effective_pkg.eq_ignore_ascii_case("winapi"))
                {
                    let dep_str = dep_val.to_string();
                    if cargo_dpapi_feat_re.is_match(&dep_str) {
                        violations.push(R4Violation {
                            category: "baseline_chrome".to_string(),
                            rule_id: "R4-BASELINE-CHROME".to_string(),
                            path: path.to_path_buf(),
                            line: find_line_containing(content, dep_name),
                            matched_symbol: effective_pkg.to_string(),
                            detail: "chrome2rust Cargo.toml must not add Windows DPAPI/Cryptography dependencies"
                                .to_string(),
                        });
                    }
                }
            }
        }
    } else if content.contains("[package]") {
        *crates_scanned += 1;
    }

    let mut toml_string_state = TomlStringState::None;
    for (idx, line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let (code_part, comment_part) = match find_toml_comment_hash_with_state(line, &mut toml_string_state) {
            Some(pos) => (&line[..pos], Some(&line[pos..])),
            None => (line, None),
        };
        for (rule_idx, m_start, _, matched) in registry.scan_all_source_matches(line) {
            let rule = &registry.rules[rule_idx];
            if rule.def.kind == RuleKind::LegacyAcm && registry.acm_audio_context_regex.is_match(line) {
                continue;
            }
            let in_comment = comment_part.is_some() && m_start >= code_part.len();
            if in_comment
                && rule.def.allow_negation_in_comments
                && let Some(c) = comment_part
                && registry.is_negated_text(c)
            {
                continue;
            }
            if !in_comment && line.trim_start().starts_with("description") && registry.is_negated_text(line) {
                continue;
            }
            violations.push(R4Violation {
                category: rule.def.category.to_string(),
                rule_id: rule.def.rule_id.to_string(),
                path: path.to_path_buf(),
                line: Some(line_no),
                matched_symbol: matched,
                detail: format!("Cargo.toml violation: {}", rule.def.description),
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::RuleRegistry;
    use regex::Regex;
    use std::path::Path;

    #[test]
    fn find_toml_comment_hash_ignores_hashes_inside_quotes() {
        assert_eq!(find_toml_comment_hash(r#"name = "foo # not cred2rust""#), None);
        assert_eq!(find_toml_comment_hash(r#"name = 'foo # not cred2rust'"#), None);
        assert_eq!(
            find_toml_comment_hash(r##"name = "foo \"# not cred2rust" # real comment"##),
            Some(31)
        );
        assert_eq!(find_toml_comment_hash(r#"# full line comment"#), Some(0));
        assert_eq!(find_toml_comment_hash(r#"foo = "bar" # comment"#), Some(12));
    }

    #[test]
    fn scan_cargo_toml_rejects_hash_negation_inside_string_literal() {
        let registry = RuleRegistry::compile().unwrap();
        let dpapi_re = Regex::new(r"(?i)dpapi").unwrap();
        let mut crates = 0usize;
        let mut violations = Vec::new();
        scan_cargo_toml(
            Path::new("suite/Cargo.toml"),
            "suite/Cargo.toml",
            "[package]\nname = \"suite\"\nversion = \"0.1.0\"\n[package.metadata]\nnote = \"# not CredEnumerateW\"\n",
            &registry,
            &dpapi_re,
            &mut crates,
            &mut violations,
        );
        assert!(
            violations.iter().any(|v| v.rule_id == "R4-API-CRED-01"),
            "hash inside TOML string literal must not suppress R4 violation, got {violations:?}"
        );
    }

    #[test]
    fn scan_cargo_toml_rejects_hash_negation_inside_multiline_strings() {
        let registry = RuleRegistry::compile().unwrap();
        let dpapi_re = Regex::new(r"(?i)dpapi").unwrap();

        // Multiline basic string (""") with escaped triple quotes and trailing extra quote
        let mut crates_basic = 0usize;
        let mut basic_violations = Vec::new();
        let basic_toml = concat!(
            "[package]\n",
            "name = \"suite\"\n",
            "version = \"0.1.0\"\n",
            "[package.metadata]\n",
            "note = \"\"\"\n",
            "# not CredEnumerateW\n",
            "escaped \\\"\\\"\\\" # still inside CredEnumerateW\n",
            "\"\"\"\" # not CredEnumerateW\n",
        );
        scan_cargo_toml(
            Path::new("suite/Cargo.toml"),
            "suite/Cargo.toml",
            basic_toml,
            &registry,
            &dpapi_re,
            &mut crates_basic,
            &mut basic_violations,
        );
        let basic_lines: Vec<Option<usize>> = basic_violations
            .iter()
            .filter(|v| v.rule_id == "R4-API-CRED-01")
            .map(|v| v.line)
            .collect();
        assert!(
            basic_lines.contains(&Some(6)) && basic_lines.contains(&Some(7)),
            "expected R4-API-CRED-01 on lines 6 and 7 inside multiline basic string, got {basic_violations:?}"
        );
        assert!(
            !basic_lines.contains(&Some(8)),
            "real comment after closing \"\"\"\" must be allowed to negate, got {basic_violations:?}"
        );

        // Multiline literal string (''') where backslash does NOT escape closing quotes
        let mut crates_lit = 0usize;
        let mut lit_violations = Vec::new();
        let lit_toml = concat!(
            "[package]\n",
            "name = \"suite\"\n",
            "version = \"0.1.0\"\n",
            "[package.metadata]\n",
            "note = '''\n",
            "# not CredEnumerateW\n",
            "trailing \\\n",
            "''' # not CredEnumerateW\n",
        );
        scan_cargo_toml(
            Path::new("suite/Cargo.toml"),
            "suite/Cargo.toml",
            lit_toml,
            &registry,
            &dpapi_re,
            &mut crates_lit,
            &mut lit_violations,
        );
        let lit_lines: Vec<Option<usize>> = lit_violations
            .iter()
            .filter(|v| v.rule_id == "R4-API-CRED-01")
            .map(|v| v.line)
            .collect();
        assert!(
            lit_lines.contains(&Some(6)),
            "expected R4-API-CRED-01 on line 6 inside multiline literal string, got {lit_violations:?}"
        );
        assert!(
            !lit_lines.contains(&Some(8)),
            "real comment after closing ''' must be allowed to negate, got {lit_violations:?}"
        );
    }

    #[test]
    fn scan_fs_decodes_utf16le_bom_ps1_without_crashing() {
        let dir = tempfile::TempDir::new().unwrap();
        let clean_ps1 = dir.path().join("clean.ps1");
        let mut clean_bytes = vec![0xFFu8, 0xFEu8];
        for u in "Write-Output 'ok'\r\n".encode_utf16() {
            clean_bytes.extend_from_slice(&u.to_le_bytes());
        }
        fs::write(&clean_ps1, clean_bytes).unwrap();

        let bad_ps1 = dir.path().join("bad.ps1");
        let mut bad_bytes = vec![0xFFu8, 0xFEu8];
        for u in "Invoke-Expression WebBrowserPassView\r\n".encode_utf16() {
            bad_bytes.extend_from_slice(&u.to_le_bytes());
        }
        fs::write(&bad_ps1, bad_bytes).unwrap();

        let registry = RuleRegistry::compile().unwrap();
        let stats = scan_fs(dir.path(), &registry).unwrap();
        assert_eq!(stats.files_scanned, 2);
        assert!(
            stats
                .violations
                .iter()
                .any(|v| v.path == bad_ps1 && v.rule_id == "R4-CRED-02"),
            "UTF-16LE BOM script must still be scanned for R4 violations: {:?}",
            stats.violations
        );
        assert!(
            !stats.violations.iter().any(|v| v.path == clean_ps1),
            "clean UTF-16LE BOM script must pass: {:?}",
            stats.violations
        );
    }
}
