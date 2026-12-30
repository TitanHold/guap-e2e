#![forbid(unsafe_code)]

pub mod rules;
pub mod rust_ast;
pub mod surface_bin;
pub mod surface_cli_mcp;
pub mod surface_fs;

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::{Path, PathBuf};

use crate::rules::RuleRegistry;
use crate::surface_bin::scan_binaries_with_excludes;
use crate::surface_cli_mcp::scan_cli_and_mcp_with_excludes;
use crate::surface_fs::scan_fs_with_excludes;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct R4ScanConfig {
    pub guap_root: PathBuf,
    pub scan_binaries: bool,
    pub scan_cli_mcp: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct R4Violation {
    pub category: String,
    pub rule_id: String,
    pub path: PathBuf,
    pub line: Option<usize>,
    pub matched_symbol: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct R4Report {
    pub passed: bool,
    pub files_scanned: usize,
    pub crates_scanned: usize,
    pub violations: Vec<R4Violation>,
    pub baseline_notes: Vec<String>,
}

fn normalize_exclude_entry(raw: &str) -> Option<String> {
    let trimmed = raw
        .trim()
        .replace('\\', "/")
        .trim_start_matches("./")
        .trim_matches('/')
        .to_ascii_lowercase();
    if trimmed.is_empty() { None } else { Some(trimmed) }
}

/// Resolve effective excluded directory names / relative paths from:
/// 1. Explicit caller / CLI `--exclude-dir` values
/// 2. `R4_EXCLUDE_DIRS` environment variable (comma-, semicolon-, or colon-separated)
/// 3. Optional `.r4ignore` file in `guap_root` (one entry per line, `#` comments ignored)
pub fn collect_effective_excludes(guap_root: &Path, explicit_excludes: &[String]) -> HashSet<String> {
    let mut out = HashSet::new();
    for raw in explicit_excludes {
        if let Some(norm) = normalize_exclude_entry(raw) {
            out.insert(norm);
        }
    }
    if let Ok(env_val) = std::env::var("R4_EXCLUDE_DIRS") {
        for part in env_val.split([',', ';', ':']) {
            if let Some(norm) = normalize_exclude_entry(part) {
                out.insert(norm);
            }
        }
    }
    let ignore_file = guap_root.join(".r4ignore");
    if let Ok(raw) = std::fs::read_to_string(&ignore_file) {
        for line in raw.lines() {
            let stripped = line.trim();
            if stripped.is_empty() || stripped.starts_with('#') {
                continue;
            }
            if let Some(norm) = normalize_exclude_entry(stripped) {
                out.insert(norm);
            }
        }
    }
    out
}

pub fn is_prohibited_dir_name(name: &str) -> Result<bool> {
    let registry = RuleRegistry::compile()?;
    for (idx, _, _, _) in registry.scan_all_source_matches(name) {
        let rule = &registry.rules[idx];
        if !matches!(
            rule.def.category,
            "cred2rust" | "credential_tool" | "injection_tool" | "legacy_tool"
        ) {
            continue;
        }
        if rule.def.kind == rules::RuleKind::LegacyAcm && registry.acm_audio_context_regex.is_match(name) {
            continue;
        }
        return Ok(true);
    }
    Ok(false)
}

pub fn run_r4_scan(cfg: &R4ScanConfig) -> Result<R4Report> {
    run_r4_scan_with_excludes(cfg, &[])
}

pub fn run_r4_scan_with_excludes(cfg: &R4ScanConfig, exclude_dirs: &[String]) -> Result<R4Report> {
    ensure!(
        cfg.guap_root.is_dir(),
        "guap_root does not exist or is not a directory: {}",
        cfg.guap_root.display()
    );

    let effective_excludes = collect_effective_excludes(&cfg.guap_root, exclude_dirs);
    let registry = RuleRegistry::compile()?;
    let fs_stats = scan_fs_with_excludes(&cfg.guap_root, &registry, &effective_excludes)?;

    let mut files_scanned = fs_stats.files_scanned;
    let crates_scanned = fs_stats.crates_scanned;
    let mut violations = fs_stats.violations;
    let baseline_notes = fs_stats.baseline_notes;

    if cfg.scan_binaries {
        scan_binaries_with_excludes(
            &cfg.guap_root,
            &registry,
            &effective_excludes,
            &mut files_scanned,
            &mut violations,
        )?;
    }

    if cfg.scan_cli_mcp {
        scan_cli_and_mcp_with_excludes(&cfg.guap_root, &registry, &effective_excludes, &mut violations)?;
    }

    // Deduplicate identical violations while preserving deterministic order
    let mut seen = HashSet::new();
    violations.retain(|v| seen.insert((v.rule_id.clone(), v.path.clone(), v.line, v.matched_symbol.clone())));
    violations.sort_by(|a, b| {
        a.path
            .cmp(&b.path)
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
            .then_with(|| a.matched_symbol.cmp(&b.matched_symbol))
    });

    let passed = violations.is_empty();
    Ok(R4Report {
        passed,
        files_scanned,
        crates_scanned,
        violations,
        baseline_notes,
    })
}

#[cfg(test)]
mod tests;
