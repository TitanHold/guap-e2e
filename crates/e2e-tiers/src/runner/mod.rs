mod domain_boundaries;
mod ecosystem_and_tier4;
mod mutating_and_pairwise;
mod staging_and_args;

use self::domain_boundaries::*;
use self::ecosystem_and_tier4::*;
use self::mutating_and_pairwise::*;
use self::staging_and_args::*;

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::time::Instant;

use anyhow::{Context, bail, ensure};
use e2e_fixtures::MaterializedFixtures;
use guap_mcp::{
    ActionCommand, ActionRiskLevel, McpServerRegistry, McpToolError, PolicyMode, RollbackSnapshot,
    validate_against_schema,
};
use serde_json::{Value, json};
use tempfile::TempDir;

use crate::catalog::{
    catalog_checks, feature_groups, find_feature_group, is_legacy_no_annotations_tool,
    validate_catalog_invariants,
};
use crate::export_verify::{
    build_sample_custody_manifest, is_formula_dangerous, neutralize_spreadsheet_cell,
    parse_rfc4180_csv, verify_csv_formula_neutralization,
    verify_csv_formula_neutralization_min_rows, verify_custody_manifest,
};
use crate::mcp_client::{
    INVALID_PARAMS_CODE, METHOD_NOT_FOUND_CODE, McpSession, PARSE_ERROR_CODE, POLICY_DENIED_CODE,
    assert_guap_rollback_capability, assert_jsonrpc_error_code, assert_policy_denied,
    assert_tool_call_ok,
};
use crate::model::{
    CatalogCheckDef, CheckKind, CheckResult, CliExportStyle, CliInputStyle, CliLiveStyle,
    FeatureGroupDef, ItemSpec, McpArgsKind, MutatingActionSpec, MutatingArgsKind, TargetWorkspace,
    Tier, TierReport, TierRunConfig,
};
use crate::workspace::{CLI_TIMEOUT, WorkspaceSession, run_command_with_timeout, truncate_preview};

pub fn run_tiers(cfg: &TierRunConfig) -> anyhow::Result<TierReport> {
    let active_tiers: BTreeSet<Tier> = if cfg.tiers.is_empty() {
        Tier::all().into_iter().collect()
    } else {
        cfg.tiers.iter().copied().collect()
    };

    let mut session = WorkspaceSession::new(cfg.guap_root.clone(), cfg.skip_cargo_build);
    let mut results = Vec::new();

    for chk in catalog_checks() {
        if !active_tiers.contains(&chk.tier) {
            continue;
        }
        if !matches_target(chk, cfg.target) {
            continue;
        }

        let start = Instant::now();
        let outcome = execute_check(chk, cfg, &mut session);
        let duration_ms = start.elapsed().as_millis() as u64;

        match outcome {
            Ok(CheckOutcome::Pass(msg)) => results.push(CheckResult {
                id: chk.id.to_string(),
                tier: chk.tier,
                workspace: chk.primary_workspace.dir_name().to_string(),
                feature_group: chk.feature_group_name.to_string(),
                passed: true,
                skipped: false,
                message: msg,
                duration_ms,
            }),
            Ok(CheckOutcome::Skip(msg)) => results.push(CheckResult {
                id: chk.id.to_string(),
                tier: chk.tier,
                workspace: chk.primary_workspace.dir_name().to_string(),
                feature_group: chk.feature_group_name.to_string(),
                passed: false,
                skipped: true,
                message: msg,
                duration_ms,
            }),
            Err(err) => results.push(CheckResult {
                id: chk.id.to_string(),
                tier: chk.tier,
                workspace: chk.primary_workspace.dir_name().to_string(),
                feature_group: chk.feature_group_name.to_string(),
                passed: false,
                skipped: false,
                message: format!("{err:#}"),
                duration_ms,
            }),
        }
    }

    Ok(TierReport::from_results(results))
}

pub(crate) enum CheckOutcome {
    Pass(String),
    Skip(String),
}

pub(crate) fn matches_target(chk: &CatalogCheckDef, target: TargetWorkspace) -> bool {
    if target == TargetWorkspace::All {
        return true;
    }
    chk.primary_workspace == target
}

pub(crate) fn check_required_workspaces(
    chk: &CatalogCheckDef,
    session: &WorkspaceSession,
) -> Option<CheckOutcome> {
    for &ws in chk.required_workspaces {
        if !session.is_workspace_present(ws) {
            return Some(CheckOutcome::Skip(format!(
                "workspace '{}' not present under {}",
                ws.dir_name(),
                session.guap_root.display()
            )));
        }
    }
    None
}

pub(crate) fn require_domain_binary(
    ws: TargetWorkspace,
    session: &mut WorkspaceSession,
) -> anyhow::Result<Result<std::path::PathBuf, CheckOutcome>> {
    if !session.is_workspace_present(ws) {
        return Ok(Err(CheckOutcome::Skip(format!(
            "workspace '{}' not present under {}",
            ws.dir_name(),
            session.guap_root.display()
        ))));
    }
    match session.resolve_binary(ws)? {
        Some(path) => Ok(Ok(path)),
        None => Ok(Err(CheckOutcome::Skip(format!(
            "binary for '{}' not built and skip_cargo_build=true",
            ws.dir_name()
        )))),
    }
}

pub(crate) fn execute_check(
    chk: &CatalogCheckDef,
    cfg: &TierRunConfig,
    session: &mut WorkspaceSession,
) -> anyhow::Result<CheckOutcome> {
    if let Some(skip) = check_required_workspaces(chk, session) {
        return Ok(skip);
    }

    match chk.kind {
        CheckKind::GuapKitCargoBaseline => run_guap_kit_cargo_baseline(chk, cfg, session),
        CheckKind::GuapKitCargoTest => run_guap_kit_cargo_test(chk, cfg, session),
        CheckKind::GuapKitContractScan => run_guap_kit_contract_scan(chk, cfg, session),
        CheckKind::GuapKitFunctionalA => run_guap_kit_functional_a(chk, cfg, session),
        CheckKind::GuapKitFunctionalB => run_guap_kit_functional_b(chk, cfg, session),
        CheckKind::GuapKitBoundary(tag) => run_guap_kit_boundary(chk, tag, cfg, session),

        CheckKind::E2eFixtureIntegrity => {
            let report = e2e_fixtures::verify_fixture_integrity(&cfg.fixtures)?;
            ensure!(report.all_verified(), "fixture integrity check failed");
            Ok(CheckOutcome::Pass(format!(
                "verified {}/{} fixtures + R4 zero-credential scan",
                report.verified_files, report.total_files
            )))
        }
        CheckKind::E2eCatalogCompleteness => {
            validate_catalog_invariants()?;
            Ok(CheckOutcome::Pass(
                "396 checks, 34 feature groups, 236/236 unique items verified".to_string(),
            ))
        }
        CheckKind::E2eExportVerifierSelfCheck => run_e2e_export_verifier_self_check(cfg),
        CheckKind::E2eMcpProtocolSelfCheck => run_e2e_mcp_protocol_self_check(),
        CheckKind::E2eHarnessWorkspaceCheck => run_e2e_harness_workspace_check(cfg),
        CheckKind::E2eNegativeSelfCheck(tag) => run_e2e_negative_self_check(tag, cfg),

        CheckKind::EcosystemManifestCheck => run_ecosystem_manifest_check(chk, cfg, session),
        CheckKind::EcosystemHelpCheck => run_ecosystem_help_check(chk, session),
        CheckKind::EcosystemMcpToolsCheck => run_ecosystem_mcp_tools_check(chk, session),
        CheckKind::EcosystemMcpReadOnlyCheck => run_ecosystem_mcp_readonly_check(chk, cfg, session),
        CheckKind::EcosystemOfflineFunctionalCheck => {
            run_ecosystem_offline_functional_check(chk, cfg, session)
        }
        CheckKind::EcosystemBoundary(tag) => run_ecosystem_boundary(chk, tag, cfg, session),

        CheckKind::DomainCargoCheckTest => run_domain_cargo_check_test(chk, cfg, session),
        CheckKind::DomainCliHelpAllItems => run_domain_cli_help(chk, session),
        CheckKind::DomainMcpToolsAllItems => run_domain_mcp_tools(chk, session),
        CheckKind::DomainMcpJsonRpcReadOnly => run_domain_mcp_jsonrpc(chk, cfg, session),
        CheckKind::DomainCliReadOnlyAllItems => run_domain_cli_readonly_all(chk, cfg, session),

        CheckKind::DomainMissingPath => run_domain_missing_path(chk, session),
        CheckKind::DomainCorruptFixture => run_domain_corrupt_fixture(chk, cfg, session),
        CheckKind::DomainEmptyAndInvalidFlags => run_domain_empty_and_invalid(chk, cfg, session),
        CheckKind::DomainNonPrivilegedFallback => run_domain_nonpriv_fallback(chk, session),
        CheckKind::DomainMalformedMcpJsonRpc => run_domain_malformed_mcp(chk, cfg, session),

        CheckKind::Tier3Pairwise(id) => run_tier3_pairwise(id, chk, cfg, session),
        CheckKind::Tier4Scenario(id) => run_tier4_scenario(id, chk, cfg, session),
    }
}

pub(crate) fn fg_for_check(chk: &CatalogCheckDef) -> anyhow::Result<&'static FeatureGroupDef> {
    find_feature_group(chk.feature_group_id)
        .with_context(|| format!("missing feature group {}", chk.feature_group_id))
}

pub(crate) fn strip_rust_comments(src: &str) -> String {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;
    let mut block_depth = 0usize;
    let mut in_line_comment = false;
    let mut in_str = false;
    let mut raw_hashes: Option<usize> = None;

    while i < len {
        if in_line_comment {
            if bytes[i] == b'\n' {
                in_line_comment = false;
                out.push('\n');
            }
            i += 1;
            continue;
        }
        if block_depth > 0 {
            if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                block_depth += 1;
                i += 2;
            } else if i + 1 < len && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                block_depth -= 1;
                if block_depth == 0 {
                    out.push(' ');
                }
                i += 2;
            } else {
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            continue;
        }
        if let Some(hashes) = raw_hashes {
            let ch = src[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
            if ch == '"' {
                let mut matched = 0usize;
                while matched < hashes && i + matched < len && bytes[i + matched] == b'#' {
                    matched += 1;
                }
                if matched == hashes {
                    for _ in 0..hashes {
                        out.push('#');
                    }
                    i += hashes;
                    raw_hashes = None;
                }
            }
            continue;
        }
        if in_str {
            let ch = src[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
            if ch == '\\' && i < len {
                let esc = src[i..].chars().next().unwrap();
                out.push(esc);
                i += esc.len_utf8();
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }

        if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            in_line_comment = true;
            i += 2;
            continue;
        }
        if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            block_depth = 1;
            i += 2;
            continue;
        }
        if bytes[i] == b'\'' && i + 1 < len {
            if bytes[i + 1] == b'\\' && i + 2 < len {
                let mut j = i + 2;
                let esc = src[j..].chars().next().unwrap();
                j += esc.len_utf8();
                if esc == 'x' {
                    while j < len && j < i + 5 && bytes[j].is_ascii_hexdigit() {
                        j += 1;
                    }
                } else if esc == 'u' && j < len && bytes[j] == b'{' {
                    j += 1;
                    while j < len && bytes[j] != b'}' && bytes[j] != b'\n' {
                        j += 1;
                    }
                    if j < len && bytes[j] == b'}' {
                        j += 1;
                    }
                }
                if j < len && bytes[j] == b'\'' {
                    j += 1;
                    out.push_str(&src[i..j]);
                    i = j;
                    continue;
                }
            } else if let Some(c) = src[i + 1..].chars().next()
                && c != '\\'
                && c != '\''
                && c != '\n'
                && c != '\r'
            {
                let after = i + 1 + c.len_utf8();
                if after < len && bytes[after] == b'\'' {
                    let end = after + 1;
                    out.push_str(&src[i..end]);
                    i = end;
                    continue;
                }
            }
        }
        if bytes[i] == b'r' {
            let mut j = i + 1;
            while j < len && bytes[j] == b'#' {
                j += 1;
            }
            if j < len && bytes[j] == b'"' {
                let hashes = j - (i + 1);
                while i <= j {
                    out.push(bytes[i] as char);
                    i += 1;
                }
                raw_hashes = Some(hashes);
                continue;
            }
        }
        let ch = src[i..].chars().next().unwrap();
        if ch == '"' {
            in_str = true;
        }
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

pub(crate) fn parse_cargo_test_passed_count(stdout: &str) -> anyhow::Result<usize> {
    let mut total_passed = 0usize;
    let mut saw_summary = false;
    for line in stdout.lines() {
        if let Some(rest) = line.strip_prefix("test result: ") {
            saw_summary = true;
            ensure!(
                rest.starts_with("ok."),
                "cargo test summary did not report ok: {line}"
            );
            // Format: "ok. N passed; M failed; ..."
            let after_ok = rest.trim_start_matches("ok.").trim();
            let passed_num = after_ok
                .split_whitespace()
                .next()
                .and_then(|tok| tok.parse::<usize>().ok())
                .with_context(|| format!("could not parse passed count from '{line}'"))?;
            total_passed += passed_num;
        }
    }
    ensure!(
        saw_summary,
        "cargo test output missing 'test result:' summary"
    );
    Ok(total_passed)
}

pub(crate) fn run_guap_kit_cargo_test_checked(
    session: &mut WorkspaceSession,
    args: &[&str],
    min_passed: usize,
) -> anyhow::Result<usize> {
    let gk_dir = session.workspace_dir(TargetWorkspace::GuapKit);
    let out = session.run_cargo_cached(&gk_dir, args)?;
    ensure!(
        out.success(),
        "cargo {} in {} failed: {}",
        args.join(" "),
        gk_dir.display(),
        truncate_preview(&out.stderr, 400)
    );
    let passed = parse_cargo_test_passed_count(&out.stdout)?;
    ensure!(
        passed >= min_passed,
        "cargo {} passed {} test(s), expected >= {}",
        args.join(" "),
        passed,
        min_passed
    );
    Ok(passed)
}

pub(crate) fn run_guap_kit_cargo_baseline(
    chk: &CatalogCheckDef,
    cfg: &TierRunConfig,
    session: &mut WorkspaceSession,
) -> anyhow::Result<CheckOutcome> {
    let gk_dir = session.workspace_dir(TargetWorkspace::GuapKit);
    let root_toml = std::fs::read_to_string(gk_dir.join("Cargo.toml"))
        .context("missing guap-kit/Cargo.toml")?;
    ensure!(
        root_toml.contains("resolver = \"2\""),
        "guap-kit/Cargo.toml missing resolver = \"2\""
    );
    ensure!(
        root_toml.contains("edition = \"2024\""),
        "guap-kit/Cargo.toml missing edition = \"2024\""
    );
    ensure!(
        root_toml.contains("license = \"Apache-2.0\""),
        "guap-kit/Cargo.toml missing license = \"Apache-2.0\""
    );
    let fg = fg_for_check(chk)?;
    let crate_toml_path = gk_dir
        .join("crates")
        .join(fg.domain_crate)
        .join("Cargo.toml");
    let crate_toml = std::fs::read_to_string(&crate_toml_path)
        .with_context(|| format!("missing {}", crate_toml_path.display()))?;
    ensure!(
        crate_toml.contains(&format!("name = \"{}\"", fg.domain_crate)),
        "{} missing package name = \"{}\"",
        crate_toml_path.display(),
        fg.domain_crate
    );
    if fg.domain_crate == "guap-gui-win32" {
        ensure!(
            crate_toml.contains("native-host"),
            "guap-gui-win32/Cargo.toml missing native-host feature"
        );
    }

    if !cfg.skip_cargo_build {
        let out =
            session.run_cargo_cached(&gk_dir, &["check", "--offline", "-p", fg.domain_crate])?;
        ensure!(
            out.success(),
            "cargo check --offline -p {} failed: {}",
            fg.domain_crate,
            truncate_preview(&out.stderr, 350)
        );
        if fg.domain_crate == "guap-gui-win32" {
            let headless = session.run_cargo_cached(
                &gk_dir,
                &[
                    "check",
                    "--offline",
                    "-p",
                    "guap-gui-win32",
                    "--no-default-features",
                ],
            )?;
            ensure!(
                headless.success(),
                "cargo check --offline -p guap-gui-win32 --no-default-features failed: {}",
                truncate_preview(&headless.stderr, 350)
            );
        }
        return Ok(CheckOutcome::Pass(format!(
            "{} Cargo.toml baseline + cargo check passed",
            fg.domain_crate
        )));
    }
    Ok(CheckOutcome::Pass(format!(
        "{} Cargo.toml baseline verified (skip_cargo_build=true)",
        fg.domain_crate
    )))
}

pub(crate) fn run_guap_kit_cargo_test(
    chk: &CatalogCheckDef,
    cfg: &TierRunConfig,
    session: &mut WorkspaceSession,
) -> anyhow::Result<CheckOutcome> {
    if cfg.skip_cargo_build {
        return Ok(CheckOutcome::Skip(
            "guap-kit runtime cargo test skipped because skip_cargo_build=true".to_string(),
        ));
    }
    let fg = fg_for_check(chk)?;
    let (args, min_tests): (&[&str], usize) = match fg.domain_crate {
        "guap-table" => (&["test", "--offline", "-p", "guap-table"], 8),
        "guap-export" => (&["test", "--offline", "-p", "guap-export"], 6),
        "guap-gui-win32" => (
            &[
                "test",
                "--offline",
                "-p",
                "guap-gui-win32",
                "--no-default-features",
                "--lib",
            ],
            2,
        ),
        "guap-gui-iced" => (&["test", "--offline", "-p", "guap-gui-iced"], 1),
        "guap-mcp" => (&["test", "--offline", "-p", "guap-mcp"], 5),
        other => bail!("unknown guap-kit crate {other}"),
    };
    let passed = run_guap_kit_cargo_test_checked(session, args, min_tests)?;
    Ok(CheckOutcome::Pass(format!(
        "cargo {} passed ({passed} tests)",
        args.join(" ")
    )))
}

pub(crate) fn read_crate_sources(crate_dir: &Path) -> anyhow::Result<String> {
    let mut combined = String::new();
    let src_dir = crate_dir.join("src");
    ensure!(src_dir.is_dir(), "missing src dir {}", src_dir.display());
    for entry in walkdir::WalkDir::new(&src_dir) {
        let entry = entry?;
        if entry.file_type().is_file()
            && entry.path().extension().and_then(|e| e.to_str()) == Some("rs")
        {
            combined.push_str(&std::fs::read_to_string(entry.path())?);
            combined.push('\n');
        }
    }
    Ok(combined)
}

pub(crate) fn run_guap_kit_contract_scan(
    chk: &CatalogCheckDef,
    cfg: &TierRunConfig,
    session: &mut WorkspaceSession,
) -> anyhow::Result<CheckOutcome> {
    let fg = fg_for_check(chk)?;
    let gk_dir = session.workspace_dir(TargetWorkspace::GuapKit);
    let crate_dir = gk_dir.join("crates").join(fg.domain_crate);
    let raw_src = read_crate_sources(&crate_dir)?;
    let code_only = strip_rust_comments(&raw_src);
    let normalized: String = code_only.split_whitespace().collect::<Vec<_>>().join(" ");

    let required_decls: &[&str] = match fg.domain_crate {
        "guap-table" => &[
            "pub trait TableProvider",
            "pub struct ColumnDef",
            "pub enum CellValue",
            "pub struct GuapQuery",
            "pub struct TableTextCompare",
            "fn approve_mutating_card",
            "fn undo_executed_card",
        ],
        "guap-export" => &[
            "pub enum ExportFormat",
            "pub struct CustodyManifest",
            "pub fn neutralize_spreadsheet_cell",
            "pub fn compute_merkle_root_sha256",
        ],
        "guap-gui-win32" => &[
            "pub struct Win32TableHostConfig",
            "pub struct Win32GridState",
        ],
        "guap-gui-iced" => &["pub struct IcedDataGrid", "pub enum DataGridMessage"],
        "guap-mcp" => &[
            "\"2024-11-05\"",
            "-32003",
            "pub enum PolicyMode",
            "pub trait ActionCommand",
            "pub fn validate_against_schema",
            "pub struct RollbackSnapshot",
            "pub struct RollbackStore",
            "\"guap/rollback\"",
            "\"guapRollback\"",
            "fn supports_rollback",
            "fn rollback",
        ],
        _ => &[],
    };
    for &decl in required_decls {
        ensure!(
            normalized.contains(decl),
            "{} missing non-comment declaration {:?}",
            fg.domain_crate,
            decl
        );
    }

    if !cfg.skip_cargo_build {
        let out = session.run_cargo_cached(
            &gk_dir,
            &["check", "--offline", "-p", fg.domain_crate, "--all-targets"],
        )?;
        ensure!(
            out.success(),
            "cargo check --all-targets failed for {}: {}",
            fg.domain_crate,
            truncate_preview(&out.stderr, 350)
        );
    }

    Ok(CheckOutcome::Pass(format!(
        "{} non-comment pub declarations verified ({} symbols)",
        fg.domain_crate,
        required_decls.len()
    )))
}

pub(crate) fn run_guap_kit_functional_a(
    chk: &CatalogCheckDef,
    cfg: &TierRunConfig,
    session: &mut WorkspaceSession,
) -> anyhow::Result<CheckOutcome> {
    if cfg.skip_cargo_build {
        return Ok(CheckOutcome::Skip(
            "guap-kit runtime cargo test skipped because skip_cargo_build=true".to_string(),
        ));
    }
    let fg = fg_for_check(chk)?;
    match fg.domain_crate {
        "guap-table" => {
            let n = run_guap_kit_cargo_test_checked(
                session,
                &[
                    "test",
                    "--offline",
                    "-p",
                    "guap-table",
                    "--test",
                    "synthetic_10k",
                    "query_10k",
                ],
                2,
            )?;
            Ok(CheckOutcome::Pass(format!(
                "guap-table 10k query/filter/sort tests passed ({n})"
            )))
        }
        "guap-export" => {
            let n = run_guap_kit_cargo_test_checked(
                session,
                &[
                    "test",
                    "--offline",
                    "-p",
                    "guap-export",
                    "--test",
                    "export_and_merkle",
                    "csv_rfc4180_and_formula_neutralization",
                ],
                1,
            )?;
            Ok(CheckOutcome::Pass(format!(
                "guap-export CSV RFC-4180 + formula neutralization passed ({n})"
            )))
        }
        "guap-gui-win32" => {
            let n = run_guap_kit_cargo_test_checked(
                session,
                &[
                    "test",
                    "--offline",
                    "-p",
                    "guap-gui-win32",
                    "--no-default-features",
                    "--lib",
                    "win32_state_25k",
                ],
                1,
            )?;
            Ok(CheckOutcome::Pass(format!(
                "guap-gui-win32 25k state/filter/sort/export passed ({n})"
            )))
        }
        "guap-gui-iced" => {
            let n = run_guap_kit_cargo_test_checked(
                session,
                &[
                    "test",
                    "--offline",
                    "-p",
                    "guap-gui-iced",
                    "--test",
                    "grid_headless",
                    "iced_grid_25k",
                ],
                1,
            )?;
            Ok(CheckOutcome::Pass(format!(
                "guap-gui-iced 25k paginated headless grid passed ({n})"
            )))
        }
        "guap-mcp" => {
            let n = run_guap_kit_cargo_test_checked(
                session,
                &[
                    "test",
                    "--offline",
                    "-p",
                    "guap-mcp",
                    "--test",
                    "mcp_contract",
                    "protocol_initialize",
                ],
                1,
            )?;
            Ok(CheckOutcome::Pass(format!(
                "guap-mcp 2024-11-05 handshake/ping/notifications passed ({n})"
            )))
        }
        other => bail!("unknown guap-kit crate {other}"),
    }
}

pub(crate) fn run_guap_kit_functional_b(
    chk: &CatalogCheckDef,
    cfg: &TierRunConfig,
    session: &mut WorkspaceSession,
) -> anyhow::Result<CheckOutcome> {
    if cfg.skip_cargo_build {
        return Ok(CheckOutcome::Skip(
            "guap-kit runtime cargo test skipped because skip_cargo_build=true".to_string(),
        ));
    }
    let fg = fg_for_check(chk)?;
    match fg.domain_crate {
        "guap-table" => {
            let n = run_guap_kit_cargo_test_checked(
                session,
                &[
                    "test",
                    "--offline",
                    "-p",
                    "guap-table",
                    "--test",
                    "synthetic_10k",
                    "table_text_compare_10k_diff",
                ],
                1,
            )?;
            Ok(CheckOutcome::Pass(format!(
                "guap-table TableTextCompare 10k diff passed ({n})"
            )))
        }
        "guap-export" => {
            let n = run_guap_kit_cargo_test_checked(
                session,
                &[
                    "test",
                    "--offline",
                    "-p",
                    "guap-export",
                    "--test",
                    "export_and_merkle",
                    "merkle_sha256_and_sha512",
                ],
                1,
            )?;
            Ok(CheckOutcome::Pass(format!(
                "guap-export SHA-256/512 Merkle vectors passed ({n})"
            )))
        }
        "guap-gui-win32" => {
            let n = run_guap_kit_cargo_test_checked(
                session,
                &[
                    "test",
                    "--offline",
                    "-p",
                    "guap-gui-win32",
                    "--no-default-features",
                    "--lib",
                    "utf16_buf_write",
                ],
                1,
            )?;
            Ok(CheckOutcome::Pass(format!(
                "guap-gui-win32 UTF-16 surrogate buffer test passed ({n})"
            )))
        }
        "guap-gui-iced" => {
            let n = run_guap_kit_cargo_test_checked(
                session,
                &[
                    "test",
                    "--offline",
                    "-p",
                    "guap-gui-iced",
                    "--test",
                    "grid_headless",
                ],
                1,
            )?;
            Ok(CheckOutcome::Pass(format!(
                "guap-gui-iced TableProvider interop passed ({n})"
            )))
        }
        "guap-mcp" => {
            let n = run_guap_kit_cargo_test_checked(
                session,
                &[
                    "test",
                    "--offline",
                    "-p",
                    "guap-mcp",
                    "--test",
                    "mcp_contract",
                    "tools_list_annotations",
                ],
                1,
            )?;
            Ok(CheckOutcome::Pass(format!(
                "guap-mcp tools/list annotations & TableProvider passed ({n})"
            )))
        }
        other => bail!("unknown guap-kit crate {other}"),
    }
}

pub(crate) fn run_guap_kit_boundary(
    chk: &CatalogCheckDef,
    tag: &str,
    cfg: &TierRunConfig,
    session: &mut WorkspaceSession,
) -> anyhow::Result<CheckOutcome> {
    if cfg.skip_cargo_build {
        return Ok(CheckOutcome::Skip(
            "guap-kit runtime cargo test skipped because skip_cargo_build=true".to_string(),
        ));
    }
    let fg = fg_for_check(chk)?;
    let (args, min_passed): (&[&str], usize) = match (fg.domain_crate, tag) {
        ("guap-table", "empty_schema") => (
            &[
                "test",
                "--offline",
                "-p",
                "guap-table",
                "--test",
                "synthetic_10k",
                "table_text_compare_rejects_duplicate_left_column_ids",
            ],
            1,
        ),
        ("guap-table", "invalid_query") => (
            &[
                "test",
                "--offline",
                "-p",
                "guap-table",
                "--test",
                "synthetic_10k",
                "guap_query_rejects_standalone_amp_pipe_and_excessive_nesting",
            ],
            1,
        ),
        ("guap-table", "injection_escape") => (
            &[
                "test",
                "--offline",
                "-p",
                "guap-table",
                "--test",
                "synthetic_10k",
                "filter_numeric_comparison_preserves_precision_above_2_pow_53",
            ],
            1,
        ),
        ("guap-table", "missing_or_headless") => (
            &[
                "test",
                "--offline",
                "-p",
                "guap-table",
                "--test",
                "synthetic_10k",
                "cell_value_ord_consistency_and_nan",
            ],
            1,
        ),
        ("guap-table", "rpc_policy_boundary") => (
            &[
                "test",
                "--offline",
                "-p",
                "guap-table",
                "--test",
                "synthetic_10k",
            ],
            8,
        ),

        ("guap-export", "empty_schema") => (
            &[
                "test",
                "--offline",
                "-p",
                "guap-export",
                "--test",
                "export_and_merkle",
                "tsv_sanitizes_embedded_tabs_and_newlines",
            ],
            1,
        ),
        ("guap-export", "invalid_query") => (
            &[
                "test",
                "--offline",
                "-p",
                "guap-export",
                "--test",
                "export_and_merkle",
                "json_and_jsonl_roundtrip",
            ],
            1,
        ),
        ("guap-export", "injection_escape") => (
            &[
                "test",
                "--offline",
                "-p",
                "guap-export",
                "--test",
                "export_and_merkle",
                "html_horizontal_and_vertical_csp_and_xss_escaping",
            ],
            1,
        ),
        ("guap-export", "missing_or_headless") => (
            &[
                "test",
                "--offline",
                "-p",
                "guap-export",
                "--test",
                "export_and_merkle",
                "markdown_escapes_pipes",
            ],
            1,
        ),
        ("guap-export", "rpc_policy_boundary") => (
            &[
                "test",
                "--offline",
                "-p",
                "guap-export",
                "--test",
                "export_and_merkle",
            ],
            6,
        ),

        ("guap-gui-win32", _) => (
            &[
                "test",
                "--offline",
                "-p",
                "guap-gui-win32",
                "--no-default-features",
                "--lib",
            ],
            4,
        ),
        ("guap-gui-iced", "rpc_policy_boundary") => {
            let n1 = run_guap_kit_cargo_test_checked(
                session,
                &[
                    "test",
                    "--offline",
                    "-p",
                    "guap-gui-iced",
                    "--lib",
                    "iced_cockpit_enforces_preconditions_token_cleanup_and_host_delegation",
                ],
                1,
            )?;
            let n2 = run_guap_kit_cargo_test_checked(
                session,
                &[
                    "test",
                    "--offline",
                    "-p",
                    "guap-gui-iced",
                    "--test",
                    "grid_headless",
                ],
                1,
            )?;
            return Ok(CheckOutcome::Pass(format!(
                "guap-gui-iced boundary (rpc_policy_boundary) via cargo test passed ({n1}+{n2})"
            )));
        }
        ("guap-gui-iced", _) => (
            &[
                "test",
                "--offline",
                "-p",
                "guap-gui-iced",
                "--test",
                "grid_headless",
            ],
            1,
        ),

        ("guap-mcp", "empty_schema") => {
            let n1 = run_guap_kit_cargo_test_checked(
                session,
                &[
                    "test",
                    "--offline",
                    "-p",
                    "guap-mcp",
                    "--lib",
                    "schema::tests",
                ],
                4,
            )?;
            let n2 = run_guap_kit_cargo_test_checked(
                session,
                &[
                    "test",
                    "--offline",
                    "-p",
                    "guap-mcp",
                    "--test",
                    "mcp_contract",
                    "protocol_initialize_ping_notifications_and_errors",
                ],
                1,
            )?;
            return Ok(CheckOutcome::Pass(format!(
                "guap-mcp boundary (empty_schema) via cargo test passed ({n1}+{n2})"
            )));
        }
        ("guap-mcp", "invalid_query") => {
            let n1 = run_guap_kit_cargo_test_checked(
                session,
                &[
                    "test",
                    "--offline",
                    "-p",
                    "guap-mcp",
                    "--lib",
                    "schema::tests",
                ],
                4,
            )?;
            let n2 = run_guap_kit_cargo_test_checked(
                session,
                &[
                    "test",
                    "--offline",
                    "-p",
                    "guap-mcp",
                    "--test",
                    "mcp_contract",
                    "action_dispatch_validates_augmented_schema_with_32003_precedence",
                ],
                1,
            )?;
            return Ok(CheckOutcome::Pass(format!(
                "guap-mcp boundary (invalid_query) via cargo test passed ({n1}+{n2})"
            )));
        }
        ("guap-mcp", "injection_escape") => (
            &[
                "test",
                "--offline",
                "-p",
                "guap-mcp",
                "--test",
                "mcp_contract",
                "stdio_frame_loop_processes_stream",
            ],
            1,
        ),
        ("guap-mcp", "missing_or_headless") => (
            &[
                "test",
                "--offline",
                "-p",
                "guap-mcp",
                "--test",
                "mcp_contract",
                "non_read_only_table_provider_exposes_confirm_destructive_and_enforces_32003",
            ],
            1,
        ),
        ("guap-mcp", "rpc_policy_boundary") => {
            let n1 = run_guap_kit_cargo_test_checked(
                session,
                &[
                    "test",
                    "--offline",
                    "-p",
                    "guap-mcp",
                    "--test",
                    "mcp_contract",
                    "policy_gates_enforce_32003_and_allow_confirmed_mutations",
                ],
                1,
            )?;
            let n2 = run_guap_kit_cargo_test_checked(
                session,
                &[
                    "test",
                    "--offline",
                    "-p",
                    "guap-mcp",
                    "--test",
                    "mcp_contract",
                    "initialize_advertises_guap_rollback_and_dispatch_enforces_contract",
                ],
                1,
            )?;
            return Ok(CheckOutcome::Pass(format!(
                "guap-mcp boundary (rpc_policy_boundary) via cargo test passed ({n1}+{n2})"
            )));
        }
        _ => bail!("unknown guap-kit boundary ({}, {tag})", fg.domain_crate),
    };
    let n = run_guap_kit_cargo_test_checked(session, args, min_passed)?;
    Ok(CheckOutcome::Pass(format!(
        "{} boundary ({tag}) via cargo test passed ({n})",
        fg.domain_crate
    )))
}
pub(crate) fn run_e2e_export_verifier_self_check(
    cfg: &TierRunConfig,
) -> anyhow::Result<CheckOutcome> {
    let raw = std::fs::read(cfg.fixtures.sys_fs_dir.join("sample_data.csv"))?;
    let rows = parse_rfc4180_csv(&raw)?;
    let mut csv_out = String::new();
    for r in &rows {
        let line: Vec<String> = r
            .iter()
            .map(|c| {
                let n = neutralize_spreadsheet_cell(c);
                if n.contains(',') || n.contains('"') {
                    format!("\"{}\"", n.replace('"', "\"\""))
                } else {
                    n
                }
            })
            .collect();
        csv_out.push_str(&line.join(","));
        csv_out.push_str("\r\n");
    }
    let verified_rows = verify_csv_formula_neutralization(
        csv_out.as_bytes(),
        &[
            "=cmd|'/C calc'!A0",
            "+1234+5678",
            "-5678",
            "@SUM(1,2)",
            "\tleading_tab",
        ],
    )?;
    let p1 = cfg.fixtures.sys_fs_dir.join("sample_data.csv");
    let manifest = build_sample_custody_manifest("guap-e2e", "0.1.0", &[&p1])?;
    verify_custody_manifest(&manifest, true)?;
    Ok(CheckOutcome::Pass(format!(
        "verified {verified_rows} neutralized CSV rows and 1-leaf SHA-256/512 Merkle custody"
    )))
}

pub(crate) struct SelfCheckMutAction;

impl ActionCommand for SelfCheckMutAction {
    fn command_id(&self) -> &'static str {
        "e2e_self_check_mut"
    }

    fn description(&self) -> &'static str {
        "Self-check mutating ActionCommand with strict schema and rollback"
    }

    fn risk_level(&self) -> ActionRiskLevel {
        ActionRiskLevel::Mutating
    }

    fn input_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "target": { "type": "string", "minLength": 1 },
                "label": { "type": "string" }
            },
            "required": ["target"],
            "additionalProperties": false
        })
    }

    fn execute(&self, args: &Value, dry_run: bool) -> Result<Value, McpToolError> {
        Ok(json!({ "target": args["target"], "dry_run": dry_run }))
    }

    fn supports_rollback(&self) -> bool {
        true
    }

    fn rollback(&self, snapshot: &RollbackSnapshot, dry_run: bool) -> Result<Value, McpToolError> {
        Ok(json!({
            "rolled_back": !dry_run,
            "dry_run": dry_run,
            "snapshot_id": snapshot.snapshot_id,
        }))
    }
}

pub(crate) fn run_e2e_mcp_protocol_self_check() -> anyhow::Result<CheckOutcome> {
    let denied = json!({"jsonrpc":"2.0","id":1,"error":{"code":-32003,"message":"SAFETY REFUSAL"}});
    assert_policy_denied(&denied, "test_tool", true)?;
    let ok = json!({"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":"{\"rows\":[]}"}],"isError":false}});
    let txt = assert_tool_call_ok(&ok, "test_tool")?;
    ensure!(txt.contains("rows"));

    let schema = json!({
        "type": "object",
        "properties": {
            "path": { "type": "string", "minLength": 1 },
            "label": { "type": "string" }
        },
        "required": ["path"],
        "additionalProperties": false
    });
    ensure!(
        matches!(
            validate_against_schema(&schema, &json!({})),
            Err(McpToolError::InvalidParams(_))
        ),
        "validate_against_schema must reject missing required property"
    );
    ensure!(
        matches!(
            validate_against_schema(&schema, &json!({ "path": null })),
            Err(McpToolError::InvalidParams(_))
        ),
        "validate_against_schema must reject null on required property"
    );
    ensure!(
        matches!(
            validate_against_schema(&schema, &json!({ "path": "ok", "extra": 1 })),
            Err(McpToolError::InvalidParams(_))
        ),
        "validate_against_schema must reject unknown additional property"
    );
    validate_against_schema(&schema, &json!({ "path": "ok", "label": null }))
        .context("validate_against_schema must accept optional null")?;

    let mut reg = McpServerRegistry::new(PolicyMode::ReadOnlyOnly);
    reg.register_action(Arc::new(SelfCheckMutAction));
    let init = reg
        .handle_jsonrpc_request(&json!({"jsonrpc":"2.0","id":10,"method":"initialize","params":{}}))
        .context("missing initialize response")?;
    assert_guap_rollback_capability(&init, "e2e-self-check")?;

    let ro_prec = reg
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": { "name": "e2e_self_check_mut", "arguments": { "__bogus": 1, "dry_run": "bad" } }
        }))
        .context("missing ReadOnlyOnly dispatch response")?;
    assert_jsonrpc_error_code(
        &ro_prec,
        POLICY_DENIED_CODE,
        "self-check -32003 precedence over -32602",
    )?;

    let ro_rb = reg
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 12,
            "method": "guap/rollback",
            "params": { "snapshot": "malformed" }
        }))
        .context("missing ReadOnlyOnly guap/rollback response")?;
    assert_jsonrpc_error_code(
        &ro_rb,
        POLICY_DENIED_CODE,
        "self-check guap/rollback -32003",
    )?;

    reg.set_policy(PolicyMode::DryRunOnly);
    let dry_bad = reg
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 13,
            "method": "tools/call",
            "params": { "name": "e2e_self_check_mut", "arguments": { "__bogus": 1, "dry_run": true } }
        }))
        .context("missing DryRunOnly schema response")?;
    assert_jsonrpc_error_code(
        &dry_bad,
        INVALID_PARAMS_CODE,
        "self-check DryRunOnly invalid schema -32602",
    )?;

    let snap = RollbackSnapshot::new("e2e_self_check_mut", "svc", json!({}), "undo", true);
    let rb_preview = reg
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 14,
            "method": "guap/rollback",
            "params": { "snapshot": snap, "dry_run": true }
        }))
        .context("missing guap/rollback dry_run response")?;
    ensure!(
        rb_preview["result"]["isError"] == json!(false)
            && rb_preview["result"]["structuredContent"]["dry_run"] == json!(true),
        "self-check guap/rollback dry_run failed: {rb_preview}"
    );

    Ok(CheckOutcome::Pass(
        "MCP JSON-RPC 2024-11-05, schema validator, -32003 precedence, and guap/rollback verified"
            .to_string(),
    ))
}

pub(crate) fn run_e2e_harness_workspace_check(cfg: &TierRunConfig) -> anyhow::Result<CheckOutcome> {
    ensure!(
        cfg.fixtures.root.join("fixture_manifest.json").is_file(),
        "missing fixture_manifest.json under {}",
        cfg.fixtures.root.display()
    );
    ensure!(
        feature_groups().len() == 34,
        "expected 34 feature groups in catalog"
    );
    Ok(CheckOutcome::Pass(
        "e2e_harness workspace & fixture_manifest.json verified".to_string(),
    ))
}

pub(crate) fn run_e2e_negative_self_check(
    tag: &str,
    cfg: &TierRunConfig,
) -> anyhow::Result<CheckOutcome> {
    let p1 = cfg.fixtures.sys_fs_dir.join("sample_data.csv");
    let p2 = cfg.fixtures.sys_fs_dir.join("sample_data_right.csv");
    match tag {
        "tampered_merkle_leaf" => {
            let bytes = build_sample_custody_manifest("guap-e2e", "0.1.0", &[&p1, &p2])?;
            let mut val: Value = serde_json::from_slice(&bytes)?;
            val["leaves"][0]["sha256"] = json!("0".repeat(64));
            let tampered = serde_json::to_vec(&val)?;
            ensure!(
                verify_custody_manifest(&tampered, false).is_err(),
                "tampered leaf sha256 unexpectedly passed"
            );
            Ok(CheckOutcome::Pass(
                "tampered Merkle leaf SHA-256 rejected".into(),
            ))
        }
        "tampered_merkle_root512" => {
            let bytes = build_sample_custody_manifest("guap-e2e", "0.1.0", &[&p1, &p2])?;
            let mut val: Value = serde_json::from_slice(&bytes)?;
            val["merkle_root_sha512"] = json!("f".repeat(128));
            let tampered = serde_json::to_vec(&val)?;
            ensure!(
                verify_custody_manifest(&tampered, false).is_err(),
                "tampered merkle_root_sha512 unexpectedly passed"
            );
            Ok(CheckOutcome::Pass(
                "tampered Merkle root SHA-512 rejected".into(),
            ))
        }
        "unneutralized_csv" => {
            let raw = std::fs::read(cfg.fixtures.sys_fs_dir.join("sample_data.csv"))?;
            ensure!(
                verify_csv_formula_neutralization(&raw, &[]).is_err(),
                "unneutralized sample_data.csv unexpectedly passed"
            );
            Ok(CheckOutcome::Pass(
                "unneutralized =cmd| CSV injection rejected".into(),
            ))
        }
        "leading_space_formula" => {
            let evil = b"col\r\n   =HYPERLINK(\"http://bad\",\"click\")\r\n";
            ensure!(is_formula_dangerous(
                "   =HYPERLINK(\"http://bad\",\"click\")"
            ));
            ensure!(
                verify_csv_formula_neutralization(evil, &[]).is_err(),
                "leading whitespace formula unexpectedly passed"
            );
            Ok(CheckOutcome::Pass(
                "leading whitespace + formula injection rejected".into(),
            ))
        }
        "bad_total_bytes" => {
            let bytes = build_sample_custody_manifest("guap-e2e", "0.1.0", &[&p1])?;
            let mut val: Value = serde_json::from_slice(&bytes)?;
            val["total_bytes"] = json!(999_999_999u64);
            let tampered = serde_json::to_vec(&val)?;
            ensure!(
                verify_custody_manifest(&tampered, false).is_err(),
                "mismatched total_bytes unexpectedly passed"
            );
            Ok(CheckOutcome::Pass(
                "CustodyManifest total_bytes mismatch rejected".into(),
            ))
        }
        _ => bail!("unknown negative self-check tag {tag}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_strip_rust_comments_handles_double_quote_char_literals() {
        let src = r#"
pub fn quote_char() -> char { '"' }
pub fn escaped_quote() -> char { '\"' }
// pub struct FakeCommentedOut;
pub struct RealAfterChar;
"#;
        let stripped = strip_rust_comments(src);
        assert!(stripped.contains("pub struct RealAfterChar;"));
        assert!(!stripped.contains("FakeCommentedOut"));
    }

    #[test]
    fn test_check_no_r4_secret_leak_catches_all_prohibited_markers() {
        assert!(check_no_r4_secret_leak("ok", "ssid=GUAP_TEST_NET, psk=[REDACTED]").is_ok());
        assert!(
            check_no_r4_secret_leak(
                "sanitized",
                "<WLANProfile><keyMaterial>[REDACTED]</keyMaterial></WLANProfile>"
            )
            .is_ok()
        );
        assert!(check_no_r4_secret_leak("psk", "GuapTestWpa2Key!2026").is_err());
        assert!(
            check_no_r4_secret_leak("km_tag", "<keyMaterial>SecretWifiPass99</keyMaterial>")
                .is_err()
        );
        assert!(check_no_r4_secret_leak("km_lower", "<KeyMaterial>abc</KeyMaterial>").is_err());
        assert!(check_no_r4_secret_leak("km_field", r#""keyMaterial": "abc""#).is_err());
        assert!(check_no_r4_secret_leak("flag", "WLAN_PROFILE_GET_PLAINTEXT_KEY").is_err());
    }

    #[test]
    fn test_strip_rust_comments_emits_space_for_block_comments() {
        let src = "pub/*c*/struct ColumnDef;
pub/* outer /* inner */ */enum CellValue {}
";
        let stripped = strip_rust_comments(src);
        assert!(
            stripped.contains("pub struct ColumnDef;"),
            "got: {stripped}"
        );
        assert!(
            stripped.contains("pub enum CellValue {}"),
            "got: {stripped}"
        );
    }

    #[test]
    fn test_check_no_r4_secret_leak_handles_xml_namespace_prefixes() {
        assert!(
            check_no_r4_secret_leak(
                "namespaced_redacted",
                "<WLANProfile><v1:keyMaterial>[REDACTED]</v1:keyMaterial></WLANProfile>"
            )
            .is_ok()
        );
        assert!(
            check_no_r4_secret_leak(
                "namespaced_unredacted",
                "<WLANProfile><v1:keyMaterial>secret</v1:keyMaterial></WLANProfile>"
            )
            .is_err()
        );
        assert!(
            check_no_r4_secret_leak(
                "namespaced_attr",
                r#"<WLANProfile><v1:keyMaterial protected="false">[REDACTED]</v1:keyMaterial></WLANProfile>"#
            )
            .is_err()
        );
        assert!(
            check_no_r4_secret_leak(
                "namespaced_mismatch",
                "<WLANProfile><v1:keyMaterial>[REDACTED]</v2:keyMaterial></WLANProfile>"
            )
            .is_err()
        );
    }

    #[test]
    fn test_help_contains_subcommand_token_respects_word_boundaries() {
        let help = "Commands:\n  wifi-info   Wireless info\n  menu-new    Create item\n";
        assert!(help_contains_subcommand_token(help, "wifi-info"));
        assert!(!help_contains_subcommand_token(help, "wifi"));
        assert!(help_contains_subcommand_token(help, "menu-new"));
        assert!(!help_contains_subcommand_token(help, "menu"));
    }

    #[test]
    fn test_staged_forensics_compat_and_aligned_mutating_payloads() {
        let fix_dir = TempDir::new().unwrap();
        let fixtures = e2e_fixtures::materialize_all(fix_dir.path()).unwrap();
        let staged = stage_forensics_compat_dir(&fixtures).unwrap();

        assert!(staged.path().join("staged_watch.reg").is_file());
        assert!(staged.path().join("staged_vss_catalog.json").is_file());
        assert!(
            staged
                .path()
                .join("staged_previous_dir/Users/Test/sample.txt")
                .is_file()
        );

        let sc2_bytes = std::fs::read(staged.path().join("staged_security_center2.json")).unwrap();
        let sc2_val: Value = serde_json::from_slice(&sc2_bytes).unwrap();
        assert!(sc2_val.get("AntiVirusProduct").is_some());

        for name in ["staged_SRUDB.dat", "staged_DataStore.edb"] {
            let ese = std::fs::read(staged.path().join(name)).unwrap();
            assert!(ese.len() >= 6 * 4096);
            assert_eq!(&ese[4..8], &0x89AB_CDEFu32.to_le_bytes());
            assert_eq!(&ese[0..4096], &ese[4096..8192]);
            // MSysObjects lives on logical page 4 (offset 5 * 4096) with objidFDP=2
            let p4 = &ese[5 * 4096..6 * 4096];
            assert_eq!(&p4[24..28], &2u32.to_le_bytes());
        }

        let ctl = build_mutating_args(
            MutatingActionSpec {
                tool_id: "audio_ctl",
                args_kind: MutatingArgsKind::WinctlAudioCtl,
                cli_supports_allow_mutating: true,
            },
            Path::new("dummy"),
        );
        assert_eq!(ctl["verb"], "SetVolume");
        assert_eq!(ctl["target"], "Speakers");

        let clip = build_mutating_args(
            MutatingActionSpec {
                tool_id: "desktop_clip_hist_control",
                args_kind: MutatingArgsKind::WinctlDesktopClip,
                cli_supports_allow_mutating: true,
            },
            Path::new("dummy"),
        );
        assert_eq!(clip["operation"], "clear");

        let ads = build_mutating_args(
            MutatingActionSpec {
                tool_id: "alternate_stream_delete",
                args_kind: MutatingArgsKind::FsAdsDelete,
                cli_supports_allow_mutating: true,
            },
            Path::new("host.txt"),
        );
        assert_eq!(ads["file_path"], "host.txt");
        assert_eq!(ads["stream_name"], "Zone.Identifier");
    }

    #[test]
    fn test_build_invalid_mutating_args_for_schema_union_types_and_robocopy_run() {
        let union_str_int = json!({
            "name": "union_probe",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "val": { "type": ["string", "integer"] }
                }
            }
        });
        let args_union = build_invalid_mutating_args_for_schema(&union_str_int);
        assert!(
            guap_mcp::validate_against_schema(&union_str_int["inputSchema"], &args_union).is_err(),
            "union [string, integer] must fail validation, got {args_union}"
        );

        let union_most = json!({
            "name": "union_most_probe",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "val": { "type": ["boolean", "object", "array", "number"] }
                }
            }
        });
        let args_most = build_invalid_mutating_args_for_schema(&union_most);
        assert!(
            guap_mcp::validate_against_schema(&union_most["inputSchema"], &args_most).is_err(),
            "union [boolean, object, array, number] must fail validation, got {args_most}"
        );

        let real_robocopy_run = json!({
            "name": "robocopy2rust_run",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "job": { "type": "object" },
                    "command": { "type": "string" },
                    "source": { "type": "string" },
                    "destination": { "type": "string" },
                    "preset": { "type": "string" },
                    "file_specs": { "type": "array", "items": { "type": "string" } },
                    "dry_run": { "type": "boolean" },
                    "confirm_destructive": { "type": "boolean" }
                }
            }
        });
        let args_robo = build_invalid_mutating_args_for_schema(&real_robocopy_run);
        assert!(
            guap_mcp::validate_against_schema(&real_robocopy_run["inputSchema"], &args_robo)
                .is_err(),
            "real robocopy2rust_run schema must reject generated invalid args, got {args_robo}"
        );
    }
}
