use super::*;

pub(crate) fn verify_suite_mutating_gate(
    fg: &FeatureGroupDef,
    cfg: &TierRunConfig,
    session: &mut WorkspaceSession,
) -> anyhow::Result<CheckOutcome> {
    let bin = match require_domain_binary(fg.workspace, session)? {
        Ok(b) => b,
        Err(skip) => return Ok(skip),
    };
    let gac_tmp = if fg.id == "FG-27" {
        Some(stage_sys2rust_gac_root(&cfg.fixtures)?)
    } else {
        None
    };
    let (spawn_args, envs_owned) =
        mcp_spawn_args_and_env(fg.workspace, gac_tmp.as_ref().map(|t| t.path()));
    let env_refs: Vec<(&str, &str)> = envs_owned.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let mut mcp = McpSession::spawn(&bin, spawn_args, &env_refs)?;
    mcp.initialize()?;
    let listed = mcp.tools_list()?;

    match fg.mutating_action {
        None => {
            // Assert all non-legacy tools in this suite are marked readOnlyHint: true & destructiveHint != true
            for t in &listed {
                let t_name = t.get("name").and_then(Value::as_str).unwrap_or("");
                if is_legacy_no_annotations_tool(fg.workspace, t_name) {
                    continue;
                }
                let ann = t.get("annotations");
                let ro = ann
                    .and_then(|a| a.get("readOnlyHint"))
                    .and_then(Value::as_bool);
                let dest = ann
                    .and_then(|a| a.get("destructiveHint"))
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                if fg.items.iter().any(|it| it.mcp_tool == t_name) {
                    ensure!(
                        ro == Some(true) && !dest,
                        "{} tool '{}' expected readOnlyHint=true & destructiveHint=false, got {:?}",
                        fg.name,
                        t_name,
                        ann
                    );
                }
            }
            let _ = mcp.close()?;

            // For Chrome2Rust (FG-12), also verify `cache delete` dry-run (omitting --yes) makes 0 disk edits
            if fg.workspace == TargetWorkspace::Chrome2Rust {
                let tmp = TempDir::new()?;
                let cache_copy = tmp.path().join("cache2_entries");
                std::fs::create_dir_all(&cache_copy)?;
                let sample_src = cfg.fixtures.browser_dir.join("media/sample_exif.jpg");
                let sample_dst = cache_copy.join("f_000001");
                std::fs::copy(&sample_src, &sample_dst)?;
                let out = session
                    .run_cli(
                        TargetWorkspace::Chrome2Rust,
                        &["cache", "delete", &cache_copy.display().to_string()],
                    )?
                    .context("chrome2rust binary missing")?;
                assert_not_clap_usage_error("chrome2rust cache delete dry-run", &out)?;
                ensure!(
                    !out.stderr.contains("panicked at"),
                    "chrome2rust cache delete dry-run panicked"
                );
                ensure!(
                    sample_dst.is_file(),
                    "chrome2rust cache delete without --yes unexpectedly deleted {}",
                    sample_dst.display()
                );
                return Ok(CheckOutcome::Pass(
                    "chrome2rust read-only MCP annotations + cache delete without --yes (0 disk edits) verified"
                        .to_string(),
                ));
            }

            Ok(CheckOutcome::Pass(format!(
                "{} read-only MCP annotations verified (no mutating action exposed)",
                fg.name
            )))
        }
        Some(spec) => {
            let tool = listed
                .iter()
                .find(|t| t.get("name").and_then(Value::as_str) == Some(spec.tool_id))
                .with_context(|| {
                    format!(
                        "mutating MCP tool '{}' missing from tools/list",
                        spec.tool_id
                    )
                })?;
            let ann = tool.get("annotations").with_context(|| {
                format!("mutating MCP tool '{}' missing annotations", spec.tool_id)
            })?;
            ensure!(
                ann.get("destructiveHint").and_then(Value::as_bool) == Some(true)
                    && ann.get("readOnlyHint").and_then(Value::as_bool) != Some(true),
                "mutating tool '{}' annotations expected destructiveHint=true & readOnlyHint!=true, got {ann}",
                spec.tool_id
            );

            let fixture_path = item_fixture_path(&fg.items[0], &cfg.fixtures);
            let call_args = build_mutating_args(spec, &fixture_path);
            let resp = mcp.tools_call(spec.tool_id, call_args)?;
            let code = resp.pointer("/error/code").and_then(Value::as_i64);
            let msg = resp
                .pointer("/error/message")
                .and_then(Value::as_str)
                .unwrap_or("");
            ensure!(
                code == Some(-32003),
                "mutating tool '{}' under ReadOnlyOnly policy expected JSON-RPC -32003, got {resp}",
                spec.tool_id
            );
            ensure!(
                msg.to_ascii_uppercase().contains("SAFETY REFUSAL")
                    || msg.to_ascii_lowercase().contains("read-only")
                    || msg.to_ascii_lowercase().contains("readonly"),
                "mutating tool '{}' -32003 message missing policy context: {msg}",
                spec.tool_id
            );
            mcp.ping()?;
            let _ = mcp.close()?;

            // Also verify --dry-run-only policy: schema-invalid dry_run=true -> -32602,
            // malformed guap/rollback with dry_run=true -> -32602,
            // valid guap/rollback with dry_run=false -> -32003.
            let mut dry_args: Vec<&str> = spawn_args.to_vec();
            dry_args.push("--dry-run-only");
            let mut dry_mcp = McpSession::spawn(&bin, &dry_args, &env_refs)?;
            let dry_init = dry_mcp.initialize()?;
            assert_guap_rollback_capability(&dry_init, fg.name)?;

            let invalid_dry_args = build_invalid_mutating_args_for_schema(tool);
            let invalid_dry_resp = dry_mcp.tools_call(spec.tool_id, invalid_dry_args)?;
            assert_jsonrpc_error_code(
                &invalid_dry_resp,
                INVALID_PARAMS_CODE,
                &format!(
                    "{} --dry-run-only schema check on '{}'",
                    fg.name, spec.tool_id
                ),
            )?;

            let bad_rb =
                dry_mcp.guap_rollback(json!({ "snapshot": "malformed", "dry_run": true }))?;
            assert_jsonrpc_error_code(
                &bad_rb,
                INVALID_PARAMS_CODE,
                &format!("{} --dry-run-only malformed guap/rollback", fg.name),
            )?;

            let live_rb_denied = dry_mcp.guap_rollback(json!({
                "snapshot": {
                    "snapshot_id": "e2e-rb-probe-1",
                    "action": spec.tool_id,
                    "target": "e2e-target",
                    "captured_at_utc": "2026-12-01T00:00:00Z",
                    "before_state": {},
                    "restore_hint": "e2e probe",
                    "restorable": true
                },
                "dry_run": false
            }))?;
            assert_jsonrpc_error_code(
                &live_rb_denied,
                POLICY_DENIED_CODE,
                &format!("{} --dry-run-only guap/rollback dry_run=false", fg.name),
            )?;

            dry_mcp.ping()?;
            let _ = dry_mcp.close()?;
            Ok(CheckOutcome::Pass(format!(
                "MCP ReadOnlyOnly (-32003) & --dry-run-only schema (-32602) / guap/rollback gates verified on '{}'",
                spec.tool_id
            )))
        }
    }
}

pub(crate) fn build_invalid_mutating_args_for_schema(tool: &Value) -> Value {
    let mut obj = serde_json::Map::new();
    obj.insert("dry_run".to_string(), json!(true));
    let schema = tool.get("inputSchema").unwrap_or(&Value::Null);
    let has_required = schema
        .get("required")
        .and_then(Value::as_array)
        .is_some_and(|arr| !arr.is_empty());
    let rejects_additional =
        schema.get("additionalProperties").and_then(Value::as_bool) == Some(false);
    if has_required || rejects_additional {
        obj.insert("__bogus_e2e".to_string(), json!(1));
        return Value::Object(obj);
    }
    if let Some(props) = schema.get("properties").and_then(Value::as_object) {
        for (k, prop_schema) in props {
            if matches!(k.as_str(), "dry_run" | "confirm_destructive") {
                continue;
            }
            let bad_val = match prop_schema.get("type") {
                Some(Value::String(s)) => match s.as_str() {
                    "string" => json!(12345),
                    "integer" | "number" => json!("not_a_number"),
                    "boolean" => json!("not_a_bool"),
                    "array" => json!("not_an_array"),
                    "object" => json!("not_an_object"),
                    _ => continue,
                },
                Some(Value::Array(arr)) => {
                    let has = |t: &str| arr.iter().any(|v| v.as_str() == Some(t));
                    if !has("boolean") {
                        json!(false)
                    } else if !has("object") {
                        json!({})
                    } else if !has("array") {
                        json!([])
                    } else if !has("integer") && !has("number") {
                        json!(12345)
                    } else if !has("string") {
                        json!("__invalid_e2e_type")
                    } else {
                        continue;
                    }
                }
                _ => continue,
            };
            obj.insert(k.clone(), bad_val);
            return Value::Object(obj);
        }
    }
    obj.insert("__bogus_e2e".to_string(), json!(1));
    Value::Object(obj)
}

pub(crate) fn is_xml_ncname_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-')
}

pub(crate) fn strip_redacted_keymaterial_tags(lower: &str) -> String {
    const OPEN_NO_PREFIX: &str = "<keymaterial>[redacted]</keymaterial>";
    let bytes = lower.as_bytes();
    let mut out = String::with_capacity(lower.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if lower[i..].starts_with(OPEN_NO_PREFIX) {
            i += OPEN_NO_PREFIX.len();
            continue;
        }
        if bytes[i] == b'<' {
            let after_lt = i + 1;
            let mut colon = after_lt;
            while colon < bytes.len() && is_xml_ncname_char(bytes[colon]) {
                colon += 1;
            }
            if colon > after_lt && colon < bytes.len() && bytes[colon] == b':' {
                let prefix = &lower[after_lt..colon];
                let expected = format!("<{prefix}:keymaterial>[redacted]</{prefix}:keymaterial>");
                if lower[i..].starts_with(&expected) {
                    i += expected.len();
                    continue;
                }
            }
        }
        let ch = lower[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

pub(crate) fn check_no_r4_secret_leak(label: &str, text: &str) -> anyhow::Result<()> {
    const R4_PSK: &str = "GuapTestWpa2Key!2026";
    ensure!(
        !text.contains(R4_PSK),
        "R4 secret leak detected in {label}: literal PSK must be redacted"
    );
    let lower = text.to_ascii_lowercase();
    ensure!(
        !lower.contains("wlan_profile_get_plaintext_key"),
        "R4 secret leak detected in {label}: forbidden WLAN_PROFILE_GET_PLAINTEXT_KEY marker"
    );
    let cleaned_lower = strip_redacted_keymaterial_tags(&lower);
    ensure!(
        !cleaned_lower.contains("<keymaterial") && !cleaned_lower.contains("keymaterial"),
        "R4 secret leak detected in {label}: unredacted keyMaterial element/field"
    );
    Ok(())
}

pub(crate) fn verify_net2rust_radio_r4_redaction(
    label_prefix: &str,
    fg: &FeatureGroupDef,
    cfg: &TierRunConfig,
    session: &mut WorkspaceSession,
) -> anyhow::Result<()> {
    let bin = session
        .resolve_binary(fg.workspace)?
        .context("net2rust binary missing")?;
    let (spawn_args, envs_owned) = mcp_spawn_args_and_env(fg.workspace, None);
    let env_refs: Vec<(&str, &str)> = envs_owned.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let mut mcp = McpSession::spawn(&bin, spawn_args, &env_refs)?;
    mcp.initialize()?;

    // Probe both FG23_ITEMS[0] (radio.wifi-info) and FG23_ITEMS[4] (radio.wifi-profiles / ManageWirelessNetworks)
    for item_idx in [0usize, 4usize] {
        let it = &fg.items[item_idx];
        let out_dir = TempDir::new()?;
        let args = build_cli_readonly_args(it, &cfg.fixtures, Some(out_dir.path()), None)?;
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let cli_out = session
            .run_cli(fg.workspace, &refs)?
            .context("net2rust binary missing")?;
        assert_not_clap_usage_error(&format!("{label_prefix} {}", it.mcp_tool), &cli_out)?;
        ensure!(
            cli_out.success(),
            "{label_prefix} CLI ({}) failed: {}",
            it.mcp_tool,
            truncate_preview(&cli_out.stderr, 200)
        );
        let _ = verify_cli_json_output(&cli_out.stdout, it)?;
        check_no_r4_secret_leak(
            &format!("{label_prefix} CLI stdout JSON ({})", it.mcp_tool),
            &cli_out.stdout,
        )?;

        let csv_str = verify_suite_export_and_custody(fg, item_idx, cfg, session)?;
        check_no_r4_secret_leak(
            &format!("{label_prefix} exported CSV ({})", it.mcp_tool),
            &csv_str,
        )?;

        let mcp_args = build_mcp_readonly_args(it, &cfg.fixtures)?;
        let resp = mcp.tools_call(it.mcp_tool, mcp_args)?;
        let text = assert_tool_call_ok(&resp, it.mcp_tool)?;
        let _ = verify_mcp_json_output(&text, it.mcp_tool, it.expects_nonempty_rows)?;
        check_no_r4_secret_leak(&format!("{label_prefix} MCP {}", it.mcp_tool), &text)?;
    }

    let _ = mcp.close()?;
    Ok(())
}

pub(crate) fn run_tier3_pairwise(
    id: &str,
    chk: &CatalogCheckDef,
    cfg: &TierRunConfig,
    session: &mut WorkspaceSession,
) -> anyhow::Result<CheckOutcome> {
    match id {
        "T3-01" | "T3-02" | "T3-03" | "T3-04" | "T3-05" | "T3-06" | "T3-07" | "T3-08" => {
            if cfg.skip_cargo_build {
                return Ok(CheckOutcome::Skip(format!(
                    "{id}: guap-kit runtime cargo test skipped because skip_cargo_build=true"
                )));
            }
            match id {
                "T3-01" => {
                    let n1 = run_guap_kit_cargo_test_checked(
                        session,
                        &[
                            "test",
                            "--offline",
                            "-p",
                            "guap-table",
                            "--test",
                            "synthetic_10k",
                            "guap_query_10k_expressions",
                        ],
                        1,
                    )?;
                    let n2 = run_guap_kit_cargo_test_checked(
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
                        "T3-01 guap-table GuapQuery & query tests passed ({n1}+{n2})"
                    )))
                }
                "T3-02" => {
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
                        "T3-02 guap-table TableTextCompare diff passed ({n})"
                    )))
                }
                "T3-03" => {
                    let n1 = run_guap_kit_cargo_test_checked(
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
                    let n2 = run_guap_kit_cargo_test_checked(
                        session,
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
                    )?;
                    Ok(CheckOutcome::Pass(format!(
                        "T3-03 guap-export CSV/TSV formula neutralization passed ({n1}+{n2})"
                    )))
                }
                "T3-04" => {
                    let n = run_guap_kit_cargo_test_checked(
                        session,
                        &[
                            "test",
                            "--offline",
                            "-p",
                            "guap-export",
                            "--test",
                            "export_and_merkle",
                        ],
                        6,
                    )?;
                    Ok(CheckOutcome::Pass(format!(
                        "T3-04 guap-export 7-format + Merkle CustodyManifest passed ({n})"
                    )))
                }
                "T3-05" => {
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
                        "T3-05 guap-gui-win32 25k TableProvider state passed ({n})"
                    )))
                }
                "T3-06" => {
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
                        "T3-06 guap-gui-iced 25k IcedDataGrid state passed ({n})"
                    )))
                }
                "T3-07" => {
                    let n1 = run_guap_kit_cargo_test_checked(
                        session,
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
                            "tools_list_annotations_and_table_provider_query",
                        ],
                        1,
                    )?;
                    Ok(CheckOutcome::Pass(format!(
                        "T3-07 guap-mcp ReadOnlyOnly -32003 policy gate passed ({n1}+{n2})"
                    )))
                }
                "T3-08" => {
                    let n = run_guap_kit_cargo_test_checked(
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
                    Ok(CheckOutcome::Pass(format!(
                        "T3-08 guap-mcp AllowMutating confirm_destructive & dry_run passed ({n})"
                    )))
                }
                _ => unreachable!(),
            }
        }
        "T3-15" => {
            let fg = fg_for_check(chk)?;
            if let Err(skip) = require_domain_binary(fg.workspace, session)? {
                return Ok(skip);
            }
            let _unified_csv = verify_suite_export_and_custody(fg, 13, cfg, session)?;
            let _exif_csv = verify_suite_export_and_custody(fg, 19, cfg, session)?;
            Ok(CheckOutcome::Pass(
                "T3-15 chrome2rust unified multi-browser history + EXIF carve CSV & Merkle custody manifest verified"
                    .to_string(),
            ))
        }
        "T3-27" => {
            let fg = fg_for_check(chk)?;
            if let Err(skip) = require_domain_binary(fg.workspace, session)? {
                return Ok(skip);
            }
            verify_net2rust_radio_r4_redaction("T3-27", fg, cfg, session)?;
            match verify_suite_mutating_gate(fg, cfg, session)? {
                CheckOutcome::Pass(gate_msg) => Ok(CheckOutcome::Pass(format!(
                    "T3-27 net2rust WiFi PSK redacted across CLI JSON, CSV export, and MCP (radio.wifi-info & radio.wifi-profiles); {gate_msg}"
                ))),
                skip @ CheckOutcome::Skip(_) => Ok(skip),
            }
        }
        "T3-35" => run_ecosystem_tier3_guap(session),
        "T3-36" => run_ecosystem_tier3_robocopy(session),
        "T3-37" => run_ecosystem_tier3_mail2mail(cfg, session),
        _ => {
            let fg = fg_for_check(chk)?;
            verify_suite_mutating_gate(fg, cfg, session)
        }
    }
}

pub(crate) fn find_python_exe() -> Option<String> {
    for cand in ["python3", "python"] {
        if Command::new(cand)
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
        {
            return Some(cand.to_string());
        }
    }
    None
}

pub(crate) fn run_python_script(
    script: &Path,
    args: &[&str],
    cwd: &Path,
) -> anyhow::Result<Option<crate::workspace::CommandOutput>> {
    let Some(py) = find_python_exe() else {
        return Ok(None);
    };
    let mut cmd = Command::new(&py);
    cmd.current_dir(cwd).arg(script).args(args);
    let out = run_command_with_timeout(&mut cmd, CLI_TIMEOUT)?;
    Ok(Some(out))
}

pub(crate) fn spawn_mail2mail_mcp(ws_dir: &Path) -> anyhow::Result<Option<McpSession>> {
    let Some(py) = find_python_exe() else {
        return Ok(None);
    };
    let script = ws_dir.join("mail2mcp.py");
    ensure!(
        script.is_file(),
        "mail2mail missing mail2mcp.py at {}",
        script.display()
    );
    let script_str = script.display().to_string();
    let sess = McpSession::spawn(Path::new(&py), &[script_str.as_str()], &[])?;
    Ok(Some(sess))
}

pub(crate) fn validate_mcp_tool_array(
    tools: &[Value],
    expected_count: usize,
    suite_label: &str,
) -> anyhow::Result<BTreeMap<String, Value>> {
    ensure!(
        tools.len() == expected_count,
        "{suite_label} expected {expected_count} MCP tools, got {}",
        tools.len()
    );
    let mut map = BTreeMap::new();
    for tool in tools {
        let name = tool
            .get("name")
            .and_then(Value::as_str)
            .with_context(|| format!("{suite_label} tool entry missing 'name': {tool}"))?;
        ensure!(
            tool.get("description").and_then(Value::as_str).is_some(),
            "{suite_label} tool '{name}' missing description"
        );
        ensure!(
            tool.pointer("/inputSchema/type").and_then(Value::as_str) == Some("object"),
            "{suite_label} tool '{name}' inputSchema.type != \"object\""
        );
        let ann = tool
            .get("annotations")
            .and_then(Value::as_object)
            .with_context(|| format!("{suite_label} tool '{name}' missing annotations"))?;
        ensure!(
            ann.get("readOnlyHint").and_then(Value::as_bool).is_some()
                && ann
                    .get("destructiveHint")
                    .and_then(Value::as_bool)
                    .is_some(),
            "{suite_label} tool '{name}' missing readOnlyHint/destructiveHint booleans"
        );
        map.insert(name.to_string(), tool.clone());
    }
    Ok(map)
}

pub(crate) fn run_ecosystem_manifest_check(
    chk: &CatalogCheckDef,
    cfg: &TierRunConfig,
    session: &mut WorkspaceSession,
) -> anyhow::Result<CheckOutcome> {
    let fg = fg_for_check(chk)?;
    let ws_dir = session.workspace_dir(fg.workspace);

    for rel in ["metadata.json", "mcp.json", "LICENSE", "SECURITY.md"] {
        let p = ws_dir.join(rel);
        ensure!(p.is_file(), "{} missing {}", fg.name, p.display());
    }
    let meta_val: Value = serde_json::from_slice(&std::fs::read(ws_dir.join("metadata.json"))?)
        .with_context(|| format!("{} metadata.json is not valid JSON", fg.name))?;
    ensure!(
        meta_val.is_object(),
        "{} metadata.json must be a JSON object",
        fg.name
    );
    let mcp_val: Value = serde_json::from_slice(&std::fs::read(ws_dir.join("mcp.json"))?)
        .with_context(|| format!("{} mcp.json is not valid JSON", fg.name))?;
    ensure!(
        mcp_val.is_object(),
        "{} mcp.json must be a JSON object",
        fg.name
    );

    if fg.workspace == TargetWorkspace::Mail2Mail {
        ensure!(
            ws_dir.join("pyproject.toml").is_file() && ws_dir.join("mail2mcp.py").is_file(),
            "mail2mail missing pyproject.toml or mail2mcp.py"
        );
        return Ok(CheckOutcome::Pass(
            "mail2mail pyproject.toml, mail2mcp.py, metadata.json, mcp.json, LICENSE, SECURITY.md verified"
                .to_string(),
        ));
    }

    let cargo_toml = std::fs::read_to_string(ws_dir.join("Cargo.toml"))
        .with_context(|| format!("missing {}/Cargo.toml", ws_dir.display()))?;
    ensure!(
        cargo_toml.contains("[workspace]"),
        "{}/Cargo.toml missing [workspace] table",
        ws_dir.display()
    );
    if !cfg.skip_cargo_build {
        let crate_toml = ws_dir
            .join("crates")
            .join(fg.domain_crate)
            .join("Cargo.toml");
        if crate_toml.is_file() {
            let needs_test_support = fg.domain_crate == "winctl2rust-cmd"
                && std::fs::read_to_string(&crate_toml).is_ok_and(|s| s.contains("test-support"));
            let test_args: Vec<&str> = if needs_test_support {
                vec![
                    "test",
                    "--offline",
                    "-p",
                    fg.domain_crate,
                    "--features",
                    "test-support",
                ]
            } else {
                vec!["test", "--offline", "-p", fg.domain_crate]
            };
            let out = session.run_cargo_cached(&ws_dir, &test_args)?;
            ensure!(
                out.success(),
                "{} cargo test --offline -p {} failed: {}",
                fg.name,
                fg.domain_crate,
                truncate_preview(&out.stderr, 350)
            );
            return Ok(CheckOutcome::Pass(format!(
                "{} manifests + cargo test --offline -p {} passed",
                fg.name, fg.domain_crate
            )));
        }
    }
    Ok(CheckOutcome::Pass(format!(
        "{} Cargo.toml, metadata.json, mcp.json, LICENSE, SECURITY.md verified",
        fg.name
    )))
}

pub(crate) fn run_ecosystem_help_check(
    chk: &CatalogCheckDef,
    session: &mut WorkspaceSession,
) -> anyhow::Result<CheckOutcome> {
    let fg = fg_for_check(chk)?;
    match fg.workspace {
        TargetWorkspace::Guap => {
            if let Err(skip) = require_domain_binary(TargetWorkspace::Guap, session)? {
                return Ok(skip);
            }
            let help = session
                .cached_help(TargetWorkspace::Guap)?
                .context("missing guap --help output")?;
            for tok in ["status", "runbook", "custody", "bundle", "mcp"] {
                ensure!(
                    help_contains_subcommand_token(&help, tok),
                    "guap --help missing subcommand '{tok}'"
                );
            }
            Ok(CheckOutcome::Pass(
                "guap --help discovered status, runbook, custody, bundle, and mcp".to_string(),
            ))
        }
        TargetWorkspace::Robocopy2Rust => {
            if let Err(skip) = require_domain_binary(TargetWorkspace::Robocopy2Rust, session)? {
                return Ok(skip);
            }
            let help = session
                .cached_help(TargetWorkspace::Robocopy2Rust)?
                .context("missing robocopy2rust --help output")?;
            for tok in ["presets", "build", "parse", "decode", "mcp"] {
                ensure!(
                    help_contains_subcommand_token(&help, tok),
                    "robocopy2rust --help missing subcommand '{tok}'"
                );
            }
            Ok(CheckOutcome::Pass(
                "robocopy2rust --help discovered presets, build, parse, decode, and mcp"
                    .to_string(),
            ))
        }
        TargetWorkspace::Mail2Mail => {
            let ws_dir = session.workspace_dir(TargetWorkspace::Mail2Mail);
            let script = ws_dir.join("mail2mcp.py");
            let Some(out) = run_python_script(&script, &["--help"], &ws_dir)? else {
                return Ok(CheckOutcome::Skip(
                    "python3/python not found on PATH; skipping mail2mail --help".to_string(),
                ));
            };
            ensure!(
                out.success(),
                "mail2mcp.py --help failed: {}",
                truncate_preview(&out.stderr, 250)
            );
            ensure!(
                out.stdout.contains("--tools") && out.stdout.contains("--allow-mutating"),
                "mail2mcp.py --help missing --tools / --allow-mutating flags"
            );
            Ok(CheckOutcome::Pass(
                "mail2mail mail2mcp.py --help discovered --tools and --allow-mutating".to_string(),
            ))
        }
        other => bail!("unexpected ecosystem workspace {other:?}"),
    }
}

pub(crate) fn run_ecosystem_mcp_tools_check(
    chk: &CatalogCheckDef,
    session: &mut WorkspaceSession,
) -> anyhow::Result<CheckOutcome> {
    let fg = fg_for_check(chk)?;
    match fg.workspace {
        TargetWorkspace::Guap => {
            if let Err(skip) = require_domain_binary(TargetWorkspace::Guap, session)? {
                return Ok(skip);
            }
            let tmp = TempDir::new()?;
            let state_str = tmp.path().join("state").display().to_string();
            let out = session
                .run_cli(
                    TargetWorkspace::Guap,
                    &["--offline", "--state-dir", &state_str, "mcp", "--tools"],
                )?
                .context("guap binary missing")?;
            ensure!(
                out.success(),
                "guap mcp --tools failed: {}",
                truncate_preview(&out.stderr, 250)
            );
            let tools: Vec<Value> = serde_json::from_str(&out.stdout)
                .context("guap mcp --tools stdout is not JSON array")?;
            let compact_len = serde_json::to_string(&tools)?.len();
            ensure!(
                compact_len < 4800,
                "guap 6 meta-tools exceeded compact prompt budget: {compact_len} bytes"
            );
            let map = validate_mcp_tool_array(&tools, 6, "guap")?;
            for expected in [
                "guap_host_summary",
                "guap_find_tools",
                "guap_call_readonly",
                "guap_run_runbook",
                "guap_stage_fix",
                "guap_manage_schedule",
            ] {
                ensure!(
                    map.contains_key(expected),
                    "guap mcp --tools missing meta-tool '{expected}'"
                );
            }
            Ok(CheckOutcome::Pass(format!(
                "guap mcp --tools validated 6 annotated meta-tools ({compact_len} compact bytes)"
            )))
        }
        TargetWorkspace::Robocopy2Rust => {
            if let Err(skip) = require_domain_binary(TargetWorkspace::Robocopy2Rust, session)? {
                return Ok(skip);
            }
            let tools = session
                .cached_mcp_tools(TargetWorkspace::Robocopy2Rust)?
                .context("missing robocopy2rust mcp --tools output")?;
            let map = validate_mcp_tool_array(&tools, 9, "robocopy2rust")?;
            for ro in ["robocopy2rust_environment", "robocopy2rust_presets"] {
                let tool = map.get(ro).with_context(|| format!("missing {ro}"))?;
                ensure!(
                    tool.pointer("/annotations/readOnlyHint")
                        .and_then(Value::as_bool)
                        == Some(true),
                    "robocopy2rust '{ro}' readOnlyHint != true"
                );
            }
            for mut_t in ["robocopy2rust_run", "robocopy2rust_profiles"] {
                let tool = map.get(mut_t).with_context(|| format!("missing {mut_t}"))?;
                ensure!(
                    tool.pointer("/annotations/readOnlyHint")
                        .and_then(Value::as_bool)
                        == Some(false)
                        && tool
                            .pointer("/annotations/destructiveHint")
                            .and_then(Value::as_bool)
                            == Some(true),
                    "robocopy2rust '{mut_t}' expected readOnlyHint=false, destructiveHint=true"
                );
            }
            Ok(CheckOutcome::Pass(
                "robocopy2rust mcp --tools validated 9 annotated tools".to_string(),
            ))
        }
        TargetWorkspace::Mail2Mail => {
            let ws_dir = session.workspace_dir(TargetWorkspace::Mail2Mail);
            let script = ws_dir.join("mail2mcp.py");
            let Some(out) = run_python_script(&script, &["--tools"], &ws_dir)? else {
                return Ok(CheckOutcome::Skip(
                    "python3/python not found on PATH; skipping mail2mail --tools".to_string(),
                ));
            };
            ensure!(
                out.success(),
                "mail2mcp.py --tools failed: {}",
                truncate_preview(&out.stderr, 250)
            );
            let tools: Vec<Value> = serde_json::from_str(&out.stdout)
                .context("mail2mcp.py --tools stdout is not JSON array")?;
            let map = validate_mcp_tool_array(&tools, 8, "mail2mail")?;
            for ro in [
                "mail2mail_info",
                "mail2mail_sniff",
                "mail2mail_audit",
                "mail2mail_validate",
            ] {
                let tool = map.get(ro).with_context(|| format!("missing {ro}"))?;
                ensure!(
                    tool.pointer("/annotations/readOnlyHint")
                        .and_then(Value::as_bool)
                        == Some(true),
                    "mail2mail '{ro}' readOnlyHint != true"
                );
            }
            for mut_t in [
                "mail2mail_convert",
                "mail2mail_split",
                "mail2mail_batch",
                "mail2mail_export_csv",
            ] {
                let tool = map.get(mut_t).with_context(|| format!("missing {mut_t}"))?;
                ensure!(
                    tool.pointer("/annotations/readOnlyHint")
                        .and_then(Value::as_bool)
                        == Some(false),
                    "mail2mail '{mut_t}' readOnlyHint != false"
                );
            }
            Ok(CheckOutcome::Pass(
                "mail2mail mail2mcp.py --tools validated 8 annotated tools".to_string(),
            ))
        }
        other => bail!("unexpected ecosystem workspace {other:?}"),
    }
}

pub(crate) fn run_ecosystem_mcp_readonly_check(
    chk: &CatalogCheckDef,
    cfg: &TierRunConfig,
    session: &mut WorkspaceSession,
) -> anyhow::Result<CheckOutcome> {
    let fg = fg_for_check(chk)?;
    match fg.workspace {
        TargetWorkspace::Guap => {
            let bin = match require_domain_binary(TargetWorkspace::Guap, session)? {
                Ok(b) => b,
                Err(skip) => return Ok(skip),
            };
            let tmp = TempDir::new()?;
            let state_str = tmp.path().join("state").display().to_string();
            let mut mcp =
                McpSession::spawn(&bin, &["--offline", "--state-dir", &state_str, "mcp"], &[])?;
            mcp.initialize()?;
            mcp.ping()?;
            let listed = mcp.tools_list()?;
            ensure!(listed.len() == 6, "guap tools/list expected 6 meta-tools");
            let summary = mcp.tools_call("guap_host_summary", json!({}))?;
            let summary_txt = assert_tool_call_ok(&summary, "guap_host_summary")?;
            let _: Value = serde_json::from_str(&summary_txt)?;
            let found = mcp.tools_call("guap_find_tools", json!({ "query": "process" }))?;
            let found_txt = assert_tool_call_ok(&found, "guap_find_tools")?;
            let _: Value = serde_json::from_str(&found_txt)?;
            let _ = mcp.close()?;
            Ok(CheckOutcome::Pass(
                "guap MCP 2024-11-05 initialize/ping/tools/list/call verified".to_string(),
            ))
        }
        TargetWorkspace::Robocopy2Rust => {
            let bin = match require_domain_binary(TargetWorkspace::Robocopy2Rust, session)? {
                Ok(b) => b,
                Err(skip) => return Ok(skip),
            };
            let mut mcp = McpSession::spawn(&bin, &["mcp"], &[])?;
            mcp.initialize()?;
            mcp.ping()?;
            let listed = mcp.tools_list()?;
            ensure!(
                listed.len() == 9,
                "robocopy2rust tools/list expected 9 tools"
            );
            for (tool, args) in [
                ("robocopy2rust_environment", json!({})),
                ("robocopy2rust_presets", json!({})),
                ("robocopy2rust_decode_exit_code", json!({ "code": 1 })),
            ] {
                let resp = mcp.tools_call(tool, args)?;
                let txt = assert_tool_call_ok(&resp, tool)?;
                let _: Value = serde_json::from_str(&txt)?;
            }
            let _ = mcp.close()?;
            Ok(CheckOutcome::Pass(
                "robocopy2rust MCP 2024-11-05 initialize/ping/tools/list/call verified".to_string(),
            ))
        }
        TargetWorkspace::Mail2Mail => {
            let ws_dir = session.workspace_dir(TargetWorkspace::Mail2Mail);
            let Some(mut mcp) = spawn_mail2mail_mcp(&ws_dir)? else {
                return Ok(CheckOutcome::Skip(
                    "python3/python not found on PATH; skipping mail2mail MCP check".to_string(),
                ));
            };
            mcp.initialize()?;
            mcp.ping()?;
            let listed = mcp.tools_list()?;
            ensure!(listed.len() == 8, "mail2mail tools/list expected 8 tools");
            let info_resp = mcp.tools_call("mail2mail_info", json!({}))?;
            let info_txt = assert_tool_call_ok(&info_resp, "mail2mail_info")?;
            let _: Value = serde_json::from_str(&info_txt)?;
            let eml_path = cfg.fixtures.mail_dir.join("sample_attachment.eml");
            let sniff_resp = mcp.tools_call(
                "mail2mail_sniff",
                json!({ "path": eml_path.display().to_string() }),
            )?;
            let sniff_txt = assert_tool_call_ok(&sniff_resp, "mail2mail_sniff")?;
            let sniff_val: Value = serde_json::from_str(&sniff_txt)?;
            ensure!(
                sniff_val.get("format").and_then(Value::as_str) == Some("EML"),
                "mail2mail_sniff expected format=EML, got {sniff_val}"
            );
            let _ = mcp.close()?;
            Ok(CheckOutcome::Pass(
                "mail2mail MCP 2024-11-05 initialize/ping/info/sniff verified".to_string(),
            ))
        }
        other => bail!("unexpected ecosystem workspace {other:?}"),
    }
}
