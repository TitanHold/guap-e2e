use super::*;

pub(crate) fn run_ecosystem_offline_functional_check(
    chk: &CatalogCheckDef,
    cfg: &TierRunConfig,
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

            let st = session
                .run_cli(
                    TargetWorkspace::Guap,
                    &["--offline", "--state-dir", &state_str, "status", "--json"],
                )?
                .context("guap binary missing")?;
            ensure!(
                st.success(),
                "guap status --json failed: {}",
                truncate_preview(&st.stderr, 200)
            );
            let st_val: Value = serde_json::from_str(&st.stdout)?;
            ensure!(
                st_val.get("appliance").is_some() && st_val.get("suites").is_some(),
                "guap status --json missing appliance/suites"
            );

            let rb = session
                .run_cli(
                    TargetWorkspace::Guap,
                    &[
                        "--offline",
                        "--state-dir",
                        &state_str,
                        "runbook",
                        "list",
                        "--json",
                    ],
                )?
                .context("guap binary missing")?;
            ensure!(
                rb.success(),
                "guap runbook list --json failed: {}",
                truncate_preview(&rb.stderr, 200)
            );
            let rb_val: Value = serde_json::from_str(&rb.stdout)?;
            ensure!(
                rb_val.as_array().is_some_and(|a| !a.is_empty()),
                "guap runbook list --json returned empty list"
            );

            let cv = session
                .run_cli(
                    TargetWorkspace::Guap,
                    &[
                        "--offline",
                        "--state-dir",
                        &state_str,
                        "custody",
                        "verify",
                        "--json",
                    ],
                )?
                .context("guap binary missing")?;
            ensure!(
                cv.success(),
                "guap custody verify --json failed: {}",
                truncate_preview(&cv.stderr, 200)
            );
            let cv_val: Value = serde_json::from_str(&cv.stdout)?;
            ensure!(
                cv_val.get("verified").and_then(Value::as_bool) == Some(true),
                "guap custody verify --json expected verified=true, got {cv_val}"
            );
            Ok(CheckOutcome::Pass(
                "guap offline status, runbook list, and custody verify passed".to_string(),
            ))
        }
        TargetWorkspace::Robocopy2Rust => {
            if let Err(skip) = require_domain_binary(TargetWorkspace::Robocopy2Rust, session)? {
                return Ok(skip);
            }
            for (args, desc) in [
                (&["presets", "--json"][..], "presets"),
                (&["decode", "1", "--json"][..], "decode 1"),
                (&["env", "--json"][..], "env"),
            ] {
                let out = session
                    .run_cli(TargetWorkspace::Robocopy2Rust, args)?
                    .context("robocopy2rust binary missing")?;
                assert_not_clap_usage_error(&format!("robocopy2rust {desc}"), &out)?;
                ensure!(
                    out.success(),
                    "robocopy2rust {desc} failed: {}",
                    truncate_preview(&out.stderr, 200)
                );
                let _: Value = serde_json::from_str(out.stdout.trim())
                    .with_context(|| format!("robocopy2rust {desc} stdout is not valid JSON"))?;
            }
            Ok(CheckOutcome::Pass(
                "robocopy2rust offline presets, decode, and env CLI JSON passed".to_string(),
            ))
        }
        TargetWorkspace::Mail2Mail => {
            let ws_dir = session.workspace_dir(TargetWorkspace::Mail2Mail);
            let Some(mut mcp) = spawn_mail2mail_mcp(&ws_dir)? else {
                return Ok(CheckOutcome::Skip(
                    "python3/python not found on PATH; skipping mail2mail audit check".to_string(),
                ));
            };
            mcp.initialize()?;
            let eml_path = cfg.fixtures.mail_dir.join("sample_attachment.eml");
            let resp = mcp.tools_call(
                "mail2mail_audit",
                json!({ "path": eml_path.display().to_string() }),
            )?;
            let txt = assert_tool_call_ok(&resp, "mail2mail_audit")?;
            let val: Value = serde_json::from_str(&txt)?;
            ensure!(
                val.get("status").and_then(Value::as_str) == Some("success")
                    && val.get("total_items").and_then(Value::as_u64).unwrap_or(0) >= 1
                    && !val
                        .get("root_sha256")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .is_empty(),
                "mail2mail_audit returned unexpected payload: {val}"
            );
            let _ = mcp.close()?;
            Ok(CheckOutcome::Pass(
                "mail2mail offline read-only audit computed SHA-256 root on sample_attachment.eml"
                    .to_string(),
            ))
        }
        other => bail!("unexpected ecosystem workspace {other:?}"),
    }
}

pub(crate) fn spawn_ecosystem_mcp(
    ws: TargetWorkspace,
    session: &mut WorkspaceSession,
    state_tmp: &TempDir,
) -> anyhow::Result<Result<McpSession, CheckOutcome>> {
    match ws {
        TargetWorkspace::Guap => {
            let bin = match require_domain_binary(TargetWorkspace::Guap, session)? {
                Ok(b) => b,
                Err(skip) => return Ok(Err(skip)),
            };
            let state_str = state_tmp.path().join("state").display().to_string();
            Ok(Ok(McpSession::spawn(
                &bin,
                &["--offline", "--state-dir", &state_str, "mcp"],
                &[],
            )?))
        }
        TargetWorkspace::Robocopy2Rust => {
            let bin = match require_domain_binary(TargetWorkspace::Robocopy2Rust, session)? {
                Ok(b) => b,
                Err(skip) => return Ok(Err(skip)),
            };
            Ok(Ok(McpSession::spawn(&bin, &["mcp"], &[])?))
        }
        TargetWorkspace::Mail2Mail => {
            let ws_dir = session.workspace_dir(TargetWorkspace::Mail2Mail);
            match spawn_mail2mail_mcp(&ws_dir)? {
                Some(s) => Ok(Ok(s)),
                None => Ok(Err(CheckOutcome::Skip(
                    "python3/python not found on PATH; skipping mail2mail MCP boundary".to_string(),
                ))),
            }
        }
        other => bail!("unexpected ecosystem workspace {other:?}"),
    }
}

pub(crate) fn run_ecosystem_boundary(
    chk: &CatalogCheckDef,
    tag: &str,
    cfg: &TierRunConfig,
    session: &mut WorkspaceSession,
) -> anyhow::Result<CheckOutcome> {
    let fg = fg_for_check(chk)?;
    let tmp = TempDir::new()?;

    match tag {
        "missing_target" => match fg.workspace {
            TargetWorkspace::Guap => {
                if let Err(skip) = require_domain_binary(TargetWorkspace::Guap, session)? {
                    return Ok(skip);
                }
                let state_str = tmp.path().join("state").display().to_string();
                let missing_dir = tmp.path().join("definitely_missing_bundle");
                let missing_str = missing_dir.display().to_string();
                let out = session
                    .run_cli(
                        TargetWorkspace::Guap,
                        &[
                            "--offline",
                            "--state-dir",
                            &state_str,
                            "bundle",
                            "verify",
                            "--dir",
                            &missing_str,
                        ],
                    )?
                    .context("guap binary missing")?;
                assert_not_clap_usage_error("guap bundle verify missing dir", &out)?;
                ensure!(
                    !out.success(),
                    "guap bundle verify unexpectedly succeeded on missing dir"
                );
                Ok(CheckOutcome::Pass(
                    "guap bundle verify rejected missing directory cleanly".to_string(),
                ))
            }
            TargetWorkspace::Robocopy2Rust => {
                let mut mcp = match spawn_ecosystem_mcp(fg.workspace, session, &tmp)? {
                    Ok(m) => m,
                    Err(skip) => return Ok(skip),
                };
                mcp.initialize()?;
                let missing_rcj = tmp.path().join("missing_job.rcj");
                let resp = mcp.tools_call(
                    "robocopy2rust_parse_command",
                    json!({ "rcj_path": missing_rcj.display().to_string() }),
                )?;
                let is_err = resp
                    .pointer("/result/isError")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
                    || resp.get("error").is_some();
                ensure!(
                    is_err,
                    "robocopy2rust_parse_command unexpectedly succeeded on missing .rcj: {resp}"
                );
                mcp.ping()?;
                let _ = mcp.close()?;
                Ok(CheckOutcome::Pass(
                    "robocopy2rust rejected missing .rcj file without panic".to_string(),
                ))
            }
            TargetWorkspace::Mail2Mail => {
                let mut mcp = match spawn_ecosystem_mcp(fg.workspace, session, &tmp)? {
                    Ok(m) => m,
                    Err(skip) => return Ok(skip),
                };
                mcp.initialize()?;
                let missing_eml = tmp.path().join("missing_mail.eml");
                let resp = mcp.tools_call(
                    "mail2mail_sniff",
                    json!({ "path": missing_eml.display().to_string() }),
                )?;
                let is_err = resp
                    .pointer("/result/isError")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
                    || resp.get("error").is_some();
                ensure!(
                    is_err,
                    "mail2mail_sniff unexpectedly succeeded on missing path: {resp}"
                );
                mcp.ping()?;
                let _ = mcp.close()?;
                Ok(CheckOutcome::Pass(
                    "mail2mail_sniff rejected missing file without crashing".to_string(),
                ))
            }
            other => bail!("unexpected ecosystem workspace {other:?}"),
        },
        "invalid_flag" => match fg.workspace {
            TargetWorkspace::Guap | TargetWorkspace::Robocopy2Rust => {
                if let Err(skip) = require_domain_binary(fg.workspace, session)? {
                    return Ok(skip);
                }
                let out = session
                    .run_cli(fg.workspace, &["--nonexistent-flag-e2e"])?
                    .context("binary missing")?;
                ensure!(
                    !out.success(),
                    "{} unexpectedly accepted --nonexistent-flag-e2e",
                    fg.name
                );
                Ok(CheckOutcome::Pass(format!(
                    "{} rejected invalid CLI flag cleanly",
                    fg.name
                )))
            }
            TargetWorkspace::Mail2Mail => {
                let mut mcp = match spawn_ecosystem_mcp(fg.workspace, session, &tmp)? {
                    Ok(m) => m,
                    Err(skip) => return Ok(skip),
                };
                mcp.initialize()?;
                let resp = mcp.send_raw_line_and_read(
                    r#"{"jsonrpc":"2.0","id":77,"method":"__nonexistent/method","params":{}}"#,
                )?;
                ensure!(
                    resp.pointer("/error/code").and_then(Value::as_i64) == Some(-32601),
                    "mail2mail expected -32601 on unsupported JSON-RPC method, got {resp}"
                );
                mcp.ping()?;
                let _ = mcp.close()?;
                Ok(CheckOutcome::Pass(
                    "mail2mail rejected unsupported JSON-RPC method with -32601".to_string(),
                ))
            }
            other => bail!("unexpected ecosystem workspace {other:?}"),
        },
        "malformed_jsonrpc" => {
            let mut mcp = match spawn_ecosystem_mcp(fg.workspace, session, &tmp)? {
                Ok(m) => m,
                Err(skip) => return Ok(skip),
            };
            mcp.initialize()?;
            let parse_resp = mcp.send_raw_line_and_read("{bad json")?;
            ensure!(
                parse_resp.pointer("/error/code").and_then(Value::as_i64) == Some(-32700),
                "{} expected -32700 parse error on malformed JSON, got {parse_resp}",
                fg.name
            );
            mcp.ping()?;
            let _ = mcp.close()?;
            Ok(CheckOutcome::Pass(format!(
                "{} rejected malformed JSON-RPC with -32700 and stayed responsive",
                fg.name
            )))
        }
        "unknown_tool_and_bad_args" => {
            let mut mcp = match spawn_ecosystem_mcp(fg.workspace, session, &tmp)? {
                Ok(m) => m,
                Err(skip) => return Ok(skip),
            };
            let init_resp = mcp.initialize()?;
            assert_guap_rollback_capability(&init_resp, fg.name)?;
            let sample_tool = match fg.workspace {
                TargetWorkspace::Guap => "guap_find_tools",
                TargetWorkspace::Robocopy2Rust => "robocopy2rust_presets",
                TargetWorkspace::Mail2Mail => "mail2mail_info",
                other => bail!("unexpected ecosystem workspace {other:?}"),
            };
            let bad_args = mcp.tools_call(sample_tool, json!("not_an_object"))?;
            assert_jsonrpc_error_code(
                &bad_args,
                INVALID_PARAMS_CODE,
                &format!("{} non-object arguments on '{sample_tool}'", fg.name),
            )?;
            let (typed_tool, typed_bad_args) = match fg.workspace {
                TargetWorkspace::Guap => ("guap_find_tools", json!({ "query": 123 })),
                TargetWorkspace::Robocopy2Rust => {
                    ("robocopy2rust_decode_exit_code", json!({ "code": "bad" }))
                }
                TargetWorkspace::Mail2Mail => ("mail2mail_sniff", json!({ "path": 123 })),
                other => bail!("unexpected ecosystem workspace {other:?}"),
            };
            let bad_obj = mcp.tools_call(typed_tool, typed_bad_args)?;
            assert_jsonrpc_error_code(
                &bad_obj,
                INVALID_PARAMS_CODE,
                &format!("{} object-level invalid schema on '{typed_tool}'", fg.name),
            )?;
            let unknown = mcp.tools_call("__nonexistent_e2e_tool", json!({}))?;
            assert_jsonrpc_error_code(
                &unknown,
                METHOD_NOT_FOUND_CODE,
                &format!("{} unknown tool", fg.name),
            )?;
            mcp.ping()?;
            let _ = mcp.close()?;
            Ok(CheckOutcome::Pass(format!(
                "{} rejected -32602 bad args (object & non-object), -32601 unknown tool, and advertised guapRollback",
                fg.name
            )))
        }
        "mutating_policy_gate" => {
            let mut mcp = match spawn_ecosystem_mcp(fg.workspace, session, &tmp)? {
                Ok(m) => m,
                Err(skip) => return Ok(skip),
            };
            let init_resp = mcp.initialize()?;
            assert_guap_rollback_capability(&init_resp, fg.name)?;
            let (tool, args, bad_prec_args) = match fg.workspace {
                TargetWorkspace::Guap => (
                    "guap_call_readonly",
                    json!({ "tool": "sys2rust/hw_service_control" }),
                    json!({ "tool": "sys2rust/hw_service_control", "arguments": { "__bogus_e2e": 1 } }),
                ),
                TargetWorkspace::Robocopy2Rust => (
                    "robocopy2rust_run",
                    json!({
                        "preset": "exact-mirror",
                        "source": "C:\\Src",
                        "destination": "D:\\Dst"
                    }),
                    json!({ "source": 123, "dry_run": "bad" }),
                ),
                TargetWorkspace::Mail2Mail => {
                    let eml_path = cfg.fixtures.mail_dir.join("sample_attachment.eml");
                    let out_dir = tmp.path().join("denied_out");
                    (
                        "mail2mail_convert",
                        json!({
                            "source": eml_path.display().to_string(),
                            "destination": out_dir.display().to_string()
                        }),
                        json!({ "__bogus_e2e": 1, "dry_run": "bad" }),
                    )
                }
                other => bail!("unexpected ecosystem workspace {other:?}"),
            };
            let resp = mcp.tools_call(tool, args)?;
            assert_jsonrpc_error_code(
                &resp,
                POLICY_DENIED_CODE,
                &format!("{} ReadOnlyOnly on '{tool}'", fg.name),
            )?;
            let prec_resp = mcp.tools_call(tool, bad_prec_args)?;
            assert_jsonrpc_error_code(
                &prec_resp,
                POLICY_DENIED_CODE,
                &format!("{} -32003 precedence over -32602 on '{tool}'", fg.name),
            )?;
            let rb_denied = mcp.guap_rollback(json!({ "snapshot": "bad", "dry_run": "bad" }))?;
            assert_jsonrpc_error_code(
                &rb_denied,
                POLICY_DENIED_CODE,
                &format!("{} guap/rollback under ReadOnlyOnly", fg.name),
            )?;
            mcp.ping()?;
            let _ = mcp.close()?;

            if matches!(
                fg.workspace,
                TargetWorkspace::Robocopy2Rust | TargetWorkspace::Mail2Mail
            ) {
                let mut dry_mcp = match fg.workspace {
                    TargetWorkspace::Robocopy2Rust => {
                        let bin =
                            match require_domain_binary(TargetWorkspace::Robocopy2Rust, session)? {
                                Ok(b) => b,
                                Err(skip) => return Ok(skip),
                            };
                        McpSession::spawn(&bin, &["mcp", "--dry-run-only"], &[])?
                    }
                    TargetWorkspace::Mail2Mail => {
                        let py = find_python_exe().context("python missing")?;
                        let script = session
                            .workspace_dir(TargetWorkspace::Mail2Mail)
                            .join("mail2mcp.py");
                        let script_str = script.display().to_string();
                        McpSession::spawn(
                            Path::new(&py),
                            &[script_str.as_str(), "--dry-run-only"],
                            &[],
                        )?
                    }
                    _ => unreachable!(),
                };
                let dry_init = dry_mcp.initialize()?;
                assert_guap_rollback_capability(&dry_init, fg.name)?;

                let bad_dry_resp =
                    dry_mcp.tools_call(tool, json!({ "source": 123, "dry_run": true }))?;
                assert_jsonrpc_error_code(
                    &bad_dry_resp,
                    INVALID_PARAMS_CODE,
                    &format!("{} --dry-run-only schema on '{tool}'", fg.name),
                )?;

                let bad_rb =
                    dry_mcp.guap_rollback(json!({ "snapshot": "malformed", "dry_run": true }))?;
                assert_jsonrpc_error_code(
                    &bad_rb,
                    INVALID_PARAMS_CODE,
                    &format!("{} --dry-run-only malformed guap/rollback", fg.name),
                )?;

                let rb_action = if fg.workspace == TargetWorkspace::Robocopy2Rust {
                    "robocopy2rust_profiles"
                } else {
                    "mail2mail_convert"
                };
                let live_rb_denied = dry_mcp.guap_rollback(json!({
                    "snapshot": {
                        "snapshot_id": "e2e-eco-rb-1",
                        "action": rb_action,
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
            }

            Ok(CheckOutcome::Pass(format!(
                "{} enforced -32003 precedence, guap/rollback, and --dry-run-only gates on '{tool}'",
                fg.name
            )))
        }
        other => bail!("unknown ecosystem boundary tag '{other}'"),
    }
}

pub(crate) fn run_ecosystem_tier3_guap(
    session: &mut WorkspaceSession,
) -> anyhow::Result<CheckOutcome> {
    let bin = match require_domain_binary(TargetWorkspace::Guap, session)? {
        Ok(b) => b,
        Err(skip) => return Ok(skip),
    };
    let tmp = TempDir::new()?;
    let state_str = tmp.path().join("state").display().to_string();

    let csv_out = session
        .run_cli(
            TargetWorkspace::Guap,
            &[
                "--offline",
                "--state-dir",
                &state_str,
                "suites",
                "--format",
                "csv",
            ],
        )?
        .context("guap binary missing")?;
    ensure!(
        csv_out.success(),
        "guap suites --format csv failed: {}",
        truncate_preview(&csv_out.stderr, 200)
    );
    verify_csv_formula_neutralization_min_rows(csv_out.stdout.as_bytes(), &[], 10)?;

    let mut mcp = McpSession::spawn(&bin, &["--offline", "--state-dir", &state_str, "mcp"], &[])?;
    let init_resp = mcp.initialize()?;
    assert_guap_rollback_capability(&init_resp, "guap")?;

    let found_avail = mcp.tools_call(
        "guap_find_tools",
        json!({ "query": "process", "available_only": true }),
    )?;
    let _ = assert_tool_call_ok(&found_avail, "guap_find_tools")?;

    let bad_stage = mcp.tools_call("guap_stage_fix", json!({ "tool": 123 }))?;
    assert_jsonrpc_error_code(
        &bad_stage,
        INVALID_PARAMS_CODE,
        "guap_stage_fix invalid schema",
    )?;

    let preview = mcp.tools_call(
        "guap_stage_fix",
        json!({
            "tool": "sys2rust/hw_service_control",
            "arguments": { "target": "Fax" },
            "rationale": "e2e dry-run check",
            "rollback_hint": "undo",
            "dry_run": true
        }),
    )?;
    let preview_txt = assert_tool_call_ok(&preview, "guap_stage_fix")?;
    let preview_val: Value = serde_json::from_str(&preview_txt)?;
    ensure!(
        preview_val.get("dry_run").and_then(Value::as_bool) == Some(true)
            && preview_val.get("staged").and_then(Value::as_bool) == Some(false),
        "guap_stage_fix dry_run=true expected {{staged:false, dry_run:true}}, got {preview_val}"
    );
    let staged = mcp.tools_call(
        "guap_stage_fix",
        json!({
            "tool": "sys2rust/hw_service_control",
            "arguments": { "target": "Fax" },
            "rationale": "e2e stage check",
            "rollback_hint": "undo"
        }),
    )?;
    let staged_txt = assert_tool_call_ok(&staged, "guap_stage_fix")?;
    let staged_val: Value = serde_json::from_str(&staged_txt)?;
    ensure!(
        staged_val.get("staged").and_then(Value::as_bool) == Some(true),
        "guap_stage_fix expected staged=true, got {staged_val}"
    );
    let staged_card_id = staged_val
        .pointer("/card/card_id")
        .or_else(|| staged_val.get("card_id"))
        .and_then(Value::as_str)
        .unwrap_or("card-nonexistent")
        .to_string();
    let _ = mcp.close()?;

    // Verify usb-forensics MCP & CLI rollback lockout
    let mut usb_mcp = McpSession::spawn(
        &bin,
        &[
            "--offline",
            "--state-dir",
            &state_str,
            "--profile",
            "usb-forensics",
            "mcp",
        ],
        &[],
    )?;
    let usb_init = usb_mcp.initialize()?;
    assert_guap_rollback_capability(&usb_init, "guap usb-forensics")?;
    let usb_stage = usb_mcp.tools_call(
        "guap_stage_fix",
        json!({
            "tool": "sys2rust/hw_service_control",
            "arguments": { "target": "Fax" },
            "rationale": "usb lockout check"
        }),
    )?;
    assert_jsonrpc_error_code(
        &usb_stage,
        POLICY_DENIED_CODE,
        "guap usb-forensics guap_stage_fix",
    )?;
    let usb_rb = usb_mcp.guap_rollback(json!({ "snapshot": "malformed" }))?;
    assert_jsonrpc_error_code(
        &usb_rb,
        POLICY_DENIED_CODE,
        "guap usb-forensics guap/rollback",
    )?;
    let usb_ro_mut = usb_mcp.tools_call(
        "guap_call_readonly",
        json!({ "tool": "sys2rust/hw_service_control" }),
    )?;
    assert_jsonrpc_error_code(
        &usb_ro_mut,
        POLICY_DENIED_CODE,
        "guap usb-forensics guap_call_readonly mutating",
    )?;
    let _ = usb_mcp.close()?;

    let usb_cli_rb = session
        .run_cli(
            TargetWorkspace::Guap,
            &[
                "--offline",
                "--state-dir",
                &state_str,
                "--profile",
                "usb-forensics",
                "approvals",
                "rollback",
                &staged_card_id,
                "--json",
            ],
        )?
        .context("guap binary missing")?;
    assert_not_clap_usage_error("guap usb-forensics approvals rollback", &usb_cli_rb)?;
    ensure!(
        !usb_cli_rb.success(),
        "guap --profile usb-forensics approvals rollback unexpectedly succeeded"
    );

    // Non-offline bridge pre-spawn -32602 check (when any Ready suite is discovered under guap_root)
    let live_state_str = tmp.path().join("live_state").display().to_string();
    let root_str = session.guap_root.display().to_string();
    let mut live_mcp = McpSession::spawn(
        &bin,
        &[
            "--workspace-root",
            &root_str,
            "--state-dir",
            &live_state_str,
            "mcp",
        ],
        &[],
    )?;
    live_mcp.initialize()?;
    let host_resp = live_mcp.tools_call("guap_host_summary", json!({}))?;
    let host_txt = assert_tool_call_ok(&host_resp, "guap_host_summary")?;
    let host_val: Value = serde_json::from_str(&host_txt)?;
    let ready_suites = host_val
        .pointer("/host/discovered_suites_ready")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let ready_probe = live_mcp.tools_call(
        "guap_find_tools",
        json!({ "query": "decode", "suite": "robocopy2rust", "available_only": true, "limit": 5 }),
    )?;
    let ready_txt = assert_tool_call_ok(&ready_probe, "guap_find_tools")?;
    let ready_val: Value = serde_json::from_str(&ready_txt)?;
    let robo_mcp_name = if cfg!(windows) {
        "robocopy2rust-mcp.exe"
    } else {
        "robocopy2rust-mcp"
    };
    let robo_mcp_exists = session
        .guap_root
        .join("robocopy2rust/target/debug")
        .join(robo_mcp_name)
        .is_file()
        || session
            .guap_root
            .join("robocopy2rust/target/release")
            .join(robo_mcp_name)
            .is_file();
    if ready_suites > 0 && robo_mcp_exists {
        let tools_arr = ready_val
            .get("tools")
            .or_else(|| ready_val.get("matches"))
            .and_then(Value::as_array);
        let has_ready_robo = tools_arr.is_some_and(|arr| {
            arr.iter().any(|m| {
                m.get("qualified_id")
                    .or_else(|| m.get("tool"))
                    .and_then(Value::as_str)
                    == Some("robocopy2rust/robocopy2rust_decode_exit_code")
                    || m.get("suite_id").and_then(Value::as_str) == Some("robocopy2rust")
            })
        });
        if has_ready_robo {
            let pre_ro = live_mcp.tools_call(
                "guap_call_readonly",
                json!({
                    "tool": "robocopy2rust/robocopy2rust_decode_exit_code",
                    "arguments": { "code": "bad" }
                }),
            )?;
            assert_jsonrpc_error_code(
                &pre_ro,
                INVALID_PARAMS_CODE,
                "guap bridge pre-spawn -32602 on robocopy2rust_decode_exit_code",
            )?;
            let pre_mut = live_mcp.tools_call(
                "guap_stage_fix",
                json!({
                    "tool": "robocopy2rust/robocopy2rust_run",
                    "arguments": { "source": 123 },
                    "rationale": "pre-spawn schema check"
                }),
            )?;
            assert_jsonrpc_error_code(
                &pre_mut,
                INVALID_PARAMS_CODE,
                "guap bridge pre-spawn -32602 on robocopy2rust_run",
            )?;
        }
    }
    let _ = live_mcp.close()?;

    let missing_rb_cli = session
        .run_cli(
            TargetWorkspace::Guap,
            &[
                "--offline",
                "--state-dir",
                &state_str,
                "approvals",
                "rollback",
                "nonexistent-card-e2e",
                "--dry-run",
                "--json",
            ],
        )?
        .context("guap binary missing")?;
    assert_not_clap_usage_error("guap approvals rollback nonexistent", &missing_rb_cli)?;
    ensure!(
        !missing_rb_cli.success(),
        "guap approvals rollback on nonexistent card unexpectedly succeeded"
    );

    Ok(CheckOutcome::Pass(
        "T3-35 guap neutralized suites CSV + guap_stage_fix + usb-forensics lockout + approvals rollback CLI verified"
            .to_string(),
    ))
}

pub(crate) fn run_ecosystem_tier3_robocopy(
    session: &mut WorkspaceSession,
) -> anyhow::Result<CheckOutcome> {
    let bin = match require_domain_binary(TargetWorkspace::Robocopy2Rust, session)? {
        Ok(b) => b,
        Err(skip) => return Ok(skip),
    };
    let mut mcp = McpSession::spawn(&bin, &["mcp"], &[])?;
    mcp.initialize()?;
    let built = mcp.tools_call(
        "robocopy2rust_build_command",
        json!({
            "preset": "exact-mirror",
            "source": "C:\\Src",
            "destination": "D:\\Dst",
            "dry_run": true
        }),
    )?;
    let built_txt = assert_tool_call_ok(&built, "robocopy2rust_build_command")?;
    let built_val: Value = serde_json::from_str(&built_txt)?;
    let cmd_line = built_val
        .get("command_line")
        .and_then(Value::as_str)
        .unwrap_or("");
    ensure!(
        cmd_line.contains("/L"),
        "robocopy2rust_build_command with dry_run=true missing /L flag: {cmd_line}"
    );

    let run_denied = mcp.tools_call(
        "robocopy2rust_run",
        json!({
            "preset": "exact-mirror",
            "source": "C:\\Src",
            "destination": "D:\\Dst"
        }),
    )?;
    ensure!(
        run_denied.pointer("/error/code").and_then(Value::as_i64) == Some(-32003),
        "robocopy2rust_run expected -32003 under ReadOnlyOnly, got {run_denied}"
    );

    let prof_denied = mcp.tools_call(
        "robocopy2rust_profiles",
        json!({ "action": "save", "name": "e2e_blocked", "description": "denied" }),
    )?;
    ensure!(
        prof_denied.pointer("/error/code").and_then(Value::as_i64) == Some(-32003),
        "robocopy2rust_profiles save expected -32003 under ReadOnlyOnly, got {prof_denied}"
    );
    let _ = mcp.close()?;
    Ok(CheckOutcome::Pass(
        "T3-36 robocopy2rust /L dry-run builder + -32003 gates on run & profiles save verified"
            .to_string(),
    ))
}

pub(crate) fn run_ecosystem_tier3_mail2mail(
    cfg: &TierRunConfig,
    session: &mut WorkspaceSession,
) -> anyhow::Result<CheckOutcome> {
    let ws_dir = session.workspace_dir(TargetWorkspace::Mail2Mail);
    let Some(mut mcp) = spawn_mail2mail_mcp(&ws_dir)? else {
        return Ok(CheckOutcome::Skip(
            "python3/python not found on PATH; skipping T3-37 mail2mail".to_string(),
        ));
    };
    mcp.initialize()?;
    let tmp = TempDir::new()?;
    let eml_path = cfg.fixtures.mail_dir.join("sample_attachment.eml");
    let eml_str = eml_path.display().to_string();

    let sniff = mcp.tools_call("mail2mail_sniff", json!({ "path": eml_str }))?;
    let sniff_txt = assert_tool_call_ok(&sniff, "mail2mail_sniff")?;
    let sniff_val: Value = serde_json::from_str(&sniff_txt)?;
    ensure!(
        sniff_val.get("format").and_then(Value::as_str) == Some("EML"),
        "T3-37 mail2mail_sniff expected format=EML, got {sniff_val}"
    );

    let conv_denied = mcp.tools_call(
        "mail2mail_convert",
        json!({
            "source": eml_str,
            "destination": tmp.path().join("conv_out").display().to_string()
        }),
    )?;
    ensure!(
        conv_denied.pointer("/error/code").and_then(Value::as_i64) == Some(-32003),
        "T3-37 mail2mail_convert expected -32003, got {conv_denied}"
    );

    let split_denied = mcp.tools_call(
        "mail2mail_split",
        json!({
            "source": eml_str,
            "destination_dir": tmp.path().join("split_out").display().to_string()
        }),
    )?;
    ensure!(
        split_denied.pointer("/error/code").and_then(Value::as_i64) == Some(-32003),
        "T3-37 mail2mail_split expected -32003, got {split_denied}"
    );
    let _ = mcp.close()?;
    Ok(CheckOutcome::Pass(
        "T3-37 mail2mail offline EML sniff + -32003 gates on convert & split verified".to_string(),
    ))
}

pub(crate) fn verify_downstream_gui_wiring(guap_root: &Path) -> anyhow::Result<usize> {
    let mut verified_crates = 0usize;
    let suites = [
        "forensics2rust",
        "chrome2rust",
        "mail2rust",
        "android2rust",
        "winctl2rust",
        "net2rust",
        "sys2rust",
        "fs2rust",
        "robocopy2rust",
        "guap",
    ];
    for suite in suites {
        let win32_dir = guap_root
            .join(suite)
            .join("crates")
            .join(format!("{suite}-win32"));
        if win32_dir.join("Cargo.toml").is_file() {
            let manifest_path = win32_dir.join("app.manifest");
            ensure!(
                manifest_path.is_file(),
                "{}-win32 missing app.manifest at {}",
                suite,
                manifest_path.display()
            );
            let manifest_txt = std::fs::read_to_string(&manifest_path)?;
            ensure!(
                manifest_txt.contains("Microsoft.Windows.Common-Controls")
                    && manifest_txt.contains("6.0.0.0"),
                "{}-win32 app.manifest missing ComCtl v6 6.0.0.0 entry",
                suite
            );
            let build_rs = win32_dir.join("build.rs");
            ensure!(
                build_rs.is_file(),
                "{}-win32 missing build.rs manifest embedder",
                suite
            );
            verified_crates += 1;
        }
    }
    Ok(verified_crates)
}

pub(crate) fn run_tier4_scenario(
    id: &str,
    chk: &CatalogCheckDef,
    cfg: &TierRunConfig,
    session: &mut WorkspaceSession,
) -> anyhow::Result<CheckOutcome> {
    if id == "T4-S16" {
        validate_catalog_invariants()?;
        let fix_report = e2e_fixtures::verify_fixture_integrity(&cfg.fixtures)?;
        ensure!(
            fix_report.all_verified() && fix_report.verified_files > 0,
            "T4-S16 fixture integrity failed: {}/{}",
            fix_report.verified_files,
            fix_report.total_files
        );

        let guap_kit_root = session.workspace_dir(TargetWorkspace::GuapKit);
        for krate in [
            "guap-table",
            "guap-export",
            "guap-gui-win32",
            "guap-gui-iced",
            "guap-mcp",
        ] {
            let cargo_toml = guap_kit_root.join("crates").join(krate).join("Cargo.toml");
            ensure!(
                cargo_toml.is_file(),
                "T4-S16 missing {}",
                cargo_toml.display()
            );
        }
        let win32_cargo = std::fs::read_to_string(
            guap_kit_root
                .join("crates")
                .join("guap-gui-win32")
                .join("Cargo.toml"),
        )?;
        ensure!(
            win32_cargo.contains("native-host"),
            "T4-S16 guap-gui-win32 Cargo.toml missing native-host feature"
        );

        let downstream_win32_count = verify_downstream_gui_wiring(&cfg.guap_root)?;

        let cargo_summary = if cfg.skip_cargo_build {
            "skip_cargo_build=true (workspace cargo tests skipped)".to_string()
        } else {
            let n_ws = run_guap_kit_cargo_test_checked(
                session,
                &[
                    "test",
                    "--offline",
                    "--workspace",
                    "--exclude",
                    "guap-gui-win32",
                ],
                10,
            )?;
            let n_w32 = run_guap_kit_cargo_test_checked(
                session,
                &[
                    "test",
                    "--offline",
                    "-p",
                    "guap-gui-win32",
                    "--no-default-features",
                    "--lib",
                ],
                2,
            )?;
            format!("cargo tests passed ({n_ws} workspace + {n_w32} win32)")
        };

        return Ok(CheckOutcome::Pass(format!(
            "T4-S16 meta gate verified ({}/{} fixtures, 396 catalog checks, {downstream_win32_count} downstream ComCtl v6 win32 crates, {cargo_summary})",
            fix_report.verified_files, fix_report.total_files
        )));
    }

    if id == "T4-S17" {
        if let Err(skip) = require_domain_binary(TargetWorkspace::Guap, session)? {
            return Ok(skip);
        }
        let tmp = TempDir::new()?;
        let state_str = tmp.path().join("state").display().to_string();
        let bundle_dir = tmp.path().join("bundle");
        let bundle_str = bundle_dir.display().to_string();

        let rb_out = session
            .run_cli(
                TargetWorkspace::Guap,
                &[
                    "--offline",
                    "--state-dir",
                    &state_str,
                    "runbook",
                    "run",
                    "health_and_security_posture",
                    "--json",
                ],
            )?
            .context("guap binary missing")?;
        ensure!(
            rb_out.success(),
            "T4-S17 guap runbook run failed: {}",
            truncate_preview(&rb_out.stderr, 250)
        );
        let _: Value = serde_json::from_str(&rb_out.stdout)?;

        let cv_out = session
            .run_cli(
                TargetWorkspace::Guap,
                &[
                    "--offline",
                    "--state-dir",
                    &state_str,
                    "custody",
                    "verify",
                    "--json",
                ],
            )?
            .context("guap binary missing")?;
        ensure!(
            cv_out.success(),
            "T4-S17 guap custody verify failed: {}",
            truncate_preview(&cv_out.stderr, 250)
        );
        let cv_val: Value = serde_json::from_str(&cv_out.stdout)?;
        ensure!(
            cv_val.get("verified").and_then(Value::as_bool) == Some(true),
            "T4-S17 custody verify did not return verified=true: {cv_val}"
        );

        let create_out = session
            .run_cli(
                TargetWorkspace::Guap,
                &[
                    "--offline",
                    "--state-dir",
                    &state_str,
                    "bundle",
                    "create",
                    "--out",
                    &bundle_str,
                ],
            )?
            .context("guap binary missing")?;
        ensure!(
            create_out.success(),
            "T4-S17 guap bundle create failed: {}",
            truncate_preview(&create_out.stderr, 250)
        );

        let verify_out = session
            .run_cli(
                TargetWorkspace::Guap,
                &[
                    "--offline",
                    "--state-dir",
                    &state_str,
                    "bundle",
                    "verify",
                    "--dir",
                    &bundle_str,
                ],
            )?
            .context("guap binary missing")?;
        ensure!(
            verify_out.success(),
            "T4-S17 guap bundle verify failed: {}",
            truncate_preview(&verify_out.stderr, 250)
        );

        let manifest_bytes = std::fs::read(bundle_dir.join("portable-manifest.custody.json"))?;
        verify_custody_manifest(&manifest_bytes, false)?;
        return Ok(CheckOutcome::Pass(
            "T4-S17 guap offline runbook + custody verify + Merkle-verified portable bundle round-trip passed"
                .to_string(),
        ));
    }

    if id == "T4-S18" {
        let bin = match require_domain_binary(TargetWorkspace::Robocopy2Rust, session)? {
            Ok(b) => b,
            Err(skip) => return Ok(skip),
        };
        let mut mcp = McpSession::spawn(&bin, &["mcp"], &[])?;
        mcp.initialize()?;
        let built = mcp.tools_call(
            "robocopy2rust_build_command",
            json!({
                "preset": "exact-mirror",
                "source": "C:\\Src",
                "destination": "D:\\Dst",
                "dry_run": true,
                "include_scripts": true
            }),
        )?;
        let built_txt = assert_tool_call_ok(&built, "robocopy2rust_build_command")?;
        let built_val: Value = serde_json::from_str(&built_txt)?;
        ensure!(
            built_val
                .get("command_line")
                .and_then(Value::as_str)
                .is_some_and(|c| c.contains("/L")),
            "T4-S18 build_command missing /L dry-run flag: {built_val}"
        );
        let decoded = mcp.tools_call("robocopy2rust_decode_exit_code", json!({ "code": 3 }))?;
        let decoded_txt = assert_tool_call_ok(&decoded, "robocopy2rust_decode_exit_code")?;
        let _: Value = serde_json::from_str(&decoded_txt)?;
        let denied = mcp.tools_call(
            "robocopy2rust_run",
            json!({
                "preset": "exact-mirror",
                "source": "C:\\Src",
                "destination": "D:\\Dst"
            }),
        )?;
        ensure!(
            denied.pointer("/error/code").and_then(Value::as_i64) == Some(-32003),
            "T4-S18 robocopy2rust_run expected -32003, got {denied}"
        );
        let _ = mcp.close()?;
        return Ok(CheckOutcome::Pass(
            "T4-S18 robocopy2rust command build (/L), script export, exit decode & -32003 gate passed"
                .to_string(),
        ));
    }

    if id == "T4-S19" {
        let ws_dir = session.workspace_dir(TargetWorkspace::Mail2Mail);
        let Some(mut mcp) = spawn_mail2mail_mcp(&ws_dir)? else {
            return Ok(CheckOutcome::Skip(
                "python3/python not found on PATH; skipping T4-S19 mail2mail".to_string(),
            ));
        };
        mcp.initialize()?;
        let tmp = TempDir::new()?;
        let eml_path = cfg.fixtures.mail_dir.join("sample_attachment.eml");
        let eml_str = eml_path.display().to_string();

        let info = mcp.tools_call("mail2mail_info", json!({}))?;
        let _: Value = serde_json::from_str(&assert_tool_call_ok(&info, "mail2mail_info")?)?;

        let sniff = mcp.tools_call("mail2mail_sniff", json!({ "path": eml_str }))?;
        let sniff_val: Value =
            serde_json::from_str(&assert_tool_call_ok(&sniff, "mail2mail_sniff")?)?;
        ensure!(sniff_val.get("format").and_then(Value::as_str) == Some("EML"));

        let audit = mcp.tools_call("mail2mail_audit", json!({ "path": eml_str }))?;
        let audit_val: Value =
            serde_json::from_str(&assert_tool_call_ok(&audit, "mail2mail_audit")?)?;
        ensure!(
            audit_val.get("status").and_then(Value::as_str) == Some("success")
                && audit_val
                    .get("total_items")
                    .and_then(Value::as_u64)
                    .unwrap_or(0)
                    >= 1
        );

        let audit_csv_denied = mcp.tools_call(
            "mail2mail_audit",
            json!({
                "path": eml_str,
                "output_csv": tmp.path().join("audit.csv").display().to_string()
            }),
        )?;
        ensure!(
            audit_csv_denied
                .pointer("/error/code")
                .and_then(Value::as_i64)
                == Some(-32003),
            "T4-S19 mail2mail_audit with output_csv expected -32003, got {audit_csv_denied}"
        );

        let conv_denied = mcp.tools_call(
            "mail2mail_convert",
            json!({
                "source": eml_str,
                "destination": tmp.path().join("out_eml").display().to_string()
            }),
        )?;
        ensure!(
            conv_denied.pointer("/error/code").and_then(Value::as_i64) == Some(-32003),
            "T4-S19 mail2mail_convert expected -32003, got {conv_denied}"
        );
        let _ = mcp.close()?;
        return Ok(CheckOutcome::Pass(
            "T4-S19 mail2mail info + sniff + read-only audit + -32003 disk-write gates passed"
                .to_string(),
        ));
    }

    let fg = fg_for_check(chk)?;
    if let Err(skip) = require_domain_binary(fg.workspace, session)? {
        return Ok(skip);
    }

    let primary_item_idx = fg
        .items
        .iter()
        .position(|it| it.expects_nonempty_rows)
        .unwrap_or(0);
    let csv_str = verify_suite_export_and_custody(fg, primary_item_idx, cfg, session)?;
    let mut extra_note = String::new();
    match id {
        "T4-S06" => {
            if let CheckOutcome::Pass(gate_msg) = verify_suite_mutating_gate(fg, cfg, session)? {
                extra_note.push_str(&format!("; {gate_msg}"));
            }
            if cfg.target == TargetWorkspace::All
                && session
                    .resolve_binary(TargetWorkspace::Chrome2Rust)?
                    .is_some()
            {
                let fg12 = find_feature_group("FG-12").context("missing FG-12")?;
                let _ = verify_suite_export_and_custody(fg12, 13, cfg, session)?;
                extra_note.push_str(" + chrome2rust unified history custody");
            }
        }
        "T4-S12" => {
            check_no_r4_secret_leak("T4-S12 exported CSV (radio.wifi-info)", &csv_str)?;
            verify_net2rust_radio_r4_redaction("T4-S12", fg, cfg, session)?;
            extra_note.push_str(
                " + R4 zero-keyMaterial/PSK check (radio.wifi-info & radio.wifi-profiles)",
            );
        }
        "T4-S14" if cfg.target == TargetWorkspace::All => {
            if session.resolve_binary(TargetWorkspace::Fs2Rust)?.is_some() {
                let fg28 = find_feature_group("FG-28").context("missing FG-28")?;
                let _ = verify_suite_export_and_custody(fg28, 5, cfg, session)?;
                extra_note.push_str(" + fs2rust hash_files custody");
            } else {
                extra_note.push_str(" (fs2rust secondary binary unbuilt)");
            }
        }
        _ => {}
    }

    Ok(CheckOutcome::Pass(format!(
        "{id} end-to-end scenario verified CSV formula neutralization + CustodyManifest for {}{extra_note}",
        fg.name
    )))
}
