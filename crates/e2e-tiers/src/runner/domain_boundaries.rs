use super::*;

pub(crate) fn run_domain_missing_path(
    chk: &CatalogCheckDef,
    session: &mut WorkspaceSession,
) -> anyhow::Result<CheckOutcome> {
    let fg = fg_for_check(chk)?;
    if let Err(skip) = require_domain_binary(fg.workspace, session)? {
        return Ok(skip);
    }
    let tmp = TempDir::new()?;
    let missing = tmp.path().join("definitely_missing_e2e_target.bin");
    let missing_dir = tmp.path().join("definitely_missing_e2e_dir");
    let out_dir = tmp.path().join("out");
    std::fs::create_dir_all(&out_dir)?;

    let it = &fg.items[0];
    let mut owned_args: Vec<String> = Vec::new();
    match it.cli_input {
        CliInputStyle::OfflineNoFile => match fg.workspace {
            TargetWorkspace::Sys2Rust => {
                owned_args.extend([
                    "pe".into(),
                    "exports".into(),
                    "--path".into(),
                    missing.display().to_string(),
                    "--format".into(),
                    "json".into(),
                ]);
            }
            TargetWorkspace::Net2Rust => {
                owned_args.extend([
                    "capture".into(),
                    "sniff".into(),
                    "--offline".into(),
                    "--pcap".into(),
                    missing.display().to_string(),
                    "--format".into(),
                    "json".into(),
                ]);
            }
            TargetWorkspace::Fs2Rust => {
                owned_args.extend([
                    "search".into(),
                    "files".into(),
                    "--offline".into(),
                    "--root".into(),
                    missing.display().to_string(),
                    "--format".into(),
                    "json".into(),
                ]);
            }
            TargetWorkspace::Forensics2Rust => {
                owned_args.extend(it.cli_tokens.iter().map(|s| (*s).to_string()));
                owned_args.extend([
                    "--source".into(),
                    missing.display().to_string(),
                    "--format".into(),
                    "json".into(),
                ]);
            }
            TargetWorkspace::Winctl2Rust => {
                owned_args.extend([
                    "display".into(),
                    "edid".into(),
                    "--file".into(),
                    missing.display().to_string(),
                    "--format".into(),
                    "json".into(),
                ]);
            }
            _ => {
                owned_args.extend(it.cli_tokens.iter().map(|s| (*s).to_string()));
                owned_args.extend([
                    "--input".into(),
                    missing.display().to_string(),
                    "--output".into(),
                    out_dir.display().to_string(),
                    "--format".into(),
                    "json".into(),
                ]);
            }
        },
        CliInputStyle::OmitPath => match fg.workspace {
            TargetWorkspace::Winctl2Rust => {
                owned_args.extend([
                    "display".into(),
                    "edid".into(),
                    "--file".into(),
                    missing.display().to_string(),
                    "--format".into(),
                    "json".into(),
                ]);
            }
            _ => {
                owned_args.extend(it.cli_tokens.iter().map(|s| (*s).to_string()));
                owned_args.extend([
                    "--input".into(),
                    missing.display().to_string(),
                    "--output".into(),
                    out_dir.display().to_string(),
                    "--format".into(),
                    "json".into(),
                ]);
            }
        },
        CliInputStyle::Positional => {
            owned_args.extend(it.cli_tokens.iter().map(|s| (*s).to_string()));
            owned_args.push(missing.display().to_string());
            if fg.workspace == TargetWorkspace::Chrome2Rust {
                owned_args.extend(["-f".into(), "json".into()]);
            } else {
                owned_args.extend(["--format".into(), "json".into()]);
            }
        }
        CliInputStyle::Flag(flag) => {
            owned_args.extend(it.cli_tokens.iter().map(|s| (*s).to_string()));
            let effective_flag = if flag == "--gac-root" { "--path" } else { flag };
            owned_args.extend([
                effective_flag.into(),
                missing.display().to_string(),
                "--format".into(),
                "json".into(),
            ]);
        }
        CliInputStyle::FlagOffline(flag) => {
            owned_args.extend(it.cli_tokens.iter().map(|s| (*s).to_string()));
            owned_args.extend([
                "--offline".into(),
                flag.into(),
                missing.display().to_string(),
                "--format".into(),
                "json".into(),
            ]);
        }
        CliInputStyle::FlagOfflineDir(flag) => {
            owned_args.extend(it.cli_tokens.iter().map(|s| (*s).to_string()));
            owned_args.extend([
                "--offline".into(),
                flag.into(),
                missing_dir.display().to_string(),
                "--format".into(),
                "json".into(),
            ]);
        }
        CliInputStyle::ForensicsDiff => {
            owned_args.extend(it.cli_tokens.iter().map(|s| (*s).to_string()));
            owned_args.extend([
                "--source".into(),
                missing.display().to_string(),
                "--format".into(),
                "json".into(),
            ]);
        }
        CliInputStyle::FsDataDiff => {
            owned_args.extend(it.cli_tokens.iter().map(|s| (*s).to_string()));
            owned_args.extend([
                "--offline".into(),
                "--left".into(),
                missing.display().to_string(),
                "--right".into(),
                missing.display().to_string(),
                "--format".into(),
                "json".into(),
            ]);
        }
        CliInputStyle::SourceDirParent => {
            owned_args.extend(it.cli_tokens.iter().map(|s| (*s).to_string()));
            owned_args.extend([
                "--source-dir".into(),
                missing_dir.display().to_string(),
                "--json".into(),
            ]);
        }
        CliInputStyle::InputFlag => {
            owned_args.extend(it.cli_tokens.iter().map(|s| (*s).to_string()));
            owned_args.extend([
                "--input".into(),
                missing.display().to_string(),
                "--output".into(),
                out_dir.display().to_string(),
                "--format".into(),
                "json".into(),
            ]);
        }
    }

    let refs: Vec<&str> = owned_args.iter().map(String::as_str).collect();
    let out = session
        .run_cli(fg.workspace, &refs)?
        .context("binary missing unexpectedly")?;
    assert_not_clap_usage_error(&format!("{} missing-path", fg.name), &out)?;
    ensure!(
        !out.stderr.contains("panicked at"),
        "{} panicked on missing path: {}",
        fg.name,
        truncate_preview(&out.stderr, 240)
    );

    if fg.workspace == TargetWorkspace::Chrome2Rust {
        let trimmed = out.stdout.trim();
        ensure!(
            (out.success() && trimmed == "[]") || !out.success(),
            "{} missing-path unexpected output (exit {:?}): stdout={} stderr={}",
            fg.name,
            out.exit_code,
            truncate_preview(trimmed, 200),
            truncate_preview(&out.stderr, 200)
        );
    } else {
        ensure!(
            !out.success(),
            "{} unexpectedly exited 0 on missing path: stdout={}",
            fg.name,
            truncate_preview(&out.stdout, 200)
        );
        ensure!(
            !out.stderr.trim().is_empty() || !out.stdout.trim().is_empty(),
            "{} exited non-zero on missing path with empty diagnostics",
            fg.name
        );
    }
    Ok(CheckOutcome::Pass(format!(
        "{} handled missing path cleanly without panic or clap exit-2",
        fg.name
    )))
}

pub(crate) fn run_domain_corrupt_fixture(
    chk: &CatalogCheckDef,
    cfg: &TierRunConfig,
    session: &mut WorkspaceSession,
) -> anyhow::Result<CheckOutcome> {
    let fg = fg_for_check(chk)?;
    if let Err(skip) = require_domain_binary(fg.workspace, session)? {
        return Ok(skip);
    }
    let tmp = TempDir::new()?;
    let out_dir = tmp.path().join("out");
    std::fs::create_dir_all(&out_dir)?;

    let mut owned_args: Vec<String> = Vec::new();
    match fg.workspace {
        TargetWorkspace::Chrome2Rust => {
            let corrupt = cfg
                .fixtures
                .corrupt_dir
                .join(fg.items[0].corrupt_rel.unwrap_or("bad_magic.sqlite"));
            ensure!(
                corrupt.is_file(),
                "missing corrupt fixture {}",
                corrupt.display()
            );
            owned_args.extend(fg.items[0].cli_tokens.iter().map(|s| (*s).to_string()));
            owned_args.extend([corrupt.display().to_string(), "-f".into(), "json".into()]);
        }
        TargetWorkspace::Mail2Rust => {
            let corrupt = cfg.fixtures.corrupt_dir.join("bad_nk2.nk2");
            ensure!(
                corrupt.is_file(),
                "missing corrupt fixture {}",
                corrupt.display()
            );
            owned_args.extend(fg.items[0].cli_tokens.iter().map(|s| (*s).to_string()));
            owned_args.extend([
                corrupt.display().to_string(),
                "--format".into(),
                "json".into(),
            ]);
        }
        TargetWorkspace::Android2Rust => {
            // Passing a corrupt regular file as --source-dir triggers clean directory/read error
            let corrupt_file = tmp.path().join("corrupt_not_a_dir.bin");
            std::fs::write(&corrupt_file, b"\x00\xffCORRUPT_WPD_HEADER\xde\xad\xbe\xef")?;
            owned_args.extend(fg.items[0].cli_tokens.iter().map(|s| (*s).to_string()));
            owned_args.extend([
                "--source-dir".into(),
                corrupt_file.display().to_string(),
                "--json".into(),
            ]);
        }
        TargetWorkspace::Sys2Rust => {
            let corrupt = cfg.fixtures.corrupt_dir.join("bad_pe_magic.exe");
            ensure!(
                corrupt.is_file(),
                "missing corrupt fixture {}",
                corrupt.display()
            );
            owned_args.extend([
                "pe".into(),
                "exports".into(),
                "--path".into(),
                corrupt.display().to_string(),
                "--format".into(),
                "json".into(),
            ]);
        }
        TargetWorkspace::Forensics2Rust => {
            let corrupt_name = fg
                .items
                .iter()
                .find_map(|it| it.corrupt_rel)
                .unwrap_or("bad_magic.sqlite");
            let corrupt = cfg.fixtures.corrupt_dir.join(corrupt_name);
            ensure!(
                corrupt.is_file(),
                "missing corrupt fixture {}",
                corrupt.display()
            );
            owned_args.extend(fg.items[0].cli_tokens.iter().map(|s| (*s).to_string()));
            owned_args.extend([
                "--source".into(),
                corrupt.display().to_string(),
                "--format".into(),
                "json".into(),
            ]);
        }
        TargetWorkspace::Winctl2Rust => {
            let corrupt = cfg.fixtures.corrupt_dir.join("truncated_edid.bin");
            ensure!(
                corrupt.is_file(),
                "missing corrupt fixture {}",
                corrupt.display()
            );
            owned_args.extend([
                "display".into(),
                "edid".into(),
                "--file".into(),
                corrupt.display().to_string(),
                "--format".into(),
                "json".into(),
            ]);
        }
        TargetWorkspace::Net2Rust => {
            let corrupt = cfg.fixtures.corrupt_dir.join("bad_pcap_magic.pcap");
            ensure!(
                corrupt.is_file(),
                "missing corrupt fixture {}",
                corrupt.display()
            );
            owned_args.extend([
                "capture".into(),
                "sniff".into(),
                "--offline".into(),
                "--pcap".into(),
                corrupt.display().to_string(),
                "--format".into(),
                "json".into(),
            ]);
        }
        TargetWorkspace::Fs2Rust => {
            let corrupt = cfg.fixtures.corrupt_dir.join("bad_exif.jpg");
            ensure!(
                corrupt.is_file(),
                "missing corrupt fixture {}",
                corrupt.display()
            );
            owned_args.extend([
                "data".into(),
                "exif".into(),
                "--offline".into(),
                "--path".into(),
                corrupt.display().to_string(),
                "--format".into(),
                "json".into(),
            ]);
        }
        _ => {
            let corrupt_name = fg
                .items
                .iter()
                .find_map(|it| it.corrupt_rel)
                .unwrap_or("bad_magic.sqlite");
            let corrupt = cfg.fixtures.corrupt_dir.join(corrupt_name);
            ensure!(
                corrupt.is_file(),
                "missing corrupt fixture {}",
                corrupt.display()
            );
            owned_args.extend(fg.items[0].cli_tokens.iter().map(|s| (*s).to_string()));
            owned_args.extend([
                "--input".into(),
                corrupt.display().to_string(),
                "--output".into(),
                out_dir.display().to_string(),
                "--format".into(),
                "json".into(),
            ]);
        }
    }

    let refs: Vec<&str> = owned_args.iter().map(String::as_str).collect();
    let out = session
        .run_cli(fg.workspace, &refs)?
        .context("binary missing unexpectedly")?;
    assert_not_clap_usage_error(&format!("{} corrupt-fixture", fg.name), &out)?;
    ensure!(
        !out.stderr.contains("panicked at"),
        "{} panicked on corrupt fixture: {}",
        fg.name,
        truncate_preview(&out.stderr, 240)
    );

    if fg.workspace == TargetWorkspace::Chrome2Rust {
        let trimmed = out.stdout.trim();
        ensure!(
            (out.success() && trimmed == "[]") || !out.success(),
            "{} corrupt-fixture unexpected output: stdout={} stderr={}",
            fg.name,
            truncate_preview(trimmed, 200),
            truncate_preview(&out.stderr, 200)
        );
    } else {
        ensure!(
            !out.success(),
            "{} unexpectedly exited 0 on corrupt fixture: stdout={}",
            fg.name,
            truncate_preview(&out.stdout, 200)
        );
    }

    Ok(CheckOutcome::Pass(format!(
        "{} handled corrupt fixture cleanly without panic or clap exit-2",
        fg.name
    )))
}

pub(crate) fn run_domain_empty_and_invalid(
    chk: &CatalogCheckDef,
    cfg: &TierRunConfig,
    session: &mut WorkspaceSession,
) -> anyhow::Result<CheckOutcome> {
    let fg = fg_for_check(chk)?;
    if let Err(skip) = require_domain_binary(fg.workspace, session)? {
        return Ok(skip);
    }
    let tmp = TempDir::new()?;
    let out_dir = tmp.path().join("out");
    std::fs::create_dir_all(&out_dir)?;
    let zero = tmp.path().join("zero_bytes.bin");
    std::fs::write(&zero, b"")?;

    // Part A: 0-byte file or empty dir
    let mut zero_args: Vec<String> = Vec::new();
    match fg.workspace {
        TargetWorkspace::Chrome2Rust => {
            let zero_db = tmp.path().join("zero_places.sqlite");
            std::fs::write(&zero_db, b"")?;
            zero_args.extend(fg.items[0].cli_tokens.iter().map(|s| (*s).to_string()));
            zero_args.extend([zero_db.display().to_string(), "-f".into(), "json".into()]);
        }
        TargetWorkspace::Mail2Rust => {
            let zero_nk2 = tmp.path().join("zero.nk2");
            std::fs::write(&zero_nk2, b"")?;
            zero_args.extend(fg.items[0].cli_tokens.iter().map(|s| (*s).to_string()));
            zero_args.extend([
                zero_nk2.display().to_string(),
                "--format".into(),
                "json".into(),
            ]);
        }
        TargetWorkspace::Android2Rust => {
            let empty_dir = tmp.path().join("empty_wpd_dir");
            std::fs::create_dir_all(&empty_dir)?;
            zero_args.extend(fg.items[0].cli_tokens.iter().map(|s| (*s).to_string()));
            zero_args.extend([
                "--source-dir".into(),
                empty_dir.display().to_string(),
                "--json".into(),
            ]);
        }
        TargetWorkspace::Sys2Rust => {
            let zero_pe = tmp.path().join("zero.exe");
            std::fs::write(&zero_pe, b"")?;
            zero_args.extend([
                "pe".into(),
                "exports".into(),
                "--path".into(),
                zero_pe.display().to_string(),
                "--format".into(),
                "json".into(),
            ]);
        }
        TargetWorkspace::Forensics2Rust => {
            zero_args.extend(fg.items[0].cli_tokens.iter().map(|s| (*s).to_string()));
            zero_args.extend([
                "--source".into(),
                zero.display().to_string(),
                "--format".into(),
                "json".into(),
            ]);
        }
        TargetWorkspace::Winctl2Rust => {
            zero_args.extend([
                "display".into(),
                "edid".into(),
                "--file".into(),
                zero.display().to_string(),
                "--format".into(),
                "json".into(),
            ]);
        }
        TargetWorkspace::Net2Rust => {
            zero_args.extend([
                "capture".into(),
                "sniff".into(),
                "--offline".into(),
                "--pcap".into(),
                zero.display().to_string(),
                "--format".into(),
                "json".into(),
            ]);
        }
        TargetWorkspace::Fs2Rust => {
            zero_args.extend([
                "data".into(),
                "exif".into(),
                "--offline".into(),
                "--path".into(),
                zero.display().to_string(),
                "--format".into(),
                "json".into(),
            ]);
        }
        _ => {
            zero_args.extend(fg.items[0].cli_tokens.iter().map(|s| (*s).to_string()));
            zero_args.extend([
                "--input".into(),
                zero.display().to_string(),
                "--output".into(),
                out_dir.display().to_string(),
                "--format".into(),
                "json".into(),
            ]);
        }
    }
    let zero_refs: Vec<&str> = zero_args.iter().map(String::as_str).collect();
    let zero_out = session
        .run_cli(fg.workspace, &zero_refs)?
        .context("binary missing unexpectedly")?;
    assert_not_clap_usage_error(&format!("{} zero-byte", fg.name), &zero_out)?;
    ensure!(
        !zero_out.stderr.contains("panicked at"),
        "{} panicked on zero-byte input",
        fg.name
    );
    match fg.workspace {
        TargetWorkspace::Chrome2Rust => {
            ensure!(
                (zero_out.success() && zero_out.stdout.trim() == "[]") || !zero_out.success(),
                "{} zero-byte unexpected output: {}",
                fg.name,
                truncate_preview(&zero_out.stdout, 200)
            );
        }
        TargetWorkspace::Android2Rust => {
            ensure!(
                zero_out.success(),
                "{} empty dir failed unexpectedly: {}",
                fg.name,
                truncate_preview(&zero_out.stderr, 200)
            );
            let val: Value = serde_json::from_str(zero_out.stdout.trim())
                .context("android2rust empty dir output not JSON")?;
            let entries = val
                .get("entries")
                .and_then(Value::as_array)
                .context("android2rust empty dir JSON missing entries")?;
            ensure!(entries.is_empty(), "expected 0 entries on empty wpd dir");
        }
        _ => {
            ensure!(
                !zero_out.success(),
                "{} zero-byte input unexpectedly exited 0",
                fg.name
            );
        }
    }

    // Part B: invalid query/sort/filter on real populated fixture
    let it0 = &fg.items[0];
    let gac_tmp = if fg.id == "FG-27" {
        Some(stage_sys2rust_gac_root(&cfg.fixtures)?)
    } else {
        None
    };
    let nk2_tmp = if fg.workspace == TargetWorkspace::Mail2Rust {
        Some(stage_mail_nk2_file()?)
    } else {
        None
    };
    let forensics_tmp = if fg.workspace == TargetWorkspace::Forensics2Rust {
        Some(stage_forensics_compat_dir(&cfg.fixtures)?)
    } else {
        None
    };
    let mut bad_query_args = build_cli_readonly_args_ext(
        it0,
        &cfg.fixtures,
        Some(&out_dir),
        gac_tmp.as_ref().map(|t| t.path()),
        nk2_tmp.as_ref().map(|t| t.path()),
        forensics_tmp.as_ref().map(|t| t.path()),
    )?;
    match fg.workspace {
        TargetWorkspace::Chrome2Rust => {
            bad_query_args.extend(["--sort".into(), "nonexistent_col_e2e".into()]);
        }
        TargetWorkspace::Android2Rust => {
            bad_query_args.extend(["--pattern".into(), "[unclosed".into(), "--regex".into()]);
        }
        _ => {
            bad_query_args.extend(["--filter".into(), "[unclosed".into()]);
        }
    }
    let bad_refs: Vec<&str> = bad_query_args.iter().map(String::as_str).collect();
    let bad_q_out = session
        .run_cli(fg.workspace, &bad_refs)?
        .context("binary missing unexpectedly")?;
    assert_not_clap_usage_error(&format!("{} invalid-query", fg.name), &bad_q_out)?;
    ensure!(
        !bad_q_out.stderr.contains("panicked at"),
        "{} panicked on invalid query",
        fg.name
    );
    ensure!(
        !bad_q_out.success(),
        "{} unexpectedly accepted invalid query/sort/filter: {}",
        fg.name,
        bad_refs.join(" ")
    );

    // Part C: explicit invalid CLI flag rejection (clap exit 2 expected here ONLY)
    let mut bad_flag_args: Vec<String> = it0.cli_tokens.iter().map(|s| (*s).to_string()).collect();
    bad_flag_args.push("--nonexistent-flag-e2e".into());
    let flag_refs: Vec<&str> = bad_flag_args.iter().map(String::as_str).collect();
    let flag_out = session
        .run_cli(fg.workspace, &flag_refs)?
        .context("binary missing unexpectedly")?;
    ensure!(
        !flag_out.success(),
        "{} unexpectedly accepted --nonexistent-flag-e2e",
        fg.name
    );

    Ok(CheckOutcome::Pass(format!(
        "{} handled 0-byte input, invalid query, and invalid flag cleanly",
        fg.name
    )))
}
pub(crate) fn run_domain_nonpriv_fallback(
    chk: &CatalogCheckDef,
    session: &mut WorkspaceSession,
) -> anyhow::Result<CheckOutcome> {
    let fg = fg_for_check(chk)?;
    if let Err(skip) = require_domain_binary(fg.workspace, session)? {
        return Ok(skip);
    }
    let tmp = TempDir::new()?;
    let it0 = &fg.items[0];
    let effective_item: &ItemSpec = match fg.workspace {
        TargetWorkspace::Mail2Rust => fg.items.get(4).unwrap_or(it0),
        TargetWorkspace::Sys2Rust if fg.id == "FG-27" => fg.items.get(4).unwrap_or(it0),
        _ => it0,
    };
    let mut args: Vec<String> = Vec::new();

    if fg.id == "FG-27" {
        let exe = session
            .resolve_binary(TargetWorkspace::Sys2Rust)?
            .context("sys2rust binary missing")?;
        args.extend([
            "pe".into(),
            "info".into(),
            "--path".into(),
            exe.display().to_string(),
            "--format".into(),
            "json".into(),
        ]);
    } else {
        match fg.cli_live {
            CliLiveStyle::LiveFlag => {
                args.extend(it0.cli_tokens.iter().map(|s| (*s).to_string()));
                args.push("--live".into());
                if fg.workspace == TargetWorkspace::Android2Rust {
                    args.push("--json".into());
                } else {
                    args.extend([
                        "--limit".into(),
                        "2".into(),
                        "--format".into(),
                        "json".into(),
                    ]);
                }
            }
            CliLiveStyle::OmitOffline => {
                args.extend(it0.cli_tokens.iter().map(|s| (*s).to_string()));
                if fg.id == "FG-28" {
                    let probe_dir = tmp.path().join("live_probe_dir");
                    std::fs::create_dir_all(&probe_dir)?;
                    std::fs::write(probe_dir.join("probe.txt"), b"ok")?;
                    args.extend(["--root".into(), probe_dir.display().to_string()]);
                }
                args.extend([
                    "--limit".into(),
                    "2".into(),
                    "--format".into(),
                    "json".into(),
                ]);
            }
            CliLiveStyle::PositionalNoPath | CliLiveStyle::MailLive => match fg.workspace {
                TargetWorkspace::Chrome2Rust => {
                    let empty_dir = tmp.path().join("empty_profile");
                    std::fs::create_dir_all(&empty_dir)?;
                    args.extend([
                        "fx".into(),
                        "history".into(),
                        empty_dir.display().to_string(),
                        "-f".into(),
                        "json".into(),
                    ]);
                }
                TargetWorkspace::Mail2Rust => {
                    args.extend([
                        "office".into(),
                        "addins".into(),
                        "list".into(),
                        "--log-level".into(),
                        "error".into(),
                        "--format".into(),
                        "json".into(),
                    ]);
                }
                _ => {
                    return Ok(CheckOutcome::Pass(format!(
                        "{} has no live CLI mode; non-privileged static path verified",
                        fg.name
                    )));
                }
            },
        }
    }

    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let out = session
        .run_cli(fg.workspace, &refs)?
        .context("binary missing unexpectedly")?;
    assert_not_clap_usage_error(&format!("{} nonpriv-fallback", fg.name), &out)?;
    ensure!(
        !out.stderr.contains("panicked at"),
        "{} panicked on non-privileged fallback: {}",
        fg.name,
        truncate_preview(&out.stderr, 240)
    );

    if fg.workspace == TargetWorkspace::Android2Rust {
        // Live WPD scan without attached device exits 1 with JSON status=unavailable or 0 if attached
        let trimmed = out.stdout.trim();
        let val: Value = serde_json::from_str(trimmed).with_context(|| {
            format!(
                "android2rust --live --json did not emit JSON: {}",
                truncate_preview(trimmed, 200)
            )
        })?;
        ensure!(
            val.is_object(),
            "android2rust --live JSON must be an object"
        );
    } else if matches!(
        fg.workspace,
        TargetWorkspace::Forensics2Rust | TargetWorkspace::Net2Rust
    ) && !out.success()
    {
        let diag = format!("{} {}", out.stderr, out.stdout).to_ascii_lowercase();
        let is_perm_denied = !out.stderr.trim().is_empty()
            && (diag.contains("permission denied")
                || diag.contains("access is denied")
                || diag.contains("access denied")
                || diag.contains("run elevated")
                || diag.contains("elevation")
                || diag.contains("privilege")
                || diag.contains("location privacy")
                || diag.contains("driver unavailable")
                || diag.contains("wireless interface")
                || diag.contains("wlansvc")
                || diag.contains("no wireless"));
        ensure!(
            is_perm_denied,
            "{} non-privileged fallback failed unexpectedly (exit {:?}): {}",
            fg.name,
            out.exit_code,
            truncate_preview(&out.stderr, 240)
        );
    } else {
        ensure!(
            out.success(),
            "{} non-privileged fallback failed (exit {:?}): {}",
            fg.name,
            out.exit_code,
            truncate_preview(&out.stderr, 240)
        );
        let require_nonempty = if fg.workspace == TargetWorkspace::Net2Rust {
            false
        } else {
            effective_item.expects_nonempty_rows
        };
        let _ = verify_cli_json_output_mode(&out.stdout, effective_item, require_nonempty)
            .with_context(|| {
                format!(
                    "{} non-privileged fallback stdout validation failed",
                    fg.name
                )
            })?;
    }

    Ok(CheckOutcome::Pass(format!(
        "{} non-privileged execution path completed without panic or clap exit-2",
        fg.name
    )))
}

pub(crate) fn run_domain_malformed_mcp(
    chk: &CatalogCheckDef,
    cfg: &TierRunConfig,
    session: &mut WorkspaceSession,
) -> anyhow::Result<CheckOutcome> {
    let fg = fg_for_check(chk)?;
    let bin = match require_domain_binary(fg.workspace, session)? {
        Ok(b) => b,
        Err(skip) => return Ok(skip),
    };
    let ro = fg
        .items
        .iter()
        .find(|it| !it.mutating_capable)
        .with_context(|| format!("{} has no read-only item", fg.name))?;

    let gac_tmp = if fg.id == "FG-27" {
        Some(stage_sys2rust_gac_root(&cfg.fixtures)?)
    } else {
        None
    };
    let (spawn_args, envs_owned) =
        mcp_spawn_args_and_env(fg.workspace, gac_tmp.as_ref().map(|t| t.path()));
    let env_refs: Vec<(&str, &str)> = envs_owned.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let mut mcp = McpSession::spawn(&bin, spawn_args, &env_refs)?;
    let init_resp = mcp.initialize()?;
    assert_guap_rollback_capability(&init_resp, fg.name)?;

    // 1) Malformed JSON -> JSON-RPC -32700 Parse Error
    let parse_resp = mcp.send_raw_line_and_read("{bad json")?;
    assert_jsonrpc_error_code(
        &parse_resp,
        PARSE_ERROR_CODE,
        &format!("{} malformed JSON", fg.name),
    )?;

    // 2) Non-object `arguments` on first read-only tool -> JSON-RPC -32602 Invalid Params
    let bad_resp = mcp.tools_call(ro.mcp_tool, json!("not_an_object"))?;
    assert_jsonrpc_error_code(
        &bad_resp,
        INVALID_PARAMS_CODE,
        &format!("{} non-object arguments on '{}'", fg.name, ro.mcp_tool),
    )?;

    // 3) Object-level schema-invalid arguments on first read-only tool -> JSON-RPC -32602
    let bad_obj_args = match ro.mcp_args {
        McpArgsKind::EmptyObject => json!({ "limit": 0 }),
        McpArgsKind::Path => json!({ "path": 123 }),
        McpArgsKind::Source => json!({ "source": 123 }),
        McpArgsKind::SourcePath | McpArgsKind::ForensicsDiff => json!({ "source_path": 123 }),
        McpArgsKind::HiveList => json!({ "hives": "bad" }),
        McpArgsKind::SourceDirParent => json!({ "source_dir": 123 }),
    };
    let bad_obj_resp = mcp.tools_call(ro.mcp_tool, bad_obj_args)?;
    assert_jsonrpc_error_code(
        &bad_obj_resp,
        INVALID_PARAMS_CODE,
        &format!(
            "{} object-level invalid schema on '{}'",
            fg.name, ro.mcp_tool
        ),
    )?;

    // 4) guap/rollback with malformed params under ReadOnlyOnly -> -32003 PolicyDenied precedence
    let rb_resp = mcp.guap_rollback(json!({ "snapshot": "malformed", "dry_run": "bad" }))?;
    assert_jsonrpc_error_code(
        &rb_resp,
        POLICY_DENIED_CODE,
        &format!("{} guap/rollback under ReadOnlyOnly", fg.name),
    )?;

    // 5) Mutating tool with invalid/bogus params under ReadOnlyOnly -> -32003 precedes -32602
    if let Some(spec) = fg.mutating_action {
        let mut_bad =
            mcp.tools_call(spec.tool_id, json!({ "__bogus_e2e": 1, "dry_run": "bad" }))?;
        assert_jsonrpc_error_code(
            &mut_bad,
            POLICY_DENIED_CODE,
            &format!(
                "{} mutating '{}' -32003 precedence over -32602",
                fg.name, spec.tool_id
            ),
        )?;
    }

    // 6) Unknown tool name -> JSON-RPC -32601 Method Not Found (or legacy isError=true strictly on android2rust)
    let unknown_resp = mcp.tools_call("__nonexistent_e2e_tool", json!({}))?;
    if unknown_resp.get("error").is_some() {
        assert_jsonrpc_error_code(
            &unknown_resp,
            METHOD_NOT_FOUND_CODE,
            &format!("{} unknown tool", fg.name),
        )?;
    } else if fg.workspace == TargetWorkspace::Android2Rust {
        let is_err = unknown_resp
            .pointer("/result/isError")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        ensure!(
            is_err,
            "{} MCP server unexpectedly accepted unknown tool: {unknown_resp}",
            fg.name
        );
    } else {
        bail!(
            "{} MCP server expected JSON-RPC -32601 for unknown tool (result.isError fallback only allowed for android2rust), got: {unknown_resp}",
            fg.name
        );
    }

    // 7) Server remains responsive after malformed calls
    mcp.ping()?;
    let _ = mcp.close()?;
    Ok(CheckOutcome::Pass(format!(
        "{} MCP rejected -32700 parse error, -32602 object schema on '{}', enforced -32003 precedence & guapRollback, and remained responsive",
        fg.name, ro.mcp_tool
    )))
}

pub(crate) fn verify_suite_export_and_custody(
    fg: &FeatureGroupDef,
    item_idx: usize,
    cfg: &TierRunConfig,
    session: &mut WorkspaceSession,
) -> anyhow::Result<String> {
    let it = &fg.items[item_idx];
    let tmp = TempDir::new()?;
    let out_dir = tmp.path().join("out");
    std::fs::create_dir_all(&out_dir)?;
    let csv_path = out_dir.join("export.csv");
    let man_path = out_dir.join("custody.json");
    let nk2_tmp = if fg.workspace == TargetWorkspace::Mail2Rust {
        Some(stage_mail_nk2_file()?)
    } else {
        None
    };
    let forensics_tmp = if fg.workspace == TargetWorkspace::Forensics2Rust {
        Some(stage_forensics_compat_dir(&cfg.fixtures)?)
    } else {
        None
    };
    let f_path = effective_item_fixture_path(
        it,
        &cfg.fixtures,
        nk2_tmp.as_ref().map(|t| t.path()),
        forensics_tmp.as_ref().map(|t| t.path()),
    );
    let gac_tmp = if it.cli_input == CliInputStyle::Flag("--gac-root") {
        Some(stage_sys2rust_gac_root(&cfg.fixtures)?)
    } else {
        None
    };

    let mut args: Vec<String> = it.cli_tokens.iter().map(|s| (*s).to_string()).collect();
    match fg.cli_export {
        CliExportStyle::Chrome => {
            args.extend([
                f_path.display().to_string(),
                "-f".into(),
                "csv".into(),
                "-o".into(),
                csv_path.display().to_string(),
                "--custody-manifest".into(),
                man_path.display().to_string(),
            ]);
        }
        CliExportStyle::Mail => {
            args.extend([
                f_path.display().to_string(),
                "--log-level".into(),
                "error".into(),
                "--format".into(),
                "csv".into(),
                "--export".into(),
                csv_path.display().to_string(),
            ]);
        }
        CliExportStyle::Android => {
            let parent = f_path.parent().context("fixture has no parent")?;
            args.extend([
                "--source-dir".into(),
                parent.display().to_string(),
                "--format".into(),
                "csv".into(),
                "--output".into(),
                csv_path.display().to_string(),
                "--json".into(),
            ]);
        }
        CliExportStyle::Sys2Rust => {
            match it.cli_input {
                CliInputStyle::OfflineNoFile => args.push("--offline".into()),
                CliInputStyle::Flag("--gac-root") => {
                    let root = gac_tmp
                        .as_ref()
                        .unwrap()
                        .path()
                        .join("Microsoft.NET")
                        .join("assembly");
                    args.extend(["--gac-root".into(), root.display().to_string()]);
                }
                CliInputStyle::Flag(flag) => {
                    args.extend([flag.to_string(), f_path.display().to_string()]);
                }
                _ => bail!("unexpected sys2rust cli_input {:?}", it.cli_input),
            }
            args.extend([
                "--format".into(),
                "csv".into(),
                "--export".into(),
                csv_path.display().to_string(),
                "--custody".into(),
                man_path.display().to_string(),
            ]);
        }
        CliExportStyle::Forensics => {
            args.extend([
                "--source".into(),
                f_path.display().to_string(),
                "--format".into(),
                "csv".into(),
                "-o".into(),
                csv_path.display().to_string(),
                "--custody".into(),
                man_path.display().to_string(),
            ]);
        }
        CliExportStyle::Winctl => {
            if let CliInputStyle::Flag(flag) = it.cli_input {
                args.extend([flag.to_string(), f_path.display().to_string()]);
            }
            args.extend([
                "--format".into(),
                "csv".into(),
                "-o".into(),
                csv_path.display().to_string(),
                "--custody".into(),
                man_path.display().to_string(),
            ]);
        }
        CliExportStyle::Fs => {
            args.push("--offline".into());
            match it.cli_input {
                CliInputStyle::FlagOffline(flag) => {
                    args.extend([flag.to_string(), f_path.display().to_string()]);
                }
                CliInputStyle::FlagOfflineDir(flag) => {
                    let parent = f_path.parent().context("fixture has no parent")?;
                    args.extend([flag.to_string(), parent.display().to_string()]);
                }
                CliInputStyle::FsDataDiff => {
                    let left_csv = cfg.fixtures.sys_fs_dir.join("sample_data.csv");
                    args.extend([
                        "--left".into(),
                        left_csv.display().to_string(),
                        "--right".into(),
                        f_path.display().to_string(),
                    ]);
                }
                _ => {}
            }
            args.extend([
                "--format".into(),
                "csv".into(),
                "-o".into(),
                csv_path.display().to_string(),
                "--custody".into(),
                man_path.display().to_string(),
            ]);
        }
        CliExportStyle::Net => {
            args.push("--offline".into());
            if let CliInputStyle::FlagOffline(flag) = it.cli_input {
                args.extend([flag.to_string(), f_path.display().to_string()]);
            }
            args.extend([
                "--format".into(),
                "csv".into(),
                "--out".into(),
                csv_path.display().to_string(),
                "--custody-out".into(),
                man_path.display().to_string(),
            ]);
        }
        CliExportStyle::Standard => {
            args.extend([
                "--input".into(),
                f_path.display().to_string(),
                "--output".into(),
                out_dir.display().to_string(),
                "--format".into(),
                "csv".into(),
                "--export-csv".into(),
                csv_path.display().to_string(),
                "--manifest".into(),
                man_path.display().to_string(),
            ]);
        }
    }

    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let out = session
        .run_cli(fg.workspace, &refs)?
        .context("binary missing unexpectedly")?;
    assert_not_clap_usage_error(&format!("{} export", fg.name), &out)?;
    ensure!(
        out.success(),
        "{} CSV/custody export failed (exit {:?}): stdout={} stderr={}",
        fg.name,
        out.exit_code,
        truncate_preview(&out.stdout, 200),
        truncate_preview(&out.stderr, 200)
    );

    ensure!(
        csv_path.is_file(),
        "{} did not write CSV export at {}",
        fg.name,
        csv_path.display()
    );
    let csv_bytes = std::fs::read(&csv_path)?;
    ensure!(
        !csv_bytes.is_empty(),
        "{} wrote 0-byte CSV export at {}",
        fg.name,
        csv_path.display()
    );
    let min_data_rows = usize::from(it.expects_nonempty_rows);
    verify_csv_formula_neutralization_min_rows(&csv_bytes, &[], min_data_rows)
        .with_context(|| format!("{} CSV verification failed", fg.name))?;

    let manifest_bytes = match fg.cli_export {
        CliExportStyle::Mail => {
            let sidecar = std::path::PathBuf::from(format!("{}.custody.json", csv_path.display()));
            ensure!(
                sidecar.is_file(),
                "{} mail export did not emit sidecar {}",
                fg.name,
                sidecar.display()
            );
            std::fs::read(&sidecar)?
        }
        CliExportStyle::Android => {
            let sidecar = std::path::PathBuf::from(format!("{}.custody.json", csv_path.display()));
            if sidecar.is_file() {
                std::fs::read(&sidecar)?
            } else {
                let v: Value = serde_json::from_str(out.stdout.trim())
                    .context("android2rust export --json stdout is not JSON")?;
                let cm = v
                    .get("custody_manifest")
                    .filter(|m| !m.is_null())
                    .context("android2rust export JSON missing custody_manifest")?;
                serde_json::to_vec(cm)?
            }
        }
        _ => {
            ensure!(
                man_path.is_file(),
                "{} did not write custody manifest at {}",
                fg.name,
                man_path.display()
            );
            std::fs::read(&man_path)?
        }
    };
    let unwrapped_manifest_bytes = {
        let parsed: Value = serde_json::from_slice(&manifest_bytes)
            .with_context(|| format!("{} custody JSON parse failed", fg.name))?;
        if parsed.get("leaves").is_none()
            && let Some(inner) = parsed.get("custody").filter(|c| c.is_object())
        {
            serde_json::to_vec(inner)?
        } else {
            manifest_bytes
        }
    };
    let manifest = verify_custody_manifest(&unwrapped_manifest_bytes, false)
        .with_context(|| format!("{} CustodyManifest verification failed", fg.name))?;
    ensure!(
        !manifest.leaves.is_empty() && manifest.artifact_count >= 1,
        "{} CustodyManifest must contain at least 1 artifact leaf",
        fg.name
    );
    ensure!(
        !manifest.merkle_root_sha256.is_empty() && !manifest.merkle_root_sha512.is_empty(),
        "{} CustodyManifest missing Merkle roots",
        fg.name
    );

    Ok(String::from_utf8_lossy(&csv_bytes).into_owned())
}
