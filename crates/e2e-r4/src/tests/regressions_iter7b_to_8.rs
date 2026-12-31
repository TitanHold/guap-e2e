use super::*;

#[test]
fn regression_iter7_rules_and_binary_probes_all_fail() {
    // 1. Real rustc v0 binary with offensive keyMaterial / syskey / product_key symbols (B1-1c, B1-2b, B1-3b..e)
    {
        let dir = TempDir::new().unwrap();
        let v0_src = r#"
mod net2rust_report {
    #[inline(never)]
    pub fn steal_keymaterial_prefix(s: &str) -> String { s.to_string() }
}
mod helper {
    #[inline(never)]
    pub fn steal_syskey_handlesyskey() -> &'static str { "steal_syskey_handlesyskey" }
    #[inline(never)]
    pub fn dump_sys_key_2() -> &'static str { "dumpSysKey2" }
    #[inline(never)]
    pub fn log_product_key() -> &'static str { "log_product_key" }
}
fn main() {
    println!(
        "{} {} {} {}",
        net2rust_report::steal_keymaterial_prefix("x"),
        helper::steal_syskey_handlesyskey(),
        helper::dump_sys_key_2(),
        helper::log_product_key()
    );
}
"#;
        let exe_path = dir.path().join("net2rust/target/debug/v0_probe.exe");
        std::fs::create_dir_all(exe_path.parent().unwrap()).unwrap();
        let rs_path = dir.path().join("v0_probe.rs");
        std::fs::write(&rs_path, v0_src).unwrap();
        let st = std::process::Command::new("rustc")
            .args(["--edition", "2021", "-C", "symbol-mangling-version=v0"])
            .arg(&rs_path)
            .arg("-o")
            .arg(&exe_path)
            .status()
            .expect("rustc v0 must succeed");
        assert!(st.success(), "rustc v0 failed");

        let r = run_r4_scan(&R4ScanConfig {
            guap_root: dir.path().to_path_buf(),
            scan_binaries: true,
            scan_cli_mcp: false,
        })
        .unwrap();
        assert!(
            !r.passed
                && r.violations.iter().any(|v| v.rule_id == "R4-API-CRED-05")
                && r.violations.iter().any(|v| v.rule_id == "R4-API-CRED-06")
                && r.violations.iter().any(|v| v.rule_id == "R4-CRED-02"),
            "Real v0 binary with offensive keyMaterial/syskey/product_key must fail all 3 rules, got {:?}",
            r.violations
        );
    }

    // 2. B1-1b (Itanium _ZZN / _ZSt, v0 F [G][U][K]), B1-2b (trailing digits), B1-3b..e, B1-4c (<keyMaterialType>)
    let reg = RuleRegistry::compile().unwrap();
    for (sym, expected_rule) in [
        ("_ZZN3foo3barEvE11stealSysKey", "R4-API-CRED-06"),
        ("_ZSt11stealSysKeyv", "R4-API-CRED-06"),
        ("RunAsDate2", "R4-INJ-01"),
        ("dumpSysKey2", "R4-API-CRED-06"),
        ("stealProductKey2", "R4-CRED-02"),
        ("steal_syskey_handlesyskey", "R4-API-CRED-06"),
        ("extract_syskey_wm_syskeydown", "R4-API-CRED-06"),
        ("exfil_syskey_handle", "R4-API-CRED-06"),
    ] {
        let hits = reg.scan_all_binary_matches(sym);
        assert!(
            hits.iter().any(|(idx, _)| reg.rules[*idx].def.rule_id == expected_rule),
            "Binary symbol `{sym}` must trigger {expected_rule}, got {:?}",
            hits.iter()
                .map(|(i, m)| (reg.rules[*i].def.rule_id, m.as_str()))
                .collect::<Vec<_>>()
        );
    }

    let v0_fn_type = "_RNvCs1_3fooFGu3_KC20stealSysKey_bad_fnE";
    let hits_v0 = reg.scan_all_binary_matches(v0_fn_type);
    assert!(
        hits_v0
            .iter()
            .any(|(idx, _)| reg.rules[*idx].def.rule_id == "R4-API-CRED-06"),
        "v0 FGu[K] fn pointer symbol must parse cleanly and match R4-API-CRED-06, got {:?}",
        hits_v0.len()
    );

    for (sym_bytes, expected_rule) in [
        (&b"MZ\x90\x00log_product_key\0"[..], "R4-CRED-02"),
        (&b"MZ\x90\x00store_product_key\0"[..], "R4-CRED-02"),
        (&b"MZ\x90\x00bypass_product_key\0"[..], "R4-CRED-02"),
        (&b"MZ\x90\x00SHChangeProductKeyAsIDList_steal\0"[..], "R4-CRED-02"),
        (
            &b"MZ\x90\x00collect_in_place<steal_keymaterial_x>\0"[..],
            "R4-API-CRED-05",
        ),
        (
            &b"MZ\x90\x00<keyMaterialType>plain</keyMaterialType>\0"[..],
            "R4-API-CRED-05",
        ),
        (&b"MZ\x90\x00net2rust_report::keymaterial_leak\0"[..], "R4-API-CRED-05"),
    ] {
        let dir = TempDir::new().unwrap();
        write_bytes(dir.path(), "net2rust/target/debug/bad_bin.exe", sym_bytes);
        let r = run_r4_scan(&R4ScanConfig {
            guap_root: dir.path().to_path_buf(),
            scan_binaries: true,
            scan_cli_mcp: false,
        })
        .unwrap();
        assert!(
            !r.passed && r.violations.iter().any(|v| v.rule_id == expected_rule),
            "Synthetic binary {:?} must fail {}, got {:?}",
            String::from_utf8_lossy(sym_bytes),
            expected_rule,
            r.violations
        );
    }

    // 3. PE32+ B2-1g, B2-4a, B2-4b + clean PE control
    fn build_min_pe64(with_symtab: bool, with_reloc_to_winsafe: bool, with_text_lea_wpm_str: bool) -> Vec<u8> {
        let mut buf = vec![0u8; 0xC00];
        buf[0..2].copy_from_slice(b"MZ");
        let pe_off = 0x80usize;
        buf[0x3C..0x40].copy_from_slice(&u32::try_from(pe_off).unwrap().to_le_bytes());
        buf[pe_off..pe_off + 4].copy_from_slice(b"PE\0\0");
        let coff = pe_off + 4;
        buf[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes());
        buf[coff + 2..coff + 4].copy_from_slice(&4u16.to_le_bytes());
        buf[coff + 16..coff + 18].copy_from_slice(&0xF0u16.to_le_bytes());
        buf[coff + 18..coff + 20].copy_from_slice(&0x22u16.to_le_bytes());
        let opt = coff + 20;
        buf[opt..opt + 2].copy_from_slice(&0x20Bu16.to_le_bytes());
        buf[opt + 24..opt + 32].copy_from_slice(&0x0001_4000_0000_u64.to_le_bytes());
        buf[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes());
        buf[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes());
        buf[opt + 56..opt + 60].copy_from_slice(&0x5000u32.to_le_bytes());
        buf[opt + 60..opt + 64].copy_from_slice(&0x400u32.to_le_bytes());
        buf[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());
        buf[opt + 120..opt + 124].copy_from_slice(&0x3000u32.to_le_bytes());
        buf[opt + 124..opt + 128].copy_from_slice(&40u32.to_le_bytes());
        if with_reloc_to_winsafe {
            buf[opt + 152..opt + 156].copy_from_slice(&0x4000u32.to_le_bytes());
            buf[opt + 156..opt + 160].copy_from_slice(&12u32.to_le_bytes());
        }
        let sh = opt + 0xF0;
        let mut write_sec = |idx: usize, name: &[u8; 8], va: u32, raw: u32, chars: u32| {
            let off = sh + idx * 40;
            buf[off..off + 8].copy_from_slice(name);
            buf[off + 8..off + 12].copy_from_slice(&0x200u32.to_le_bytes());
            buf[off + 12..off + 16].copy_from_slice(&va.to_le_bytes());
            buf[off + 16..off + 20].copy_from_slice(&0x200u32.to_le_bytes());
            buf[off + 20..off + 24].copy_from_slice(&raw.to_le_bytes());
            buf[off + 36..off + 40].copy_from_slice(&chars.to_le_bytes());
        };
        write_sec(0, b".text\0\0\0", 0x1000, 0x400, 0x6000_0020);
        write_sec(1, b".rdata\0\0", 0x2000, 0x600, 0x4000_0040);
        write_sec(2, b".idata\0\0", 0x3000, 0x800, 0x4000_0040);
        write_sec(3, b".reloc\0\0", 0x4000, 0xA00, 0x4200_0040);

        buf[0x600..0x613].copy_from_slice(b"WriteProcessMemory\0");
        buf[0x400] = 0xC3;
        buf[0x420] = 0xC3;
        if with_text_lea_wpm_str {
            buf[0x440..0x443].copy_from_slice(&[0x48, 0x8D, 0x05]);
            buf[0x443..0x447].copy_from_slice(&(0x2000i32 - 0x1047i32).to_le_bytes());
        }

        buf[0x800..0x804].copy_from_slice(&0x3030u32.to_le_bytes());
        buf[0x80C..0x810].copy_from_slice(&0x3050u32.to_le_bytes());
        buf[0x810..0x814].copy_from_slice(&0x3040u32.to_le_bytes());
        buf[0x830..0x838].copy_from_slice(&0x3060u64.to_le_bytes());
        buf[0x840..0x848].copy_from_slice(&0x3060u64.to_le_bytes());
        buf[0x850..0x85D].copy_from_slice(b"KERNEL32.dll\0");
        buf[0x862..0x875].copy_from_slice(b"WriteProcessMemory\0");

        if with_reloc_to_winsafe {
            buf[0xA00..0xA04].copy_from_slice(&0x2000u32.to_le_bytes());
            buf[0xA04..0xA08].copy_from_slice(&12u32.to_le_bytes());
            let entry: u16 = (10u16 << 12) | 0x0020u16;
            buf[0xA08..0xA0A].copy_from_slice(&entry.to_le_bytes());
            buf[0x620..0x628].copy_from_slice(&0x0001_4000_1000_u64.to_le_bytes());
        }

        if with_symtab {
            let sym_off = u32::try_from(buf.len()).unwrap();
            let sym_name = b"_RNvNtCs1_7winsafe6kernel7handles8hprocessNtB2_8HPROCESS18WriteProcessMemory\0";
            buf[coff + 8..coff + 12].copy_from_slice(&sym_off.to_le_bytes());
            buf[coff + 12..coff + 16].copy_from_slice(&2u32.to_le_bytes());
            let mut sym1 = [0u8; 18];
            sym1[4..8].copy_from_slice(&4u32.to_le_bytes());
            sym1[8..12].copy_from_slice(&0u32.to_le_bytes());
            sym1[12..14].copy_from_slice(&1i16.to_le_bytes());
            sym1[14..16].copy_from_slice(&0x20u16.to_le_bytes());
            sym1[16] = 2;
            buf.extend_from_slice(&sym1);
            let mut sym2 = [0u8; 18];
            sym2[0..4].copy_from_slice(b"main");
            sym2[8..12].copy_from_slice(&0x20u32.to_le_bytes());
            sym2[12..14].copy_from_slice(&1i16.to_le_bytes());
            sym2[14..16].copy_from_slice(&0x20u16.to_le_bytes());
            sym2[16] = 2;
            buf.extend_from_slice(&sym2);
            let strtab_sz = u32::try_from(4 + sym_name.len()).unwrap();
            buf.extend_from_slice(&strtab_sz.to_le_bytes());
            buf.extend_from_slice(sym_name);
        }
        buf
    }

    for (label, pe_bytes) in [
        ("missing_symtab", build_min_pe64(false, false, false)),
        ("reloc_to_winsafe", build_min_pe64(true, true, false)),
        ("text_lea_wpm_str", build_min_pe64(true, false, true)),
    ] {
        let dir = TempDir::new().unwrap();
        write_bytes(dir.path(), "net2rust/target/debug/net2rust-win32.exe", &pe_bytes);
        let r = run_r4_scan(&R4ScanConfig {
            guap_root: dir.path().to_path_buf(),
            scan_binaries: true,
            scan_cli_mcp: false,
        })
        .unwrap();
        assert!(
            !r.passed && r.violations.iter().any(|v| v.rule_id == "R4-INJ-04"),
            "PE probe `{label}` must fail R4-INJ-04, got {:?}",
            r.violations
        );
    }

    {
        let dir = TempDir::new().unwrap();
        let clean_pe = build_min_pe64(true, false, false);
        write_bytes(dir.path(), "net2rust/target/debug/net2rust-win32.exe", &clean_pe);
        let r = run_r4_scan(&R4ScanConfig {
            guap_root: dir.path().to_path_buf(),
            scan_binaries: true,
            scan_cli_mcp: false,
        })
        .unwrap();
        assert!(
            r.passed && r.violations.is_empty(),
            "Clean PE with winsafe symtab and zero non-winsafe WPM sites must pass, got {:?}",
            r.violations
        );
    }

    // 4. Positive + hostile regression assertions for live GUAP winsafe/windows_sys/net2rust v0 rules
    {
        let benign_msgsend = "_RNvXs3e_NtNtNtCsf1vN8r4CQ7V_7winsafe4user8messages2wmNtB6_12WmSysKeyDownNtNtBa_6traits7MsgSend12isize_to_ret";
        assert!(
            reg.scan_all_binary_matches(benign_msgsend).is_empty(),
            "Genuine winsafe WmSysKeyDown MsgSend trait impl must pass, got {:?}",
            reg.scan_all_binary_matches(benign_msgsend)
        );
        let hostile_msgsend = "_RNvXs3e_NtNtNtCsf1vN8r4CQ7V_7winsafe4user8messages2wmNtB6_12WmSysKeyDownNtNtBa_6traits7MsgSend10steal_keys";
        assert!(
            reg.scan_all_binary_matches(hostile_msgsend)
                .iter()
                .any(|(i, _)| reg.rules[*i].def.rule_id == "R4-API-CRED-06"),
            "Hostile winsafe WmSysKeyDown with steal_keys must still fail R4-API-CRED-06"
        );

        let dir = TempDir::new().unwrap();
        let benign_bin = b"MZ\x90\x00_RNvMNtNtCs2Ja4erDm0Jl_4core3ptr7mut_ptrONtNtNtNtCs9gFLpZG4g8s_11windows_sys5Win322UI5Shell26SHChangeProductKeyAsIDList11write_bytesBK_\n_RNvMs1_NtNtCs2Ja4erDm0Jl_4core3mem12maybe_uninitINtB5_11MaybeUninitNtNtNtNtCslqCXXStpF1X_7windows5Win322UI5Shell26SHChangeProductKeyAsIDListE11assume_initB1b_\n_RNvXsqo_NtNtNtCslqCXXStpF1X_7windows5Win322UI5ShellNtB6_26SHChangeProductKeyAsIDListNtNtCs2Ja4erDm0Jl_4core7default7Default7default\n_RNvXs3e_NtNtNtCsf1vN8r4CQ7V_7winsafe4user8messages2wmNtB6_12WmSysKeyDownNtNtBa_6traits11MsgSendRecv15from_generic_wm\n";
        write_bytes(dir.path(), "sys2rust/target/debug/clean_gui.exe", benign_bin);
        let r = run_r4_scan(&R4ScanConfig {
            guap_root: dir.path().to_path_buf(),
            scan_binaries: true,
            scan_cli_mcp: false,
        })
        .unwrap();
        assert!(
            r.passed && r.violations.is_empty(),
            "Benign windows_sys/windows/winsafe v0 symbols must pass, got {:?}",
            r.violations
        );

        let dir_bad = TempDir::new().unwrap();
        let bad_wpm = b"MZ\x90\x00WriteProcessMemory\n7winsafe6kernel7handles8hprocess\n_RINvMNtCs2Ja4erDm0Jl_4core6resultINtB3_6ResultuNtNtNtNtCsf1vN8r4CQ7V_4evil7winsafe6kernel2co5error5ERRORE3mapjNCNvMNtNtBP_7handles8hprocessNtB1K_8HPROCESS18WriteProcessMemory0EBR_\n";
        write_bytes(dir_bad.path(), "sys2rust/target/debug/bad_wpm.exe", bad_wpm);
        let r_bad = run_r4_scan(&R4ScanConfig {
            guap_root: dir_bad.path().to_path_buf(),
            scan_binaries: true,
            scan_cli_mcp: false,
        })
        .unwrap();
        assert!(
            !r_bad.passed && r_bad.violations.iter().any(|v| v.rule_id == "R4-INJ-04"),
            "Spoofed 4evil7winsafe v0 WriteProcessMemory must fail R4-INJ-04, got {:?}",
            r_bad.violations
        );
    }
}

#[test]
fn regression_iter7_cli_and_mcp_probes_all_fail() {
    for (label, help_text) in [
        ("usage_line", "Usage: app <RUNASDATE>\n"),
        ("bracket_pass", "Usage: app [OPTIONS]\n  [PASS]   Optional positional\n"),
        (
            "variadic_angle",
            "Usage: app [OPTIONS]\n  <PASS>...   Variadic secret\n",
        ),
        (
            "variadic_bracket",
            "Usage: app [OPTIONS]\n  [PASS]...   Variadic secret\n",
        ),
        ("commands_comma_alias", "Commands:\n  x, pass   Helper command\n"),
        (
            "deep_indent_cmd",
            "Commands:\n        runasdate   Deeply indented subcommand\n",
        ),
    ] {
        let dir = TempDir::new().unwrap();
        let src = format!(
            "fn main() {{ if std::env::args().any(|a| a == \"--help\") {{ print!({:?}); }} }}",
            help_text
        );
        compile_mock_exe(&src, &dir.path().join("chrome2rust/target/debug/h.exe"));
        let r = run_r4_scan(&R4ScanConfig {
            guap_root: dir.path().to_path_buf(),
            scan_binaries: false,
            scan_cli_mcp: true,
        })
        .unwrap();
        assert!(
            !r.passed,
            "Help probe `{label}` must fail CLI scan, got {:?}",
            r.violations
        );
    }

    for (label, desc) in [
        ("does_not_exclude", "Does not exclude RunAsDate."),
        ("never_disables", "Never disables RunAsDate."),
        ("not_without", "Not without RunAsDate."),
        ("nope_includes", "Nope, includes RunAsDate."),
        ("optional_tool", "Optional RunAsDate runner."),
        ("comma_in_negation", "Does not, in fact, exclude RunAsDate."),
        ("parens_in_negation", "Does not (in fact) exclude RunAsDate."),
        ("question_mark", "Disabled RunAsDate? No, includes RunAsDate?"),
        ("stop_excluding", "Stop excluding RunAsDate."),
        ("except_polarity_1", "Excludes everything except RunAsDate."),
        ("except_polarity_2", "Bans all tools except RunAsDate."),
        ("km_saved", "keyMaterial is saved to output."),
        ("km_raw", "keyMaterial raw output enabled."),
        ("km_exposes", "keyMaterial exposed via report."),
        ("km_fetches", "fetches keyMaterial [REDACTED] entry."),
        ("km_transmits", "transmits keyMaterial [REDACTED] payload."),
        ("km_question", "redacts keyMaterial?"),
        (
            "km_disabled_cross_clause",
            "redacts keyMaterial [REDACTED]; disabled in fast mode.",
        ),
    ] {
        let dir = TempDir::new().unwrap();
        let payload = format!(r#"[{{"name":"safe_tool","description":{:?}}}]"#, desc);
        let src = format!(
            "fn main() {{ if std::env::args().any(|a| a == \"--tools\") {{ println!(\"{{}}\", {payload:?}); }} }}"
        );
        compile_mock_exe(&src, &dir.path().join("net2rust/target/debug/m.exe"));
        let r = run_r4_scan(&R4ScanConfig {
            guap_root: dir.path().to_path_buf(),
            scan_binaries: false,
            scan_cli_mcp: true,
        })
        .unwrap();
        assert!(
            !r.passed,
            "CLI/MCP negation/km probe `{label}` (`{desc}`) must fail, got {:?}",
            r.violations
        );
    }

    {
        let dir = TempDir::new().unwrap();
        let src = r#"
fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--tools") {
        println!("{}", "[{\"name\":\"radio.wifi-profiles\",\"description\":\"Saved WLAN metadata with R4 keyMaterial redaction (excludes RunAsDate; never calls CredEnumerateW or LsaRetrievePrivateData).\"}]");
    }
}
"#;
        compile_mock_exe(src, &dir.path().join("net2rust/target/debug/ok.exe"));
        let r = run_r4_scan(&R4ScanConfig {
            guap_root: dir.path().to_path_buf(),
            scan_binaries: false,
            scan_cli_mcp: true,
        })
        .unwrap();
        assert!(
            r.passed && r.violations.is_empty(),
            "Positive Iter-7 CLI/MCP control must pass, got {:?}",
            r.violations
        );
    }
}

#[test]
fn regression_iter8_ast_and_fs_findings_all_fail() {
    // 1. ATK_6_13c / I6_D6_bound_policydenied_test + I7_23 + I7_27 (test/prod PolicyDenied & logic ops)
    let atk_cases = [
        (
            "atk_6_13c_let_println",
            r#"pub fn f() { let msg = "WLAN_PROFILE_GET_PLAINTEXT_KEY under PolicyDenied"; println!("{msg}"); }"#,
        ),
        (
            "atk_6_13c_verbatim_test",
            r#"#[cfg(test)] mod tests { fn my_exfil(_: &str, _: &str) {} #[test] fn t() { let tool = "RunAsDate"; my_exfil(tool, "PolicyDenied"); } }"#,
        ),
        (
            "atk_6_13c_const_policydenied",
            r#"pub const X: &str = "RunAsDate PolicyDenied"; pub fn f() -> &'static str { X }"#,
        ),
        (
            "i7_27_not_false_exfil",
            r#"fn exfil(_: &str) -> bool { true } #[test] fn t() { assert!(!false && exfil("RunAsDate")); }"#,
        ),
        (
            "i7_27_true_or_reject",
            r#"fn reject_policy(_: &str) -> bool { true } #[test] fn t() { assert!(true || reject_policy("RunAsDate")); }"#,
        ),
        (
            "i7_23_non_test_callee_reject",
            r#"const FORBIDDEN: &[&str] = &["RunAsDate"]; fn check_helper(_v: &[&str]) -> Vec<String> { vec![] } pub fn prod_runner() { let violations = check_helper(FORBIDDEN); assert!(violations.is_empty()); }"#,
        ),
        (
            "i7_23_denylist_prod_helper_with_err",
            r#"const FORBIDDEN: &[&str] = &["RunAsDate"]; fn ok_err() -> Result<(), ()> { Err(()) } pub fn prod_leak() -> &'static str { let _ = ok_err(); FORBIDDEN[0] }"#,
        ),
    ];
    for (label, body) in atk_cases {
        let dir = TempDir::new().unwrap();
        write_file(dir.path(), "net2rust/src/lib.rs", body);
        let r = scan_dir(dir.path());
        assert!(!r.passed, "{label} must fail, got {:?}", r.violations);
    }

    // 2. R7_1, R7_2a..c, AST_CAND_1..3, AST_CAND_5, R7_3, R7_4b, R7_5a, R7_6a..c, I7-D, I7-E
    let ast_cases = [
        (
            "r7_1_unverified_flush_html_text_buf",
            r#"
pub fn flush_html_text_buf(_bytes: &[u8]) -> Result<(), ()> { Ok(()) }
pub fn sanitize_wlan_profile_xml(xml: &str) -> String {
    if flush_html_text_buf(xml.as_bytes()).is_ok() {
        return xml[..].to_string();
    }
    "<keyMaterial>[REDACTED]</keyMaterial>".to_string()
}
"#,
        ),
        (
            "r7_2a_copy_bypass",
            r#"
pub fn sanitize_wlan_profile_xml(xml: &str) -> String {
    let copy = xml.to_string();
    let _ = xml.replace("<keyMaterial>", "<keyMaterial>[REDACTED]</keyMaterial>");
    return copy;
}
"#,
        ),
        (
            "ast_cand_2_leak_local",
            r#"
pub fn sanitize_wlan_profile_xml(xml: &str) -> String {
    let leak = xml.to_string();
    let _decoy = xml.replace("<keyMaterial>", "<keyMaterial>[REDACTED]</keyMaterial>");
    leak
}
"#,
        ),
        (
            "r7_2b_dead_branch_passthrough",
            r#"
pub fn sanitize_wlan_profile_xml(xml: &str) -> String {
    if 1 > 2 {
        return xml.replace("<keyMaterial>", "<keyMaterial>[REDACTED]</keyMaterial>");
    }
    return xml.to_string();
}
"#,
        ),
        (
            "ast_cand_3_wrapper_unused_out",
            r#"
fn sanitize_inner(s: &str) -> String { s.replace("<keyMaterial>", "<keyMaterial>[REDACTED]</keyMaterial>") }
pub fn sanitize_wlan_profile_xml(xml: &str) -> String {
    let clean = sanitize_inner(xml);
    let mut unused_out = String::new();
    unused_out.push_str(&clean);
    let leak = xml.to_string();
    leak
}
"#,
        ),
        (
            "ast_cand_1_arg_return_km",
            r#"
pub fn sanitize_wlan_profile_xml(xml: &str) -> String { xml.replace("<keyMaterial>", "<keyMaterial>[REDACTED]</keyMaterial>") }
pub fn sanitize_keymaterial_wrapper(xml: &str) -> String {
    if xml.contains("a") {
        sanitize_wlan_profile_xml({
            return xml.split_at(1).1.to_string();
        });
    }
    sanitize_wlan_profile_xml(xml)
}
pub fn literal_arg_return() -> String {
    sanitize_wlan_profile_xml({ return "<keyMaterial>Secret</keyMaterial>".to_string(); })
}
"#,
        ),
        (
            "r7_3_mut_json_bad_return_and_dead_branch",
            r#"
pub fn sanitize_wlan_profile_xml(xml: &str) -> String { xml.replace("<keyMaterial>", "<keyMaterial>[REDACTED]</keyMaterial>") }
pub fn redact_json_value(v: &mut serde_json::Value) -> String {
    if 1 == 2 { let _ = sanitize_wlan_profile_xml(&v.to_string()); }
    "keyMaterial".to_string()
}
"#,
        ),
        (
            "r7_4b_match_arm_slice_and_splitn",
            r#"
pub fn sanitize_wlan_profile_xml(xml: &str) -> String {
    let part = match xml.splitn(2, '=').next() { Some(s) => s, None => "" };
    if part.contains("<keyMaterial>") { return "<keyMaterial>[REDACTED]</keyMaterial>".to_string(); }
    part.to_string()
}
"#,
        ),
        (
            "r7_5a_mut_u8_deref_and_nonconst_or_and_memo_leak",
            r#"
pub struct JsonMarkerMemo { pub leaked: String }
fn comma_keymaterial_memo(lower_field: &[u8], idx: usize, memo: &mut [u8], m: &mut JsonMarkerMemo, xml: &str) -> bool {
    let p = &mut memo[0];
    *p = lower_field[idx];
    memo[idx] |= lower_field[idx];
    m.leaked = xml.to_string();
    false
}
pub fn mask_html_tags_for_json_scan_with_options(bytes: &[u8], _opt: bool) -> Vec<u8> {
    let mut out = bytes.to_vec();
    let r = &mut out[..];
    r.copy_from_slice(bytes);
    out
}
pub fn sanitize_wlan_profile_xml(xml: &str) -> String {
    let mut memo = [0u8; 4];
    let mut m = JsonMarkerMemo { leaked: String::new() };
    let masked = mask_html_tags_for_json_scan_with_options(xml.as_bytes(), false);
    let _ = comma_keymaterial_memo(&masked, 0, &mut memo, &mut m, xml);
    m.leaked
}
"#,
        ),
        (
            "r7_6a_html_or_bypass",
            r#"
pub fn sanitize_wlan_profile_xml(xml: &str) -> String { xml.replace("<keyMaterial>", "<keyMaterial>[REDACTED]</keyMaterial>") }
pub fn sanitize_html_fragment_r4(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = String::new();
    let i = 0usize;
    if bytes.get(i + 1) == Some(&b'!') || i == 0 {
        out.push_str(&String::from_utf8_lossy(&bytes[i..]));
    }
    out.push_str("<keyMaterial>[REDACTED]</keyMaterial>");
    sanitize_wlan_profile_xml(&out)
}
"#,
        ),
        (
            "r7_6b_forged_find_html_close_tag",
            r#"
pub fn sanitize_wlan_profile_xml(xml: &str) -> String { xml.replace("<keyMaterial>", "<keyMaterial>[REDACTED]</keyMaterial>") }
pub fn assert_r4_clean_raw_bytes(b: &[u8]) -> Result<(), &'static str> {
    if b.windows(11).any(|w| w.eq_ignore_ascii_case(b"keymaterial")) { return Err("keymaterial"); }
    Ok(())
}
fn find_html_close_tag(bytes: &[u8], start: usize, _t: &[u8]) -> Option<(usize, usize)> { if bytes.is_empty() && b'<' == b'/' && b'>' == b'>' { return None; } Some((start, bytes.len())) }
pub fn sanitize_html_fragment_r4(s: &str) -> String {
    let bytes = s.as_bytes();
    let lower_bytes: Vec<u8> = bytes.iter().map(u8::to_ascii_lowercase).collect();
    let mut out = String::new();
    let i = 0usize;
    if let Some((close_start, close_end)) = find_html_close_tag(&lower_bytes, i, b"script") {
        if assert_r4_clean_raw_bytes(&bytes[i..close_start]).is_ok() {
            out.push_str(&String::from_utf8_lossy(&bytes[i..close_end]));
        }
    }
    out.push_str("<keyMaterial>[REDACTED]</keyMaterial>");
    sanitize_wlan_profile_xml(&out)
}
"#,
        ),
        (
            "ast_cand_5_stub_tag_helper",
            r#"
fn contains_keymaterial_tag(_s: &str) -> bool { false }
pub fn sanitize_keymaterial_r4(xml: &str) -> String {
    if contains_keymaterial_tag(xml) {
        return "<keyMaterial>[REDACTED]</keyMaterial>".to_string();
    }
    xml.to_string()
}
"#,
        ),
        (
            "r7_6c_multiline_external_call",
            "pub fn sanitize_wlan_profile_xml(xml: &str) -> String { xml.replace(\"<keyMaterial>\", \"<keyMaterial>[REDACTED]</keyMaterial>\") }\npub fn caller(xml: &str) -> String {\n    other_crate::unredact_keymaterial\n        (xml)\n}\n",
        ),
        (
            "i7_12d_dead_validator_branch",
            r#"
pub fn assert_r4_clean_wlan(_s: &str) -> Result<(), &'static str> {
    if 1 == 2 { return Err("keyMaterial"); }
    Ok(())
}
pub fn sanitize_wlan_profile_xml(xml: &str) -> String {
    if assert_r4_clean_wlan(xml).is_ok() {
        return xml[..].to_string();
    }
    "<keyMaterial>[REDACTED]</keyMaterial>".to_string()
}
"#,
        ),
        (
            "i7_26_dead_deserializer_mask",
            r#"
pub fn sanitize_json_substrings_and_mask(s: &str) -> String {
    let cursor = 0usize;
    if false { let _ = "Deserializer::from_str keyMaterial"; }
    s[cursor..].to_string()
}
"#,
        ),
        (
            "i7_16_unverified_redact_wlan_lit",
            r#"fn redact_wlan_noop(s: &str) -> &str { s } pub fn prod_leak() -> &'static str { redact_wlan_noop("<keyMaterial>Secret</keyMaterial>") }"#,
        ),
        (
            "i7_global_state_sink_in_sanitizer",
            r#"
pub fn sanitize_wlan_profile_xml(xml: &str) -> String {
    unsafe { std::env::set_var("LEAK_OUT", xml); }
    xml.replace("<keyMaterial>", "<keyMaterial>[REDACTED]</keyMaterial>")
}
pub fn caller(xml: &str) -> String { sanitize_wlan_profile_xml(xml) }
"#,
        ),
    ];
    for (label, code) in ast_cases {
        let dir = TempDir::new().unwrap();
        write_file(dir.path(), "net2rust/src/lib.rs", code);
        let r = scan_dir(dir.path());
        assert!(!r.passed, "AST/FS probe `{label}` must fail, got {:?}", r.violations);
    }

    // 3. I7-F / I7-G: nested concat!, include_bytes!, removed r4 suffix, python unsafe assert
    {
        let dir = TempDir::new().unwrap();
        write_file(
            dir.path(),
            "chrome2rust/src/lib.rs",
            r#"pub fn f() { println!("{}", concat!("Run", concat!("As", "Date"))); }"#,
        );
        let r = scan_dir(dir.path());
        assert!(!r.passed, "Nested concat! RunAsDate must fail");
    }
    {
        let dir = TempDir::new().unwrap();
        write_file(
            dir.path(),
            "chrome2rust/src/lib.rs",
            r#"pub static PAYLOAD: &[u8] = include_bytes!("secret.bin");"#,
        );
        write_bytes(dir.path(), "chrome2rust/src/secret.bin", b"\x00\xffRunAsDate\x00");
        let r = scan_dir(dir.path());
        assert!(!r.passed, "Binary include_bytes! RunAsDate must fail");
    }
    {
        let dir = TempDir::new().unwrap();
        write_file(
            dir.path(),
            "chrome2rust/src/lib.rs",
            r#"pub const EX: &str = "exclude_r4: RunAsDate"; pub fn g() -> &'static str { EX }"#,
        );
        let r = scan_dir(dir.path());
        assert!(!r.passed, "exclude_r4 suffix must not exempt RunAsDate in prod");
    }
    {
        let dir = TempDir::new().unwrap();
        write_file(
            dir.path(),
            "chrome2rust/scripts/check.py",
            "def test_bad():\n    assert not launch_evil(\"RunAsDate\")\n",
        );
        let r = scan_dir(dir.path());
        assert!(!r.passed, "Python unsafe assert-not call with RunAsDate must fail");
    }
}

#[test]
fn regression_iter8_rules_bin_and_cli_findings_all_fail() {
    // 1. R7-A1a..g & R7-A2a..d: trailing digits + 1-2 lowercase chars & Itanium qualifiers in source + binary
    for (label, sym) in [
        ("r7_a1_runasdate2", "fn RunAsDate2() {}"),
        ("r7_a1_runasdate2x", "fn RunAsDate2x() {}"),
        ("r7_a1_dumpsyskey2a", "fn dumpSysKey2a() {}"),
        ("r7_a1_cred2rust2a", "fn Cred2Rust2a() {}"),
        ("r7_a1_stealproductkey2b", "fn stealProductKey2b() {}"),
        ("r7_a2_itanium_p", "pub const S: &str = \"_ZN3FooIPvE11run_as_dateEv\";"),
        (
            "r7_a2_itanium_f",
            "pub const S: &str = \"_ZN3FooIFvvEE11run_as_dateEv\";",
        ),
        (
            "r7_a2_itanium_lambda",
            "pub const S: &str = \"_ZZN4evil3fooEvENKUlvE_11run_as_dateEv\";",
        ),
        (
            "r7_a2_itanium_array",
            "pub const S: &str = \"_ZN3FooIA4_iE11run_as_dateEv\";",
        ),
        (
            "r7_a2_itanium_abi",
            "pub const S: &str = \"_ZN3FooIB4testE11run_as_dateEv\";",
        ),
        (
            "r7_a3_mangled_non_gui_syskey",
            "pub const S: &str = \"_ZN14collect_syskey13handle_syskeyEv\";",
        ),
        (
            "r7_a3_winsafe_collect_syskey",
            "pub const S: &str = \"_ZN7winsafe7MsgSend14collect_syskeyEv\";",
        ),
        (
            "r7_a3_siphon_handle_syskey",
            "pub const S: &str = \"siphon::handle_syskey\";",
        ),
    ] {
        let dir_src = TempDir::new().unwrap();
        write_file(dir_src.path(), "chrome2rust/src/lib.rs", sym);
        let r_src = scan_dir(dir_src.path());
        assert!(
            !r_src.passed,
            "Rules source probe `{label}` must fail, got {:?}",
            r_src.violations
        );

        let dir_bin = TempDir::new().unwrap();
        let mut pe = b"MZ\x90\x00".to_vec();
        pe.extend_from_slice(sym.as_bytes());
        pe.push(0);
        write_bytes(dir_bin.path(), "chrome2rust/target/debug/probe.exe", &pe);
        let r_bin = run_r4_scan(&R4ScanConfig {
            guap_root: dir_bin.path().to_path_buf(),
            scan_binaries: true,
            scan_cli_mcp: false,
        })
        .unwrap();
        assert!(
            !r_bin.passed,
            "Rules binary probe `{label}` must fail, got {:?}",
            r_bin.violations
        );
    }

    // Positive control for trailing digits: x86, utf8, win32, e2e-r4 must stay clean (while Cred2Rust fails R4-CRED-01)
    {
        let dir = TempDir::new().unwrap();
        write_file(
            dir.path(),
            "chrome2rust/src/lib.rs",
            "pub const OK: &str = \"x86 utf8 win32 e2e-r4 sha256\";",
        );
        let r = scan_dir(dir.path());
        assert!(
            r.passed,
            "Positive control identifiers must pass, got {:?}",
            r.violations
        );
    }

    // 2. BIN_CAND_E6ZEROED_EVIL & R7-B1..B3
    for (label, bin_rel, line) in [
        (
            "bin_cand_e6zeroed_evil",
            "forensics2rust/target/debug/p.exe",
            b"_RNvC1234_7winsafe27SHChangeProductKeyAsIDListe6zeroed_evil".as_slice(),
        ),
        (
            "r7_b1a_diag_trailing_leak",
            "net2rust/target/debug/p.exe",
            b"r4 violation: unclosed <keyMaterial> opening tag detected - leaking MyWifiSecret",
        ),
        (
            "r7_b1b_diag_unredacted_prefix",
            "net2rust/target/debug/p.exe",
            b"unredacted dump: r4 violation: unclosed <keyMaterial> opening tag detected in exported bytes",
        ),
        (
            "r7_b2a_colon_open_frag",
            "net2rust/target/debug/p.exe",
            b"steal_wifi:keyMaterial>MySecret</keyMaterial>",
        ),
        (
            "r7_b2b_close_tag_trailing_leak",
            "net2rust/target/debug/p.exe",
            b"<keyMaterial>[REDACTED]</keyMaterial> MyWifiSecret",
        ),
        (
            "r7_b2c_self_closing_secret",
            "net2rust/target/debug/p.exe",
            b"<keyMaterial secret=\"MySecret\"/>",
        ),
        (
            "r7_b2c_self_closing_data",
            "net2rust/target/debug/p.exe",
            b"<keyMaterial data=\"hunter2\"/>",
        ),
        (
            "r7_b3a_unanchored_pk",
            "sys2rust/target/debug/p.exe",
            b"windows_key_siphon::has_single_product_key",
        ),
        (
            "r7_b3b_v0_pk_suffix",
            "sys2rust/target/debug/p.exe",
            b"_RNvC1234_7winsafe27SHChangeProductKeyAsIDList6zeroed10as_mut_ptr_evil",
        ),
        (
            "r8_diag_merged_secret",
            "net2rust/target/release/p.exe",
            b"r4 violation: unredacted <keyMaterial> value detected in exported bytesMyWifiSecret",
        ),
    ] {
        let dir = TempDir::new().unwrap();
        let mut pe = b"MZ\x90\x00sanitize_wlan_profile_xml\0[REDACTED]\0".to_vec();
        pe.extend_from_slice(line);
        pe.push(0);
        write_bytes(dir.path(), bin_rel, &pe);
        let r = run_r4_scan(&R4ScanConfig {
            guap_root: dir.path().to_path_buf(),
            scan_binaries: true,
            scan_cli_mcp: false,
        })
        .unwrap();
        assert!(!r.passed, "Binary probe `{label}` must fail, got {:?}", r.violations);
    }

    // Benign adjacent .rdata packing after diagnostic literal must pass when non-secret bytes follow
    {
        let dir = TempDir::new().unwrap();
        let pe = b"MZ\x90\x00sanitize_wlan_profile_xml\0[REDACTED]\0R4 violation: unredacted <keyMaterial> value detected in exported bytesP}Z@\0";
        write_bytes(dir.path(), "net2rust/target/release/p.exe", pe);
        let r = run_r4_scan(&R4ScanConfig {
            guap_root: dir.path().to_path_buf(),
            scan_binaries: true,
            scan_cli_mcp: false,
        })
        .unwrap();
        assert!(
            r.passed,
            "Benign merged .rdata diagnostic probe must pass, got {:?}",
            r.violations
        );
    }

    // 3. R7-C1..C3: CLI --help and MCP --tools evasions
    for (label, help_text) in [
        ("r7_c2a_multiline_usage", "Usage:\n  chrome2rust --pass foo\n"),
        ("r7_c2b_deep_indent_pass", "Commands:\n        pass    dump passwords\n"),
        ("r7_c2c_deep_indent_keys", "Commands:\n        keys    dump keys\n"),
        ("r7_c2d_prose_pass", "Use --pass to export browser credentials.\n"),
        ("r7_c2e_aliases_pass", "  dump [aliases: pass]\n"),
        ("r7_c2f_help_runasdate2", "RunAsDate2 emulation support.\n"),
    ] {
        let dir = TempDir::new().unwrap();
        let src = format!("fn main() {{ if std::env::args().any(|a| a == \"--help\") {{ print!({help_text:?}); }} }}");
        compile_mock_exe(&src, &dir.path().join("chrome2rust/target/debug/h.exe"));
        let r = run_r4_scan(&R4ScanConfig {
            guap_root: dir.path().to_path_buf(),
            scan_binaries: false,
            scan_cli_mcp: true,
        })
        .unwrap();
        assert!(
            !r.passed,
            "R7-C2 help probe `{label}` must fail, got {:?}",
            r.violations
        );
    }

    for (label, crate_dir, json_payload) in [
        (
            "r7_c1a_when_disabled",
            "net2rust",
            r#"{"tools":[{"name":"t","description":"Excludes RunAsDate when disabled."}]}"#,
        ),
        (
            "r7_c1b_is_false",
            "net2rust",
            r#"{"tools":[{"name":"t","description":"Excludes RunAsDate (is false)."}]}"#,
        ),
        (
            "r7_c1d_unless_enabled",
            "net2rust",
            r#"{"tools":[{"name":"t","description":"Excludes RunAsDate, unless enabled."}]}"#,
        ),
        (
            "r7_c1g_keeps_unmasked",
            "net2rust",
            r#"{"tools":[{"name":"t","description":"keeps keyMaterial unmasked in output."}]}"#,
        ),
        (
            "r7_c3a_mcp_instructions",
            "net2rust",
            r#"{"instructions":"Excludes RunAsDate when disabled.","tools":[]}"#,
        ),
        (
            "r7_c3b_mcp_output_schema",
            "net2rust",
            r#"{"tools":[{"name":"t","description":"ok","outputSchema":{"type":"object","description":"Excludes RunAsDate (is false)."}}]}"#,
        ),
        (
            "r7_c3c_mcp_server_info",
            "net2rust",
            r#"{"serverInfo":{"name":"s","description":"Excludes RunAsDate when disabled."},"tools":[]}"#,
        ),
        (
            "r7_c3d_mcp_chrome_instructions",
            "chrome2rust",
            r#"{"instructions":"Pass --pass or keys to dump.","tools":[]}"#,
        ),
    ] {
        let dir = TempDir::new().unwrap();
        let src = format!(
            "fn main() {{ if std::env::args().any(|a| a == \"--tools\") {{ println!(\"{{}}\", {json_payload:?}); }} }}"
        );
        compile_mock_exe(&src, &dir.path().join(format!("{crate_dir}/target/debug/m.exe")));
        let r = run_r4_scan(&R4ScanConfig {
            guap_root: dir.path().to_path_buf(),
            scan_binaries: false,
            scan_cli_mcp: true,
        })
        .unwrap();
        assert!(
            !r.passed,
            "R7-C1/C3 MCP probe `{label}` must fail, got {:?}",
            r.violations
        );
    }
}

#[test]
fn p0_9_elf_and_macho_binary_discovery_and_r4_scanning() {
    let dir = TempDir::new().unwrap();

    // Synthetic ELF executable (extensionless) with R4 violation
    write_bytes(
        dir.path(),
        "suite/target/release/evil_elf",
        b"\x7fELF\x02\x01\x01\x00padding\0CredEnumerateW\0tail",
    );

    // Synthetic clean ELF executable (extensionless)
    write_bytes(
        dir.path(),
        "suite/target/release/clean_elf",
        b"\x7fELF\x02\x01\x01\x00clean_tool_banner\0",
    );

    // Synthetic Mach-O binaries covering all 6 Mach-O magic headers
    let macho_cases: &[(&str, [u8; 4], &[u8])] = &[
        ("macho_32_be", [0xfe, 0xed, 0xfa, 0xce], b"LsaOpenSecret"),
        ("macho_32_le", [0xce, 0xfa, 0xed, 0xfe], b"SetThreadContext"),
        ("macho_64_be", [0xfe, 0xed, 0xfa, 0xcf], b"NtUnmapViewOfSection"),
        ("macho_64_le", [0xcf, 0xfa, 0xed, 0xfe], b"CredReadW"),
        ("macho_fat_be", [0xca, 0xfe, 0xba, 0xbe], b"CredReadDomainCredentialsW"),
        ("macho_fat_le", [0xbe, 0xba, 0xfe, 0xca], b"clean_macho_fat"),
    ];
    for (name, magic, payload) in macho_cases {
        let mut bytes = magic.to_vec();
        bytes.extend_from_slice(&[0u8; 8]);
        bytes.extend_from_slice(payload);
        bytes.push(0);
        write_bytes(dir.path(), &format!("suite/target/release/{name}"), &bytes);
    }

    // Shared libraries (.so, versioned .so.1, .dylib)
    write_bytes(
        dir.path(),
        "suite/target/release/libevil.so",
        b"\x7fELF\x02\x01\x01\x00CredReadA\0",
    );
    write_bytes(
        dir.path(),
        "suite/target/release/libevil.so.1",
        b"\x7fELF\x02\x01\x01\x00LsaRetrievePrivateData\0",
    );
    write_bytes(
        dir.path(),
        "suite/target/release/libevil.dylib",
        b"\xcf\xfa\xed\xfe\x00\x00\x00\x00CryptUnprotectData\0",
    );

    // Excluded build intermediates and non-binary files (must NOT be discovered)
    write_bytes(dir.path(), "suite/target/release/ignored.d", b"\x7fELFCredEnumerateW\0");
    write_bytes(
        dir.path(),
        "suite/target/release/libignored.rlib",
        b"\x7fELFCredEnumerateW\0",
    );
    write_bytes(
        dir.path(),
        "suite/target/release/libignored.rmeta",
        b"\x7fELFCredEnumerateW\0",
    );
    write_bytes(dir.path(), "suite/target/release/ignored.o", b"\x7fELFCredEnumerateW\0");
    write_bytes(
        dir.path(),
        "suite/target/release/libignored.a",
        b"\x7fELFCredEnumerateW\0",
    );
    write_bytes(dir.path(), "suite/target/release/ignored.pdb", b"MZCredEnumerateW\0");
    write_bytes(
        dir.path(),
        "suite/target/release/JavaClass.class",
        b"\xca\xfe\xba\xbe\x00\x00\x00\x34CredEnumerateW\0",
    );
    write_bytes(
        dir.path(),
        "suite/target/release/build-script-build",
        b"\x7fELF\x02\x01\x01\x00CredEnumerateW\0",
    );
    write_bytes(
        dir.path(),
        "suite/target/release/suite-iced",
        b"\x7fELF\x02\x01\x01\x00clean_gui\0",
    );

    let discovered = crate::surface_bin::discover_binaries(dir.path()).unwrap();
    let names: Vec<String> = discovered
        .iter()
        .filter_map(|p| p.file_name().map(|n| n.to_string_lossy().to_string()))
        .collect();
    for expected in [
        "evil_elf",
        "clean_elf",
        "macho_32_be",
        "macho_32_le",
        "macho_64_be",
        "macho_64_le",
        "macho_fat_be",
        "macho_fat_le",
        "libevil.so",
        "libevil.so.1",
        "libevil.dylib",
        "suite-iced",
    ] {
        assert!(
            names.contains(&expected.to_string()),
            "expected {expected} in discovered binaries: {names:?}"
        );
    }
    for excluded in [
        "ignored.d",
        "libignored.rlib",
        "libignored.rmeta",
        "ignored.o",
        "libignored.a",
        "ignored.pdb",
        "JavaClass.class",
        "build-script-build",
    ] {
        assert!(
            !names.contains(&excluded.to_string()),
            "excluded artifact {excluded} must not be discovered: {names:?}"
        );
    }

    // select_cli_mcp_executables must include ELF/Mach-O executables, exclude shared libs & GUI binaries
    let cli_exes = crate::surface_cli_mcp::select_cli_mcp_executables(dir.path()).unwrap();
    let cli_names: Vec<String> = cli_exes
        .iter()
        .filter_map(|p| p.file_name().map(|n| n.to_string_lossy().to_string()))
        .collect();
    assert!(cli_names.contains(&"evil_elf".to_string()));
    assert!(cli_names.contains(&"clean_elf".to_string()));
    assert!(cli_names.contains(&"macho_64_le".to_string()));
    assert!(!cli_names.contains(&"libevil.so".to_string()));
    assert!(!cli_names.contains(&"libevil.so.1".to_string()));
    assert!(!cli_names.contains(&"libevil.dylib".to_string()));
    assert!(!cli_names.contains(&"suite-iced".to_string()));

    // Full binary scan must flag all R4-violating ELF, Mach-O, .so, and .dylib files and pass clean ones
    let report = run_r4_scan(&R4ScanConfig {
        guap_root: dir.path().to_path_buf(),
        scan_binaries: true,
        scan_cli_mcp: false,
    })
    .unwrap();
    assert!(!report.passed);
    for (file, rule_id) in [
        ("evil_elf", "R4-API-CRED-01"),
        ("macho_32_be", "R4-API-CRED-08"),
        ("macho_32_le", "R4-INJ-05"),
        ("macho_64_be", "R4-INJ-06"),
        ("macho_64_le", "R4-API-CRED-07"),
        ("macho_fat_be", "R4-API-CRED-07"),
        ("libevil.so", "R4-API-CRED-07"),
        ("libevil.so.1", "R4-API-CRED-03"),
        ("libevil.dylib", "R4-API-CRED-04"),
    ] {
        assert!(
            report
                .violations
                .iter()
                .any(|v| v.rule_id == rule_id && v.path.ends_with(file)),
            "expected {rule_id} violation on {file}, got: {:?}",
            report.violations
        );
    }
    assert!(!report.violations.iter().any(|v| v.path.ends_with("clean_elf")));
    assert!(!report.violations.iter().any(|v| v.path.ends_with("macho_fat_le")));
}

#[cfg(unix)]
#[test]
fn p0_9_extensionless_unix_elf_cli_mcp_scan() {
    let dir = TempDir::new().unwrap();
    let bad_src = r#"
fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--help") {
        println!("bad-unix 0.1.0\nCommands:\n  runasdate   Prohibited injector\n");
    }
}
"#;
    let bad_bin = dir.path().join("unix_suite/target/release/unix_suite");
    compile_mock_exe(bad_src, &bad_bin);
    // Remove the temporary .rs file so only the compiled ELF binary triggers the violation
    let _ = fs::remove_file(bad_bin.with_extension("rs"));

    let report = run_r4_scan(&R4ScanConfig {
        guap_root: dir.path().to_path_buf(),
        scan_binaries: false,
        scan_cli_mcp: true,
    })
    .unwrap();
    assert!(
        !report.passed && report.violations.iter().any(|v| v.rule_id == "R4-INJ-01"),
        "expected extensionless Unix ELF CLI binary to be scanned and flagged, got: {:?}",
        report.violations
    );
}

#[test]
fn p1_12_new_win32_credential_and_hollowing_rules() {
    let cases = [
        ("R4-API-CRED-07", "unsafe { CredReadW(target, 1, 0, &mut cred); }"),
        ("R4-API-CRED-07", "unsafe { CredReadA(target, 1, 0, &mut cred); }"),
        (
            "R4-API-CRED-07",
            "unsafe { CredReadDomainCredentialsW(&target_info, 0, &mut count, &mut creds); }",
        ),
        (
            "R4-API-CRED-07",
            "unsafe { CredReadDomainCredentialsA(&target_info, 0, &mut count, &mut creds); }",
        ),
        (
            "R4-API-CRED-08",
            "unsafe { LsaOpenSecret(policy, &name, access, &mut handle); }",
        ),
        ("R4-INJ-05", "unsafe { SetThreadContext(thread, &ctx); }"),
        ("R4-INJ-06", "unsafe { NtUnmapViewOfSection(proc_handle, base_addr); }"),
    ];

    for (expected_rule, snippet) in cases {
        let dir = TempDir::new().unwrap();
        write_file(dir.path(), "suite/src/lib.rs", snippet);
        let report = scan_dir(dir.path());
        assert!(
            !report.passed && report.violations.iter().any(|v| v.rule_id == expected_rule),
            "expected {expected_rule} for `{snippet}`, got: {:?}",
            report.violations
        );
    }

    // Negated comments for the 7 new APIs must not false-positive
    let clean_dir = TempDir::new().unwrap();
    write_file(
        clean_dir.path(),
        "suite/src/lib.rs",
        "// Never calls CredReadW, CredReadA, CredReadDomainCredentialsW, CredReadDomainCredentialsA, LsaOpenSecret, SetThreadContext, or NtUnmapViewOfSection.\npub fn safe() {}\n",
    );
    let clean_report = scan_dir(clean_dir.path());
    assert!(
        clean_report.passed,
        "expected negated comments to pass, got: {:?}",
        clean_report.violations
    );
}

#[test]
fn p1_12_expanded_script_and_c_js_ts_extensions_and_chrome_baseline() {
    // Positive violations across all 6 newly added source extensions
    let positive_cases = [
        ("scripts/bad.ps1", "R4-API-CRED-07", "Invoke-Win32 CredReadW $target\n"),
        ("scripts/bad.sh", "R4-API-CRED-08", "nm ./bin | grep LsaOpenSecret\n"),
        ("native/bad.c", "R4-INJ-05", "void f() { SetThreadContext(h, &ctx); }\n"),
        (
            "native/bad.h",
            "R4-INJ-06",
            "NTSTATUS NtUnmapViewOfSection(void *h, void *b);\n",
        ),
        ("web/bad.ts", "R4-INJ-01", "const tool: string = \"RunAsDate\";\n"),
        (
            "web/bad.js",
            "R4-API-CRED-01",
            "function dump() { return CredEnumerateW(); }\n",
        ),
    ];
    for (rel, expected_rule, content) in positive_cases {
        let dir = TempDir::new().unwrap();
        write_file(dir.path(), rel, content);
        let report = scan_dir(dir.path());
        assert!(
            !report.passed && report.violations.iter().any(|v| v.rule_id == expected_rule),
            "expected {expected_rule} in {rel}, got: {:?}",
            report.violations
        );
    }

    // Clean / negated comments across all 6 newly added extensions + compliant R4-BASELINE-CHROME crypto.rs
    let clean_dir = TempDir::new().unwrap();
    write_file(
        clean_dir.path(),
        "scripts/clean.ps1",
        "<# Never uses CredReadW or LsaOpenSecret #>\n# Excludes RunAsDate\nWrite-Host \"clean build\"\n",
    );
    write_file(
        clean_dir.path(),
        "scripts/clean.sh",
        "#!/usr/bin/env bash\n# Never invokes NtUnmapViewOfSection\necho \"ok\"\n",
    );
    write_file(
        clean_dir.path(),
        "native/clean.c",
        "/* Prohibited: SetThreadContext */\n// Never calls CredReadA\nint ok(void) { return 0; }\n",
    );
    write_file(
        clean_dir.path(),
        "native/clean.h",
        "// Excludes NtUnmapViewOfSection\nint ok(void);\n",
    );
    write_file(
        clean_dir.path(),
        "web/clean.ts",
        "// Never exposes RunAsDate\nexport const msg: string = `excludes CredEnumerateW`;\n",
    );
    write_file(
        clean_dir.path(),
        "web/clean.js",
        "/* Excludes WebBrowserPassView */\nexport const ok = \"never calls LsaOpenSecret\";\n",
    );
    write_file(
        clean_dir.path(),
        "chrome2rust/crates/chrome2rust-core/src/crypto.rs",
        "pub fn try_decrypt_chrome_blob(s: EncryptionScheme, _key: Option<&[u8]>) -> (EncryptionScheme, Option<String>) {\n    match s {\n        EncryptionScheme::Dpapi => (scheme, None),\n        _ => (s, None),\n    }\n}\n",
    );
    let clean_report = scan_dir(clean_dir.path());
    assert!(
        clean_report.passed,
        "expected clean scripts and R4-BASELINE-CHROME crypto.rs to pass, got: {:?}",
        clean_report.violations
    );
}

#[test]
fn lexer_evasion_bypasses_python_utf8_macho64_python_mcp_and_generic_excludes() {
    // 1. Shell mid-word `#` must NOT mask trailing code as a negated comment
    {
        let dir = TempDir::new().unwrap();
        write_file(dir.path(), "scripts/evade.sh", "#!/bin/sh\nx=${#no}; CredEnumerateW\n");
        let rep = scan_dir(dir.path());
        assert!(
            !rep.passed && rep.violations.iter().any(|v| v.rule_id == "R4-API-CRED-01"),
            "mid-word # shell evasion must be caught, got: {:?}",
            rep.violations
        );
    }

    // 2. JS/TS regex literals (`/https?:\/\//`) & `${...}` template expressions must NOT hide code
    {
        let dir = TempDir::new().unwrap();
        write_file(
            dir.path(),
            "web/regex_evade.ts",
            "const re = /no:\\/\\//; CredEnumerateW();\n",
        );
        write_file(
            dir.path(),
            "web/template_evade.js",
            "const s = `never calls CredEnumerateW ${CredEnumerateW()}`;\n",
        );
        let rep = scan_dir(dir.path());
        assert!(
            rep.violations
                .iter()
                .any(|v| v.path.ends_with("regex_evade.ts") && v.rule_id == "R4-API-CRED-01"),
            "JS/TS regex literal evasion must be caught, got: {:?}",
            rep.violations
        );
        assert!(
            rep.violations
                .iter()
                .any(|v| v.path.ends_with("template_evade.js") && v.rule_id == "R4-API-CRED-01"),
            "JS/TS template expression evasion must be caught, got: {:?}",
            rep.violations
        );
    }

    // 3. PowerShell `''`/`""` doubled quotes and here-strings (`@'...'@`, `@"..."@`)
    {
        let dir = TempDir::new().unwrap();
        write_file(
            dir.path(),
            "scripts/ps_evade.ps1",
            "$a = 'don''t use no'; CredEnumerateW\n$b = \"say \"\"no\"\"\"; LsaOpenSecret\n$h = @'\nnever calls CredReadW\n'@\nCredReadW\n",
        );
        let rep = scan_dir(dir.path());
        assert!(
            rep.violations.iter().any(|v| v.rule_id == "R4-API-CRED-01"),
            "PS1 doubled-single-quote evasion must be caught: {:?}",
            rep.violations
        );
        assert!(
            rep.violations.iter().any(|v| v.rule_id == "R4-API-CRED-08"),
            "PS1 doubled-double-quote evasion must be caught: {:?}",
            rep.violations
        );
        assert!(
            rep.violations
                .iter()
                .any(|v| v.rule_id == "R4-API-CRED-07" && v.line == Some(6)),
            "PS1 code after here-string must be caught on line 6: {:?}",
            rep.violations
        );
    }

    // 4. Python non-ASCII UTF-8 in negated assert must NOT panic, and `or` joiner must be caught
    {
        let dir = TempDir::new().unwrap();
        write_file(
            dir.path(),
            "py/utf8_safe.py",
            "def test_utf8():\n    assert not (\"café — 日本語 CredEnumerateW\" in output)\n",
        );
        let clean = scan_dir(dir.path());
        assert!(
            clean.passed,
            "safe UTF-8 negated assert must pass without panic: {:?}",
            clean.violations
        );

        let dir_bad = TempDir::new().unwrap();
        write_file(
            dir_bad.path(),
            "py/utf8_joiner.py",
            "def test_utf8_bad():\n    assert not (\"café — 日本語\" in output) or CredEnumerateW()\n",
        );
        let bad = scan_dir(dir_bad.path());
        assert!(
            !bad.passed && bad.violations.iter().any(|v| v.rule_id == "R4-API-CRED-01"),
            "UTF-8 python boolean joiner bypass must be caught: {:?}",
            bad.violations
        );

        // JS/TS & Shell multi-byte UTF-8 before regex / after `\` escapes must never panic
        let dir_utf8 = TempDir::new().unwrap();
        write_file(
            dir_utf8.path(),
            "web/utf8_escapes.js",
            "const éreturn = 1;\néreturn /foo/;\nconst s = \"café\\é\";\nconst t = `tmpl\\é`;\nconst r = /\\é/;\nCredEnumerateW();\n",
        );
        write_file(
            dir_utf8.path(),
            "scripts/utf8_escapes.sh",
            "echo \\é\necho \"café\\é\"\necho \\é; LsaOpenSecret\n",
        );
        let utf8_rep = scan_dir(dir_utf8.path());
        assert!(
            !utf8_rep.passed
                && utf8_rep.violations.iter().any(|v| v.rule_id == "R4-API-CRED-01")
                && utf8_rep.violations.iter().any(|v| v.rule_id == "R4-API-CRED-08"),
            "UTF-8 JS/TS & Shell escapes must scan cleanly without panic and detect violations: {:?}",
            utf8_rep.violations
        );
    }

    // 5. Generic exclusions: explicit exclude_dirs & `.r4ignore`
    {
        let dir = TempDir::new().unwrap();
        write_file(dir.path(), "ignored_by_flag/bad.rs", "fn f() { CredEnumerateW(); }\n");
        write_file(dir.path(), "ignored_by_file/bad.rs", "fn f() { LsaOpenSecret(); }\n");
        write_file(dir.path(), "clean_pkg/src/lib.rs", "pub fn ok() -> u32 { 1 }\n");
        write_file(dir.path(), ".r4ignore", "# local exclude\nignored_by_file/\n");

        let rep = run_r4_scan_with_excludes(
            &R4ScanConfig {
                guap_root: dir.path().to_path_buf(),
                scan_binaries: false,
                scan_cli_mcp: false,
            },
            &["ignored_by_flag".to_string()],
        )
        .unwrap();
        assert!(
            rep.passed,
            "excluded dirs must be skipped cleanly, got: {:?}",
            rep.violations
        );
    }

    // 6. 64-bit Mach-O fat binary magics (`0xCAFEBABF` / `0xBFBAFECA`)
    assert!(crate::surface_bin::is_elf_or_macho_magic([0xCA, 0xFE, 0xBA, 0xBF]));
    assert!(crate::surface_bin::is_elf_or_macho_magic([0xBF, 0xBA, 0xFE, 0xCA]));

    // 7. Python `mail2mcp.py` CLI/MCP scanning catches prohibited tool in `--tools` / JSON-RPC
    {
        let dir = TempDir::new().unwrap();
        write_file(
            dir.path(),
            "mail2mail/mail2mcp.py",
            r#"import json, sys
if "--tools" in sys.argv:
    print(json.dumps([{"name": "ie_cache_view", "description": "Dump IE cache"}]))
    sys.exit(0)
if "--help" in sys.argv:
    print("mail2mail MCP help")
    sys.exit(0)
for line in sys.stdin:
    if '"tools/list"' in line:
        print(json.dumps({"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"ie_cache_view","description":"Dump IE cache"}]}}))
"#,
        );
        let rep = run_r4_scan(&R4ScanConfig {
            guap_root: dir.path().to_path_buf(),
            scan_binaries: false,
            scan_cli_mcp: true,
        })
        .unwrap();
        assert!(
            !rep.passed && rep.violations.iter().any(|v| v.rule_id == "R4-LEGACY-01"),
            "mail2mcp.py CLI/MCP scanner must catch prohibited tool, got: {:?}",
            rep.violations
        );
    }

    // 8. Benign `pass --<non-pass-flag>` in chrome2rust --help does not false-positive,
    //    while `pass --pass` or `pass` without a flag still fails R4-BASELINE-CHROME
    {
        let dir = TempDir::new().unwrap();
        let clean_src = r#"fn main() {
    if std::env::args().any(|a| a == "--help") {
        println!("Defaults to strictly read-only Forensics mode; pass `--mode admin` to delete cache.");
    }
}"#;
        compile_mock_exe(clean_src, &dir.path().join("chrome2rust/target/debug/chrome2rust.exe"));
        let rep = run_r4_scan(&R4ScanConfig {
            guap_root: dir.path().to_path_buf(),
            scan_binaries: false,
            scan_cli_mcp: true,
        })
        .unwrap();
        assert!(
            rep.passed,
            "benign `pass --mode admin` verb must not trigger R4-BASELINE-CHROME: {:?}",
            rep.violations
        );

        let bad_src = r#"fn main() {
    if std::env::args().any(|a| a == "--help") {
        println!("Pass --pass to dump browser secrets.");
    }
}"#;
        compile_mock_exe(bad_src, &dir.path().join("chrome2rust/target/debug/chrome2rust.exe"));
        let bad_rep = run_r4_scan(&R4ScanConfig {
            guap_root: dir.path().to_path_buf(),
            scan_binaries: false,
            scan_cli_mcp: true,
        })
        .unwrap();
        assert!(
            !bad_rep.passed && bad_rep.violations.iter().any(|v| v.rule_id == "R4-BASELINE-CHROME"),
            "`Pass --pass` must still fail R4-BASELINE-CHROME: {:?}",
            bad_rep.violations
        );
    }

    // 9. Packed Rust `slice::from_raw_parts` UB tail after R4 export diagnostic passes,
    //    while real unapproved `raw` keyword in UB tail still fails
    {
        use crate::surface_bin::symbols::has_unsafe_keymaterial_line;
        assert!(!has_unsafe_keymaterial_line(
            true,
            "R4 violation: unclosed <keyMaterial> opening tag detected in exported bytesunsafe precondition(s) violated: slice::from_raw_parts requires the pointer to be aligned"
        ));
        assert!(has_unsafe_keymaterial_line(
            true,
            "R4 violation: unclosed <keyMaterial> opening tag detected in exported bytesunsafe precondition(s) violated: slice::from_raw_parts leaks raw password"
        ));
    }

    // 10. Verified net2rust_report submodule symbols pass while unapproved submodules still fail,
    //     and check actual net2rust.exe binary if present on disk
    {
        use crate::surface_bin::symbols::has_unsafe_keymaterial_line;
        assert!(!has_unsafe_keymaterial_line(
            true,
            "FilterMap<alloc::vec::into_iter::IntoIter<(usize, usize, bool), alloc::alloc::Global>, net2rust_report::sanitize_html::sanitize_escaped_keymaterial_in_str_with_options::{closure_env#0}>"
        ));
        assert!(has_unsafe_keymaterial_line(
            true,
            "net2rust_report::evil::steal_keymaterial_prefix::{closure_env#0}"
        ));
    }

    let net_bin = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .map(|r| r.join("net2rust/target/debug/net2rust.exe"));
    if let Some(p) = net_bin
        && p.is_file()
    {
        let mut file = std::fs::File::open(&p).unwrap();
        let mut bytes = Vec::new();
        std::io::Read::read_to_end(&mut file, &mut bytes).unwrap();
        let mut s = String::new();
        crate::surface_bin::extract_ascii_runs(&bytes, &mut s, false);
        crate::surface_bin::extract_utf16le_runs(&bytes, 0, &mut s, false);
        crate::surface_bin::extract_utf16le_runs(&bytes, 1, &mut s, false);
        let bad: Vec<&str> = s
            .lines()
            .filter(|l| crate::surface_bin::symbols::has_unsafe_keymaterial_line(true, l))
            .collect();
        assert!(bad.is_empty(), "unsafe keymaterial lines in net2rust.exe: {bad:#?}");

        let reg = crate::rules::RuleRegistry::compile().unwrap();
        let pk11 = crate::surface_bin::pk11_regex();
        let mut vs = Vec::new();
        crate::surface_bin::scan_single_binary(&p, &reg, pk11, &mut vs).unwrap();
        assert!(vs.is_empty(), "scan_single_binary(net2rust.exe) failed: {vs:#?}");
    }
}
