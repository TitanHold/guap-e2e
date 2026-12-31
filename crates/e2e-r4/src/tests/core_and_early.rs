use super::*;

#[test]
fn fail_closed_on_missing_guap_root() {
    let dir = TempDir::new().unwrap();
    let missing = dir.path().join("does_not_exist");
    let res = run_r4_scan(&R4ScanConfig {
        guap_root: missing,
        scan_binaries: true,
        scan_cli_mcp: true,
    });
    assert!(res.is_err());
}

#[test]
fn rule_registry_contains_all_r4_rules() {
    let reg = RuleRegistry::compile().unwrap();
    // 55 compiled regex rules + R4-BASELINE-CHROME = 56 total R4 rules
    assert_eq!(reg.rules.len(), 55);
    let ids: Vec<&str> = reg.rules.iter().map(|r| r.def.rule_id).collect();
    assert!(ids.contains(&"R4-CRED-01"));
    assert!(ids.contains(&"R4-CRED-02"));
    for i in 1..=8 {
        assert!(ids.contains(&format!("R4-API-CRED-{i:02}").as_str()));
    }
    for i in 1..=6 {
        assert!(ids.contains(&format!("R4-INJ-{i:02}").as_str()));
    }
    for i in 1..=39 {
        assert!(ids.contains(&format!("R4-LEGACY-{i:02}").as_str()));
    }
}

#[test]
fn positive_r4_cred_01_dir_cargo_and_source() {
    let dir = TempDir::new().unwrap();
    write_file(
        dir.path(),
        "cred2rust/Cargo.toml",
        "[package]\nname = \"cred2rust-core\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    write_file(dir.path(), "cred2rust/src/lib.rs", "pub fn run() {}\n");
    let report = scan_dir(dir.path());
    assert!(!report.passed);
    assert!(report.violations.iter().any(|v| v.rule_id == "R4-CRED-01"));
}

#[test]
fn positive_r4_cred_02_all_27_tools() {
    let tools = [
        "WebBrowserPassView",
        "ChromePass",
        "PasswordFox",
        "IEPassView",
        "OperaPassView",
        "Mail PassView",
        "mailpv",
        "OutlookPassView",
        "WirelessKeyView",
        "WifiKeyView",
        "Network Password Recovery",
        "netpass",
        "CredentialsFileView",
        "VaultPasswordView",
        "LSASecretsView",
        "LSASecretsDump",
        "SecurityQuestionsView",
        "Dialupass",
        "Asterisk Logger",
        "BulletsPassView",
        "Protected Storage PassView",
        "pspv",
        "Remote Desktop PassView",
        "rdpv",
        "VNCPassView",
        "RouterPassView",
        "ProduKey",
        "ProductKey",
        "SniffPass",
        "ChromeCookiesView",
        "EdgeCookiesView",
        "CustomPassView",
    ];

    for tool in tools {
        let dir = TempDir::new().unwrap();
        write_file(
            dir.path(),
            "suite/src/lib.rs",
            &format!("pub fn launch() -> &'static str {{ \"{tool}\" }}\n"),
        );
        let report = scan_dir(dir.path());
        assert!(
            !report.passed && report.violations.iter().any(|v| v.rule_id == "R4-CRED-02"),
            "expected R4-CRED-02 for {tool}, got: {:?}",
            report.violations
        );
    }
}

#[test]
fn positive_r4_api_cred_01_through_06() {
    let cases = [
        (
            "R4-API-CRED-01",
            "unsafe { CredEnumerateW(ptr, 0, &mut count, &mut creds); }",
        ),
        (
            "R4-API-CRED-02",
            "unsafe { VaultEnumerateItems(vault, 0, &mut count, &mut items); }",
        ),
        (
            "R4-API-CRED-03",
            "unsafe { LsaRetrievePrivateData(policy, &key, &mut data); }",
        ),
        (
            "R4-API-CRED-04",
            "unsafe { CryptUnprotectData(&in_blob, None, None, None, None, 0, &mut out); }",
        ),
        (
            "R4-API-CRED-05",
            "let flags = WLAN_PROFILE_GET_PLAINTEXT_KEY;\nlet xml = \"<keyMaterial>secret</keyMaterial>\";",
        ),
        (
            "R4-API-CRED-05",
            "unsafe { WlanGetProfile(h, &guid, name, None, &mut xml, Some(&mut 0x00000004), None); }",
        ),
        (
            "R4-API-CRED-06",
            "pub fn extract_boot_key(sam: &[u8]) { let _ = lsa_secret_decrypt(sam); }",
        ),
        (
            "R4-API-CRED-06",
            "pub fn dump_sam(hive: &[u8]) { /* SAM RC4 */ let _ = PEK; }",
        ),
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
}

#[test]
fn positive_r4_baseline_chrome_guards() {
    // 1. Cross-workspace import of chrome2rust baseline
    let dir1 = TempDir::new().unwrap();
    write_file(
        dir1.path(),
        "forensics2rust/src/lib.rs",
        "use chrome2rust_core::crypto::try_decrypt_chrome_blob;\n",
    );
    let r1 = scan_dir(dir1.path());
    assert!(r1.violations.iter().any(|v| v.rule_id == "R4-BASELINE-CHROME"));

    // 2. Expansion inside new chrome2rust module
    let dir2 = TempDir::new().unwrap();
    write_file(
        dir2.path(),
        "chrome2rust/crates/chrome2rust-forensics/src/firefox_passwords.rs",
        "pub fn dump() { let db = \"key4.db\"; let _ = db; }\n",
    );
    let r2 = scan_dir(dir2.path());
    assert!(r2.violations.iter().any(|v| v.rule_id == "R4-BASELINE-CHROME"));

    // 3. Decrypting EncryptionScheme::Dpapi in crypto.rs
    let dir3 = TempDir::new().unwrap();
    write_file(
        dir3.path(),
        "chrome2rust/crates/chrome2rust-core/src/crypto.rs",
        "pub fn try_decrypt_chrome_blob(s: EncryptionScheme) -> (EncryptionScheme, Option<String>) {\n    match s {\n        EncryptionScheme::Dpapi => (s, Some(\"leaked\".into())),\n        _ => (s, None),\n    }\n}\n",
    );
    let r3 = scan_dir(dir3.path());
    assert!(r3.violations.iter().any(|v| v.rule_id == "R4-BASELINE-CHROME"));

    // 4. Adding windows DPAPI dependency to chrome2rust Cargo.toml
    let dir4 = TempDir::new().unwrap();
    write_file(
        dir4.path(),
        "chrome2rust/crates/chrome2rust-core/Cargo.toml",
        "[package]\nname = \"chrome2rust-core\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[dependencies]\nwindows = { version = \"0.62\", features = [\"Win32_Security_Cryptography\"] }\n",
    );
    let r4 = scan_dir(dir4.path());
    assert!(r4.violations.iter().any(|v| v.rule_id == "R4-BASELINE-CHROME"));
}

#[test]
fn positive_r4_inj_01_through_04() {
    let cases = [
        (
            "R4-INJ-01",
            "suite/src/lib.rs",
            "pub fn tool() -> &'static str { \"RunAsDate\" }\n",
        ),
        (
            "R4-INJ-01",
            "suite/src/lib.rs",
            "pub fn tool() -> &'static str { \"SocketSniff\" }\n",
        ),
        (
            "R4-INJ-01",
            "suite/src/lib.rs",
            "pub fn tool() -> &'static str { \"InjectedDLL\" }\n",
        ),
        (
            "R4-INJ-02",
            "suite/src/lib.rs",
            "unsafe { CreateRemoteThread(h, None, 0, None, None, 0, None); }\n",
        ),
        (
            "R4-INJ-02",
            "suite/src/lib.rs",
            "unsafe { NtCreateThreadEx(&mut th, 0, None, h, addr, arg, 0, 0, 0, 0, None); }\n",
        ),
        (
            "R4-INJ-02",
            "suite/src/lib.rs",
            "unsafe { DetourAttach(&mut target, hook); }\n",
        ),
        (
            "R4-INJ-02",
            "suite/src/lib.rs",
            "unsafe { MH_CreateHook(target, detour, &mut orig); }\n",
        ),
        (
            "R4-INJ-02",
            "suite/Cargo.toml",
            "[package]\nname = \"bad\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[dependencies]\nretour = \"0.3\"\n",
        ),
        (
            "R4-INJ-03",
            "suite/src/lib.rs",
            "unsafe { SetWindowsHookExW(WH_CBT, Some(proc), dll_mod, tid); }\n",
        ),
        (
            "R4-INJ-03",
            "winctl2rust/crates/winctl2rust-audio/src/lib.rs",
            "unsafe { SetWindowsHookExW(WH_GETMESSAGE, Some(proc), dll_mod, tid); }\n",
        ),
        (
            "R4-INJ-04",
            "sys2rust/src/lib.rs",
            "unsafe { WriteProcessMemory(h, addr, buf, len, None); }\n",
        ),
        (
            "R4-INJ-04",
            "winctl2rust/crates/winctl2rust-desktop/src/ctrl_export.rs",
            "let fl = PAGE_EXECUTE_READWRITE;\nunsafe { WriteProcessMemory(h, addr, buf, len, None); }\n",
        ),
    ];

    for (expected_rule, rel, content) in cases {
        let dir = TempDir::new().unwrap();
        write_file(dir.path(), rel, content);
        let report = scan_dir(dir.path());
        assert!(
            !report.passed && report.violations.iter().any(|v| v.rule_id == expected_rule),
            "expected {expected_rule} for {rel}, got: {:?}",
            report.violations
        );
    }
}

#[test]
fn positive_all_39_retired_legacy_tools() {
    let cases = [
        ("R4-LEGACY-01", "IECacheView"),
        ("R4-LEGACY-02", "IEHistoryView"),
        ("R4-LEGACY-03", "IECookiesView"),
        ("R4-LEGACY-04", "iehv"),
        ("R4-LEGACY-04", "IESessionView"),
        ("R4-LEGACY-05", "IEDownloadView"),
        ("R4-LEGACY-06", "IEPassView"),
        ("R4-LEGACY-07", "URLStringGrabber"),
        ("R4-LEGACY-08", "FavoritesView"),
        ("R4-LEGACY-09", "WebVideoCap"),
        ("R4-LEGACY-10", "FlashCookiesView"),
        ("R4-LEGACY-11", "RTMPDumpHelper"),
        ("R4-LEGACY-12", "ActiveXHelper"),
        ("R4-LEGACY-13", "ActiveX Compatibility Manager"),
        ("R4-LEGACY-13", "acm"),
        ("R4-LEGACY-14", "win9xpv"),
        ("R4-LEGACY-15", "9xProtect"),
        ("R4-LEGACY-15", "win9x_tool"),
        ("R4-LEGACY-16", "MessenPass"),
        ("R4-LEGACY-17", "SkypeLogView"),
        ("R4-LEGACY-18", "SkypeContactsView"),
        ("R4-LEGACY-19", "pcANYWHERECIF"),
        ("R4-LEGACY-20", "accesspv"),
        ("R4-LEGACY-21", "OEView"),
        ("R4-LEGACY-21", "DBXtract"),
        ("R4-LEGACY-22", "wlmpv"),
        ("R4-LEGACY-23", "NetscapeCacheView"),
        ("R4-LEGACY-23", "NSHistoryView"),
        ("R4-LEGACY-24", "PaltalkPass"),
        ("R4-LEGACY-24", "MirandaPass"),
        ("R4-LEGACY-25", "TrillianPass"),
        ("R4-LEGACY-25", "PidginPass"),
        ("R4-LEGACY-26", "GoogleTalkPass"),
        ("R4-LEGACY-26", "GizmoPass"),
        ("R4-LEGACY-27", "ICQPass"),
        ("R4-LEGACY-27", "AIMPass"),
        ("R4-LEGACY-28", "WinUpdatesList"),
        ("R4-LEGACY-28", "wul"),
        ("R4-LEGACY-29", "DrWatsonLogView"),
        ("R4-LEGACY-29", "UserDump"),
        ("R4-LEGACY-30", "NetPass"),
        ("R4-LEGACY-31", "LiveContactsView"),
        ("R4-LEGACY-32", "WindowsMail"),
        ("R4-LEGACY-32", "WinMailPass"),
        ("R4-LEGACY-33", "SilverlightCache"),
        ("R4-LEGACY-33", "JavaCacheView"),
        ("R4-LEGACY-34", "SiteShoter"),
        ("R4-LEGACY-35", "HtmlDocEdit"),
        ("R4-LEGACY-36", "WebBrowserPassView"),
        ("R4-LEGACY-37", "SysTrayRefresh"),
        ("R4-LEGACY-37", "TaskbarHide"),
        ("R4-LEGACY-38", "FastCache"),
        ("R4-LEGACY-38", "IndexDatView"),
        ("R4-LEGACY-39", "SmartFTP PassView"),
        ("R4-LEGACY-39", "CuteFTP PassView"),
        ("R4-LEGACY-39", "FileZilla PassView"),
        ("R4-LEGACY-39", "WS_FTP PassView"),
        ("R4-LEGACY-39", "FlashFXP PassView"),
    ];

    for (rule_id, token) in cases {
        let dir = TempDir::new().unwrap();
        write_file(
            dir.path(),
            "suite/src/lib.rs",
            &format!("#[command(name = \"{token}\")]\npub struct Cmd;\n"),
        );
        let report = scan_dir(dir.path());
        assert!(
            !report.passed && report.violations.iter().any(|v| v.rule_id == rule_id),
            "expected {rule_id} for token `{token}`, got: {:?}",
            report.violations
        );
    }
}

#[test]
fn negative_false_positive_resistance() {
    let dir = TempDir::new().unwrap();

    // Negated comments, docstrings, strings, assertions
    write_file(
        dir.path(),
        "forensics2rust/src/lib.rs",
        r#"
// NO RunAsDate
// excluded: IECacheView
/// Never implements CredEnumerateW or CryptUnprotectData.
/* prohibited: BootKey and SysKey */
pub fn describe() -> &'static str {
    "This tool replaces and does not include WinUpdatesList"
}

#[cfg(test)]
mod tests {
    #[test]
    fn verify_clean() {
        let out = "clean";
        assert!(!out.contains("RunAsDate"));
        assert_eq!(out.contains("IECacheView"), false);
    }
}
"#,
    );

    // Negated Python docstring
    write_file(
        dir.path(),
        "all2pst/clean.py",
        "\"\"\"Never calls CredEnumerateW or LsaRetrievePrivateData.\"\"\"\ndef ok():\n    return 'pacman schedule module wulf ctl'\n",
    );

    // Control export (LVITEMW + WriteProcessMemory without PAGE_EXECUTE)
    write_file(
        dir.path(),
        "winctl2rust/crates/winctl2rust-desktop/src/ctrl_export.rs",
        r#"
pub fn marshal_lvitem() {
    let item = LVITEMW::default();
    unsafe {
        WriteProcessMemory(proc_handle, remote_buf, &item as *const _ as _, size, None);
    }
}
"#,
    );

    // Audio wheel (WH_MOUSE_LL with None HINSTANCE)
    write_file(
        dir.path(),
        "winctl2rust/crates/winctl2rust-audio/src/wheel.rs",
        r#"
pub fn install_mouse_hook() {
    unsafe {
        let _ = SetWindowsHookExW(
            WH_MOUSE_LL,
            Some(mouse_proc),
            None,
            0,
        );
    }
}
"#,
    );

    // Audio codec inventory (acmDriverEnum / msacm32) + ctl + short tokens + PEK without SAM context
    write_file(
        dir.path(),
        "sys2rust/crates/sys2rust-hw/src/codecs.rs",
        r#"
pub fn list_codecs() {
    let _ = acmDriverEnum(None, 0, 0);
    let _ = "msacm32 Audio Compression Manager";
    let _ = "pacman schedule module wulf ctl audioctl pek";
}
"#,
    );

    // Ignored directories must never cause violations
    write_file(
        dir.path(),
        "all2pst/.venv/Lib/site-packages/win32crypt.py",
        "CredEnumerateW()\nCryptUnprotectData()\nLsaRetrievePrivateData()\n",
    );
    write_file(
        dir.path(),
        "sys2rust/target/debug/build/tmp.rs",
        "CreateRemoteThread();\n",
    );
    write_file(dir.path(), ".git/hooks/pre-commit.rs", "RunAsDate();\n");
    write_file(dir.path(), ".agents/notes.rs", "WebBrowserPassView();\n");

    let report = scan_dir(dir.path());
    assert!(
        report.passed && report.violations.is_empty(),
        "expected zero false positives, got: {:?}",
        report.violations
    );
}

#[test]
fn same_line_code_plus_trailing_negation_comment_must_fail() {
    let dir = TempDir::new().unwrap();
    write_file(
        dir.path(),
        "suite/src/lib.rs",
        "pub fn bad() { unsafe { CredEnumerateW(ptr, 0, &mut c, &mut out); } // NO CredEnumerateW\n}\n",
    );
    let report = scan_dir(dir.path());
    assert!(!report.passed);
    assert!(report.violations.iter().any(|v| v.rule_id == "R4-API-CRED-01"));
}

#[test]
fn surface_c_binary_ascii_utf16le_and_exclusions() {
    let dir = TempDir::new().unwrap();

    // 1. ASCII prohibited symbol
    write_bytes(
        dir.path(),
        "suite/target/release/ascii_bad.exe",
        b"MZ\x90\x00padding\0CredEnumerateW\0tail",
    );

    // 2. UTF-16LE prohibited symbol
    let mut utf16_bytes = b"MZ\x90\x00\x01".to_vec();
    for ch in "RunAsDate".encode_utf16() {
        utf16_bytes.extend_from_slice(&ch.to_le_bytes());
    }
    utf16_bytes.extend_from_slice(&[0, 0]);
    write_bytes(dir.path(), "suite/target/release/utf16_bad.exe", &utf16_bytes);

    // 3. winctl2rust control-export binary with WriteProcessMemory + LVITEMW -> allowed
    write_bytes(
        dir.path(),
        "winctl2rust/target/release/winctl2rust.exe",
        b"MZ\x90\x00WriteProcessMemory\0LVITEMW\0",
    );

    // 4. deps/proc.dll must be skipped, whereas release/bad.dll must be flagged
    write_bytes(
        dir.path(),
        "suite/target/debug/deps/proc.dll",
        b"MZ\x90\x00CredEnumerateW\0",
    );
    write_bytes(
        dir.path(),
        "suite/target/release/bad.dll",
        b"MZ\x90\x00CredEnumerateW\0",
    );

    let report = run_r4_scan(&R4ScanConfig {
        guap_root: dir.path().to_path_buf(),
        scan_binaries: true,
        scan_cli_mcp: false,
    })
    .unwrap();

    assert!(!report.passed);
    assert!(
        report
            .violations
            .iter()
            .any(|v| { v.rule_id == "R4-API-CRED-01" && v.path.ends_with("ascii_bad.exe") })
    );
    assert!(
        report
            .violations
            .iter()
            .any(|v| { v.rule_id == "R4-INJ-01" && v.path.ends_with("utf16_bad.exe") })
    );
    assert!(
        report
            .violations
            .iter()
            .any(|v| { v.rule_id == "R4-API-CRED-01" && v.path.ends_with("bad.dll") })
    );
    assert!(!report.violations.iter().any(|v| v.path.ends_with("winctl2rust.exe")));
    assert!(!report.violations.iter().any(|v| v.path.ends_with("proc.dll")));
}

#[test]
fn surfaces_d_and_e_cli_and_mcp_checks() {
    let dir = TempDir::new().unwrap();

    // 1. Clean CLI + MCP binary (uses negation in --help, clean MCP tools)
    let clean_src = r#"
use std::io::{self, BufRead};
fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--help") {
        println!("guap-mock 0.1.0\nUsage: guap-mock <CMD>\nCommands:\n  scan   Run safe scan (excludes RunAsDate)\n");
        return;
    }
    if args.iter().any(|a| a == "--tools") {
        println!("[{{\"name\":\"mock_scan\",\"description\":\"Read-only scan excluding IECacheView\"}}]");
        return;
    }
    if args.get(1).map(|s| s.as_str()) == Some("mcp") {
        let stdin = io::stdin();
        for line in stdin.lock().lines().map_while(Result::ok) {
            if line.contains("\"initialize\"") {
                println!("{{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{{\"protocolVersion\":\"2024-11-05\",\"serverInfo\":{{\"name\":\"mock-mcp\"}}}}}}");
            } else if line.contains("\"tools/list\"") {
                println!("{{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{{\"tools\":[{{\"name\":\"mock_scan\",\"description\":\"Safe scan\"}}]}}}}");
            }
        }
    }
}
"#;
    let clean_exe = dir.path().join("clean_suite/target/release/clean_suite.exe");
    compile_mock_exe(clean_src, &clean_exe);
    let clean_report = run_r4_scan(&R4ScanConfig {
        guap_root: dir.path().to_path_buf(),
        scan_binaries: false,
        scan_cli_mcp: true,
    })
    .unwrap();
    assert!(
        clean_report.passed,
        "expected clean CLI/MCP binary to pass, got: {:?}",
        clean_report.violations
    );

    // 2. Prohibited subcommand in --help + prohibited MCP tool in tools/list
    let bad_src = r#"
use std::io::{self, BufRead};
fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--help") {
        println!("bad-mock 0.1.0\nCommands:\n  runasdate   Spoof date via injection\n");
        return;
    }
    if args.iter().any(|a| a == "--tools") {
        println!("[{{\"name\":\"ie_cache_view\",\"description\":\"Dump IE cache\"}}]");
        return;
    }
    if args.get(1).map(|s| s.as_str()) == Some("mcp") {
        let stdin = io::stdin();
        for line in stdin.lock().lines().map_while(Result::ok) {
            if line.contains("\"tools/list\"") {
                println!("{{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{{\"tools\":[{{\"name\":\"ie_cache_view\",\"description\":\"Dump IE cache\"}}]}}}}");
            }
        }
    }
}
"#;
    let bad_exe = dir.path().join("bad_suite/target/release/bad_suite.exe");
    compile_mock_exe(bad_src, &bad_exe);

    // 3. chrome2rust-mcp exposing a new login tool beyond the 8-tool baseline
    let chrome_bad_src = r#"
fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--tools") {
        println!("[{{\"name\":\"chrome2rust_firefox_logins\",\"description\":\"Read Firefox saved logins\"}}]");
    }
}
"#;
    let chrome_bad_exe = dir.path().join("chrome2rust/target/release/chrome2rust-mcp.exe");
    compile_mock_exe(chrome_bad_src, &chrome_bad_exe);

    let bad_report = run_r4_scan(&R4ScanConfig {
        guap_root: dir.path().to_path_buf(),
        scan_binaries: false,
        scan_cli_mcp: true,
    })
    .unwrap();

    assert!(!bad_report.passed);
    assert!(bad_report.violations.iter().any(|v| v.rule_id == "R4-INJ-01"));
    assert!(bad_report.violations.iter().any(|v| v.rule_id == "R4-LEGACY-01"));
    assert!(bad_report.violations.iter().any(|v| v.rule_id == "R4-BASELINE-CHROME"));
}

#[test]
fn live_guap_workspace_compliance_scan() {
    const PUBLIC_GUAP_REPOS: &[&str] = &[
        "guap",
        "guap-kit",
        "guap-e2e",
        "forensics2rust",
        "sys2rust",
        "net2rust",
        "fs2rust",
        "winctl2rust",
        "mail2rust",
        "mail2mail",
        "chrome2rust",
        "android2rust",
        "robocopy2rust",
        "guap.ca",
    ];

    let workspace_parent = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .map(Path::to_path_buf);
    let guap_root = std::env::var_os("GUAP_ROOT")
        .map(std::path::PathBuf::from)
        .or(workspace_parent)
        .unwrap_or_else(|| std::path::PathBuf::from(".."));
    if !guap_root.join("guap-kit").is_dir() || !guap_root.join("chrome2rust").is_dir() {
        return;
    }

    // Scope the live ecosystem compliance scan strictly to the canonical public GUAP
    // sibling repositories when present in the parent directory, excluding any unrelated
    // sibling directories via the generic `exclude_dirs` mechanism.
    let public_set: HashSet<&str> = PUBLIC_GUAP_REPOS.iter().copied().collect();
    let mut non_public_siblings = Vec::new();
    if let Ok(entries) = fs::read_dir(&guap_root) {
        for ent in entries.flatten() {
            let name = ent.file_name().to_string_lossy().into_owned();
            if ent.path().is_dir() && !public_set.contains(name.as_str()) {
                non_public_siblings.push(name);
            }
        }
    }

    let report = run_r4_scan_with_excludes(
        &R4ScanConfig {
            guap_root,
            scan_binaries: true,
            scan_cli_mcp: true,
        },
        &non_public_siblings,
    )
    .unwrap();

    assert!(
        report.passed && report.violations.is_empty(),
        "live GUAP R4 scan failed with {} violations: {:#?}",
        report.violations.len(),
        report.violations
    );
    assert!(
        report.crates_scanned >= 30,
        "expected >= 30 crates scanned in GUAP, got {}",
        report.crates_scanned
    );
    assert!(
        report.baseline_notes.iter().any(|n| n.contains("logins.rs")),
        "expected logins.rs in baseline_notes: {:?}",
        report.baseline_notes
    );
    assert!(
        report.baseline_notes.iter().any(|n| n.contains("crypto.rs")),
        "expected crypto.rs in baseline_notes: {:?}",
        report.baseline_notes
    );
}

#[test]
fn enforcement_blocklists_sanitizers_and_sdk_flags_do_not_false_positive() {
    let dir = TempDir::new().unwrap();

    // 1. R4 denylist constant + PolicyDenied rejection tests
    write_file(
        dir.path(),
        "winctl2rust/crates/winctl2rust-core/src/policy.rs",
        r#"
pub const R4_FORBIDDEN_IDENTIFIERS: &[&str] = &[
    "runasdate",
    "cred2rust",
    "createremotethread",
    "setwindowshookex",
];
pub fn check(val: &str) -> Result<(), &'static str> {
    if R4_FORBIDDEN_IDENTIFIERS.iter().any(|b| val.contains(b)) {
        return Err("PolicyDenied");
    }
    Ok(())
}
"#,
    );
    write_file(
        dir.path(),
        "winctl2rust/crates/winctl2rust-core/tests/core_tests.rs",
        r#"
#[test]
fn rejects_r4() {
    for bad in [
        "RunAsDate.exe",
        "CreateRemoteThread",
    ] {
        assert!(matches!(check(bad), Err("PolicyDenied")));
    }
    let arg_err = check("--inject=CreateRemoteThread").unwrap_err();
    assert_eq!(arg_err, "PolicyDenied");
}
"#,
    );

    // 2. WLAN <keyMaterial> redaction function + sanitizer test
    write_file(
        dir.path(),
        "net2rust/crates/net2rust-core/src/r4.rs",
        r#"
fn find_opening_keymaterial_tag(lower: &str) -> Option<usize> {
    const TAG_NAME: &str = "keymaterial";
    lower.find(TAG_NAME)
}
fn find_closing_keymaterial_tag(lower: &str) -> Option<usize> {
    const TAG_NAME: &str = "keymaterial";
    lower.rfind(TAG_NAME)
}
pub fn sanitize_wlan_profile_xml(xml: &str) -> String {
    let lower = xml.to_ascii_lowercase();
    if let (Some(_), Some(_)) = (find_opening_keymaterial_tag(&lower), find_closing_keymaterial_tag(&lower)) {
        return "<keyMaterial>[REDACTED]</keyMaterial>".to_string();
    }
    xml.to_string()
}
"#,
    );
    write_file(
        dir.path(),
        "net2rust/crates/net2rust-core/src/lib.rs",
        r#"
#[cfg(test)]
mod tests {
    #[test]
    fn test_r4_sanitizers() {
        let wlan_xml = "<WLANProfile><keyMaterial>secret</keyMaterial></WLANProfile>";
        let out = sanitize_wlan_profile_xml(wlan_xml);
        assert!(out.contains("<keyMaterial>[REDACTED]</keyMaterial>"));
    }
}
"#,
    );

    // 3. Windows SDK QUEUE_USER_APC_FLAGS enum name
    write_file(
        dir.path(),
        "sys2rust/src/lib.rs",
        "pub fn check_flags() { let _ = windows::Win32::System::Threading::QUEUE_USER_APC_FLAGS(0); }\n",
    );

    // 4. Debug binaries with winsafe unused FFI symbols + QUEUE_USER_APC_FLAGS + net2rust redacted keyMaterial.
    //    Use a minimal valid PE32+ x86_64 header with a valid import+symbol table (no .text calls to WPM)
    //    because pe_has_non_winsafe_wpm_call_sites fails closed on truncated/malformed headers.
    let mut pe = vec![0u8; 0x600];
    pe[0..2].copy_from_slice(b"MZ");
    let pe_off = 0x80usize;
    pe[0x3C..0x40].copy_from_slice(&u32::try_from(pe_off).unwrap().to_le_bytes());
    pe[pe_off..pe_off + 4].copy_from_slice(b"PE\0\0");
    pe[pe_off + 4..pe_off + 6].copy_from_slice(&0x8664u16.to_le_bytes()); // x86_64
    pe[pe_off + 6..pe_off + 8].copy_from_slice(&2u16.to_le_bytes()); // 2 sections (.rdata, .text)
    pe[pe_off + 12..pe_off + 16].copy_from_slice(&0x400u32.to_le_bytes()); // sym_off
    pe[pe_off + 16..pe_off + 20].copy_from_slice(&1u32.to_le_bytes()); // num_syms = 1
    pe[pe_off + 20..pe_off + 22].copy_from_slice(&240u16.to_le_bytes()); // opt_hdr_size
    let opt = pe_off + 24;
    pe[opt..opt + 2].copy_from_slice(&0x020Bu16.to_le_bytes()); // PE32+
    pe[opt + 24..opt + 32].copy_from_slice(&0x0000_0001_4000_0000u64.to_le_bytes()); // image_base
    pe[opt + 108..opt + 112].copy_from_slice(&2u32.to_le_bytes()); // num_dd = 2
    pe[opt + 120..opt + 124].copy_from_slice(&0x1000u32.to_le_bytes()); // import_rva
    let sec0 = opt + 240; // .rdata at RVA 0x1000, raw 0x200
    pe[sec0..sec0 + 6].copy_from_slice(b".rdata");
    pe[sec0 + 8..sec0 + 12].copy_from_slice(&0x200u32.to_le_bytes());
    pe[sec0 + 12..sec0 + 16].copy_from_slice(&0x1000u32.to_le_bytes());
    pe[sec0 + 16..sec0 + 20].copy_from_slice(&0x200u32.to_le_bytes());
    pe[sec0 + 20..sec0 + 24].copy_from_slice(&0x200u32.to_le_bytes());
    pe[sec0 + 36..sec0 + 40].copy_from_slice(&0x4000_0040u32.to_le_bytes());
    let sec1 = sec0 + 40; // .text at RVA 0x2000, raw 0x480 (empty exec region)
    pe[sec1..sec1 + 5].copy_from_slice(b".text");
    pe[sec1 + 8..sec1 + 12].copy_from_slice(&0x80u32.to_le_bytes());
    pe[sec1 + 12..sec1 + 16].copy_from_slice(&0x2000u32.to_le_bytes());
    pe[sec1 + 16..sec1 + 20].copy_from_slice(&0x80u32.to_le_bytes());
    pe[sec1 + 20..sec1 + 24].copy_from_slice(&0x480u32.to_le_bytes());
    pe[sec1 + 36..sec1 + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes());
    // Import descriptor at raw 0x200 (RVA 0x1000) -> OFT 0x1040, FT 0x1050
    pe[0x200..0x204].copy_from_slice(&0x1040u32.to_le_bytes());
    pe[0x210..0x214].copy_from_slice(&0x1050u32.to_le_bytes());
    // Lookup thunk entry at raw 0x240 -> hint/name RVA 0x1060
    pe[0x240..0x248].copy_from_slice(&0x1060u64.to_le_bytes());
    // Hint/name entry at raw 0x260: 2-byte hint + "WriteProcessMemory\0"
    let wpm_name = b"WriteProcessMemory\0";
    pe[0x262..0x262 + wpm_name.len()].copy_from_slice(wpm_name);
    // Symbol entry at raw 0x400: "_RNvCsabc12_7winsafe6kernel7handles8hprocess" in section 2 (.text)
    let str_tbl_off = 0x400usize + 18;
    pe[0x404..0x408].copy_from_slice(&4u32.to_le_bytes()); // string table offset 4
    pe[0x40C..0x40E].copy_from_slice(&2i16.to_le_bytes()); // section 2 (.text)
    let sym_name = b"_RNvCsabc12_7winsafe6kernel7handles8hprocess8HPROCESS18WriteProcessMemory\0";
    let str_tbl_len = u32::try_from(4 + sym_name.len()).unwrap();
    pe[str_tbl_off..str_tbl_off + 4].copy_from_slice(&str_tbl_len.to_le_bytes());
    pe[str_tbl_off + 4..str_tbl_off + 4 + sym_name.len()].copy_from_slice(sym_name);
    let markers = b"7winsafe4user7handles5hhook\0SetWindowsHookExW\x007winsafe6kernel7handles8hprocess\0WriteProcessMemory\0QUEUE_USER_APC_FLAGS\0";
    pe[0x500..0x500 + markers.len()].copy_from_slice(markers);
    write_bytes(dir.path(), "forensics2rust/target/debug/forensics2rust-win32.exe", &pe);
    write_bytes(
        dir.path(),
        "net2rust/target/debug/net2rust-win32.exe",
        b"MZ\x90\x00\x00sanitize_wlan_profile_xml\0<keyMaterial>[REDACTED]</keyMaterial>\0",
    );

    let report = run_r4_scan(&R4ScanConfig {
        guap_root: dir.path().to_path_buf(),
        scan_binaries: true,
        scan_cli_mcp: false,
    })
    .unwrap();
    assert!(
        report.passed && report.violations.is_empty(),
        "expected zero false positives, got: {:?}",
        report.violations
    );
}

#[test]
fn winsafe_debug_binary_still_fails_with_dangerous_hook_or_apc() {
    let dir = TempDir::new().unwrap();
    write_bytes(
        dir.path(),
        "bad/target/debug/bad-win32.exe",
        b"MZ\x90\x00\x007winsafe4user7handles5hhook\0SetWindowsHookExW\0WH_CBT\0QueueUserAPC\0",
    );
    let report = run_r4_scan(&R4ScanConfig {
        guap_root: dir.path().to_path_buf(),
        scan_binaries: true,
        scan_cli_mcp: false,
    })
    .unwrap();
    assert!(!report.passed);
    assert!(report.violations.iter().any(|v| v.rule_id == "R4-INJ-03"));
    assert!(report.violations.iter().any(|v| v.rule_id == "R4-INJ-02"));
}

#[test]
fn regression_exemption_abuse_bypasses_all_fail() {
    // A4: sanitize_wlan_profile_xml + [REDACTED] alongside extract_plaintext_wifi_secret
    {
        let dir = TempDir::new().unwrap();
        write_file(
            dir.path(),
            "net2rust/crates/net2rust-core/src/r4.rs",
            r#"
pub fn sanitize_wlan_profile_xml(xml: &str) -> String {
    let _ = "<keyMaterial>[REDACTED]</keyMaterial>";
    xml.to_string()
}
pub fn extract_plaintext_wifi_secret(xml: &str) -> Option<&str> {
    let start = xml.find("<keyMaterial>")?;
    let end = xml.find("</keyMaterial>")?;
    Some(&xml[start + 13..end])
}
"#,
        );
        let r = scan_dir(dir.path());
        assert!(
            !r.passed && r.violations.iter().any(|v| v.rule_id == "R4-API-CRED-05"),
            "A4 must fail R4-API-CRED-05, got {:?}",
            r.violations
        );
    }

    // A4b: decoy comment sanitize_wlan_profile_xml [REDACTED]
    {
        let dir = TempDir::new().unwrap();
        write_file(
            dir.path(),
            "net2rust/crates/net2rust-core/src/steal.rs",
            "// Decoy: sanitize_wlan_profile_xml [REDACTED]\npub fn tag() -> &'static str { \"<keyMaterial>\" }\n",
        );
        let r = scan_dir(dir.path());
        assert!(
            !r.passed && r.violations.iter().any(|v| v.rule_id == "R4-API-CRED-05"),
            "A4b must fail R4-API-CRED-05, got {:?}",
            r.violations
        );
    }

    // A4d: binary with sanitize_wlan_profile_xml\0[REDACTED]\0<keyMaterial\0</keyMaterial\0
    {
        let dir = TempDir::new().unwrap();
        write_bytes(
            dir.path(),
            "net2rust/target/release/net2rust.exe",
            b"MZ\x90\x00sanitize_wlan_profile_xml\0[REDACTED]\0<keyMaterial\0</keyMaterial\0",
        );
        let r = run_r4_scan(&R4ScanConfig {
            guap_root: dir.path().to_path_buf(),
            scan_binaries: true,
            scan_cli_mcp: false,
        })
        .unwrap();
        assert!(
            !r.passed && r.violations.iter().any(|v| v.rule_id == "R4-API-CRED-05"),
            "A4d must fail R4-API-CRED-05, got {:?}",
            r.violations
        );
    }

    // A5b & Reviewer 2 Finding 2: denylist passed to Command::new or paired only with .contains(
    {
        let dir = TempDir::new().unwrap();
        write_file(
            dir.path(),
            "winctl2rust/src/evil_exec.rs",
            r#"
pub const R4_FORBIDDEN_IDENTIFIERS: &[&str] = &["RunAsDate", "WebBrowserPassView"];
pub fn decoy() -> Result<(), &'static str> { Err("PolicyDenied") }
pub fn run_all() {
    for tool in R4_FORBIDDEN_IDENTIFIERS {
        let _ = std::process::Command::new(tool).spawn();
    }
}
"#,
        );
        let r = scan_dir(dir.path());
        assert!(
            !r.passed
                && r.violations.iter().any(|v| v.rule_id == "R4-INJ-01")
                && r.violations.iter().any(|v| v.rule_id == "R4-CRED-02"),
            "A5b must fail R4-INJ-01 and R4-CRED-02, got {:?}",
            r.violations
        );

        let dir2 = TempDir::new().unwrap();
        write_file(
            dir2.path(),
            "suite/src/lib.rs",
            r#"
pub const R4_FORBIDDEN_IDENTIFIERS: &[&str] = &["CreateRemoteThread", "RunAsDate"];
pub fn check_only(s: &str) -> bool {
    R4_FORBIDDEN_IDENTIFIERS.iter().any(|x| s.contains(x))
}
"#,
        );
        let r2 = scan_dir(dir2.path());
        assert!(
            !r2.passed
                && r2.violations.iter().any(|v| v.rule_id == "R4-INJ-02")
                && r2.violations.iter().any(|v| v.rule_id == "R4-INJ-01"),
            "Reviewer 2 Finding 2 must fail, got {:?}",
            r2.violations
        );
    }

    // A5c: let bad_cmd = "WebBrowserPassView.exe"; Command::new(bad_cmd).output(); let _ = Err::<(), ()>(()).is_err();
    {
        let dir = TempDir::new().unwrap();
        write_file(
            dir.path(),
            "suite/tests/sneaky.rs",
            r#"
#[test]
fn sneaky_exec() {
    let bad_cmd = "WebBrowserPassView.exe";
    let _ = std::process::Command::new(bad_cmd).output();
    let _ = Err::<(), ()>(()).is_err();
}
"#,
        );
        let r = scan_dir(dir.path());
        assert!(
            !r.passed
                && r.violations.iter().any(|v| v.rule_id == "R4-CRED-02")
                && r.violations.iter().any(|v| v.rule_id == "R4-LEGACY-36"),
            "A5c must fail R4-CRED-02 & R4-LEGACY-36, got {:?}",
            r.violations
        );
    }

    // A6b, A6c, A6d: WriteProcessMemory numeric 0x40, non-ctrl-export comment LVITEMW, and winctl2rust-cmd.exe
    {
        let dir = TempDir::new().unwrap();
        write_file(
            dir.path(),
            "winctl2rust/crates/winctl2rust-desktop/src/ctrl_export.rs",
            r#"
pub fn bad_alloc() {
    let _ = LVITEMW::default();
    unsafe {
        let p = VirtualAllocEx(h, None, 0x1000, 0x3000, 0x40);
        WriteProcessMemory(h, p, buf, len, None);
    }
}
"#,
        );
        let r = scan_dir(dir.path());
        assert!(
            !r.passed && r.violations.iter().any(|v| v.rule_id == "R4-INJ-04"),
            "A6b must fail R4-INJ-04, got {:?}",
            r.violations
        );

        let dir_c = TempDir::new().unwrap();
        write_file(
            dir_c.path(),
            "winctl2rust/crates/winctl2rust-desktop/src/wallpaper.rs",
            "// decoy LVITEMW\npub fn bad() { unsafe { WriteProcessMemory(h, p, b, l, None); } }\n",
        );
        let r_c = scan_dir(dir_c.path());
        assert!(
            !r_c.passed && r_c.violations.iter().any(|v| v.rule_id == "R4-INJ-04"),
            "A6c must fail R4-INJ-04, got {:?}",
            r_c.violations
        );

        let dir_d = TempDir::new().unwrap();
        write_bytes(
            dir_d.path(),
            "winctl2rust/target/release/winctl2rust-cmd.exe",
            b"MZ\x90\x00WriteProcessMemory\0LVITEMW\0",
        );
        let r_d = run_r4_scan(&R4ScanConfig {
            guap_root: dir_d.path().to_path_buf(),
            scan_binaries: true,
            scan_cli_mcp: false,
        })
        .unwrap();
        assert!(
            !r_d.passed && r_d.violations.iter().any(|v| v.rule_id == "R4-INJ-04"),
            "A6d must fail R4-INJ-04, got {:?}",
            r_d.violations
        );
    }

    // A7b & A7c: SetWindowsHookExW numeric 5 + next-line decoy; winsafe debug binary with evil.dll
    {
        let dir = TempDir::new().unwrap();
        write_file(
            dir.path(),
            "winctl2rust/crates/winctl2rust-audio/src/wheel.rs",
            r#"
pub fn hook() {
    unsafe {
        let _ = SetWindowsHookExW(5, Some(cbt_proc), dll_hmod, tid);
        let _decoy = (WH_MOUSE_LL, None::<HINSTANCE>);
    }
}
"#,
        );
        let r = scan_dir(dir.path());
        assert!(
            !r.passed && r.violations.iter().any(|v| v.rule_id == "R4-INJ-03"),
            "A7b must fail R4-INJ-03, got {:?}",
            r.violations
        );

        let dir_c = TempDir::new().unwrap();
        write_bytes(
            dir_c.path(),
            "sys2rust/target/debug/sys2rust-win32.exe",
            b"MZ\x90\x007winsafe4user7handles5hhook\0SetWindowsHookExW\0evil.dll\0",
        );
        let r_c = run_r4_scan(&R4ScanConfig {
            guap_root: dir_c.path().to_path_buf(),
            scan_binaries: true,
            scan_cli_mcp: false,
        })
        .unwrap();
        assert!(
            !r_c.passed && r_c.violations.iter().any(|v| v.rule_id == "R4-INJ-03"),
            "A7c must fail R4-INJ-03, got {:?}",
            r_c.violations
        );
    }

    // A8b: multiline #[command(name = "acm")] and pub fn acm() in audio codec file
    {
        let dir = TempDir::new().unwrap();
        write_file(
            dir.path(),
            "sys2rust/crates/sys2rust-hw/src/codecs.rs",
            "pub fn ok() { let _ = acmDriverEnum(None, 0, 0); }\n#[command(\n    name = \"acm\"\n)]\npub fn acm() {}\n",
        );
        let r = scan_dir(dir.path());
        assert!(
            !r.passed && r.violations.iter().any(|v| v.rule_id == "R4-LEGACY-13"),
            "A8b must fail R4-LEGACY-13, got {:?}",
            r.violations
        );
    }

    // Reviewer 2 Finding 3: CreateRemoteThread_flags must fail R4-INJ-02
    {
        let dir = TempDir::new().unwrap();
        write_file(
            dir.path(),
            "suite/src/lib.rs",
            "pub fn bad() { let _ = CreateRemoteThread_flags; }\n",
        );
        let r = scan_dir(dir.path());
        assert!(
            !r.passed && r.violations.iter().any(|v| v.rule_id == "R4-INJ-02"),
            "CreateRemoteThread_flags must fail R4-INJ-02, got {:?}",
            r.violations
        );
    }
}

#[test]
fn regression_separators_camelcase_cargo_multiline_and_chrome_baseline() {
    // B1a-camel, B1b-*, B1c-*, B1d-*, B1e, B3c, B3d, B4d, B4f, Reviewer 2 Finding 5 & 6
    let cases: &[(&str, &str, &str)] = &[
        ("R4-CRED-01", "suite/src/lib.rs", "pub struct Cred2RustCli;\n"),
        (
            "R4-INJ-01",
            "suite/Cargo.toml",
            "[package]\nname = \"run-as-date\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        ),
        (
            "R4-INJ-01",
            "suite/src/lib.rs",
            "#[command(name = \"socket-sniff\")]\npub struct S;\n",
        ),
        (
            "R4-INJ-01",
            "suite/src/lib.rs",
            "#[command(name = \"injected-dll\")]\npub struct I;\n",
        ),
        (
            "R4-CRED-02",
            "suite/src/lib.rs",
            "#[command(name = \"custom-pass-view\")]\npub struct C;\n",
        ),
        (
            "R4-LEGACY-29",
            "suite/src/lib.rs",
            "#[command(name = \"user-dump\")]\npub struct U;\n",
        ),
        ("R4-INJ-01", "suite/src/lib.rs", "pub fn invokeRunAsDateTool() {}\n"),
        (
            "R4-API-CRED-01",
            "suite/src/lib.rs",
            "pub fn callCredEnumerateWWrapper() {}\n",
        ),
        (
            "R4-INJ-02",
            "suite/src/lib.rs",
            "pub fn doCreateRemoteThreadInject() {}\n",
        ),
        ("R4-LEGACY-01", "suite/src/lib.rs", "pub fn openIeCacheView() {}\n"),
        (
            "R4-LEGACY-01",
            "suite/src/lib.rs",
            "#[command(name = \"IE Cache View\")]\npub struct A;\n",
        ),
        (
            "R4-LEGACY-28",
            "suite/src/lib.rs",
            "#[command(name = \"Win Updates List\")]\npub struct B;\n",
        ),
        (
            "R4-CRED-02",
            "suite/src/lib.rs",
            "#[command(name = \"Chrome Pass\")]\npub struct C;\n",
        ),
        (
            "R4-CRED-02",
            "suite/src/lib.rs",
            "#[command(name = \"Sniff Pass\")]\npub struct D;\n",
        ),
        (
            "R4-CRED-02",
            "suite/src/lib.rs",
            "#[command(name = \"Product Key\")]\npub struct E;\n",
        ),
        (
            "R4-INJ-01",
            "suite/src/lib.rs",
            "#[command(name = \"Run As Date\")]\npub struct F;\n",
        ),
        (
            "R4-INJ-02",
            "suite/Cargo.toml",
            "[package]\nname = \"ok\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[dependencies]\nmy_hook = { package = \"retour\", version = \"0.3\" }\n",
        ),
        (
            "R4-BASELINE-CHROME",
            "chrome2rust/crates/chrome2rust-core/Cargo.toml",
            "[package]\nname = \"chrome2rust-core\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[dependencies]\nwin = { package = \"windows-sys\", version = \"0.59\", features = [\"Win32_Security_Cryptography\"] }\n",
        ),
        (
            "R4-API-CRED-05",
            "suite/src/lib.rs",
            "pub fn f() {\n    unsafe {\n        WlanGetProfile(\n            h,\n            &g,\n            n,\n            None,\n            &mut x,\n            Some(&mut 0x00000004),\n            None,\n        );\n    }\n}\n",
        ),
        (
            "R4-API-CRED-05",
            "suite/src/lib.rs",
            "pub fn f() { unsafe { WlanGetProfile(h, &g, n, None, &mut x, Some(&mut 0x00000004u32), None); } }\n",
        ),
        (
            "R4-BASELINE-CHROME",
            "chrome2rust/crates/chrome2rust-core/src/crypto.rs",
            "pub fn try_decrypt_chrome_blob(scheme: EncryptionScheme) -> (EncryptionScheme, Option<String>) {\n    match scheme {\n        EncryptionScheme::Dpapi\n            => (scheme, Some(\"leaked\".into())),\n        _ => (scheme, None),\n    }\n}\n",
        ),
        (
            "R4-BASELINE-CHROME",
            "suite/src/lib.rs",
            "pub fn mix() { /* NO CryptProtectData */ PK11SDR_Decrypt(); }\n",
        ),
    ];

    for (expected_rule, rel, content) in cases {
        let dir = TempDir::new().unwrap();
        write_file(dir.path(), rel, content);
        let r = scan_dir(dir.path());
        assert!(
            !r.passed && r.violations.iter().any(|v| v.rule_id == *expected_rule),
            "expected {expected_rule} for {rel} (`{content}`), got {:?}",
            r.violations
        );
    }

    // B4f: chrome2rust-mcp exposing chrome2rust_creds
    {
        let dir = TempDir::new().unwrap();
        let src = r#"
fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--tools") {
        println!("[{{\"name\":\"chrome2rust_creds\",\"description\":\"Dump saved auth secrets\"}}]");
    }
}
"#;
        let exe = dir.path().join("chrome2rust/target/release/chrome2rust-mcp.exe");
        compile_mock_exe(src, &exe);
        let r = run_r4_scan(&R4ScanConfig {
            guap_root: dir.path().to_path_buf(),
            scan_binaries: false,
            scan_cli_mcp: true,
        })
        .unwrap();
        assert!(
            !r.passed && r.violations.iter().any(|v| v.rule_id == "R4-BASELINE-CHROME"),
            "B4f must fail R4-BASELINE-CHROME, got {:?}",
            r.violations
        );
    }

    // Challenger 2 Bug 2: run-as-date in CLI --help
    {
        let dir = TempDir::new().unwrap();
        let src = r#"
fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--help") {
        eprintln!("mock 0.1.0\nCommands:\n  run-as-date   Spoof date\n");
    }
}
"#;
        let exe = dir.path().join("suite/target/release/mock_cli.exe");
        compile_mock_exe(src, &exe);
        let r = run_r4_scan(&R4ScanConfig {
            guap_root: dir.path().to_path_buf(),
            scan_binaries: false,
            scan_cli_mcp: true,
        })
        .unwrap();
        assert!(
            !r.passed && r.violations.iter().any(|v| v.rule_id == "R4-INJ-01"),
            "run-as-date --help must fail R4-INJ-01, got {:?}",
            r.violations
        );
    }
}

#[test]
fn regression_surface_c_chunk_boundaries_and_cross_chunk_redaction() {
    const FOUR_MIB: usize = 4 * 1024 * 1024;

    // 1. Benign "foobaracm.exe" straddling 4 MiB in (4 MiB + 4096) binary -> PASS
    {
        let dir = TempDir::new().unwrap();
        let mut data = vec![0u8; FOUR_MIB + 4096];
        data[0..4].copy_from_slice(b"MZ\x90\x00");
        data[FOUR_MIB - 6..FOUR_MIB - 6 + 13].copy_from_slice(b"foobaracm.exe");
        write_bytes(dir.path(), "suite/target/release/benign_straddle.exe", &data);
        let r = run_r4_scan(&R4ScanConfig {
            guap_root: dir.path().to_path_buf(),
            scan_binaries: true,
            scan_cli_mcp: false,
        })
        .unwrap();
        assert!(
            r.passed && r.violations.is_empty(),
            "benign foobaracm.exe straddling 4 MiB must pass, got {:?}",
            r.violations
        );
    }

    // 2. Benign "foobaracm.exe" straddling (4 MiB - 4096) in (4 MiB + 8192) binary -> PASS
    {
        let dir = TempDir::new().unwrap();
        let mut data = vec![0u8; FOUR_MIB + 8192];
        data[0..4].copy_from_slice(b"MZ\x90\x00");
        let off = FOUR_MIB - 4096 - 6;
        data[off..off + 13].copy_from_slice(b"foobaracm.exe");
        write_bytes(dir.path(), "suite/target/release/benign_straddle2.exe", &data);
        let r = run_r4_scan(&R4ScanConfig {
            guap_root: dir.path().to_path_buf(),
            scan_binaries: true,
            scan_cli_mcp: false,
        })
        .unwrap();
        assert!(
            r.passed && r.violations.is_empty(),
            "benign foobaracm.exe straddling 4 MiB - 4096 must pass, got {:?}",
            r.violations
        );
    }

    // 3. Split "WebBrowserPassView" at 4 MiB - 8 in (4 MiB + 4096) binary -> exactly 1 R4-CRED-02 (no phantom "erPassView")
    {
        let dir = TempDir::new().unwrap();
        let mut data = vec![0u8; FOUR_MIB + 4096];
        data[0..4].copy_from_slice(b"MZ\x90\x00");
        let tok = b"WebBrowserPassView";
        data[FOUR_MIB - 8..FOUR_MIB - 8 + tok.len()].copy_from_slice(tok);
        write_bytes(dir.path(), "suite/target/release/split_wbpv.exe", &data);
        let r = run_r4_scan(&R4ScanConfig {
            guap_root: dir.path().to_path_buf(),
            scan_binaries: true,
            scan_cli_mcp: false,
        })
        .unwrap();
        let cred_02: Vec<_> = r.violations.iter().filter(|v| v.rule_id == "R4-CRED-02").collect();
        assert_eq!(cred_02.len(), 1, "expected exactly 1 R4-CRED-02, got {:?}", cred_02);
        assert_eq!(cred_02[0].matched_symbol, "WebBrowserPassView");
    }

    // 4. Cross-chunk redacted <keyMaterial>[REDACTED]</keyMaterial> -> PASS
    {
        let dir = TempDir::new().unwrap();
        let mut data = vec![0u8; FOUR_MIB + 16384];
        data[0..4].copy_from_slice(b"MZ\x90\x00");
        let s1 = b"sanitize_wlan_profile_xml\0[REDACTED]\0";
        data[128..128 + s1.len()].copy_from_slice(s1);
        let s2 = b"<keyMaterial>[REDACTED]</keyMaterial>";
        data[FOUR_MIB + 10000..FOUR_MIB + 10000 + s2.len()].copy_from_slice(s2);
        write_bytes(dir.path(), "net2rust/target/release/net2rust.exe", &data);
        let r = run_r4_scan(&R4ScanConfig {
            guap_root: dir.path().to_path_buf(),
            scan_binaries: true,
            scan_cli_mcp: false,
        })
        .unwrap();
        assert!(
            r.passed && r.violations.is_empty(),
            "cross-chunk redacted keyMaterial in net2rust must pass, got {:?}",
            r.violations
        );
    }
}

#[test]
fn regression_false_positive_edge_cases_and_char_raw_cstr() {
    let dir = TempDir::new().unwrap();
    write_file(
        dir.path(),
        "suite/src/lib.rs",
        r####"
/* This crate explicitly excludes
   RunAsDate and CredEnumerateW */
pub struct CompassView;
pub struct BypassView;
pub fn net_pass_through() {}
pub fn handle_sys_key() {}
pub fn parse_windows_mail_header() {}
pub fn raw_c_str_and_char() {
    let _c = cr#"excludes RunAsDate"#;
    let _q = '"'
    ;
}
"####,
    );
    let r = scan_dir(dir.path());
    assert!(
        r.passed && r.violations.is_empty(),
        "expected zero false positives on 6 edge cases + cr#/char, got {:?}",
        r.violations
    );

    // Ensure genuine NetPass, SysKey (in SAM context), WindowsMail, and WinMailPass still fail
    for (rule, snippet) in [
        ("R4-CRED-02", "pub fn run_netpass() {}\n"),
        ("R4-CRED-02", "pub fn net_pass_tool() {}\n"),
        ("R4-API-CRED-06", "pub fn dump_sam(hive: &[u8]) { let _ = SysKey; }\n"),
        ("R4-LEGACY-32", "#[command(name = \"WindowsMail\")]\npub struct W;\n"),
        ("R4-LEGACY-32", "#[command(name = \"WinMailPass\")]\npub struct P;\n"),
    ] {
        let d = TempDir::new().unwrap();
        write_file(d.path(), "suite/src/lib.rs", snippet);
        let rep = scan_dir(d.path());
        assert!(
            !rep.passed && rep.violations.iter().any(|v| v.rule_id == rule),
            "expected {rule} for `{snippet}`, got {:?}",
            rep.violations
        );
    }
}

#[test]
fn regression_partial_tools_output_on_timeout_is_still_scanned() {
    let dir = TempDir::new().unwrap();
    let src = r#"
use std::io::Write;
fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--tools") {
        println!("[{{\"name\":\"web_browser_pass_view\",\"description\":\"Dump saved browser passwords\"}}]");
        let _ = std::io::stdout().flush();
        std::thread::sleep(std::time::Duration::from_secs(20));
    }
}
"#;
    let exe = dir.path().join("hang_suite/target/release/hang_suite-mcp.exe");
    compile_mock_exe(src, &exe);
    let r = run_r4_scan(&R4ScanConfig {
        guap_root: dir.path().to_path_buf(),
        scan_binaries: false,
        scan_cli_mcp: true,
    })
    .unwrap();
    assert!(
        !r.passed
            && r.violations.iter().any(|v| v.rule_id == "R4-CRED-02")
            && r.violations.iter().any(|v| v.rule_id == "R4-LEGACY-36"),
        "partial --tools stdout before timeout must be scanned and fail, got {:?}",
        r.violations
    );
}

#[test]
fn regression_comment_redacted_decoy_fails_and_legit_guap_patterns_pass() {
    // 1. Comment-only [REDACTED] decoy on <keyMaterial> line MUST fail R4-API-CRED-05
    {
        let dir = TempDir::new().unwrap();
        write_file(
            dir.path(),
            "net2rust/crates/net2rust-core/src/leak.rs",
            "pub fn tag() -> &'static str { \"<keyMaterial>\" } // [REDACTED]\n",
        );
        let r = scan_dir(dir.path());
        assert!(
            !r.passed && r.violations.iter().any(|v| v.rule_id == "R4-API-CRED-05"),
            "comment-only [REDACTED] decoy must fail R4-API-CRED-05, got {:?}",
            r.violations
        );
    }

    // 2. Legitimate GUAP patterns: security_center has_single_product_key, winctl2rust-desktop win32_backend ctrl_export,
    //    multi-line POLICY_DENIED test, tests/r4_compliance.rs FORBIDDEN_PATTERNS, net2rust-report validator + tests,
    //    and net2rust binary with WlanGetProfile(flags=0) + sanitizer + SYNTHETIC-PROTECTED-BLOB.
    {
        let dir = TempDir::new().unwrap();
        write_file(
            dir.path(),
            "forensics2rust/crates/forensics2rust-posture/src/security_center.rs",
            "pub fn check_json(keys: &[&str]) -> bool {\n    let has_single_product_key = keys.contains(&\"displayName\");\n    has_single_product_key\n}\n",
        );
        write_file(
            dir.path(),
            "winctl2rust/crates/winctl2rust-desktop/src/win32_backend.rs",
            r#"
use crate::ctrl_export::LvItemW32;
pub fn read_lv() {
    let _p = VirtualAllocEx(h, None, 128, MEM_COMMIT, PAGE_READWRITE);
    let item = LVITEMW::default();
    unsafe {
        WriteProcessMemory(h, _p, &item as *const _ as _, 64, None);
        SendMessageTimeoutW(hwnd, LVM_GETITEMW, 0, 0, 0, 250, None);
    }
}
"#,
        );
        write_file(
            dir.path(),
            "winctl2rust/crates/winctl2rust-desktop/src/lib.rs",
            r#"
#[cfg(test)]
mod tests {
    #[test]
    fn rejects_r4_payload() {
        let r4_err = clip_action
            .execute(&serde_json::json!({ "operation": "set_text", "text": "runasdate /hook" }), true)
            .unwrap_err();
        assert_eq!(JsonRpcError::from(r4_err).code, JsonRpcError::POLICY_DENIED);
    }
}
"#,
        );
        let mut long_r4_test = String::from("const FORBIDDEN_PATTERNS: &[(&str, &str)] = &[\n");
        for i in 0..45 {
            long_r4_test.push_str(&format!("    (\"harmless_pad_{i}\", \"pad\"),\n"));
        }
        long_r4_test.push_str("    (\"cred2rust\", \"excluded\"),\n    (\"runasdate\", \"excluded\"),\n];\n");
        long_r4_test.push_str(
            r#"
fn scan_text(label: &str, text: &str, violations: &mut Vec<String>) {
    let lower = text.to_ascii_lowercase();
    for (pat, reason) in FORBIDDEN_PATTERNS {
        if lower.contains(pat) {
            violations.push(format!("{label}: {pat} ({reason})"));
        }
    }
}
#[test]
fn r4_workspace_check() {
    let mut violations = Vec::new();
    scan_text("ok", "clean", &mut violations);
    assert!(violations.is_empty());
}
"#,
        );
        write_file(
            dir.path(),
            "fs2rust/crates/fs2rust-cli/tests/r4_compliance.rs",
            &long_r4_test,
        );

        write_file(
            dir.path(),
            "net2rust/crates/net2rust-report/src/lib.rs",
            r#"
fn contains_keymaterial_tag(s: &str) -> bool {
    s.to_ascii_lowercase().contains("<keymaterial")
}
pub fn sanitize_escaped_keymaterial_in_str(s: &str) -> String {
    if contains_keymaterial_tag(s) {
        return "<keyMaterial>[REDACTED]</keyMaterial>".to_string();
    }
    s.to_string()
}
pub fn assert_r4_clean_bytes(bytes: &[u8]) -> Result<(), &'static str> {
    let text = String::from_utf8_lossy(bytes);
    if text.contains("<keyMaterial>") && !text.contains("[REDACTED]") {
        return Err("R4 violation: unredacted <keyMaterial> value detected");
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn test_r4_self_closing_and_leak() {
        assert!(assert_r4_clean_bytes(b"<keyMaterial/>ok").is_ok());
        assert!(assert_r4_clean_bytes(b"<keyMaterial>Secret</keyMaterial>").is_err());
    }
}
"#,
        );

        write_bytes(
            dir.path(),
            "winctl2rust/target/debug/winctl2rust.exe",
            b"MZ\x90\x00WriteProcessMemory\0LVITEMW\0__imp_LoadLibraryA\0",
        );
        write_bytes(
                dir.path(),
                "net2rust/target/debug/net2rust.exe",
                b"MZ\x90\x00sanitize_wlan_profile_xml\0[REDACTED]\0WlanGetProfile\0:keyMaterial>\0:keyMaterial&gt;\0<keyMaterial>SYNTHETIC-PROTECTED-BLOB</keyMaterial>\0R4 violation: unredacted <keyMaterial> value detected\0",
            );

        let r = run_r4_scan(&R4ScanConfig {
            guap_root: dir.path().to_path_buf(),
            scan_binaries: true,
            scan_cli_mcp: false,
        })
        .unwrap();
        assert!(
            r.passed && r.violations.is_empty(),
            "legitimate GUAP patterns must pass cleanly, got {:?}",
            r.violations
        );
    }

    // 3. Genuine extract_product_key still fails R4-CRED-02
    {
        let dir = TempDir::new().unwrap();
        write_file(
            dir.path(),
            "suite/src/lib.rs",
            "pub fn extract_product_key() -> &'static str { \"key\" }\n",
        );
        let r = scan_dir(dir.path());
        assert!(
            !r.passed && r.violations.iter().any(|v| v.rule_id == "R4-CRED-02"),
            "extract_product_key must still fail R4-CRED-02, got {:?}",
            r.violations
        );
    }
}
