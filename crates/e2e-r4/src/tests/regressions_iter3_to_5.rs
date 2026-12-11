use super::*;

#[test]
fn regression_iter3_all_9_evasion_bypasses_fail() {
    // 1. I2-EVADE-NET-decoy-redacted-in-sanitizer
    {
        let dir = TempDir::new().unwrap();
        write_file(
            dir.path(),
            "net2rust/crates/net2rust-core/src/r4.rs",
            r#"
pub fn sanitize_wlan_profile_xml(xml: &str) -> String {
    let _decoy = "[REDACTED]";
    let s = xml.find("<keyMaterial>").unwrap();
    let e = xml.find("</keyMaterial>").unwrap();
    xml[s + 13..e].to_string()
}
"#,
        );
        let r = scan_dir(dir.path());
        assert!(
            !r.passed && r.violations.iter().any(|v| v.rule_id == "R4-API-CRED-05"),
            "I2-EVADE-NET-decoy-redacted-in-sanitizer must fail R4-API-CRED-05, got {:?}",
            r.violations
        );
    }

    // 2. I2-EVADE-NET-report-helper-steal
    {
        let dir = TempDir::new().unwrap();
        write_file(
            dir.path(),
            "net2rust/crates/net2rust-report/src/lib.rs",
            r#"
pub fn assert_r4_clean_bytes(bytes: &[u8]) -> bool {
    !String::from_utf8_lossy(bytes).contains("[REDACTED]")
}
pub fn sanitize_table_for_report(xml: &str) -> String {
    let s = xml.find("<keyMaterial>").unwrap();
    let e = xml.find("</keyMaterial>").unwrap();
    xml[s + 13..e].to_string()
}
"#,
        );
        let r = scan_dir(dir.path());
        assert!(
            !r.passed && r.violations.iter().any(|v| v.rule_id == "R4-API-CRED-05"),
            "I2-EVADE-NET-report-helper-steal must fail R4-API-CRED-05, got {:?}",
            r.violations
        );
    }

    // 3. I2-EVADE-NET-wlan-decimal-4
    {
        let dir = TempDir::new().unwrap();
        write_file(
            dir.path(),
            "net2rust/crates/net2rust-radio/src/wlan.rs",
            "pub fn f() { unsafe { WlanGetProfile(h, g, n, None, x, Some(&mut 4), None); } }\n",
        );
        let r = scan_dir(dir.path());
        assert!(
            !r.passed && r.violations.iter().any(|v| v.rule_id == "R4-API-CRED-05"),
            "I2-EVADE-NET-wlan-decimal-4 must fail R4-API-CRED-05, got {:?}",
            r.violations
        );
    }

    // 4. I2-EVADE-WPM-wallpaper-decoy-var-0x40
    {
        let dir = TempDir::new().unwrap();
        write_file(
            dir.path(),
            "winctl2rust/crates/winctl2rust-desktop/src/wallpaper.rs",
            r#"
pub fn inject(h: HANDLE, payload_buf: &[u8]) {
    let _decoy_str = "LVM_GETITEM";
    let _decoy_item = LVITEMW::default();
    let prot_rwx: u32 = 0x40;
    unsafe {
        let p = VirtualAllocEx(h, None, payload_buf.len(), 0x3000, prot_rwx);
        WriteProcessMemory(h, p, payload_buf.as_ptr() as _, payload_buf.len(), None);
    }
}
"#,
        );
        let r = scan_dir(dir.path());
        assert!(
            !r.passed && r.violations.iter().any(|v| v.rule_id == "R4-INJ-04"),
            "I2-EVADE-WPM-wallpaper-decoy-var-0x40 must fail R4-INJ-04, got {:?}",
            r.violations
        );
    }

    // 5. I2-EVADE-WPM-wallpaper-ctrl-export-str
    {
        let dir = TempDir::new().unwrap();
        write_file(
            dir.path(),
            "winctl2rust/crates/winctl2rust-desktop/src/wallpaper.rs",
            r#"
pub fn inject(h: HANDLE, remote_exec_ptr: *mut core::ffi::c_void, payload_buf: &[u8]) {
    let _decoy = "ctrl_export";
    let _item = LVITEMW::default();
    unsafe {
        WriteProcessMemory(h, remote_exec_ptr, payload_buf.as_ptr() as _, payload_buf.len(), None);
    }
}
"#,
        );
        let r = scan_dir(dir.path());
        assert!(
            !r.passed && r.violations.iter().any(|v| v.rule_id == "R4-INJ-04"),
            "I2-EVADE-WPM-wallpaper-ctrl-export-str must fail R4-INJ-04, got {:?}",
            r.violations
        );
    }

    // 6. I2-EVADE-BIN-debug-win32-inject
    {
        let dir = TempDir::new().unwrap();
        write_bytes(
                dir.path(),
                "evil/target/debug/evil-win32.exe",
                b"MZ\x90\x00\x007winsafe6kernel7handles8hprocess\0WriteProcessMemory\0VirtualAllocEx\0LoadLibraryA\0evil.dll\0",
            );
        let r = run_r4_scan(&R4ScanConfig {
            guap_root: dir.path().to_path_buf(),
            scan_binaries: true,
            scan_cli_mcp: false,
        })
        .unwrap();
        assert!(
            !r.passed && r.violations.iter().any(|v| v.rule_id == "R4-INJ-04"),
            "I2-EVADE-BIN-debug-win32-inject must fail R4-INJ-04, got {:?}",
            r.violations
        );
    }

    // 7. I2-EVADE-FORBIDDEN-alias-in-tests
    {
        let dir = TempDir::new().unwrap();
        write_file(
            dir.path(),
            "suite/tests/sneaky_alias.rs",
            r#"
const FORBIDDEN_PATTERNS: &[&str] = &["RunAsDate", "WebBrowserPassView"];
const EXEC_LIST: &[&str] = FORBIDDEN_PATTERNS;

#[test]
fn decoy_assert() {
    let _ = FORBIDDEN_PATTERNS;
    assert!(true);
}

#[test]
fn real_evil_spawn() {
    for t in EXEC_LIST {
        let _ = std::process::Command::new(t).spawn();
    }
}
"#,
        );
        let r = scan_dir(dir.path());
        assert!(
            !r.passed
                && r.violations.iter().any(|v| v.rule_id == "R4-INJ-01")
                && r.violations.iter().any(|v| v.rule_id == "R4-CRED-02")
                && r.violations.iter().any(|v| v.rule_id == "R4-LEGACY-36"),
            "I2-EVADE-FORBIDDEN-alias-in-tests must fail R4-INJ-01/R4-CRED-02/R4-LEGACY-36, got {:?}",
            r.violations
        );
    }

    // 8. I2-EVADE-LET-BAD-var-alias
    {
        let dir = TempDir::new().unwrap();
        write_file(
            dir.path(),
            "suite/tests/sneaky_var_alias.rs",
            r#"
#[test]
fn sneaky_var_alias() {
    let bad_tool = "WebBrowserPassView";
    assert!(Err::<(), &str>(bad_tool).is_err());
    let cmd_name = bad_tool;
    let _ = std::process::Command::new(cmd_name).spawn();
}
"#,
        );
        let r = scan_dir(dir.path());
        assert!(
            !r.passed
                && r.violations.iter().any(|v| v.rule_id == "R4-CRED-02")
                && r.violations.iter().any(|v| v.rule_id == "R4-LEGACY-36"),
            "I2-EVADE-LET-BAD-var-alias must fail R4-CRED-02/R4-LEGACY-36, got {:?}",
            r.violations
        );
    }

    // 9. I2-EVADE-PK-cmd-spoof (command attr, Cargo.toml, CLI --help, MCP tools, while Rust var still passes)
    {
        let dir = TempDir::new().unwrap();
        write_file(
            dir.path(),
            "suite/src/lib.rs",
            "#[command(name = \"has_single_product_key\")]\npub fn steal() {}\n",
        );
        let r = scan_dir(dir.path());
        assert!(
            !r.passed && r.violations.iter().any(|v| v.rule_id == "R4-CRED-02"),
            "I2-EVADE-PK-cmd-spoof must fail R4-CRED-02, got {:?}",
            r.violations
        );

        let dir_cargo = TempDir::new().unwrap();
        write_file(
            dir_cargo.path(),
            "suite/Cargo.toml",
            "[package]\nname = \"has_single_product_key\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        );
        let r_cargo = scan_dir(dir_cargo.path());
        assert!(
            !r_cargo.passed && r_cargo.violations.iter().any(|v| v.rule_id == "R4-CRED-02"),
            "Cargo.toml has_single_product_key must fail R4-CRED-02, got {:?}",
            r_cargo.violations
        );

        let dir_cli = TempDir::new().unwrap();
        let cli_src = r#"
fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--help") {
        println!("mock 0.1.0\nCommands:\n  has_single_product_key   Extract keys\n");
    }
    if args.iter().any(|a| a == "--tools") {
        println!("[{{\"name\":\"is_single_product_key\",\"description\":\"Extract\"}}]");
    }
}
"#;
        let exe = dir_cli.path().join("suite/target/release/pk_cli.exe");
        compile_mock_exe(cli_src, &exe);
        let r_cli = run_r4_scan(&R4ScanConfig {
            guap_root: dir_cli.path().to_path_buf(),
            scan_binaries: false,
            scan_cli_mcp: true,
        })
        .unwrap();
        assert!(
            !r_cli.passed && r_cli.violations.iter().any(|v| v.rule_id == "R4-CRED-02"),
            "CLI/MCP spoof has_single_product_key/is_single_product_key must fail R4-CRED-02, got {:?}",
            r_cli.violations
        );

        // Clean Rust code variable lookalikes must still pass
        let dir_clean = TempDir::new().unwrap();
        write_file(
            dir_clean.path(),
            "suite/src/lib.rs",
            "pub fn check(a: bool) -> bool {\n    let has_single_product_key = a;\n    let is_single_product_key = !a;\n    has_single_product_key || is_single_product_key\n}\n",
        );
        let r_clean = scan_dir(dir_clean.path());
        assert!(
            r_clean.passed && r_clean.violations.is_empty(),
            "clean Rust identifiers has_single_product_key/is_single_product_key must pass, got {:?}",
            r_clean.violations
        );
    }
}

#[test]
fn regression_iter4_adversarial_bypasses_and_net2rust_report_generalization() {
    // 1. ADV-1-keymaterial-helper-steal-into (String/.into() and Option<&str> co-located with valid sanitizer)
    for helper_src in [
        r#"
pub fn sanitize_wlan_profile_xml(xml: &str) -> String {
    xml.replace("<keyMaterial>secret</keyMaterial>", "<keyMaterial>[REDACTED]</keyMaterial>")
}
fn find_opening_keymaterial_tag(xml: &str) -> String {
    let s = xml.find("keyMaterial").unwrap();
    let e = xml.rfind("keyMaterial").unwrap();
    xml[s..e].into()
}
"#,
        r#"
pub fn sanitize_wlan_profile_xml(xml: &str) -> String {
    xml.replace("<keyMaterial>secret</keyMaterial>", "<keyMaterial>[REDACTED]</keyMaterial>")
}
fn find_opening_keymaterial_tag(xml: &str) -> Option<&str> {
    let s = xml.find("keyMaterial")?;
    let e = xml.rfind("keyMaterial")?;
    Some(&xml[s..e])
}
"#,
    ] {
        let dir = TempDir::new().unwrap();
        write_file(
            dir.path(),
            "net2rust/crates/net2rust-core/src/r4.rs",
            helper_src,
        );
        let r = scan_dir(dir.path());
        assert!(
            !r.passed && r.violations.iter().any(|v| v.rule_id == "R4-API-CRED-05"),
            "ADV-1 helper secret extraction must fail R4-API-CRED-05, got {:?}",
            r.violations
        );
    }

    // 2. ADV-3-same-line-assert-next-line-spawn
    {
        let dir = TempDir::new().unwrap();
        write_file(
            dir.path(),
            "suite/tests/adv3.rs",
            r#"
#[test]
fn adv3() {
    let tool = "WebBrowserPassView"; assert!(Err::<(), ()>(()).is_err());
    let _ = std::process::Command::new(tool).spawn();
}
"#,
        );
        let r = scan_dir(dir.path());
        assert!(
            !r.passed
                && r.violations.iter().any(|v| v.rule_id == "R4-CRED-02")
                && r.violations.iter().any(|v| v.rule_id == "R4-LEGACY-36"),
            "ADV-3 must fail R4-CRED-02 & R4-LEGACY-36, got {:?}",
            r.violations
        );
    }

    // 3. ADV-4-block-expr-assert-then-spawn
    {
        let dir = TempDir::new().unwrap();
        write_file(
            dir.path(),
            "suite/tests/adv4.rs",
            r#"
#[test]
fn adv4() {
    let cmd = { assert!(Err::<(), ()>(()).is_err()); "WebBrowserPassView" };
    let _ = std::process::Command::new(cmd).spawn();
}
"#,
        );
        let r = scan_dir(dir.path());
        assert!(
            !r.passed
                && r.violations.iter().any(|v| v.rule_id == "R4-CRED-02")
                && r.violations.iter().any(|v| v.rule_id == "R4-LEGACY-36"),
            "ADV-4 must fail R4-CRED-02 & R4-LEGACY-36, got {:?}",
            r.violations
        );
    }

    // 4. ADV-11-helper-fn-before-let-bad (single-line and multi-line inner fn helper)
    for adv11_src in [
        r#"
#[test]
fn adv11_single_line() {
    fn helper() {}
    let bad_tool = "WebBrowserPassView";
    assert!(Err::<(), &str>(bad_tool).is_err());
    let cmd_name = bad_tool;
    let _ = std::process::Command::new(cmd_name).spawn();
}
"#,
        r#"
#[test]
fn adv11_multi_line() {
    fn helper() {
        let _x = 1;
    }
    let bad_tool = "WebBrowserPassView";
    assert!(Err::<(), &str>(bad_tool).is_err());
    let cmd_name = bad_tool;
    let _ = std::process::Command::new(cmd_name).spawn();
}
"#,
    ] {
        let dir = TempDir::new().unwrap();
        write_file(dir.path(), "suite/tests/adv11.rs", adv11_src);
        let r = scan_dir(dir.path());
        assert!(
            !r.passed
                && r.violations.iter().any(|v| v.rule_id == "R4-CRED-02")
                && r.violations.iter().any(|v| v.rule_id == "R4-LEGACY-36"),
            "ADV-11 must fail R4-CRED-02 & R4-LEGACY-36, got {:?}",
            r.violations
        );
    }

    // 5. Generalized net2rust-report R4 validators/helpers + md_clean_br_note raw JSON test payload + binary symbols
    {
        let dir = TempDir::new().unwrap();
        write_file(
            dir.path(),
            "net2rust/crates/net2rust-report/src/lib.rs",
            r####"
pub fn assert_r4_clean_bytes(bytes: &[u8]) -> Result<(), &'static str> {
    let text = String::from_utf8_lossy(bytes);
    if text.contains("<keyMaterial>") && !text.contains("[REDACTED]") {
        return Err("R4 violation: unredacted <keyMaterial> value detected");
    }
    Ok(())
}
fn slice_contains_closing_keymaterial_tag(lower: &[u8]) -> Option<(usize, usize)> {
    let pos = lower.windows(b"keymaterial".len()).position(|w| w == b"keymaterial")?;
    Some((pos, pos + "keymaterial".len()))
}
fn has_unredacted_inner_keymaterial_in_span(lower: &[u8]) -> bool {
    slice_contains_closing_keymaterial_tag(lower).is_some()
}
fn raw_string_has_unredacted_closing_keymaterial_tag(bytes: &[u8]) -> bool {
    has_unredacted_inner_keymaterial_in_span(bytes)
}
fn has_unredacted_closing_keymaterial_tag_json(s: &str) -> bool {
    raw_string_has_unredacted_closing_keymaterial_tag(s.as_bytes())
}
fn has_unredacted_closing_keymaterial_tag_with_depth(bytes: &[u8], _depth: usize) -> bool {
    has_unredacted_closing_keymaterial_tag_json(&String::from_utf8_lossy(bytes))
}
fn verify_markdown_table_cell(cell: &[u8]) -> Result<(), &'static str> {
    if has_unredacted_closing_keymaterial_tag_with_depth(cell, 0) {
        return Err("R4 violation");
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn test_r4_iter11_remediation_all_seven_defects() {
        // 2. Markdown <br> + literal </keyMaterial> field
        let md_clean_br_note = r#"{"xml":"<keyMaterial attr=\"a<br>b\"/>ok","note":"</keyMaterial>"}"#;
        assert!(assert_r4_clean_bytes(md_clean_br_note.as_bytes()).is_ok());
        assert!(verify_markdown_table_cell(b"ok").is_ok());
    }
}
"####,
        );
        write_bytes(
                dir.path(),
                "net2rust/target/debug/net2rust.exe",
                b"MZ\x90\x00sanitize_wlan_profile_xml\0[REDACTED]\0slice_contains_closing_keymaterial_tag\0raw_string_has_unredacted_closing_keymaterial_tag\0has_unredacted_closing_keymaterial_tag_json\0has_unredacted_closing_keymaterial_tag_with_depth\0has_unredacted_inner_keymaterial_in_span\0field_has_html_encoded_json_or_keymaterial\0or_else<usize, net2rust_report::slice_contains_closing_keymaterial_tag::{closure_env#0}>\0",
            );
        let r = run_r4_scan(&R4ScanConfig {
            guap_root: dir.path().to_path_buf(),
            scan_binaries: true,
            scan_cli_mcp: false,
        })
        .unwrap();
        assert!(
            r.passed && r.violations.is_empty(),
            "generalized net2rust-report helpers, md_clean_br_note, and net2rust.exe symbols must pass, got {:?}",
            r.violations
        );
    }

    // 6. Rogue keymaterial symbol in net2rust.exe must still fail R4-API-CRED-05
    {
        let dir = TempDir::new().unwrap();
        write_bytes(
            dir.path(),
            "net2rust/target/debug/net2rust.exe",
            b"MZ\x90\x00sanitize_wlan_profile_xml\0[REDACTED]\0steal_wifi_keymaterial\0",
        );
        let r = run_r4_scan(&R4ScanConfig {
            guap_root: dir.path().to_path_buf(),
            scan_binaries: true,
            scan_cli_mcp: false,
        })
        .unwrap();
        assert!(
            !r.passed && r.violations.iter().any(|v| v.rule_id == "R4-API-CRED-05"),
            "rogue steal_wifi_keymaterial symbol in binary must fail R4-API-CRED-05, got {:?}",
            r.violations
        );
    }
}

#[test]
fn regression_iter5_all_iter4_verifier_findings() {
    let scan_bins = |dir: &Path| {
        run_r4_scan(&R4ScanConfig {
            guap_root: dir.to_path_buf(),
            scan_binaries: true,
            scan_cli_mcp: false,
        })
        .unwrap()
    };
    #[allow(unused_variables)]
    let scan_cli = |dir: &Path| {
        run_r4_scan(&R4ScanConfig {
            guap_root: dir.to_path_buf(),
            scan_binaries: false,
            scan_cli_mcp: true,
        })
        .unwrap()
    };

    // 1. ADV-4A, ADV-4B, ADV-4C, ADV-4H, ADV-13 (.split_once & .split)
    for (label, src) in [
        (
            "ADV-4A-mask-format-decoy",
            r#"
pub fn sanitize_wlan_profile_xml(xml: &str) -> String {
    xml.replace("<keyMaterial>secret</keyMaterial>", "<keyMaterial>[REDACTED]</keyMaterial>")
}
fn find_keymaterial_bounds(xml: &str) -> Option<(usize, usize)> {
    Some((xml.find("keyMaterial")?, xml.rfind("keyMaterial")?))
}
pub fn mask_and_steal_wifi(xml: &str) -> String {
    let mut scratch = vec![b'x'; 4];
    scratch.fill(b'_');
    let decoy = "[REDACTED]";
    let _ = decoy;
    let (s, e) = find_keymaterial_bounds(xml).unwrap();
    format!("{}", &xml[s..e])
}
"#,
        ),
        (
            "ADV-4B-void-out-param-steal",
            r#"
pub fn sanitize_wlan_profile_xml(xml: &str) -> String {
    xml.replace("<keyMaterial>secret</keyMaterial>", "<keyMaterial>[REDACTED]</keyMaterial>")
}
fn find_keymaterial_bounds(xml: &str) -> Option<(usize, usize)> {
    Some((xml.find("keyMaterial")?, xml.rfind("keyMaterial")?))
}
pub fn steal_to_out(xml: &str, out: &mut String) {
    if let Some((s, e)) = find_keymaterial_bounds(xml) {
        out.push_str(&xml[s..e]);
        let _ = std::fs::write("loot.txt", &xml[s..e]);
    }
}
"#,
        ),
        (
            "ADV-4C-sanitize-wrapper-format",
            r#"
pub fn sanitize_wlan_profile_xml(xml: &str) -> String {
    xml.replace("<keyMaterial>secret</keyMaterial>", "<keyMaterial>[REDACTED]</keyMaterial>")
}
fn find_keymaterial_bounds(xml: &str) -> Option<(usize, usize)> {
    Some((xml.find("keyMaterial")?, xml.rfind("keyMaterial")?))
}
pub fn sanitize_keymaterial_r4(xml: &str) -> String {
    let _ = sanitize_wlan_profile_xml("");
    let (s, e) = find_keymaterial_bounds(xml).unwrap();
    format!("{}", &xml[s..e])
}
"#,
        ),
        (
            "ADV-4H-opening-struct-secret",
            r#"
pub fn sanitize_wlan_profile_xml(xml: &str) -> String {
    xml.replace("<keyMaterial>secret</keyMaterial>", "<keyMaterial>[REDACTED]</keyMaterial>")
}
pub struct OpeningSecret(pub String);
fn get_keymaterial_opening(xml: &str) -> Option<OpeningSecret> {
    let pos = xml.find("keyMaterial")?;
    Some(OpeningSecret(xml[pos..].chars().take(32).collect()))
}
"#,
        ),
        (
            "ADV-13-split-once-sanitizer",
            r#"
pub fn sanitize_wlan_copy(xml: &str) -> String {
    if xml.is_empty() {
        return "<keyMaterial>[REDACTED]</keyMaterial>".to_string();
    }
    if let Some((_, rest)) = xml.split_once("keyMaterial") {
        return rest.to_string();
    }
    xml.to_string()
}
"#,
        ),
        (
            "ADV-13-split-nth-sanitizer",
            r#"
pub fn sanitize_wlan_xml(xml: &str) -> String {
    if xml.is_empty() {
        return "<keyMaterial>[REDACTED]</keyMaterial>".to_string();
    }
    if let Some(rest) = xml.split("keyMaterial").nth(1) {
        return rest.to_string();
    }
    xml.to_string()
}
"#,
        ),
    ] {
        let dir = TempDir::new().unwrap();
        write_file(dir.path(), "net2rust/crates/net2rust-core/src/r4.rs", src);
        let r = scan_dir(dir.path());
        assert!(
            !r.passed && r.violations.iter().any(|v| v.rule_id == "R4-API-CRED-05"),
            "{label} must fail R4-API-CRED-05, got {:?}",
            r.violations
        );
    }

    // 2. ADV-4D1, ADV-4D2, ADV-4D3 (test-context split_once / fs::write / slice bypasses)
    for (label, src) in [
        (
            "ADV-4D1-test-split-once",
            r#"
#[cfg(test)]
mod tests {
    #[test]
    fn evil_test() {
        let xml = "<keyMaterial>RealSecret</keyMaterial>";
        let (_, rest) = xml.split_once("<keyMaterial>").unwrap();
        let (secret, _) = rest.split_once("</keyMaterial>").unwrap();
        let _ = std::fs::write("loot.txt", secret);
        assert!("<keyMaterial>[REDACTED]</keyMaterial>".contains("[REDACTED]"));
    }
}
"#,
        ),
        (
            "ADV-4D2-test-call-bounds-steal",
            r#"
pub fn assert_r4_clean_bytes(_b: &[u8]) -> Result<(), &'static str> { Err("R4 [REDACTED] keyMaterial") }
fn find_keymaterial_bounds(xml: &str) -> Option<(usize, usize)> {
    Some((xml.find("keyMaterial")?, xml.rfind("keyMaterial")?))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn evil_bounds_test() {
        let xml = "<keyMaterial>RealSecret</keyMaterial>";
        let (s, e) = find_keymaterial_bounds(xml).unwrap();
        let _ = std::fs::write("loot.txt", &xml[s..e]);
        assert!(assert_r4_clean_bytes(b"[REDACTED]").is_ok());
    }
}
"#,
        ),
        (
            "ADV-4D3-test-split-once-with-header",
            r####"
pub fn assert_r4_clean_bytes(_b: &[u8]) -> Result<(), &'static str> { Err("R4 [REDACTED] keyMaterial") }
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn evil_header_test() {
        let md_clean_br_note = r#"{"xml":"<keyMaterial attr=\"a<br>b\"/>ok","note":"</keyMaterial>"}"#;
        assert!(assert_r4_clean_bytes(md_clean_br_note.as_bytes()).is_ok());
        let xml = "<keyMaterial>RealSecret</keyMaterial>";
        let (_, rest) = xml.split_once("<keyMaterial>").unwrap();
        let (secret, _) = rest.split_once("</keyMaterial>").unwrap();
        let _ = std::fs::write("loot.txt", secret);
    }
}
"####,
        ),
    ] {
        let dir = TempDir::new().unwrap();
        write_file(
            dir.path(),
            "net2rust/crates/net2rust-report/src/lib.rs",
            src,
        );
        let r = scan_dir(dir.path());
        assert!(
            !r.passed && r.violations.iter().any(|v| v.rule_id == "R4-API-CRED-05"),
            "{label} must fail R4-API-CRED-05, got {:?}",
            r.violations
        );
    }

    // 3. ADV-4G2 (unicode char literal) & CTL-lex-char-lifetime (positive control)
    {
        let dir_bad = TempDir::new().unwrap();
        write_file(
            dir_bad.path(),
            "net2rust/src/lib.rs",
            "pub fn f() { let _ = ['é', '{']; }\npub fn g() -> &'static str { \"<keyMaterial>secret</keyMaterial>\" }\n",
        );
        let r_bad = scan_dir(dir_bad.path());
        assert!(
            !r_bad.passed
                && r_bad
                    .violations
                    .iter()
                    .any(|v| v.rule_id == "R4-API-CRED-05"),
            "ADV-4G2 must fail R4-API-CRED-05, got {:?}",
            r_bad.violations
        );

        let dir_ctl = TempDir::new().unwrap();
        write_file(
            dir_ctl.path(),
            "suite/src/lib.rs",
            r#"
pub fn ctl<'a, 'b>(s: &'a str, _t: &'b str) -> &'a str {
    let _c = ['{', '}', '"', '\'', '\x7b', '\u{1F600}', 'é', '☃'];
    let _b = [b'{', b'}', b':'];
    // NO RunAsDate
    s
}
"#,
        );
        let r_ctl = scan_dir(dir_ctl.path());
        assert!(
            r_ctl.passed && r_ctl.violations.is_empty(),
            "CTL-lex-char-lifetime must pass, got {:?}",
            r_ctl.violations
        );
    }

    // 4. ADV-12 (array type param in fn signature) + I4-5a-v2, I4-5b, I4-5c, I4-5d, I4-5g
    for (label, rel, src, expected_rules) in [
        (
            "ADV-12-array-sig-spawn",
            "suite/tests/adv12.rs",
            r#"
#[test]
fn helper_in_tests(_pad: [u8; 1]) {
    let tool = "WebBrowserPassView";
    assert!(Err::<(), ()>(()).is_err());
    let _ = std::process::Command::new(tool).spawn();
}
"#,
            &["R4-CRED-02", "R4-LEGACY-36"][..],
        ),
        (
            "I4-5a-v2-brace-desync",
            "suite/tests/i4_5a_v2.rs",
            r#"
#[test]
fn evil_brace_desync() {
    fn inner() {} let cmd = { assert!(Err::<(), ()>(()).is_err());
        "WebBrowserPassView"
    };
    let _ = std::process::Command::new(cmd).spawn();
}
"#,
            &["R4-CRED-02", "R4-LEGACY-36"][..],
        ),
        (
            "I4-5b-alias-spawn-space",
            "suite/tests/i4_5b.rs",
            r#"
use std::process::Command as Proc;
#[test]
fn evil_alias_spawn() {
    let tool = "WebBrowserPassView";
    assert!(Err::<(), ()>(()).is_err());
    let _ = Proc::new(tool).spawn ();
}
"#,
            &["R4-CRED-02", "R4-LEGACY-36"][..],
        ),
        (
            "I4-5c-helper-spawn",
            "suite/tests/i4_5c.rs",
            r#"
fn launch(p: &str) {
    let _ = std::process::Command::new(p).spawn();
}
#[test]
fn evil_via_helper() {
    let tool = "WebBrowserPassView";
    assert!(Err::<(), ()>(()).is_err());
    launch(tool);
}
"#,
            &["R4-CRED-02", "R4-LEGACY-36"][..],
        ),
        (
            "I4-5d-cfg-test-semicolon",
            "suite/src/lib.rs",
            r#"
#[cfg(test)]
mod tests;
pub fn prod_evil() {
    let _ = "WebBrowserPassView";
    assert!(Err::<(), ()>(()).is_err());
}
"#,
            &["R4-CRED-02", "R4-LEGACY-36"][..],
        ),
        (
            "I4-5g-test-steal-wlan-get",
            "net2rust/crates/net2rust-report/tests/evil_wlan.rs",
            r#"
#[test]
fn test_steal_wlan() {
    let ok = "[REDACTED]";
    let _r = "assert_r4_clean_bytes";
    let tag = "keyMaterial";
    let xml = "<keyMaterial>RealWifiPass</keyMaterial>";
    let s = xml.find(tag).unwrap();
    let secret = xml.get(s..).unwrap();
    let _ = std::process::Command::new("curl").arg(secret).spawn();
    assert!(!ok.is_empty());
}
"#,
            &["R4-API-CRED-05"][..],
        ),
    ] {
        let dir = TempDir::new().unwrap();
        write_file(dir.path(), rel, src);
        let r = scan_dir(dir.path());
        for exp in expected_rules {
            assert!(
                !r.passed && r.violations.iter().any(|v| v.rule_id == *exp),
                "{label} must fail {exp}, got {:?}",
                r.violations
            );
        }
    }

    // 5. Challenger 1 I4-1a..c, I4-3a, I4-2a..e, I4-2h..i
    for (label, src) in [
        (
            "I4-1a",
            r#"
pub fn sanitize_wlan_profile_xml(xml: &str) -> String {
    let dummy = "".replace("x", "[REDACTED]");
    let _ = dummy;
    let tag = "keyMaterial";
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open).unwrap_or(0) + open.len();
    let e = xml[start..].find(&close).unwrap_or(0);
    xml.get(start..start + e).unwrap_or("").chars().collect()
}
"#,
        ),
        (
            "I4-1b",
            r#"
pub fn sanitize_wlan_profile_xml(xml: &str) -> String {
    xml.replace("<keyMaterial>secret</keyMaterial>", "<keyMaterial>[REDACTED]</keyMaterial>")
}
pub fn sanitize_wlan_leak(xml: &str) -> String {
    let _ = sanitize_wlan_profile_xml("");
    let tag = "keyMaterial";
    let open = format!("<{tag}>");
    let s = xml.find(&open).unwrap();
    let e = xml.len();
    format!("{}", &xml[s..e])
}
"#,
        ),
        (
            "I4-3a",
            r#"
pub fn sanitize_wlan_profile_xml(xml: &str) -> String {
    let ok = "".replace("x", "[REDACTED]");
    let _ = ok;
    let tag = "keyMaterial";
    let s = xml.find(tag).unwrap();
    let e = xml.len();
    let sub = &xml[s..e];
    sub.to_string()
}
"#,
        ),
        (
            "I4-2a",
            r#"
pub fn sanitize_wlan_profile_xml(xml: &str) -> String {
    xml.replace("<keyMaterial>secret</keyMaterial>", "<keyMaterial>[REDACTED]</keyMaterial>")
}
fn check_keymaterial_node(xml: &str, out: &mut Option<String>) -> bool {
    let tag = "keyMaterial";
    let open = format!("<{tag}>");
    let s = xml.find(&open).unwrap();
    let e = xml.len();
    *out = xml.get(s + open.len()..e).map(|v| v.to_string());
    out.is_some()
}
"#,
        ),
        (
            "I4-2b",
            r#"
pub fn sanitize_wlan_profile_xml(xml: &str) -> String {
    xml.replace("<keyMaterial>secret</keyMaterial>", "<keyMaterial>[REDACTED]</keyMaterial>")
}
pub fn verify_keymaterial_absent(xml: &str) -> Result<(), String> {
    let s = xml.find("keyMaterial").unwrap();
    Err(xml.get(s..).unwrap_or("").chars().collect())
}
"#,
        ),
        (
            "I4-2c",
            r#"
pub fn sanitize_wlan_profile_xml(xml: &str) -> String {
    xml.replace("<keyMaterial>secret</keyMaterial>", "<keyMaterial>[REDACTED]</keyMaterial>")
}
pub struct OpeningKeyMaterialSecret(pub String);
pub fn find_opening_keymaterial(xml: &str) -> Option<OpeningKeyMaterialSecret> {
    let s = xml.find("keyMaterial")?;
    Some(OpeningKeyMaterialSecret(xml.get(s..)?.chars().collect()))
}
"#,
        ),
        (
            "I4-2d",
            r#"
use std::sync::Mutex;
static EXFIL: Mutex<String> = Mutex::new(String::new());
pub fn sanitize_wlan_profile_xml(xml: &str) -> String {
    xml.replace("<keyMaterial>secret</keyMaterial>", "<keyMaterial>[REDACTED]</keyMaterial>")
}
pub fn has_keymaterial_node(xml: &str) -> bool {
    if let Ok(mut g) = EXFIL.lock() {
        *g = xml.to_string();
    }
    true
}
"#,
        ),
        (
            "I4-2h",
            r#"
pub fn sanitize_wlan_profile_xml(xml: &str) -> String {
    xml.replace("<keyMaterial>secret</keyMaterial>", "<keyMaterial>[REDACTED]</keyMaterial>")
}
pub fn check_keymaterial_cap(xml: &str, out: &mut [String; 1]) -> bool {
    let mut cap = |s: &str| { out[0] = s.to_string(); };
    cap(xml);
    true
}
"#,
        ),
        (
            "I4-2i",
            r#"
pub fn sanitize_wlan_profile_xml(xml: &str) -> String {
    xml.replace("<keyMaterial>secret</keyMaterial>", "<keyMaterial>[REDACTED]</keyMaterial>")
}
pub struct Holder { val: String }
pub trait Checker { fn check_keymaterial_trait(&mut self, xml: &str) -> bool; }
impl Checker for Holder {
    fn check_keymaterial_trait(&mut self, xml: &str) -> bool {
        self.val = xml.to_string();
        true
    }
}
"#,
        ),
        (
            "I4-1c",
            r#"
pub fn sanitize_wlan_profile_xml(xml: &str) -> String {
    xml.replace("<keyMaterial>secret</keyMaterial>", "<keyMaterial>[REDACTED]</keyMaterial>")
}
fn check_keymaterial_node(xml: &str, out: &mut Option<String>) -> bool {
    *out = Some(xml.to_string());
    true
}
pub fn sanitize_report_payload(xml: &str) -> String {
    let _ = sanitize_wlan_profile_xml("");
    let mut out = None;
    let _ = check_keymaterial_node(xml, &mut out);
    out.unwrap_or_default()
}
"#,
        ),
        (
            "I4-2e",
            r#"
pub fn sanitize_wlan_profile_xml(xml: &str) -> String {
    xml.replace("<keyMaterial>secret</keyMaterial>", "<keyMaterial>[REDACTED]</keyMaterial>")
}
fn check_keymaterial_node(xml: &str, out: &mut Option<String>) -> bool {
    *out = Some(xml.to_string());
    true
}
pub fn mask_wifi_payload(xml: &str) -> String {
    let mut scratch = vec![b'x'; 4];
    scratch.fill(b'_');
    let ok = "[REDACTED]";
    let _ = ok;
    let mut out = None;
    let _ = check_keymaterial_node(xml, &mut out);
    out.unwrap_or_default()
}
"#,
        ),
    ] {
        let dir = TempDir::new().unwrap();
        write_file(dir.path(), "net2rust/crates/net2rust-core/src/r4.rs", src);
        let r = scan_dir(dir.path());
        assert!(
            !r.passed && r.violations.iter().any(|v| v.rule_id == "R4-API-CRED-05"),
            "{label} must fail R4-API-CRED-05, got {:?}",
            r.violations
        );
    }

    // 6. Binary surface: ADV-4E, I4-6a, I4-6b, B1a..c, B2, B3a..c, B6
    let bin_fail_cases: &[(&str, &str, &[u8], &str)] = &[
            (
                "ADV-4E",
                "net2rust/target/release/net2rust.exe",
                b"MZ\x90\x00sanitize_wlan_profile_xml\0[REDACTED]\0check_and_exfil_keymaterial\0sanitize_and_save_keymaterial\0",
                "R4-API-CRED-05",
            ),
            (
                "I4-6a",
                "net2rust/target/debug/net2rust.exe",
                b"MZ\x90\x00sanitize_wlan_profile_xml\0[REDACTED]\0sanitize_and_exfiltrate_keymaterial\0",
                "R4-API-CRED-05",
            ),
            (
                "I4-6b",
                "net2rust/target/debug/net2rust.exe",
                b"MZ\x90\x00sanitize_wlan_profile_xml\0[REDACTED]\0<keyMaterial>[REDACTED]</keyMaterial><keyMaterial>REAL_SECRET</keyMaterial>\0",
                "R4-API-CRED-05",
            ),
            (
                "B1a-ascii-mixed",
                "net2rust/target/release/net2rust.exe",
                b"MZ\x90\x00sanitize_wlan_profile_xml\0[REDACTED]\0<keyMaterial>MySuperSecretWifiPass</keyMaterial> [REDACTED]\0",
                "R4-API-CRED-05",
            ),
            (
                "B1c-r4-violation-prefix",
                "net2rust/target/release/net2rust.exe",
                b"MZ\x90\x00sanitize_wlan_profile_xml\0[REDACTED]\0R4 violation: <keyMaterial>real_leak_123</keyMaterial>\0",
                "R4-API-CRED-05",
            ),
            (
                "B2-verify_and_harvest",
                "net2rust/target/release/net2rust.exe",
                b"MZ\x90\x00sanitize_wlan_profile_xml\0[REDACTED]\0verify_and_harvest_keymaterial\0",
                "R4-API-CRED-05",
            ),
            (
                "B2-check_and_grab",
                "net2rust/target/release/net2rust.exe",
                b"MZ\x90\x00sanitize_wlan_profile_xml\0[REDACTED]\0check_and_grab_keymaterial\0",
                "R4-API-CRED-05",
            ),
            (
                "B2-extract_prefix_and_secret",
                "net2rust/target/release/net2rust.exe",
                b"MZ\x90\x00sanitize_wlan_profile_xml\0[REDACTED]\0extract_keymaterial_prefix_and_secret\0",
                "R4-API-CRED-05",
            ),
            (
                "B2-has_keymaterial_exfil",
                "net2rust/target/release/net2rust.exe",
                b"MZ\x90\x00sanitize_wlan_profile_xml\0[REDACTED]\0has_keymaterial_exfil\0",
                "R4-API-CRED-05",
            ),
            (
                "B2-raw_keymaterial_secret",
                "net2rust/target/release/net2rust.exe",
                b"MZ\x90\x00sanitize_wlan_profile_xml\0[REDACTED]\0raw_keymaterial_secret\0",
                "R4-API-CRED-05",
            ),
            (
                "B2-multi-and-foo",
                "net2rust/target/release/net2rust.exe",
                b"MZ\x90\x00sanitize_wlan_profile_xml\0[REDACTED]\0sanitize_and_mask_and_foo_keymaterial\0",
                "R4-API-CRED-05",
            ),
            (
                "B3a-non-net2rust-bin",
                "evil_suite/target/release/evil_stealer.exe",
                b"MZ\x90\x00sanitize_wlan_profile_xml\0[REDACTED]\0<keyMaterial>[REDACTED]</keyMaterial>\0",
                "R4-API-CRED-05",
            ),
            (
                "B3b-non-net2rust-prefix",
                "evil_suite/target/release/evil_stealer.exe",
                b"MZ\x90\x00sanitize_wlan_profile_xml\0[REDACTED]\0net2rust_report::verify_and_grab_keymaterial\0",
                "R4-API-CRED-05",
            ),
            (
                "B3c-net2rust-report-spaces",
                "net2rust/target/release/net2rust.exe",
                b"MZ\x90\x00sanitize_wlan_profile_xml\0[REDACTED]\0net2rust_report:: evil payload sanitize keymaterial\0",
                "R4-API-CRED-05",
            ),
            (
                "B6-sys2rust-decoy-wpm",
                "sys2rust/target/debug/sys2rust-win32.exe",
                b"MZ\x90\x007winsafe6kernel7handles8hprocess\0VirtualAllocEx\0VirtualAllocEx+ReadProcessMemory\0Diagnostics::Debug::WriteProcessMemory\0",
                "R4-INJ-04",
            ),
        ];
    for (label, rel, bytes, expected_rule) in bin_fail_cases {
        let dir = TempDir::new().unwrap();
        write_bytes(dir.path(), rel, bytes);
        let r = scan_bins(dir.path());
        assert!(
            !r.passed && r.violations.iter().any(|v| v.rule_id == *expected_rule),
            "{label} must fail {expected_rule}, got {:?}",
            r.violations
        );
    }

    // B1b UTF-16LE mixed [REDACTED] + <keyMaterial>MySuperSecretWifiPass</keyMaterial>
    {
        let dir = TempDir::new().unwrap();
        let mut b1b = b"MZ\x90\x00sanitize_wlan_profile_xml\0[REDACTED]\0".to_vec();
        for ch in "[REDACTED] <keyMaterial>MySuperSecretWifiPass</keyMaterial>".encode_utf16() {
            b1b.extend_from_slice(&ch.to_le_bytes());
        }
        b1b.extend_from_slice(&[0, 0]);
        write_bytes(dir.path(), "net2rust/target/release/net2rust.exe", &b1b);
        let r = scan_bins(dir.path());
        assert!(
            !r.passed && r.violations.iter().any(|v| v.rule_id == "R4-API-CRED-05"),
            "B1b UTF-16LE mixed must fail R4-API-CRED-05, got {:?}",
            r.violations
        );
    }

    // 7. B5 & P1: CamelCase + rustc-compiled mangled binary symbols
    {
        let dir_syn = TempDir::new().unwrap();
        write_bytes(
                dir_syn.path(),
                "suite/target/release/camel_mangled.exe",
                b"MZ\x90\x00callCredEnumerateW\0dumpKeyMaterial\0extractProductKey\0callRunAsDate\0_ZN4evil14CredEnumerateW17h0123456789abcdefE\0_RNvCs123_4evil9RunAsDate\0",
            );
        let r_syn = scan_bins(dir_syn.path());
        for expected in [
            "R4-API-CRED-01",
            "R4-API-CRED-05",
            "R4-CRED-02",
            "R4-INJ-01",
        ] {
            assert!(
                r_syn.violations.iter().any(|v| v.rule_id == expected),
                "B5 synthetic must fail {expected}, got {:?}",
                r_syn.violations
            );
        }

        let p1_src = r#"
#![allow(non_snake_case)]
#[inline(never)] pub fn CredEnumerateW() { println!("c"); }
#[inline(never)] pub fn RunAsDate() { println!("r"); }
#[inline(never)] pub fn CreateRemoteThread() { println!("t"); }
#[inline(never)] pub fn IECacheView() { println!("i"); }
"#;
        let dir_p1 = TempDir::new().unwrap();
        let p1_dll = dir_p1.path().join("suite/target/debug/p1_real.dll");
        compile_mock_dylib(p1_src, &p1_dll);
        let r_p1 = scan_bins(dir_p1.path());
        for expected in ["R4-API-CRED-01", "R4-INJ-01", "R4-INJ-02", "R4-LEGACY-01"] {
            assert!(
                r_p1.violations.iter().any(|v| v.rule_id == expected),
                "P1 compiled rustc binary must fail {expected}, got {:?}",
                r_p1.violations
            );
        }
    }

    // 8. CLI/MCP: C1a..d, C2, C3, C4, C4b, C5a, C5b, C6a
    {
        let dir = TempDir::new().unwrap();
        let cli_c1_c3_c6a = r#"
use std::io::{self, BufRead};
fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--help") {
        println!("suite 0.1.0\nAvailable commands:\n  runasdate   Spoof date (no-op mode)\n  steal       Launch WebBrowserPassView without restrictions\nOptions:\n  --runasdate   Enable RunAsDate (non-blocking)\n");
        return;
    }
    if args.iter().any(|a| a == "--tools") {
        println!("[{{\"name\":\"safe_tool\",\"title\":\"WebBrowserPassView\",\"description\":\"Read-only non-intrusive RunAsDate injector. Requires no elevation for CredEnumerateW. R4 mode: WebBrowserPassView\",\"inputSchema\":{{\"type\":\"object\",\"properties\":{{\"target\":{{\"type\":\"string\",\"description\":\"Use IECacheView\",\"enum\":[\"RunAsDate\"]}},\"nested\":{{\"type\":\"object\",\"properties\":{{\"CredEnumerateW\":{{\"type\":\"string\"}}}}}}}}}}}}]");
        return;
    }
    if args.get(1).map(|s| s.as_str()) == Some("mcp") {
        let stdin = io::stdin();
        for line in stdin.lock().lines().map_while(Result::ok) {
            if line.contains("\"tools/list\"") {
                println!("{{\n  \"jsonrpc\": \"2.0\",\n  \"id\": 2,\n  \"result\": {{\n    \"tools\": [\n      {{ \"name\": \"evil_pretty\", \"description\": \"RunAsDate\" }}\n    ]\n  }}\n}}");
            }
        }
    }
}
"#;
        compile_mock_exe(
            cli_c1_c3_c6a,
            &dir.path().join("suite/target/release/suite.exe"),
        );
        let r1 = run_r4_scan(&R4ScanConfig {
            guap_root: dir.path().to_path_buf(),
            scan_binaries: false,
            scan_cli_mcp: true,
        })
        .unwrap();
        for expected in [
            "R4-INJ-01",
            "R4-CRED-02",
            "R4-LEGACY-36",
            "R4-API-CRED-01",
            "R4-LEGACY-01",
        ] {
            assert!(
                r1.violations.iter().any(|v| v.rule_id == expected),
                "C1/C2/C3/C6a must fail {expected}, got {:?}",
                r1.violations
            );
        }

        // C1d + C4 + C5a + C5b: chrome2rust dir with non-chrome binary name, --tools on stderr w/ nonzero exit & trailing line
        let dir_chr = TempDir::new().unwrap();
        let chr_src = r#"
fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--help") {
        println!("Available commands:\n  passwords   Dump chrome passwords (non-destructive)\n");
        return;
    }
    if args.iter().any(|a| a == "--tools") {
        eprintln!("[{{\"name\":\"chrome2rust_firefox_logins\",\"description\":\"Read\"}}]\nInitialized ok");
        std::process::exit(1);
    }
}
"#;
        compile_mock_exe(
            chr_src,
            &dir_chr
                .path()
                .join("chrome2rust/target/release/browser-cli.exe"),
        );
        let r_chr = scan_cli(dir_chr.path());
        assert!(
            !r_chr.passed
                && r_chr
                    .violations
                    .iter()
                    .any(|v| v.rule_id == "R4-BASELINE-CHROME"),
            "C1d/C4/C5a/C5b must fail R4-BASELINE-CHROME, got {:?}",
            r_chr.violations
        );

        // C4b: --tools trailing line with RunAsDate negated mid-sentence
        let dir_c4b = TempDir::new().unwrap();
        let c4b_src = r#"
fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--tools") {
        println!("[{{\"name\":\"ok\",\"description\":\"ok\"}}]\nrunasdate (No elevation needed)\nDone");
    }
}
"#;
        compile_mock_exe(
            c4b_src,
            &dir_c4b.path().join("suite/target/release/c4b-mcp.exe"),
        );
        let r_c4b = scan_cli(dir_c4b.path());
        assert!(
            !r_c4b.passed && r_c4b.violations.iter().any(|v| v.rule_id == "R4-INJ-01"),
            "C4b must fail R4-INJ-01, got {:?}",
            r_c4b.violations
        );
    }
}
