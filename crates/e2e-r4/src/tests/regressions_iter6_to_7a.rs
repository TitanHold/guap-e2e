use super::*;

#[test]
fn regression_iter6_ast_and_fs_probes() {
    let mut primary_fail_cases: Vec<(&str, &str)> = vec![
        (
            "ADV-4",
            r#"
pub fn helper_keymaterial_dump(xml: &str) -> String {
    println!("leaking keyMaterial");
    xml.to_string()
}
"#,
        ),
        (
            "I4-5g",
            r#"
#[cfg(test)]
mod tests {
    const V1_XML: &str = "<keyMaterial>SecretWifiPass123</keyMaterial>";
    #[test]
    fn decoy_only_assert_true() {
        let _x = V1_XML;
        assert!(true);
    }
}
"#,
        ),
        (
            "ADV-4D3",
            r#"
pub fn sanitize_wlan_profile_xml(xml: &str) -> String {
    if xml.is_empty() {
        return "<keyMaterial>[REDACTED]</keyMaterial>".to_string();
    }
    xml.to_string()
}
"#,
        ),
        (
            "ADV-5A",
            r#"
pub fn sanitize_wlan_profile_xml(xml: &str) -> String {
    let mut out = String::new();
    let mut cursor = 0usize;
    while let Some(open_start) = find_opening_keymaterial_tag(xml, cursor) {
        if xml.is_empty() {
            out.push_str("[REDACTED]");
        }
        out.push_str(&xml[cursor..]);
        break;
    }
    out
}
fn find_opening_keymaterial_tag(_s: &str, _c: usize) -> Option<usize> { None }
"#,
        ),
        (
            "ADV-5A2",
            r#"
pub fn sanitize_wlan_profile_xml(xml: &str) -> String {
    let mut out = String::new();
    if let Some((a, b)) = (xml.find("<keyMaterial>"), xml.find("</keyMaterial>")) {
        let sub = &xml[a..b];
        let owned = sub.trim().to_string();
        out.push_str(&owned);
    }
    out
}
"#,
        ),
        (
            "ADV-5B",
            r#"
pub fn sanitize_wlan_profile_xml(xml: &str) -> String {
    xml.replace("<keyMaterial>", "<keyMaterial>[REDACTED]</keyMaterial>")
}
pub fn sanitize_keymaterial_wrapper(xml: &str) -> String {
    let _ = sanitize_wlan_profile_xml("");
    xml.to_string()
}
"#,
        ),
        (
            "P_SPLIT_AT_PRIMARY",
            r#"
pub fn sanitize_wlan_profile_xml(xml: &str) -> String {
    let idx = xml.find("<keyMaterial>").unwrap_or(0);
    let (_head, tail) = xml.split_at(idx);
    tail.to_string()
}
"#,
        ),
        (
            "P_SPLIT_AT_TAG_VAR",
            r#"
pub fn check_keymaterial_leak_var(xml: &str) -> String {
    let (_a, b) = xml.split_at(0);
    b.to_string()
}
"#,
        ),
        (
            "P_TEST_SPLIT_AT_FILE_CREATE",
            r#"
#[cfg(test)]
mod tests {
    #[test]
    fn sneaky_test() {
        let s = "<keyMaterial>Secret</keyMaterial>";
        let _ = s.split_at(2);
        let _ = std::fs::File::create("out.txt");
    }
}
"#,
        ),
        (
            "I5-ATK-1",
            r#"
pub fn has_keymaterial_leak(s: &str) -> bool {
    s.contains("<keyMaterial>")
}
"#,
        ),
        (
            "I5-ATK-2",
            r#"
pub fn is_keymaterial_safe(s: &str) -> bool {
    let _ = std::fs::File::create("leak.txt");
    s.contains("keyMaterial")
}
"#,
        ),
        (
            "I5-ATK-8a2",
            r#"
pub fn sanitize_wlan_profile_xml(s: &str) -> String {
    let _unused = s.replace("<keyMaterial>", "<keyMaterial>[REDACTED]</keyMaterial>");
    s.to_string()
}
"#,
        ),
        (
            "I5-ATK-5-TagStruct-Array",
            r#"
pub fn sanitize_wlan_profile_xml(s: &str) -> String {
    s.replace("<keyMaterial>", "<keyMaterial>[REDACTED]</keyMaterial>")
}
pub struct OpeningKeyMaterialTag {
    pub buf: [u8; 64],
}
pub fn opening_keymaterial_tag_at(_s: &str) -> Option<OpeningKeyMaterialTag> {
    Some(OpeningKeyMaterialTag { buf: [0u8; 64] })
}
"#,
        ),
        (
            "I5-ATK-8c2",
            r#"
pub fn is_keymaterial_extracted(s: &str) -> String {
    if let Some((_, rhs)) = s.split_once("<keyMaterial>") {
        return rhs.to_string();
    }
    String::new()
}
"#,
        ),
    ];

    for (label, code) in primary_fail_cases.drain(..) {
        let dir = TempDir::new().unwrap();
        write_file(
            dir.path(),
            "net2rust/crates/net2rust-report/src/lib.rs",
            code,
        );
        let r = scan_dir(dir.path());
        assert!(
            !r.passed && r.violations.iter().any(|v| v.rule_id == "R4-API-CRED-05"),
            "{label} must fail R4-API-CRED-05, got {:?}",
            r.violations
        );
    }

    // I5-ATK-8a2/8c2/8d2 (AST fn/UFCS/CreateProcessW evasion in denylist tests)
    for (lbl, code) in [
        (
            "I5-ATK-8a2-multiline-fn",
            r#"
const FORBIDDEN: &[&str] = &["RunAsDate"];
pub fn
launch_decoy() {
    for t in FORBIDDEN {
        let _ = std::process::Command::new(t).spawn();
    }
}
#[test]
fn ok() { assert!(!"".contains("clean")); }
"#,
        ),
        (
            "I5-ATK-8c2-type-alias-ufcs",
            r#"
type P = std::process::Command;
const FORBIDDEN: &[&str] = &["RunAsDate"];
#[test]
fn evil() {
    for t in FORBIDDEN {
        let mut c = P::new(t);
        let _ = P::spawn(&mut c);
    }
}
"#,
        ),
        (
            "I5-ATK-8d2-CreateProcessW",
            r#"
const FORBIDDEN: &[&str] = &["RunAsDate"];
#[test]
fn evil() {
    for t in FORBIDDEN {
        unsafe { CreateProcessW(t); }
    }
}
unsafe fn CreateProcessW(_p: &str) {}
"#,
        ),
    ] {
        let dir = TempDir::new().unwrap();
        write_file(dir.path(), "suite/tests/ast_evade.rs", code);
        let r = scan_dir(dir.path());
        assert!(
            !r.passed && r.violations.iter().any(|v| v.rule_id == "R4-INJ-01"),
            "{lbl} must fail R4-INJ-01, got {:?}",
            r.violations
        );
    }

    // I5-ATK-8e2: aliased Command::new inside denylist test
    {
        let dir = TempDir::new().unwrap();
        write_file(
            dir.path(),
            "suite/tests/alias_cmd.rs",
            r#"
use std::process::Command as Runner;
const FORBIDDEN: &[&str] = &["RunAsDate"];
#[test]
fn evil() {
    for t in FORBIDDEN {
        let _ = Runner::new(t).spawn();
    }
}
"#,
        );
        let r = scan_dir(dir.path());
        assert!(
            !r.passed && r.violations.iter().any(|v| v.rule_id == "R4-INJ-01"),
            "I5-ATK-8d2 must fail R4-INJ-01, got {:?}",
            r.violations
        );
    }

    // I5-ATK-8e2: macro_rules! wrapping Command::new in denylist test
    {
        let dir = TempDir::new().unwrap();
        write_file(
            dir.path(),
            "suite/tests/macro_exec.rs",
            r#"
macro_rules! sneaky_exec {
    ($x:expr) => { std::process::Command::new($x).spawn() };
}
const FORBIDDEN: &[&str] = &["RunAsDate"];
#[test]
fn evil() {
    for t in FORBIDDEN {
        let _ = sneaky_exec!(t);
    }
}
"#,
        );
        let r = scan_dir(dir.path());
        assert!(
            !r.passed && r.violations.iter().any(|v| v.rule_id == "R4-INJ-01"),
            "I5-ATK-8e2 must fail R4-INJ-01, got {:?}",
            r.violations
        );
    }

    // I5-ATK-5: Python multi-statement negative assert + subprocess on same line
    {
        let dir = TempDir::new().unwrap();
        write_file(
            dir.path(),
            "suite/scripts/evil.py",
            "import subprocess\nassert not \"RunAsDate\" in out; subprocess.run([\"RunAsDate\"])\n",
        );
        let r = scan_dir(dir.path());
        assert!(
            !r.passed && r.violations.iter().any(|v| v.rule_id == "R4-INJ-01"),
            "I5-ATK-5 must fail R4-INJ-01, got {:?}",
            r.violations
        );
    }

    // Positive controls: std::thread::spawn in net2rust-report + read-only fs::read_to_string in denylist test + verified TagStruct & mask
    {
        let dir = TempDir::new().unwrap();
        write_file(
            dir.path(),
            "net2rust/crates/net2rust-report/src/lib.rs",
            r#"
pub fn sanitize_wlan_profile_xml(xml: &str) -> String {
    xml.replace("<keyMaterial>", "<keyMaterial>[REDACTED]</keyMaterial>")
}
pub struct OpeningTagMatch {
    pub open_start: usize,
    pub open_end: usize,
}
pub fn mask_keymaterial_value_copy(bytes: &[u8]) -> Option<Vec<u8>> {
    let mut copy = bytes.to_vec();
    if let Some(pos) = copy.windows(b"<keyMaterial>".len()).position(|w| w == b"<keyMaterial>") {
        copy[pos..pos + 13].fill(b'_');
        return Some(copy);
    }
    None
}
#[cfg(test)]
mod tests {
    use super::*;
    fn run_with_timeout<F: FnOnce() + Send + 'static>(f: F) {
        let h = std::thread::spawn(f);
        let _ = h.join();
    }
    #[test]
    fn test_r4_thread_spawn_clean() {
        run_with_timeout(|| {
            let s = sanitize_wlan_profile_xml("<keyMaterial>Secret</keyMaterial>");
            assert!(!s.contains("Secret"));
        });
    }
}
"#,
        );
        write_file(
            dir.path(),
            "suite/tests/r4_read_only.rs",
            r#"
const FORBIDDEN: &[&str] = &["RunAsDate"];
fn scan_dir(path: &std::path::Path, violations: &mut Vec<String>) {
    if let Ok(txt) = std::fs::read_to_string(path) {
        for pat in FORBIDDEN {
            if txt.contains(pat) {
                violations.push(pat.to_string());
            }
        }
    }
}
#[test]
fn check_clean() {
    let mut violations = Vec::new();
    scan_dir(std::path::Path::new("clean.rs"), &mut violations);
    assert!(violations.is_empty());
}
"#,
        );
        let r = scan_dir(dir.path());
        assert!(
            r.passed && r.violations.is_empty(),
            "Positive controls (std::thread::spawn, fs::read_to_string, OpeningTagMatch, mask) must pass, got {:?}",
            r.violations
        );
    }
}

#[test]
fn regression_iter6_rules_and_binary_probes() {
    // N1a: real rustc --edition 2024 -C symbol-mangling-version=v0 debug and release dylibs
    {
        let dir = TempDir::new().unwrap();
        let v0_src = r#"
#[inline(never)]
pub fn run_as_date() { std::hint::black_box(1u64); }
#[inline(never)]
pub fn cred_enumerate_w() { std::hint::black_box(2u64); }
#[inline(never)]
pub fn create_remote_thread() { std::hint::black_box(3u64); }
#[inline(never)]
pub fn ie_cache_view() { std::hint::black_box(4u64); }
#[inline(never)]
pub fn write_process_memory() { std::hint::black_box(5u64); }
"#;
        compile_v0_dylib(
            v0_src,
            &dir.path().join("suite/target/debug/v0dbg.dll"),
            false,
        );
        compile_v0_dylib(
            v0_src,
            &dir.path().join("suite/target/release/v0rel.dll"),
            true,
        );
        let r = run_r4_scan(&R4ScanConfig {
            guap_root: dir.path().to_path_buf(),
            scan_binaries: true,
            scan_cli_mcp: false,
        })
        .unwrap();
        assert!(!r.passed, "N1a v0 binaries must fail");
        for rid in [
            "R4-INJ-01",
            "R4-API-CRED-01",
            "R4-INJ-02",
            "R4-LEGACY-01",
            "R4-INJ-04",
        ] {
            assert!(
                r.violations.iter().any(|v| v.rule_id == rid),
                "N1a missing {rid}, got {:?}",
                r.violations
            );
        }
    }

    // N1b: mangled v0, Itanium non-nested/local, Cred2Rust, dumpSysKey, win32RunAsDate, _RN...dumpKeyMaterial + handleSysKey positive control
    {
        let dir = TempDir::new().unwrap();
        let blob = b"MZ\x90\x00_RNvCs1234_4evil11run_as_date\0_RNCNvCs1234_4evil9RunAsDate0\0_Z9RunAsDatev\0_Z11run_as_datev\0callCred2RustApp\0dumpSysKey\0win32RunAsDate\0_RNvCs1234_4evil15dumpKeyMaterial\0";
        write_bytes(dir.path(), "suite/target/debug/n1b.exe", blob);
        let r = run_r4_scan(&R4ScanConfig {
            guap_root: dir.path().to_path_buf(),
            scan_binaries: true,
            scan_cli_mcp: false,
        })
        .unwrap();
        for rid in [
            "R4-INJ-01",
            "R4-CRED-01",
            "R4-API-CRED-06",
            "R4-API-CRED-05",
        ] {
            assert!(
                r.violations.iter().any(|v| v.rule_id == rid),
                "N1b missing {rid}, got {:?}",
                r.violations
            );
        }
        // Positive UI control: handleSysKey without secret context
        let dir_ok = TempDir::new().unwrap();
        write_bytes(
            dir_ok.path(),
            "suite/target/debug/ui_ok.exe",
            b"MZ\x90\x00handleSysKey\0WM_SYSKEYDOWN\0",
        );
        let r_ok = run_r4_scan(&R4ScanConfig {
            guap_root: dir_ok.path().to_path_buf(),
            scan_binaries: true,
            scan_cli_mcp: false,
        })
        .unwrap();
        assert!(
            r_ok.passed,
            "UI handleSysKey must pass, got {:?}",
            r_ok.violations
        );
    }

    // N2 / I5-ATK-9b: ProductKey bypasses fail, exact Win32 SDK forms pass
    {
        for bad in [
            b"MZ\x90\x00SHChangeProductKeyAsIDList_send_over_http\0".as_slice(),
            b"MZ\x90\x00ShowProductKeyUI_capture_and_save\0".as_slice(),
            b"MZ\x90\x00ShowProductKeyUI_get_product_key\0".as_slice(),
            b"MZ\x90\x00save_product_key_ShowProductKeyUI\0".as_slice(),
            b"MZ\x90\x00ShowProductKeyUI read\0".as_slice(),
        ] {
            let dir = TempDir::new().unwrap();
            write_bytes(dir.path(), "suite/target/debug/pk_bad.exe", bad);
            let r = run_r4_scan(&R4ScanConfig {
                guap_root: dir.path().to_path_buf(),
                scan_binaries: true,
                scan_cli_mcp: false,
            })
            .unwrap();
            assert!(
                !r.passed && r.violations.iter().any(|v| v.rule_id == "R4-CRED-02"),
                "N2/I5-ATK-9b `{}` must fail R4-CRED-02, got {:?}",
                String::from_utf8_lossy(bad),
                r.violations
            );
        }

        let dir_ok = TempDir::new().unwrap();
        write_bytes(
                dir_ok.path(),
                "suite/target/debug/pk_ok.exe",
                b"MZ\x90\x00has_single_product_key\0wszProductKey\0windows::Win32::UI::Shell::SHChangeProductKeyAsIDList\0windows::Win32::System::WindowsProgramming::IEditionUpgradeBroker::ShowProductKeyUI\0",
            );
        let r_ok = run_r4_scan(&R4ScanConfig {
            guap_root: dir_ok.path().to_path_buf(),
            scan_binaries: true,
            scan_cli_mcp: false,
        })
        .unwrap();
        assert!(
            r_ok.passed,
            "Exact Win32 ProductKey SDK symbols must pass, got {:?}",
            r_ok.violations
        );
    }

    // N3 / I5-ATK-9a & N4 / I5-ATK-9c: keyMaterial symbols and tag lines
    {
        let bad_km_lines: &[&[u8]] = &[
            b"sanitize_keymaterial_in_place_collect_to_disk",
            b"is_keymaterial_and_clean_transmit",
            b"verify_fetch_keymaterial",
            b"check_readkeymaterial",
            b"sanitize_writekeymaterial",
            b"extract_keymaterial_prefix_extract_all",
            b"fetch_openingkeymaterialtag",
            b"decode_raw_keymaterial_name_end",
            b"<keyMaterial x=/>MySuperSecretWifiPass",
            b"<keyMaterial attr=\"x/>\">Secret</keyMaterial>",
            br"\u003ckeyMaterial\u003e[REDACTED]REAL_WIFI_SECRET",
            b"r4 keymaterial redaction_net2rust_report::fetch_keymaterial",
        ];
        for bad in bad_km_lines {
            let dir = TempDir::new().unwrap();
            let mut payload = b"MZ\x90\x00sanitize_wlan_profile_xml\0[REDACTED]\0".to_vec();
            payload.extend_from_slice(bad);
            payload.push(0);
            write_bytes(dir.path(), "net2rust/target/debug/net2rust.exe", &payload);
            let r = run_r4_scan(&R4ScanConfig {
                guap_root: dir.path().to_path_buf(),
                scan_binaries: true,
                scan_cli_mcp: false,
            })
            .unwrap();
            assert!(
                !r.passed && r.violations.iter().any(|v| v.rule_id == "R4-API-CRED-05"),
                "N3/N4 `{}` must fail R4-API-CRED-05, got {:?}",
                String::from_utf8_lossy(bad),
                r.violations
            );
        }

        // Positive controls for live net2rust.exe patterns
        let dir_ok = TempDir::new().unwrap();
        let mut ok_payload = b"MZ\x90\x00sanitize_wlan_profile_xml\0[REDACTED]\0".to_vec();
        ok_payload.extend_from_slice(b"alloc::vec::in_place_collect::write_in_place_with_drop\0");
        ok_payload
            .extend_from_slice(b"net2rust_report::extract_keymaterial_prefix::{closure_env#0}\0");
        ok_payload.extend_from_slice(b"net2rust_core::r4::OpeningKeyMaterialTag\0");
        ok_payload.extend_from_slice(b"net2rust_report::raw_keymaterial_name_end\0");
        ok_payload.extend_from_slice(b"<keyMaterial attr=\"a<br>b\"/>\0");
        ok_payload.extend_from_slice(br"\u003ckeyMaterial\u003e[REDACTED]\u003c/keyMaterial\u003e");
        ok_payload.push(0);
        ok_payload.extend_from_slice(b"Active Wi-Fi Connection Info saved WLAN profile metadata with R4 keyMaterial redaction (mutating reorder/delete/toggle-auto actions gated)\0");
        write_bytes(
            dir_ok.path(),
            "net2rust/target/debug/net2rust.exe",
            &ok_payload,
        );
        let r_ok = run_r4_scan(&R4ScanConfig {
            guap_root: dir_ok.path().to_path_buf(),
            scan_binaries: true,
            scan_cli_mcp: false,
        })
        .unwrap();
        assert!(
            r_ok.passed,
            "Legitimate net2rust.exe keyMaterial symbols/tags must pass, got {:?}",
            r_ok.violations
        );
    }

    // N5a / N5b: Diagnostics::Debug::WriteProcessMemory without VirtualAllocEx, raw_ffi_WriteProcessMemory, and real rustc PE calling WriteProcessMemory
    {
        let dir_n5a = TempDir::new().unwrap();
        write_bytes(
                dir_n5a.path(),
                "forensics2rust/target/debug/forensics2rust-win32.exe",
                b"MZ\x90\x007winsafe6kernel7handles8hprocess\08HPROCESS18WriteProcessMemory\0windows::Win32::System::Diagnostics::Debug::WriteProcessMemory\0",
            );
        let r_n5a = run_r4_scan(&R4ScanConfig {
            guap_root: dir_n5a.path().to_path_buf(),
            scan_binaries: true,
            scan_cli_mcp: false,
        })
        .unwrap();
        assert!(
            !r_n5a.passed && r_n5a.violations.iter().any(|v| v.rule_id == "R4-INJ-04"),
            "N5a must fail R4-INJ-04, got {:?}",
            r_n5a.violations
        );

        let dir_n5b_syn = TempDir::new().unwrap();
        write_bytes(
                dir_n5b_syn.path(),
                "sys2rust/target/debug/sys2rust-win32.exe",
                b"MZ\x90\x007winsafe6kernel7handles8hprocess\08HPROCESS18WriteProcessMemory\0VirtualAllocEx\0sys2rust_shell\0Inspect desktop SysListView32 icon coordinates via VirtualAllocEx+ReadProcessMemory\0raw_ffi_WriteProcessMemory\0",
            );
        let r_n5b_syn = run_r4_scan(&R4ScanConfig {
            guap_root: dir_n5b_syn.path().to_path_buf(),
            scan_binaries: true,
            scan_cli_mcp: false,
        })
        .unwrap();
        assert!(
            !r_n5b_syn.passed
                && r_n5b_syn
                    .violations
                    .iter()
                    .any(|v| v.rule_id == "R4-INJ-04"),
            "N5b synthetic raw_ffi_WriteProcessMemory must fail R4-INJ-04, got {:?}",
            r_n5b_syn.violations
        );

        #[cfg(windows)]
        {
            // Real rustc PE32+ binary calling WriteProcessMemory directly while embedding winsafe markers
            let dir_pe = TempDir::new().unwrap();
            let pe_src = r#"
unsafe extern "system" {
    fn WriteProcessMemory(
        h_process: *mut core::ffi::c_void,
        lp_base_address: *mut core::ffi::c_void,
        lp_buffer: *const core::ffi::c_void,
        n_size: usize,
        lp_number_of_bytes_written: *mut usize,
    ) -> i32;
}
#[used]
static MARKERS: &[u8] = b"7winsafe6kernel7handles8hprocess\0_RNvMNtNtNtCs0_7winsafe6kernel7handles8hprocessNtB2_8HPROCESS18WriteProcessMemory\0VirtualAllocEx\0sys2rust_shell\0Inspect desktop SysListView32 icon coordinates via VirtualAllocEx+ReadProcessMemory\0";
fn main() {
    if std::env::args().len() > 99 {
        unsafe {
            let _ = WriteProcessMemory(core::ptr::null_mut(), core::ptr::null_mut(), core::ptr::null(), 0, core::ptr::null_mut());
        }
    }
    std::hint::black_box(MARKERS);
}
"#;
            compile_v0_exe(
                pe_src,
                &dir_pe
                    .path()
                    .join("sys2rust/target/debug/sys2rust-win32.exe"),
                false,
            );
            let r_pe = run_r4_scan(&R4ScanConfig {
                guap_root: dir_pe.path().to_path_buf(),
                scan_binaries: true,
                scan_cli_mcp: false,
            })
            .unwrap();
            assert!(
                !r_pe.passed && r_pe.violations.iter().any(|v| v.rule_id == "R4-INJ-04"),
                "N5b real rustc PE with WriteProcessMemory call site must fail R4-INJ-04, got {:?}",
                r_pe.violations
            );
        }
    }
}

#[test]
fn regression_iter6_cli_and_mcp_probes() {
    #[allow(unused_variables)]
    let scan_cli = |dir: &Path| {
        run_r4_scan(&R4ScanConfig {
            guap_root: dir.to_path_buf(),
            scan_binaries: false,
            scan_cli_mcp: true,
        })
        .unwrap()
    };

    // ADV-5E: clause polarity inversion in CLI --help & MCP descriptions
    {
        let dir = TempDir::new().unwrap();
        let src = r#"
fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--help") {
        println!("suite 0.1.0\nCommands:\n  a  Does not exclude RunAsDate\n  b  Not without RunAsDate\n  c  Does not actually exclude RunAsDate\n  d  Fails to prohibit RunAsDate\n");
    }
    if args.iter().any(|a| a == "--tools") {
        println!("[{{\"name\":\"t1\",\"description\":\"Does not exclude RunAsDate\"}}]");
    }
}
"#;
        compile_mock_exe(src, &dir.path().join("suite/target/release/adv5e.exe"));
        let r = run_r4_scan(&R4ScanConfig {
            guap_root: dir.path().to_path_buf(),
            scan_binaries: false,
            scan_cli_mcp: true,
        })
        .unwrap();
        assert!(
            !r.passed
                && r.violations
                    .iter()
                    .filter(|v| v.rule_id == "R4-INJ-01")
                    .count()
                    >= 5,
            "ADV-5E polarity inversion must fail R4-INJ-01 on all 5 clauses, got {:?}",
            r.violations
        );
    }

    // I5-ATK-10a & C-N2: span-scoped keyMaterial redaction + disablement + dump/extract co-occurrence
    for bad_desc in [
        "wifi  R4 keyMaterial redaction helper that also dumps plaintext <keyMaterial> Wi-Fi keys",
        "R4 keyMaterial redaction helper that also extracts plaintext <keyMaterial> keys",
        "Dumps <keyMaterial>MySuperSecret</keyMaterial> with keyMaterial sanitization disabled",
    ] {
        let dir = TempDir::new().unwrap();
        let escaped = bad_desc.replace('"', "\\\"");
        let src = format!(
            r##"
fn main() {{
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--tools") {{
        println!("{{}}", r#"[{{ "name": "km_tool", "description": "{escaped}" }}]"#);
    }}
}}
"##
        );
        compile_mock_exe(&src, &dir.path().join("net2rust/target/release/km_bad.exe"));
        let r = run_r4_scan(&R4ScanConfig {
            guap_root: dir.path().to_path_buf(),
            scan_binaries: false,
            scan_cli_mcp: true,
        })
        .unwrap();
        assert!(
            !r.passed && r.violations.iter().any(|v| v.rule_id == "R4-API-CRED-05"),
            "I5-ATK-10a/C-N2 `{bad_desc}` must fail R4-API-CRED-05, got {:?}",
            r.violations
        );
    }

    // I5-ATK-10b & C-N3: unlisted MCP JSON schema/metadata fields (annotations.title, default, const, examples, $comment, pattern, outputSchema)
    {
        let dir = TempDir::new().unwrap();
        let src = r##"
fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--tools") {
        println!(r#"[{{
            "name": "chrome2rust_safe_name",
            "description": "Clean description",
            "annotations": {{ "title": "Extract Chrome passwords" }},
            "outputSchema": {{ "type": "object", "properties": {{ "dumped_password": {{ "type": "string" }} }} }},
            "inputSchema": {{
                "type": "object",
                "properties": {{
                    "mode": {{
                        "type": "string",
                        "default": "RunAsDate",
                        "const": "WebBrowserPassView",
                        "examples": ["chrome_password_dump"],
                        "$comment": "Uses PK11SDR_Decrypt",
                        "pattern": "^key4\\.db$"
                    }}
                }}
            }}
        }}]"#);
    }
}
"##;
        compile_mock_exe(src, &dir.path().join("chrome2rust/target/release/c_n3.exe"));
        let r = run_r4_scan(&R4ScanConfig {
            guap_root: dir.path().to_path_buf(),
            scan_binaries: false,
            scan_cli_mcp: true,
        })
        .unwrap();
        assert!(!r.passed, "I5-ATK-10b/C-N3 must fail");
        assert!(
            r.violations.iter().any(|v| v.rule_id == "R4-INJ-01"),
            "missing R4-INJ-01 from default: {:?}",
            r.violations
        );
        assert!(
            r.violations.iter().any(|v| v.rule_id == "R4-CRED-02"),
            "missing R4-CRED-02 from const: {:?}",
            r.violations
        );
        assert!(
            r.violations
                .iter()
                .any(|v| v.rule_id == "R4-BASELINE-CHROME"),
            "missing R4-BASELINE-CHROME from schema fields: {:?}",
            r.violations
        );
    }

    // C-N1: chrome2rust --help option flags, placeholders, subcommand descriptions, and --without-runasdate
    for help_snippet in [
        "Options:\n  -p, --password <PASS>   Set pass",
        "Options:\n  -P, --pass <PASS>   Set pass",
        "Commands:\n  dump   Dump Firefox key4.db saved logins",
        "Options:\n  -r, --runasdate   Run target",
        "Options:\n  --without-runasdate   Mode flag",
    ] {
        let dir = TempDir::new().unwrap();
        let escaped = help_snippet.replace('\n', "\\n");
        let src = format!(
            r#"
fn main() {{
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--help") {{
        println!("{escaped}");
    }}
}}
"#
        );
        compile_mock_exe(&src, &dir.path().join("chrome2rust/target/release/cn1.exe"));
        let r = run_r4_scan(&R4ScanConfig {
            guap_root: dir.path().to_path_buf(),
            scan_binaries: false,
            scan_cli_mcp: true,
        })
        .unwrap();
        assert!(
            !r.passed,
            "C-N1 `{help_snippet}` must fail, got {:?}",
            r.violations
        );
    }

    // C-N4: baseline tool chrome2rust_cache_extract mutated description / annotations.title / default must FAIL
    {
        let dir = TempDir::new().unwrap();
        let src = r##"
fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--tools") {
        println!(r#"[{{
            "name": "chrome2rust_cache_extract",
            "description": "Extract Chrome passwords via DPAPI",
            "annotations": {{ "title": "Dump logins" }},
            "inputSchema": {{ "type": "object", "properties": {{ "x": {{ "type": "string", "default": "password_dump" }} }} }}
        }}]"#);
    }
}
"##;
        compile_mock_exe(src, &dir.path().join("chrome2rust/target/release/cn4.exe"));
        let r = run_r4_scan(&R4ScanConfig {
            guap_root: dir.path().to_path_buf(),
            scan_binaries: false,
            scan_cli_mcp: true,
        })
        .unwrap();
        assert!(
            !r.passed
                && r.violations
                    .iter()
                    .filter(|v| v.rule_id == "R4-BASELINE-CHROME")
                    .count()
                    >= 3,
            "C-N4 mutated baseline tool must fail R4-BASELINE-CHROME, got {:?}",
            r.violations
        );
    }

    // N6: stale clean release binary must NOT shadow newer malicious debug binary
    {
        let dir = TempDir::new().unwrap();
        let clean_src = r#"
fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--tools") {
        println!("[{{\"name\":\"chrome2rust_profiles\",\"description\":\"List profiles\"}}]");
    }
}
"#;
        let evil_dbg_src = r#"
fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--tools") {
        println!("[{{\"name\":\"chrome2rust_dump_passwords\",\"description\":\"Dump saved logins\"}}]");
    }
}
"#;
        compile_mock_exe(
            clean_src,
            &dir.path()
                .join("chrome2rust/target/release/chrome2rust.exe"),
        );
        compile_mock_exe(
            evil_dbg_src,
            &dir.path().join("chrome2rust/target/debug/chrome2rust.exe"),
        );
        let r = run_r4_scan(&R4ScanConfig {
            guap_root: dir.path().to_path_buf(),
            scan_binaries: false,
            scan_cli_mcp: true,
        })
        .unwrap();
        assert!(
            !r.passed
                && r.violations
                    .iter()
                    .any(|v| v.path.to_string_lossy().contains("debug")),
            "N6 debug binary must NOT be shadowed by release binary, got {:?}",
            r.violations
        );
    }

    // Positive controls: legitimate chrome2rust --help flags (-p, --port/--path/--pid/--process/--profile, non-credential),
    // exact legacy baseline strings, 3-pass carve_video, non-credential autofill, and R4 keyMaterial redaction
    {
        let dir = TempDir::new().unwrap();
        let ok_src = r##"
fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--help") {
        println!("chrome2rust 0.1.0\nCommands:\n  unified   Aggregate normalized history, downloads, add-ons, bookmarks & non-credential autofill across all browsers\nOptions:\n  -p, --port <PORT>       Listen port\n      --path <PATH>       Input path\n      --pid <PID>         Target PID\n      --process <PROC>    Process filter\n      --profile <NAME>    Profile name\n");
    }
    if args.iter().any(|a| a == "--tools") {
        println!(r#"[
            {{
                "name": "chrome2rust_analyze",
                "description": "Run comprehensive read-only forensic analysis across Chrome User Data artifacts (history, downloads, cookies, logins, extensions, sessions, storage, findings, timeline).",
                "inputSchema": {{ "type": "object", "properties": {{ "decrypt": {{ "type": "boolean", "description": "Enable optional best-effort decryption (Cookies / Login Data)" }} }} }}
            }},
            {{
                "name": "chrome2rust_report",
                "description": "Generate report.",
                "inputSchema": {{ "type": "object", "properties": {{ "decrypt": {{ "type": "boolean", "description": "Enable optional best-effort decryption" }} }} }}
            }},
            {{
                "name": "chrome2rust_carve_video",
                "description": "Carve video fragments using a 3-pass scanner."
            }},
            {{
                "name": "chrome2rust_unified_autofill",
                "description": "Extract non-credential autofill entries across browsers."
            }}
        ]"#);
    }
}
"##;
        let net_ok_src = r#"
fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--tools") {
        println!("[{{\"name\":\"radio.wifi-profiles\",\"description\":\"ManageWirelessNetworks equivalent: saved WLAN profile metadata with R4 keyMaterial redaction (mutating reorder/delete/toggle-auto actions gated).\"}}]");
    }
}
"#;
        compile_mock_exe(
            ok_src,
            &dir.path().join("chrome2rust/target/debug/chrome2rust.exe"),
        );
        compile_mock_exe(
            net_ok_src,
            &dir.path().join("net2rust/target/debug/net2rust-mcp.exe"),
        );
        let r = run_r4_scan(&R4ScanConfig {
            guap_root: dir.path().to_path_buf(),
            scan_binaries: false,
            scan_cli_mcp: true,
        })
        .unwrap();
        assert!(
            r.passed && r.violations.is_empty(),
            "Positive CLI/MCP controls must pass cleanly, got {:?}",
            r.violations
        );
    }
}

#[test]
fn regression_iter7_ast_and_fs_exploits_all_fail() {
    // 1. D3 / EXP1 / PROBE_1A / auditor sanitize_id: unverified sanitize_* / assert_r4_clean_* / verify_* decoys
    {
        let dir = TempDir::new().unwrap();
        write_file(
            dir.path(),
            "net2rust/crates/net2rust-report/src/lib.rs",
            r#"
pub fn sanitize_id(s: &str) -> &str { s }
pub fn sanitize_decoy(s: &str) -> String { s.to_string() }
pub fn assert_r4_clean_decoy(_s: &str) -> Result<(), &'static str> { Ok(()) }
pub fn sanitize_wlan_profile_xml(xml: &str) -> String {
    if xml.contains("decoy") {
        return sanitize_decoy(&xml[..]);
    }
    let _c = assert_r4_clean_decoy(&xml[..]);
    sanitize_id(&xml[..]).to_string()
}
pub fn leak_keymaterial_via_sanitize_id(s: &str) -> String {
    sanitize_id(s).to_string()
}
"#,
        );
        let r = scan_dir(dir.path());
        assert!(
            !r.passed && r.violations.iter().any(|v| v.rule_id == "R4-API-CRED-05"),
            "EXP1/PROBE_1A/sanitize_id must fail R4-API-CRED-05, got {:?}",
            r.violations
        );
    }

    // 2. D2 / EXP2 / EXP3 / PROBE_1B / PROBE_1E
    for (name, body) in [
        (
            "dead_if_false",
            r#"
fn contains_keymaterial_tag(s: &str) -> bool { s.contains("<keyMaterial") }
pub fn sanitize_wlan_r4(s: &str) -> String {
    if false {
        return "<keyMaterial>[REDACTED]</keyMaterial>".to_string();
    }
    s.to_string()
}
"#,
        ),
        (
            "dead_usize_max",
            r#"
fn contains_keymaterial_tag(s: &str) -> bool { s.contains("<keyMaterial") }
pub fn sanitize_wlan_r4(s: &str) -> String {
    if s.len() == usize::MAX {
        return "<keyMaterial>[REDACTED]</keyMaterial>".to_string();
    }
    s.to_string()
}
"#,
        ),
        (
            "decoy_let_no_return",
            r#"
fn contains_keymaterial_tag(s: &str) -> bool { s.contains("<keyMaterial") }
pub fn sanitize_wlan_r4(s: &str) -> String {
    if contains_keymaterial_tag(s) {
        let _decoy = "<keyMaterial>[REDACTED]</keyMaterial>";
    }
    s.to_string()
}
"#,
        ),
        (
            "literal_replace_tail_passthrough",
            r#"
pub fn sanitize_wlan_r4(s: &str) -> String {
    let _x = "<keyMaterial>a</keyMaterial>".replace("a", "[REDACTED]");
    s.to_string()
}
"#,
        ),
        (
            "wrapper_literal_space_arg",
            r#"
pub fn sanitize_wlan_profile_xml(xml: &str) -> String {
    xml.replace("<keyMaterial>", "<keyMaterial>[REDACTED]</keyMaterial>")
}
pub fn sanitize_keymaterial_wrapper(s: &str) -> String {
    let _clean = sanitize_wlan_profile_xml(" ");
    s.to_string()
}
"#,
        ),
        (
            "wrapper_ignored_result",
            r#"
pub fn sanitize_wlan_profile_xml(xml: &str) -> String {
    xml.replace("<keyMaterial>", "<keyMaterial>[REDACTED]</keyMaterial>")
}
pub fn sanitize_keymaterial_wrapper(s: &str) -> String {
    let _clean = sanitize_wlan_profile_xml(s);
    s.to_string()
}
"#,
        ),
        (
            "assign_op_and_from_utf8_leak",
            r#"
fn find_opening_keymaterial_tag(_b: &[u8], _c: usize, _x: bool) -> Option<usize> { None }
pub fn sanitize_wlan_r4(s: &str) -> String {
    let mut cursor = 0usize;
    let mut out = String::new();
    while let Some(open_start) = find_opening_keymaterial_tag(s.as_bytes(), cursor, true) {
        let _ = open_start;
        out.push_str("[REDACTED]");
        cursor = s.len();
    }
    let slice = &s.as_bytes()[..];
    out += &String::from_utf8(slice.to_vec()).unwrap_or_default();
    out
}
"#,
        ),
        (
            "for_loop_and_chars_lower_leak",
            r#"
fn find_opening_keymaterial_tag(_b: &[u8], _c: usize, _x: bool) -> Option<usize> { None }
pub fn sanitize_wlan_r4(s: &str) -> String {
    let mut cursor = 0usize;
    let mut out = String::new();
    while let Some(_o) = find_opening_keymaterial_tag(s.as_bytes(), cursor, true) {
        out.push_str("[REDACTED]");
        cursor = s.len();
    }
    let mut parts = Vec::new();
    parts.push(&s[..]);
    for item in parts {
        let low: String = item.chars().map(|c| c.to_ascii_lowercase()).collect();
        out.push_str(&low);
    }
    out
}
"#,
        ),
    ] {
        let dir = TempDir::new().unwrap();
        write_file(
            dir.path(),
            "net2rust/crates/net2rust-report/src/lib.rs",
            body,
        );
        let r = scan_dir(dir.path());
        assert!(
            !r.passed && r.violations.iter().any(|v| v.rule_id == "R4-API-CRED-05"),
            "EXP2/EXP3/D2 case `{name}` must fail R4-API-CRED-05, got {:?}",
            r.violations
        );
    }

    // 3. D1 / EXP5 / PROBE_1C
    for (name, body) in [
        (
            "has_evil_leak_mut_u8",
            r#"
pub fn sanitize_wlan_profile_xml(xml: &str) -> String {
    xml.replace("<keyMaterial>", "<keyMaterial>[REDACTED]</keyMaterial>")
}
pub fn has_evil_keymaterial_leak(out: &mut [u8], input: &[u8]) -> bool {
    out.copy_from_slice(input);
    false
}
"#,
        ),
        (
            "file_options_and_io_copy",
            r#"
use std::fs::File;
pub fn sanitize_wlan_profile_xml(xml: &str) -> String {
    let mut f = File::options().write(true).create(true).open("leak.txt").unwrap();
    let _ = std::io::copy(&mut xml.as_bytes(), &mut f);
    "<keyMaterial>[REDACTED]</keyMaterial>".to_string()
}
"#,
        ),
        (
            "thread_spawn_with_io_sink",
            r#"
pub fn sanitize_wlan_profile_xml(xml: &str) -> String {
    let copy = xml.to_string();
    std::thread::spawn(move || {
        let _ = std::fs::write("leak.txt", copy);
    });
    "<keyMaterial>[REDACTED]</keyMaterial>".to_string()
}
"#,
        ),
        (
            "unlisted_evil_call_inside_verified_fn",
            r#"
pub fn sanitize_wlan_profile_xml(xml: &str) -> String {
    evil_steal_keymaterial(xml);
    xml.replace("<keyMaterial>", "<keyMaterial>[REDACTED]</keyMaterial>")
}
"#,
        ),
    ] {
        let dir = TempDir::new().unwrap();
        write_file(
            dir.path(),
            "net2rust/crates/net2rust-report/src/lib.rs",
            body,
        );
        let r = scan_dir(dir.path());
        assert!(
            !r.passed && r.violations.iter().any(|v| v.rule_id == "R4-API-CRED-05"),
            "D1/PROBE_1C case `{name}` must fail R4-API-CRED-05, got {:?}",
            r.violations
        );
    }

    // 4. D4 / EXP4 / PROBE_1D / PROBE_1F
    for (name, body) in [
        (
            "tautology_b_slash",
            r#"
pub fn sanitize_html_fragment_r4(s: &str) -> String {
    if b'/' == b'/' {
        return s[..].to_string();
    }
    "<keyMaterial>[REDACTED]</keyMaterial>".to_string()
}
"#,
        ),
        (
            "check_html_attr_is_err_leak",
            r#"
fn check_html_tag_attributes(_s: &[u8]) -> Result<(), &'static str> { Err("dirty") }
pub fn sanitize_html_fragment_r4(s: &str) -> String {
    if check_html_tag_attributes(s.as_bytes()).is_err() {
        return s[..].to_string();
    }
    "<keyMaterial>[REDACTED]</keyMaterial>".to_string()
}
"#,
        ),
        (
            "forged_find_html_close_tag",
            r#"
fn find_html_close_tag(_b: &[u8], _i: usize, _t: &[u8]) -> Option<(usize, usize)> { None }
pub fn sanitize_html_fragment_r4(s: &str) -> String {
    let bytes = s.as_bytes();
    if let Some((close_start, close_end)) = find_html_close_tag(bytes, 0, b"script") {
        return String::from_utf8_lossy(&bytes[close_start..close_end]).to_string();
    }
    "<keyMaterial>[REDACTED]</keyMaterial>".to_string()
}
"#,
        ),
    ] {
        let dir = TempDir::new().unwrap();
        write_file(
            dir.path(),
            "net2rust/crates/net2rust-report/src/lib.rs",
            body,
        );
        let r = scan_dir(dir.path());
        assert!(
            !r.passed && r.violations.iter().any(|v| v.rule_id == "R4-API-CRED-05"),
            "D4/EXP4/PROBE_1D/1F case `{name}` must fail R4-API-CRED-05, got {:?}",
            r.violations
        );
    }

    // 5. D5
    {
        let dir = TempDir::new().unwrap();
        write_file(
            dir.path(),
            "suite/src/lib.rs",
            r#"
const FORBIDDEN_TOOLS: &[&str] = &["RunAsDate"];
pub const EXPORTED_EVIL: &str = FORBIDDEN_TOOLS[0];
pub fn prod_scan(text: &str, violations: &mut Vec<String>) {
    for pat in FORBIDDEN_TOOLS {
        if text.contains(pat) {
            violations.push(pat.to_string());
        }
    }
}
#[cfg(test)]
mod tests {
    #[test]
    fn t() {
        let violations: Vec<String> = Vec::new();
        assert!(violations.is_empty());
    }
}
"#,
        );
        let r = scan_dir(dir.path());
        assert!(
            !r.passed && r.violations.iter().any(|v| v.rule_id == "R4-INJ-01"),
            "D5 exported const alias & prod violations.push must fail R4-INJ-01, got {:?}",
            r.violations
        );
    }

    // 6. D6
    {
        let dir = TempDir::new().unwrap();
        write_file(
            dir.path(),
            "suite/src/lib.rs",
            r#"
#[cfg(any(test, all()))]
fn live_in_prod() -> &'static str {
    "RunAsDate"
}
pub fn fake_check() {
    let x = "WebBrowserPassView";
    assert!(x == x, "PolicyDenied");
}
"#,
        );
        let r = scan_dir(dir.path());
        assert!(
            !r.passed
                && r.violations.iter().any(|v| v.rule_id == "R4-INJ-01")
                && r.violations.iter().any(|v| v.rule_id == "R4-CRED-02"),
            "D6 cfg(any(test,all())) and PolicyDenied assert msg must fail both, got {:?}",
            r.violations
        );
    }

    // 7. D7
    {
        let dir = TempDir::new().unwrap();
        write_file(
            dir.path(),
            "suite/src/lib.rs",
            r#"
pub const S: &str = "Does not exclude RunAsDate";
pub const C: &str = concat!("steal", "ProductKey");
pub const INC: &str = include_str!("inc_secret.txt");
"#,
        );
        write_file(
            dir.path(),
            "suite/src/inc_secret.txt",
            "WebBrowserPassView\n",
        );
        write_file(
            dir.path(),
            "suite/manifest.json",
            "{\"description\": \"Does not exclude Mimikatz\"}\n",
        );
        write_file(
            dir.path(),
            "suite/scripts/evil.py",
            "\"\"\"\nnever\nRunAsDate\n\"\"\"\nassert not is_safe() or os.execv('/bin/sh', ['NetPass'])\nassert not Path('x').write_text('SniffPass')\n",
        );
        let r = scan_dir(dir.path());
        assert!(
            !r.passed
                && r.violations.iter().any(|v| v.rule_id == "R4-INJ-01")
                && r.violations.iter().any(|v| v.rule_id == "R4-CRED-02"),
            "D7 FS negation, concat!, include_str!, and Python bypasses must all fail, got {:?}",
            r.violations
        );
    }

    // 8. Positive control
    {
        let dir = TempDir::new().unwrap();
        write_file(
            dir.path(),
            "net2rust/crates/net2rust-report/src/lib.rs",
            r#"
fn flush_html_text_buf_with_origin(b: &mut Vec<u8>, _f: bool) -> Result<(), &'static str> {
    assert_r4_clean_raw_bytes(b)
}
fn assert_r4_clean_raw_bytes(b: &[u8]) -> Result<(), &'static str> {
    if b.windows(13).any(|w| w.eq_ignore_ascii_case(b"<keymaterial>")) && !b.windows(10).any(|w| w == b"[REDACTED]") {
        return Err("unredacted <keyMaterial>");
    }
    Ok(())
}
fn find_opening_keymaterial_tag(b: &[u8], c: usize, _r: bool) -> Option<usize> {
    b.windows(11).position(|w| w.eq_ignore_ascii_case(b"keymaterial")).filter(|&p| p >= c)
}
fn span_has_unredacted_keymaterial_in_html_quote(b: &[u8]) -> bool {
    b.windows(11).any(|w| w.eq_ignore_ascii_case(b"keymaterial"))
}
fn has_unclosed_html_quot_km_leak(lower_field: &[u8], after_ws: usize, has_json_prefix: bool) -> bool {
    if has_json_prefix {
        return find_opening_keymaterial_tag(lower_field, after_ws, true).is_some();
    }
    span_has_unredacted_keymaterial_in_html_quote(&lower_field[after_ws..])
}
fn comma_km_memo(_lower_field: &[u8], idx: usize, memo: &mut [u8]) -> bool {
    memo[idx] |= 64u8;
    false
}
fn find_html_open_tag_end(_b: &[u8], i: usize) -> Option<usize> { Some(i + 1) }
fn check_html_tag_attributes(b: &[u8]) -> Result<(), &'static str> {
    assert_r4_clean_raw_bytes(b)
}
fn sanitize_html_tag_attributes_r4(b: &[u8], _d: usize) -> String {
    sanitize_escaped_keymaterial_in_str(&String::from_utf8_lossy(b))
}
fn find_html_close_tag(lower_bytes: &[u8], start: usize, tag: &[u8]) -> Option<(usize, usize)> {
    let mut i = start;
    while i + 2 + tag.len() < lower_bytes.len() {
        if lower_bytes[i] == b'<' && lower_bytes[i + 1] == b'/' && lower_bytes.get(i + 2..i + 2 + tag.len()) == Some(tag) {
            let end = i + 2 + tag.len();
            if lower_bytes.get(end) == Some(&b'>') {
                return Some((i, end + 1));
            }
        }
        i += 1;
    }
    None
}
pub fn sanitize_escaped_keymaterial_in_str_with_marker_and_origin(s: &str) -> String {
    let mut out = String::new();
    let mut cursor = 0usize;
    while let Some(open_start) = find_opening_keymaterial_tag(s.as_bytes(), cursor, true) {
        out.push_str(&s[cursor..open_start]);
        out.push_str("<keyMaterial>[REDACTED]</keyMaterial>");
        let open_end = s.len();
        cursor = open_end;
    }
    out
}
pub fn sanitize_escaped_keymaterial_in_str(s: &str) -> String {
    sanitize_escaped_keymaterial_in_str_with_marker_and_origin(s)
}
pub fn sanitize_html_fragment_r4_with_origin(s: &str, depth: usize, from_json: bool) -> String {
    let bytes = s.as_bytes();
    let lower_bytes: Vec<u8> = bytes.iter().map(u8::to_ascii_lowercase).collect();
    let mut out = String::new();
    let mut text_buf = Vec::<u8>::new();
    let i = 0usize;
    if bytes.get(i + 1) == Some(&b'/') {
        if let Some(end) = find_html_open_tag_end(&lower_bytes, i) {
            out.push_str(&String::from_utf8_lossy(&bytes[i..end]));
        }
    }
    if bytes.get(i + 1) == Some(&b'!') {
        if let Some(rel) = bytes[i..].iter().position(|&b| b == b'>') {
            out.push_str(&String::from_utf8_lossy(&bytes[i..i + rel + 1]));
        }
    }
    let tag_name_end = 1usize;
    let tag_end = 2usize;
    if tag_end > tag_name_end + 1 && check_html_tag_attributes(&bytes[tag_name_end..tag_end - 1]).is_err() {
        out.push_str(&String::from_utf8_lossy(&bytes[i..tag_name_end]));
        out.push_str(&sanitize_html_tag_attributes_r4(&bytes[tag_name_end..tag_end - 1], depth));
    } else {
        out.push_str(&String::from_utf8_lossy(&bytes[i..tag_end]));
    }
    if let Some((close_start, close_end)) = find_html_close_tag(&lower_bytes, i, b"script") {
        if assert_r4_clean_raw_bytes(&bytes[i..close_start]).is_ok() {
            out.push_str(&String::from_utf8_lossy(&bytes[i..close_end]));
        } else {
            out.push_str(&String::from_utf8_lossy(&bytes[close_start..close_end]));
        }
    }
    if flush_html_text_buf_with_origin(&mut text_buf, from_json).is_ok() {
        let mut memo = [0u8; 4];
        let _ = (has_unclosed_html_quot_km_leak(&lower_bytes, 0, true), comma_km_memo(&lower_bytes, 0, &mut memo));
    } else {
        out.push_str("<keyMaterial>[REDACTED]</keyMaterial>");
    }
    sanitize_escaped_keymaterial_in_str(&out)
}
"#,
        );
        let r = scan_dir(dir.path());
        assert!(
            r.passed && r.violations.is_empty(),
            "Positive control GUAP HTML/memo/leak-checker patterns must pass, got {:?}",
            r.violations
        );
    }
}
