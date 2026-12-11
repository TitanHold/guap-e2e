use super::*;
use std::fs;
use std::path::Path;
use std::process::Command;
use tempfile::TempDir;

pub(super) fn write_file(base: &Path, rel: &str, content: &str) {
    let p = base.join(rel);
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(p, content).unwrap();
}

pub(super) fn write_bytes(base: &Path, rel: &str, bytes: &[u8]) {
    let p = base.join(rel);
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(p, bytes).unwrap();
}

pub(super) fn scan_dir(dir: &Path) -> R4Report {
    run_r4_scan(&R4ScanConfig {
        guap_root: dir.to_path_buf(),
        scan_binaries: false,
        scan_cli_mcp: false,
    })
    .unwrap()
}

pub(super) fn compile_mock_exe(src: &str, out_exe: &Path) {
    if let Some(parent) = out_exe.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    let src_path = out_exe.with_extension("rs");
    fs::write(&src_path, src).unwrap();
    let status = Command::new("rustc")
        .arg("--edition")
        .arg("2024")
        .arg(&src_path)
        .arg("-o")
        .arg(out_exe)
        .status()
        .expect("invoke rustc for mock CLI/MCP binary");
    assert!(status.success(), "mock rustc compilation failed");
}

pub(super) fn compile_mock_dylib(src: &str, out_dll: &Path) {
    if let Some(parent) = out_dll.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    let src_path = out_dll.with_extension("rs");
    fs::write(&src_path, src).unwrap();
    let status = Command::new("rustc")
        .arg("--edition")
        .arg("2024")
        .arg("--crate-type")
        .arg("dylib")
        .arg(&src_path)
        .arg("-o")
        .arg(out_dll)
        .status()
        .expect("invoke rustc for mock dylib");
    assert!(status.success(), "mock rustc dylib compilation failed");
}

#[cfg(windows)]
pub(super) fn compile_v0_exe(src: &str, out_exe: &Path, release: bool) {
    if let Some(parent) = out_exe.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    let src_path = out_exe.with_extension("rs");
    fs::write(&src_path, src).unwrap();
    let mut cmd = Command::new("rustc");
    cmd.arg("--edition")
        .arg("2024")
        .arg("-C")
        .arg("symbol-mangling-version=v0");
    if release {
        cmd.arg("-O");
    }
    let status = cmd
        .arg(&src_path)
        .arg("-o")
        .arg(out_exe)
        .status()
        .expect("invoke rustc for v0 binary");
    assert!(status.success(), "rustc v0 compilation failed");
}

pub(super) fn compile_v0_dylib(src: &str, out_dll: &Path, release: bool) {
    if let Some(parent) = out_dll.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    let src_path = out_dll.with_extension("rs");
    fs::write(&src_path, src).unwrap();
    let mut cmd = Command::new("rustc");
    cmd.arg("--edition")
        .arg("2024")
        .arg("--crate-type")
        .arg("dylib")
        .arg("-C")
        .arg("symbol-mangling-version=v0");
    if release {
        cmd.arg("-O");
    }
    let status = cmd
        .arg(&src_path)
        .arg("-o")
        .arg(out_dll)
        .status()
        .expect("invoke rustc for v0 dylib");
    assert!(status.success(), "rustc v0 dylib compilation failed");
}

mod core_and_early;
mod regressions_iter3_to_5;
mod regressions_iter6_to_7a;
mod regressions_iter7b_to_8;
