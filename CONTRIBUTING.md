# Contributing to `guap-e2e`

Thank you for contributing to `guap-e2e`, the cross-workspace verification harness, synthetic fixture generator, and 56-rule R4 compliance scanner for the GUAP ecosystem.

## Development Workflow

1. Fork and clone `guap-e2e` alongside `../guap-kit` (matching the pinned SHA in `.guap-kit-rev`).
2. Create a feature branch (`git checkout -b feature/my-change`).
3. Run formatting, linting, offline harness tests, and dependency/license audits before opening a Pull Request:
   ```powershell
   cargo fmt --check
   cargo clippy --workspace --all-targets --offline -- -D warnings
   cargo test --offline -p e2e-fixtures -p e2e-runner
   cargo test --offline -p e2e-tiers --test tiers_catalog --test tiers_mock_e2e --test schema_and_rollback --test shell_state --test usb_forensics
   cargo test --offline -p e2e-r4 -- --skip live_guap_workspace_compliance_scan
   cargo deny --locked check advisories bans licenses sources
   ```

## Guidelines

- Keep all 79 synthetic fixtures deterministic, structurally valid, and free of real credentials or host paths.
- Keep `#![forbid(unsafe_code)]` across workspace crates and maintain zero R4 compliance violations (`cargo run --bin guap-e2e -- --r4-check --guap-root crates/e2e-runner`).
- Do not skip, weaken, or silently exclude existing compliance or schema checks.
