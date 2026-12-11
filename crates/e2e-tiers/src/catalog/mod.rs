use std::collections::BTreeSet;
use std::sync::LazyLock;

use anyhow::ensure;

use crate::model::{
    CatalogCheckDef, CheckKind, CliExportStyle, CliInputStyle, CliLiveStyle, FeatureGroupDef,
    FixtureKind, ItemSpec, McpArgsKind, MutatingActionSpec, MutatingArgsKind, TargetWorkspace,
    Tier,
};

macro_rules! item {
    ($name:expr, $group_id:expr, $workspace:expr, $cli_tokens:expr, $mcp_tool:expr, $fixture_kind:expr, $fixture_rel:expr, $corrupt_rel:expr, $mutating:expr, $cli_input:expr, $mcp_args:expr, $nonempty:expr) => {
        ItemSpec {
            name: $name,
            group_id: $group_id,
            workspace: $workspace,
            cli_tokens: $cli_tokens,
            mcp_tool: $mcp_tool,
            fixture_kind: $fixture_kind,
            fixture_rel: $fixture_rel,
            corrupt_rel: $corrupt_rel,
            mutating_capable: $mutating,
            cli_input: $cli_input,
            mcp_args: $mcp_args,
            expects_nonempty_rows: $nonempty,
        }
    };
}

pub fn is_legacy_no_annotations_tool(ws: TargetWorkspace, tool_name: &str) -> bool {
    match ws {
        TargetWorkspace::Chrome2Rust => matches!(
            tool_name,
            "chrome2rust_profiles"
                | "chrome2rust_sniff"
                | "chrome2rust_cache_list"
                | "chrome2rust_cache_inspect"
                | "chrome2rust_cache_extract"
                | "chrome2rust_analyze"
                | "chrome2rust_report"
                | "chrome2rust_custody"
        ),
        TargetWorkspace::Android2Rust => matches!(
            tool_name,
            "android2rust_environment"
                | "android2rust_presets"
                | "android2rust_build_command"
                | "android2rust_parse_command"
                | "android2rust_decode_status"
                | "android2rust_profiles"
                | "android2rust_inspect_artifact"
                | "android2rust_dry_run"
                | "android2rust_run"
                | "android2rust_report"
        ),
        _ => false,
    }
}

mod items_part1;
mod items_part2;
mod items_part3;

use self::items_part1::*;
use self::items_part2::*;
use self::items_part3::*;

pub static FEATURE_GROUPS: &[FeatureGroupDef] = &[
    FeatureGroupDef {
        id: "FG-01",
        name: "guap-table",
        workspace: TargetWorkspace::GuapKit,
        domain_crate: "guap-table",
        cli_group: "guap-table",
        fixture_kind: FixtureKind::SysFs,
        items: FG01_ITEMS,
        mutating_tool_hint: None,
        cli_export: CliExportStyle::Standard,
        cli_live: CliLiveStyle::LiveFlag,
        mutating_action: None,
    },
    FeatureGroupDef {
        id: "FG-02",
        name: "guap-export",
        workspace: TargetWorkspace::GuapKit,
        domain_crate: "guap-export",
        cli_group: "guap-export",
        fixture_kind: FixtureKind::SysFs,
        items: FG02_ITEMS,
        mutating_tool_hint: None,
        cli_export: CliExportStyle::Standard,
        cli_live: CliLiveStyle::LiveFlag,
        mutating_action: None,
    },
    FeatureGroupDef {
        id: "FG-03",
        name: "guap-gui-win32",
        workspace: TargetWorkspace::GuapKit,
        domain_crate: "guap-gui-win32",
        cli_group: "guap-gui-win32",
        fixture_kind: FixtureKind::SysFs,
        items: FG03_ITEMS,
        mutating_tool_hint: None,
        cli_export: CliExportStyle::Standard,
        cli_live: CliLiveStyle::LiveFlag,
        mutating_action: None,
    },
    FeatureGroupDef {
        id: "FG-04",
        name: "guap-gui-iced",
        workspace: TargetWorkspace::GuapKit,
        domain_crate: "guap-gui-iced",
        cli_group: "guap-gui-iced",
        fixture_kind: FixtureKind::SysFs,
        items: FG04_ITEMS,
        mutating_tool_hint: None,
        cli_export: CliExportStyle::Standard,
        cli_live: CliLiveStyle::LiveFlag,
        mutating_action: None,
    },
    FeatureGroupDef {
        id: "FG-05",
        name: "guap-mcp",
        workspace: TargetWorkspace::GuapKit,
        domain_crate: "guap-mcp",
        cli_group: "guap-mcp",
        fixture_kind: FixtureKind::SysFs,
        items: FG05_ITEMS,
        mutating_tool_hint: Some("guap_mcp"),
        cli_export: CliExportStyle::Standard,
        cli_live: CliLiveStyle::LiveFlag,
        mutating_action: None,
    },
    FeatureGroupDef {
        id: "FG-06",
        name: "forensics2rust -evtx",
        workspace: TargetWorkspace::Forensics2Rust,
        domain_crate: "forensics2rust-evtx",
        cli_group: "evtx",
        fixture_kind: FixtureKind::Evtx,
        items: FG06_ITEMS,
        mutating_tool_hint: None,
        cli_export: CliExportStyle::Forensics,
        cli_live: CliLiveStyle::OmitOffline,
        mutating_action: None,
    },
    FeatureGroupDef {
        id: "FG-07",
        name: "forensics2rust -hive",
        workspace: TargetWorkspace::Forensics2Rust,
        domain_crate: "forensics2rust-hive",
        cli_group: "hive",
        fixture_kind: FixtureKind::Hive,
        items: FG07_ITEMS,
        mutating_tool_hint: None,
        cli_export: CliExportStyle::Forensics,
        cli_live: CliLiveStyle::OmitOffline,
        mutating_action: None,
    },
    FeatureGroupDef {
        id: "FG-08",
        name: "forensics2rust -srum",
        workspace: TargetWorkspace::Forensics2Rust,
        domain_crate: "forensics2rust-srum",
        cli_group: "srum",
        fixture_kind: FixtureKind::Srum,
        items: FG08_ITEMS,
        mutating_tool_hint: None,
        cli_export: CliExportStyle::Forensics,
        cli_live: CliLiveStyle::OmitOffline,
        mutating_action: None,
    },
    FeatureGroupDef {
        id: "FG-09",
        name: "forensics2rust -artifacts",
        workspace: TargetWorkspace::Forensics2Rust,
        domain_crate: "forensics2rust-artifacts",
        cli_group: "artifacts",
        fixture_kind: FixtureKind::Artifacts,
        items: FG09_ITEMS,
        mutating_tool_hint: None,
        cli_export: CliExportStyle::Forensics,
        cli_live: CliLiveStyle::OmitOffline,
        mutating_action: None,
    },
    FeatureGroupDef {
        id: "FG-10",
        name: "forensics2rust -crash",
        workspace: TargetWorkspace::Forensics2Rust,
        domain_crate: "forensics2rust-crash",
        cli_group: "crash",
        fixture_kind: FixtureKind::Crash,
        items: FG10_ITEMS,
        mutating_tool_hint: None,
        cli_export: CliExportStyle::Forensics,
        cli_live: CliLiveStyle::OmitOffline,
        mutating_action: None,
    },
    FeatureGroupDef {
        id: "FG-11",
        name: "forensics2rust -posture",
        workspace: TargetWorkspace::Forensics2Rust,
        domain_crate: "forensics2rust-posture",
        cli_group: "posture",
        fixture_kind: FixtureKind::Crash,
        items: FG11_ITEMS,
        mutating_tool_hint: None,
        cli_export: CliExportStyle::Forensics,
        cli_live: CliLiveStyle::OmitOffline,
        mutating_action: None,
    },
    FeatureGroupDef {
        id: "FG-12",
        name: "chrome2rust extensions",
        workspace: TargetWorkspace::Chrome2Rust,
        domain_crate: "chrome2rust-forensics",
        cli_group: "fx",
        fixture_kind: FixtureKind::Browser,
        items: FG12_ITEMS,
        mutating_tool_hint: None,
        cli_export: CliExportStyle::Chrome,
        cli_live: CliLiveStyle::PositionalNoPath,
        mutating_action: None,
    },
    FeatureGroupDef {
        id: "FG-13",
        name: "mail2rust extensions",
        workspace: TargetWorkspace::Mail2Rust,
        domain_crate: "mail2rust-outlook",
        cli_group: "outlook",
        fixture_kind: FixtureKind::Mail,
        items: FG13_ITEMS,
        mutating_tool_hint: Some("mail2rust_nk2_edit"),
        cli_export: CliExportStyle::Mail,
        cli_live: CliLiveStyle::MailLive,
        mutating_action: Some(MutatingActionSpec {
            tool_id: "mail2rust_nk2_edit",
            args_kind: MutatingArgsKind::MailNk2Edit,
            cli_supports_allow_mutating: true,
        }),
    },
    FeatureGroupDef {
        id: "FG-14",
        name: "android2rust extension",
        workspace: TargetWorkspace::Android2Rust,
        domain_crate: "android2rust-wpd",
        cli_group: "mtp",
        fixture_kind: FixtureKind::Wpd,
        items: FG14_ITEMS,
        mutating_tool_hint: Some("android2rust_wpd_delete"),
        cli_export: CliExportStyle::Android,
        cli_live: CliLiveStyle::LiveFlag,
        mutating_action: Some(MutatingActionSpec {
            tool_id: "android2rust_wpd_delete",
            args_kind: MutatingArgsKind::AndroidWpdDelete,
            cli_supports_allow_mutating: false,
        }),
    },
    FeatureGroupDef {
        id: "FG-15",
        name: "winctl2rust -cmd",
        workspace: TargetWorkspace::Winctl2Rust,
        domain_crate: "winctl2rust-cmd",
        cli_group: "cmd",
        fixture_kind: FixtureKind::Winctl,
        items: FG15_ITEMS,
        mutating_tool_hint: Some("cmd_script"),
        cli_export: CliExportStyle::Winctl,
        cli_live: CliLiveStyle::OmitOffline,
        mutating_action: Some(MutatingActionSpec {
            tool_id: "cmd_script",
            args_kind: MutatingArgsKind::WinctlCmdScript,
            cli_supports_allow_mutating: true,
        }),
    },
    FeatureGroupDef {
        id: "FG-16",
        name: "winctl2rust -audio",
        workspace: TargetWorkspace::Winctl2Rust,
        domain_crate: "winctl2rust-audio",
        cli_group: "audio",
        fixture_kind: FixtureKind::Winctl,
        items: FG16_ITEMS,
        mutating_tool_hint: Some("audio_ctl"),
        cli_export: CliExportStyle::Winctl,
        cli_live: CliLiveStyle::OmitOffline,
        mutating_action: Some(MutatingActionSpec {
            tool_id: "audio_ctl",
            args_kind: MutatingArgsKind::WinctlAudioCtl,
            cli_supports_allow_mutating: true,
        }),
    },
    FeatureGroupDef {
        id: "FG-17",
        name: "winctl2rust -display",
        workspace: TargetWorkspace::Winctl2Rust,
        domain_crate: "winctl2rust-display",
        cli_group: "display",
        fixture_kind: FixtureKind::Winctl,
        items: FG17_ITEMS,
        mutating_tool_hint: Some("display_ddc_set"),
        cli_export: CliExportStyle::Winctl,
        cli_live: CliLiveStyle::OmitOffline,
        mutating_action: Some(MutatingActionSpec {
            tool_id: "display_ddc_set",
            args_kind: MutatingArgsKind::WinctlDisplayDdc,
            cli_supports_allow_mutating: true,
        }),
    },
    FeatureGroupDef {
        id: "FG-18",
        name: "winctl2rust -desktop",
        workspace: TargetWorkspace::Winctl2Rust,
        domain_crate: "winctl2rust-desktop",
        cli_group: "desktop",
        fixture_kind: FixtureKind::Winctl,
        items: FG18_ITEMS,
        mutating_tool_hint: Some("desktop_clip_hist_control"),
        cli_export: CliExportStyle::Winctl,
        cli_live: CliLiveStyle::OmitOffline,
        mutating_action: Some(MutatingActionSpec {
            tool_id: "desktop_clip_hist_control",
            args_kind: MutatingArgsKind::WinctlDesktopClip,
            cli_supports_allow_mutating: true,
        }),
    },
    FeatureGroupDef {
        id: "FG-19",
        name: "net2rust -sockets",
        workspace: TargetWorkspace::Net2Rust,
        domain_crate: "net2rust-sockets",
        cli_group: "sockets",
        fixture_kind: FixtureKind::Net,
        items: FG19_ITEMS,
        mutating_tool_hint: Some("sockets.ports.close"),
        cli_export: CliExportStyle::Net,
        cli_live: CliLiveStyle::OmitOffline,
        mutating_action: Some(MutatingActionSpec {
            tool_id: "sockets.ports.close",
            args_kind: MutatingArgsKind::NetSocketsClose,
            cli_supports_allow_mutating: true,
        }),
    },
    FeatureGroupDef {
        id: "FG-20",
        name: "net2rust -capture",
        workspace: TargetWorkspace::Net2Rust,
        domain_crate: "net2rust-capture",
        cli_group: "capture",
        fixture_kind: FixtureKind::Net,
        items: FG20_ITEMS,
        mutating_tool_hint: None,
        cli_export: CliExportStyle::Net,
        cli_live: CliLiveStyle::OmitOffline,
        mutating_action: None,
    },
    FeatureGroupDef {
        id: "FG-21",
        name: "net2rust -lan",
        workspace: TargetWorkspace::Net2Rust,
        domain_crate: "net2rust-lan",
        cli_group: "lan",
        fixture_kind: FixtureKind::Net,
        items: FG21_ITEMS,
        mutating_tool_hint: Some("lan.wol.send"),
        cli_export: CliExportStyle::Net,
        cli_live: CliLiveStyle::OmitOffline,
        mutating_action: Some(MutatingActionSpec {
            tool_id: "lan.wol.send",
            args_kind: MutatingArgsKind::NetLanWol,
            cli_supports_allow_mutating: true,
        }),
    },
    FeatureGroupDef {
        id: "FG-22",
        name: "net2rust -osint",
        workspace: TargetWorkspace::Net2Rust,
        domain_crate: "net2rust-osint",
        cli_group: "osint",
        fixture_kind: FixtureKind::Net,
        items: FG22_ITEMS,
        mutating_tool_hint: Some("osint.set-dns.apply"),
        cli_export: CliExportStyle::Net,
        cli_live: CliLiveStyle::OmitOffline,
        mutating_action: Some(MutatingActionSpec {
            tool_id: "osint.set-dns.apply",
            args_kind: MutatingArgsKind::NetOsintSetDns,
            cli_supports_allow_mutating: true,
        }),
    },
    FeatureGroupDef {
        id: "FG-23",
        name: "net2rust -radio",
        workspace: TargetWorkspace::Net2Rust,
        domain_crate: "net2rust-radio",
        cli_group: "radio",
        fixture_kind: FixtureKind::Net,
        items: FG23_ITEMS,
        mutating_tool_hint: Some("radio.wifi-profiles.set-order"),
        cli_export: CliExportStyle::Net,
        cli_live: CliLiveStyle::OmitOffline,
        mutating_action: Some(MutatingActionSpec {
            tool_id: "radio.wifi-profiles.set-order",
            args_kind: MutatingArgsKind::NetRadioWifiSetOrder,
            cli_supports_allow_mutating: true,
        }),
    },
    FeatureGroupDef {
        id: "FG-24",
        name: "sys2rust -proc",
        workspace: TargetWorkspace::Sys2Rust,
        domain_crate: "sys2rust-proc",
        cli_group: "proc",
        fixture_kind: FixtureKind::SysFs,
        items: FG24_ITEMS,
        mutating_tool_hint: Some("proc_terminate"),
        cli_export: CliExportStyle::Sys2Rust,
        cli_live: CliLiveStyle::OmitOffline,
        mutating_action: Some(MutatingActionSpec {
            tool_id: "proc_terminate",
            args_kind: MutatingArgsKind::SysProcTerminate,
            cli_supports_allow_mutating: true,
        }),
    },
    FeatureGroupDef {
        id: "FG-25",
        name: "sys2rust -hw",
        workspace: TargetWorkspace::Sys2Rust,
        domain_crate: "sys2rust-hw",
        cli_group: "hw",
        fixture_kind: FixtureKind::SysFs,
        items: FG25_ITEMS,
        mutating_tool_hint: Some("hw_service_control"),
        cli_export: CliExportStyle::Sys2Rust,
        cli_live: CliLiveStyle::OmitOffline,
        mutating_action: Some(MutatingActionSpec {
            tool_id: "hw_service_control",
            args_kind: MutatingArgsKind::SysHwServiceControl,
            cli_supports_allow_mutating: true,
        }),
    },
    FeatureGroupDef {
        id: "FG-26",
        name: "sys2rust -shell",
        workspace: TargetWorkspace::Sys2Rust,
        domain_crate: "sys2rust-shell",
        cli_group: "shell",
        fixture_kind: FixtureKind::SysFs,
        items: FG26_ITEMS,
        mutating_tool_hint: Some("shell_privacy_audit_clean"),
        cli_export: CliExportStyle::Sys2Rust,
        cli_live: CliLiveStyle::OmitOffline,
        mutating_action: Some(MutatingActionSpec {
            tool_id: "shell_privacy_audit_clean",
            args_kind: MutatingArgsKind::SysShellPrivacyClean,
            cli_supports_allow_mutating: true,
        }),
    },
    FeatureGroupDef {
        id: "FG-27",
        name: "sys2rust -pe",
        workspace: TargetWorkspace::Sys2Rust,
        domain_crate: "sys2rust-pe",
        cli_group: "pe",
        fixture_kind: FixtureKind::SysFs,
        items: FG27_ITEMS,
        mutating_tool_hint: None,
        cli_export: CliExportStyle::Sys2Rust,
        cli_live: CliLiveStyle::OmitOffline,
        mutating_action: None,
    },
    FeatureGroupDef {
        id: "FG-28",
        name: "fs2rust -search",
        workspace: TargetWorkspace::Fs2Rust,
        domain_crate: "fs2rust-search",
        cli_group: "search",
        fixture_kind: FixtureKind::SysFs,
        items: FG28_ITEMS,
        mutating_tool_hint: Some("bulk_file_time_apply"),
        cli_export: CliExportStyle::Fs,
        cli_live: CliLiveStyle::OmitOffline,
        mutating_action: Some(MutatingActionSpec {
            tool_id: "bulk_file_time_apply",
            args_kind: MutatingArgsKind::FsBulkTargets,
            cli_supports_allow_mutating: true,
        }),
    },
    FeatureGroupDef {
        id: "FG-29",
        name: "fs2rust -ntfs",
        workspace: TargetWorkspace::Fs2Rust,
        domain_crate: "fs2rust-ntfs",
        cli_group: "ntfs",
        fixture_kind: FixtureKind::SysFs,
        items: FG29_ITEMS,
        mutating_tool_hint: Some("alternate_stream_delete"),
        cli_export: CliExportStyle::Fs,
        cli_live: CliLiveStyle::OmitOffline,
        mutating_action: Some(MutatingActionSpec {
            tool_id: "alternate_stream_delete",
            args_kind: MutatingArgsKind::FsAdsDelete,
            cli_supports_allow_mutating: true,
        }),
    },
    FeatureGroupDef {
        id: "FG-30",
        name: "fs2rust -data",
        workspace: TargetWorkspace::Fs2Rust,
        domain_crate: "fs2rust-data",
        cli_group: "data",
        fixture_kind: FixtureKind::SysFs,
        items: FG30_ITEMS,
        mutating_tool_hint: None,
        cli_export: CliExportStyle::Fs,
        cli_live: CliLiveStyle::OmitOffline,
        mutating_action: None,
    },
    FeatureGroupDef {
        id: "FG-31",
        name: "E2E Suite & R4 Compliance",
        workspace: TargetWorkspace::All,
        domain_crate: "e2e-tiers",
        cli_group: "e2e",
        fixture_kind: FixtureKind::SysFs,
        items: FG31_ITEMS,
        mutating_tool_hint: None,
        cli_export: CliExportStyle::Standard,
        cli_live: CliLiveStyle::LiveFlag,
        mutating_action: None,
    },
    FeatureGroupDef {
        id: "FG-32",
        name: "guap flagship appliance",
        workspace: TargetWorkspace::Guap,
        domain_crate: "guap-router",
        cli_group: "guap",
        fixture_kind: FixtureKind::SysFs,
        items: FG32_ITEMS,
        mutating_tool_hint: Some("guap_stage_fix"),
        cli_export: CliExportStyle::Standard,
        cli_live: CliLiveStyle::OmitOffline,
        mutating_action: None,
    },
    FeatureGroupDef {
        id: "FG-33",
        name: "robocopy2rust backup suite",
        workspace: TargetWorkspace::Robocopy2Rust,
        domain_crate: "robocopy2rust-core",
        cli_group: "robocopy2rust",
        fixture_kind: FixtureKind::SysFs,
        items: FG33_ITEMS,
        mutating_tool_hint: Some("robocopy2rust_run"),
        cli_export: CliExportStyle::Standard,
        cli_live: CliLiveStyle::OmitOffline,
        mutating_action: None,
    },
    FeatureGroupDef {
        id: "FG-34",
        name: "mail2mail python migration suite",
        workspace: TargetWorkspace::Mail2Mail,
        domain_crate: "mail2mail",
        cli_group: "mail2mail",
        fixture_kind: FixtureKind::Mail,
        items: FG34_ITEMS,
        mutating_tool_hint: Some("mail2mail_convert"),
        cli_export: CliExportStyle::Mail,
        cli_live: CliLiveStyle::MailLive,
        mutating_action: None,
    },
];
static WS_ALL: &[TargetWorkspace] = &[];
static WS_GUAP_KIT: &[TargetWorkspace] = &[TargetWorkspace::GuapKit];
static WS_FORENSICS: &[TargetWorkspace] = &[TargetWorkspace::Forensics2Rust];
static WS_CHROME: &[TargetWorkspace] = &[TargetWorkspace::Chrome2Rust];
static WS_MAIL: &[TargetWorkspace] = &[TargetWorkspace::Mail2Rust];
static WS_ANDROID: &[TargetWorkspace] = &[TargetWorkspace::Android2Rust];
static WS_WINCTL: &[TargetWorkspace] = &[TargetWorkspace::Winctl2Rust];
static WS_NET: &[TargetWorkspace] = &[TargetWorkspace::Net2Rust];
static WS_SYS: &[TargetWorkspace] = &[TargetWorkspace::Sys2Rust];
static WS_FS: &[TargetWorkspace] = &[TargetWorkspace::Fs2Rust];
static WS_MAIL_CHROME: &[TargetWorkspace] =
    &[TargetWorkspace::Mail2Rust, TargetWorkspace::Chrome2Rust];
static WS_SYS_FS: &[TargetWorkspace] = &[TargetWorkspace::Sys2Rust, TargetWorkspace::Fs2Rust];

static WS_GUAP: &[TargetWorkspace] = &[TargetWorkspace::Guap];
static WS_ROBOCOPY: &[TargetWorkspace] = &[TargetWorkspace::Robocopy2Rust];
static WS_MAIL2MAIL: &[TargetWorkspace] = &[TargetWorkspace::Mail2Mail];

fn required_for_workspace(ws: TargetWorkspace) -> &'static [TargetWorkspace] {
    match ws {
        TargetWorkspace::All => WS_ALL,
        TargetWorkspace::Guap => WS_GUAP,
        TargetWorkspace::GuapKit => WS_GUAP_KIT,
        TargetWorkspace::Forensics2Rust => WS_FORENSICS,
        TargetWorkspace::Chrome2Rust => WS_CHROME,
        TargetWorkspace::Mail2Rust => WS_MAIL,
        TargetWorkspace::Mail2Mail => WS_MAIL2MAIL,
        TargetWorkspace::Android2Rust => WS_ANDROID,
        TargetWorkspace::Winctl2Rust => WS_WINCTL,
        TargetWorkspace::Net2Rust => WS_NET,
        TargetWorkspace::Sys2Rust => WS_SYS,
        TargetWorkspace::Fs2Rust => WS_FS,
        TargetWorkspace::Robocopy2Rust => WS_ROBOCOPY,
    }
}

fn leak_str(s: String) -> &'static str {
    Box::leak(s.into_boxed_str())
}

static CATALOG_CHECKS: LazyLock<Vec<CatalogCheckDef>> = LazyLock::new(|| {
    let mut checks = Vec::with_capacity(396);

    for fg in FEATURE_GROUPS {
        let req = required_for_workspace(fg.workspace);
        match fg.id {
            "FG-01" | "FG-02" | "FG-03" | "FG-04" | "FG-05" => {
                let t1_defs = [
                    (
                        "01",
                        "Cargo.toml baseline + cargo check",
                        CheckKind::GuapKitCargoBaseline,
                    ),
                    ("02", "cargo test --offline", CheckKind::GuapKitCargoTest),
                    (
                        "03",
                        "public API contract source verification",
                        CheckKind::GuapKitContractScan,
                    ),
                    (
                        "04",
                        "primary functional & fixture check",
                        CheckKind::GuapKitFunctionalA,
                    ),
                    (
                        "05",
                        "secondary functional & interoperability check",
                        CheckKind::GuapKitFunctionalB,
                    ),
                ];
                for (suffix, summary, kind) in t1_defs {
                    checks.push(CatalogCheckDef {
                        id: leak_str(format!("T1-{}-{suffix}", fg.id)),
                        tier: Tier::Tier1,
                        feature_group_id: fg.id,
                        feature_group_name: fg.name,
                        primary_workspace: fg.workspace,
                        required_workspaces: req,
                        summary: leak_str(format!("{} {}", fg.name, summary)),
                        kind,
                    });
                }
                let t2_defs = [
                    (
                        "01",
                        "empty input / schema mismatch boundary",
                        "empty_schema",
                    ),
                    (
                        "02",
                        "invalid filter / format / offset boundary",
                        "invalid_query",
                    ),
                    (
                        "03",
                        "CSV formula / HTML XSS / Markdown pipe boundary",
                        "injection_escape",
                    ),
                    (
                        "04",
                        "missing path / headless / ComCtl boundary",
                        "missing_or_headless",
                    ),
                    (
                        "05",
                        "invalid JSON-RPC / ReadOnlyOnly -32003 boundary",
                        "rpc_policy_boundary",
                    ),
                ];
                for (suffix, summary, tag) in t2_defs {
                    checks.push(CatalogCheckDef {
                        id: leak_str(format!("T2-{}-{suffix}", fg.id)),
                        tier: Tier::Tier2,
                        feature_group_id: fg.id,
                        feature_group_name: fg.name,
                        primary_workspace: fg.workspace,
                        required_workspaces: req,
                        summary: leak_str(format!("{} {}", fg.name, summary)),
                        kind: CheckKind::GuapKitBoundary(tag),
                    });
                }
            }
            "FG-31" => {
                let t1_defs = [
                    (
                        "01",
                        "e2e_fixtures verify_fixture_integrity & R4 zero-creds",
                        CheckKind::E2eFixtureIntegrity,
                    ),
                    (
                        "02",
                        "catalog completeness (396 checks, 34 groups, 236 items)",
                        CheckKind::E2eCatalogCompleteness,
                    ),
                    (
                        "03",
                        "independent CSV formula neutralization & Merkle verifier",
                        CheckKind::E2eExportVerifierSelfCheck,
                    ),
                    (
                        "04",
                        "MCP JSON-RPC 2024-11-05 protocol validator self-check",
                        CheckKind::E2eMcpProtocolSelfCheck,
                    ),
                    (
                        "05",
                        "e2e_harness workspace configuration & offline crate check",
                        CheckKind::E2eHarnessWorkspaceCheck,
                    ),
                ];
                for (suffix, summary, kind) in t1_defs {
                    checks.push(CatalogCheckDef {
                        id: leak_str(format!("T1-{}-{suffix}", fg.id)),
                        tier: Tier::Tier1,
                        feature_group_id: fg.id,
                        feature_group_name: fg.name,
                        primary_workspace: TargetWorkspace::All,
                        required_workspaces: WS_ALL,
                        summary,
                        kind,
                    });
                }
                let t2_defs = [
                    (
                        "01",
                        "detect tampered Merkle leaf SHA-256",
                        "tampered_merkle_leaf",
                    ),
                    (
                        "02",
                        "detect tampered Merkle root SHA-512",
                        "tampered_merkle_root512",
                    ),
                    (
                        "03",
                        "reject unneutralized =cmd| CSV injection payload",
                        "unneutralized_csv",
                    ),
                    (
                        "04",
                        "reject leading whitespace + formula payload",
                        "leading_space_formula",
                    ),
                    (
                        "05",
                        "reject invalid CustodyManifest total_bytes mismatch",
                        "bad_total_bytes",
                    ),
                ];
                for (suffix, summary, tag) in t2_defs {
                    checks.push(CatalogCheckDef {
                        id: leak_str(format!("T2-{}-{suffix}", fg.id)),
                        tier: Tier::Tier2,
                        feature_group_id: fg.id,
                        feature_group_name: fg.name,
                        primary_workspace: TargetWorkspace::All,
                        required_workspaces: WS_ALL,
                        summary,
                        kind: CheckKind::E2eNegativeSelfCheck(tag),
                    });
                }
            }
            "FG-32" | "FG-33" | "FG-34" => {
                let t1_defs = [
                    (
                        "01",
                        "workspace manifest, metadata.json & build baseline",
                        CheckKind::EcosystemManifestCheck,
                    ),
                    (
                        "02",
                        "CLI --help surface discovery",
                        CheckKind::EcosystemHelpCheck,
                    ),
                    (
                        "03",
                        "MCP --tools schema & annotation contract",
                        CheckKind::EcosystemMcpToolsCheck,
                    ),
                    (
                        "04",
                        "MCP JSON-RPC 2024-11-05 initialize/tools/list/call",
                        CheckKind::EcosystemMcpReadOnlyCheck,
                    ),
                    (
                        "05",
                        "deterministic offline functional check",
                        CheckKind::EcosystemOfflineFunctionalCheck,
                    ),
                ];
                for (suffix, summary, kind) in t1_defs {
                    checks.push(CatalogCheckDef {
                        id: leak_str(format!("T1-{}-{suffix}", fg.id)),
                        tier: Tier::Tier1,
                        feature_group_id: fg.id,
                        feature_group_name: fg.name,
                        primary_workspace: fg.workspace,
                        required_workspaces: req,
                        summary: leak_str(format!("{} {}", fg.name, summary)),
                        kind,
                    });
                }
                let t2_defs = [
                    (
                        "01",
                        "missing input/target path error without panic",
                        "missing_target",
                    ),
                    (
                        "02",
                        "invalid CLI flag / unsupported method error without panic",
                        "invalid_flag",
                    ),
                    (
                        "03",
                        "malformed JSON-RPC parse error (-32700)",
                        "malformed_jsonrpc",
                    ),
                    (
                        "04",
                        "unknown MCP tool (-32601) & bad argument type (-32602)",
                        "unknown_tool_and_bad_args",
                    ),
                    (
                        "05",
                        "ReadOnlyOnly mutating safety refusal (-32003)",
                        "mutating_policy_gate",
                    ),
                ];
                for (suffix, summary, tag) in t2_defs {
                    checks.push(CatalogCheckDef {
                        id: leak_str(format!("T2-{}-{suffix}", fg.id)),
                        tier: Tier::Tier2,
                        feature_group_id: fg.id,
                        feature_group_name: fg.name,
                        primary_workspace: fg.workspace,
                        required_workspaces: req,
                        summary: leak_str(format!("{} {}", fg.name, summary)),
                        kind: CheckKind::EcosystemBoundary(tag),
                    });
                }
            }
            _ => {
                let t1_defs = [
                    (
                        "01",
                        "cargo check & test domain crate",
                        CheckKind::DomainCargoCheckTest,
                    ),
                    (
                        "02",
                        "CLI --help subcommand discovery (all items)",
                        CheckKind::DomainCliHelpAllItems,
                    ),
                    (
                        "03",
                        "CLI mcp --tools schema discovery (all items)",
                        CheckKind::DomainMcpToolsAllItems,
                    ),
                    (
                        "04",
                        "MCP JSON-RPC 2024-11-05 initialize/tools/list/call",
                        CheckKind::DomainMcpJsonRpcReadOnly,
                    ),
                    (
                        "05",
                        "CLI read-only fixture execution (all items)",
                        CheckKind::DomainCliReadOnlyAllItems,
                    ),
                ];
                for (suffix, summary, kind) in t1_defs {
                    checks.push(CatalogCheckDef {
                        id: leak_str(format!("T1-{}-{suffix}", fg.id)),
                        tier: Tier::Tier1,
                        feature_group_id: fg.id,
                        feature_group_name: fg.name,
                        primary_workspace: fg.workspace,
                        required_workspaces: req,
                        summary: leak_str(format!("{} {}", fg.name, summary)),
                        kind,
                    });
                }
                let t2_defs = [
                    (
                        "01",
                        "missing input path error without panic",
                        CheckKind::DomainMissingPath,
                    ),
                    (
                        "02",
                        "corrupt / truncated fixture error without panic",
                        CheckKind::DomainCorruptFixture,
                    ),
                    (
                        "03",
                        "empty input, invalid CLI flags & malformed filter without panic",
                        CheckKind::DomainEmptyAndInvalidFlags,
                    ),
                    (
                        "04",
                        "non-privileged / missing driver / missing hardware fallback",
                        CheckKind::DomainNonPrivilegedFallback,
                    ),
                    (
                        "05",
                        "malformed JSON-RPC (-32700/-32601/-32602) without panic",
                        CheckKind::DomainMalformedMcpJsonRpc,
                    ),
                ];
                for (suffix, summary, kind) in t2_defs {
                    checks.push(CatalogCheckDef {
                        id: leak_str(format!("T2-{}-{suffix}", fg.id)),
                        tier: Tier::Tier2,
                        feature_group_id: fg.id,
                        feature_group_name: fg.name,
                        primary_workspace: fg.workspace,
                        required_workspaces: req,
                        summary: leak_str(format!("{} {}", fg.name, summary)),
                        kind,
                    });
                }
            }
        }
    }

    type TierPairSpec = (
        &'static str,
        &'static str,
        &'static str,
        TargetWorkspace,
        &'static [TargetWorkspace],
        &'static str,
    );
    let t3_specs: &[TierPairSpec] = &[
        (
            "T3-01",
            "FG-01",
            "guap-table",
            TargetWorkspace::GuapKit,
            WS_GUAP_KIT,
            "GuapQuery execution across suite fixture CSV/JSON vectors",
        ),
        (
            "T3-02",
            "FG-01",
            "guap-table",
            TargetWorkspace::GuapKit,
            WS_GUAP_KIT,
            "TableTextCompare diff across sample_data.csv and sample_data_right.csv",
        ),
        (
            "T3-03",
            "FG-02",
            "guap-export",
            TargetWorkspace::GuapKit,
            WS_GUAP_KIT,
            "CSV/TSV formula neutralization on =, +, -, @, \\t payloads",
        ),
        (
            "T3-04",
            "FG-02",
            "guap-export",
            TargetWorkspace::GuapKit,
            WS_GUAP_KIT,
            "7-format export + SHA-256/512 Merkle CustodyManifest verification",
        ),
        (
            "T3-05",
            "FG-03",
            "guap-gui-win32",
            TargetWorkspace::GuapKit,
            WS_GUAP_KIT,
            "guap-gui-win32 TableProvider binding & ComCtl v6 manifest check",
        ),
        (
            "T3-06",
            "FG-04",
            "guap-gui-iced",
            TargetWorkspace::GuapKit,
            WS_GUAP_KIT,
            "guap-gui-iced IcedDataGrid state & TableProvider binding",
        ),
        (
            "T3-07",
            "FG-05",
            "guap-mcp",
            TargetWorkspace::GuapKit,
            WS_GUAP_KIT,
            "guap-mcp ReadOnlyOnly -32003 policy gate enforcement",
        ),
        (
            "T3-08",
            "FG-05",
            "guap-mcp",
            TargetWorkspace::GuapKit,
            WS_GUAP_KIT,
            "guap-mcp AllowMutating requires confirm_destructive=true & supports dry_run",
        ),
        (
            "T3-09",
            "FG-06",
            "forensics2rust -evtx",
            TargetWorkspace::Forensics2Rust,
            WS_FORENSICS,
            "EVTX -> guap-table -> guap-export CSV + Merkle custody manifest",
        ),
        (
            "T3-10",
            "FG-07",
            "forensics2rust -hive",
            TargetWorkspace::Forensics2Rust,
            WS_FORENSICS,
            "Offline regf + snapshot diff -> guap-export custody manifest",
        ),
        (
            "T3-11",
            "FG-08",
            "forensics2rust -srum",
            TargetWorkspace::Forensics2Rust,
            WS_FORENSICS,
            "ESE SRUDB.dat -> guap-table GuapQuery & CSV export",
        ),
        (
            "T3-12",
            "FG-09",
            "forensics2rust -artifacts",
            TargetWorkspace::Forensics2Rust,
            WS_FORENSICS,
            "Execution activity timeline correlation + TableTextCompare",
        ),
        (
            "T3-13",
            "FG-10",
            "forensics2rust -crash",
            TargetWorkspace::Forensics2Rust,
            WS_FORENSICS,
            "MDMP + Report.wer -> Merkle custody manifest",
        ),
        (
            "T3-14",
            "FG-11",
            "forensics2rust -posture",
            TargetWorkspace::Forensics2Rust,
            WS_FORENSICS,
            "DataStore.edb + CBS.log + WMI posture -> guap-export",
        ),
        (
            "T3-15",
            "FG-12",
            "chrome2rust extensions",
            TargetWorkspace::Chrome2Rust,
            WS_CHROME,
            "Unified multi-browser + EXIF -> guap-export custody manifest",
        ),
        (
            "T3-16",
            "FG-12",
            "chrome2rust extensions",
            TargetWorkspace::Chrome2Rust,
            WS_CHROME,
            "chrome2rust MCP tools/list annotations + TableProvider + CLI cache delete dry-run safety",
        ),
        (
            "T3-17",
            "FG-13",
            "mail2rust extensions",
            TargetWorkspace::Mail2Rust,
            WS_MAIL,
            "NK2/msg/eml -> guap-export + Mutating NK2 edit -32003 policy gate",
        ),
        (
            "T3-18",
            "FG-14",
            "android2rust extension",
            TargetWorkspace::Android2Rust,
            WS_ANDROID,
            "WPD offline JSON -> guap-table + Mutating delete -32003 policy gate",
        ),
        (
            "T3-19",
            "FG-15",
            "winctl2rust -cmd",
            TargetWorkspace::Winctl2Rust,
            WS_WINCTL,
            "Cmd script DSL --dry-run vs -32003 Mutating policy gate",
        ),
        (
            "T3-20",
            "FG-16",
            "winctl2rust -audio",
            TargetWorkspace::Winctl2Rust,
            WS_WINCTL,
            "CoreAudio mock + ctl read-only vs -32003 mutating gate",
        ),
        (
            "T3-21",
            "FG-17",
            "winctl2rust -display",
            TargetWorkspace::Winctl2Rust,
            WS_WINCTL,
            "EDID/CEA-861 -> guap-table + DDC/CI -32003 Mutating gate",
        ),
        (
            "T3-22",
            "FG-18",
            "winctl2rust -desktop",
            TargetWorkspace::Winctl2Rust,
            WS_WINCTL,
            "Clipboard/hotkeys/webcam missing-hw fallback + -32003 gate",
        ),
        (
            "T3-23",
            "FG-19",
            "net2rust -sockets",
            TargetWorkspace::Net2Rust,
            WS_NET,
            "Socket snapshot -> guap-export + SetTcpEntry -32003 gate",
        ),
        (
            "T3-24",
            "FG-20",
            "net2rust -capture",
            TargetWorkspace::Net2Rust,
            WS_NET,
            "PCAP offline decode + missing Npcap graceful fallback",
        ),
        (
            "T3-25",
            "FG-21",
            "net2rust -lan",
            TargetWorkspace::Net2Rust,
            WS_NET,
            "WOL/NetFileClose -32003 gate + OUI join",
        ),
        (
            "T3-26",
            "FG-22",
            "net2rust -osint",
            TargetWorkspace::Net2Rust,
            WS_NET,
            "Offline GeoIP + OUI -> guap-table + DNS apply -32003 gate",
        ),
        (
            "T3-27",
            "FG-23",
            "net2rust -radio",
            TargetWorkspace::Net2Rust,
            WS_NET,
            "Mock WLAN/BLE + R4 zero-plaintext-key check + -32003 gate",
        ),
        (
            "T3-28",
            "FG-24",
            "sys2rust -proc",
            TargetWorkspace::Sys2Rust,
            WS_SYS,
            "Non-admin proc fallback + terminate/suspend -32003 gate",
        ),
        (
            "T3-29",
            "FG-25",
            "sys2rust -hw",
            TargetWorkspace::Sys2Rust,
            WS_SYS,
            "Offline SMBIOS/Task XML -> guap-export + service -32003 gate",
        ),
        (
            "T3-30",
            "FG-26",
            "sys2rust -shell",
            TargetWorkspace::Sys2Rust,
            WS_SYS,
            "Privacy artifacts audit vs clean -32003 policy gate",
        ),
        (
            "T3-31",
            "FG-27",
            "sys2rust -pe",
            TargetWorkspace::Sys2Rust,
            WS_SYS,
            "PE32/PE32+/.NET -> SHA-256/512 Merkle custody manifest",
        ),
        (
            "T3-32",
            "FG-28",
            "fs2rust -search",
            TargetWorkspace::Fs2Rust,
            WS_FS,
            "File hashing + bulk timestamp dry-run vs -32003 gate",
        ),
        (
            "T3-33",
            "FG-29",
            "fs2rust -ntfs",
            TargetWorkspace::Fs2Rust,
            WS_FS,
            "$UsnJrnl + ATA SMART 512B + non-admin graceful fallback",
        ),
        (
            "T3-34",
            "FG-30",
            "fs2rust -data",
            TargetWorkspace::Fs2Rust,
            WS_FS,
            "CSV/TableTextCompare/GuapQuery/EXIF + neutralized CSV export",
        ),
        (
            "T3-35",
            "FG-32",
            "guap flagship appliance",
            TargetWorkspace::Guap,
            WS_GUAP,
            "guap CSV formula neutralization + guap_stage_fix dry-run approval card staging",
        ),
        (
            "T3-36",
            "FG-33",
            "robocopy2rust backup suite",
            TargetWorkspace::Robocopy2Rust,
            WS_ROBOCOPY,
            "robocopy2rust /L dry-run command builder + -32003 policy gate on run & profiles",
        ),
        (
            "T3-37",
            "FG-34",
            "mail2mail python migration suite",
            TargetWorkspace::Mail2Mail,
            WS_MAIL2MAIL,
            "mail2mail offline EML sniff + -32003 policy gate on convert & split",
        ),
    ];
    for &(id, fg_id, fg_name, ws, req, summary) in t3_specs {
        checks.push(CatalogCheckDef {
            id,
            tier: Tier::Tier3,
            feature_group_id: fg_id,
            feature_group_name: fg_name,
            primary_workspace: ws,
            required_workspaces: req,
            summary,
            kind: CheckKind::Tier3Pairwise(id),
        });
    }

    let t4_specs: &[TierPairSpec] = &[
        (
            "T4-S01",
            "FG-06",
            "forensics2rust -evtx",
            TargetWorkspace::Forensics2Rust,
            WS_FORENSICS,
            "S1: Ransomware & execution triage (evtx + hive + artifacts + Merkle)",
        ),
        (
            "T4-S02",
            "FG-08",
            "forensics2rust -srum",
            TargetWorkspace::Forensics2Rust,
            WS_FORENSICS,
            "S2: Network exfiltration & SRUM audit (srum + evtx + neutralized CSV)",
        ),
        (
            "T4-S03",
            "FG-09",
            "forensics2rust -artifacts",
            TargetWorkspace::Forensics2Rust,
            WS_FORENSICS,
            "S3: Removable USB & ShellBag investigation (SYSTEM/NTUSER/UsrClass + artifacts)",
        ),
        (
            "T4-S04",
            "FG-10",
            "forensics2rust -crash",
            TargetWorkspace::Forensics2Rust,
            WS_FORENSICS,
            "S4: BSOD crash & patch posture audit (MDMP + WER + DataStore.edb + CBS.log)",
        ),
        (
            "T4-S05",
            "FG-12",
            "chrome2rust extensions",
            TargetWorkspace::Chrome2Rust,
            WS_CHROME,
            "S5: Multi-browser history, cache & EXIF/video forensics",
        ),
        (
            "T4-S06",
            "FG-13",
            "mail2rust extensions",
            TargetWorkspace::Mail2Rust,
            WS_MAIL_CHROME,
            "S6: Phishing attachment & autocomplete audit + NK2 -32003 gate",
        ),
        (
            "T4-S07",
            "FG-14",
            "android2rust extension",
            TargetWorkspace::Android2Rust,
            WS_ANDROID,
            "S7: Mobile device WPD/MTP acquisition + custody + -32003 gate",
        ),
        (
            "T4-S08",
            "FG-15",
            "winctl2rust -cmd",
            TargetWorkspace::Winctl2Rust,
            WS_WINCTL,
            "S8: Desktop automation & CoreAudio policy gate (--dry-run vs -32003)",
        ),
        (
            "T4-S09",
            "FG-17",
            "winctl2rust -display",
            TargetWorkspace::Winctl2Rust,
            WS_WINCTL,
            "S9: Multi-monitor EDID & window/camera diagnostics",
        ),
        (
            "T4-S10",
            "FG-20",
            "net2rust -capture",
            TargetWorkspace::Net2Rust,
            WS_NET,
            "S10: Packet capture & offline OSINT enrichment (zero credential leak)",
        ),
        (
            "T4-S11",
            "FG-21",
            "net2rust -lan",
            TargetWorkspace::Net2Rust,
            WS_NET,
            "S11: LAN discovery, SMB & WOL -32003 safety gate",
        ),
        (
            "T4-S12",
            "FG-23",
            "net2rust -radio",
            TargetWorkspace::Net2Rust,
            WS_NET,
            "S12: Wi-Fi & BLE audit without key recovery",
        ),
        (
            "T4-S13",
            "FG-24",
            "sys2rust -proc",
            TargetWorkspace::Sys2Rust,
            WS_SYS,
            "S13: Process, firmware, task & privacy audit + CleanAfterMe -32003 gate",
        ),
        (
            "T4-S14",
            "FG-27",
            "sys2rust -pe",
            TargetWorkspace::Sys2Rust,
            WS_SYS_FS,
            "S14: PE32/PE32+/.NET binary & hash triage + Merkle custody",
        ),
        (
            "T4-S15",
            "FG-30",
            "fs2rust -data",
            TargetWorkspace::Fs2Rust,
            WS_FS,
            "S15: NTFS journal, SMART & CSV formula-neutralized diff workflow",
        ),
        (
            "T4-S16",
            "FG-31",
            "E2E Suite & R4 Compliance",
            TargetWorkspace::GuapKit,
            WS_GUAP_KIT,
            "S16: Full-workspace guap-kit GUI/MCP host & E2E self-audit",
        ),
        (
            "T4-S17",
            "FG-32",
            "guap flagship appliance",
            TargetWorkspace::Guap,
            WS_GUAP,
            "S17: Flagship offline runbook + custody verify + Merkle-verified portable bundle round-trip",
        ),
        (
            "T4-S18",
            "FG-33",
            "robocopy2rust backup suite",
            TargetWorkspace::Robocopy2Rust,
            WS_ROBOCOPY,
            "S18: End-to-end Robocopy command build, /L dry-run guardrail, exit decode & -32003 gate",
        ),
        (
            "T4-S19",
            "FG-34",
            "mail2mail python migration suite",
            TargetWorkspace::Mail2Mail,
            WS_MAIL2MAIL,
            "S19: End-to-end offline mailbox sniff, read-only audit & -32003 conversion gate",
        ),
    ];
    for &(id, fg_id, fg_name, ws, req, summary) in t4_specs {
        checks.push(CatalogCheckDef {
            id,
            tier: Tier::Tier4,
            feature_group_id: fg_id,
            feature_group_name: fg_name,
            primary_workspace: ws,
            required_workspaces: req,
            summary,
            kind: CheckKind::Tier4Scenario(id),
        });
    }

    checks
});

pub fn catalog_checks() -> &'static [CatalogCheckDef] {
    &CATALOG_CHECKS
}

pub fn feature_groups() -> &'static [FeatureGroupDef] {
    FEATURE_GROUPS
}

pub fn find_feature_group(id: &str) -> Option<&'static FeatureGroupDef> {
    FEATURE_GROUPS.iter().find(|fg| fg.id == id)
}

pub fn all_items() -> Vec<&'static ItemSpec> {
    FEATURE_GROUPS
        .iter()
        .flat_map(|fg| fg.items.iter())
        .collect()
}

pub fn validate_catalog_invariants() -> anyhow::Result<()> {
    let groups = feature_groups();
    ensure!(
        groups.len() == 34,
        "expected 34 feature groups, got {}",
        groups.len()
    );

    let mut group_ids = BTreeSet::new();
    let mut item_names = BTreeSet::new();
    for fg in groups {
        ensure!(
            group_ids.insert(fg.id),
            "duplicate feature group id {}",
            fg.id
        );
        ensure!(!fg.items.is_empty(), "feature group {} has 0 items", fg.id);
        for it in fg.items {
            ensure!(
                item_names.insert(it.name),
                "duplicate constituent item name {:?}",
                it.name
            );
            ensure!(
                it.group_id == fg.id,
                "item {:?} group_id {:?} != {:?}",
                it.name,
                it.group_id,
                fg.id
            );
        }
    }
    ensure!(
        item_names.len() == 236,
        "expected 236 unique items, got {}",
        item_names.len()
    );

    let checks = catalog_checks();
    ensure!(
        checks.len() >= 356,
        "expected >= 356 checks, got {}",
        checks.len()
    );
    ensure!(
        checks.len() == 396,
        "expected 396 checks, got {}",
        checks.len()
    );

    let mut check_ids = BTreeSet::new();
    let mut t1 = 0usize;
    let mut t2 = 0usize;
    let mut t3 = 0usize;
    let mut t4 = 0usize;
    for chk in checks {
        ensure!(check_ids.insert(chk.id), "duplicate check id {}", chk.id);
        match chk.tier {
            Tier::Tier1 => t1 += 1,
            Tier::Tier2 => t2 += 1,
            Tier::Tier3 => t3 += 1,
            Tier::Tier4 => t4 += 1,
        }
    }
    ensure!(t1 == 170, "expected 170 Tier 1 checks, got {t1}");
    ensure!(t2 == 170, "expected 170 Tier 2 checks, got {t2}");
    ensure!(t3 == 37, "expected 37 Tier 3 checks, got {t3}");
    ensure!(t4 == 19, "expected 19 Tier 4 checks, got {t4}");

    Ok(())
}
