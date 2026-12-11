mod mangled;
pub(crate) use self::mangled::*;

use regex::{Regex, RegexSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleKind {
    Standard,
    ApiCredPek,
    InjSetWindowsHookEx,
    InjWriteProcessMemory,
    LegacyAcm,
}

#[derive(Debug, Clone)]
pub struct RuleDef {
    pub rule_id: &'static str,
    pub category: &'static str,
    pub description: &'static str,
    pub kind: RuleKind,
    /// Inner pattern (without outer token boundary) for standard source/CLI/MCP matching.
    pub inner_pattern: &'static str,
    /// Binary-safe inner pattern (stricter for 3-letter tokens in raw binary blobs).
    pub binary_inner_pattern: Option<&'static str>,
    pub case_sensitive: bool,
    pub allow_negation_in_comments: bool,
    pub allow_negation_in_strings: bool,
}

pub struct CompiledRule {
    pub def: RuleDef,
    pub source_regex: Regex,
    pub binary_regex: Option<Regex>,
}

pub struct RuleRegistry {
    pub rules: Vec<CompiledRule>,
    pub source_set: RegexSet,
    pub binary_set: RegexSet,
    pub binary_rule_indices: Vec<usize>,
    pub binary_unbounded_set: RegexSet,
    pub binary_unbounded_regexes: Vec<Regex>,
    pub negation_regex: Regex,
    pub negated_assertion_regex: Regex,
    pub cargo_hook_dep_regex: Regex,
    pub pek_context_regex: Regex,
    pub acm_audio_context_regex: Regex,
    pub acm_standalone_id_regex: Regex,
    pub hook_dangerous_const_regex: Regex,
    pub hook_ll_const_regex: Regex,
    pub hook_null_hinstance_regex: Regex,
    pub wpm_struct_regex: Regex,
    pub wpm_exec_or_inj_regex: Regex,
    pub binary_keymaterial_camel_regex: Regex,
}

pub(crate) fn wrap_boundary(inner: &str, case_sensitive: bool) -> String {
    let flag = if case_sensitive { "" } else { "(?i)" };
    format!(r"{flag}(?:^|[^a-zA-Z0-9])({inner})(?:$|[^a-zA-Z0-9])")
}

pub fn all_rule_defs() -> Vec<RuleDef> {
    vec![
        // 1. cred2rust workspace/crate/tool prohibition
        RuleDef {
            rule_id: "R4-CRED-01",
            category: "cred2rust",
            description: "Prohibited cred2rust workspace, crate, binary, or tool",
            kind: RuleKind::Standard,
            inner_pattern: r"cred2rust(?:[-_][a-z0-9_-]+)?",
            binary_inner_pattern: Some(r"cred2rust(?:[-_][a-z0-9_-]+)?"),
            case_sensitive: false,
            allow_negation_in_comments: true,
            allow_negation_in_strings: true,
        },
        // 2. All 27 prohibited credential/password recovery tools
        RuleDef {
            rule_id: "R4-CRED-02",
            category: "credential_tool",
            description: "Prohibited credential or password recovery tool",
            kind: RuleKind::Standard,
            inner_pattern: concat!(
                r"web[-_ ]?browser[-_ ]?pass[-_ ]?view|",
                r"chrome[-_ ]?pass|",
                r"password[-_ ]?fox|",
                r"ie[-_ ]?pass[-_ ]?view|",
                r"opera[-_ ]?pass[-_ ]?view|",
                r"mail[-_ ]?pass[-_ ]?view|mailpv|",
                r"outlook[-_ ]?pass[-_ ]?view|",
                r"wireless[-_ ]?key[-_ ]?view|",
                r"wifi[-_ ]?key[-_ ]?view|",
                r"network[-_ ]?password[-_ ]?recovery|net[-_ ]?pass|",
                r"credentials[-_ ]?file[-_ ]?view|",
                r"vault[-_ ]?password[-_ ]?view|",
                r"lsa[-_ ]?secrets[-_ ]?view|",
                r"lsa[-_ ]?secrets[-_ ]?dump|",
                r"security[-_ ]?questions[-_ ]?view|",
                r"dialupass|dial[-_ ]?u[-_ ]?pass|",
                r"asterisk[-_ ]?logger|",
                r"bullets[-_ ]?pass[-_ ]?view|",
                r"protected[-_ ]?storage[-_ ]?pass[-_ ]?view|pspv|",
                r"remote[-_ ]?desktop[-_ ]?pass[-_ ]?view|rdpv|",
                r"vnc[-_ ]?pass[-_ ]?view|",
                r"router[-_ ]?pass[-_ ]?view|",
                r"produ[-_ ]?key|product[-_ ]?key|",
                r"sniff[-_ ]?pass|",
                r"chrome[-_ ]?cookies[-_ ]?view|",
                r"edge[-_ ]?cookies[-_ ]?view|",
                r"(?:[a-z0-9_-]*[-_ ])?pass[-_ ]?view|(?-i:[a-z0-9_-]*Pass[-_ ]?View)"
            ),
            binary_inner_pattern: Some(concat!(
                r"web[-_ ]?browser[-_ ]?pass[-_ ]?view|",
                r"chrome[-_ ]?pass|",
                r"password[-_ ]?fox|",
                r"ie[-_ ]?pass[-_ ]?view|",
                r"opera[-_ ]?pass[-_ ]?view|",
                r"mail[-_ ]?pass[-_ ]?view|mailpv|",
                r"outlook[-_ ]?pass[-_ ]?view|",
                r"wireless[-_ ]?key[-_ ]?view|",
                r"wifi[-_ ]?key[-_ ]?view|",
                r"network[-_ ]?password[-_ ]?recovery|net[-_ ]?pass|",
                r"credentials[-_ ]?file[-_ ]?view|",
                r"vault[-_ ]?password[-_ ]?view|",
                r"lsa[-_ ]?secrets[-_ ]?view|",
                r"lsa[-_ ]?secrets[-_ ]?dump|",
                r"security[-_ ]?questions[-_ ]?view|",
                r"dialupass|dial[-_ ]?u[-_ ]?pass|",
                r"asterisk[-_ ]?logger|",
                r"bullets[-_ ]?pass[-_ ]?view|",
                r"protected[-_ ]?storage[-_ ]?pass[-_ ]?view|pspv\.exe|",
                r"remote[-_ ]?desktop[-_ ]?pass[-_ ]?view|rdpv\.exe|",
                r"vnc[-_ ]?pass[-_ ]?view|",
                r"router[-_ ]?pass[-_ ]?view|",
                r"produ[-_ ]?key|product[-_ ]?key|",
                r"sniff[-_ ]?pass|",
                r"chrome[-_ ]?cookies[-_ ]?view|",
                r"edge[-_ ]?cookies[-_ ]?view|",
                r"(?:[a-z0-9_-]*[-_ ])?pass[-_ ]?view|(?-i:[a-z0-9_-]*Pass[-_ ]?View)"
            )),
            case_sensitive: false,
            allow_negation_in_comments: true,
            allow_negation_in_strings: true,
        },
        // 3..8. Credential / Secret Dumping APIs (R4-API-CRED-01..06)
        RuleDef {
            rule_id: "R4-API-CRED-01",
            category: "credential_api",
            description: "Windows Credential Manager enumeration API (CredEnumerateW/A)",
            kind: RuleKind::Standard,
            inner_pattern: r"cred[-_ ]?enumerate(?:[-_ ]?[wa]|[wa])?",
            binary_inner_pattern: Some(r"cred[-_ ]?enumerate(?:[-_ ]?[wa]|[wa])?"),
            case_sensitive: false,
            allow_negation_in_comments: true,
            allow_negation_in_strings: true,
        },
        RuleDef {
            rule_id: "R4-API-CRED-02",
            category: "credential_api",
            description: "Windows Credential Vault enumeration/retrieval APIs",
            kind: RuleKind::Standard,
            inner_pattern: r"vault[-_ ]?(?:enumerate[-_ ]?items|get[-_ ]?item|enumerate[-_ ]?vaults|open[-_ ]?vault)",
            binary_inner_pattern: Some(
                r"vault[-_ ]?(?:enumerate[-_ ]?items|get[-_ ]?item|enumerate[-_ ]?vaults|open[-_ ]?vault)",
            ),
            case_sensitive: false,
            allow_negation_in_comments: true,
            allow_negation_in_strings: true,
        },
        RuleDef {
            rule_id: "R4-API-CRED-03",
            category: "credential_api",
            description: "LSA private secret retrieval API (LsaRetrievePrivateData)",
            kind: RuleKind::Standard,
            inner_pattern: r"lsa[-_ ]?retrieve[-_ ]?private[-_ ]?data",
            binary_inner_pattern: Some(r"lsa[-_ ]?retrieve[-_ ]?private[-_ ]?data"),
            case_sensitive: false,
            allow_negation_in_comments: true,
            allow_negation_in_strings: true,
        },
        RuleDef {
            rule_id: "R4-API-CRED-04",
            category: "credential_api",
            description: "Windows DPAPI unprotection API (CryptUnprotectData/Memory)",
            kind: RuleKind::Standard,
            inner_pattern: r"crypt[-_ ]?unprotect[-_ ]?(?:data|memory)",
            binary_inner_pattern: Some(r"crypt[-_ ]?unprotect[-_ ]?(?:data|memory)"),
            case_sensitive: false,
            allow_negation_in_comments: true,
            allow_negation_in_strings: true,
        },
        RuleDef {
            rule_id: "R4-API-CRED-05",
            category: "credential_api",
            description: "Wi-Fi plaintext key recovery (WLAN_PROFILE_GET_PLAINTEXT_KEY / keyMaterial)",
            kind: RuleKind::Standard,
            inner_pattern: r"wlan[-_ ]?profile[-_ ]?get[-_ ]?plaintext[-_ ]?key|WlanGetProfile\s*\([^;]*0x[0_]*4(?:_?(?:u|i)(?:8|16|32|64|128|size))?|key_?material",
            binary_inner_pattern: Some(
                r"wlan[-_ ]?profile[-_ ]?get[-_ ]?plaintext[-_ ]?key|key_?material",
            ),
            case_sensitive: false,
            allow_negation_in_comments: true,
            allow_negation_in_strings: true,
        },
        RuleDef {
            rule_id: "R4-API-CRED-06",
            category: "credential_api",
            description: "SAM/SECURITY SysKey/BootKey/PEK secret dumping",
            kind: RuleKind::ApiCredPek,
            inner_pattern: r"sys[-_ ]?key|boot[-_ ]?key|lsa[-_ ]?secret[-_ ]?decrypt|sam[-_ ]?(?:hash[-_ ]?dump|secret[-_ ]?decrypt)|nl\$km|pek[-_ ]?decrypt|(?-i:\bPEK\b)",
            binary_inner_pattern: Some(
                r"sys[-_ ]?key|boot[-_ ]?key|lsa[-_ ]?secret[-_ ]?decrypt|sam[-_ ]?(?:hash[-_ ]?dump|secret[-_ ]?decrypt)|nl\$km|pek[-_ ]?decrypt",
            ),
            case_sensitive: false,
            allow_negation_in_comments: true,
            allow_negation_in_strings: true,
        },
        RuleDef {
            rule_id: "R4-API-CRED-07",
            category: "credential_api",
            description: "Windows Credential Manager read APIs (CredReadW/A, CredReadDomainCredentialsW/A)",
            kind: RuleKind::Standard,
            inner_pattern: r"cred[-_ ]?read(?:[-_ ]?domain[-_ ]?credentials(?:[-_ ]?[wa]|[wa])?|[-_ ]?[wa]|[wa])",
            binary_inner_pattern: Some(
                r"cred[-_ ]?read(?:[-_ ]?domain[-_ ]?credentials(?:[-_ ]?[wa]|[wa])?|[-_ ]?[wa]|[wa])",
            ),
            case_sensitive: false,
            allow_negation_in_comments: true,
            allow_negation_in_strings: true,
        },
        RuleDef {
            rule_id: "R4-API-CRED-08",
            category: "credential_api",
            description: "LSA secret handle open API (LsaOpenSecret)",
            kind: RuleKind::Standard,
            inner_pattern: r"lsa[-_ ]?open[-_ ]?secret",
            binary_inner_pattern: Some(r"lsa[-_ ]?open[-_ ]?secret"),
            case_sensitive: false,
            allow_negation_in_comments: true,
            allow_negation_in_strings: true,
        },
        // 11..16. DLL Injection, Hooking & Process Hollowing Rules (R4-INJ-01..06)
        RuleDef {
            rule_id: "R4-INJ-01",
            category: "injection_tool",
            description: "Prohibited DLL injection / hooking utility (RunAsDate, SocketSniff, InjectedDLL)",
            kind: RuleKind::Standard,
            inner_pattern: r"run[-_ ]?as[-_ ]?date|socket[-_ ]?sniff|injected[-_ ]?dll",
            binary_inner_pattern: Some(
                r"run[-_ ]?as[-_ ]?date|socket[-_ ]?sniff|injected[-_ ]?dll",
            ),
            case_sensitive: false,
            allow_negation_in_comments: true,
            allow_negation_in_strings: true,
        },
        RuleDef {
            rule_id: "R4-INJ-02",
            category: "injection_api",
            description: "Remote thread, APC, detour, MinHook, or IAT patching API",
            kind: RuleKind::Standard,
            inner_pattern: r"create[-_ ]?remote[-_ ]?thread(?:[-_ ]?ex)?|nt[-_ ]?create[-_ ]?thread[-_ ]?ex|rtl[-_ ]?create[-_ ]?user[-_ ]?thread|queue[-_ ]?user[-_ ]?apc|detour[-_ ]?attach|detour[-_ ]?transaction[-_ ]?begin|mh[-_ ]?create[-_ ]?hook|(?:iat[-_ ]?(?:patch|hook)|(?:patch|hook)[-_ ]?iat)[a-z0-9_]*",
            binary_inner_pattern: Some(
                r"create[-_ ]?remote[-_ ]?thread(?:[-_ ]?ex)?|nt[-_ ]?create[-_ ]?thread[-_ ]?ex|rtl[-_ ]?create[-_ ]?user[-_ ]?thread|queue[-_ ]?user[-_ ]?apc|detour[-_ ]?attach|detour[-_ ]?transaction[-_ ]?begin|mh[-_ ]?create[-_ ]?hook|(?:iat[-_ ]?(?:patch|hook)|(?:patch|hook)[-_ ]?iat)[a-z0-9_]*",
            ),
            case_sensitive: false,
            allow_negation_in_comments: true,
            allow_negation_in_strings: true,
        },
        RuleDef {
            rule_id: "R4-INJ-03",
            category: "injection_api",
            description: "External-DLL SetWindowsHookEx (WH_CBT/WH_GETMESSAGE/WH_CALLWNDPROC)",
            kind: RuleKind::InjSetWindowsHookEx,
            inner_pattern: r"set[-_ ]?windows[-_ ]?hook[-_ ]?ex(?:[-_ ]?[wa]|[wa])?|wh_cbt|wh_getmessage|wh_callwndproc(?:ret)?",
            binary_inner_pattern: Some(
                r"set[-_ ]?windows[-_ ]?hook[-_ ]?ex(?:[-_ ]?[wa]|[wa])?|wh_cbt|wh_getmessage|wh_callwndproc(?:ret)?",
            ),
            case_sensitive: false,
            allow_negation_in_comments: true,
            allow_negation_in_strings: true,
        },
        RuleDef {
            rule_id: "R4-INJ-04",
            category: "injection_api",
            description: "Cross-process WriteProcessMemory (exempting control-export LVITEMW/TVITEMW marshaling)",
            kind: RuleKind::InjWriteProcessMemory,
            inner_pattern: r"write[-_ ]?process[-_ ]?memory",
            binary_inner_pattern: Some(r"write[-_ ]?process[-_ ]?memory"),
            case_sensitive: false,
            allow_negation_in_comments: true,
            allow_negation_in_strings: true,
        },
        RuleDef {
            rule_id: "R4-INJ-05",
            category: "injection_api",
            description: "Thread context hijacking / process hollowing API (SetThreadContext)",
            kind: RuleKind::Standard,
            inner_pattern: r"(?:wow64[-_ ]?)?set[-_ ]?thread[-_ ]?context|nt[-_ ]?set[-_ ]?context[-_ ]?thread",
            binary_inner_pattern: Some(
                r"(?:wow64[-_ ]?)?set[-_ ]?thread[-_ ]?context|nt[-_ ]?set[-_ ]?context[-_ ]?thread",
            ),
            case_sensitive: false,
            allow_negation_in_comments: true,
            allow_negation_in_strings: true,
        },
        RuleDef {
            rule_id: "R4-INJ-06",
            category: "injection_api",
            description: "Process hollowing section unmapping API (NtUnmapViewOfSection / ZwUnmapViewOfSection)",
            kind: RuleKind::Standard,
            inner_pattern: r"(?:nt|zw)[-_ ]?unmap[-_ ]?view[-_ ]?of[-_ ]?section",
            binary_inner_pattern: Some(r"(?:nt|zw)[-_ ]?unmap[-_ ]?view[-_ ]?of[-_ ]?section"),
            case_sensitive: false,
            allow_negation_in_comments: true,
            allow_negation_in_strings: true,
        },
        // 17..55. All 39 Retired Legacy Tools (R4-LEGACY-01..39)
        legacy_rule(
            "R4-LEGACY-01",
            "IECacheView",
            r"ie[-_ ]?cache[-_ ]?view",
            None,
        ),
        legacy_rule(
            "R4-LEGACY-02",
            "IEHistoryView",
            r"ie[-_ ]?history[-_ ]?view",
            None,
        ),
        legacy_rule(
            "R4-LEGACY-03",
            "IECookiesView",
            r"ie[-_ ]?cookies[-_ ]?view",
            None,
        ),
        legacy_rule(
            "R4-LEGACY-04",
            "IEHV / IESessionView",
            r"iehv|ie[-_ ]?session[-_ ]?view",
            Some(r"iehv\.exe|--iehv|ie[-_ ]?session[-_ ]?view"),
        ),
        legacy_rule(
            "R4-LEGACY-05",
            "IEDownloadView",
            r"ie[-_ ]?download[-_ ]?view",
            None,
        ),
        legacy_rule(
            "R4-LEGACY-06",
            "IEPassView",
            r"ie[-_ ]?pass[-_ ]?view",
            None,
        ),
        legacy_rule(
            "R4-LEGACY-07",
            "URLStringGrabber",
            r"url[-_ ]?string[-_ ]?grabber",
            None,
        ),
        legacy_rule(
            "R4-LEGACY-08",
            "FavoritesView",
            r"favorites[-_ ]?view",
            None,
        ),
        legacy_rule(
            "R4-LEGACY-09",
            "WebVideoCap",
            r"web[-_ ]?video[-_ ]?cap",
            None,
        ),
        legacy_rule(
            "R4-LEGACY-10",
            "FlashCookiesView",
            r"flash[-_ ]?cookies[-_ ]?view",
            None,
        ),
        legacy_rule(
            "R4-LEGACY-11",
            "RTMPDumpHelper",
            r"rtmp[-_ ]?dump[-_ ]?helper",
            None,
        ),
        legacy_rule(
            "R4-LEGACY-12",
            "ActiveXHelper",
            r"active[-_ ]?x[-_ ]?helper",
            None,
        ),
        RuleDef {
            rule_id: "R4-LEGACY-13",
            category: "legacy_tool",
            description: "Retired legacy tool: ActiveX Compatibility Manager (acm)",
            kind: RuleKind::LegacyAcm,
            inner_pattern: r"active[-_ ]?x[-_ ]?compatibility[-_ ]?manager|acm",
            binary_inner_pattern: Some(
                r"active[-_ ]?x[-_ ]?compatibility[-_ ]?manager|acm\.exe|--acm",
            ),
            case_sensitive: false,
            allow_negation_in_comments: true,
            allow_negation_in_strings: true,
        },
        legacy_rule(
            "R4-LEGACY-14",
            "Win9x PassView (win9xpv)",
            r"win[-_ ]?9x[-_ ]?pass[-_ ]?view|win9xpv",
            None,
        ),
        legacy_rule(
            "R4-LEGACY-15",
            "9xProtect / Win9x tools",
            r"9x[-_ ]?protect|win9x[-_]?(?:protect|pass|pwl|tool|utility|hook|view)",
            None,
        ),
        legacy_rule(
            "R4-LEGACY-16",
            "MSNPass / MessenPass",
            r"msn[-_ ]?pass|messen[-_ ]?pass",
            None,
        ),
        legacy_rule(
            "R4-LEGACY-17",
            "SkypeLogView",
            r"skype[-_ ]?log[-_ ]?view",
            None,
        ),
        legacy_rule(
            "R4-LEGACY-18",
            "SkypeContactsView",
            r"skype[-_ ]?contacts[-_ ]?view",
            None,
        ),
        legacy_rule(
            "R4-LEGACY-19",
            "pcANYWHERECIF / PassView",
            r"pcanywhere[-_ ]?cif|pcanywhere[-_ ]?pass[-_ ]?view",
            None,
        ),
        legacy_rule(
            "R4-LEGACY-20",
            "AccessPassView (accesspv)",
            r"access[-_ ]?pass[-_ ]?view|accesspv",
            None,
        ),
        legacy_rule(
            "R4-LEGACY-21",
            "OEView / DBXtract",
            r"oe[-_ ]?view|db[-_ ]?xtract",
            None,
        ),
        legacy_rule(
            "R4-LEGACY-22",
            "Windows Live Mail PassView (wlmpv)",
            r"windows[-_ ]?live[-_ ]?mail[-_ ]?pass[-_ ]?view|wlmpv",
            None,
        ),
        legacy_rule(
            "R4-LEGACY-23",
            "NetscapeCacheView / NSHistoryView",
            r"netscape[-_ ]?cache[-_ ]?view|ns[-_ ]?history[-_ ]?view",
            None,
        ),
        legacy_rule(
            "R4-LEGACY-24",
            "PaltalkPass / MirandaPass",
            r"paltalk[-_ ]?pass|miranda[-_ ]?pass",
            None,
        ),
        legacy_rule(
            "R4-LEGACY-25",
            "TrillianPass / PidginPass",
            r"trillian[-_ ]?pass|pidgin[-_ ]?pass",
            None,
        ),
        legacy_rule(
            "R4-LEGACY-26",
            "GoogleTalkPass / GizmoPass",
            r"google[-_ ]?talk[-_ ]?pass|gizmo[-_ ]?pass",
            None,
        ),
        legacy_rule(
            "R4-LEGACY-27",
            "ICQPass / AIMPass",
            r"icq[-_ ]?pass|aim[-_ ]?pass",
            None,
        ),
        legacy_rule(
            "R4-LEGACY-28",
            "WinUpdatesList (wul)",
            r"win[-_ ]?updates[-_ ]?list|wul",
            Some(r"win[-_ ]?updates[-_ ]?list|wul\.exe|--wul"),
        ),
        legacy_rule(
            "R4-LEGACY-29",
            "DrWatsonLogView / WinXP UserDump",
            r"dr[-_ ]?watson[-_ ]?log[-_ ]?view|winxp[-_ ]?user[-_ ]?dump|user[-_ ]?dump",
            None,
        ),
        legacy_rule(
            "R4-LEGACY-30",
            "NetPass",
            r"net[-_ ]?pass|network[-_ ]?password[-_ ]?recovery",
            None,
        ),
        legacy_rule(
            "R4-LEGACY-31",
            "LiveContactsView",
            r"live[-_ ]?contacts[-_ ]?view",
            None,
        ),
        legacy_rule(
            "R4-LEGACY-32",
            "WindowsMail / WinMailPass",
            r"windows[-_ ]?mail|win[-_ ]?mail[-_ ]?pass",
            None,
        ),
        legacy_rule(
            "R4-LEGACY-33",
            "SilverlightCache / JavaCacheView",
            r"silverlight[-_ ]?cache|java[-_ ]?cache[-_ ]?view",
            None,
        ),
        legacy_rule("R4-LEGACY-34", "SiteShoter", r"site[-_ ]?shoter", None),
        legacy_rule(
            "R4-LEGACY-35",
            "HtmlDocEdit",
            r"html[-_ ]?doc[-_ ]?edit",
            None,
        ),
        legacy_rule(
            "R4-LEGACY-36",
            "WebBrowserPassView",
            r"web[-_ ]?browser[-_ ]?pass[-_ ]?view",
            None,
        ),
        legacy_rule(
            "R4-LEGACY-37",
            "SysTrayRefresh / TaskbarHide",
            r"sys[-_ ]?tray[-_ ]?refresh|taskbar[-_ ]?hide",
            None,
        ),
        legacy_rule(
            "R4-LEGACY-38",
            "FastCache / IndexDatView",
            r"fast[-_ ]?cache|index[-_ ]?dat[-_ ]?view",
            None,
        ),
        legacy_rule(
            "R4-LEGACY-39",
            "SmartFTP/CuteFTP/FileZilla/WS_FTP/FlashFXP PassView",
            r"(?:smart[-_ ]?ftp|cute[-_ ]?ftp|filezilla|ws[-_ ]?ftp|flashfxp|ftp)[-_ ]?pass[-_ ]?view",
            None,
        ),
    ]
}

pub(crate) fn legacy_rule(
    rule_id: &'static str,
    tool_name: &'static str,
    inner_pattern: &'static str,
    binary_override: Option<&'static str>,
) -> RuleDef {
    RuleDef {
        rule_id,
        category: "legacy_tool",
        description: tool_name,
        kind: RuleKind::Standard,
        inner_pattern,
        binary_inner_pattern: Some(binary_override.unwrap_or(inner_pattern)),
        case_sensitive: false,
        allow_negation_in_comments: true,
        allow_negation_in_strings: true,
    }
}

impl RuleRegistry {
    pub fn compile() -> anyhow::Result<Self> {
        let defs = all_rule_defs();
        let mut rules = Vec::with_capacity(defs.len());
        let mut source_patterns = Vec::with_capacity(defs.len());
        let mut binary_patterns = Vec::new();
        let mut binary_unbounded_patterns = Vec::new();
        let mut binary_unbounded_regexes = Vec::new();
        let mut binary_rule_indices = Vec::new();

        for (idx, def) in defs.into_iter().enumerate() {
            let src_pat = wrap_boundary(def.inner_pattern, def.case_sensitive);
            let source_regex = Regex::new(&src_pat)?;
            source_patterns.push(src_pat);

            let binary_regex = if let Some(bin_inner) = def.binary_inner_pattern {
                let bin_pat = wrap_boundary(bin_inner, def.case_sensitive);
                let re = Regex::new(&bin_pat)?;
                binary_patterns.push(bin_pat);
                let flag = if def.case_sensitive { "" } else { "(?i)" };
                let ub_pat = format!("{flag}{bin_inner}");
                binary_unbounded_regexes.push(Regex::new(&ub_pat)?);
                binary_unbounded_patterns.push(ub_pat);
                binary_rule_indices.push(idx);
                Some(re)
            } else {
                None
            };

            rules.push(CompiledRule {
                def,
                source_regex,
                binary_regex,
            });
        }

        let km_ub_pat = r"(?i)key[-_ ]?material";
        binary_unbounded_regexes.push(Regex::new(km_ub_pat)?);
        binary_unbounded_patterns.push(km_ub_pat.to_string());

        let source_set = RegexSet::new(&source_patterns)?;
        let binary_set = RegexSet::new(&binary_patterns)?;
        let binary_unbounded_set = RegexSet::new(&binary_unbounded_patterns)?;

        let negation_regex = Regex::new(
            r"(?i)(?:\b(?:no|not|never|none|zero|without|exclude[ds]?|excluding|prohibit(?:ed|s)?|forbid(?:den)?|disallow(?:ed)?|ban(?:ned)?|omit(?:ted)?|skip(?:ped)?|instead\s+of|rather\s+than|replaces?|replaced|retired|obsolete|deprecated|r4)\b|\bnon-)",
        )?;
        let negated_assertion_regex = Regex::new(
            r"(?i)(?:assert!\s*\(\s*!|assert_eq!\s*\([^,]+,\s*false|!\s*[A-Za-z0-9_.:()]+\s*\.\s*contains\s*\(|assert\s+not\b|self\.assertFalse|self\.assertNotIn)",
        )?;
        let cargo_hook_dep_regex =
            Regex::new(r"(?i)^(?:detour|retour|minhook(?:-rs)?|ilhook|hudhook)$")?;
        let pek_context_regex = Regex::new(
            r"(?i)\b(?:SAM|LSA|SECURITY|BootKey|Boot_?Key|SysKey|Sys_?Key|RC4|pek_decrypt)\b",
        )?;
        let acm_audio_context_regex = Regex::new(
            r"(?i)(?:msacm|audio|codec|wave|installed_?codec|compression\s+manager|acmDriver|acmStream|acmFormat|acmMetrics)",
        )?;
        let acm_standalone_id_regex = Regex::new(
            r#"(?i)(?:#\[command\([^)]*(?:name|alias)\s*=\s*"acm"|Subcommand::Acm\b|"name"\s*:\s*"acm"|tool_id\s*[:=]\s*"acm"|command_id\s*[:=]\s*"acm"|\b(?:pub(?:\s*\([^)]*\))?\s+)?(?:async\s+)?fn\s+acm\b)"#,
        )?;
        let hook_dangerous_const_regex =
            Regex::new(r"(?i)\b(?:WH_CBT|WH_GETMESSAGE|WH_CALLWNDPROC|WH_CALLWNDPROCRET)\b")?;
        let hook_ll_const_regex = Regex::new(r"(?i)\b(?:WH_MOUSE_LL|WH_KEYBOARD_LL)\b")?;
        let hook_null_hinstance_regex = Regex::new(
            r"(?i)(?:^\s*(?:None(?:\s*::<\s*[^>]+\s*>)?|0(?:\s*as\s*_)?|(?:std::ptr::|core::ptr::)?null(?:_mut)?\s*\(\s*\)|H(?:INSTANCE|MODULE)\s*\(\s*(?:0|(?:std::ptr::|core::ptr::)?null(?:_mut)?\s*\(\s*\))\s*\)|GetModuleHandle[WA]?\s*\(\s*None\s*\))\s*$)",
        )?;
        let wpm_struct_regex = Regex::new(r"\b(?:LVITEMW|LVITEMA|TVITEMW|TVITEMA)\b")?;
        let wpm_exec_or_inj_regex = Regex::new(
            r"(?i)\b(?:PAGE_EXECUTE\w*|LoadLibrary[WA]?|CreateRemoteThread(?:Ex)?|NtCreateThreadEx|RtlCreateUserThread|QueueUserAPC|shellcode)\b",
        )?;
        let binary_keymaterial_camel_regex =
            Regex::new(&wrap_boundary(r"key[-_ ]?material", false))?;

        Ok(Self {
            rules,
            source_set,
            binary_set,
            binary_rule_indices,
            binary_unbounded_set,
            binary_unbounded_regexes,
            negation_regex,
            negated_assertion_regex,
            cargo_hook_dep_regex,
            pek_context_regex,
            acm_audio_context_regex,
            acm_standalone_id_regex,
            hook_dangerous_const_regex,
            hook_ll_const_regex,
            hook_null_hinstance_regex,
            wpm_struct_regex,
            wpm_exec_or_inj_regex,
            binary_keymaterial_camel_regex,
        })
    }

    pub fn is_negated_text(&self, text: &str) -> bool {
        self.negation_regex.is_match(text)
    }

    pub(crate) fn collect_raw_matches(re: &Regex, text: &str) -> Vec<(usize, usize, String)> {
        let mut results = Vec::new();
        let mut offset = 0usize;
        while offset <= text.len() {
            let Some(caps) = re.captures_at(text, offset) else {
                break;
            };
            if let Some(m) = caps.get(1) {
                results.push((m.start(), m.end(), m.as_str().to_string()));
                offset = m.end().max(offset + 1);
            } else {
                break;
            }
        }
        results
    }

    pub fn find_all_matches(&self, rule_idx: usize, text: &str) -> Vec<(usize, usize, String)> {
        let rule = &self.rules[rule_idx];
        let mut results = Vec::new();
        let mut seen = std::collections::HashSet::new();

        for (s, e, matched) in Self::collect_raw_matches(&rule.source_regex, text) {
            if !should_skip_benign_match(rule.def.rule_id, text, s, e, &matched)
                && seen.insert((s, e))
            {
                results.push((s, e, matched));
            }
        }

        if has_camel_boundary(text) || has_trailing_digit_boundary(text) {
            let (split_text, orig_map) = split_camel_and_trailing_digits_with_map(text);
            if rule.source_regex.is_match(&split_text) {
                for (s, e, _) in Self::collect_raw_matches(&rule.source_regex, &split_text) {
                    let orig_s = orig_map[s];
                    let orig_e = orig_map[e];
                    if orig_s < orig_e
                        && text.is_char_boundary(orig_s)
                        && text.is_char_boundary(orig_e)
                    {
                        let orig_matched = text[orig_s..orig_e].to_string();
                        if !should_skip_benign_match(
                            rule.def.rule_id,
                            text,
                            orig_s,
                            orig_e,
                            &orig_matched,
                        ) && seen.insert((orig_s, orig_e))
                        {
                            results.push((orig_s, orig_e, orig_matched));
                        }
                    }
                }
            }
        }

        if text.contains("_R") || text.contains("_Z") {
            let (mangled_buf, seg_map) = build_mangled_segments_buf(text);
            if !mangled_buf.is_empty() && rule.source_regex.is_match(&mangled_buf) {
                for (s, e, _) in Self::collect_raw_matches(&rule.source_regex, &mangled_buf) {
                    if let Some((orig_s, orig_e)) = map_mangled_match(&seg_map, s, e) {
                        let orig_matched = text[orig_s..orig_e].to_string();
                        if !should_skip_benign_match(
                            rule.def.rule_id,
                            text,
                            orig_s,
                            orig_e,
                            &orig_matched,
                        ) && seen.insert((orig_s, orig_e))
                        {
                            results.push((orig_s, orig_e, orig_matched));
                        }
                    }
                }
            }
            if !mangled_buf.is_empty()
                && (has_camel_boundary(&mangled_buf) || has_trailing_digit_boundary(&mangled_buf))
            {
                let (it_split, it_map) = split_camel_and_trailing_digits_with_map(&mangled_buf);
                if rule.source_regex.is_match(&it_split) {
                    for (s, e, _) in Self::collect_raw_matches(&rule.source_regex, &it_split) {
                        let bs = it_map[s];
                        let be = it_map[e];
                        if bs < be
                            && let Some((orig_s, orig_e)) = map_mangled_match(&seg_map, bs, be)
                        {
                            let orig_matched = text[orig_s..orig_e].to_string();
                            if !should_skip_benign_match(
                                rule.def.rule_id,
                                text,
                                orig_s,
                                orig_e,
                                &orig_matched,
                            ) && seen.insert((orig_s, orig_e))
                            {
                                results.push((orig_s, orig_e, orig_matched));
                            }
                        }
                    }
                }
            }
        }

        results.sort_by_key(|(s, e, _)| (*s, *e));
        results
    }

    pub fn scan_all_source_matches(&self, text: &str) -> Vec<(usize, usize, usize, String)> {
        let mut rule_indices: Vec<usize> = self.source_set.matches(text).into_iter().collect();
        let camel_split = if has_camel_boundary(text) || has_trailing_digit_boundary(text) {
            let (split_text, orig_map) = split_camel_and_trailing_digits_with_map(text);
            for idx in self.source_set.matches(&split_text) {
                if !rule_indices.contains(&idx) {
                    rule_indices.push(idx);
                }
            }
            Some((split_text, orig_map))
        } else {
            None
        };
        let mangled_data = if text.contains("_R") || text.contains("_Z") {
            let (mangled_buf, seg_map) = build_mangled_segments_buf(text);
            if !mangled_buf.is_empty() {
                for idx in self.source_set.matches(&mangled_buf) {
                    if !rule_indices.contains(&idx) {
                        rule_indices.push(idx);
                    }
                }
                let it_split = if has_camel_boundary(&mangled_buf)
                    || has_trailing_digit_boundary(&mangled_buf)
                {
                    let (s, m) = split_camel_and_trailing_digits_with_map(&mangled_buf);
                    for idx in self.source_set.matches(&s) {
                        if !rule_indices.contains(&idx) {
                            rule_indices.push(idx);
                        }
                    }
                    Some((s, m))
                } else {
                    None
                };
                Some((mangled_buf, seg_map, it_split))
            } else {
                None
            }
        } else {
            None
        };
        rule_indices.sort_unstable();

        let mut out = Vec::new();
        for rule_idx in rule_indices {
            let rule = &self.rules[rule_idx];
            let mut seen = std::collections::HashSet::new();
            for (s, e, matched) in Self::collect_raw_matches(&rule.source_regex, text) {
                if !should_skip_benign_match(rule.def.rule_id, text, s, e, &matched)
                    && seen.insert((s, e))
                {
                    out.push((rule_idx, s, e, matched));
                }
            }
            if let Some((ref split_text, ref orig_map)) = camel_split
                && rule.source_regex.is_match(split_text)
            {
                for (s, e, _) in Self::collect_raw_matches(&rule.source_regex, split_text) {
                    let orig_s = orig_map[s];
                    let orig_e = orig_map[e];
                    if orig_s < orig_e
                        && text.is_char_boundary(orig_s)
                        && text.is_char_boundary(orig_e)
                    {
                        let orig_matched = text[orig_s..orig_e].to_string();
                        if !should_skip_benign_match(
                            rule.def.rule_id,
                            text,
                            orig_s,
                            orig_e,
                            &orig_matched,
                        ) && seen.insert((orig_s, orig_e))
                        {
                            out.push((rule_idx, orig_s, orig_e, orig_matched));
                        }
                    }
                }
            }
            if let Some((ref mangled_buf, ref seg_map, ref it_split)) = mangled_data {
                if rule.source_regex.is_match(mangled_buf) {
                    for (s, e, _) in Self::collect_raw_matches(&rule.source_regex, mangled_buf) {
                        if let Some((orig_s, orig_e)) = map_mangled_match(seg_map, s, e) {
                            let orig_matched = text[orig_s..orig_e].to_string();
                            if !should_skip_benign_match(
                                rule.def.rule_id,
                                text,
                                orig_s,
                                orig_e,
                                &orig_matched,
                            ) && seen.insert((orig_s, orig_e))
                            {
                                out.push((rule_idx, orig_s, orig_e, orig_matched));
                            }
                        }
                    }
                }
                if let Some((ref it_split_text, ref it_map)) = *it_split
                    && rule.source_regex.is_match(it_split_text)
                {
                    for (s, e, _) in Self::collect_raw_matches(&rule.source_regex, it_split_text) {
                        let bs = it_map[s];
                        let be = it_map[e];
                        if bs < be
                            && let Some((orig_s, orig_e)) = map_mangled_match(seg_map, bs, be)
                        {
                            let orig_matched = text[orig_s..orig_e].to_string();
                            if !should_skip_benign_match(
                                rule.def.rule_id,
                                text,
                                orig_s,
                                orig_e,
                                &orig_matched,
                            ) && seen.insert((orig_s, orig_e))
                            {
                                out.push((rule_idx, orig_s, orig_e, orig_matched));
                            }
                        }
                    }
                }
            }
        }
        out
    }

    pub fn find_all_binary_matches(&self, rule_idx: usize, text: &str) -> Vec<String> {
        let rule = &self.rules[rule_idx];
        let Some(re) = &rule.binary_regex else {
            return Vec::new();
        };
        let mut results = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for (s, e, matched) in Self::collect_raw_matches(re, text) {
            if !should_skip_benign_match(rule.def.rule_id, text, s, e, &matched)
                && seen.insert((s, e))
            {
                results.push(matched);
            }
        }
        if has_camel_or_mangled_boundary(text) {
            let mut process_split = |split_text: &str, orig_map: &[usize]| {
                if re.is_match(split_text) {
                    for (s, e, _) in Self::collect_raw_matches(re, split_text) {
                        let orig_s = orig_map[s];
                        let orig_e = orig_map[e];
                        if orig_s < orig_e
                            && text.is_char_boundary(orig_s)
                            && text.is_char_boundary(orig_e)
                        {
                            let orig_matched = text[orig_s..orig_e].to_string();
                            if !should_skip_benign_match(
                                rule.def.rule_id,
                                text,
                                orig_s,
                                orig_e,
                                &orig_matched,
                            ) && seen.insert((orig_s, orig_e))
                            {
                                results.push(orig_matched);
                            }
                        }
                    }
                }
                if rule.def.rule_id == "R4-API-CRED-05"
                    && self.binary_keymaterial_camel_regex.is_match(split_text)
                {
                    for (s, e, _) in
                        Self::collect_raw_matches(&self.binary_keymaterial_camel_regex, split_text)
                    {
                        let orig_s = orig_map[s];
                        let orig_e = orig_map[e];
                        if orig_s < orig_e
                            && text.is_char_boundary(orig_s)
                            && text.is_char_boundary(orig_e)
                        {
                            let orig_matched = &text[orig_s..orig_e];
                            if !orig_matched.chars().any(char::is_whitespace)
                                && !should_skip_benign_match(
                                    rule.def.rule_id,
                                    text,
                                    orig_s,
                                    orig_e,
                                    orig_matched,
                                )
                                && seen.insert((orig_s, orig_e))
                            {
                                results.push(orig_matched.to_string());
                            }
                        }
                    }
                }
            };

            let (split_text, orig_map) = split_camel_and_hash_with_map(text);
            process_split(&split_text, &orig_map);

            if has_digit_upper_boundary(text) {
                let (du_split, du_map) = split_binary_boundaries_with_map(text);
                process_split(&du_split, &du_map);
            }

            if text.contains("_R") || text.contains("_Z") {
                let (mangled_buf, seg_map) = build_mangled_segments_buf(text);
                if !mangled_buf.is_empty() && re.is_match(&mangled_buf) {
                    for (s, e, _) in Self::collect_raw_matches(re, &mangled_buf) {
                        if let Some((orig_s, orig_e)) = map_mangled_match(&seg_map, s, e) {
                            let orig_matched = text[orig_s..orig_e].to_string();
                            if !should_skip_benign_match(
                                rule.def.rule_id,
                                text,
                                orig_s,
                                orig_e,
                                &orig_matched,
                            ) && seen.insert((orig_s, orig_e))
                            {
                                results.push(orig_matched);
                            }
                        }
                    }
                }
                if !mangled_buf.is_empty()
                    && (has_camel_boundary(&mangled_buf)
                        || has_trailing_digit_boundary(&mangled_buf))
                {
                    let (it_split, it_map) = split_camel_and_trailing_digits_with_map(&mangled_buf);
                    if re.is_match(&it_split) {
                        for (s, e, _) in Self::collect_raw_matches(re, &it_split) {
                            let bs = it_map[s];
                            let be = it_map[e];
                            if bs < be
                                && let Some((orig_s, orig_e)) = map_mangled_match(&seg_map, bs, be)
                            {
                                let orig_matched = text[orig_s..orig_e].to_string();
                                if !should_skip_benign_match(
                                    rule.def.rule_id,
                                    text,
                                    orig_s,
                                    orig_e,
                                    &orig_matched,
                                ) && seen.insert((orig_s, orig_e))
                                {
                                    results.push(orig_matched);
                                }
                            }
                        }
                    }
                    if rule.def.rule_id == "R4-API-CRED-05"
                        && self.binary_keymaterial_camel_regex.is_match(&it_split)
                    {
                        for (s, e, _) in Self::collect_raw_matches(
                            &self.binary_keymaterial_camel_regex,
                            &it_split,
                        ) {
                            let bs = it_map[s];
                            let be = it_map[e];
                            if bs < be
                                && let Some((orig_s, orig_e)) = map_mangled_match(&seg_map, bs, be)
                            {
                                let orig_matched = &text[orig_s..orig_e];
                                if !orig_matched.chars().any(char::is_whitespace)
                                    && !should_skip_benign_match(
                                        rule.def.rule_id,
                                        text,
                                        orig_s,
                                        orig_e,
                                        orig_matched,
                                    )
                                    && seen.insert((orig_s, orig_e))
                                {
                                    results.push(orig_matched.to_string());
                                }
                            }
                        }
                    }
                }
            }
        }
        results
    }
    pub fn scan_all_binary_matches(&self, text: &str) -> Vec<(usize, String)> {
        let ub_matches = self.binary_unbounded_set.matches(text);
        if !ub_matches.matched_any() {
            return Vec::new();
        }

        let bytes = text.as_bytes();
        let mut candidate_lines: std::collections::BTreeSet<(usize, usize)> =
            std::collections::BTreeSet::new();

        for ub_idx in ub_matches.iter() {
            let re = &self.binary_unbounded_regexes[ub_idx];
            for m in re.find_iter(text) {
                let mut ls = m.start();
                while ls > 0 && bytes[ls - 1] != b'\n' {
                    ls -= 1;
                }
                let mut le = m.end();
                while le < bytes.len() && bytes[le] != b'\n' {
                    le += 1;
                }
                if le > ls && bytes[le - 1] == b'\r' {
                    le -= 1;
                }
                if ls < le {
                    candidate_lines.insert((ls, le));
                }
            }
        }

        let mut out = Vec::new();
        for (ls, le) in candidate_lines {
            self.scan_binary_line_into(&text[ls..le], &mut out);
        }
        out
    }

    pub(crate) fn scan_binary_line_into(&self, text: &str, out: &mut Vec<(usize, String)>) {
        let mut rule_indices: Vec<usize> = self
            .binary_set
            .matches(text)
            .into_iter()
            .map(|bin_idx| self.binary_rule_indices[bin_idx])
            .collect();

        let mut need_km_rule = false;

        let split_data = if has_camel_or_mangled_boundary(text) {
            let (split_text, orig_map) = split_camel_and_hash_with_map(text);
            for bin_idx in self.binary_set.matches(&split_text) {
                let r_idx = self.binary_rule_indices[bin_idx];
                if !rule_indices.contains(&r_idx) {
                    rule_indices.push(r_idx);
                }
            }
            if self.binary_keymaterial_camel_regex.is_match(&split_text) {
                need_km_rule = true;
            }

            let digit_upper_data = if has_digit_upper_boundary(text) {
                let (du_text, du_map) = split_binary_boundaries_with_map(text);
                for bin_idx in self.binary_set.matches(&du_text) {
                    let r_idx = self.binary_rule_indices[bin_idx];
                    if !rule_indices.contains(&r_idx) {
                        rule_indices.push(r_idx);
                    }
                }
                if self.binary_keymaterial_camel_regex.is_match(&du_text) {
                    need_km_rule = true;
                }
                Some((du_text, du_map))
            } else {
                None
            };

            let mangled_data = if text.contains("_R") || text.contains("_Z") {
                let (mangled_buf, seg_map) = build_mangled_segments_buf(text);
                if !mangled_buf.is_empty() {
                    for bin_idx in self.binary_set.matches(&mangled_buf) {
                        let r_idx = self.binary_rule_indices[bin_idx];
                        if !rule_indices.contains(&r_idx) {
                            rule_indices.push(r_idx);
                        }
                    }
                    let it_split = if has_camel_boundary(&mangled_buf)
                        || has_trailing_digit_boundary(&mangled_buf)
                    {
                        let (s, m) = split_camel_and_trailing_digits_with_map(&mangled_buf);
                        for bin_idx in self.binary_set.matches(&s) {
                            let r_idx = self.binary_rule_indices[bin_idx];
                            if !rule_indices.contains(&r_idx) {
                                rule_indices.push(r_idx);
                            }
                        }
                        if self.binary_keymaterial_camel_regex.is_match(&s) {
                            need_km_rule = true;
                        }
                        Some((s, m))
                    } else {
                        None
                    };
                    Some((mangled_buf, seg_map, it_split))
                } else {
                    None
                }
            } else {
                None
            };
            Some((split_text, orig_map, digit_upper_data, mangled_data))
        } else {
            None
        };

        if need_km_rule
            && let Some(km_idx) = self
                .rules
                .iter()
                .position(|r| r.def.rule_id == "R4-API-CRED-05")
            && !rule_indices.contains(&km_idx)
        {
            rule_indices.push(km_idx);
        }
        rule_indices.sort_unstable();
        for rule_idx in rule_indices {
            let rule = &self.rules[rule_idx];
            let Some(re) = &rule.binary_regex else {
                continue;
            };
            let mut seen = std::collections::HashSet::new();
            for (s, e, matched) in Self::collect_raw_matches(re, text) {
                if !should_skip_benign_match(rule.def.rule_id, text, s, e, &matched)
                    && seen.insert((s, e))
                {
                    out.push((rule_idx, matched));
                }
            }
            if let Some((ref split_text, ref orig_map, ref digit_upper_data, ref mangled_data)) =
                split_data
            {
                let mut collect_split = |sp_txt: &str, sp_map: &[usize]| {
                    if re.is_match(sp_txt) {
                        for (s, e, _) in Self::collect_raw_matches(re, sp_txt) {
                            let orig_s = sp_map[s];
                            let orig_e = sp_map[e];
                            if orig_s < orig_e
                                && text.is_char_boundary(orig_s)
                                && text.is_char_boundary(orig_e)
                            {
                                let orig_matched = text[orig_s..orig_e].to_string();
                                if !should_skip_benign_match(
                                    rule.def.rule_id,
                                    text,
                                    orig_s,
                                    orig_e,
                                    &orig_matched,
                                ) && seen.insert((orig_s, orig_e))
                                {
                                    out.push((rule_idx, orig_matched));
                                }
                            }
                        }
                    }
                    if rule.def.rule_id == "R4-API-CRED-05"
                        && self.binary_keymaterial_camel_regex.is_match(sp_txt)
                    {
                        for (s, e, _) in
                            Self::collect_raw_matches(&self.binary_keymaterial_camel_regex, sp_txt)
                        {
                            let orig_s = sp_map[s];
                            let orig_e = sp_map[e];
                            if orig_s < orig_e
                                && text.is_char_boundary(orig_s)
                                && text.is_char_boundary(orig_e)
                            {
                                let orig_matched = &text[orig_s..orig_e];
                                if !orig_matched.chars().any(char::is_whitespace)
                                    && !should_skip_benign_match(
                                        rule.def.rule_id,
                                        text,
                                        orig_s,
                                        orig_e,
                                        orig_matched,
                                    )
                                    && seen.insert((orig_s, orig_e))
                                {
                                    out.push((rule_idx, orig_matched.to_string()));
                                }
                            }
                        }
                    }
                };

                collect_split(split_text, orig_map);
                if let Some((ref du_text, ref du_map)) = *digit_upper_data {
                    collect_split(du_text, du_map);
                }

                if let Some((ref mangled_buf, ref seg_map, ref it_split)) = *mangled_data {
                    if re.is_match(mangled_buf) {
                        for (s, e, _) in Self::collect_raw_matches(re, mangled_buf) {
                            if let Some((orig_s, orig_e)) = map_mangled_match(seg_map, s, e) {
                                let orig_matched = text[orig_s..orig_e].to_string();
                                if !should_skip_benign_match(
                                    rule.def.rule_id,
                                    text,
                                    orig_s,
                                    orig_e,
                                    &orig_matched,
                                ) && seen.insert((orig_s, orig_e))
                                {
                                    out.push((rule_idx, orig_matched));
                                }
                            }
                        }
                    }
                    if let Some((ref it_split_text, ref it_map)) = *it_split {
                        if re.is_match(it_split_text) {
                            for (s, e, _) in Self::collect_raw_matches(re, it_split_text) {
                                let bs = it_map[s];
                                let be = it_map[e];
                                if bs < be
                                    && let Some((orig_s, orig_e)) =
                                        map_mangled_match(seg_map, bs, be)
                                {
                                    let orig_matched = text[orig_s..orig_e].to_string();
                                    if !should_skip_benign_match(
                                        rule.def.rule_id,
                                        text,
                                        orig_s,
                                        orig_e,
                                        &orig_matched,
                                    ) && seen.insert((orig_s, orig_e))
                                    {
                                        out.push((rule_idx, orig_matched));
                                    }
                                }
                            }
                        }
                        if rule.def.rule_id == "R4-API-CRED-05"
                            && self.binary_keymaterial_camel_regex.is_match(it_split_text)
                        {
                            for (s, e, _) in Self::collect_raw_matches(
                                &self.binary_keymaterial_camel_regex,
                                it_split_text,
                            ) {
                                let bs = it_map[s];
                                let be = it_map[e];
                                if bs < be
                                    && let Some((orig_s, orig_e)) =
                                        map_mangled_match(seg_map, bs, be)
                                {
                                    let orig_matched = &text[orig_s..orig_e];
                                    if !orig_matched.chars().any(char::is_whitespace)
                                        && !should_skip_benign_match(
                                            rule.def.rule_id,
                                            text,
                                            orig_s,
                                            orig_e,
                                            orig_matched,
                                        )
                                        && seen.insert((orig_s, orig_e))
                                    {
                                        out.push((rule_idx, orig_matched.to_string()));
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
