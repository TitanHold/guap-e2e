use super::*;

pub(crate) fn is_exact_module_left_boundary(prefix: &str) -> bool {
    if prefix.is_empty()
        || prefix.ends_with('<')
        || prefix.ends_with(',')
        || prefix.ends_with('(')
        || prefix.ends_with(' ')
        || prefix.ends_with('&')
        || prefix.ends_with('*')
    {
        return true;
    }
    for kw in ["&mut", "*mut", "*const"] {
        if let Some(before) = prefix.strip_suffix(kw)
            && (before.is_empty()
                || before.ends_with('<')
                || before.ends_with(',')
                || before.ends_with('(')
                || before.ends_with(' '))
        {
            return true;
        }
    }
    false
}

pub(crate) fn is_exact_symbol_right_boundary(rem: &str) -> bool {
    rem.is_empty() || matches!(rem.as_bytes()[0], b':' | b'{' | b'<' | b'>' | b',' | b')' | b']')
}

pub(crate) fn has_exact_symbol_boundary(lower: &str, name: &str) -> bool {
    let bytes = lower.as_bytes();
    let mut pos = 0usize;
    while let Some(rel) = lower[pos..].find(name) {
        let s = pos + rel;
        let e = s + name.len();
        let left_ok = s == 0
            || lower[..s].ends_with("::")
            || (s >= 2
                && bytes[s - 2..s].iter().all(|b| b.is_ascii_digit())
                && (s == 2 || !bytes[s - 3].is_ascii_digit()))
            || (!bytes[s - 1].is_ascii_alphanumeric() && bytes[s - 1] != b'_');
        let rem = &lower[e..];
        let right_ok = is_exact_symbol_right_boundary(rem) || is_v0_closure_or_end_suffix(rem);
        if left_ok && right_ok {
            return true;
        }
        pos = s + 1;
    }
    false
}

pub(crate) fn has_exact_anchored_path(lower: &str, path: &str) -> bool {
    let mut pos = 0usize;
    while let Some(rel) = lower[pos..].find(path) {
        let s = pos + rel;
        let e = s + path.len();
        if is_exact_module_left_boundary(&lower[..s]) && is_exact_symbol_right_boundary(&lower[e..]) {
            return true;
        }
        pos = s + 1;
    }
    false
}

pub(crate) fn is_v0_tag_prefix_before_crate(mut s: &str) -> bool {
    if let Some(rest) = s.strip_prefix('r') {
        s = rest;
    }
    while !s.is_empty() {
        if let Some(rest) = s
            .strip_prefix("nc")
            .or_else(|| s.strip_prefix("nv"))
            .or_else(|| s.strip_prefix("nt"))
            .or_else(|| s.strip_prefix("xs"))
            .or_else(|| s.strip_prefix("in"))
            .or_else(|| s.strip_prefix("m"))
            .or_else(|| s.strip_prefix("i"))
            .or_else(|| s.strip_prefix("y"))
            .or_else(|| s.strip_prefix("o"))
            .or_else(|| s.strip_prefix("k"))
            .or_else(|| s.strip_prefix("e"))
        {
            s = rest;
        } else {
            return false;
        }
    }
    true
}

pub(crate) fn has_v0_crate_seg(lower: &str, crate_seg: &str) -> bool {
    let bytes = lower.as_bytes();
    let mut pos = 0usize;
    while let Some(rel) = lower[pos..].find(crate_seg) {
        let s = pos + rel;
        if s >= 2 && bytes[s - 1] == b'_' {
            let mut run_start = s - 1;
            while run_start > 0 && bytes[run_start - 1].is_ascii_alphanumeric() {
                run_start -= 1;
            }
            let prefix_run = &lower[run_start..s - 1];
            if prefix_run == "c" || (prefix_run.starts_with("cs") && prefix_run.len() >= 3) {
                return true;
            }
            if is_v0_tag_prefix_before_crate(prefix_run) {
                return true;
            }
            // Also handle `...<v0-tag>cs<hash>` inside a longer alphanumeric run (e.g. `11maybeuninitntntntntcs..._`)
            let mut search = 0usize;
            while let Some(cs_rel) = prefix_run[search..].find("cs") {
                let cs_idx = search + cs_rel;
                let hash_part = &prefix_run[cs_idx + 2..];
                let before_cs = &prefix_run[..cs_idx];
                if !hash_part.is_empty()
                    && hash_part.len() <= 16
                    && hash_part.bytes().all(|b| b.is_ascii_alphanumeric())
                    && (is_v0_tag_prefix_before_crate(before_cs)
                        || before_cs.ends_with("nt")
                        || before_cs.ends_with("nv")
                        || before_cs.ends_with("nc"))
                {
                    return true;
                }
                search = cs_idx + 2;
            }
        }
        pos = s + 1;
    }
    false
}

pub(crate) fn has_v0_crate_seg_prefix(lower: &str, crate_prefix: &str) -> bool {
    let bytes = lower.as_bytes();
    let mut pos = 0usize;
    while let Some(rel) = lower[pos..].find(crate_prefix) {
        let s = pos + rel;
        let mut d_start = s;
        while d_start > 0 && bytes[d_start - 1].is_ascii_digit() {
            d_start -= 1;
        }
        if d_start < s && d_start >= 2 && bytes[d_start - 1] == b'_' {
            let mut run_start = d_start - 1;
            while run_start > 0 && bytes[run_start - 1].is_ascii_alphanumeric() {
                run_start -= 1;
            }
            let prefix_run = &lower[run_start..d_start - 1];
            let len_val: usize = lower[d_start..s].parse().unwrap_or(0);
            let seg_end = d_start + (s - d_start) + len_val;
            if len_val >= crate_prefix.len()
                && seg_end <= lower.len()
                && (prefix_run == "c"
                    || (prefix_run.starts_with("cs") && prefix_run.len() >= 3)
                    || is_v0_tag_prefix_before_crate(prefix_run))
            {
                return true;
            }
        }
        pos = s + 1;
    }
    false
}

pub(crate) fn has_itanium_crate_seg_prefix(lower: &str, crate_prefix: &str) -> bool {
    if !lower.starts_with("_zn") {
        return false;
    }
    let bytes = lower.as_bytes();
    let mut pos = 0usize;
    while let Some(rel) = lower[pos..].find(crate_prefix) {
        let s = pos + rel;
        let mut d_start = s;
        while d_start > 0 && bytes[d_start - 1].is_ascii_digit() {
            d_start -= 1;
        }
        if d_start < s && d_start >= 3 && matches!(bytes[d_start - 1], b'n' | b'z' | b'e') {
            let len_val: usize = lower[d_start..s].parse().unwrap_or(0);
            if len_val >= crate_prefix.len() && s + len_val <= lower.len() {
                return true;
            }
        }
        pos = s + 1;
    }
    false
}

pub(crate) fn has_v0_shchange_pk_v0(lower: &str) -> bool {
    if has_v0_exact_ident(lower, "26shchangeproductkeyasidlist") {
        return true;
    }
    const PAT: &str = "26shchangeproductkeyasidlist";
    let mut pos = 0usize;
    while let Some(rel) = lower[pos..].find(PAT) {
        let s = pos + rel;
        let e = s + PAT.len();
        let left_ok = s == 0 || !lower.as_bytes()[s - 1].is_ascii_digit();
        let rem = &lower[e..];
        let safe_rem = is_v0_closure_or_end_suffix(rem)
            || rem
                .strip_prefix("11write_bytes")
                .is_some_and(|r| r.starts_with('b') && r.ends_with('_'))
            || rem.strip_prefix("e6zeroed").is_some_and(is_v0_closure_or_end_suffix)
            || rem
                .strip_prefix("e10as_mut_ptr")
                .is_some_and(is_v0_closure_or_end_suffix)
            || rem
                .strip_prefix("e11assume_init")
                .is_some_and(is_v0_closure_or_end_suffix)
            || (rem.starts_with("ntntcs")
                && (rem.ends_with("4core7default7default7default") || rem.ends_with("4core5clone5clone5clone")));
        if left_ok && safe_rem {
            return true;
        }
        pos = s + 1;
    }
    false
}

pub(crate) fn has_v0_exact_ident(lower: &str, len_and_ident: &str) -> bool {
    let mut pos = 0usize;
    while let Some(rel) = lower[pos..].find(len_and_ident) {
        let s = pos + rel;
        let e = s + len_and_ident.len();
        let left_ok = s == 0 || !lower.as_bytes()[s - 1].is_ascii_digit();
        let rem = &lower[e..];
        if left_ok && (rem.is_empty() || is_v0_closure_or_end_suffix(rem)) {
            return true;
        }
        pos = s + 1;
    }
    false
}

pub(crate) fn is_v0_verified_report_suffix(rem: &str) -> bool {
    let valid_head = rem.starts_with('0')
        || rem.starts_with('e')
        || rem
            .strip_prefix('s')
            .and_then(|after_s| after_s.split_once('_'))
            .is_some_and(|(id, _)| id.bytes().all(|b| b.is_ascii_alphanumeric()));
    if !valid_head {
        return false;
    }
    if !rem.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return false;
    }
    let Some(no_trail) = rem.strip_suffix('_') else {
        return false;
    };
    let bytes = no_trail.as_bytes();
    (2..=5).any(|k| {
        bytes.len() >= k
            && bytes[bytes.len() - k] == b'b'
            && bytes[bytes.len() - k + 1..].iter().all(|c| c.is_ascii_alphanumeric())
    })
}

pub(crate) fn is_v0_closure_or_end_suffix(mut rem: &str) -> bool {
    if rem.is_empty() {
        return true;
    }
    let mut steps = 0usize;
    while !rem.is_empty() {
        steps += 1;
        if steps > 16 {
            return false;
        }
        if let Some(after_zero) = rem.strip_prefix('0') {
            if after_zero.is_empty() {
                return true;
            }
            if after_zero.starts_with('0')
                || after_zero.starts_with('e')
                || after_zero.starts_with('b')
                || after_zero.starts_with('s')
            {
                rem = after_zero;
                continue;
            }
            if after_zero.starts_with("nc")
                || after_zero.starts_with("nv")
                || after_zero.starts_with("nt")
                || after_zero.starts_with("in")
            {
                let rest = &after_zero[2..];
                return (rest.starts_with("cs")
                    || rest.starts_with('b')
                    || rest.starts_with("nc")
                    || rest.starts_with("nv")
                    || rest.starts_with("nt")
                    || rest.bytes().next().is_some_and(|b| b.is_ascii_digit()))
                    && rest.ends_with('_');
            }
            return false;
        }
        if let Some(after_e) = rem.strip_prefix('e') {
            if after_e.is_empty() {
                return true;
            }
            if after_e.starts_with('e')
                || after_e.starts_with('b')
                || after_e.starts_with('0')
                || after_e.starts_with('s')
            {
                rem = after_e;
                continue;
            }
            if after_e.starts_with("nt")
                || after_e.starts_with("nv")
                || after_e.starts_with("nc")
                || after_e.starts_with("in")
            {
                let rest = &after_e[2..];
                return (rest.starts_with("cs")
                    || rest.starts_with('b')
                    || rest.starts_with("nc")
                    || rest.starts_with("nv")
                    || rest.starts_with("nt")
                    || rest.bytes().next().is_some_and(|b| b.is_ascii_digit()))
                    && rest.ends_with('_');
            }
            return false;
        }
        if let Some(after_b) = rem.strip_prefix('b') {
            let Some(u) = after_b.find('_') else {
                return false;
            };
            if !after_b[..u].bytes().all(|b| b.is_ascii_alphanumeric()) {
                return false;
            }
            rem = &after_b[u + 1..];
            continue;
        }
        if let Some(after_s) = rem.strip_prefix('s') {
            let Some(u) = after_s.find('_') else {
                return false;
            };
            if !after_s[..u].bytes().all(|b| b.is_ascii_alphanumeric()) {
                return false;
            }
            let after_u = &after_s[u + 1..];
            if after_u.starts_with('0') || after_u.starts_with('e') || after_u.starts_with('b') {
                rem = after_u;
                continue;
            }
            return false;
        }
        return false;
    }
    true
}

pub(crate) fn is_v0_crate_root_winsafe_hprocess(s: &str) -> bool {
    if !s.starts_with("_R") || s.contains(' ') || !s.contains("8HPROCESS18WriteProcessMemory") {
        return false;
    }
    let bytes = s.as_bytes();
    let mut pos = 2usize;
    while pos < bytes.len() {
        match bytes[pos] {
            b'N' if pos + 1 < bytes.len() && bytes[pos + 1].is_ascii_alphabetic() => {
                pos += 2;
            }
            b'M' | b'I' => {
                pos += 1;
            }
            b'C' => {
                pos += 1;
                if bytes.get(pos) == Some(&b's') {
                    pos += 1;
                    while pos < bytes.len() && bytes[pos].is_ascii_alphanumeric() {
                        pos += 1;
                    }
                    if bytes.get(pos) == Some(&b'_') {
                        pos += 1;
                    } else {
                        return false;
                    }
                }
                let rest = &s[pos..];
                if rest.starts_with("7winsafe6kernel7handles8hprocess")
                    || (rest.starts_with("7winsafe6kernel") && s.contains("7handles8hprocess"))
                {
                    return true;
                }
                if s.starts_with("_RINvMNt")
                    && rest.starts_with("4core6result")
                    && s.contains("6Result")
                    && s.contains("3map")
                    && s.contains("7winsafe6kernel2co5error5ERROR")
                    && s.contains("7handles8hprocess")
                    && s.contains("8HPROCESS18WriteProcessMemory0")
                {
                    let lower = s.to_ascii_lowercase();
                    return has_v0_crate_seg(&lower, "7winsafe6kernel")
                        && !lower.contains("windows::")
                        && !lower.contains("windows_sys")
                        && !lower.contains("memoryapi")
                        && !lower.contains("kernel32");
                }
                return false;
            }
            _ => return false,
        }
    }
    false
}

pub(crate) fn strip_stdlib_in_place_collect(lower: &str) -> String {
    let mut out = lower.to_string();
    let has_alloc_vec = out.contains("alloc::vec::in_place_collect")
        || out.contains("5alloc3vec16in_place_collect")
        || out.contains("16in_place_collect24write_in_place_with_drop")
        || (out.contains("alloc::vec") && out.contains("collect_in_place<"))
        || (out.contains("5alloc3vec") && out.contains("16collect_in_place"));
    if has_alloc_vec {
        out = out.replace("write_in_place_with_drop", "");
        out = out.replace("alloc::vec::in_place_collect", "alloc::vec::");
        out = out.replace("5alloc3vec16in_place_collect", "5alloc3vec");
        out = out.replace("16in_place_collect18from_iter_in_place", "18from_iter_in_place");
        out = out.replace("16in_place_collect", "");
        out = out.replace("collect_in_place<", "<");
        out = out.replace("16collect_in_place", "");
    }
    if out.contains("alloc::vec::vec<") && out.contains("collect<core::iter::") {
        out = out.replace("collect<core::iter::", "<core::iter::");
    }
    if out.contains("core::iter::adapters::copied::copy_try_fold") {
        out = out.replace(
            "core::iter::adapters::copied::copy_try_fold",
            "core::iter::adapters::copied::",
        );
    }
    if out.contains("6copied13copy_try_fold") {
        out = out.replace("6copied13copy_try_fold", "6copied");
    }
    if out.contains("get_or_insert_with<") {
        out = out.replace("get_or_insert_with<", "<");
    }
    out
}

pub(crate) fn strip_exact_extract_keymaterial_prefix(input: &str) -> String {
    const NEEDLE: &str = "extract_keymaterial_prefix";
    let mut out = String::with_capacity(input.len());
    let mut pos = 0usize;
    let bytes = input.as_bytes();
    while let Some(rel) = input[pos..].find(NEEDLE) {
        let start = pos + rel;
        let end = start + NEEDLE.len();
        let left_ok = start == 0
            || input[..start].ends_with("::")
            || input[..start].ends_with("26")
            || (!bytes[start - 1].is_ascii_alphanumeric() && bytes[start - 1] != b'_');
        let right_rem = &input[end..];
        let right_ok = right_rem.is_empty()
            || matches!(right_rem.as_bytes()[0], b':' | b'{' | b'<')
            || is_v0_closure_or_end_suffix(right_rem);
        if left_ok && right_ok {
            out.push_str(&input[pos..start]);
        } else {
            out.push_str(&input[pos..end]);
        }
        pos = end;
    }
    out.push_str(&input[pos..]);
    out
}

pub(crate) fn is_benign_keymaterial_symbol_line(is_net2rust_bin: bool, lower: &str) -> bool {
    if !is_net2rust_bin {
        return false;
    }
    let collapsed = lower.replace(", ", ",").replace("&mut ", "&mut").replace(" -> ", "->");
    if collapsed.contains(' ') {
        return false;
    }
    let is_rust_symbol = collapsed.starts_with("_r")
        || collapsed.starts_with("_z")
        || collapsed.contains("net2rust_report::")
        || collapsed.contains("net2rust_core::r4::")
        || collapsed.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'_' | b':'
                        | b'<'
                        | b'>'
                        | b','
                        | b'{'
                        | b'}'
                        | b'#'
                        | b'('
                        | b')'
                        | b'['
                        | b']'
                        | b'&'
                        | b'-'
                        | b'!'
                        | b'*'
                )
        });
    if !is_rust_symbol {
        return false;
    }

    let stripped_stdlib = strip_stdlib_in_place_collect(lower);
    let mut verb_check_str = strip_exact_extract_keymaterial_prefix(&stripped_stdlib);
    for exact_safe in [
        "span_has_unredacted_keymaterial_in_html_quote",
        "has_unredacted_inner_keymaterial_in_span_depth",
        "has_unredacted_inner_keymaterial_in_span",
        "raw_string_has_unredacted_closing_keymaterial_tag",
        "has_unredacted_closing_keymaterial_tag_json",
        "has_unredacted_closing_keymaterial_tag_with_depth",
    ] {
        verb_check_str = verb_check_str.replace(exact_safe, "");
    }
    let has_dangerous_substr = [
        "steal",
        "dump",
        "recover",
        "plaintext",
        "decrypt",
        "leak",
        "exfil",
        "harvest",
        "sniff",
        "grab",
        "scrape",
        "capture",
        "save",
        "export",
        "read_",
        "copy_",
        "_copy",
        "collect_",
        "_collect",
        "write_",
        "_write",
        "send_",
        "_send",
        "fetch",
        "retrieve",
        "decode",
        "transmit",
        "upload",
        "http",
        "to_disk",
        "to_file",
        "socket",
        "tcp",
        "post_",
        "_post",
        "get_keymaterial",
        "get_wlan",
        "secret",
        "password",
        "passwd",
        "extract",
        "bypass",
        "persist",
        "store",
    ]
    .iter()
    .any(|v| verb_check_str.contains(v));
    if has_dangerous_substr {
        return false;
    }

    let tokens = split_symbol_word_tokens(&verb_check_str, "keymaterial");
    let has_dangerous_tok = tokens.iter().any(|t| {
        matches!(
            t.as_str(),
            "read"
                | "write"
                | "copy"
                | "collect"
                | "send"
                | "get"
                | "put"
                | "post"
                | "log"
                | "print"
                | "emit"
                | "unredacted"
        )
    });
    if has_dangerous_tok {
        return false;
    }

    const VERIFIED_CORE_KM: &[&str] = &[
        "openingkeymaterialtag",
        "find_opening_keymaterial_tag",
        "find_closing_keymaterial_tag",
        "sanitize_wlan_profile_xml",
    ];
    const VERIFIED_REPORT_KM: &[&str] = &[
        "compute_open_keymaterial_tag_ranges",
        "find_split_keymaterial_in_attr",
        "has_unredacted_inner_keymaterial_in_span_depth",
        "is_raw_keymaterial_close_at",
        "contains_keymaterial_word",
        "extract_keymaterial_prefix",
        "sanitize_escaped_keymaterial_in_str",
        "sanitize_escaped_keymaterial_in_str_with_marker_and_origin",
        "sanitize_escaped_keymaterial_in_str_with_options",
        "opening_keymaterial_tag_at",
        "raw_keymaterial_name_end",
        "is_raw_keymaterial_open_at",
        "span_has_unredacted_keymaterial_in_html_quote",
        "field_has_html_encoded_json_or_keymaterial",
        "slice_contains_closing_keymaterial_tag",
        "has_unredacted_inner_keymaterial_in_span",
        "raw_string_has_unredacted_closing_keymaterial_tag",
        "has_unredacted_closing_keymaterial_tag_json",
        "has_unredacted_closing_keymaterial_tag_with_depth",
        "find_opening_keymaterial_tag",
        "find_closing_keymaterial_tag",
    ];

    if VERIFIED_CORE_KM.contains(&collapsed.as_str()) || VERIFIED_REPORT_KM.contains(&collapsed.as_str()) {
        return true;
    }

    let is_v0 = collapsed.starts_with("_r");
    let has_core_v0 = is_v0 && has_v0_crate_seg(&collapsed, "13net2rust_core2r4");
    let has_report_v0 = is_v0 && has_v0_crate_seg(&collapsed, "15net2rust_report");

    let mut pos = 0usize;
    let mut matched_any = false;
    while let Some(rel) = collapsed[pos..].find("keymaterial") {
        let km_s = pos + rel;
        let km_e = km_s + "keymaterial".len();

        let mut found_match: Option<usize> = None;
        for &(crate_prefix, names) in &[
            ("net2rust_core::r4::", VERIFIED_CORE_KM),
            ("net2rust_report::", VERIFIED_REPORT_KM),
        ] {
            for &name in names {
                let Some(km_in_name) = name.find("keymaterial") else {
                    continue;
                };
                if km_s >= km_in_name {
                    let sym_s = km_s - km_in_name;
                    let sym_e = sym_s + name.len();
                    if sym_e <= collapsed.len() && &collapsed[sym_s..sym_e] == name {
                        if is_exact_symbol_right_boundary(&collapsed[sym_e..]) {
                            let direct_match = sym_s >= crate_prefix.len()
                                && &collapsed[sym_s - crate_prefix.len()..sym_s] == crate_prefix
                                && is_exact_module_left_boundary(&collapsed[..sym_s - crate_prefix.len()]);
                            let submod_match = crate_prefix == "net2rust_report::"
                                && [
                                    "sanitize_html::",
                                    "verify_formats::",
                                    "json_scan::",
                                    "verify_bytes::",
                                    "html_encoded::",
                                    "tag_tokens::",
                                    "csv_context::",
                                ]
                                .iter()
                                .any(|sub| {
                                    let full_len = crate_prefix.len() + sub.len();
                                    sym_s >= full_len
                                        && &collapsed[sym_s - sub.len()..sym_s] == *sub
                                        && &collapsed[sym_s - full_len..sym_s - sub.len()] == crate_prefix
                                        && is_exact_module_left_boundary(&collapsed[..sym_s - full_len])
                                });
                            if direct_match || submod_match {
                                found_match = Some(sym_e);
                                break;
                            }
                        }
                        if ((crate_prefix == "net2rust_core::r4::" && has_core_v0)
                            || (crate_prefix == "net2rust_report::" && has_report_v0))
                            && (is_v0_closure_or_end_suffix(&collapsed[sym_e..])
                                || is_v0_verified_report_suffix(&collapsed[sym_e..]))
                        {
                            let len_tag = format!("{}", name.len());
                            if sym_s >= len_tag.len()
                                && collapsed[sym_s - len_tag.len()..sym_s] == *len_tag
                                && (sym_s == len_tag.len()
                                    || !collapsed.as_bytes()[sym_s - len_tag.len() - 1].is_ascii_digit()
                                    || (crate_prefix == "net2rust_core::r4::"
                                        && sym_s >= len_tag.len() + 3
                                        && &collapsed[sym_s - len_tag.len() - 3..sym_s - len_tag.len()] == "2r4"))
                            {
                                found_match = Some(sym_e);
                                break;
                            }
                        }
                    }
                }
            }
            if found_match.is_some() {
                break;
            }
        }

        let Some(next_pos) = found_match else {
            return false;
        };
        matched_any = true;
        pos = next_pos.max(km_e);
    }

    matched_any
}

pub(crate) fn check_quote_token_at(bytes: &[u8], i: usize) -> Option<usize> {
    let rem = &bytes[i..];
    if rem.starts_with(b"\\\"") {
        Some(2)
    } else if rem.starts_with(b"&quot;") || rem.starts_with(br"\u0022") {
        Some(6)
    } else if rem.starts_with(b"\"") || rem.starts_with(b"'") {
        Some(1)
    } else {
        None
    }
}

pub(crate) fn is_valid_self_closing_attrs(attrs: &str) -> bool {
    let lower = attrs.to_ascii_lowercase();
    for bad in [
        "secret",
        "password",
        "passwd",
        "passphrase",
        "psk",
        "token",
        "credential",
        "plaintext",
        "leak",
        "dump",
        "steal",
        "wifi",
        "exfil",
        "siphon",
        "unredact",
        "raw",
    ] {
        if lower.contains(bad) {
            return false;
        }
    }
    let bytes = attrs.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if let Some(q_len) = check_quote_token_at(bytes, i) {
            let q = &bytes[i..i + q_len];
            i += q_len;
            let val_start = i;
            let mut closed = false;
            while i < bytes.len() {
                if bytes[i] == b'\\' && q == b"\"" && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                if bytes[i..].starts_with(q) {
                    let val = attrs[val_start..i].trim().to_ascii_lowercase();
                    if !val.is_empty()
                        && !matches!(
                            val.as_str(),
                            "true"
                                | "false"
                                | "0"
                                | "1"
                                | "ok"
                                | "x/>"
                                | "a<br>b"
                                | "[redacted]"
                                | "synthetic-protected-blob"
                        )
                    {
                        return false;
                    }
                    i += q_len;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return false;
            }
            continue;
        }
        if bytes[i] == b'=' {
            let mut k_end = i;
            while k_end > 0 && bytes[k_end - 1].is_ascii_whitespace() {
                k_end -= 1;
            }
            let mut k_start = k_end;
            while k_start > 0
                && (bytes[k_start - 1].is_ascii_alphanumeric() || matches!(bytes[k_start - 1], b'_' | b'-' | b':'))
            {
                k_start -= 1;
            }
            let attr_key = attrs[k_start..k_end].to_ascii_lowercase();
            if matches!(attr_key.as_str(), "key" | "value" | "data" | "content" | "pass" | "pwd") {
                return false;
            }
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            let Some(q_len) = check_quote_token_at(bytes, i) else {
                return false;
            };
            let q = &bytes[i..i + q_len];
            i += q_len;
            let val_start = i;
            let mut closed = false;
            while i < bytes.len() {
                if bytes[i] == b'\\' && q == b"\"" && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                if bytes[i..].starts_with(q) {
                    let val = attrs[val_start..i].trim().to_ascii_lowercase();
                    if !val.is_empty()
                        && !matches!(
                            val.as_str(),
                            "true"
                                | "false"
                                | "0"
                                | "1"
                                | "ok"
                                | "x/>"
                                | "a<br>b"
                                | "[redacted]"
                                | "synthetic-protected-blob"
                        )
                    {
                        return false;
                    }
                    i += q_len;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return false;
            }
            continue;
        }
        i += 1;
    }
    true
}

pub(crate) fn find_keymaterial_tag_close(after: &str) -> Option<(usize, usize, bool)> {
    let bytes = after.as_bytes();
    let mut i = 0usize;
    let mut in_quote: Option<&'static [u8]> = None;

    while i < bytes.len() {
        let rem = &bytes[i..];
        if let Some(q) = in_quote {
            if bytes[i] == b'\\' && q == b"\"" && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if rem.starts_with(q) {
                i += q.len();
                in_quote = None;
            } else {
                i += 1;
            }
            continue;
        }

        if rem.starts_with(b"\\\"") {
            in_quote = Some(b"\\\"");
            i += 2;
            continue;
        }
        if rem.starts_with(b"&quot;") {
            in_quote = Some(b"&quot;");
            i += 6;
            continue;
        }
        if rem.starts_with(br"\u0022") {
            in_quote = Some(br"\u0022");
            i += 6;
            continue;
        }
        if bytes[i] == b'"' {
            in_quote = Some(b"\"");
            i += 1;
            continue;
        }
        if bytes[i] == b'\'' {
            in_quote = Some(b"'");
            i += 1;
            continue;
        }

        let gt_len = if bytes[i] == b'>' {
            Some(1usize)
        } else if rem.starts_with(b"&gt;") {
            Some(4usize)
        } else if rem.starts_with(br"\u003e") {
            Some(6usize)
        } else if rem.starts_with(b"u003e") {
            Some(5usize)
        } else {
            None
        };

        if let Some(glen) = gt_len {
            let before_gt = after[..i].trim_end();
            if let Some(attrs) = before_gt.strip_suffix('/') {
                let valid_sc = !attrs.trim_end().ends_with('=') && is_valid_self_closing_attrs(attrs);
                return Some((i, glen, valid_sc));
            }
            return Some((i, glen, false));
        }
        i += 1;
    }
    None
}

pub(crate) fn has_unapproved_diag_context(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    [
        "disabled",
        "dump",
        "plaintext",
        "cleartext",
        "wifi",
        "steal",
        "leak",
        "secret",
        "password",
        "passwd",
        "unredact",
        "bypass",
        "extract",
        "recover",
        "exfil",
        "siphon",
        "raw",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
}

pub(crate) fn scrub_r4_header_redaction_block(s: &str) -> String {
    s.replace("apikeysessionjwtbearersecretpasswdcredential[redacted]", "")
        .replace("x-xsrf-tokenx-secretx-session-id", "")
}

pub(crate) fn is_benign_rust_ub_tail(s: &str) -> bool {
    let stripped = s.replace("from_raw_parts", "from_parts");
    s.starts_with("unsafe precondition(s) violated: ")
        && !s.contains("keymaterial")
        && !has_unapproved_diag_context(&stripped)
        && (s.contains("ptr::") || s.contains("slice::") || s.contains("hint::") || s.contains("str::"))
}

pub(crate) fn is_safe_keymaterial_tag_line(lower: &str) -> bool {
    const SAFE_DIAG_EXACT: &[&str] = &[
        "r4 violation: unclosed <keymaterial> opening tag detected in exported bytes",
        "r4 violation: truncated unclosed <keymaterial> value detected in exported bytes",
        "r4 violation: unredacted <keymaterial> inside <keymaterial> attributes detected in exported bytes",
        "r4 violation: unredacted <keymaterial> value detected in exported bytes",
        "r4 violation: unclosed <keymaterial> opening tag detected",
        "r4 violation: truncated unclosed <keymaterial> value detected",
        "r4 violation: unredacted <keymaterial> inside <keymaterial> attributes detected",
        "r4 violation: unredacted <keymaterial> value detected",
        "saved wlan profile metadata with r4 keymaterial redaction (mutating reorder/delete/toggle-auto gated).",
        "saved wlan profile metadata with r4 keymaterial redaction (mutating reorder/delete/toggle-auto gated)",
        "managewirelessnetworks equivalent: saved wlan profile metadata with r4 keymaterial redaction (mutating reorder/delete/toggle-auto actions gated).",
        "saved wlan profile metadata with r4 keymaterial redaction (mutating reorder/delete/toggle-auto actions gated).",
        "saved wlan profile metadata with r4 keymaterial redaction (mutating reorder/delete/toggle-auto actions gated)",
    ];
    let bytes = lower.as_bytes();
    let mut pos = 0usize;
    let mut safe_floor = 0usize;
    let mut saw_any_tag_syntax = false;
    let mut saw_safe_diag = false;

    while let Some(rel) = lower[pos..].find("keymaterial") {
        let km_pos = pos + rel;
        let after_km = km_pos + "keymaterial".len();

        let matched_diag = SAFE_DIAG_EXACT.iter().find_map(|p| {
            if let Some(p_km_rel) = p.find("keymaterial")
                && km_pos >= p_km_rel
            {
                let start = km_pos - p_km_rel;
                if lower[start..].starts_with(p) {
                    return Some((start, start + p.len()));
                }
            }
            None
        });
        if let Some((diag_start, end_pos)) = matched_diag {
            let matched_str = &lower[diag_start..end_pos];
            let before_diag = lower[pos..diag_start].trim();
            let after_diag = lower[end_pos..].trim();
            let scrub_radio_meta = |s: &str| -> String {
                let mut t = s.replace("zero key extraction", "");
                for slug in [
                    "radio.wifi-info",
                    "radio.wifi-scan",
                    "radio.wifi-console",
                    "radio.wifi-conn",
                    "radio.wifi-profiles",
                    "radio.wifi-hosted",
                    "wifi-info",
                    "wifi-scan",
                    "wifi-console",
                    "wifi-conn",
                    "wifi-profiles",
                    "wifi-hosted",
                    "wifiinfoview",
                    "decodedcodrawformat_type",
                ] {
                    t = t.replace(slug, "");
                }
                t
            };
            if has_unapproved_diag_context(&scrub_radio_meta(before_diag)) {
                return false;
            }
            if matched_str.ends_with("detected") && !after_diag.is_empty() && !after_diag.starts_with('.') {
                return false;
            }
            let after_scrubbed = scrub_radio_meta(after_diag);
            let after_is_benign_ub = is_benign_rust_ub_tail(after_diag);
            if !after_diag.is_empty()
                && !after_diag.contains("keymaterial")
                && !after_is_benign_ub
                && has_unapproved_diag_context(&after_scrubbed)
            {
                return false;
            }
            let is_merged_rdata_after_gated = (matched_str.ends_with("gated).")
                || matched_str.ends_with("in exported bytes"))
                && !lower[end_pos..].starts_with(' ')
                && !lower[end_pos..].starts_with('\t')
                && (after_is_benign_ub || !has_unapproved_diag_context(&after_scrubbed));
            if !after_diag.is_empty()
                && !after_diag.contains("keymaterial")
                && !is_merged_rdata_after_gated
                && after_diag.split_whitespace().count() <= 12
                && !after_diag.starts_with('"')
                && !after_diag.starts_with('<')
                && after_diag != "."
            {
                return false;
            }
            saw_safe_diag = true;
            pos = end_pos;
            safe_floor = end_pos;
            continue;
        }

        // Merged Linux ELF `.rodata` sanitizer match-needle literals packed right after
        // `net2rust-report`'s CSV quote diagnostic:
        // `R4 violation: invalid CSV quote sequence in exported bytes<keymaterial:keymaterial\/\\/`
        if km_pos > pos && bytes[km_pos - 1] == b'<' && lower[km_pos - 1..].starts_with("<keymaterial:keymaterial") {
            let before_frag = lower[pos..km_pos - 1].trim();
            let after_frag = &lower[km_pos - 1 + "<keymaterial:keymaterial".len()..];
            if (before_frag.is_empty() || before_frag == "r4 violation: invalid csv quote sequence in exported bytes")
                && (after_frag.is_empty() || after_frag.bytes().all(|b| matches!(b, b'\\' | b'/')))
            {
                saw_safe_diag = true;
                pos = lower.len();
                safe_floor = pos;
                continue;
            }
        }

        // Merged Linux ELF `.rodata` sanitizer literal `keymaterial` + `</` from
        // `net2rust-core/src/r4.rs` immediately following a validated redacted `</keyMaterial>`
        // literal, optionally followed by Rust core's UB precondition message.
        if saw_any_tag_syntax
            && km_pos == safe_floor
            && lower[..km_pos].ends_with("</keymaterial>")
            && lower[after_km..].starts_with("</")
        {
            let after_frag = &lower[after_km + 2..];
            let is_benign_ub_tail = is_benign_rust_ub_tail(after_frag);
            if after_frag.is_empty() || is_benign_ub_tail {
                pos = lower.len();
                safe_floor = pos;
                continue;
            }
        }

        let mut prefix_start = km_pos;
        if prefix_start > 0 && bytes[prefix_start - 1] == b':' {
            let mut p = prefix_start - 1;
            while p > 0 && (bytes[p - 1].is_ascii_alphanumeric() || matches!(bytes[p - 1], b'_' | b'.' | b'-')) {
                p -= 1;
            }
            if p < prefix_start - 1 {
                prefix_start = p;
            }
        }
        let is_close_tag = lower[..prefix_start].ends_with("</")
            || lower[..prefix_start].ends_with("&lt;/")
            || lower[..prefix_start].ends_with("u003c/");
        let is_open_tag = !is_close_tag
            && (lower[..prefix_start].ends_with('<')
                || lower[..prefix_start].ends_with("&lt;")
                || lower[..prefix_start].ends_with("u003c"));
        let is_colon_open_frag = !is_close_tag
            && !is_open_tag
            && km_pos > 0
            && bytes[km_pos - 1] == b':'
            && prefix_start == km_pos
            && (lower[after_km..].starts_with('>') || lower[after_km..].starts_with("&gt;"));

        if is_close_tag {
            saw_any_tag_syntax = true;
            let close_prefix_len = if lower[..prefix_start].ends_with("</") {
                2
            } else if lower[..prefix_start].ends_with("&lt;/") {
                5
            } else if lower[..prefix_start].ends_with("\\u003c/") {
                7
            } else {
                6
            };
            let close_end = prefix_start - close_prefix_len;
            let floor = safe_floor.min(close_end);
            let before_close = lower[floor..close_end].trim_end();
            let matched_redacted_before = [
                ">[redacted]",
                "&gt;[redacted]",
                "u003e[redacted]",
                ">synthetic-protected-blob",
                "&gt;synthetic-protected-blob",
                "u003esynthetic-protected-blob",
            ]
            .iter()
            .find_map(|suf| before_close.strip_suffix(suf));
            let Some(pre_redacted) = matched_redacted_before else {
                return false;
            };
            if has_unapproved_diag_context(&scrub_r4_header_redaction_block(pre_redacted))
                || (!pre_redacted.is_empty() && pre_redacted.trim_end().ends_with(':'))
            {
                return false;
            }
            let after_close_ws = lower[after_km..].trim_start();
            let after_gt = after_close_ws
                .strip_prefix('>')
                .or_else(|| after_close_ws.strip_prefix("&gt;"))
                .or_else(|| after_close_ws.strip_prefix("\\u003e"))
                .or_else(|| after_close_ws.strip_prefix("u003e"));
            let Some(tail_after_gt) = after_gt else {
                return false;
            };
            let consumed_close = lower.len() - tail_after_gt.len();
            let tail_trim = tail_after_gt.trim_start();
            if !tail_trim.is_empty()
                && !tail_trim.contains("keymaterial")
                && !tail_trim.starts_with('<')
                && !tail_trim.starts_with("&lt;")
                && !tail_trim.starts_with("\\u003c")
                && !tail_trim.starts_with("u003c")
                && !tail_trim.starts_with('"')
                && !tail_trim.starts_with('\'')
                && !tail_trim.starts_with(',')
                && !tail_trim.starts_with('}')
                && !tail_trim.starts_with(']')
                && tail_trim != "[redacted]"
                && tail_trim != "u0027"
                && tail_trim != "u0027recursion limit exceeded'"
            {
                return false;
            }
            pos = consumed_close.max(after_km);
            safe_floor = pos;
            continue;
        }

        if is_open_tag || is_colon_open_frag {
            saw_any_tag_syntax = true;
            let after = &lower[after_km..];
            if is_colon_open_frag {
                if has_unapproved_diag_context(&lower[..km_pos - 1]) {
                    return false;
                }
                let after_gt = after
                    .strip_prefix('>')
                    .or_else(|| after.strip_prefix("&gt;"))
                    .unwrap_or("");
                if after_gt.is_empty() {
                    if !lower[..km_pos - 1].trim().is_empty() {
                        return false;
                    }
                    pos = after_km;
                    continue;
                }
                let t = after_gt.trim_start();
                if !(t.starts_with("[redacted]</")
                    || t.starts_with("[redacted]&lt;/")
                    || t.starts_with("[redacted]\\u003c/")
                    || t.starts_with("[redacted]u003c/"))
                {
                    return false;
                }
                pos = after_km;
                continue;
            }
            if !matches!(
                after.as_bytes().first().copied(),
                Some(b'>' | b'/' | b' ' | b'\t' | b'\r' | b'\n')
            ) && !after.starts_with("&gt;")
                && !after.starts_with("\\u003e")
                && !after.starts_with("u003e")
            {
                return false;
            }
            if let Some((gt_rel, gt_len, is_valid_self_closing)) = find_keymaterial_tag_close(after) {
                let before_gt = after[..gt_rel].trim_end();
                if before_gt.ends_with('/') {
                    if !is_valid_self_closing {
                        return false;
                    }
                    pos = after_km + gt_rel + gt_len;
                    continue;
                }
                let body_after_gt = after[gt_rel + gt_len..].trim_start();
                if body_after_gt.starts_with("[redacted]</")
                    || body_after_gt.starts_with("[redacted]&lt;/")
                    || body_after_gt.starts_with("[redacted]\\u003c/")
                    || body_after_gt.starts_with("[redacted]u003c/")
                    || body_after_gt.starts_with("synthetic-protected-blob</")
                    || body_after_gt.starts_with("synthetic-protected-blob&lt;/")
                    || body_after_gt.starts_with("synthetic-protected-blob\\u003c/")
                    || body_after_gt.starts_with("synthetic-protected-blobu003c/")
                {
                    pos = after_km + gt_rel + gt_len;
                    continue;
                }
                return false;
            }
            return false;
        }

        if !is_benign_keymaterial_symbol_line(true, lower) {
            return false;
        }
        pos = after_km;
    }

    saw_any_tag_syntax || saw_safe_diag
}
pub(crate) fn has_unsafe_keymaterial_line(is_net2rust_bin: bool, strings_buf: &str) -> bool {
    if !contains_ascii_ci(strings_buf.as_bytes(), b"keymaterial") {
        return false;
    }
    for line in strings_buf.lines() {
        if !contains_ascii_ci(line.as_bytes(), b"keymaterial") {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        if !is_net2rust_bin {
            return true;
        }
        if lower == "keymaterial" || lower == ":keymaterial" {
            continue;
        }
        let has_tag_or_diag_syntax = lower.contains("<keymaterial")
            || lower.contains("</keymaterial")
            || lower.contains("&lt;keymaterial")
            || lower.contains("&lt;/keymaterial")
            || lower.contains("u003ckeymaterial")
            || lower.contains("u003c/keymaterial")
            || lower.contains(":keymaterial>")
            || lower.contains(":keymaterial&gt;")
            || lower.contains("r4 violation:")
            || lower.contains("r4 keymaterial redaction");
        if has_tag_or_diag_syntax {
            if !is_safe_keymaterial_tag_line(&lower) {
                return true;
            }
        } else if !is_benign_keymaterial_symbol_line(is_net2rust_bin, &lower) {
            return true;
        }
    }
    false
}
