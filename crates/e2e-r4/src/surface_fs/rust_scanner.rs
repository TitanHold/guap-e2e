use super::*;

pub(crate) fn compute_command_attr_flags(lines: &[&str], line_spans: &[Vec<Span>]) -> Vec<bool> {
    let mut flags = vec![false; lines.len()];
    let mut in_cmd_attr = false;
    let mut paren_depth: i32 = 0;

    for (idx, line) in lines.iter().enumerate() {
        let code = strip_comments_and_strings(line, &line_spans[idx]);
        if in_cmd_attr {
            flags[idx] = true;
        }
        if let Some(pos) = code.find("#[command(") {
            in_cmd_attr = true;
            paren_depth = 0;
            flags[idx] = true;
            for ch in code[pos + 2..].chars() {
                if ch == '(' {
                    paren_depth += 1;
                } else if ch == ')' {
                    paren_depth -= 1;
                    if paren_depth <= 0 {
                        in_cmd_attr = false;
                        break;
                    }
                }
            }
        } else if in_cmd_attr {
            for ch in code.chars() {
                if ch == '(' {
                    paren_depth += 1;
                } else if ch == ')' {
                    paren_depth -= 1;
                    if paren_depth <= 0 {
                        in_cmd_attr = false;
                        break;
                    }
                }
            }
        }
    }
    flags
}

pub(crate) fn extract_paren_call_args_across_lines(
    lines: &[&str],
    line_spans: &[Vec<Span>],
    start_line: usize,
    start_col: usize,
) -> Option<Vec<String>> {
    let mut buf = String::new();
    let mut started = false;
    let mut paren_depth: i32 = 0;

    for l_idx in start_line..lines.len().min(start_line + 32) {
        let line = lines[l_idx];
        let spans = &line_spans[l_idx];
        let offset_base = if l_idx == start_line { start_col } else { 0 };

        for sp in spans {
            if sp.is_comment {
                continue;
            }
            let s = sp.start.max(offset_base);
            if s >= sp.end {
                continue;
            }
            let seg = &line[s..sp.end];
            if sp.is_string {
                if started {
                    buf.push_str(seg);
                }
                continue;
            }
            for ch in seg.chars() {
                if !started {
                    if ch == '(' {
                        started = true;
                        paren_depth = 1;
                    } else if ch == ';' {
                        return None;
                    }
                } else if ch == '(' {
                    paren_depth += 1;
                    buf.push(ch);
                } else if ch == ')' {
                    paren_depth -= 1;
                    if paren_depth == 0 {
                        return Some(split_top_level_args(&buf));
                    }
                    buf.push(ch);
                } else {
                    buf.push(ch);
                }
            }
        }
        if started {
            buf.push(' ');
        }
    }

    None
}

pub(crate) fn split_top_level_args(inner: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut cur = String::new();
    let mut paren_d = 0i32;
    let mut bracket_d = 0i32;
    let mut brace_d = 0i32;
    let mut angle_d = 0i32;
    let mut in_str = false;
    let mut escaped = false;

    for ch in inner.chars() {
        if in_str {
            cur.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        match ch {
            '"' => {
                in_str = true;
                cur.push(ch);
            }
            '(' => {
                paren_d += 1;
                cur.push(ch);
            }
            ')' => {
                paren_d = (paren_d - 1).max(0);
                cur.push(ch);
            }
            '[' => {
                bracket_d += 1;
                cur.push(ch);
            }
            ']' => {
                bracket_d = (bracket_d - 1).max(0);
                cur.push(ch);
            }
            '{' => {
                brace_d += 1;
                cur.push(ch);
            }
            '}' => {
                brace_d = (brace_d - 1).max(0);
                cur.push(ch);
            }
            '<' => {
                angle_d += 1;
                cur.push(ch);
            }
            '>' => {
                angle_d = (angle_d - 1).max(0);
                cur.push(ch);
            }
            ',' if paren_d == 0 && bracket_d == 0 && brace_d == 0 && angle_d == 0 => {
                args.push(cur.trim().to_string());
                cur.clear();
            }
            _ => cur.push(ch),
        }
    }
    let tail = cur.trim();
    if !tail.is_empty() {
        args.push(tail.to_string());
    }
    args
}

pub(crate) fn is_in_use_import_stmt(lines: &[&str], line_spans: &[Vec<Span>], idx: usize) -> bool {
    let start = idx.saturating_sub(20);
    for k in (start..=idx).rev() {
        let stripped = strip_comments_and_strings(lines[k], &line_spans[k]);
        let t = stripped.trim();
        if k < idx && t.ends_with(';') {
            return false;
        }
        if t.starts_with("use ")
            || t.starts_with("pub use ")
            || t.starts_with("pub(crate) use ")
            || t.starts_with("pub(super) use ")
        {
            return true;
        }
        if k < idx
            && (t.starts_with("fn ")
                || t.starts_with("pub fn ")
                || t.starts_with("let ")
                || t.starts_with("unsafe ")
                || t.starts_with("impl "))
        {
            return false;
        }
    }
    false
}

pub(crate) fn has_virtual_alloc_ex_unsafe_protect(lines: &[&str], line_spans: &[Vec<Span>]) -> bool {
    let safe_rw_protect_re = Regex::new(
        r"(?i)^(?:(?:[a-zA-Z0-9_]+::)*PAGE_READWRITE|(?:[a-zA-Z0-9_]+::)*PAGE_PROTECTION_FLAGS\s*\(\s*(?:0x0*4|4)(?:_?(?:u|i)(?:8|16|32|64|128|size))?\s*\)|(?:0x0*4|4)(?:_?(?:u|i)(?:8|16|32|64|128|size))?)$",
    )
    .expect("valid safe_rw_protect_re");

    for (idx, line) in lines.iter().enumerate() {
        let spans = &line_spans[idx];
        for (pos, _) in line.match_indices("VirtualAllocEx") {
            let Some(sp) = span_for_byte(spans, pos) else {
                continue;
            };
            if sp.is_comment || sp.is_string {
                continue;
            }
            if is_in_use_import_stmt(lines, line_spans, idx) {
                continue;
            }
            let Some(args) = extract_paren_call_args_across_lines(lines, line_spans, idx, pos + "VirtualAllocEx".len())
            else {
                return true;
            };
            if args.len() != 5 || !safe_rw_protect_re.is_match(args[4].trim()) {
                return true;
            }
        }
    }
    false
}

pub(crate) fn has_multiline_wlan_get_profile_plaintext(
    lines: &[&str],
    line_spans: &[Vec<Span>],
) -> Vec<(usize, String)> {
    let flag_re = Regex::new(
        r"(?i)(?:\b0x[0_]*4(?:_?(?:u|i)(?:8|16|32|64|128|size))?\b|\bWLAN_PROFILE_GET_PLAINTEXT_KEY\b|\bFORBIDDEN_WLAN_PROFILE_FLAG\b)",
    )
    .expect("valid wlan flag regex");
    let pdw_flags_4_re = Regex::new(
        r"(?i)(?:^|[^a-zA-Z0-9_])(?:0x[0_]*4|0o0*4|0b0*100|4)(?:_?(?:u|i)(?:8|16|32|64|128|size))?(?:$|[^a-zA-Z0-9_])",
    )
    .expect("valid pdw_flags_4_re");
    let mut hits = Vec::new();
    for (idx, line) in lines.iter().enumerate() {
        let spans = &line_spans[idx];
        for (pos, _) in line.match_indices("WlanGetProfile") {
            let Some(sp) = span_for_byte(spans, pos) else {
                continue;
            };
            if sp.is_comment || sp.is_string {
                continue;
            }
            if let Some(args) =
                extract_paren_call_args_across_lines(lines, line_spans, idx, pos + "WlanGetProfile".len())
            {
                let joined = args.join(", ");
                if let Some(m) = flag_re.find(&joined) {
                    hits.push((idx + 1, format!("WlanGetProfile(..., {})", m.as_str())));
                } else if let Some(arg5) = args.get(5)
                    && pdw_flags_4_re.is_match(arg5)
                {
                    hits.push((idx + 1, format!("WlanGetProfile(..., {})", arg5.trim())));
                }
            }
        }
    }
    hits
}

pub(crate) fn find_enclosing_src_dir(path: &Path) -> Option<PathBuf> {
    let mut cur = path.parent();
    while let Some(dir) = cur {
        if dir.file_name().is_some_and(|n| n.eq_ignore_ascii_case("src")) {
            return Some(dir.to_path_buf());
        }
        cur = dir.parent();
    }
    None
}

pub(crate) struct LazyRustAst<'a> {
    pub(crate) cached: Option<Option<crate::rust_ast::RustAstIndex>>,
    pub(crate) path: &'a Path,
    pub(crate) guap_root: &'a Path,
    pub(crate) extra_excludes: &'a HashSet<String>,
    pub(crate) is_path_test: bool,
    pub(crate) rel_norm: &'a str,
    pub(crate) content: &'a str,
    pub(crate) crate_src_ast_cache: &'a mut HashMap<PathBuf, Option<HashMap<PathBuf, crate::rust_ast::RustAstIndex>>>,
}

impl<'a> LazyRustAst<'a> {
    pub(crate) fn get(&mut self) -> Option<&crate::rust_ast::RustAstIndex> {
        if self.cached.is_none() {
            let parsed = if !self.is_path_test
                && let Some(src_dir) = find_enclosing_src_dir(self.path)
            {
                if !self.crate_src_ast_cache.contains_key(&src_dir) {
                    let mut group_files: Vec<(PathBuf, String, String)> = Vec::new();
                    let mut read_failed = false;
                    for ent in WalkDir::new(&src_dir)
                        .follow_links(false)
                        .into_iter()
                        .filter_entry(|e| should_visit(self.guap_root, e, self.extra_excludes))
                    {
                        let Ok(ent) = ent else {
                            read_failed = true;
                            break;
                        };
                        if !ent.file_type().is_file() {
                            continue;
                        }
                        let p = ent.path();
                        if !p.extension().is_some_and(|ext| ext.eq_ignore_ascii_case("rs")) {
                            continue;
                        }
                        let r_norm = normalize_rel_path(self.guap_root, p);
                        let r_low = r_norm.to_ascii_lowercase();
                        if r_low.contains("/tests/") || r_low.ends_with("/tests.rs") || r_low == "tests.rs" {
                            continue;
                        }
                        let src_text = if p == self.path {
                            self.content.to_string()
                        } else if let Ok(txt) = super::read_source_text_lossy(p) {
                            txt
                        } else {
                            read_failed = true;
                            break;
                        };
                        group_files.push((p.to_path_buf(), r_norm, src_text));
                    }
                    let group_res = if read_failed {
                        None
                    } else {
                        crate::rust_ast::RustAstIndex::parse_crate_src_group(&group_files)
                    };
                    self.crate_src_ast_cache.insert(src_dir.clone(), group_res);
                }
                self.crate_src_ast_cache
                    .get_mut(&src_dir)
                    .and_then(|opt| opt.as_mut())
                    .and_then(|map| map.remove(self.path))
            } else {
                crate::rust_ast::RustAstIndex::parse(self.rel_norm, self.content)
            };
            self.cached = Some(parsed);
        }
        self.cached.as_ref().and_then(|opt| opt.as_ref())
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn scan_rust_file(
    path: &Path,
    guap_root: &Path,
    extra_excludes: &HashSet<String>,
    rel_norm: &str,
    content: &str,
    registry: &RuleRegistry,
    chrome_baseline_set: &HashSet<&str>,
    cross_ws_chrome_re: &Regex,
    chrome_new_expansion_re: &Regex,
    chrome_banned_api_re: &Regex,
    crate_src_ast_cache: &mut HashMap<PathBuf, Option<HashMap<PathBuf, crate::rust_ast::RustAstIndex>>>,
    violations: &mut Vec<R4Violation>,
) {
    let in_chrome2rust = is_under_workspace(rel_norm, "chrome2rust");
    let in_winctl2rust = is_under_workspace(rel_norm, "winctl2rust");
    let rel_lower = rel_norm.to_ascii_lowercase();
    let is_path_test = rel_lower.contains("/tests/") || rel_lower.ends_with("/tests.rs") || rel_lower == "tests.rs";

    let chrome_rel = if in_chrome2rust {
        rel_norm
            .split_once("chrome2rust/")
            .map(|(_, rest)| rest)
            .unwrap_or(rel_norm)
    } else {
        ""
    };
    let is_chrome_baseline_file = in_chrome2rust && chrome_baseline_set.contains(chrome_rel);

    let lines: Vec<&str> = content.lines().collect();
    let mut lex_state = RustLexerState::default();
    let mut line_spans: Vec<Vec<Span>> = Vec::with_capacity(lines.len());
    for line in &lines {
        line_spans.push(lex_rust_line(line, &mut lex_state));
    }

    let block_comment_negated = compute_block_comment_negated(&lines, &line_spans, registry);
    let command_attr_flags = compute_command_attr_flags(&lines, &line_spans);

    let mut file_code_no_comments = String::with_capacity(content.len());
    let mut file_code_only = String::with_capacity(content.len());
    for (i, line) in lines.iter().enumerate() {
        file_code_no_comments.push_str(&strip_comments_from_line(line, &line_spans[i]));
        file_code_no_comments.push('\n');
        file_code_only.push_str(&strip_comments_and_strings(line, &line_spans[i]));
        file_code_only.push('\n');
    }

    let is_winctl_ctrl_export = in_winctl2rust
        && (rel_lower.ends_with("/ctrl_export.rs")
            || rel_lower == "ctrl_export.rs"
            || ((rel_lower.ends_with("winctl2rust-desktop/src/win32_backend.rs")
                || rel_lower.ends_with("winctl2rust-desktop/src/win32_backend/ctrl_remote.rs"))
                && (file_code_only.contains("LVM_GETITEM") || file_code_only.contains("TVM_GETITEM"))));

    let file_has_audio_context = registry.acm_audio_context_regex.is_match(content);
    let file_has_wpm_struct_code = registry.wpm_struct_regex.is_match(&file_code_only);
    let file_has_wpm_exec = registry.wpm_exec_or_inj_regex.is_match(&file_code_no_comments)
        || has_virtual_alloc_ex_unsafe_protect(&lines, &line_spans);
    let file_has_wlan_get_profile = file_code_no_comments.contains("WlanGetProfile")
        || file_code_no_comments.contains("WLAN_PROFILE_GET_PLAINTEXT_KEY");

    for (line_no, sym) in has_multiline_wlan_get_profile_plaintext(&lines, &line_spans) {
        violations.push(R4Violation {
            category: "credential_api".to_string(),
            rule_id: "R4-API-CRED-05".to_string(),
            path: path.to_path_buf(),
            line: Some(line_no),
            matched_symbol: sym,
            detail: "Wi-Fi plaintext key recovery (WLAN_PROFILE_GET_PLAINTEXT_KEY / keyMaterial)".to_string(),
        });
    }

    // Lazy AST index: parsed at most once on first R4 match in the file (fail-closed if syn::parse_file errors).
    let mut ast_cache = LazyRustAst {
        cached: None,
        path,
        guap_root,
        extra_excludes,
        is_path_test,
        rel_norm,
        content,
        crate_src_ast_cache,
    };
    let mut line_starts_cache: Option<Vec<usize>> = None;

    for (idx, line) in lines.iter().enumerate() {
        let line_no = idx + 1;
        let spans = &line_spans[idx];
        let in_cmd_attr = command_attr_flags[idx];
        let line_code_no_comments = strip_comments_from_line(line, spans);

        for (rule_idx, m_start, m_end, matched) in registry.scan_all_source_matches(line) {
            let rule = &registry.rules[rule_idx];
            if rule.def.rule_id == "R4-INJ-02"
                && matched.eq_ignore_ascii_case("QUEUE_USER_APC")
                && line[m_end..].to_ascii_uppercase().starts_with("_FLAGS")
            {
                continue;
            }
            let Some(span) = span_for_byte(spans, m_start) else {
                continue;
            };

            if rule.def.rule_id == "R4-CRED-02"
                && matched.eq_ignore_ascii_case("product_key")
                && !span.is_comment
                && !span.is_string
                && !in_cmd_attr
                && !is_command_or_tool_id_line(line, in_cmd_attr)
            {
                let full_ident = expand_ident_for_fs(line, m_start, m_end).to_ascii_lowercase();
                if full_ident == "has_single_product_key" || full_ident == "is_single_product_key" {
                    continue;
                }
            }

            if rule.def.rule_id == "R4-API-CRED-05"
                && (matched.eq_ignore_ascii_case("keymaterial") || matched.eq_ignore_ascii_case("key_material"))
                && !span.is_comment
                && !span.is_string
                && !file_has_wlan_get_profile
            {
                let full_ident = expand_ident_for_fs(line, m_start, m_end);
                if let Some(ast) = ast_cache.get()
                    && !ast.file_has_wlan_get_profile
                {
                    let abs_pos = ast.abs_byte_from_line_offset(idx, m_start);
                    if ast.in_verified_wlan_item(abs_pos) {
                        let known_verified = ast.verified_wlan_idents.contains(full_ident)
                            || crate::rust_ast::is_known_cross_crate_wlan_ident(full_ident);
                        if known_verified {
                            continue;
                        }
                        if !crate::rust_ast::has_dangerous_wlan_fn_verb(full_ident, true)
                            && ast.verified_wlan_non_fn_idents.contains(full_ident)
                        {
                            let ident_start_line = {
                                let b = line.as_bytes();
                                let mut s = m_start;
                                while s > 0 && (b[s - 1].is_ascii_alphanumeric() || b[s - 1] == b'_') {
                                    s -= 1;
                                }
                                s
                            };
                            let ident_end_line = {
                                let b = line.as_bytes();
                                let mut e = m_end;
                                while e < b.len() && (b[e].is_ascii_alphanumeric() || b[e] == b'_') {
                                    e += 1;
                                }
                                e
                            };
                            let abs_ident_start = ast.abs_byte_from_line_offset(idx, ident_start_line);
                            let abs_ident_end = ast.abs_byte_from_line_offset(idx, ident_end_line);
                            let before_ctx = content[..abs_ident_start].trim_end();
                            let after_ctx = content[abs_ident_end..].trim_start();
                            let is_external_path = before_ctx.ends_with("::") || after_ctx.starts_with("::");
                            let is_call = after_ctx.starts_with('(') || after_ctx.starts_with("::<");
                            if !is_external_path
                                && !is_call
                                && !ast
                                    .fns
                                    .iter()
                                    .any(|fn_item| fn_item.name == full_ident && !fn_item.is_verified_wlan)
                            {
                                continue;
                            }
                        }
                    }
                    let in_test_context = ast.in_test_context(abs_pos);
                    if ast.file_has_verified_wlan
                        && ast.verified_wlan_idents.contains(full_ident)
                        && let Some(f) = ast.enclosing_fn(abs_pos)
                        && !f.has_exec_sink
                        && !f.has_io_sink
                        && !f.has_unsafe_wlan_extraction
                    {
                        let bad_verb = if in_test_context {
                            crate::rust_ast::has_dangerous_wlan_test_fn_verb(&f.name)
                        } else {
                            crate::rust_ast::has_dangerous_wlan_fn_verb(&f.name, false)
                        };
                        if !bad_verb {
                            let safe_test_caller = in_test_context && !f.has_slice_or_split;
                            let safe_prod_caller = f.is_verified_wlan
                                || (!f.has_mut_param
                                    && !f.has_slice_or_split
                                    && matches!(
                                        f.ret_type_str.as_deref(),
                                        None | Some("()")
                                            | Some("bool")
                                            | Some("usize")
                                            | Some("Option<usize>")
                                            | Some("Option<(usize,usize)>")
                                            | Some("Result<(),&'staticstr>")
                                            | Some("Result<(),ReportError>")
                                            | Some("Result<(),NetError>")
                                            | Some("Result<bool,&'staticstr>")
                                            | Some("Result<bool,ReportError>")
                                            | Some("Result<bool,NetError>")
                                    ));
                            if safe_test_caller || safe_prod_caller {
                                continue;
                            }
                        }
                    }
                    if in_test_context
                        && full_ident.starts_with("test_")
                        && (full_ident.contains("redact") || full_ident.contains("_r4_"))
                        && !crate::rust_ast::has_dangerous_wlan_test_fn_verb(full_ident)
                        && let Some(f) = ast.enclosing_fn(abs_pos)
                        && !f.has_exec_sink
                        && !f.has_io_sink
                        && !f.has_slice_or_split
                        && (f.callees.iter().any(|c| {
                            if c == "render_report" {
                                return true;
                            }
                            if let Some(local_f) = ast.fns.iter().find(|lf| lf.name == *c) {
                                local_f.is_verified_wlan
                            } else {
                                crate::rust_ast::is_known_cross_crate_wlan_ident(c)
                            }
                        }) || ast.macro_calls.iter().any(|m| {
                            m.span.0 >= f.span.0 && m.span.1 <= f.span.1 && m.is_negative_assert && !m.has_sink
                        }))
                    {
                        continue;
                    }
                }
            }

            if span.is_comment {
                let mut is_r4_test_comment = false;
                if rule.def.rule_id == "R4-API-CRED-05"
                    && matched.eq_ignore_ascii_case("keymaterial")
                    && !file_has_wlan_get_profile
                    && let Some(ast) = ast_cache.get()
                    && !ast.file_has_wlan_get_profile
                {
                    let abs_pos = ast.abs_byte_from_line_offset(idx, m_start);
                    if ast.in_test_context(abs_pos)
                        && let Some(f) = ast.enclosing_fn(abs_pos)
                        && (f.name.starts_with("test_r4") || f.name.contains("_r4_"))
                        && !crate::rust_ast::has_dangerous_wlan_test_fn_verb(&f.name)
                        && !f.has_exec_sink
                        && !f.has_io_sink
                        && !f.has_slice_or_split
                        && f.callees
                            .iter()
                            .any(|c| c.starts_with("assert_r4_clean") || c.starts_with("sanitize_wlan"))
                    {
                        is_r4_test_comment = true;
                    }
                }
                let in_verified_wlan = rule.def.rule_id == "R4-API-CRED-05"
                    && matched.eq_ignore_ascii_case("keymaterial")
                    && ast_cache.get().is_some_and(|ast| {
                        let abs_pos = ast.abs_byte_from_line_offset(idx, m_start);
                        ast.in_verified_wlan_item(abs_pos)
                    });
                let is_neg = (rule.def.allow_negation_in_comments
                    && (registry.is_negated_text(&line[span.start..span.end])
                        || span
                            .block_comment_id
                            .is_some_and(|id| block_comment_negated.contains(&id))))
                    || in_verified_wlan
                    || is_r4_test_comment;
                if is_neg {
                    continue;
                }
            } else if span.is_string
                && !is_command_or_tool_id_line(line, in_cmd_attr)
                && rule.def.allow_negation_in_strings
            {
                let str_slice = &line[span.start..span.end];
                let rel_start = m_start.saturating_sub(span.start);
                let rel_end = m_end.saturating_sub(span.start).min(str_slice.len());
                if crate::surface_cli_mcp::is_negated_exclusion_at_span_with_fs(
                    str_slice,
                    rel_start,
                    rel_end,
                    rule.def.rule_id,
                    &matched,
                    true,
                ) {
                    continue;
                }
                if let Some(ast) = ast_cache.get() {
                    let abs_start = ast.abs_byte_from_line_offset(idx, span.start);
                    let abs_end = ast.abs_byte_from_line_offset(idx, span.end);
                    if ast.is_safe_string_literal(content, abs_start, abs_end, rule.def.rule_id, &matched) {
                        continue;
                    }
                }
            }

            match rule.def.kind {
                RuleKind::Standard => {
                    violations.push(R4Violation {
                        category: rule.def.category.to_string(),
                        rule_id: rule.def.rule_id.to_string(),
                        path: path.to_path_buf(),
                        line: Some(line_no),
                        matched_symbol: matched,
                        detail: rule.def.description.to_string(),
                    });
                }
                RuleKind::ApiCredPek => {
                    let start_w = idx.saturating_sub(2);
                    let end_w = (idx + 3).min(lines.len());
                    let window = lines[start_w..end_w].join("\n");
                    if matched.eq_ignore_ascii_case("PEK") && !registry.pek_context_regex.is_match(&window) {
                        continue;
                    }
                    let norm_m: String = matched
                        .chars()
                        .filter(|c| c.is_ascii_alphanumeric())
                        .flat_map(|c| c.to_lowercase())
                        .collect();
                    if norm_m == "syskey" && !registry.pek_context_regex.is_match(&window) {
                        let raw_ident = expand_ident_for_fs(line, m_start, m_end);
                        let full_ident = raw_ident.to_ascii_lowercase();
                        let is_exact_ui = matches!(
                            full_ident.as_str(),
                            "handle_sys_key"
                                | "handlesyskey"
                                | "handle_syskey"
                                | "on_sys_key"
                                | "onsyskey"
                                | "on_syskey"
                                | "wm_syskey"
                                | "wm_syskeydown"
                                | "wm_syskeyup"
                                | "wm_syskeychar"
                                | "wm_sysdeadchar"
                                | "wmsyskeydown"
                                | "wmsyskeyup"
                                | "sys_key_down"
                                | "syskeydown"
                                | "sys_key_up"
                                | "syskeyup"
                                | "sys_key_event"
                                | "syskeyevent"
                                | "sys_key_code"
                                | "syskeycode"
                                | "sys_key_press"
                                | "syskeypress"
                                | "sys_key_char"
                                | "syskeychar"
                                | "translate_sys_key"
                                | "translatesyskey"
                                | "process_sys_key"
                                | "processsyskey"
                                | "dispatch_sys_key"
                                | "dispatchsyskey"
                        );
                        if is_exact_ui
                            && !crate::rules::has_syskey_offensive_context(raw_ident)
                            && !crate::rules::has_syskey_offensive_context(&window)
                        {
                            continue;
                        }
                    }
                    violations.push(R4Violation {
                        category: rule.def.category.to_string(),
                        rule_id: rule.def.rule_id.to_string(),
                        path: path.to_path_buf(),
                        line: Some(line_no),
                        matched_symbol: matched,
                        detail: rule.def.description.to_string(),
                    });
                }
                RuleKind::LegacyAcm => {
                    if matched.eq_ignore_ascii_case("acm") {
                        let is_cmd_acm = registry.acm_standalone_id_regex.is_match(&line_code_no_comments)
                            || (in_cmd_attr
                                && (line.to_ascii_lowercase().contains("name = \"acm\"")
                                    || line.to_ascii_lowercase().contains("name=\"acm\"")
                                    || line.to_ascii_lowercase().contains("alias = \"acm\"")
                                    || line.to_ascii_lowercase().contains("alias=\"acm\"")));
                        if !is_cmd_acm && (registry.acm_audio_context_regex.is_match(line) || file_has_audio_context) {
                            continue;
                        }
                    }
                    violations.push(R4Violation {
                        category: rule.def.category.to_string(),
                        rule_id: rule.def.rule_id.to_string(),
                        path: path.to_path_buf(),
                        line: Some(line_no),
                        matched_symbol: matched,
                        detail: rule.def.description.to_string(),
                    });
                }
                RuleKind::InjSetWindowsHookEx => {
                    if registry.hook_dangerous_const_regex.is_match(&matched) {
                        violations.push(R4Violation {
                            category: rule.def.category.to_string(),
                            rule_id: rule.def.rule_id.to_string(),
                            path: path.to_path_buf(),
                            line: Some(line_no),
                            matched_symbol: matched,
                            detail: rule.def.description.to_string(),
                        });
                    } else if !span.is_comment && !span.is_string {
                        let is_safe_ll_hook = if in_winctl2rust
                            && let Some(args) = extract_paren_call_args_across_lines(&lines, &line_spans, idx, m_start)
                            && args.len() >= 4
                        {
                            let arg_hook = args[0].trim();
                            let arg_hmod = args[2].trim();
                            let arg_hmod_lower = arg_hmod.to_ascii_lowercase();
                            registry.hook_ll_const_regex.is_match(arg_hook)
                                && !registry.hook_dangerous_const_regex.is_match(arg_hook)
                                && arg_hook != "5"
                                && registry.hook_null_hinstance_regex.is_match(arg_hmod)
                                && !arg_hmod_lower.contains(".dll")
                                && !arg_hmod_lower.contains("loadlibrary")
                        } else {
                            false
                        };
                        if !is_safe_ll_hook {
                            violations.push(R4Violation {
                                category: rule.def.category.to_string(),
                                rule_id: rule.def.rule_id.to_string(),
                                path: path.to_path_buf(),
                                line: Some(line_no),
                                matched_symbol: matched,
                                detail: "SetWindowsHookEx outside permitted winctl2rust low-level null-HINSTANCE hook"
                                    .to_string(),
                            });
                        }
                    } else {
                        violations.push(R4Violation {
                            category: rule.def.category.to_string(),
                            rule_id: rule.def.rule_id.to_string(),
                            path: path.to_path_buf(),
                            line: Some(line_no),
                            matched_symbol: matched,
                            detail: rule.def.description.to_string(),
                        });
                    }
                }
                RuleKind::InjWriteProcessMemory => {
                    let is_safe_ctrl_export = !span.is_comment
                        && !span.is_string
                        && is_winctl_ctrl_export
                        && file_has_wpm_struct_code
                        && !file_has_wpm_exec;
                    if !is_safe_ctrl_export {
                        violations.push(R4Violation {
                            category: rule.def.category.to_string(),
                            rule_id: rule.def.rule_id.to_string(),
                            path: path.to_path_buf(),
                            line: Some(line_no),
                            matched_symbol: matched,
                            detail: "WriteProcessMemory outside permitted winctl2rust-desktop control-export LVITEMW/TVITEMW marshaling".to_string(),
                        });
                    }
                }
            }
        }

        let mut banned_offset = 0usize;
        while banned_offset <= line.len() {
            let Some(caps) = chrome_banned_api_re.captures_at(line, banned_offset) else {
                break;
            };
            let Some(m) = caps.get(1) else {
                break;
            };
            let matched = m.as_str();
            let allow_here = !in_chrome2rust && matched.eq_ignore_ascii_case("CryptProtectData");
            if !allow_here
                && !is_line_negated_at_pos(
                    line,
                    m.start(),
                    m.end(),
                    spans,
                    in_cmd_attr,
                    &block_comment_negated,
                    registry,
                    content,
                    idx,
                    &mut ast_cache,
                    &mut line_starts_cache,
                    rel_norm,
                    "R4-BASELINE-CHROME",
                    matched,
                )
            {
                violations.push(R4Violation {
                    category: "baseline_chrome".to_string(),
                    rule_id: "R4-BASELINE-CHROME".to_string(),
                    path: path.to_path_buf(),
                    line: Some(line_no),
                    matched_symbol: matched.to_string(),
                    detail: "Prohibited browser/NSS/DPAPI credential API".to_string(),
                });
            }
            banned_offset = m.end().max(banned_offset + 1);
        }

        if !in_chrome2rust {
            for m in cross_ws_chrome_re.find_iter(line) {
                if !is_line_negated_at_pos(
                    line,
                    m.start(),
                    m.end(),
                    spans,
                    in_cmd_attr,
                    &block_comment_negated,
                    registry,
                    content,
                    idx,
                    &mut ast_cache,
                    &mut line_starts_cache,
                    rel_norm,
                    "R4-BASELINE-CHROME",
                    m.as_str(),
                ) {
                    violations.push(R4Violation {
                        category: "baseline_chrome".to_string(),
                        rule_id: "R4-BASELINE-CHROME".to_string(),
                        path: path.to_path_buf(),
                        line: Some(line_no),
                        matched_symbol: m.as_str().to_string(),
                        detail: "Non-chrome2rust crate must not import chrome2rust login/crypto baseline".to_string(),
                    });
                }
            }
        }

        if in_chrome2rust && !is_chrome_baseline_file && rel_norm.contains("chrome2rust/crates/") {
            for m in chrome_new_expansion_re.find_iter(line) {
                if !is_line_negated_at_pos(
                    line,
                    m.start(),
                    m.end(),
                    spans,
                    in_cmd_attr,
                    &block_comment_negated,
                    registry,
                    content,
                    idx,
                    &mut ast_cache,
                    &mut line_starts_cache,
                    rel_norm,
                    "R4-BASELINE-CHROME",
                    m.as_str(),
                ) {
                    violations.push(R4Violation {
                        category: "baseline_chrome".to_string(),
                        rule_id: "R4-BASELINE-CHROME".to_string(),
                        path: path.to_path_buf(),
                        line: Some(line_no),
                        matched_symbol: m.as_str().to_string(),
                        detail:
                            "New chrome2rust module outside baseline must not expand login/credential/DPAPI parsing"
                                .to_string(),
                    });
                }
            }
        }
    }
    if (content.contains("concat!") || content.contains("include_str!") || content.contains("include_bytes!"))
        && let Some(ast) = ast_cache.get()
    {
        let line_of_byte = |bpos: usize| -> usize {
            match ast.line_starts.binary_search(&bpos) {
                Ok(i) => i + 1,
                Err(i) => i,
            }
        };
        for &(pos, ref joined) in &ast.concat_strings {
            let in_test_ctx = is_path_test || ast.in_test_context(pos);
            for (rule_idx, m_start, m_end, matched) in registry.scan_all_source_matches(joined) {
                let rule = &registry.rules[rule_idx];
                if rule.def.allow_negation_in_strings
                    && (crate::surface_cli_mcp::is_negated_exclusion_at_span_with_fs(
                        joined,
                        m_start,
                        m_end,
                        rule.def.rule_id,
                        &matched,
                        true,
                    ) || ast.is_safe_string_literal(
                        content,
                        pos,
                        (pos + 7).min(content.len()),
                        rule.def.rule_id,
                        &matched,
                    ))
                {
                    continue;
                }
                if rule.def.kind == RuleKind::ApiCredPek
                    && matched.eq_ignore_ascii_case("PEK")
                    && !registry.pek_context_regex.is_match(joined)
                {
                    continue;
                }
                if rule.def.kind == RuleKind::LegacyAcm
                    && matched.eq_ignore_ascii_case("acm")
                    && (registry.acm_audio_context_regex.is_match(joined) || file_has_audio_context)
                {
                    continue;
                }
                let _ = in_test_ctx;
                violations.push(R4Violation {
                    category: rule.def.category.to_string(),
                    rule_id: rule.def.rule_id.to_string(),
                    path: path.to_path_buf(),
                    line: Some(line_of_byte(pos)),
                    matched_symbol: matched,
                    detail: format!("concat! macro string violation: {}", rule.def.description),
                });
            }
        }
        for &(pos, ref inc_rel, is_bytes) in &ast.include_str_paths {
            let Some(parent_dir) = path.parent() else {
                continue;
            };
            let candidate = parent_dir.join(inc_rel);
            let Ok(sym_meta) = std::fs::symlink_metadata(&candidate) else {
                continue;
            };
            if !sym_meta.is_file() {
                continue;
            }
            let (Ok(canon_root), Ok(canon_cand)) =
                (std::fs::canonicalize(guap_root), std::fs::canonicalize(&candidate))
            else {
                continue;
            };
            if !canon_cand.starts_with(&canon_root) {
                continue;
            }
            if sym_meta.len() <= 2 * 1024 * 1024
                && let Ok(raw_bytes) = std::fs::read(&canon_cand)
            {
                let inc_line_no = line_of_byte(pos);
                let macro_kw = if is_bytes { "include_bytes!" } else { "include_str!" };
                if let Ok(inc_text) = std::str::from_utf8(&raw_bytes) {
                    for inc_line in inc_text.lines() {
                        for (rule_idx, m_start, m_end, matched) in registry.scan_all_source_matches(inc_line) {
                            let rule = &registry.rules[rule_idx];
                            if rule.def.allow_negation_in_strings
                                && crate::surface_cli_mcp::is_negated_exclusion_at_span_with_fs(
                                    inc_line,
                                    m_start,
                                    m_end,
                                    rule.def.rule_id,
                                    &matched,
                                    true,
                                )
                            {
                                continue;
                            }
                            if rule.def.kind == RuleKind::ApiCredPek
                                && matched.eq_ignore_ascii_case("PEK")
                                && !registry.pek_context_regex.is_match(inc_line)
                            {
                                continue;
                            }
                            if rule.def.kind == RuleKind::LegacyAcm
                                && matched.eq_ignore_ascii_case("acm")
                                && (registry.acm_audio_context_regex.is_match(inc_line) || file_has_audio_context)
                            {
                                continue;
                            }
                            violations.push(R4Violation {
                                category: rule.def.category.to_string(),
                                rule_id: rule.def.rule_id.to_string(),
                                path: path.to_path_buf(),
                                line: Some(inc_line_no),
                                matched_symbol: matched,
                                detail: format!("{macro_kw}(\"{inc_rel}\") violation: {}", rule.def.description),
                            });
                        }
                    }
                } else {
                    let lossy = String::from_utf8_lossy(&raw_bytes);
                    for (rule_idx, matched) in registry.scan_all_binary_matches(&lossy) {
                        let rule = &registry.rules[rule_idx];
                        violations.push(R4Violation {
                            category: rule.def.category.to_string(),
                            rule_id: rule.def.rule_id.to_string(),
                            path: path.to_path_buf(),
                            line: Some(inc_line_no),
                            matched_symbol: matched,
                            detail: format!("{macro_kw}(\"{inc_rel}\") binary violation: {}", rule.def.description),
                        });
                    }
                }
            }
        }
    }
    let _ = is_path_test;
}

pub(crate) fn expand_ident_for_fs(text: &str, m_start: usize, m_end: usize) -> &str {
    let b = text.as_bytes();
    let mut s = m_start;
    while s > 0 && (b[s - 1].is_ascii_alphanumeric() || b[s - 1] == b'_') {
        s -= 1;
    }
    let mut e = m_end;
    while e < b.len() && (b[e].is_ascii_alphanumeric() || b[e] == b'_') {
        e += 1;
    }
    &text[s..e]
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn is_line_negated_at_pos(
    line: &str,
    pos: usize,
    pos_end: usize,
    spans: &[Span],
    in_cmd_attr: bool,
    block_comment_negated: &HashSet<usize>,
    registry: &RuleRegistry,
    content: &str,
    line_idx: usize,
    ast_cache: &mut LazyRustAst<'_>,
    line_starts_cache: &mut Option<Vec<usize>>,
    rel_norm: &str,
    rule_id: &str,
    matched: &str,
) -> bool {
    let _ = rel_norm;
    let Some(span) = span_for_byte(spans, pos) else {
        return false;
    };
    if span.is_comment {
        return registry.is_negated_text(&line[span.start..span.end])
            || span
                .block_comment_id
                .is_some_and(|id| block_comment_negated.contains(&id));
    }
    if span.is_string && !is_command_or_tool_id_line(line, in_cmd_attr) {
        let str_slice = &line[span.start..span.end];
        let rel_start = pos.saturating_sub(span.start);
        let rel_end = pos_end.saturating_sub(span.start).min(str_slice.len());
        if crate::surface_cli_mcp::is_negated_exclusion_at_span_with_fs(
            str_slice, rel_start, rel_end, rule_id, matched, true,
        ) {
            return true;
        }
        if let Some(ast) = ast_cache.get() {
            let _ = line_starts_cache;
            let abs_start = ast.abs_byte_from_line_offset(line_idx, span.start);
            let abs_end = ast.abs_byte_from_line_offset(line_idx, span.end);
            if ast.is_safe_string_literal(content, abs_start, abs_end, rule_id, matched) {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::RuleRegistry;
    use regex::Regex;
    use tempfile::TempDir;

    #[test]
    fn include_str_does_not_escape_guap_root() {
        let outer = TempDir::new().unwrap();
        let secret = outer.path().join("outside_secret.txt");
        std::fs::write(&secret, "WebBrowserPassView\n").unwrap();

        let root = outer.path().join("workspace_root");
        std::fs::create_dir_all(root.join("suite/src")).unwrap();
        let rs_path = root.join("suite/src/lib.rs");
        let src = r#"pub const OUTSIDE: &str = include_str!("../../../outside_secret.txt");"#;
        std::fs::write(&rs_path, src).unwrap();

        let registry = RuleRegistry::compile().unwrap();
        let baseline: HashSet<&str> = HashSet::new();
        let cross_re = Regex::new("never_match").unwrap();
        let exp_re = Regex::new("never_match").unwrap();
        let ban_re = Regex::new("never_match").unwrap();
        let mut cache = HashMap::new();
        let mut violations = Vec::new();
        scan_rust_file(
            &rs_path,
            &root,
            &HashSet::new(),
            "suite/src/lib.rs",
            src,
            &registry,
            &baseline,
            &cross_re,
            &exp_re,
            &ban_re,
            &mut cache,
            &mut violations,
        );
        assert!(
            violations.is_empty(),
            "include_str! escaping guap_root must not be read, got {violations:?}"
        );
    }
}
