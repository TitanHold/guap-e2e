use super::*;

pub(crate) fn has_top_level_python_boolean_joiner(stmt: &str) -> bool {
    let bytes = stmt.as_bytes();
    let mut depth = 0usize;
    let mut quote: Option<char> = None;
    let mut iter = stmt.char_indices();
    while let Some((i, ch)) = iter.next() {
        if let Some(q) = quote {
            if ch == '\\' {
                let _ = iter.next();
                continue;
            }
            if ch == q {
                quote = None;
            }
            continue;
        }
        if matches!(ch, '"' | '\'') {
            quote = Some(ch);
            continue;
        }
        if matches!(ch, '(' | '[' | '{') {
            depth += 1;
        } else if matches!(ch, ')' | ']' | '}') {
            depth = depth.saturating_sub(1);
        } else if depth == 0 {
            let rest = &stmt[i..];
            let rest_lower = rest.to_ascii_lowercase();
            if (rest_lower.starts_with(" or ") || rest_lower.starts_with(" and "))
                && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric())
            {
                return true;
            }
        }
    }
    false
}

pub(crate) fn is_python_safe_negated_assert_at(line: &str, m_start: usize, m_end: usize) -> bool {
    let mut seg_start = 0usize;
    let bytes = line.as_bytes();
    let mut seg_end = line.len();
    for (i, &b) in bytes.iter().enumerate() {
        if b == b';' {
            if i < m_start {
                seg_start = i + 1;
            } else if i >= m_end {
                seg_end = i;
                break;
            }
        }
    }
    let stmt = line[seg_start..seg_end].trim();
    let lower = stmt.to_ascii_lowercase();
    let is_neg_assert = lower.starts_with("assert not ")
        || lower.starts_with("self.assertfalse(")
        || lower.starts_with("self.assertnotin(");
    if !is_neg_assert {
        return false;
    }
    if has_top_level_python_boolean_joiner(stmt) {
        return false;
    }
    const SIDE_EFFECT_PATTERNS: &[&str] = &[
        "subprocess",
        "os.",
        "sys.",
        "shutil",
        "pathlib",
        "path(",
        "exec(",
        "eval(",
        "compile(",
        "open(",
        ".write",
        ".unlink",
        ".rmdir",
        ".mkdir",
        "ctypes",
        "socket",
        "urllib",
        "requests",
        "popen",
        "spawn",
        "fork",
        "pty",
        "system(",
        "__import__",
    ];
    if SIDE_EFFECT_PATTERNS.iter().any(|pat| lower.contains(pat)) {
        return false;
    }

    let cond_body = if let Some(rest) = lower.strip_prefix("assert not ") {
        rest.split('#').next().unwrap_or(rest).trim()
    } else if let Some(rest) = lower.strip_prefix("self.assertfalse(") {
        rest.strip_suffix(')').unwrap_or(rest).trim()
    } else if let Some(rest) = lower.strip_prefix("self.assertnotin(") {
        let inner = rest.strip_suffix(')').unwrap_or(rest).trim();
        return inner.contains(',') && !python_cond_has_non_pure_call(inner);
    } else {
        return false;
    };

    let has_safe_cmp = cond_body.contains(" in ")
        || cond_body.contains(" not in ")
        || cond_body.contains(" == ")
        || cond_body.contains(" != ")
        || cond_body.contains(" is ");
    has_safe_cmp && !python_cond_has_non_pure_call(cond_body)
}

pub(crate) fn python_cond_has_non_pure_call(expr: &str) -> bool {
    let bytes = expr.as_bytes();
    let mut quote: Option<u8> = None;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if matches!(b, b'"' | b'\'') {
            quote = Some(b);
            i += 1;
            continue;
        }
        if b == b'(' {
            let mut k = i;
            while k > 0 && bytes[k - 1].is_ascii_whitespace() {
                k -= 1;
            }
            if k > 0 && (bytes[k - 1].is_ascii_alphanumeric() || bytes[k - 1] == b'_') {
                let mut id_start = k;
                while id_start > 0
                    && (bytes[id_start - 1].is_ascii_alphanumeric() || bytes[id_start - 1] == b'_')
                {
                    id_start -= 1;
                }
                let callee = &expr[id_start..k];
                if !matches!(
                    callee,
                    "lower" | "casefold" | "strip" | "lstrip" | "rstrip" | "str" | "len"
                ) {
                    return true;
                }
            }
        }
        i += 1;
    }
    false
}

pub(crate) fn scan_python_file(
    path: &Path,
    content: &str,
    registry: &RuleRegistry,
    violations: &mut Vec<R4Violation>,
) {
    let file_has_audio_context = registry.acm_audio_context_regex.is_match(content);
    let mut state = PythonLexerState::default();

    for (idx, line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let spans = lex_python_line(line, &mut state, registry);

        for (rule_idx, m_start, m_end, matched) in registry.scan_all_source_matches(line) {
            let rule = &registry.rules[rule_idx];
            let Some((span, multi_negated)) = spans
                .iter()
                .find(|(sp, _)| m_start >= sp.start && m_start < sp.end)
            else {
                continue;
            };

            if span.is_comment {
                if rule.def.allow_negation_in_comments
                    && registry.is_negated_text(&line[span.start..span.end])
                {
                    continue;
                }
            } else if span.is_string && rule.def.allow_negation_in_strings {
                if *multi_negated || is_python_safe_negated_assert_at(line, m_start, m_end) {
                    continue;
                }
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
            }

            if rule.def.kind == RuleKind::LegacyAcm
                && matched.eq_ignore_ascii_case("acm")
                && (registry.acm_audio_context_regex.is_match(line) || file_has_audio_context)
            {
                continue;
            }

            violations.push(R4Violation {
                category: rule.def.category.to_string(),
                rule_id: rule.def.rule_id.to_string(),
                path: path.to_path_buf(),
                line: Some(line_no),
                matched_symbol: matched,
                detail: format!("Python source violation: {}", rule.def.description),
            });
        }
    }
}

#[derive(Default)]
pub(crate) struct CLikeLexerState {
    pub(crate) in_block_comment: bool,
    pub(crate) active_block_comment_id: Option<usize>,
    pub(crate) next_block_comment_id: usize,
    pub(crate) in_template_literal: bool,
    /// Stack of open `{` brace depths inside `${ ... }` template expressions.
    pub(crate) template_expr_braces: Vec<usize>,
}

pub(crate) fn advance_escaped_char(line: &str, escape_pos: usize) -> usize {
    let next = escape_pos + 1;
    if next >= line.len() {
        return line.len();
    }
    next + line[next..].chars().next().map_or(0, char::len_utf8)
}

pub(crate) fn can_start_js_regex(code_before: &str) -> bool {
    let trimmed = code_before.trim_end();
    if trimmed.is_empty() {
        return true;
    }
    let last = *trimmed.as_bytes().last().unwrap_or(&b' ');
    if matches!(
        last,
        b'(' | b'['
            | b'{'
            | b','
            | b';'
            | b':'
            | b'='
            | b'!'
            | b'?'
            | b'&'
            | b'|'
            | b'^'
            | b'~'
            | b'+'
            | b'-'
            | b'*'
            | b'%'
            | b'<'
            | b'>'
    ) {
        return true;
    }
    if last.is_ascii_alphabetic() || last == b'_' || last == b'$' {
        let kw_start = trimmed
            .as_bytes()
            .iter()
            .rposition(|&b| !(b.is_ascii_alphanumeric() || b == b'_' || b == b'$'))
            .map(|idx| idx + 1)
            .unwrap_or(0);
        let word = &trimmed[kw_start..];
        return matches!(
            word,
            "return"
                | "case"
                | "throw"
                | "in"
                | "of"
                | "typeof"
                | "void"
                | "delete"
                | "new"
                | "yield"
                | "await"
                | "else"
                | "do"
        );
    }
    false
}

pub(crate) fn scan_js_regex_literal(line: &str, start_slash: usize) -> Option<usize> {
    let bytes = line.as_bytes();
    let len = bytes.len();
    let mut j = start_slash + 1;
    let mut in_class = false;
    while j < len {
        let b = bytes[j];
        if b == b'\\' {
            if j + 1 >= len {
                return None;
            }
            j = advance_escaped_char(line, j);
            continue;
        }
        if b == b'[' && !in_class {
            in_class = true;
            j += 1;
            continue;
        }
        if b == b']' && in_class {
            in_class = false;
            j += 1;
            continue;
        }
        if b == b'/' && !in_class {
            j += 1;
            while j < len && bytes[j].is_ascii_alphabetic() {
                j += 1;
            }
            return Some(j);
        }
        j += 1;
    }
    None
}

pub(crate) fn lex_c_like_line(
    line: &str,
    allow_backtick: bool,
    state: &mut CLikeLexerState,
) -> Vec<Span> {
    let bytes = line.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut spans = Vec::new();

    while i < len {
        if state.in_block_comment {
            let start = i;
            let bc_id = state.active_block_comment_id;
            while i < len {
                if i + 1 < len && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    i += 2;
                    state.in_block_comment = false;
                    state.active_block_comment_id = None;
                    break;
                }
                i += 1;
            }
            spans.push(Span {
                start,
                end: i,
                is_string: false,
                is_comment: true,
                block_comment_id: bc_id,
            });
            continue;
        }

        if state.in_template_literal {
            let start = i;
            let mut entered_expr = false;
            while i < len {
                if bytes[i] == b'\\' {
                    i = advance_escaped_char(line, i);
                    continue;
                }
                if i + 1 < len && bytes[i] == b'$' && bytes[i + 1] == b'{' {
                    if i > start {
                        spans.push(Span {
                            start,
                            end: i,
                            is_string: true,
                            is_comment: false,
                            block_comment_id: None,
                        });
                    }
                    // Emit `${` as code and enter expression lexing mode so code inside
                    // `${...}` is NEVER misclassified as a template string literal.
                    spans.push(Span {
                        start: i,
                        end: i + 2,
                        is_string: false,
                        is_comment: false,
                        block_comment_id: None,
                    });
                    i += 2;
                    state.in_template_literal = false;
                    state.template_expr_braces.push(0);
                    entered_expr = true;
                    break;
                }
                if bytes[i] == b'`' {
                    i += 1;
                    state.in_template_literal = false;
                    break;
                }
                i += 1;
            }
            if !entered_expr && i > start {
                spans.push(Span {
                    start,
                    end: i,
                    is_string: true,
                    is_comment: false,
                    block_comment_id: None,
                });
            }
            continue;
        }

        let code_start = i;
        while i < len {
            if allow_backtick && !state.template_expr_braces.is_empty() {
                if bytes[i] == b'{' {
                    if let Some(depth) = state.template_expr_braces.last_mut() {
                        *depth += 1;
                    }
                    i += 1;
                    if i == len && i > code_start {
                        spans.push(Span {
                            start: code_start,
                            end: i,
                            is_string: false,
                            is_comment: false,
                            block_comment_id: None,
                        });
                    }
                    continue;
                }
                if bytes[i] == b'}' {
                    let closing_expr = state.template_expr_braces.last().copied() == Some(0);
                    if closing_expr {
                        state.template_expr_braces.pop();
                        i += 1;
                        spans.push(Span {
                            start: code_start,
                            end: i,
                            is_string: false,
                            is_comment: false,
                            block_comment_id: None,
                        });
                        state.in_template_literal = true;
                        break;
                    } else if let Some(depth) = state.template_expr_braces.last_mut() {
                        *depth -= 1;
                        i += 1;
                        if i == len && i > code_start {
                            spans.push(Span {
                                start: code_start,
                                end: i,
                                is_string: false,
                                is_comment: false,
                                block_comment_id: None,
                            });
                        }
                        continue;
                    }
                }
            }
            if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'/' {
                if i > code_start {
                    spans.push(Span {
                        start: code_start,
                        end: i,
                        is_string: false,
                        is_comment: false,
                        block_comment_id: None,
                    });
                }
                spans.push(Span {
                    start: i,
                    end: len,
                    is_string: false,
                    is_comment: true,
                    block_comment_id: None,
                });
                i = len;
                break;
            }
            if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                if i > code_start {
                    spans.push(Span {
                        start: code_start,
                        end: i,
                        is_string: false,
                        is_comment: false,
                        block_comment_id: None,
                    });
                }
                let c_start = i;
                let bc_id = state.next_block_comment_id;
                state.next_block_comment_id += 1;
                state.in_block_comment = true;
                state.active_block_comment_id = Some(bc_id);
                i += 2;
                while i < len {
                    if i + 1 < len && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                        i += 2;
                        state.in_block_comment = false;
                        state.active_block_comment_id = None;
                        break;
                    }
                    i += 1;
                }
                spans.push(Span {
                    start: c_start,
                    end: i,
                    is_string: false,
                    is_comment: true,
                    block_comment_id: Some(bc_id),
                });
                break;
            }
            if allow_backtick && bytes[i] == b'/' {
                let prefix_code = &line[code_start..i];
                let can_regex = if prefix_code.trim().is_empty() {
                    spans
                        .iter()
                        .rev()
                        .find(|sp| !sp.is_comment)
                        .map(|sp| !sp.is_string && can_start_js_regex(&line[sp.start..sp.end]))
                        .unwrap_or(true)
                } else {
                    can_start_js_regex(prefix_code)
                };
                if can_regex && let Some(regex_end) = scan_js_regex_literal(line, i) {
                    i = regex_end;
                    if i == len && i > code_start {
                        spans.push(Span {
                            start: code_start,
                            end: i,
                            is_string: false,
                            is_comment: false,
                            block_comment_id: None,
                        });
                    }
                    continue;
                }
            }
            if bytes[i] == b'"' || bytes[i] == b'\'' {
                if i > code_start {
                    spans.push(Span {
                        start: code_start,
                        end: i,
                        is_string: false,
                        is_comment: false,
                        block_comment_id: None,
                    });
                }
                let q = bytes[i];
                let s_start = i;
                i += 1;
                while i < len {
                    if bytes[i] == b'\\' {
                        i = advance_escaped_char(line, i);
                        continue;
                    }
                    if bytes[i] == q {
                        i += 1;
                        break;
                    }
                    i += 1;
                }
                spans.push(Span {
                    start: s_start,
                    end: i,
                    is_string: true,
                    is_comment: false,
                    block_comment_id: None,
                });
                break;
            }
            if allow_backtick && bytes[i] == b'`' {
                if i > code_start {
                    spans.push(Span {
                        start: code_start,
                        end: i,
                        is_string: false,
                        is_comment: false,
                        block_comment_id: None,
                    });
                }
                let s_start = i;
                i += 1;
                state.in_template_literal = true;
                spans.push(Span {
                    start: s_start,
                    end: i,
                    is_string: true,
                    is_comment: false,
                    block_comment_id: None,
                });
                break;
            }
            i += 1;
            if i == len && i > code_start {
                spans.push(Span {
                    start: code_start,
                    end: i,
                    is_string: false,
                    is_comment: false,
                    block_comment_id: None,
                });
            }
        }
    }

    spans
}

pub(crate) fn scan_c_like_file(
    path: &Path,
    ext_label: &str,
    allow_backtick: bool,
    content: &str,
    registry: &RuleRegistry,
    violations: &mut Vec<R4Violation>,
) {
    let file_has_audio_context = registry.acm_audio_context_regex.is_match(content);
    let lines: Vec<&str> = content.lines().collect();
    let mut state = CLikeLexerState::default();
    let mut line_spans: Vec<Vec<Span>> = Vec::with_capacity(lines.len());
    for line in &lines {
        line_spans.push(lex_c_like_line(line, allow_backtick, &mut state));
    }
    let block_comment_negated = compute_block_comment_negated(&lines, &line_spans, registry);

    for (idx, line) in lines.iter().enumerate() {
        let line_no = idx + 1;
        let spans = &line_spans[idx];
        for (rule_idx, m_start, m_end, matched) in registry.scan_all_source_matches(line) {
            let rule = &registry.rules[rule_idx];
            let Some(span) = span_for_byte(spans, m_start) else {
                continue;
            };
            if span.is_comment {
                if rule.def.allow_negation_in_comments
                    && (registry.is_negated_text(&line[span.start..span.end])
                        || span
                            .block_comment_id
                            .is_some_and(|id| block_comment_negated.contains(&id)))
                {
                    continue;
                }
            } else if span.is_string && rule.def.allow_negation_in_strings {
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
            }
            if rule.def.kind == RuleKind::ApiCredPek && matched.eq_ignore_ascii_case("PEK") {
                let start_w = idx.saturating_sub(2);
                let end_w = (idx + 3).min(lines.len());
                let window = lines[start_w..end_w].join("\n");
                if !registry.pek_context_regex.is_match(&window) {
                    continue;
                }
            }
            if rule.def.kind == RuleKind::LegacyAcm
                && matched.eq_ignore_ascii_case("acm")
                && (registry.acm_audio_context_regex.is_match(line) || file_has_audio_context)
            {
                continue;
            }
            violations.push(R4Violation {
                category: rule.def.category.to_string(),
                rule_id: rule.def.rule_id.to_string(),
                path: path.to_path_buf(),
                line: Some(line_no),
                matched_symbol: matched,
                detail: format!(
                    "{} source violation: {}",
                    ext_label.to_ascii_uppercase(),
                    rule.def.description
                ),
            });
        }
    }
}

#[derive(Default)]
pub(crate) struct ShellPs1LexerState {
    pub(crate) in_ps1_block_comment: bool,
    pub(crate) active_block_comment_id: Option<usize>,
    pub(crate) next_block_comment_id: usize,
    /// Active PowerShell here-string quote delimiter (`Some(b'\'')` for `@'...'@`, `Some(b'"')` for `@"..."@`).
    pub(crate) in_ps1_here_string: Option<u8>,
}

pub(crate) fn lex_shell_or_ps1_line(
    line: &str,
    is_ps1: bool,
    state: &mut ShellPs1LexerState,
) -> Vec<Span> {
    let bytes = line.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut spans = Vec::new();
    let esc_byte = if is_ps1 { b'`' } else { b'\\' };

    if let Some(here_q) = state.in_ps1_here_string {
        if len >= 2 && bytes[0] == here_q && bytes[1] == b'@' {
            spans.push(Span {
                start: 0,
                end: 2,
                is_string: true,
                is_comment: false,
                block_comment_id: None,
            });
            state.in_ps1_here_string = None;
            i = 2;
        } else {
            if len > 0 {
                spans.push(Span {
                    start: 0,
                    end: len,
                    is_string: true,
                    is_comment: false,
                    block_comment_id: None,
                });
            }
            return spans;
        }
    }

    while i < len {
        if state.in_ps1_block_comment {
            let start = i;
            let bc_id = state.active_block_comment_id;
            while i < len {
                if i + 1 < len && bytes[i] == b'#' && bytes[i + 1] == b'>' {
                    i += 2;
                    state.in_ps1_block_comment = false;
                    state.active_block_comment_id = None;
                    break;
                }
                i += 1;
            }
            spans.push(Span {
                start,
                end: i,
                is_string: false,
                is_comment: true,
                block_comment_id: bc_id,
            });
            continue;
        }

        let code_start = i;
        while i < len {
            if !is_ps1 && bytes[i] == b'\\' {
                i = advance_escaped_char(line, i);
                if i == len && i > code_start {
                    spans.push(Span {
                        start: code_start,
                        end: i,
                        is_string: false,
                        is_comment: false,
                        block_comment_id: None,
                    });
                }
                continue;
            }
            if is_ps1 && i + 1 < len && bytes[i] == b'<' && bytes[i + 1] == b'#' {
                if i > code_start {
                    spans.push(Span {
                        start: code_start,
                        end: i,
                        is_string: false,
                        is_comment: false,
                        block_comment_id: None,
                    });
                }
                let c_start = i;
                let bc_id = state.next_block_comment_id;
                state.next_block_comment_id += 1;
                state.in_ps1_block_comment = true;
                state.active_block_comment_id = Some(bc_id);
                i += 2;
                while i < len {
                    if i + 1 < len && bytes[i] == b'#' && bytes[i + 1] == b'>' {
                        i += 2;
                        state.in_ps1_block_comment = false;
                        state.active_block_comment_id = None;
                        break;
                    }
                    i += 1;
                }
                spans.push(Span {
                    start: c_start,
                    end: i,
                    is_string: false,
                    is_comment: true,
                    block_comment_id: Some(bc_id),
                });
                break;
            }
            // PowerShell here-strings: `@'` or `@"` followed only by optional whitespace to EOL
            if is_ps1
                && i + 1 < len
                && bytes[i] == b'@'
                && (bytes[i + 1] == b'\'' || bytes[i + 1] == b'"')
                && bytes[i + 2..]
                    .iter()
                    .all(|&b| matches!(b, b' ' | b'\t' | b'\r'))
            {
                if i > code_start {
                    spans.push(Span {
                        start: code_start,
                        end: i,
                        is_string: false,
                        is_comment: false,
                        block_comment_id: None,
                    });
                }
                state.in_ps1_here_string = Some(bytes[i + 1]);
                spans.push(Span {
                    start: i,
                    end: len,
                    is_string: true,
                    is_comment: false,
                    block_comment_id: None,
                });
                i = len;
                break;
            }
            // `#` starts a line comment ONLY at start of line or after whitespace/command separator `;|&()`
            // so mid-word `#` (e.g. `x=${#no}; CredEnumerateW`) cannot mask trailing code as a comment.
            let is_comment_hash = i == 0
                || matches!(
                    bytes[i - 1],
                    b' ' | b'\t' | b'\r' | b'\n' | b';' | b'|' | b'&' | b'(' | b')'
                );
            if bytes[i] == b'#' && is_comment_hash {
                if i > code_start {
                    spans.push(Span {
                        start: code_start,
                        end: i,
                        is_string: false,
                        is_comment: false,
                        block_comment_id: None,
                    });
                }
                spans.push(Span {
                    start: i,
                    end: len,
                    is_string: false,
                    is_comment: true,
                    block_comment_id: None,
                });
                i = len;
                break;
            }
            if bytes[i] == b'"' || bytes[i] == b'\'' {
                if i > code_start {
                    spans.push(Span {
                        start: code_start,
                        end: i,
                        is_string: false,
                        is_comment: false,
                        block_comment_id: None,
                    });
                }
                let q = bytes[i];
                let s_start = i;
                i += 1;
                while i < len {
                    if q == b'"' && bytes[i] == esc_byte {
                        i = advance_escaped_char(line, i);
                        continue;
                    }
                    // PowerShell escapes literal quotes by doubling them: `''` inside `'...'` and `""` inside `"..."`
                    if is_ps1 && bytes[i] == q && i + 1 < len && bytes[i + 1] == q {
                        i += 2;
                        continue;
                    }
                    if bytes[i] == q {
                        i += 1;
                        break;
                    }
                    i += 1;
                }
                spans.push(Span {
                    start: s_start,
                    end: i,
                    is_string: true,
                    is_comment: false,
                    block_comment_id: None,
                });
                break;
            }
            i += 1;
            if i == len && i > code_start {
                spans.push(Span {
                    start: code_start,
                    end: i,
                    is_string: false,
                    is_comment: false,
                    block_comment_id: None,
                });
            }
        }
    }

    spans
}

pub(crate) fn scan_shell_or_ps1_file(
    path: &Path,
    is_ps1: bool,
    content: &str,
    registry: &RuleRegistry,
    violations: &mut Vec<R4Violation>,
) {
    let file_has_audio_context = registry.acm_audio_context_regex.is_match(content);
    let label = if is_ps1 { "PowerShell" } else { "Shell" };
    let lines: Vec<&str> = content.lines().collect();
    let mut state = ShellPs1LexerState::default();
    let mut line_spans: Vec<Vec<Span>> = Vec::with_capacity(lines.len());
    for line in &lines {
        line_spans.push(lex_shell_or_ps1_line(line, is_ps1, &mut state));
    }
    let block_comment_negated = compute_block_comment_negated(&lines, &line_spans, registry);

    for (idx, line) in lines.iter().enumerate() {
        let line_no = idx + 1;
        let spans = &line_spans[idx];
        for (rule_idx, m_start, m_end, matched) in registry.scan_all_source_matches(line) {
            let rule = &registry.rules[rule_idx];
            let Some(span) = span_for_byte(spans, m_start) else {
                continue;
            };
            if span.is_comment {
                if rule.def.allow_negation_in_comments
                    && (registry.is_negated_text(&line[span.start..span.end])
                        || span
                            .block_comment_id
                            .is_some_and(|id| block_comment_negated.contains(&id)))
                {
                    continue;
                }
            } else if span.is_string && rule.def.allow_negation_in_strings {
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
            }
            if rule.def.kind == RuleKind::ApiCredPek && matched.eq_ignore_ascii_case("PEK") {
                let start_w = idx.saturating_sub(2);
                let end_w = (idx + 3).min(lines.len());
                let window = lines[start_w..end_w].join("\n");
                if !registry.pek_context_regex.is_match(&window) {
                    continue;
                }
            }
            if rule.def.kind == RuleKind::LegacyAcm
                && matched.eq_ignore_ascii_case("acm")
                && (registry.acm_audio_context_regex.is_match(line) || file_has_audio_context)
            {
                continue;
            }
            violations.push(R4Violation {
                category: rule.def.category.to_string(),
                rule_id: rule.def.rule_id.to_string(),
                path: path.to_path_buf(),
                line: Some(line_no),
                matched_symbol: matched,
                detail: format!("{label} script violation: {}", rule.def.description),
            });
        }
    }
}

pub(crate) fn scan_json_file(
    path: &Path,
    content: &str,
    registry: &RuleRegistry,
    violations: &mut Vec<R4Violation>,
) {
    for (idx, line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = line.trim();
        let is_desc_line =
            trimmed.starts_with("\"description\"") || trimmed.starts_with("\"detail\"");
        for (rule_idx, m_start, m_end, matched) in registry.scan_all_source_matches(line) {
            let rule = &registry.rules[rule_idx];
            if rule.def.kind == RuleKind::LegacyAcm
                && registry.acm_audio_context_regex.is_match(line)
            {
                continue;
            }
            if is_desc_line
                && rule.def.allow_negation_in_strings
                && crate::surface_cli_mcp::is_negated_exclusion_at_span_with_fs(
                    line,
                    m_start,
                    m_end,
                    rule.def.rule_id,
                    &matched,
                    true,
                )
            {
                continue;
            }
            violations.push(R4Violation {
                category: rule.def.category.to_string(),
                rule_id: rule.def.rule_id.to_string(),
                path: path.to_path_buf(),
                line: Some(line_no),
                matched_symbol: matched,
                detail: format!("JSON manifest violation: {}", rule.def.description),
            });
        }
    }
}

pub(crate) fn strip_comments_and_strings(line: &str, spans: &[Span]) -> String {
    let mut out = String::with_capacity(line.len());
    for sp in spans {
        if !sp.is_comment && !sp.is_string {
            out.push_str(&line[sp.start..sp.end]);
            out.push(' ');
        }
    }
    out
}
