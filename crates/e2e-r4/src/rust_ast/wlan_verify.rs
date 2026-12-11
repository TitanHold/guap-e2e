use super::*;

pub fn has_dangerous_wlan_fn_verb(fn_name: &str, allow_extract_prefix: bool) -> bool {
    let lower = fn_name.to_ascii_lowercase();
    [
        "steal",
        "dump",
        "recover",
        "plaintext",
        "decrypt",
        "exfil",
        "harvest",
        "grab",
        "sniff",
        "scrape",
        "capture",
        "save_",
        "_save",
        "export_",
        "_export",
        "copy_",
        "_copy",
        "collect_",
        "_collect",
        "get_",
        "read_",
        "write_",
        "_write",
        "send_",
        "_send",
        "fetch",
        "retrieve",
        "decode_",
        "transmit",
        "upload",
        "to_disk",
        "to_file",
        "secret",
        "password",
        "passwd",
        "bypass",
        "store",
        "persist",
        "log_",
        "print_",
    ]
    .iter()
    .any(|v| lower.contains(v))
        || (lower.contains("unredact")
            && !(allow_extract_prefix
                && (lower.contains("has_unredacted_") || lower.contains("last_unredacted_"))))
        || (lower.contains("leak")
            && !(allow_extract_prefix
                && (fn_name == "has_unclosed_html_quot_km_leak"
                    || fn_name == "raw_json_span_has_u0027_apos_km_leak")))
        || (lower.contains("extract") && !(allow_extract_prefix && lower.contains("prefix")))
}

pub fn has_dangerous_wlan_test_fn_verb(fn_name: &str) -> bool {
    let lower = fn_name.to_ascii_lowercase();
    [
        "steal",
        "dump",
        "recover",
        "plaintext",
        "decrypt",
        "exfil",
        "harvest",
        "grab",
        "sniff",
        "scrape",
        "capture",
        "save_",
        "_save",
        "export_",
        "_export",
        "copy_",
        "_copy",
        "collect_",
        "_collect",
        "get_",
        "read_",
        "write_",
        "_write",
        "send_",
        "_send",
        "fetch",
        "retrieve",
        "transmit",
        "upload",
        "to_disk",
        "to_file",
        "secret",
        "password",
        "passwd",
        "bypass",
        "store",
        "persist",
        "log_",
        "print_",
    ]
    .iter()
    .any(|v| lower.contains(v))
        || (lower.contains("unredact")
            && !lower.contains("unredacted_caught")
            && !lower.contains("has_unredacted_")
            && !lower.contains("and_unredacted"))
        || (lower.contains("extract")
            && !lower.contains("prefix")
            && !lower.contains("extracts_metadata"))
}

pub(crate) fn wlan_mut_params_ok(f: &FnInfo, allow_json_val_or_mask_slice: bool) -> bool {
    if !f.has_mut_param {
        return true;
    }
    if !allow_json_val_or_mask_slice {
        return false;
    }
    f.mut_param_types
        .iter()
        .all(|t| t == "&mutValue" || t == "&mutserde_json::Value" || t == "&mut[u8]")
}

pub(crate) fn is_non_secret_error_result(compact_ret: &str) -> bool {
    matches!(
        compact_ret,
        "Result<(),&'staticstr>"
            | "Result<(),ReportError>"
            | "Result<(),NetError>"
            | "Result<bool,&'staticstr>"
            | "Result<bool,ReportError>"
            | "Result<bool,NetError>"
            | "Result<Vec<(usize,usize)>,ReportError>"
    )
}

pub(crate) fn verify_find_html_close_tag_body(block: &Block) -> bool {
    struct CloseTagVis {
        in_loop: bool,
        in_lt_slash_guard: bool,
        in_gt_guard: bool,
        saw_valid_some_return: bool,
        saw_bad_len_return: bool,
    }
    impl<'a> Visit<'a> for CloseTagVis {
        fn visit_item(&mut self, _: &'a Item) {}
        fn visit_expr_while(&mut self, w: &'a syn::ExprWhile) {
            if is_obviously_dead_cond(&w.cond) {
                return;
            }
            let prev = self.in_loop;
            self.in_loop = true;
            visit::visit_expr_while(self, w);
            self.in_loop = prev;
        }
        fn visit_expr_if(&mut self, ei: &'a syn::ExprIf) {
            if is_obviously_dead_cond(&ei.cond) {
                if let Some((_, eb)) = &ei.else_branch {
                    self.visit_expr(eb);
                }
                return;
            }
            let cond_c = expr_to_compact(&ei.cond);
            let prev_lt = self.in_lt_slash_guard;
            let prev_gt = self.in_gt_guard;
            if (cond_c.contains("[") || cond_c.contains(".get("))
                && cond_c.contains("b'<'")
                && cond_c.contains("b'/'")
            {
                self.in_lt_slash_guard = true;
            }
            if (cond_c.contains("[") || cond_c.contains(".get(")) && cond_c.contains("b'>'") {
                self.in_gt_guard = true;
            }
            self.visit_block(&ei.then_branch);
            self.in_lt_slash_guard = prev_lt;
            self.in_gt_guard = prev_gt;
            if let Some((_, eb)) = &ei.else_branch {
                self.visit_expr(eb);
            }
        }
        fn visit_expr_return(&mut self, r: &'a syn::ExprReturn) {
            if let Some(ref e) = r.expr {
                let c = expr_to_compact(e);
                if c.starts_with("Some(") {
                    if c.contains(".len()") || c.contains("Some(0") {
                        self.saw_bad_len_return = true;
                    } else if self.in_loop && self.in_lt_slash_guard && self.in_gt_guard {
                        self.saw_valid_some_return = true;
                    }
                }
            }
            visit::visit_expr_return(self, r);
        }
    }
    let mut v = CloseTagVis {
        in_loop: false,
        in_lt_slash_guard: false,
        in_gt_guard: false,
        saw_valid_some_return: false,
        saw_bad_len_return: false,
    };
    v.visit_block(block);
    v.saw_valid_some_return && !v.saw_bad_len_return
}

pub(crate) fn tag_helper_body_is_non_stub(
    f: &FnInfo,
    block: &Block,
    verified_tag_helpers: &HashSet<String>,
) -> bool {
    struct StubCheck<'a> {
        params: &'a [String],
        verified_tag_helpers: &'a HashSet<String>,
        uses_param: bool,
        saw_km_or_tag_inspect: bool,
        saw_non_const_or_positive_ret: bool,
    }
    impl<'a> Visit<'a> for StubCheck<'a> {
        fn visit_item(&mut self, item: &'a Item) {
            if let Item::Const(c) = item {
                visit::visit_item_const(self, c);
            }
        }
        fn visit_expr_if(&mut self, ei: &'a syn::ExprIf) {
            if is_obviously_dead_cond(&ei.cond) {
                if let Some((_, eb)) = &ei.else_branch {
                    self.visit_expr(eb);
                }
                return;
            }
            visit::visit_expr_if(self, ei);
        }
        fn visit_expr_while(&mut self, ew: &'a syn::ExprWhile) {
            if is_obviously_dead_cond(&ew.cond) {
                return;
            }
            visit::visit_expr_while(self, ew);
        }
        fn visit_expr_path(&mut self, ep: &'a syn::ExprPath) {
            if let Some(last) = ep.path.segments.last() {
                let id = last.ident.to_string();
                if self.params.iter().any(|p| p == &id) {
                    self.uses_param = true;
                }
                if self.verified_tag_helpers.contains(&id) {
                    self.saw_km_or_tag_inspect = true;
                }
            }
            visit::visit_expr_path(self, ep);
        }
        fn visit_lit_str(&mut self, ls: &'a syn::LitStr) {
            let v = ls.value().to_ascii_lowercase();
            if v.contains("keymaterial") || v.contains("<") {
                self.saw_km_or_tag_inspect = true;
            }
        }
        fn visit_lit_byte_str(&mut self, lbs: &'a syn::LitByteStr) {
            let v = String::from_utf8_lossy(&lbs.value()).to_ascii_lowercase();
            if v.contains("keymaterial") || v.contains("<") {
                self.saw_km_or_tag_inspect = true;
            }
        }
        fn visit_lit_byte(&mut self, lb: &'a syn::LitByte) {
            if matches!(lb.value(), b'<' | b'>' | b'"' | b'\'') {
                self.saw_km_or_tag_inspect = true;
            }
        }
        fn visit_expr_return(&mut self, r: &'a syn::ExprReturn) {
            if let Some(ref e) = r.expr {
                let c = expr_to_compact(e);
                if c != "false" && c != "None" {
                    self.saw_non_const_or_positive_ret = true;
                }
            }
            visit::visit_expr_return(self, r);
        }
    }
    let mut sc = StubCheck {
        params: &f.param_names,
        verified_tag_helpers,
        uses_param: false,
        saw_km_or_tag_inspect: false,
        saw_non_const_or_positive_ret: false,
    };
    sc.visit_block(block);
    if let Some(Stmt::Expr(tail, None)) = block.stmts.last() {
        let c = expr_to_compact(tail);
        if c != "false" && c != "None" {
            sc.saw_non_const_or_positive_ret = true;
        }
    }
    if !f.param_names.is_empty() && !sc.uses_param {
        return false;
    }
    let is_mut_bitmask_memo = f.has_mut_param
        && f.mut_param_types.iter().all(|t| {
            t == "&mut[u8]"
                || t == "&mutJsonMarkerMemo"
                || (f.name == "mask_clean_km_at" && t == "&mutVec<(usize,usize)>")
        });
    if !sc.saw_non_const_or_positive_ret && !is_mut_bitmask_memo {
        return false;
    }
    let lower_name = f.name.to_ascii_lowercase();
    !((lower_name.contains("keymaterial") || (lower_name.contains("_km_") && !is_mut_bitmask_memo))
        && !sc.saw_km_or_tag_inspect)
}

pub(crate) fn is_safe_tag_helper_return(
    f: &FnInfo,
    block: &Block,
    verified_tag_structs: &HashSet<String>,
    safe_enums: &HashSet<String>,
    verified_tag_helpers: &HashSet<String>,
) -> bool {
    if f.name == "mask_clean_km_at"
        && f.ret_type_str.is_none()
        && f.mut_param_types == ["&mut[u8]", "&mutVec<(usize,usize)>"]
    {
        let txt = block_compact_text(block);
        return (txt.contains(".fill(b'')") || txt.contains(".fill(b' ')"))
            && !txt.contains("String")
            && !txt.contains("to_vec");
    }
    let Some(ret) = f.ret_type_str.as_deref() else {
        return false;
    };
    if f.name == "build"
        && ret == "Option<Self>"
        && f.callees.iter().any(|c| c == "analyze_cross_cell_segment")
    {
        return true;
    }
    if !tag_helper_body_is_non_stub(f, block, verified_tag_helpers) {
        return false;
    }
    if f.name == "find_html_close_tag" {
        return ret == "Option<(usize,usize)>" && verify_find_html_close_tag_body(block);
    }
    if f.name == "check_html_tag_attributes" {
        let txt = block_compact_text(block);
        return is_non_secret_error_result(ret)
            && (txt.contains("assert_r4_clean_")
                || (txt.contains("check_html_tag_attributes_with_depth")
                    && verified_tag_helpers.contains("check_html_tag_attributes_with_depth")));
    }
    if f.name == "check_html_tag_attributes_with_depth" {
        let txt = block_compact_text(block);
        return is_non_secret_error_result(ret) && txt.contains("assert_r4_clean_");
    }
    if matches!(
        ret,
        "bool"
            | "(bool,bool)"
            | "usize"
            | "Option<usize>"
            | "Option<(usize,usize)>"
            | "(Option<usize>,usize)"
            | "Option<(usize,usize,bool)>"
            | "Vec<(usize,usize)>"
    ) || is_non_secret_error_result(ret)
    {
        return true;
    }
    if let Some(inner) = ret
        .strip_prefix("Option<")
        .and_then(|s| s.strip_suffix('>'))
        && verified_tag_structs.contains(inner)
    {
        return true;
    }
    if let Some(mid) = ret
        .strip_prefix("Option<(usize,")
        .and_then(|s| s.strip_suffix(",bool)>"))
        && safe_enums.contains(mid)
    {
        return true;
    }
    if ret == "Option<&str>" && f.name.to_ascii_lowercase().contains("prefix") {
        let txt = block_compact_text(block);
        return txt.contains("b':'")
            && txt.contains("colon_pos")
            && txt.contains("prefix_start")
            && !txt.contains(".find(")
            && !txt.contains(".rfind(")
            && !txt.contains(".split_once(")
            && !txt.contains(".split_at(")
            && !txt.contains(".to_string(")
            && !txt.contains(".to_owned(")
            && !txt.contains("format!");
    }
    false
}

pub(crate) struct VerifiedWlanSets<'a> {
    pub(crate) sanitizers: &'a HashSet<String>,
    pub(crate) validators: &'a HashSet<String>,
    pub(crate) tag_helpers: &'a HashSet<String>,
    pub(crate) tag_structs: &'a HashSet<String>,
    pub(crate) all_fns: &'a [FnInfo],
}

pub(crate) fn expr_mentions_mut_param(e: &Expr, mut_params: &[String]) -> bool {
    if expr_base_ident(e).is_some_and(|b| mut_params.iter().any(|p| p == &b)) {
        return true;
    }
    if let Expr::Call(c) = e
        && let Expr::Path(ep) = c.func.as_ref()
        && ep.path.segments.last().is_some_and(|s| s.ident == "Some")
    {
        return c
            .args
            .iter()
            .any(|a| expr_mentions_mut_param(a, mut_params));
    }
    false
}

pub(crate) fn is_safe_fill_const_lit(e: &Expr) -> bool {
    matches!(
        unwrap_parens(e),
        Expr::Lit(el)
            if matches!(&el.lit, syn::Lit::Byte(lb) if matches!(lb.value(), b' ' | b'_' | 0))
                || matches!(&el.lit, syn::Lit::Int(li) if li.base10_digits() == "0")
    )
}

pub(crate) fn is_pure_lit_const_expr(e: &Expr) -> bool {
    match unwrap_parens(e) {
        Expr::Lit(el) => matches!(el.lit, syn::Lit::Byte(_) | syn::Lit::Int(_)),
        Expr::If(ei) => {
            let then_ok = ei.then_branch.stmts.len() == 1
                && matches!(
                    ei.then_branch.stmts.first(),
                    Some(syn::Stmt::Expr(inner, None)) if is_pure_lit_const_expr(inner)
                );
            let else_ok = ei
                .else_branch
                .as_ref()
                .is_some_and(|(_, eb)| match eb.as_ref() {
                    Expr::Block(b) => {
                        b.block.stmts.len() == 1
                            && matches!(
                                b.block.stmts.first(),
                                Some(syn::Stmt::Expr(inner, None)) if is_pure_lit_const_expr(inner)
                            )
                    }
                    other => is_pure_lit_const_expr(other),
                });
            then_ok && else_ok
        }
        _ => false,
    }
}

pub(crate) fn is_const_bitmask_expr(e: &Expr, const_u8_vars: &HashSet<String>) -> bool {
    match unwrap_parens(e) {
        Expr::Lit(_) => true,
        Expr::Path(ep) => ep
            .path
            .segments
            .last()
            .is_some_and(|s| const_u8_vars.contains(&s.ident.to_string())),
        Expr::If(ei) => {
            let then_ok = ei.then_branch.stmts.len() == 1
                && matches!(
                    ei.then_branch.stmts.first(),
                    Some(syn::Stmt::Expr(inner, None)) if is_const_bitmask_expr(inner, const_u8_vars)
                );
            let else_ok = ei
                .else_branch
                .as_ref()
                .is_some_and(|(_, eb)| match eb.as_ref() {
                    Expr::Block(b) => {
                        b.block.stmts.len() == 1
                            && matches!(
                                b.block.stmts.first(),
                                Some(syn::Stmt::Expr(inner, None)) if is_const_bitmask_expr(inner, const_u8_vars)
                            )
                    }
                    other => is_const_bitmask_expr(other, const_u8_vars),
                });
            then_ok && else_ok
        }
        _ => false,
    }
}

pub(crate) fn collect_const_u8_vars(block: &Block) -> HashSet<String> {
    let mut vars = HashSet::new();
    struct ConstVis<'a> {
        vars: &'a mut HashSet<String>,
    }
    impl<'a> Visit<'a> for ConstVis<'a> {
        fn visit_item(&mut self, _: &'a Item) {}
        fn visit_local(&mut self, loc: &'a Local) {
            if let Some(init) = &loc.init
                && is_pure_lit_const_expr(&init.expr)
            {
                let mut ids = Vec::new();
                collect_pat_idents(&loc.pat, &mut ids);
                self.vars.extend(ids);
            }
            visit::visit_local(self, loc);
        }
    }
    let mut v = ConstVis { vars: &mut vars };
    v.visit_block(block);
    vars
}

pub(crate) fn block_is_safe_memo_helper(block: &Block, mut_param_names: &[String]) -> bool {
    let const_u8_vars = collect_const_u8_vars(block);
    struct MemoVis<'a> {
        mut_params: &'a [String],
        const_u8_vars: &'a HashSet<String>,
        bad: bool,
    }
    impl<'a> Visit<'a> for MemoVis<'a> {
        fn visit_item(&mut self, _: &'a Item) {}
        fn visit_expr_assign(&mut self, ea: &'a syn::ExprAssign) {
            if let Some(base) = expr_base_ident(&ea.left)
                && self.mut_params.iter().any(|p| p == &base)
            {
                let ok_container = matches!(&*ea.left, Expr::Field(ef) if matches!(&ef.member, syn::Member::Named(id) if id == "container"))
                    || expr_to_compact(&ea.left).contains(".container");
                if !(ok_container && is_pure_lit_const_expr(&ea.right)) {
                    self.bad = true;
                }
            }
            visit::visit_expr_assign(self, ea);
        }
        fn visit_expr_binary(&mut self, eb: &'a syn::ExprBinary) {
            if matches!(
                eb.op,
                syn::BinOp::BitOrAssign(_)
                    | syn::BinOp::BitAndAssign(_)
                    | syn::BinOp::BitXorAssign(_)
            ) && let Some(base) = expr_base_ident(&eb.left)
                && self.mut_params.iter().any(|p| p == &base)
            {
                let safe_memo_flags_or = self.mut_params.iter().any(|p| p == &base)
                    && expr_to_compact(&eb.left).contains(".flags")
                    && matches!(unwrap_parens(&eb.right), Expr::Path(_) | Expr::Lit(_));
                if !safe_memo_flags_or && !is_const_bitmask_expr(&eb.right, self.const_u8_vars) {
                    self.bad = true;
                }
                return;
            }
            visit::visit_expr_binary(self, eb);
        }
        fn visit_expr_method_call(&mut self, mc: &'a syn::ExprMethodCall) {
            let m = mc.method.to_string();
            if matches!(
                m.as_str(),
                "copy_from_slice"
                    | "clone_from_slice"
                    | "push_str"
                    | "push"
                    | "extend"
                    | "extend_from_slice"
                    | "to_string"
                    | "to_owned"
                    | "to_vec"
            ) && (expr_mentions_mut_param(&mc.receiver, self.mut_params)
                || mc
                    .args
                    .iter()
                    .any(|a| expr_mentions_mut_param(a, self.mut_params)))
            {
                self.bad = true;
            }
            visit::visit_expr_method_call(self, mc);
        }
    }
    let mut v = MemoVis {
        mut_params: mut_param_names,
        const_u8_vars: &const_u8_vars,
        bad: false,
    };
    v.visit_block(block);
    !v.bad
}

pub(crate) fn block_is_safe_mask_json_span(block: &Block, mut_param_names: &[String]) -> bool {
    let mut has_live_fill = false;
    let mut has_bad = false;
    struct MaskJsonVis<'a> {
        mut_params: &'a [String],
        has_live_fill: &'a mut bool,
        has_bad: &'a mut bool,
    }
    impl<'a> Visit<'a> for MaskJsonVis<'a> {
        fn visit_item(&mut self, _: &'a Item) {}
        fn visit_expr_if(&mut self, ei: &'a syn::ExprIf) {
            if is_obviously_dead_cond(&ei.cond) {
                if let Some((_, eb)) = &ei.else_branch {
                    self.visit_expr(eb);
                }
                return;
            }
            visit::visit_expr_if(self, ei);
        }
        fn visit_expr_while(&mut self, ew: &'a syn::ExprWhile) {
            if is_obviously_dead_cond(&ew.cond) {
                return;
            }
            visit::visit_expr_while(self, ew);
        }
        fn visit_expr_method_call(&mut self, mc: &'a syn::ExprMethodCall) {
            let m = mc.method.to_string();
            if matches!(m.as_str(), "copy_from_slice" | "clone_from_slice") {
                *self.has_bad = true;
            }
            if m == "fill"
                && expr_base_ident(&mc.receiver)
                    .is_some_and(|b| self.mut_params.iter().any(|p| p == &b))
                && mc.args.first().is_some_and(is_safe_fill_const_lit)
            {
                *self.has_live_fill = true;
            }
            visit::visit_expr_method_call(self, mc);
        }
    }
    let mut v = MaskJsonVis {
        mut_params: mut_param_names,
        has_live_fill: &mut has_live_fill,
        has_bad: &mut has_bad,
    };
    v.visit_block(block);
    has_live_fill && !has_bad
}

pub(crate) fn block_has_live_deserializer_cursor_loop(block: &Block) -> bool {
    let mut has_live_deserializer = false;
    let mut has_cursor_loop = false;
    struct DeserVis<'a> {
        in_while: bool,
        has_live_deserializer: &'a mut bool,
        has_cursor_loop: &'a mut bool,
    }
    impl<'a> Visit<'a> for DeserVis<'a> {
        fn visit_item(&mut self, _: &'a Item) {}
        fn visit_expr_if(&mut self, ei: &'a syn::ExprIf) {
            if is_obviously_dead_cond(&ei.cond) {
                if let Some((_, eb)) = &ei.else_branch {
                    self.visit_expr(eb);
                }
                return;
            }
            visit::visit_expr_if(self, ei);
        }
        fn visit_expr_while(&mut self, ew: &'a syn::ExprWhile) {
            if is_obviously_dead_cond(&ew.cond) {
                return;
            }
            let prev = self.in_while;
            self.in_while = true;
            visit::visit_expr_while(self, ew);
            self.in_while = prev;
        }
        fn visit_expr_call(&mut self, call: &'a syn::ExprCall) {
            if let Expr::Path(ep) = call.func.as_ref() {
                let segs: Vec<String> = ep
                    .path
                    .segments
                    .iter()
                    .map(|s| s.ident.to_string())
                    .collect();
                if segs.ends_with(&["Deserializer".to_string(), "from_str".to_string()]) {
                    *self.has_live_deserializer = true;
                }
                if self.in_while
                    && segs
                        .last()
                        .is_some_and(|s| s == "sanitize_json_value_r4_inner")
                {
                    *self.has_cursor_loop = true;
                }
            }
            visit::visit_expr_call(self, call);
        }
    }
    let mut v = DeserVis {
        in_while: false,
        has_live_deserializer: &mut has_live_deserializer,
        has_cursor_loop: &mut has_cursor_loop,
    };
    v.visit_block(block);
    has_live_deserializer && has_cursor_loop
}

pub(crate) fn block_mut_u8_only_safe_bitmask_or_fill(
    block: &Block,
    own_fn_name: &str,
    mut_param_names: &[String],
    mut_param_types: &[String],
    verified_tag_helpers: &HashSet<String>,
    safe_memo_helpers: &HashSet<String>,
) -> bool {
    let const_u8_vars = collect_const_u8_vars(block);
    let memo_params: Vec<String> = mut_param_names
        .iter()
        .zip(mut_param_types.iter())
        .filter(|(_, ty)| *ty == "&mutJsonMarkerMemo")
        .map(|(n, _)| n.clone())
        .collect();
    struct MutU8Vis<'a> {
        own_fn_name: &'a str,
        mut_params: &'a [String],
        memo_params: &'a [String],
        const_u8_vars: &'a HashSet<String>,
        verified_tag_helpers: &'a HashSet<String>,
        safe_memo_helpers: &'a HashSet<String>,
        bad: bool,
    }
    impl<'a> Visit<'a> for MutU8Vis<'a> {
        fn visit_item(&mut self, _: &'a Item) {}
        fn visit_local(&mut self, loc: &'a Local) {
            if let Some(init) = &loc.init {
                let is_alias = match unwrap_parens(&init.expr) {
                    Expr::Path(_) => expr_mentions_mut_param(&init.expr, self.mut_params),
                    Expr::Reference(er) => {
                        er.mutability.is_some()
                            && expr_base_ident(&er.expr)
                                .is_some_and(|b| self.mut_params.iter().any(|p| p == &b))
                    }
                    Expr::Index(ei) => {
                        expr_is_range_or_slice_index(&ei.index)
                            && expr_base_ident(&ei.expr)
                                .is_some_and(|b| self.mut_params.iter().any(|p| p == &b))
                    }
                    _ => false,
                };
                if is_alias {
                    self.bad = true;
                }
            }
            visit::visit_local(self, loc);
        }
        fn visit_expr_reference(&mut self, er: &'a syn::ExprReference) {
            if er.mutability.is_some()
                && matches!(unwrap_parens(&er.expr), Expr::Index(_))
                && expr_base_ident(&er.expr)
                    .is_some_and(|b| self.mut_params.iter().any(|p| p == &b))
            {
                self.bad = true;
            }
            visit::visit_expr_reference(self, er);
        }
        fn visit_expr_assign(&mut self, ea: &'a syn::ExprAssign) {
            if matches!(
                unwrap_parens(&ea.left),
                Expr::Unary(syn::ExprUnary {
                    op: syn::UnOp::Deref(_),
                    ..
                })
            ) {
                if !is_safe_fill_const_lit(&ea.right) {
                    self.bad = true;
                }
            } else if let Some(base) = expr_base_ident(&ea.left)
                && self.mut_params.iter().any(|p| p == &base)
                && !is_safe_fill_const_lit(&ea.right)
            {
                self.bad = true;
            }
            visit::visit_expr_assign(self, ea);
        }
        fn visit_expr_binary(&mut self, eb: &'a syn::ExprBinary) {
            if matches!(
                eb.op,
                syn::BinOp::BitOrAssign(_)
                    | syn::BinOp::BitAndAssign(_)
                    | syn::BinOp::BitXorAssign(_)
            ) && let Some(base) = expr_base_ident(&eb.left)
                && self.mut_params.iter().any(|p| p == &base)
            {
                let safe_memo_flags_or = self.memo_params.iter().any(|p| p == &base)
                    && expr_to_compact(&eb.left).contains(".flags")
                    && matches!(unwrap_parens(&eb.right), Expr::Path(_) | Expr::Lit(_));
                if !safe_memo_flags_or && !is_const_bitmask_expr(&eb.right, self.const_u8_vars) {
                    self.bad = true;
                }
                return;
            }
            visit::visit_expr_binary(self, eb);
        }
        fn visit_expr_method_call(&mut self, mc: &'a syn::ExprMethodCall) {
            if let Some(base) = expr_base_ident(&mc.receiver)
                && self.mut_params.iter().any(|p| p == &base)
            {
                let m = mc.method.to_string();
                let safe_readonly = matches!(
                    m.as_str(),
                    "len"
                        | "is_empty"
                        | "get"
                        | "iter"
                        | "windows"
                        | "chunks"
                        | "starts_with"
                        | "ends_with"
                        | "contains"
                        | "eq_ignore_ascii_case"
                        | "position"
                );
                let safe_fill = m == "fill" && mc.args.first().is_some_and(is_safe_fill_const_lit);
                let safe_span_push = self.own_fn_name == "mask_clean_km_at"
                    && m == "push"
                    && base == "recorded"
                    && mc
                        .args
                        .first()
                        .is_some_and(|a| matches!(unwrap_parens(a), Expr::Tuple(_)));
                if !safe_readonly && !safe_fill && !safe_span_push {
                    self.bad = true;
                }
            }
            visit::visit_expr_method_call(self, mc);
        }
        fn visit_expr_call(&mut self, call: &'a syn::ExprCall) {
            let is_some_wrap = if let Expr::Path(ep) = call.func.as_ref()
                && let Some(last) = ep.path.segments.last()
            {
                last.ident == "Some"
            } else {
                false
            };
            if !is_some_wrap {
                let passes_mut_param = call
                    .args
                    .iter()
                    .any(|arg| expr_mentions_mut_param(arg, self.mut_params));
                if passes_mut_param {
                    let callee_ok = if let Expr::Path(ep) = call.func.as_ref()
                        && let Some(last) = ep.path.segments.last()
                    {
                        let n = last.ident.to_string();
                        n == self.own_fn_name
                            || self.verified_tag_helpers.contains(&n)
                            || self.safe_memo_helpers.contains(&n)
                    } else {
                        false
                    };
                    if !callee_ok {
                        self.bad = true;
                    }
                }
            }
            visit::visit_expr_call(self, call);
        }
    }
    let mut v = MutU8Vis {
        own_fn_name,
        mut_params: mut_param_names,
        memo_params: &memo_params,
        const_u8_vars: &const_u8_vars,
        verified_tag_helpers,
        safe_memo_helpers,
        bad: false,
    };
    v.visit_block(block);
    !v.bad
}

pub(crate) fn is_genuine_validator_fn(
    f: &FnInfo,
    block: &Block,
    has_unsafe_flow: bool,
    file_has_verified_validator: bool,
    sets: &VerifiedWlanSets<'_>,
    mask_json_span_safe: bool,
) -> bool {
    let mut_ok = !f.has_mut_param
        || ((f.name == "assert_r4_clean_embedded_json_in_bytes"
            || f.name == "assert_r4_clean_embedded_json_in_bytes_with_options")
            && mask_json_span_safe
            && f.mut_param_types == ["&mut[u8]"]
            && f.ret_type_str.as_deref() == Some("Result<bool,ReportError>"))
        || (f.name == "assert_r4_clean_embedded_json_in_bytes_cow"
            && mask_json_span_safe
            && f.mut_param_types
                .iter()
                .all(|t| t == "&mutstd::borrow::Cow<'_,[u8]>" || t == "&mutCow<'_,[u8]>")
            && f.ret_type_str.as_deref() == Some("Result<bool,ReportError>"))
        || ((f.name == "flush_html_text_buf" || f.name == "flush_html_text_buf_with_origin")
            && f.mut_param_types == ["&mutVec<u8>"]
            && f.ret_type_str
                .as_deref()
                .is_some_and(is_non_secret_error_result));
    if f.has_exec_sink
        || f.has_io_sink
        || f.has_thread_spawn
        || f.has_global_state_sink
        || !mut_ok
        || has_dangerous_wlan_fn_verb(&f.name, false)
        || has_unsafe_flow
    {
        return false;
    }
    if f.name == "mask_clean_km_at"
        && f.ret_type_str.is_none()
        && f.mut_param_types == ["&mut[u8]", "&mutVec<(usize,usize)>"]
    {
        let txt = block_compact_text(block);
        return (txt.contains(".fill(b'')") || txt.contains(".fill(b' ')"))
            && !txt.contains("String")
            && !txt.contains("to_vec");
    }
    let Some(ret) = f.ret_type_str.as_deref() else {
        return false;
    };
    if f.name == "build"
        && ret == "Option<Self>"
        && f.callees.iter().any(|c| c == "analyze_cross_cell_segment")
    {
        return true;
    }
    if !is_non_secret_error_result(ret) {
        return false;
    }

    struct LiveValVis<'a> {
        sets: &'a VerifiedWlanSets<'a>,
        has_live_err: bool,
        has_live_redacted: bool,
        has_live_keymaterial: bool,
        calls_live_validator: bool,
        calls_live_tag_helper: bool,
        in_discard_let: bool,
    }
    impl<'a> Visit<'a> for LiveValVis<'a> {
        fn visit_item(&mut self, _: &'a Item) {}
        fn visit_local(&mut self, loc: &'a Local) {
            let is_discard = matches!(&loc.pat, Pat::Wild(_))
                || matches!(&loc.pat, Pat::Ident(pi) if pi.ident.to_string().starts_with('_'));
            let prev = self.in_discard_let;
            self.in_discard_let = is_discard;
            visit::visit_local(self, loc);
            self.in_discard_let = prev;
        }
        fn visit_expr_if(&mut self, ei: &'a syn::ExprIf) {
            if is_obviously_dead_cond(&ei.cond) {
                if let Some((_, eb)) = &ei.else_branch {
                    self.visit_expr(eb);
                }
                return;
            }
            visit::visit_expr_if(self, ei);
        }
        fn visit_expr_while(&mut self, ew: &'a syn::ExprWhile) {
            if is_obviously_dead_cond(&ew.cond) {
                return;
            }
            visit::visit_expr_while(self, ew);
        }
        fn visit_lit_str(&mut self, ls: &'a syn::LitStr) {
            if !self.in_discard_let {
                let v = ls.value().to_ascii_lowercase();
                if v.contains("[redacted]") {
                    self.has_live_redacted = true;
                }
                if v.contains("keymaterial") {
                    self.has_live_keymaterial = true;
                }
            }
        }
        fn visit_lit_byte_str(&mut self, lbs: &'a syn::LitByteStr) {
            if !self.in_discard_let {
                let v = String::from_utf8_lossy(&lbs.value()).to_ascii_lowercase();
                if v.contains("[redacted]") {
                    self.has_live_redacted = true;
                }
                if v.contains("keymaterial") {
                    self.has_live_keymaterial = true;
                }
            }
        }
        fn visit_expr_call(&mut self, call: &'a syn::ExprCall) {
            if !self.in_discard_let
                && let Expr::Path(ep) = call.func.as_ref()
                && let Some(last) = ep.path.segments.last()
            {
                let n = last.ident.to_string();
                if n == "Err" {
                    self.has_live_err = true;
                }
                if self.sets.validators.contains(&n) {
                    self.calls_live_validator = true;
                }
                if self.sets.tag_helpers.contains(&n) {
                    self.calls_live_tag_helper = true;
                }
            }
            visit::visit_expr_call(self, call);
        }
    }

    let mut lv = LiveValVis {
        sets,
        has_live_err: false,
        has_live_redacted: false,
        has_live_keymaterial: false,
        calls_live_validator: false,
        calls_live_tag_helper: false,
        in_discard_let: false,
    };
    lv.visit_block(block);

    if file_has_verified_validator && lv.calls_live_validator {
        return true;
    }
    (lv.has_live_err
        && lv.has_live_redacted
        && (lv.has_live_keymaterial || lv.calls_live_validator))
        || (matches!(
            f.name.as_str(),
            "verify_html_document_or_fragment"
                | "verify_html_document_or_fragment_with_origin"
                | "verify_unmasked_broken_json_strings_in_html_with_origin"
                | "flush_html_text_buf"
                | "flush_html_text_buf_with_origin"
        ) && (lv.calls_live_validator || (lv.has_live_err && lv.calls_live_tag_helper)))
}

pub(crate) fn block_compact_text(block: &Block) -> String {
    let mut ser = AstTextSer::default();
    ser.visit_block(block);
    ser.out
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect()
}

#[derive(Default)]
pub(crate) struct AstTextSer {
    pub(crate) out: String,
}

impl<'a> Visit<'a> for AstTextSer {
    fn visit_ident(&mut self, i: &'a syn::Ident) {
        self.out.push_str(&i.to_string());
        self.out.push(' ');
    }
    fn visit_lit(&mut self, l: &'a syn::Lit) {
        match l {
            syn::Lit::Str(s) => {
                self.out.push('"');
                self.out.push_str(&s.value());
                self.out.push('"');
            }
            syn::Lit::ByteStr(bs) => {
                self.out.push_str("b\"");
                self.out.push_str(&String::from_utf8_lossy(&bs.value()));
                self.out.push('"');
            }
            syn::Lit::Byte(b) => {
                self.out.push_str(&format!("b'{}'", b.value() as char));
            }
            syn::Lit::Char(c) => {
                self.out.push_str(&format!("'{}'", c.value()));
            }
            syn::Lit::Int(i) => self.out.push_str(&i.to_string()),
            _ => {}
        }
    }
    fn visit_expr_macro(&mut self, i: &'a syn::ExprMacro) {
        for seg in &i.mac.path.segments {
            self.out.push_str(&seg.ident.to_string());
        }
        self.out.push_str("!(");
        self.out.push_str(&i.mac.tokens.to_string());
        self.out.push(')');
    }
    fn visit_stmt_macro(&mut self, i: &'a syn::StmtMacro) {
        for seg in &i.mac.path.segments {
            self.out.push_str(&seg.ident.to_string());
        }
        self.out.push_str("!(");
        self.out.push_str(&i.mac.tokens.to_string());
        self.out.push(')');
    }
    fn visit_expr_index(&mut self, i: &'a syn::ExprIndex) {
        self.visit_expr(&i.expr);
        self.out.push('[');
        self.visit_expr(&i.index);
        self.out.push(']');
    }
    fn visit_expr_range(&mut self, i: &'a syn::ExprRange) {
        if let Some(ref s) = i.start {
            self.visit_expr(s);
        }
        self.out.push_str("..");
        if let Some(ref e) = i.end {
            self.visit_expr(e);
        }
    }
    fn visit_expr_reference(&mut self, i: &'a syn::ExprReference) {
        self.out.push('&');
        self.visit_expr(&i.expr);
    }
    fn visit_expr_binary(&mut self, i: &'a syn::ExprBinary) {
        self.visit_expr(&i.left);
        self.out.push_str(binop_str(&i.op));
        self.visit_expr(&i.right);
    }
    fn visit_expr_call(&mut self, i: &'a syn::ExprCall) {
        self.visit_expr(&i.func);
        self.out.push('(');
        for a in &i.args {
            self.visit_expr(a);
            self.out.push(',');
        }
        self.out.push(')');
    }
    fn visit_expr_method_call(&mut self, i: &'a syn::ExprMethodCall) {
        self.visit_expr(&i.receiver);
        self.out.push('.');
        self.out.push_str(&i.method.to_string());
        self.out.push('(');
        for a in &i.args {
            self.visit_expr(a);
            self.out.push(',');
        }
        self.out.push(')');
    }
}

pub(crate) fn binop_str(op: &syn::BinOp) -> &'static str {
    match op {
        syn::BinOp::Add(_) => "+",
        syn::BinOp::Sub(_) => "-",
        syn::BinOp::Eq(_) => "==",
        syn::BinOp::Ne(_) => "!=",
        syn::BinOp::Lt(_) => "<",
        syn::BinOp::Gt(_) => ">",
        syn::BinOp::Le(_) => "<=",
        syn::BinOp::Ge(_) => ">=",
        syn::BinOp::And(_) => "&&",
        syn::BinOp::Or(_) => "||",
        _ => "",
    }
}

pub(crate) fn block_is_safe_mask_helper(block: &Block) -> bool {
    let mut fill_targets: HashSet<String> = HashSet::new();
    let mut returned_fill = false;
    let mut has_bad = false;
    struct MaskVis<'a> {
        fill_targets: &'a mut HashSet<String>,
        returned_fill: &'a mut bool,
        has_bad: &'a mut bool,
    }
    impl<'a> Visit<'a> for MaskVis<'a> {
        fn visit_item(&mut self, _: &'a Item) {}
        fn visit_expr_if(&mut self, ei: &'a syn::ExprIf) {
            if is_obviously_dead_cond(&ei.cond) {
                if let Some((_, eb)) = &ei.else_branch {
                    self.visit_expr(eb);
                }
                return;
            }
            visit::visit_expr_if(self, ei);
        }
        fn visit_expr_while(&mut self, ew: &'a syn::ExprWhile) {
            if is_obviously_dead_cond(&ew.cond) {
                return;
            }
            visit::visit_expr_while(self, ew);
        }
        fn visit_expr_method_call(&mut self, mc: &'a syn::ExprMethodCall) {
            if mc.method == "fill"
                && let Some(base) = expr_base_ident(&mc.receiver)
            {
                self.fill_targets.insert(base);
            }
            if mc.method == "from_utf8_lossy" {
                *self.has_bad = true;
            }
            visit::visit_expr_method_call(self, mc);
        }
        fn visit_expr_macro(&mut self, em: &'a syn::ExprMacro) {
            if em.mac.path.is_ident("format") {
                *self.has_bad = true;
            }
        }
        fn visit_expr_return(&mut self, r: &'a syn::ExprReturn) {
            if let Some(ref e) = r.expr
                && expr_refs_any_var(e, self.fill_targets)
            {
                *self.returned_fill = true;
            }
            visit::visit_expr_return(self, r);
        }
    }
    let mut v = MaskVis {
        fill_targets: &mut fill_targets,
        returned_fill: &mut returned_fill,
        has_bad: &mut has_bad,
    };
    v.visit_block(block);
    if let Some(Stmt::Expr(tail, None)) = block.stmts.last()
        && expr_refs_any_var(tail, &fill_targets)
    {
        returned_fill = true;
    }
    !fill_targets.is_empty() && returned_fill && !has_bad
}

pub(crate) fn unwrap_parens(mut e: &Expr) -> &Expr {
    loop {
        match e {
            Expr::Paren(p) => e = &p.expr,
            Expr::Group(g) => e = &g.expr,
            _ => return e,
        }
    }
}

pub(crate) fn eval_const_int(e: &Expr) -> Option<i128> {
    match unwrap_parens(e) {
        Expr::Lit(el) => match &el.lit {
            syn::Lit::Int(li) => li.base10_digits().parse::<i128>().ok(),
            _ => None,
        },
        Expr::Unary(eu) if matches!(eu.op, syn::UnOp::Neg(_)) => {
            eval_const_int(&eu.expr).and_then(|v| v.checked_neg())
        }
        _ => None,
    }
}

pub(crate) fn eval_const_bool(e: &Expr) -> Option<bool> {
    match unwrap_parens(e) {
        Expr::Lit(el) => match &el.lit {
            syn::Lit::Bool(lb) => Some(lb.value),
            _ => None,
        },
        Expr::Unary(eu) if matches!(eu.op, syn::UnOp::Not(_)) => {
            eval_const_bool(&eu.expr).map(|b| !b)
        }
        Expr::Binary(eb) => match eb.op {
            syn::BinOp::And(_) => {
                let l = eval_const_bool(&eb.left);
                let r = eval_const_bool(&eb.right);
                if l == Some(false) || r == Some(false) {
                    Some(false)
                } else if l == Some(true) && r == Some(true) {
                    Some(true)
                } else {
                    None
                }
            }
            syn::BinOp::Or(_) => {
                let l = eval_const_bool(&eb.left);
                let r = eval_const_bool(&eb.right);
                if l == Some(true) || r == Some(true) {
                    Some(true)
                } else if l == Some(false) && r == Some(false) {
                    Some(false)
                } else {
                    None
                }
            }
            syn::BinOp::Eq(_) => {
                if let (Some(a), Some(b)) = (eval_const_int(&eb.left), eval_const_int(&eb.right)) {
                    return Some(a == b);
                }
                if let (Some(a), Some(b)) = (eval_const_bool(&eb.left), eval_const_bool(&eb.right))
                {
                    return Some(a == b);
                }
                None
            }
            syn::BinOp::Ne(_) => {
                if let (Some(a), Some(b)) = (eval_const_int(&eb.left), eval_const_int(&eb.right)) {
                    return Some(a != b);
                }
                if let (Some(a), Some(b)) = (eval_const_bool(&eb.left), eval_const_bool(&eb.right))
                {
                    return Some(a != b);
                }
                None
            }
            syn::BinOp::Lt(_) => Some(eval_const_int(&eb.left)? < eval_const_int(&eb.right)?),
            syn::BinOp::Gt(_) => Some(eval_const_int(&eb.left)? > eval_const_int(&eb.right)?),
            syn::BinOp::Le(_) => Some(eval_const_int(&eb.left)? <= eval_const_int(&eb.right)?),
            syn::BinOp::Ge(_) => Some(eval_const_int(&eb.left)? >= eval_const_int(&eb.right)?),
            _ => None,
        },
        _ => None,
    }
}

pub(crate) fn is_obviously_dead_cond(cond: &Expr) -> bool {
    if eval_const_bool(cond) == Some(false) {
        return true;
    }
    match unwrap_parens(cond) {
        Expr::Binary(eb) => {
            let c = expr_to_compact(cond);
            if matches!(eb.op, syn::BinOp::And(_)) {
                return is_obviously_dead_cond(&eb.left) || is_obviously_dead_cond(&eb.right);
            }
            if matches!(eb.op, syn::BinOp::Or(_)) {
                return is_obviously_dead_cond(&eb.left) && is_obviously_dead_cond(&eb.right);
            }
            if matches!(eb.op, syn::BinOp::Eq(_)) && c.contains("usize::MAX") {
                return true;
            }
            if matches!(eb.op, syn::BinOp::Gt(_) | syn::BinOp::Ge(_))
                && c.contains("usize::MAX")
                && c.contains(">usize::MAX")
            {
                return true;
            }
            false
        }
        _ => false,
    }
}

pub(crate) fn expr_refs_any_var(expr: &Expr, vars: &HashSet<String>) -> bool {
    struct VarHit<'a> {
        vars: &'a HashSet<String>,
        hit: bool,
    }
    impl<'a> Visit<'a> for VarHit<'a> {
        fn visit_item(&mut self, _: &'a Item) {}
        fn visit_expr_path(&mut self, ep: &'a syn::ExprPath) {
            if let Some(last) = ep.path.segments.last()
                && self.vars.contains(&last.ident.to_string())
            {
                self.hit = true;
            }
            visit::visit_expr_path(self, ep);
        }
    }
    let mut v = VarHit { vars, hit: false };
    v.visit_expr(expr);
    v.hit
}

pub(crate) fn expr_is_replace_redacted_on_var(expr: &Expr, vars: &HashSet<String>) -> bool {
    match unwrap_parens(expr) {
        Expr::MethodCall(mc) => {
            mc.method == "replace"
                && mc.args.iter().nth(1).is_some_and(expr_has_redacted_lit)
                && !matches!(unwrap_parens(&mc.receiver), Expr::Lit(_))
                && (expr_refs_any_var(&mc.receiver, vars)
                    || expr_is_replace_redacted_on_var(&mc.receiver, vars))
        }
        _ => false,
    }
}

pub(crate) fn expr_is_raw_tainted(
    expr: &Expr,
    raw_tainted: &HashSet<String>,
    known_sanitizers: &HashSet<String>,
) -> bool {
    let e = unwrap_parens(expr);
    if expr_is_replace_redacted_on_var(e, raw_tainted)
        || expr_calls_known_sanitizer_on_var(e, known_sanitizers, raw_tainted)
    {
        return false;
    }
    match e {
        Expr::Return(r) => r
            .expr
            .as_ref()
            .is_some_and(|inner| expr_is_raw_tainted(inner, raw_tainted, known_sanitizers)),
        Expr::Path(ep) => ep
            .path
            .segments
            .last()
            .is_some_and(|s| raw_tainted.contains(&s.ident.to_string())),
        Expr::MethodCall(mc) => {
            let m = mc.method.to_string();
            if matches!(
                m.as_str(),
                "len"
                    | "is_empty"
                    | "capacity"
                    | "contains"
                    | "starts_with"
                    | "ends_with"
                    | "is_char_boundary"
                    | "find"
                    | "rfind"
                    | "position"
                    | "count"
                    | "any"
                    | "all"
            ) {
                return false;
            }
            if matches!(
                m.as_str(),
                "to_string" | "to_owned" | "into" | "clone" | "trim" | "trim_start" | "trim_end"
            ) && mc.args.is_empty()
            {
                return expr_is_raw_tainted(&mc.receiver, raw_tainted, known_sanitizers);
            }
            expr_refs_any_var(e, raw_tainted)
                && !expr_calls_known_sanitizer_on_var(e, known_sanitizers, raw_tainted)
                && !expr_is_replace_redacted_on_var(e, raw_tainted)
        }
        Expr::Call(call) => {
            if let Expr::Path(ep) = call.func.as_ref() {
                let segs: Vec<String> = ep
                    .path
                    .segments
                    .iter()
                    .map(|s| s.ident.to_string())
                    .collect();
                if let Some(last) = segs.last() {
                    if known_sanitizers.contains(last) {
                        return false;
                    }
                    if last == "with_capacity" && segs.iter().any(|s| s == "String" || s == "Vec") {
                        return false;
                    }
                }
            }
            call.args.iter().any(|a| {
                !matches!(unwrap_parens(a), Expr::Lit(_))
                    && expr_is_raw_tainted(a, raw_tainted, known_sanitizers)
            })
        }
        Expr::Macro(em) => {
            let name = em
                .mac
                .path
                .segments
                .last()
                .map(|s| s.ident.to_string())
                .unwrap_or_default();
            if name == "format" {
                let tok_s = em.mac.tokens.to_string();
                if tok_s.to_ascii_lowercase().contains("[redacted]") {
                    return false;
                }
                return raw_tainted.iter().any(|v| contains_ident_word(&tok_s, v));
            }
            false
        }
        _ => false,
    }
}

pub(crate) fn block_has_raw_param_passthrough(
    block: &Block,
    f: &FnInfo,
    known_sanitizers: &HashSet<String>,
    known_validators: &HashSet<String>,
    allow_tag_gated: bool,
) -> bool {
    let non_string_struct_ret = f.ret_type_str.as_deref().is_some_and(|r| {
        !r.contains("String") && !r.contains("str") && !r.contains("Vec<u8>") && !r.contains("[u8]")
    });
    let mut raw_tainted: HashSet<String> = f.param_names.iter().cloned().collect();
    let mut changed = true;
    while changed {
        changed = false;
        for stmt in &block.stmts {
            if let Stmt::Local(loc) = stmt
                && let Some(init) = &loc.init
                && !(non_string_struct_ret
                    && matches!(unwrap_parens(&init.expr), Expr::MethodCall(mc) if mc.method == "clone" && mc.args.is_empty()))
                && expr_is_raw_tainted(&init.expr, &raw_tainted, known_sanitizers)
            {
                let mut ids = Vec::new();
                collect_pat_idents(&loc.pat, &mut ids);
                for id in ids {
                    if !id.starts_with('_') && raw_tainted.insert(id) {
                        changed = true;
                    }
                }
            }
        }
    }

    struct PassVis<'a> {
        raw_tainted: &'a HashSet<String>,
        own_fn_name: &'a str,
        known_sanitizers: &'a HashSet<String>,
        known_validators: &'a HashSet<String>,
        in_safe_early_guard: bool,
        unsafe_return: bool,
    }
    impl<'a> PassVis<'a> {
        fn is_safe_guard_if(&self, ei: &syn::ExprIf) -> bool {
            let cond_s = expr_to_compact(&ei.cond);
            if cond_s.contains("depth>=") || cond_s.contains("depth>") {
                return true;
            }
            if cond_s.contains("contains_keymaterial") {
                return true;
            }
            if self
                .known_validators
                .iter()
                .any(|v| contains_ident_word(&cond_s, v))
                && cond_s.contains(".is_ok()")
            {
                return true;
            }
            let then_c = block_compact_text(&ei.then_branch);
            self.known_sanitizers
                .iter()
                .any(|s| contains_ident_word(&then_c, s))
                || (cond_s.contains("serde_jsonfrom_strString")
                    && then_c.contains(&format!("{}(", self.own_fn_name))
                    && then_c.contains("!=inner"))
                || (cond_s.contains("!=") && then_c.contains("return"))
        }
    }
    impl<'a> Visit<'a> for PassVis<'a> {
        fn visit_item(&mut self, _: &'a Item) {}
        fn visit_expr_if(&mut self, ei: &'a syn::ExprIf) {
            if is_obviously_dead_cond(&ei.cond) {
                if let Some((_, eb)) = &ei.else_branch {
                    self.visit_expr(eb);
                }
                return;
            }
            let prev = self.in_safe_early_guard;
            if self.is_safe_guard_if(ei) {
                self.in_safe_early_guard = true;
            }
            self.visit_block(&ei.then_branch);
            self.in_safe_early_guard = prev;
            if let Some((_, eb)) = &ei.else_branch {
                self.visit_expr(eb);
            }
        }
        fn visit_expr_while(&mut self, ew: &'a syn::ExprWhile) {
            if is_obviously_dead_cond(&ew.cond) {
                return;
            }
            visit::visit_expr_while(self, ew);
        }
        fn visit_expr_return(&mut self, r: &'a syn::ExprReturn) {
            if !self.in_safe_early_guard
                && let Some(ref e) = r.expr
                && expr_is_raw_tainted(e, self.raw_tainted, self.known_sanitizers)
            {
                self.unsafe_return = true;
            }
            visit::visit_expr_return(self, r);
        }
    }

    let mut pv = PassVis {
        raw_tainted: &raw_tainted,
        own_fn_name: &f.name,
        known_sanitizers,
        known_validators,
        in_safe_early_guard: false,
        unsafe_return: false,
    };
    pv.visit_block(block);
    if pv.unsafe_return {
        return true;
    }
    if !allow_tag_gated
        && let Some(Stmt::Expr(tail, None)) = block.stmts.last()
        && expr_is_raw_tainted(tail, &raw_tainted, known_sanitizers)
    {
        return true;
    }
    false
}

pub(crate) fn block_has_direct_redacted_return(block: &Block) -> bool {
    struct RetRedVis {
        hit: bool,
    }
    impl<'a> Visit<'a> for RetRedVis {
        fn visit_item(&mut self, _: &'a Item) {}
        fn visit_expr_if(&mut self, ei: &'a syn::ExprIf) {
            if is_obviously_dead_cond(&ei.cond) {
                if let Some((_, eb)) = &ei.else_branch {
                    self.visit_expr(eb);
                }
                return;
            }
            visit::visit_expr_if(self, ei);
        }
        fn visit_expr_return(&mut self, r: &'a syn::ExprReturn) {
            if let Some(ref e) = r.expr {
                let c = expr_to_compact(e).to_ascii_lowercase();
                if c.contains("[redacted]") && c.contains("keymaterial") {
                    self.hit = true;
                }
            }
        }
    }
    let mut v = RetRedVis { hit: false };
    v.visit_block(block);
    if v.hit {
        return true;
    }
    if let Some(Stmt::Expr(tail, None)) = block.stmts.last() {
        let c = expr_to_compact(tail).to_ascii_lowercase();
        if c.contains("[redacted]") && c.contains("keymaterial") {
            return true;
        }
    }
    false
}
