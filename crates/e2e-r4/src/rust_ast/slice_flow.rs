use super::*;

pub(crate) fn block_is_genuine_primary_sanitizer(
    block: &Block,
    f: &FnInfo,
    sets: &VerifiedWlanSets<'_>,
) -> bool {
    let mut param_tainted: HashSet<String> = f.param_names.iter().cloned().collect();
    for stmt in &block.stmts {
        if let Stmt::Local(loc) = stmt
            && let Some(init) = &loc.init
            && expr_refs_any_var(&init.expr, &param_tainted)
        {
            let mut ids = Vec::new();
            collect_pat_idents(&loc.pat, &mut ids);
            param_tainted.extend(ids);
        }
    }

    let mut replace_redacted_vars: HashSet<String> = HashSet::new();
    let mut rep_changed = true;
    while rep_changed {
        rep_changed = false;
        for stmt in &block.stmts {
            if let Stmt::Local(loc) = stmt
                && let Some(init) = &loc.init
            {
                let rhs_rep = expr_is_replace_redacted_on_var(&init.expr, &param_tainted)
                    || expr_is_replace_redacted_on_var(&init.expr, &replace_redacted_vars)
                    || expr_refs_any_var(&init.expr, &replace_redacted_vars);
                if rhs_rep {
                    let mut ids = Vec::new();
                    collect_pat_idents(&loc.pat, &mut ids);
                    for id in ids {
                        if !id.starts_with('_') && replace_redacted_vars.insert(id) {
                            rep_changed = true;
                        }
                    }
                }
            }
        }
    }

    struct PrimVis<'a> {
        param_tainted: &'a HashSet<String>,
        replace_redacted_vars: &'a HashSet<String>,
        sets: &'a VerifiedWlanSets<'a>,
        has_cursor_loop_redacted: bool,
        has_replace_redacted: bool,
        has_tag_gated_redacted_return: bool,
        has_assert_clean: bool,
        has_sanitize_call: bool,
        has_redacted_lit: bool,
        in_discard_let: bool,
    }
    impl<'a> Visit<'a> for PrimVis<'a> {
        fn visit_item(&mut self, _: &'a Item) {}
        fn visit_local(&mut self, loc: &'a Local) {
            let is_discard = matches!(&loc.pat, Pat::Wild(_))
                || matches!(&loc.pat, Pat::Ident(pi) if pi.ident.to_string().starts_with('_'));
            let prev = self.in_discard_let;
            self.in_discard_let = is_discard;
            visit::visit_local(self, loc);
            self.in_discard_let = prev;
        }
        fn visit_lit_str(&mut self, ls: &'a syn::LitStr) {
            if !self.in_discard_let && ls.value().to_ascii_lowercase().contains("[redacted]") {
                self.has_redacted_lit = true;
            }
        }
        fn visit_expr_while(&mut self, w: &'a syn::ExprWhile) {
            if is_obviously_dead_cond(&w.cond) {
                return;
            }
            let cond_s = expr_to_compact(&w.cond);
            if cond_s.contains("find_opening_keymaterial_tag")
                && while_body_emits_redacted_and_advances_cursor(&w.body)
            {
                self.has_cursor_loop_redacted = true;
            }
            visit::visit_expr_while(self, w);
        }
        fn visit_expr_if(&mut self, ei: &'a syn::ExprIf) {
            if is_obviously_dead_cond(&ei.cond) {
                if let Some((_, eb)) = &ei.else_branch {
                    self.visit_expr(eb);
                }
                return;
            }
            let cond_s = expr_to_compact(&ei.cond);
            if !self.in_discard_let
                && ((cond_s.contains("find_opening_keymaterial_tag")
                    && self
                        .sets
                        .tag_helpers
                        .contains("find_opening_keymaterial_tag"))
                    || (cond_s.contains("contains_keymaterial_tag")
                        && self.sets.tag_helpers.contains("contains_keymaterial_tag")))
                && !cond_s.contains("is_empty")
                && expr_refs_any_var(&ei.cond, self.param_tainted)
                && block_has_direct_redacted_return(&ei.then_branch)
            {
                self.has_tag_gated_redacted_return = true;
            }
            visit::visit_expr_if(self, ei);
        }
        fn visit_expr_return(&mut self, ret: &'a syn::ExprReturn) {
            if let Some(ref e) = ret.expr
                && (expr_is_replace_redacted_on_var(e, self.param_tainted)
                    || expr_is_replace_redacted_on_var(e, self.replace_redacted_vars)
                    || expr_refs_any_var(e, self.replace_redacted_vars))
            {
                self.has_replace_redacted = true;
            }
            visit::visit_expr_return(self, ret);
        }
        fn visit_expr_call(&mut self, call: &'a syn::ExprCall) {
            if !self.in_discard_let
                && let Expr::Path(ep) = call.func.as_ref()
                && let Some(last) = ep.path.segments.last()
            {
                let name = last.ident.to_string();
                if self.sets.validators.contains(&name) {
                    self.has_assert_clean = true;
                }
                if self.sets.sanitizers.contains(&name) {
                    self.has_sanitize_call = true;
                }
            }
            visit::visit_expr_call(self, call);
        }
    }

    let mut vis = PrimVis {
        param_tainted: &param_tainted,
        replace_redacted_vars: &replace_redacted_vars,
        sets,
        has_cursor_loop_redacted: false,
        has_replace_redacted: false,
        has_tag_gated_redacted_return: false,
        has_assert_clean: false,
        has_sanitize_call: false,
        has_redacted_lit: false,
        in_discard_let: false,
    };
    vis.visit_block(block);
    if !vis.has_replace_redacted
        && let Some(Stmt::Expr(tail, None)) = block.stmts.last()
        && (expr_is_replace_redacted_on_var(tail, &param_tainted)
            || expr_is_replace_redacted_on_var(tail, &replace_redacted_vars)
            || expr_refs_any_var(tail, &replace_redacted_vars))
    {
        vis.has_replace_redacted = true;
    }
    if block_has_raw_param_passthrough(
        block,
        f,
        sets.sanitizers,
        sets.validators,
        vis.has_tag_gated_redacted_return,
    ) {
        return false;
    }
    let has_html_sanitizer_gates =
        vis.has_assert_clean && vis.has_sanitize_call && vis.has_redacted_lit;
    vis.has_cursor_loop_redacted
        || vis.has_replace_redacted
        || vis.has_tag_gated_redacted_return
        || has_html_sanitizer_gates
}

pub(crate) fn block_is_valid_sanitizer_wrapper(
    block: &Block,
    f: &FnInfo,
    known_sanitizers: &HashSet<String>,
    known_validators: &HashSet<String>,
) -> bool {
    if block_has_raw_param_passthrough(block, f, known_sanitizers, known_validators, false) {
        return false;
    }

    let mut param_tainted: HashSet<String> = f.param_names.iter().cloned().collect();
    struct TaintCollect<'a> {
        param_tainted: &'a mut HashSet<String>,
        changed: bool,
    }
    impl<'a> Visit<'a> for TaintCollect<'a> {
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
        fn visit_local(&mut self, loc: &'a Local) {
            if let Some(init) = &loc.init
                && expr_refs_any_var(&init.expr, self.param_tainted)
            {
                let mut ids = Vec::new();
                collect_pat_idents(&loc.pat, &mut ids);
                for id in ids {
                    if self.param_tainted.insert(id) {
                        self.changed = true;
                    }
                }
            }
            visit::visit_local(self, loc);
        }
        fn visit_expr_assign(&mut self, ea: &'a syn::ExprAssign) {
            if expr_refs_any_var(&ea.right, self.param_tainted)
                && let Some(base) = expr_base_ident(&ea.left)
                && self.param_tainted.insert(base)
            {
                self.changed = true;
            }
            visit::visit_expr_assign(self, ea);
        }
    }
    for _ in 0..8 {
        let mut tc = TaintCollect {
            param_tainted: &mut param_tainted,
            changed: false,
        };
        tc.visit_block(block);
        if !tc.changed {
            break;
        }
    }

    let mut sanitized_vars: HashSet<String> = HashSet::new();
    struct SanCollect<'a> {
        known_sanitizers: &'a HashSet<String>,
        param_tainted: &'a HashSet<String>,
        sanitized_vars: &'a mut HashSet<String>,
        changed: bool,
    }
    impl<'a> Visit<'a> for SanCollect<'a> {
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
        fn visit_local(&mut self, loc: &'a Local) {
            if let Some(init) = &loc.init {
                let rhs_san = expr_calls_known_sanitizer_on_var(
                    &init.expr,
                    self.known_sanitizers,
                    self.param_tainted,
                ) || expr_refs_any_var(&init.expr, self.sanitized_vars);
                if rhs_san {
                    let mut ids = Vec::new();
                    collect_pat_idents(&loc.pat, &mut ids);
                    for id in ids {
                        if !id.starts_with('_') && self.sanitized_vars.insert(id) {
                            self.changed = true;
                        }
                    }
                }
            }
            visit::visit_local(self, loc);
        }
        fn visit_expr_method_call(&mut self, mc: &'a syn::ExprMethodCall) {
            if matches!(mc.method.to_string().as_str(), "push_str" | "push")
                && mc.args.iter().any(|a| {
                    expr_calls_known_sanitizer_on_var(a, self.known_sanitizers, self.param_tainted)
                        || expr_refs_any_var(a, self.sanitized_vars)
                        || expr_has_redacted_lit(a)
                })
                && let Some(base) = expr_base_ident(&mc.receiver)
                && !base.starts_with('_')
                && self.sanitized_vars.insert(base)
            {
                self.changed = true;
            }
            visit::visit_expr_method_call(self, mc);
        }
        fn visit_expr_assign(&mut self, ea: &'a syn::ExprAssign) {
            if (expr_calls_known_sanitizer_on_var(
                &ea.right,
                self.known_sanitizers,
                self.param_tainted,
            ) || expr_refs_any_var(&ea.right, self.sanitized_vars))
                && let Some(base) = expr_base_ident(&ea.left)
                && !base.starts_with('_')
                && self.sanitized_vars.insert(base)
            {
                self.changed = true;
            }
            visit::visit_expr_assign(self, ea);
        }
    }
    for _ in 0..8 {
        let mut sc = SanCollect {
            known_sanitizers,
            param_tainted: &param_tainted,
            sanitized_vars: &mut sanitized_vars,
            changed: false,
        };
        sc.visit_block(block);
        if !sc.changed {
            break;
        }
    }

    struct WrapVis<'a> {
        known: &'a HashSet<String>,
        param_tainted: &'a HashSet<String>,
        sanitized_vars: &'a HashSet<String>,
        found_valid_propagated_call: bool,
        in_discard_let: bool,
    }
    impl<'a> Visit<'a> for WrapVis<'a> {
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
        fn visit_expr_return(&mut self, ret: &'a syn::ExprReturn) {
            if let Some(ref e) = ret.expr
                && (expr_calls_known_sanitizer_on_var(e, self.known, self.param_tainted)
                    || expr_refs_any_var(e, self.sanitized_vars))
            {
                self.found_valid_propagated_call = true;
            }
            visit::visit_expr_return(self, ret);
        }
    }
    let mut v = WrapVis {
        known: known_sanitizers,
        param_tainted: &param_tainted,
        sanitized_vars: &sanitized_vars,
        found_valid_propagated_call: false,
        in_discard_let: false,
    };
    v.visit_block(block);
    if !v.found_valid_propagated_call
        && let Some(Stmt::Expr(tail, None)) = block.stmts.last()
        && (expr_calls_known_sanitizer_on_var(tail, known_sanitizers, &param_tainted)
            || expr_refs_any_var(tail, &sanitized_vars))
    {
        v.found_valid_propagated_call = true;
    }
    v.found_valid_propagated_call
}

pub(crate) fn expr_calls_known_sanitizer_on_var(
    expr: &Expr,
    known: &HashSet<String>,
    param_tainted: &HashSet<String>,
) -> bool {
    struct Hit<'a> {
        known: &'a HashSet<String>,
        param_tainted: &'a HashSet<String>,
        hit: bool,
    }
    impl<'a> Visit<'a> for Hit<'a> {
        fn visit_item(&mut self, _: &'a Item) {}
        fn visit_expr_call(&mut self, call: &'a syn::ExprCall) {
            if let Expr::Path(ep) = call.func.as_ref()
                && let Some(last) = ep.path.segments.last()
                && self.known.contains(&last.ident.to_string())
                && call.args.iter().any(|a| {
                    !matches!(unwrap_parens(a), Expr::Lit(_))
                        && expr_refs_any_var(a, self.param_tainted)
                })
            {
                self.hit = true;
            }
            visit::visit_expr_call(self, call);
        }
    }
    let mut h = Hit {
        known,
        param_tainted,
        hit: false,
    };
    h.visit_expr(expr);
    h.hit
}

pub(crate) fn expr_has_redacted_lit(e: &Expr) -> bool {
    match e {
        Expr::Lit(el) => match &el.lit {
            syn::Lit::Str(ls) => ls.value().to_ascii_lowercase().contains("[redacted]"),
            syn::Lit::ByteStr(lbs) => String::from_utf8_lossy(&lbs.value())
                .to_ascii_lowercase()
                .contains("[redacted]"),
            _ => false,
        },
        Expr::Reference(r) => expr_has_redacted_lit(&r.expr),
        Expr::Paren(p) => expr_has_redacted_lit(&p.expr),
        _ => false,
    }
}

pub(crate) fn expr_to_compact(e: &Expr) -> String {
    let mut ser = AstTextSer::default();
    ser.visit_expr(e);
    ser.out
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect()
}
pub(crate) struct FlowChecker<'a> {
    pub(crate) f: &'a FnInfo,
    pub(crate) sets: &'a VerifiedWlanSets<'a>,
    pub(crate) slice_vars: &'a HashSet<String>,
    pub(crate) trim_len_vars: &'a HashSet<String>,
    pub(crate) has_verified_cursor_loop: bool,
    pub(crate) has_live_deserializer_loop: bool,
    pub(crate) is_prefix_helper: bool,
    pub(crate) is_non_secret_return: bool,
    pub(crate) in_self_closing_if: bool,
    pub(crate) in_already_redacted_if: bool,
    pub(crate) in_validator_clean_if: bool,
    pub(crate) in_redacted_ns_format: bool,
    pub(crate) in_html_closing_slash_if: bool,
    pub(crate) in_html_open_tag_end_if: bool,
    pub(crate) in_html_bang_if: bool,
    pub(crate) in_html_tag_attr_dirty_if: bool,
    pub(crate) in_html_close_tag_if: bool,
    pub(crate) in_html_json_text_buf_if: bool,
    pub(crate) in_clean_cross_cell_if: bool,
    pub(crate) in_safe_sanitizer_arg: bool,
    pub(crate) in_safe_strip_closure: bool,
    pub(crate) in_discard_let: bool,
    pub(crate) unsafe_found: bool,
}

impl<'a> FlowChecker<'a> {
    pub(crate) fn is_html_frag_fn(&self) -> bool {
        matches!(
            self.f.name.as_str(),
            "sanitize_html_fragment_r4" | "sanitize_html_fragment_r4_with_origin"
        )
    }

    pub(crate) fn is_verified_validator_call(&self, cond_s: &str) -> bool {
        self.sets
            .validators
            .iter()
            .any(|v| contains_ident_word(cond_s, v))
    }

    pub(crate) fn is_safe_slice_expr(&self, expr: &Expr) -> bool {
        let compact = expr_to_compact(expr);

        if self.trim_len_vars.iter().any(|tv| {
            compact == format!("&s[..{tv}]")
                || compact == format!("&s[{tv}..]")
                || compact.contains(&format!("[..{tv}]"))
                || compact.contains(&format!("[{tv}..]"))
        }) {
            return true;
        }

        if self.in_redacted_ns_format
            && (compact.contains("[ps..pe]")
                || compact.contains("prefix")
                || compact.contains("ns"))
        {
            return true;
        }

        if self.has_verified_cursor_loop
            && (compact.contains("[cursor..open_start]")
                || compact.contains("[cursor..after_name]")
                || compact.contains("[cursor..]")
                || (self.in_clean_cross_cell_if && compact.contains("[cursor..ce]")))
        {
            return true;
        }

        if self.in_self_closing_if
            && (compact.contains("[open_start..open_end]")
                || compact.contains("[cursor..open_end]"))
        {
            return true;
        }

        if self.in_already_redacted_if && compact.contains("[cursor..close_tag_end]") {
            return true;
        }

        if (self.in_validator_clean_if || self.in_safe_sanitizer_arg)
            && !compact.contains("open_end..close")
        {
            return true;
        }

        if self.is_html_frag_fn() {
            if self.in_safe_strip_closure && (compact == "rest" || compact == "enc[1..enc.len()-1]")
            {
                return true;
            }
            if self.in_html_closing_slash_if
                && self.in_html_open_tag_end_if
                && compact.contains("[i..end]")
            {
                return true;
            }
            if self.in_html_bang_if
                && (compact.contains("[i..i+rel+1]")
                    || compact == "&bytes[i..]"
                    || compact == "bytes[i..]")
            {
                return true;
            }
            if self.in_html_tag_attr_dirty_if && compact.contains("[i..tag_name_end]") {
                return true;
            }
            if self.in_html_close_tag_if && compact.contains("[close_start..close_end]") {
                return true;
            }
        }

        if self.f.name == "sanitize_html_tag_attributes_r4"
            && (self
                .sets
                .tag_helpers
                .contains("scan_unquoted_html_token_end")
                || self.sets.all_fns.iter().any(|fn_i| {
                    fn_i.name == "scan_unquoted_html_token_end_cached"
                        && fn_i.ret_type_str.as_deref() == Some("usize")
                        && !fn_i.has_exec_sink
                        && !fn_i.has_io_sink
                        && !fn_i.has_thread_spawn
                        && !fn_i.has_global_state_sink
                }))
            && (compact.contains("[ws_start..k]")
                || compact.contains("[eq_ws_start..k]")
                || compact.contains("[post_eq_ws..k]")
                || compact.contains("[k..next]"))
        {
            return true;
        }

        if self.is_prefix_helper && compact.contains("[prefix_start..colon_pos]") {
            return true;
        }

        if self.f.name == "sanitize_json_substrings_and_mask"
            && self.has_live_deserializer_loop
            && self
                .sets
                .sanitizers
                .contains("sanitize_json_value_r4_inner")
            && (compact.contains("[i..i+consumed]")
                || compact.contains("[cursor..i]")
                || compact.contains("[cursor..]")
                || compact == "rep")
        {
            return true;
        }

        false
    }

    pub(crate) fn check_sink_expr(&mut self, expr: &Expr) {
        if self.unsafe_found {
            return;
        }
        if contains_unsafe_slice_flow_in_expr(expr, self) {
            self.unsafe_found = true;
        }
    }
}

impl<'a> Visit<'a> for FlowChecker<'a> {
    fn visit_item(&mut self, _: &'a Item) {}

    fn visit_expr_closure(&mut self, ec: &'a syn::ExprClosure) {
        let prev_strip = self.in_safe_strip_closure;
        if self.is_html_frag_fn()
            && self
                .sets
                .sanitizers
                .contains("sanitize_string_r4_inner_with_origin")
            && let Some(first_pat) = ec.inputs.first()
        {
            let mut ids = Vec::new();
            collect_pat_idents(first_pat, &mut ids);
            let body_c = expr_to_compact(&ec.body);
            if ids.iter().any(|id| id == "sanitized")
                && body_c.contains("sanitize_string_r4_inner_with_origin")
                && body_c.contains("sanitized.strip_prefix")
            {
                self.in_safe_strip_closure = true;
            }
        }
        visit::visit_expr_closure(self, ec);
        self.in_safe_strip_closure = prev_strip;
    }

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
        let cond_s = expr_to_compact(&ei.cond);
        let prev_sc = self.in_self_closing_if;
        let prev_ar = self.in_already_redacted_if;
        let prev_vc = self.in_validator_clean_if;
        let prev_cs = self.in_html_closing_slash_if;
        let prev_ote = self.in_html_open_tag_end_if;
        let prev_bg = self.in_html_bang_if;
        let prev_ta = self.in_html_tag_attr_dirty_if;
        let prev_hct = self.in_html_close_tag_if;
        let prev_jtb = self.in_html_json_text_buf_if;
        let prev_ccc = self.in_clean_cross_cell_if;

        if cond_s.contains("is_self_closing")
            || (cond_s.contains("gt_pos") && cond_s.contains("b'/'"))
        {
            self.in_self_closing_if = true;
        }
        if cond_s.contains("open_end..close_tag_start") && cond_s.contains("[REDACTED]") {
            self.in_already_redacted_if = true;
        }
        if self.is_verified_validator_call(&cond_s) && cond_s.contains(".is_ok()") {
            self.in_validator_clean_if = true;
        }
        let has_or = cond_s.contains("||");
        if !has_or
            && self.has_verified_cursor_loop
            && cond_s.contains("clean_cross_cell_km_spans.get(")
        {
            self.in_clean_cross_cell_if = true;
        }
        if self.is_html_frag_fn() {
            if !has_or && cond_s.starts_with("bytes.get(") && cond_s.contains("==Some(&b'/'") {
                self.in_html_closing_slash_if = true;
            }
            if !has_or && cond_s.contains("find_html_open_tag_end") {
                self.in_html_open_tag_end_if = true;
            }
            if !has_or && cond_s.starts_with("bytes.get(") && cond_s.contains("==Some(&b'!'") {
                self.in_html_bang_if = true;
            }
            if cond_s.contains("check_html_tag_attributes")
                && cond_s.contains(".is_err()")
                && (self.sets.validators.contains("check_html_tag_attributes")
                    || self.sets.tag_helpers.contains("check_html_tag_attributes")
                    || self
                        .sets
                        .tag_helpers
                        .contains("check_html_tag_attributes_with_depth"))
            {
                self.in_html_tag_attr_dirty_if = true;
            }
            if !has_or
                && cond_s.contains("find_html_close_tag")
                && self.sets.tag_helpers.contains("find_html_close_tag")
                && cond_s.contains("close_start")
                && cond_s.contains("close_end")
            {
                self.in_html_close_tag_if = true;
            }
            if (cond_s == "in_json_string" || (!has_or && cond_s == "bytes[i]!=b'<'"))
                && self
                    .f
                    .callees
                    .iter()
                    .any(|c| self.sets.validators.contains(c))
            {
                self.in_html_json_text_buf_if = true;
            }
        } else if matches!(
            self.f.name.as_str(),
            "verify_html_document_or_fragment" | "verify_html_document_or_fragment_with_origin"
        ) && (cond_s == "in_json_string" || (!has_or && cond_s == "bytes[i]!=b'<'"))
            && self
                .f
                .callees
                .iter()
                .any(|c| self.sets.validators.contains(c))
        {
            self.in_html_json_text_buf_if = true;
        }

        self.visit_expr(&ei.cond);
        self.visit_block(&ei.then_branch);

        self.in_self_closing_if = prev_sc;
        self.in_already_redacted_if = prev_ar;
        self.in_validator_clean_if = prev_vc;
        self.in_html_closing_slash_if = prev_cs;
        self.in_html_open_tag_end_if = prev_ote;
        self.in_html_bang_if = prev_bg;
        self.in_html_tag_attr_dirty_if = prev_ta;
        self.in_html_close_tag_if = prev_hct;
        self.in_html_json_text_buf_if = prev_jtb;
        self.in_clean_cross_cell_if = prev_ccc;

        if let Some((_, else_branch)) = &ei.else_branch {
            let prev_vc2 = self.in_validator_clean_if;
            let prev_ssa2 = self.in_safe_sanitizer_arg;
            if ((self.is_verified_validator_call(&cond_s)
                || (cond_s.contains("check_html_tag_attributes")
                    && (self.sets.tag_helpers.contains("check_html_tag_attributes")
                        || self
                            .sets
                            .tag_helpers
                            .contains("check_html_tag_attributes_with_depth"))))
                && cond_s.contains(".is_err()"))
                || cond_s.contains("name_raw_dirty")
                || cond_s.contains("name_u003c_dirty")
            {
                self.in_validator_clean_if = true;
            }
            if self.is_html_frag_fn()
                && self.sets.validators.iter().any(|v| {
                    (v == "flush_html_text_buf" || v == "flush_html_text_buf_with_origin")
                        && contains_ident_word(&cond_s, v)
                })
            {
                self.in_safe_sanitizer_arg = true;
            }
            self.visit_expr(else_branch);
            self.in_validator_clean_if = prev_vc2;
            self.in_safe_sanitizer_arg = prev_ssa2;
        }
    }

    fn visit_expr_return(&mut self, ret: &'a syn::ExprReturn) {
        let prev_ssa = self.in_safe_sanitizer_arg;
        self.in_safe_sanitizer_arg = false;
        if !self.is_non_secret_return
            && let Some(ref e) = ret.expr
        {
            self.check_sink_expr(e);
        }
        visit::visit_expr_return(self, ret);
        self.in_safe_sanitizer_arg = prev_ssa;
    }

    fn visit_expr_assign(&mut self, ea: &'a syn::ExprAssign) {
        if matches!(
            unwrap_parens(&ea.left),
            Expr::Index(_)
                | Expr::Unary(syn::ExprUnary {
                    op: syn::UnOp::Deref(_),
                    ..
                })
        ) {
            let rhs_safe = matches!(&*ea.right, Expr::Lit(el) if matches!(&el.lit, syn::Lit::Byte(lb) if matches!(lb.value(), b' ' | b'_' | 0)) || matches!(&el.lit, syn::Lit::Int(_)));
            if !rhs_safe {
                self.check_sink_expr(&ea.right);
            }
        }
        visit::visit_expr_assign(self, ea);
    }

    fn visit_expr_binary(&mut self, eb: &'a syn::ExprBinary) {
        if matches!(eb.op, syn::BinOp::AddAssign(_)) {
            self.check_sink_expr(&eb.right);
        }
        visit::visit_expr_binary(self, eb);
    }

    fn visit_expr_method_call(&mut self, mc: &'a syn::ExprMethodCall) {
        let m = mc.method.to_string();
        let recv_compact = expr_to_compact(&mc.receiver);
        let full_compact = {
            let mut ser = AstTextSer::default();
            ser.visit_expr_method_call(mc);
            ser.out
                .chars()
                .filter(|c| !c.is_ascii_whitespace())
                .collect::<String>()
        };
        let is_lower_byte_collect = m == "collect"
            && !receiver_has_chars_call(&mc.receiver)
            && (recv_compact.contains("u8::to_ascii_lowercase")
                || recv_compact.contains("u8to_ascii_lowercase"))
            && !full_compact.contains("::<String>");
        if matches!(
            m.as_str(),
            "to_string" | "to_owned" | "into" | "collect" | "concat" | "join" | "to_vec"
        ) && !is_lower_byte_collect
        {
            self.check_sink_expr(&mc.receiver);
        }
        if matches!(
            m.as_str(),
            "push"
                | "push_str"
                | "insert_str"
                | "replace_range"
                | "extend"
                | "extend_from_slice"
                | "copy_from_slice"
                | "clone_from_slice"
        ) {
            let safe_text_buf = m == "extend_from_slice"
                && self.in_html_json_text_buf_if
                && recv_compact == "text_buf"
                && mc.args.first().is_some_and(|a| {
                    let ac = expr_to_compact(a);
                    ac == "&bytes[i..end]" || ac == "&bytes[i..next_lt]"
                });
            let safe_tag_elem = m == "push"
                && (recv_compact == "out" || recv_compact == "text_buf")
                && mc.args.first().is_some_and(|a| {
                    let ac = expr_to_compact(a);
                    ac == "bytes[i]" || ac == "bytes[i]aschar" || matches!(a, Expr::Lit(_))
                });
            if !safe_text_buf && !safe_tag_elem {
                for arg in &mc.args {
                    self.check_sink_expr(arg);
                }
            }
        }
        visit::visit_expr_method_call(self, mc);
    }

    fn visit_expr_call(&mut self, call: &'a syn::ExprCall) {
        if let Expr::Path(ep) = call.func.as_ref() {
            let compact_callee = ep
                .path
                .segments
                .iter()
                .map(|s| s.ident.to_string())
                .collect::<Vec<_>>()
                .join("::");
            let safe_validator_utf8_norm = self.f.wlan_kind == Some(WlanHelperKind::Validator)
                && self.is_non_secret_return
                && !self.f.has_io_sink
                && !self.f.has_exec_sink
                && !self.f.has_thread_spawn
                && !self.f.has_global_state_sink
                && (compact_callee == "String::from_utf8"
                    || compact_callee == "String::from_utf8_lossy");
            if (compact_callee == "String::from"
                || compact_callee == "String::from_utf8"
                || compact_callee == "String::from_utf8_lossy"
                || compact_callee == "String::from_iter"
                || compact_callee == "Vec::from"
                || compact_callee == "Cow::from")
                && !self.in_safe_sanitizer_arg
                && !safe_validator_utf8_norm
            {
                for arg in &call.args {
                    self.check_sink_expr(arg);
                }
            }
            if let Some(last) = ep.path.segments.last() {
                let lname = last.ident.to_string();
                let verified_callee = !self.in_discard_let
                    && (self.sets.sanitizers.contains(&lname)
                        || ((self.f.wlan_kind == Some(WlanHelperKind::Validator)
                            || self.is_html_frag_fn()
                            || (self.f.wlan_kind == Some(WlanHelperKind::TagHelperFn)
                                && self.is_non_secret_return))
                            && self.sets.validators.contains(&lname)));
                if verified_callee {
                    let prev = self.in_safe_sanitizer_arg;
                    for arg in &call.args {
                        let has_ret_or_blk = matches!(unwrap_parens(arg), Expr::Block(_))
                            || expr_contains_return(arg);
                        self.in_safe_sanitizer_arg = !has_ret_or_blk;
                        visit::visit_expr(self, arg);
                    }
                    self.in_safe_sanitizer_arg = prev;
                    return;
                }
                if (lname == "Err" || lname == "Some")
                    && !self.is_prefix_helper
                    && (self.f.wlan_kind == Some(WlanHelperKind::TagHelperFn)
                        || self.f.wlan_kind == Some(WlanHelperKind::Validator))
                {
                    for arg in &call.args {
                        self.check_sink_expr(arg);
                    }
                }
            }
        }
        visit::visit_expr_call(self, call);
    }

    fn visit_expr_macro(&mut self, em: &'a syn::ExprMacro) {
        let name = em
            .mac
            .path
            .segments
            .last()
            .map(|s| s.ident.to_string())
            .unwrap_or_default();
        if matches!(name.as_str(), "format" | "write" | "writeln") {
            let tok_str = em.mac.tokens.to_string();
            let is_redacted_ns = name == "format"
                && tok_str.to_ascii_lowercase().contains("[redacted]")
                && (tok_str.contains("keyMaterial") || tok_str.contains("keymaterial"));
            let prev = self.in_redacted_ns_format;
            if is_redacted_ns {
                self.in_redacted_ns_format = true;
            }
            let skip_args = if name == "format" { 1 } else { 2 };
            if let Ok(args) = syn::parse::Parser::parse2(
                syn::punctuated::Punctuated::<Expr, syn::Token![,]>::parse_terminated,
                em.mac.tokens.clone(),
            ) {
                for arg in args.iter().skip(skip_args) {
                    self.check_sink_expr(arg);
                }
            } else if !is_redacted_ns {
                let compact_toks: String = tok_str
                    .chars()
                    .filter(|c| !c.is_ascii_whitespace())
                    .collect();
                if compact_toks.contains("..")
                    || self
                        .slice_vars
                        .iter()
                        .any(|sv| contains_ident_word(&tok_str, sv))
                {
                    self.unsafe_found = true;
                }
            }
            self.in_redacted_ns_format = prev;
        }
    }
}

pub(crate) fn contains_unsafe_slice_flow_in_expr<'a>(expr: &'a Expr, fc: &FlowChecker<'a>) -> bool {
    struct SubCheck<'b, 'a> {
        fc: &'b FlowChecker<'a>,
        unsafe_hit: bool,
    }
    impl<'b, 'a> Visit<'a> for SubCheck<'b, 'a> {
        fn visit_item(&mut self, _: &'a Item) {}
        fn visit_expr(&mut self, e: &'a Expr) {
            if self.unsafe_hit {
                return;
            }
            match e {
                Expr::Call(call) => {
                    if let Expr::Path(ep) = call.func.as_ref()
                        && let Some(last) = ep.path.segments.last()
                    {
                        let lname = last.ident.to_string();
                        if !self.fc.in_discard_let
                            && (self.fc.sets.sanitizers.contains(&lname)
                                || ((self.fc.f.wlan_kind == Some(WlanHelperKind::Validator)
                                    || self.fc.is_html_frag_fn()
                                    || (self.fc.f.wlan_kind == Some(WlanHelperKind::TagHelperFn)
                                        && self.fc.is_non_secret_return))
                                    && self.fc.sets.validators.contains(&lname)))
                        {
                            return;
                        }
                    }
                }
                Expr::Index(ei) if expr_is_range_or_slice_index(&ei.index) => {
                    if !self.fc.is_safe_slice_expr(e) {
                        self.unsafe_hit = true;
                    }
                    return;
                }
                Expr::MethodCall(mc) => {
                    let m = mc.method.to_string();
                    if (matches!(
                        m.as_str(),
                        "split_at"
                            | "split_once"
                            | "rsplit_once"
                            | "split"
                            | "rsplit"
                            | "splitn"
                            | "rsplitn"
                            | "split_inclusive"
                            | "split_terminator"
                            | "rsplit_terminator"
                            | "strip_prefix"
                            | "strip_suffix"
                            | "trim_start_matches"
                            | "trim_end_matches"
                            | "trim_matches"
                            | "matches"
                            | "rmatches"
                    ) || (m == "get"
                        && mc.args.first().is_some_and(expr_is_range_or_slice_index))
                        || (m == "collect" && receiver_has_chars_call(&mc.receiver)))
                        && !self.fc.is_safe_slice_expr(e)
                    {
                        self.unsafe_hit = true;
                        return;
                    }
                }
                Expr::Path(ep) => {
                    if let Some(last) = ep.path.segments.last()
                        && self.fc.slice_vars.contains(&last.ident.to_string())
                        && !self.fc.is_safe_slice_expr(e)
                    {
                        self.unsafe_hit = true;
                        return;
                    }
                }
                _ => {}
            }
            visit::visit_expr(self, e);
        }
    }
    let mut sc = SubCheck {
        fc,
        unsafe_hit: false,
    };
    sc.visit_expr(expr);
    sc.unsafe_hit
}

pub(crate) fn block_has_unsafe_wlan_slice_flow(
    block: &Block,
    f: &FnInfo,
    sets: &VerifiedWlanSets<'_>,
) -> bool {
    let mut slice_vars: HashSet<String> = HashSet::new();
    let mut trim_len_vars: HashSet<String> = HashSet::new();
    let mut cursor_vars: HashSet<String> = HashSet::new();
    let mut cursor_updates_safe = true;
    let mut loop_emits_redacted = false;

    let is_prefix_helper = f.wlan_kind == Some(WlanHelperKind::TagHelperFn)
        && f.ret_type_str.as_deref() == Some("Option<&str>")
        && f.name.to_ascii_lowercase().contains("prefix");

    let tag_helper_struct_ret = f
        .ret_type_str
        .as_deref()
        .and_then(|r| r.strip_prefix("Option<")?.strip_suffix('>'))
        .is_some_and(|inner| sets.tag_structs.contains(inner));
    if f.wlan_kind == Some(WlanHelperKind::TagHelperFn)
        && !f.has_io_sink
        && !f.has_exec_sink
        && !f.has_thread_spawn
        && !f.has_global_state_sink
        && !has_dangerous_wlan_fn_verb(&f.name, true)
        && !matches!(
            f.name.as_str(),
            "find_html_close_tag" | "check_html_tag_attributes"
        )
        && ((!f.has_mut_param
            && (tag_helper_struct_ret
                || (f.name == "build"
                    && f.ret_type_str.as_deref() == Some("Option<Self>")
                    && f.callees.iter().any(|c| c == "analyze_cross_cell_segment"))
                || matches!(
                    f.ret_type_str.as_deref(),
                    Some("bool")
                        | Some("usize")
                        | Some("Option<usize>")
                        | Some("Option<(usize,usize)>")
                        | Some("(Option<usize>,usize)")
                        | Some("Option<(usize,usize,bool)>")
                        | Some("Vec<(usize,usize)>")
                        | Some("(bool,bool)")
                        | Some("Option<(usize,TagSyntax,bool)>")
                )))
            || (f.name == "scan_unquoted_html_token_end_cached"
                && f.ret_type_str.as_deref() == Some("usize"))
            || (f.name == "analyze_cross_cell_segment"
                && f.ret_type_str.as_deref() == Some("(bool,bool)")
                && f.mut_param_types == ["&mutVec<(usize,usize)>"])
            || (f.name == "mask_clean_km_at"
                && f.ret_type_str.is_none()
                && f.mut_param_types == ["&mut[u8]", "&mutVec<(usize,usize)>"]))
    {
        return false;
    }

    struct VarCollector<'a> {
        sets: &'a VerifiedWlanSets<'a>,
        slice_vars: &'a mut HashSet<String>,
        trim_len_vars: &'a mut HashSet<String>,
        cursor_vars: &'a mut HashSet<String>,
        changed: bool,
    }
    impl<'a> VarCollector<'a> {
        fn record_pat_if_slice(&mut self, pat: &Pat, expr: &Expr) {
            if expr_is_or_derives_slice(expr, self.slice_vars, self.sets) {
                let mut idents = Vec::new();
                collect_pat_idents(pat, &mut idents);
                for id in idents {
                    if self.slice_vars.insert(id) {
                        self.changed = true;
                    }
                }
            }
        }
    }
    impl<'a> Visit<'a> for VarCollector<'a> {
        fn visit_item(&mut self, _: &'a Item) {}
        fn visit_local(&mut self, loc: &'a Local) {
            if let Some(init) = &loc.init {
                let mut idents = Vec::new();
                collect_pat_idents(&loc.pat, &mut idents);
                let rhs_compact = expr_to_compact(&init.expr);
                if rhs_compact.contains(".trim_start()") || rhs_compact.contains(".trim_end()") {
                    for id in &idents {
                        if self.trim_len_vars.insert(id.clone()) {
                            self.changed = true;
                        }
                    }
                }
                if (rhs_compact == "0" || rhs_compact == "0usize")
                    && idents.iter().any(|id| id == "cursor")
                    && self.cursor_vars.insert("cursor".to_string())
                {
                    self.changed = true;
                }
                self.record_pat_if_slice(&loc.pat, &init.expr);
            }
            visit::visit_local(self, loc);
        }
        fn visit_expr_assign(&mut self, ea: &'a syn::ExprAssign) {
            if let Some(base) = expr_base_ident(&ea.left)
                && expr_is_or_derives_slice(&ea.right, self.slice_vars, self.sets)
                && self.slice_vars.insert(base)
            {
                self.changed = true;
            }
            visit::visit_expr_assign(self, ea);
        }
        fn visit_expr_for_loop(&mut self, fl: &'a syn::ExprForLoop) {
            self.record_pat_if_slice(&fl.pat, &fl.expr);
            visit::visit_expr_for_loop(self, fl);
        }
        fn visit_expr_if(&mut self, ei: &'a syn::ExprIf) {
            if let Expr::Let(el) = unwrap_parens(&ei.cond) {
                self.record_pat_if_slice(&el.pat, &el.expr);
            }
            visit::visit_expr_if(self, ei);
        }
        fn visit_expr_while(&mut self, ew: &'a syn::ExprWhile) {
            if let Expr::Let(el) = unwrap_parens(&ew.cond) {
                self.record_pat_if_slice(&el.pat, &el.expr);
            }
            visit::visit_expr_while(self, ew);
        }
        fn visit_expr_match(&mut self, em: &'a syn::ExprMatch) {
            if expr_is_or_derives_slice(&em.expr, self.slice_vars, self.sets) {
                for arm in &em.arms {
                    if let Pat::TupleStruct(pts) = &arm.pat
                        && pts.path.segments.last().is_some_and(|s| s.ident == "Err")
                    {
                        continue;
                    }
                    self.record_pat_if_slice(&arm.pat, &em.expr);
                }
            }
            visit::visit_expr_match(self, em);
        }
    }

    for _ in 0..16 {
        let mut vc = VarCollector {
            sets,
            slice_vars: &mut slice_vars,
            trim_len_vars: &mut trim_len_vars,
            cursor_vars: &mut cursor_vars,
            changed: false,
        };
        vc.visit_block(block);
        if !vc.changed {
            break;
        }
    }

    if cursor_vars.contains("cursor") {
        let has_detailed_cross_cell_spans =
            block_compact_text(block).contains("mask_html_tags_for_json_scan_detailed");
        struct CursorChecker<'a> {
            in_km_while: bool,
            in_clean_cross_cell_if: bool,
            has_detailed_cross_cell_spans: bool,
            cursor_updates_safe: &'a mut bool,
            loop_emits_redacted: &'a mut bool,
        }
        impl<'a> Visit<'a> for CursorChecker<'a> {
            fn visit_item(&mut self, _: &'a Item) {}
            fn visit_expr_while(&mut self, w: &'a syn::ExprWhile) {
                let cond_s = expr_to_compact(&w.cond);
                let prev = self.in_km_while;
                if cond_s.contains("find_opening_keymaterial_tag") {
                    self.in_km_while = true;
                    if while_body_emits_redacted_and_advances_cursor(&w.body) {
                        *self.loop_emits_redacted = true;
                    }
                }
                visit::visit_expr_while(self, w);
                self.in_km_while = prev;
            }
            fn visit_expr_if(&mut self, ei: &'a syn::ExprIf) {
                let cond_s = expr_to_compact(&ei.cond);
                let prev = self.in_clean_cross_cell_if;
                if self.in_km_while
                    && self.has_detailed_cross_cell_spans
                    && !cond_s.contains("||")
                    && cond_s.contains("clean_cross_cell_km_spans.get(")
                {
                    self.in_clean_cross_cell_if = true;
                }
                self.visit_expr(&ei.cond);
                self.visit_block(&ei.then_branch);
                self.in_clean_cross_cell_if = prev;
                if let Some((_, eb)) = &ei.else_branch {
                    self.visit_expr(eb);
                }
            }
            fn visit_expr_assign(&mut self, a: &'a syn::ExprAssign) {
                if expr_to_compact(&a.left) == "cursor" {
                    let rhs = expr_to_compact(&a.right);
                    let ce_ok = rhs == "ce" && self.in_clean_cross_cell_if;
                    if !self.in_km_while
                        || (!ce_ok
                            && !matches!(
                                rhs.as_str(),
                                "after_name" | "open_end" | "close_end" | "close_tag_end"
                            ))
                    {
                        *self.cursor_updates_safe = false;
                    }
                }
                visit::visit_expr_assign(self, a);
            }
        }
        let mut cc = CursorChecker {
            in_km_while: false,
            in_clean_cross_cell_if: false,
            has_detailed_cross_cell_spans,
            cursor_updates_safe: &mut cursor_updates_safe,
            loop_emits_redacted: &mut loop_emits_redacted,
        };
        cc.visit_block(block);
    }
    let has_verified_cursor_loop =
        cursor_vars.contains("cursor") && cursor_updates_safe && loop_emits_redacted;
    let has_live_deserializer_loop = f.name == "sanitize_json_substrings_and_mask"
        && block_has_live_deserializer_cursor_loop(block);

    let is_non_secret_return = (f.wlan_kind == Some(WlanHelperKind::Validator)
        && f.ret_type_str
            .as_deref()
            .is_some_and(is_non_secret_error_result))
        || (f.wlan_kind == Some(WlanHelperKind::TagHelperFn)
            && (matches!(
                f.ret_type_str.as_deref(),
                Some("bool")
                    | Some("usize")
                    | Some("Option<usize>")
                    | Some("Option<(usize,usize)>")
            ) || f
                .ret_type_str
                .as_deref()
                .is_some_and(is_non_secret_error_result)));
    let mut fc = FlowChecker {
        f,
        sets,
        slice_vars: &slice_vars,
        trim_len_vars: &trim_len_vars,
        has_verified_cursor_loop,
        has_live_deserializer_loop,
        is_prefix_helper,
        is_non_secret_return,
        in_self_closing_if: false,
        in_already_redacted_if: false,
        in_validator_clean_if: false,
        in_redacted_ns_format: false,
        in_html_closing_slash_if: false,
        in_html_open_tag_end_if: false,
        in_html_bang_if: false,
        in_html_tag_attr_dirty_if: false,
        in_html_close_tag_if: false,
        in_html_json_text_buf_if: false,
        in_clean_cross_cell_if: false,
        in_safe_sanitizer_arg: false,
        in_safe_strip_closure: false,
        in_discard_let: false,
        unsafe_found: false,
    };
    fc.visit_block(block);
    if !is_non_secret_return && let Some(Stmt::Expr(tail, None)) = block.stmts.last() {
        fc.check_sink_expr(tail);
    }
    fc.unsafe_found
}

pub(crate) fn expr_base_ident(e: &Expr) -> Option<String> {
    match e {
        Expr::Path(ep) => ep.path.segments.last().map(|s| s.ident.to_string()),
        Expr::Field(ef) => expr_base_ident(&ef.base),
        Expr::Index(ei) => expr_base_ident(&ei.expr),
        Expr::Paren(p) => expr_base_ident(&p.expr),
        _ => None,
    }
}

pub(crate) fn expr_contains_return(expr: &Expr) -> bool {
    struct RetVis {
        hit: bool,
    }
    impl<'a> Visit<'a> for RetVis {
        fn visit_item(&mut self, _: &'a Item) {}
        fn visit_expr_closure(&mut self, _: &'a syn::ExprClosure) {}
        fn visit_expr_return(&mut self, _: &'a syn::ExprReturn) {
            self.hit = true;
        }
    }
    let mut rv = RetVis { hit: false };
    rv.visit_expr(expr);
    rv.hit
}

pub(crate) fn receiver_has_iter_or_split(expr: &Expr) -> bool {
    match unwrap_parens(expr) {
        Expr::MethodCall(mc) => {
            let m = mc.method.to_string();
            matches!(
                m.as_str(),
                "iter"
                    | "into_iter"
                    | "split"
                    | "rsplit"
                    | "splitn"
                    | "rsplitn"
                    | "split_inclusive"
                    | "split_terminator"
                    | "rsplit_terminator"
                    | "lines"
                    | "chunks"
                    | "windows"
                    | "bytes"
                    | "chars"
            ) || receiver_has_iter_or_split(&mc.receiver)
        }
        _ => false,
    }
}

pub(crate) fn expr_is_or_derives_slice(
    expr: &Expr,
    slice_vars: &HashSet<String>,
    sets: &VerifiedWlanSets<'_>,
) -> bool {
    struct SliceHit<'a> {
        slice_vars: &'a HashSet<String>,
        sets: &'a VerifiedWlanSets<'a>,
        hit: bool,
    }
    impl<'a> Visit<'a> for SliceHit<'a> {
        fn visit_item(&mut self, _: &'a Item) {}
        fn visit_expr(&mut self, e: &'a Expr) {
            if self.hit {
                return;
            }
            match e {
                Expr::Binary(_) | Expr::Unary(_) => return,
                Expr::If(ei) => {
                    self.visit_block(&ei.then_branch);
                    if let Some((_, eb)) = &ei.else_branch {
                        self.visit_expr(eb);
                    }
                    return;
                }
                Expr::Match(em) => {
                    for arm in &em.arms {
                        self.visit_expr(&arm.body);
                    }
                    return;
                }
                Expr::Call(call) => {
                    if let Expr::Path(ep) = call.func.as_ref()
                        && let Some(last) = ep.path.segments.last()
                    {
                        let lname = last.ident.to_string();
                        let verified_index_fn = self.sets.all_fns.iter().any(|fn_i| {
                            fn_i.name == lname
                                && !fn_i.has_exec_sink
                                && !fn_i.has_io_sink
                                && !fn_i.has_thread_spawn
                                && !fn_i.has_global_state_sink
                                && !fn_i.has_mut_param
                                && !has_dangerous_wlan_fn_verb(&fn_i.name, true)
                                && matches!(
                                    fn_i.ret_type_str.as_deref(),
                                    Some(
                                        "usize"
                                            | "bool"
                                            | "Option<usize>"
                                            | "Option<(usize,usize)>"
                                    )
                                )
                        });
                        if self.sets.sanitizers.contains(&lname)
                            || self.sets.validators.contains(&lname)
                            || self.sets.tag_helpers.contains(&lname)
                            || is_known_cross_crate_wlan_ident(&lname)
                            || verified_index_fn
                        {
                            return;
                        }
                    }
                }
                Expr::MethodCall(mc) => {
                    let m = mc.method.to_string();
                    if matches!(
                        m.as_str(),
                        "starts_with"
                            | "ends_with"
                            | "contains"
                            | "is_empty"
                            | "len"
                            | "position"
                            | "is_ok"
                            | "is_err"
                            | "is_some"
                            | "is_none"
                            | "is_char_boundary"
                            | "eq_ignore_ascii_case"
                            | "any"
                            | "all"
                            | "count"
                    ) {
                        return;
                    }
                    if matches!(m.as_str(), "byte_offset" | "valid_up_to" | "error_len")
                        && !self.sets.all_fns.iter().any(|fn_i| {
                            fn_i.name == m
                                && !matches!(
                                    fn_i.ret_type_str.as_deref(),
                                    Some("usize" | "Option<usize>")
                                )
                        })
                        && !matches!(unwrap_parens(&mc.receiver), Expr::Index(_) | Expr::Lit(_))
                    {
                        return;
                    }
                    if matches!(m.as_str(), "find" | "rfind")
                        && !receiver_has_iter_or_split(&mc.receiver)
                    {
                        return;
                    }
                }
                _ => {}
            }
            visit::visit_expr(self, e);
        }
        fn visit_expr_index(&mut self, ei: &'a syn::ExprIndex) {
            if expr_is_range_or_slice_index(&ei.index) {
                self.hit = true;
            }
            visit::visit_expr_index(self, ei);
        }
        fn visit_expr_method_call(&mut self, mc: &'a syn::ExprMethodCall) {
            let m = mc.method.to_string();
            if matches!(
                m.as_str(),
                "split_at"
                    | "split_once"
                    | "rsplit_once"
                    | "split"
                    | "rsplit"
                    | "splitn"
                    | "rsplitn"
                    | "split_inclusive"
                    | "split_terminator"
                    | "rsplit_terminator"
                    | "strip_prefix"
                    | "strip_suffix"
                    | "trim_start_matches"
                    | "trim_end_matches"
                    | "trim_matches"
                    | "matches"
                    | "rmatches"
            ) || (m == "get" && mc.args.first().is_some_and(expr_is_range_or_slice_index))
                || (m == "collect" && receiver_has_chars_call(&mc.receiver))
            {
                self.hit = true;
            }
            visit::visit_expr_method_call(self, mc);
        }
        fn visit_expr_path(&mut self, ep: &'a syn::ExprPath) {
            if let Some(last) = ep.path.segments.last()
                && self.slice_vars.contains(&last.ident.to_string())
            {
                self.hit = true;
            }
            visit::visit_expr_path(self, ep);
        }
    }
    let mut sh = SliceHit {
        slice_vars,
        sets,
        hit: false,
    };
    sh.visit_expr(expr);
    sh.hit
}

pub(crate) fn contains_ident_word(haystack: &str, ident: &str) -> bool {
    if ident.is_empty() {
        return false;
    }
    let bytes = haystack.as_bytes();
    let mut pos = 0usize;
    while let Some(rel) = haystack[pos..].find(ident) {
        let s = pos + rel;
        let e = s + ident.len();
        let left_ok = s == 0 || !(bytes[s - 1].is_ascii_alphanumeric() || bytes[s - 1] == b'_');
        let right_ok = e == bytes.len() || !(bytes[e].is_ascii_alphanumeric() || bytes[e] == b'_');
        if left_ok && right_ok {
            return true;
        }
        pos = s + 1;
    }
    false
}

pub(crate) fn while_body_emits_redacted_and_advances_cursor(body: &Block) -> bool {
    struct BodyVis {
        saw_redacted: bool,
        saw_cursor_assign: bool,
    }
    impl<'a> Visit<'a> for BodyVis {
        fn visit_item(&mut self, _: &'a Item) {}
        fn visit_expr_if(&mut self, ei: &'a syn::ExprIf) {
            let cond_s = expr_to_compact(&ei.cond);
            if cond_s.contains("is_empty") {
                if let Some((_, else_e)) = &ei.else_branch {
                    self.visit_expr(else_e);
                }
                return;
            }
            visit::visit_expr_if(self, ei);
        }
        fn visit_lit_str(&mut self, ls: &'a syn::LitStr) {
            if ls.value().to_ascii_lowercase().contains("[redacted]") {
                self.saw_redacted = true;
            }
        }
        fn visit_lit_byte_str(&mut self, lbs: &'a syn::LitByteStr) {
            if String::from_utf8_lossy(&lbs.value())
                .to_ascii_lowercase()
                .contains("[redacted]")
            {
                self.saw_redacted = true;
            }
        }
        fn visit_expr_assign(&mut self, a: &'a syn::ExprAssign) {
            if expr_to_compact(&a.left) == "cursor" {
                let rhs = expr_to_compact(&a.right);
                if matches!(
                    rhs.as_str(),
                    "after_name" | "open_end" | "close_end" | "close_tag_end"
                ) {
                    self.saw_cursor_assign = true;
                }
            }
            visit::visit_expr_assign(self, a);
        }
    }
    let mut bv = BodyVis {
        saw_redacted: false,
        saw_cursor_assign: false,
    };
    bv.visit_block(body);
    bv.saw_redacted && bv.saw_cursor_assign
}
