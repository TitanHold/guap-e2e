use super::*;

impl RustAstIndex {
    pub(super) fn is_binding_used_safely_in_keymaterial_tests(
        &self,
        lit_start: usize,
        lit_end: usize,
    ) -> bool {
        let Some(b) = self
            .bindings
            .iter()
            .find(|b| b.fn_id.is_none() && lit_start >= b.init_span.0 && lit_end <= b.init_span.1)
        else {
            return false;
        };
        if b.ident.starts_with('_') {
            return false;
        }
        let Some(uses) = self.ident_uses.get(&b.ident) else {
            return false;
        };
        let mut saw_safe_use = false;
        for &(pos, fid) in uses {
            if pos >= b.decl_span.0 && pos <= b.decl_span.1 {
                continue;
            }
            if !self.in_test_context(pos) {
                return false;
            }
            let Some(fid) = fid else {
                return false;
            };
            let f = &self.fns[fid];
            if f.has_exec_sink || f.has_io_sink || f.has_slice_or_split {
                return false;
            }
            if f.callees.iter().any(|c| {
                c.starts_with("sanitize_")
                    || c.starts_with("parse_wlan")
                    || c.starts_with("set_connection_mode")
                    || c.starts_with("assert_r4_clean")
                    || c == "render_report"
            }) {
                saw_safe_use = true;
            }
        }
        saw_safe_use
    }

    pub(super) fn is_lit_in_safe_assertion_or_rejection_stmt(
        &self,
        fn_id: usize,
        lit_start: usize,
        lit_end: usize,
        rule_id: &str,
    ) -> bool {
        let in_neg_assert_macro = self.macro_calls.iter().any(|m| {
            m.is_negative_assert && !m.has_sink && lit_start >= m.span.0 && lit_end <= m.span.1
        });
        if in_neg_assert_macro {
            if rule_id == "R4-API-CRED-05" {
                return self.fns[fn_id].callees.iter().any(|c| {
                    c.starts_with("assert_r4_clean")
                        || c.starts_with("sanitize_")
                        || c.starts_with("parse_wlan")
                        || c.starts_with("set_connection_mode")
                        || c == "render_report"
                }) || self.macro_calls.iter().any(|m| {
                    m.is_negative_assert
                        && lit_start >= m.span.0
                        && lit_end <= m.span.1
                        && !m.has_sink
                });
            }
            return true;
        }

        if let Some(stmt) = self
            .stmts
            .iter()
            .filter(|s| s.fn_id == Some(fn_id) && lit_start >= s.span.0 && lit_end <= s.span.1)
            .min_by_key(|s| s.span.1 - s.span.0)
            && stmt.is_rejection_stmt
        {
            return true;
        }

        false
    }

    pub(super) fn is_lit_bound_only_to_safe_assertions(
        &self,
        fn_id: usize,
        lit_start: usize,
        lit_end: usize,
        rule_id: &str,
    ) -> bool {
        let Some(b) = self.bindings.iter().find(|b| {
            b.fn_id == Some(fn_id) && lit_start >= b.init_span.0 && lit_end <= b.init_span.1
        }) else {
            return false;
        };
        if b.ident.starts_with('_') {
            return false;
        }
        let Some(uses) = self.ident_uses.get(&b.ident) else {
            return false;
        };
        let mut saw_safe_use = false;
        for &(pos, u_fid) in uses {
            if u_fid != Some(fn_id) {
                continue;
            }
            if pos >= b.decl_span.0 && pos <= b.decl_span.1 {
                continue;
            }
            if self.is_lit_in_safe_assertion_or_rejection_stmt(
                fn_id,
                pos,
                pos + b.ident.len(),
                rule_id,
            ) {
                saw_safe_use = true;
                continue;
            }
            if let Some(stmt) = self
                .stmts
                .iter()
                .filter(|s| s.fn_id == Some(fn_id) && pos >= s.span.0 && pos <= s.span.1)
                .min_by_key(|s| s.span.1 - s.span.0)
                && stmt.is_rejection_stmt
            {
                saw_safe_use = true;
                continue;
            }
            return false;
        }
        saw_safe_use
    }

    pub(super) fn is_denylist_binding_safe(
        &self,
        lit_start: usize,
        lit_end: usize,
        in_test: bool,
    ) -> bool {
        let Some(root_b) = self
            .bindings
            .iter()
            .filter(|b| {
                b.is_array_or_vec
                    && b.is_denylist_name
                    && lit_start >= b.init_span.0
                    && lit_end <= b.init_span.1
            })
            .min_by_key(|b| b.init_span.1 - b.init_span.0)
        else {
            return false;
        };

        let mut tracked: Vec<(String, Option<usize>, (usize, usize))> =
            vec![(root_b.ident.clone(), root_b.fn_id, root_b.decl_span)];
        let mut alias_changed = true;
        while alias_changed {
            alias_changed = false;
            let current_names: Vec<String> = tracked.iter().map(|(n, _, _)| n.clone()).collect();
            for b in &self.bindings {
                if tracked
                    .iter()
                    .any(|(n, fid, sp)| *n == b.ident && *fid == b.fn_id && *sp == b.decl_span)
                {
                    continue;
                }
                let references_tracked = current_names.iter().any(|name| {
                    self.ident_uses.get(name).is_some_and(|uses| {
                        uses.iter().any(|&(pos, fid)| {
                            fid == b.fn_id && pos >= b.init_span.0 && pos <= b.init_span.1
                        })
                    })
                });
                if references_tracked {
                    tracked.push((b.ident.clone(), b.fn_id, b.decl_span));
                    alias_changed = true;
                }
            }
        }

        let mut saw_rejection_or_scan_assert = false;

        for (name, scope_fn_id, decl_span) in &tracked {
            let is_const_or_denylist = self.bindings.iter().any(|b| {
                b.ident == *name
                    && b.fn_id == *scope_fn_id
                    && b.decl_span == *decl_span
                    && (b.is_const_or_static || b.is_denylist_name)
            });
            let Some(uses) = self.ident_uses.get(name) else {
                if is_const_or_denylist {
                    return false;
                }
                continue;
            };
            let mut this_binding_has_safe_use = false;
            for &(pos, u_fid) in uses {
                if u_fid == *scope_fn_id && pos >= decl_span.0 && pos <= decl_span.1 {
                    continue;
                }
                let in_tracked_alias_init = tracked.iter().any(|(_, afid, adecl)| {
                    *afid == u_fid
                        && self.bindings.iter().any(|b| {
                            b.fn_id == *afid
                                && b.decl_span == *adecl
                                && pos >= b.init_span.0
                                && pos <= b.init_span.1
                        })
                });
                if in_tracked_alias_init {
                    this_binding_has_safe_use = true;
                    continue;
                }
                let Some(fid) = u_fid else {
                    return false;
                };
                let f = &self.fns[fid];
                if f.has_exec_sink || f.has_io_sink {
                    return false;
                }
                let fn_stmts: Vec<&StmtEntry> =
                    self.stmts.iter().filter(|s| s.fn_id == Some(fid)).collect();
                let test_asserts_violations_for_fn = in_test
                    && self.in_test_context(f.span.0)
                    && self.fns.iter().any(|tf| {
                        !tf.has_exec_sink
                            && !tf.has_io_sink
                            && self.in_test_context(tf.span.0)
                            && tf.callees.contains(&f.name)
                            && self.stmts.iter().any(|ts| {
                                ts.fn_id == Some(tf.id)
                                    && (ts.text_compact.contains("violations.is_empty()")
                                        || ts
                                            .text_compact
                                            .contains("assert!(violations.is_empty()")
                                        || ts.text_compact.contains("assert_eq!(violations"))
                            })
                    });
                let fn_has_rejection = fn_stmts.iter().any(|s| {
                    if in_test && self.in_test_context(f.span.0) {
                        s.is_rejection_stmt
                            || s.text_compact.contains("violations.is_empty()")
                            || s.text_compact.contains("assert!(violations")
                            || s.text_compact.contains("assert_eq!(violations")
                            || s.text_compact.contains("assert_r4_clean")
                            || (test_asserts_violations_for_fn
                                && s.text_compact.contains("violations.push("))
                    } else {
                        s.is_runtime_rejection
                            || (test_asserts_violations_for_fn
                                && s.text_compact.contains("violations.push("))
                    }
                }) || (in_test
                    && self.in_test_context(f.span.0)
                    && f.callees.iter().any(|c| {
                        self.fns.iter().any(|hf| {
                            hf.name == *c
                                && self.in_test_context(hf.span.0)
                                && !hf.has_exec_sink
                                && !hf.has_io_sink
                                && self
                                    .stmts
                                    .iter()
                                    .any(|hs| hs.fn_id == Some(hf.id) && hs.is_rejection_stmt)
                        })
                    }));
                if fn_has_rejection {
                    saw_rejection_or_scan_assert = true;
                    this_binding_has_safe_use = true;
                } else {
                    return false;
                }
            }
            if !this_binding_has_safe_use {
                return false;
            }
        }

        saw_rejection_or_scan_assert
    }
}
