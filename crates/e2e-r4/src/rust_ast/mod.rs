mod literal_checks;
mod slice_flow;
mod visitors;
mod wlan_verify;

use self::slice_flow::*;
use self::visitors::*;
use self::wlan_verify::*;
pub use self::wlan_verify::{has_dangerous_wlan_fn_verb, has_dangerous_wlan_test_fn_verb};

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;

use proc_macro2::{Delimiter, Span, TokenStream, TokenTree};
use syn::visit::{self, Visit};
use syn::{
    Attribute, Block, Expr, Fields, FnArg, GenericArgument, ImplItemFn, Item, ItemEnum, ItemFn,
    ItemMacro, ItemMod, ItemStruct, ItemType, ItemUse, Local, Pat, PathArguments, ReturnType, Stmt,
    TraitItemFn, Type, UseTree,
};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SinkFlags {
    pub exec: bool,
    pub io: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WlanHelperKind {
    PrimarySanitizer,
    Validator,
    TagHelperFn,
}

#[derive(Debug, Clone)]
pub enum SimpleType {
    PrimitiveSafe,
    ByteVec,
    Option(Box<SimpleType>),
    Tuple(Vec<SimpleType>),
    Named(String),
    Unsafe,
}

impl SimpleType {
    pub fn from_syn(ty: &Type) -> Self {
        match ty {
            Type::Path(tp) => {
                if tp.qself.is_some() {
                    return Self::Unsafe;
                }
                let Some(seg) = tp.path.segments.last() else {
                    return Self::Unsafe;
                };
                let ident = seg.ident.to_string();
                if matches!(
                    ident.as_str(),
                    "usize" | "u8" | "u16" | "u32" | "u64" | "isize" | "i32" | "bool" | "char"
                ) && matches!(seg.arguments, PathArguments::None)
                {
                    return Self::PrimitiveSafe;
                }
                if ident == "Vec"
                    && let PathArguments::AngleBracketed(ab) = &seg.arguments
                    && ab.args.len() == 1
                    && let Some(GenericArgument::Type(inner)) = ab.args.first()
                    && compact_type_str(inner) == "u8"
                {
                    return Self::ByteVec;
                }
                if ident == "Option"
                    && let PathArguments::AngleBracketed(ab) = &seg.arguments
                    && ab.args.len() == 1
                    && let Some(GenericArgument::Type(inner)) = ab.args.first()
                {
                    return Self::Option(Box::new(Self::from_syn(inner)));
                }
                if matches!(seg.arguments, PathArguments::None) {
                    return Self::Named(ident);
                }
                Self::Unsafe
            }
            Type::Tuple(tt) => Self::Tuple(tt.elems.iter().map(Self::from_syn).collect()),
            Type::Paren(tp) => Self::from_syn(&tp.elem),
            Type::Group(tg) => Self::from_syn(&tg.elem),
            _ => Self::Unsafe,
        }
    }

    pub fn is_safe_index(&self, safe_enums: &HashSet<String>) -> bool {
        match self {
            Self::PrimitiveSafe => true,
            Self::ByteVec => false,
            Self::Option(inner) => inner.is_safe_index(safe_enums),
            Self::Tuple(elems) => elems.iter().all(|e| e.is_safe_index(safe_enums)),
            Self::Named(n) => safe_enums.contains(n),
            Self::Unsafe => false,
        }
    }
}

pub fn is_known_cross_crate_wlan_ident(ident: &str) -> bool {
    matches!(
        ident,
        "sanitize_wlan_profile_xml"
            | "sanitize_http_header"
            | "sanitize_escaped_keymaterial_in_str"
            | "sanitize_escaped_keymaterial_in_str_with_marker_and_origin"
            | "sanitize_string_r4"
            | "sanitize_string_r4_inner"
            | "sanitize_string_r4_inner_with_origin"
            | "sanitize_html_fragment_r4"
            | "sanitize_html_tag_attributes_r4"
            | "sanitize_json_value_r4"
            | "sanitize_json_value_r4_inner"
            | "sanitize_table_for_report"
            | "sanitize_export_options"
            | "assert_r4_clean_report_text"
            | "assert_r4_clean_json"
            | "assert_r4_clean_str"
            | "assert_r4_clean_html"
            | "assert_r4_clean_csv"
            | "verify_html_document_or_fragment"
    )
}

#[derive(Debug, Clone)]
pub struct FnInfo {
    pub id: usize,
    pub name: String,
    pub is_method: bool,
    pub span: (usize, usize),
    pub header_end: usize,
    pub has_mut_param: bool,
    pub mut_param_types: Vec<String>,
    pub param_names: Vec<String>,
    pub mut_param_names: Vec<String>,
    pub ret_type_str: Option<String>,
    pub direct_exec_sink: bool,
    pub direct_io_sink: bool,
    pub has_exec_sink: bool,
    pub has_io_sink: bool,
    pub has_thread_spawn: bool,
    pub has_global_state_sink: bool,
    pub has_slice_or_split: bool,
    pub callees: Vec<String>,
    pub method_callees: Vec<String>,
    pub wlan_kind: Option<WlanHelperKind>,
    pub is_verified_wlan: bool,
    pub has_unsafe_wlan_extraction: bool,
}

#[derive(Debug, Clone)]
pub struct StructInfo {
    pub name: String,
    pub span: (usize, usize),
    pub fields: Vec<SimpleType>,
    pub is_verified_tag_struct: bool,
}

#[derive(Debug, Clone)]
pub struct StmtEntry {
    pub span: (usize, usize),
    pub fn_id: Option<usize>,
    pub is_rejection_stmt: bool,
    pub is_runtime_rejection: bool,
    pub text_compact: String,
}

#[derive(Debug, Clone)]
pub struct MacroCallSpan {
    pub span: (usize, usize),
    pub name: String,
    pub is_negative_assert: bool,
    pub has_sink: bool,
}

#[derive(Debug, Clone)]
pub struct BindingInfo {
    pub ident: String,
    pub decl_span: (usize, usize),
    pub init_span: (usize, usize),
    pub fn_id: Option<usize>,
    pub is_array_or_vec: bool,
    pub is_const_or_static: bool,
    pub is_denylist_name: bool,
}

#[derive(Debug, Clone)]
pub struct CallArgSpan {
    pub span: (usize, usize),
    pub callee_name: String,
    pub is_empty_str_only: bool,
    pub has_return_or_block: bool,
}

pub(crate) struct AstCtx<'a> {
    pub(crate) content: &'a str,
    pub(crate) line_starts: &'a [usize],
    pub(crate) use_aliases: &'a HashMap<String, String>,
    pub(crate) command_types: &'a HashSet<String>,
    pub(crate) macro_taint: &'a HashMap<String, SinkFlags>,
}

impl<'a> AstCtx<'a> {
    pub(crate) fn span_bytes(&self, sp: Span) -> (usize, usize) {
        let s = lc_to_byte_in_str(self.content, self.line_starts, sp.start());
        let e = lc_to_byte_in_str(self.content, self.line_starts, sp.end());
        (s, e.max(s))
    }

    pub(crate) fn expr_bytes(&self, e: &Expr) -> (usize, usize) {
        let mut b = SpanBounds {
            content: self.content,
            line_starts: self.line_starts,
            min_s: usize::MAX,
            max_e: 0,
        };
        b.visit_expr(e);
        if b.min_s == usize::MAX {
            (0, 0)
        } else {
            (b.min_s, b.max_e.max(b.min_s))
        }
    }

    pub(crate) fn stmt_bytes(&self, st: &Stmt) -> (usize, usize) {
        let mut b = SpanBounds {
            content: self.content,
            line_starts: self.line_starts,
            min_s: usize::MAX,
            max_e: 0,
        };
        b.visit_stmt(st);
        if b.min_s == usize::MAX {
            (0, 0)
        } else {
            (b.min_s, b.max_e.max(b.min_s))
        }
    }
}

pub(crate) struct SpanBounds<'a> {
    pub(crate) content: &'a str,
    pub(crate) line_starts: &'a [usize],
    pub(crate) min_s: usize,
    pub(crate) max_e: usize,
}

impl<'a> SpanBounds<'a> {
    pub(crate) fn extend(&mut self, sp: Span) {
        let s = lc_to_byte_in_str(self.content, self.line_starts, sp.start());
        let e = lc_to_byte_in_str(self.content, self.line_starts, sp.end());
        if s <= e {
            self.min_s = self.min_s.min(s);
            self.max_e = self.max_e.max(e);
        }
    }

    pub(crate) fn extend_delim(&mut self, d: &syn::MacroDelimiter) {
        match d {
            syn::MacroDelimiter::Paren(p) => {
                self.extend(p.span.open());
                self.extend(p.span.close());
            }
            syn::MacroDelimiter::Brace(b) => {
                self.extend(b.span.open());
                self.extend(b.span.close());
            }
            syn::MacroDelimiter::Bracket(b) => {
                self.extend(b.span.open());
                self.extend(b.span.close());
            }
        }
    }
}

impl<'a> Visit<'a> for SpanBounds<'a> {
    fn visit_ident(&mut self, i: &'a syn::Ident) {
        self.extend(i.span());
    }
    fn visit_lit(&mut self, l: &'a syn::Lit) {
        self.extend(l.span());
    }
    fn visit_lifetime(&mut self, l: &'a syn::Lifetime) {
        self.extend(l.apostrophe);
        self.extend(l.ident.span());
    }
    fn visit_attribute(&mut self, a: &'a Attribute) {
        self.extend(a.pound_token.span);
        self.extend(a.bracket_token.span.close());
        visit::visit_attribute(self, a);
    }
    fn visit_block(&mut self, b: &'a Block) {
        self.extend(b.brace_token.span.open());
        self.extend(b.brace_token.span.close());
        visit::visit_block(self, b);
    }
    fn visit_local(&mut self, l: &'a Local) {
        self.extend(l.let_token.span);
        self.extend(l.semi_token.span);
        visit::visit_local(self, l);
    }
    fn visit_stmt(&mut self, s: &'a Stmt) {
        if let Stmt::Expr(_, Some(semi)) = s {
            self.extend(semi.span);
        }
        visit::visit_stmt(self, s);
    }
    fn visit_expr_call(&mut self, i: &'a syn::ExprCall) {
        self.extend(i.paren_token.span.open());
        self.extend(i.paren_token.span.close());
        visit::visit_expr_call(self, i);
    }
    fn visit_expr_method_call(&mut self, i: &'a syn::ExprMethodCall) {
        self.extend(i.paren_token.span.open());
        self.extend(i.paren_token.span.close());
        visit::visit_expr_method_call(self, i);
    }
    fn visit_expr_index(&mut self, i: &'a syn::ExprIndex) {
        self.extend(i.bracket_token.span.open());
        self.extend(i.bracket_token.span.close());
        visit::visit_expr_index(self, i);
    }
    fn visit_expr_array(&mut self, i: &'a syn::ExprArray) {
        self.extend(i.bracket_token.span.open());
        self.extend(i.bracket_token.span.close());
        visit::visit_expr_array(self, i);
    }
    fn visit_expr_tuple(&mut self, i: &'a syn::ExprTuple) {
        self.extend(i.paren_token.span.open());
        self.extend(i.paren_token.span.close());
        visit::visit_expr_tuple(self, i);
    }
    fn visit_expr_paren(&mut self, i: &'a syn::ExprParen) {
        self.extend(i.paren_token.span.open());
        self.extend(i.paren_token.span.close());
        visit::visit_expr_paren(self, i);
    }
    fn visit_expr_macro(&mut self, i: &'a syn::ExprMacro) {
        self.extend_delim(&i.mac.delimiter);
        visit::visit_expr_macro(self, i);
    }
    fn visit_stmt_macro(&mut self, i: &'a syn::StmtMacro) {
        self.extend_delim(&i.mac.delimiter);
        if let Some(semi) = &i.semi_token {
            self.extend(semi.span);
        }
        visit::visit_stmt_macro(self, i);
    }
}

pub struct RustAstIndex {
    pub line_starts: Vec<usize>,
    pub test_spans: Vec<(usize, usize)>,
    pub use_aliases: HashMap<String, String>,
    pub command_types: HashSet<String>,
    pub macro_taint: HashMap<String, SinkFlags>,
    pub fns: Vec<FnInfo>,
    pub structs: Vec<StructInfo>,
    pub safe_enums: HashSet<String>,
    pub stmts: Vec<StmtEntry>,
    pub macro_calls: Vec<MacroCallSpan>,
    pub bindings: Vec<BindingInfo>,
    pub call_arg_spans: Vec<CallArgSpan>,
    pub assign_targets: Vec<(usize, (usize, usize), String)>,
    pub ident_uses: HashMap<String, Vec<(usize, Option<usize>)>>,
    pub file_has_wlan_get_profile: bool,
    pub file_has_verified_wlan: bool,
    pub file_has_verified_primary: bool,
    pub file_has_verified_validator: bool,
    pub verified_wlan_idents: HashSet<String>,
    pub verified_wlan_non_fn_idents: HashSet<String>,
    pub verified_wlan_spans: Vec<(usize, usize)>,
    pub unsafe_wlan_fn_ids: HashSet<usize>,
    pub concat_strings: Vec<(usize, String)>,
    pub include_str_paths: Vec<(usize, String, bool)>,
    pub is_path_test: bool,
    pub src_len: usize,
}
pub(crate) struct RawParsedAst<'a> {
    pub(crate) idx: RustAstIndex,
    pub(crate) blocks: Vec<&'a Block>,
    pub(crate) enums: Vec<&'a ItemEnum>,
    pub(crate) impl_has_leaking_method: HashSet<String>,
}

pub(crate) fn compute_safe_enums(all_enums: &[&ItemEnum]) -> HashSet<String> {
    let mut safe_enums = HashSet::new();
    let mut enum_changed = true;
    while enum_changed {
        enum_changed = false;
        for item_enum in all_enums {
            let e_name = item_enum.ident.to_string();
            if safe_enums.contains(&e_name) {
                continue;
            }
            let all_ok = item_enum.variants.iter().all(|v| match &v.fields {
                Fields::Unit => true,
                Fields::Unnamed(u) => u
                    .unnamed
                    .iter()
                    .all(|f| SimpleType::from_syn(&f.ty).is_safe_index(&safe_enums)),
                Fields::Named(n) => n
                    .named
                    .iter()
                    .all(|f| SimpleType::from_syn(&f.ty).is_safe_index(&safe_enums)),
            });
            if all_ok {
                safe_enums.insert(e_name);
                enum_changed = true;
            }
        }
    }
    safe_enums
}

impl RustAstIndex {
    pub fn compute_line_starts(content: &str) -> Vec<usize> {
        let mut starts = vec![0usize];
        for (i, b) in content.bytes().enumerate() {
            if b == b'\n' {
                starts.push(i + 1);
            }
        }
        starts
    }

    pub(crate) fn build_raw_from_syn<'a>(
        rel_norm: &str,
        content: &'a str,
        file: &'a syn::File,
    ) -> RawParsedAst<'a> {
        let line_starts = Self::compute_line_starts(content);
        let lower_path = rel_norm.to_ascii_lowercase();
        let is_path_test = lower_path.contains("/tests/")
            || lower_path.ends_with("/tests.rs")
            || lower_path == "tests.rs";

        let mut collector = FileCollector {
            content,
            line_starts: &line_starts,
            test_spans: Vec::new(),
            use_aliases: HashMap::new(),
            command_types: HashSet::from(["Command".to_string()]),
            raw_type_aliases: Vec::new(),
            raw_macros: Vec::new(),
            enums: Vec::new(),
            raw_structs: Vec::new(),
            impl_has_leaking_method: HashSet::new(),
            raw_fns: Vec::new(),
            concat_strings: Vec::new(),
            include_str_paths: Vec::new(),
        };
        collector.visit_file(file);

        let mut changed = true;
        while changed {
            changed = false;
            for (rename, orig) in &collector.use_aliases {
                if collector.command_types.contains(orig)
                    && collector.command_types.insert(rename.clone())
                {
                    changed = true;
                }
            }
            for (alias_name, target_last) in &collector.raw_type_aliases {
                let target_resolved = collector
                    .use_aliases
                    .get(target_last)
                    .unwrap_or(target_last);
                if (collector.command_types.contains(target_last)
                    || collector.command_types.contains(target_resolved))
                    && collector.command_types.insert(alias_name.clone())
                {
                    changed = true;
                }
            }
        }

        let mut macro_taint: HashMap<String, SinkFlags> = HashMap::new();
        let mut macro_calls_in_macro: HashMap<String, Vec<String>> = HashMap::new();
        for (name, tokens) in &collector.raw_macros {
            let (flags, invoked) =
                scan_tokens_for_sinks(tokens, &collector.command_types, &collector.use_aliases);
            macro_taint.insert(name.clone(), flags);
            macro_calls_in_macro.insert(name.clone(), invoked);
        }
        let mut m_changed = true;
        while m_changed {
            m_changed = false;
            let snapshot = macro_taint.clone();
            for (m_name, invoked) in &macro_calls_in_macro {
                let mut cur = *macro_taint.get(m_name).unwrap_or(&SinkFlags::default());
                for callee_mac in invoked {
                    if let Some(sub) = snapshot.get(callee_mac) {
                        if sub.exec && !cur.exec {
                            cur.exec = true;
                            m_changed = true;
                        }
                        if sub.io && !cur.io {
                            cur.io = true;
                            m_changed = true;
                        }
                    }
                }
                macro_taint.insert(m_name.clone(), cur);
            }
        }

        let ctx = AstCtx {
            content,
            line_starts: &line_starts,
            use_aliases: &collector.use_aliases,
            command_types: &collector.command_types,
            macro_taint: &macro_taint,
        };

        let mut top_visitor = TopBindingVisitor {
            ctx: &ctx,
            bindings: Vec::new(),
            ident_uses: HashMap::new(),
            call_arg_spans: Vec::new(),
            file_has_wlan_get_profile: false,
        };
        top_visitor.visit_file(file);

        let mut all_bindings = top_visitor.bindings;
        let mut all_ident_uses = top_visitor.ident_uses;
        let mut all_call_arg_spans = top_visitor.call_arg_spans;
        let mut all_assign_targets = Vec::new();
        let mut file_has_wlan_get_profile = top_visitor.file_has_wlan_get_profile;
        let mut all_stmts = Vec::new();
        let mut all_macro_calls = Vec::new();

        let mut fn_entries = Vec::new();
        for (id, raw_fn) in collector.raw_fns.into_iter().enumerate() {
            let mut body_visitor = FnBodyVisitor {
                ctx: &ctx,
                fn_id: id,
                direct_exec_sink: false,
                direct_io_sink: false,
                has_thread_spawn: false,
                has_global_state_sink: false,
                has_slice_or_split: false,
                has_wlan_get_profile: false,
                callees: Vec::new(),
                method_callees: Vec::new(),
                stmts: Vec::new(),
                macro_calls: Vec::new(),
                bindings: Vec::new(),
                call_arg_spans: Vec::new(),
                assign_targets: Vec::new(),
                ident_uses: HashMap::new(),
            };
            body_visitor.visit_block(raw_fn.block);

            if body_visitor.has_wlan_get_profile {
                file_has_wlan_get_profile = true;
            }
            all_stmts.extend(body_visitor.stmts);
            all_macro_calls.extend(body_visitor.macro_calls);
            all_bindings.extend(body_visitor.bindings);
            all_call_arg_spans.extend(body_visitor.call_arg_spans);
            all_assign_targets.extend(body_visitor.assign_targets);
            for (k, v) in body_visitor.ident_uses {
                all_ident_uses.entry(k).or_default().extend(v);
            }

            let lower_name = raw_fn.name.to_ascii_lowercase();
            let wlan_kind = if raw_fn.name.starts_with("test_") {
                None
            } else if !lower_name.contains("unredact")
                && (lower_name.contains("sanitize")
                    || lower_name.starts_with("redact")
                    || lower_name.contains("_redact"))
                && (lower_name.contains("wlan")
                    || lower_name.contains("keymaterial")
                    || lower_name.contains("_r4"))
            {
                Some(WlanHelperKind::PrimarySanitizer)
            } else if lower_name.starts_with("assert_r4_clean")
                || matches!(
                    lower_name.as_str(),
                    "verify_html_document_or_fragment"
                        | "verify_html_document_or_fragment_with_origin"
                        | "verify_unmasked_broken_json_strings_in_html_with_origin"
                        | "flush_html_text_buf"
                        | "flush_html_text_buf_with_origin"
                        | "find_embedded_json_mask_spans"
                )
            {
                Some(WlanHelperKind::Validator)
            } else if lower_name.contains("keymaterial")
                || lower_name.contains("_km_")
                || (raw_fn.name == "build"
                    && raw_fn.ret_type_str.as_deref() == Some("Option<Self>")
                    && body_visitor
                        .callees
                        .iter()
                        .any(|c| c == "analyze_cross_cell_segment"))
                || matches!(
                    raw_fn.name.as_str(),
                    "contains_block_html_tag"
                        | "is_inline_prefixed_rfc4180_csv"
                        | "is_html_document_or_fragment"
                        | "scan_unquoted_html_token_end"
                        | "scan_unquoted_html_token_end_cached"
                        | "analyze_cross_cell_segment"
                        | "find_html_close_tag"
                        | "check_html_tag_attributes"
                        | "check_html_tag_attributes_with_depth"
                        | "double_entity_inner_quote_breaks_out"
                        | "find_tag_close_quote_aware"
                        | "find_html_open_tag_end"
                        | "find_html_open_tag_end_with_skip_bound"
                        | "find_next_nl_tag_pos"
                )
            {
                Some(WlanHelperKind::TagHelperFn)
            } else {
                None
            };

            let info = FnInfo {
                id,
                name: raw_fn.name,
                is_method: raw_fn.is_method,
                span: raw_fn.span,
                header_end: raw_fn.header_end,
                has_mut_param: raw_fn.has_mut_param,
                mut_param_types: raw_fn.mut_param_types,
                param_names: raw_fn.param_names,
                mut_param_names: raw_fn.mut_param_names,
                ret_type_str: raw_fn.ret_type_str,
                direct_exec_sink: body_visitor.direct_exec_sink,
                direct_io_sink: body_visitor.direct_io_sink,
                has_exec_sink: body_visitor.direct_exec_sink,
                has_io_sink: body_visitor.direct_io_sink,
                has_thread_spawn: body_visitor.has_thread_spawn,
                has_global_state_sink: body_visitor.has_global_state_sink,
                has_slice_or_split: body_visitor.has_slice_or_split,
                callees: body_visitor.callees,
                method_callees: body_visitor.method_callees,
                wlan_kind,
                is_verified_wlan: false,
                has_unsafe_wlan_extraction: false,
            };
            fn_entries.push((info, raw_fn.block));
        }

        let blocks: Vec<&Block> = fn_entries.iter().map(|(_, b)| *b).collect();
        let fns: Vec<FnInfo> = fn_entries.into_iter().map(|(f, _)| f).collect();
        let test_spans = collector.test_spans;
        let use_aliases = collector.use_aliases;
        let command_types = collector.command_types;
        let structs = collector.raw_structs;
        let enums = collector.enums;
        let impl_has_leaking_method = collector.impl_has_leaking_method;
        let concat_strings = collector.concat_strings;
        let include_str_paths = collector.include_str_paths;

        let idx = Self {
            line_starts,
            test_spans,
            use_aliases,
            command_types,
            macro_taint,
            fns,
            structs,
            safe_enums: HashSet::new(),
            stmts: all_stmts,
            macro_calls: all_macro_calls,
            bindings: all_bindings,
            call_arg_spans: all_call_arg_spans,
            assign_targets: all_assign_targets,
            ident_uses: all_ident_uses,
            file_has_wlan_get_profile,
            file_has_verified_wlan: false,
            file_has_verified_primary: false,
            file_has_verified_validator: false,
            verified_wlan_idents: HashSet::new(),
            verified_wlan_non_fn_idents: HashSet::new(),
            verified_wlan_spans: Vec::new(),
            unsafe_wlan_fn_ids: HashSet::new(),
            concat_strings,
            include_str_paths,
            is_path_test,
            src_len: content.len(),
        };

        RawParsedAst {
            idx,
            blocks,
            enums,
            impl_has_leaking_method,
        }
    }

    pub fn parse(rel_norm: &str, content: &str) -> Option<Self> {
        let file = syn::parse_file(content).ok()?;
        let mut raw = Self::build_raw_from_syn(rel_norm, content, &file);
        raw.idx.safe_enums = compute_safe_enums(&raw.enums);
        raw.idx.propagate_call_graph_sinks();
        raw.idx
            .verify_wlan_components(&raw.blocks, &raw.impl_has_leaking_method);
        Some(raw.idx)
    }

    pub fn parse_crate_src_group(
        files: &[(PathBuf, String, String)],
    ) -> Option<HashMap<PathBuf, Self>> {
        if files.is_empty() {
            return Some(HashMap::new());
        }
        if files.len() == 1 {
            let (p, rel, src) = &files[0];
            let idx = Self::parse(rel, src)?;
            return Some(HashMap::from([(p.clone(), idx)]));
        }

        let mut syn_files = Vec::with_capacity(files.len());
        for (_, _, src) in files {
            syn_files.push(syn::parse_file(src).ok()?);
        }

        let mut raws: Vec<RawParsedAst<'_>> = Vec::with_capacity(files.len());
        let mut all_enums: Vec<&ItemEnum> = Vec::new();
        for (k, (_, rel, src)) in files.iter().enumerate() {
            let raw = Self::build_raw_from_syn(rel, src, &syn_files[k]);
            all_enums.extend(raw.enums.iter().copied());
            raws.push(raw);
        }

        let safe_enums = compute_safe_enums(&all_enums);

        let mut combined_fns = Vec::new();
        let mut combined_blocks = Vec::new();
        let mut fn_origins = Vec::new();
        let mut combined_structs = Vec::new();
        let mut struct_origins = Vec::new();
        let mut combined_use_aliases = HashMap::new();
        let mut combined_bindings = Vec::new();
        let mut combined_leaking = HashSet::new();

        for (k, raw) in raws.iter_mut().enumerate() {
            raw.idx.safe_enums = safe_enums.clone();
            raw.idx.propagate_call_graph_sinks();
            if raw.idx.file_has_wlan_get_profile {
                continue;
            }
            for (alias, orig) in &raw.idx.use_aliases {
                combined_use_aliases
                    .entry(alias.clone())
                    .or_insert_with(|| orig.clone());
            }
            combined_leaking.extend(raw.impl_has_leaking_method.iter().cloned());

            let fn_offset = combined_fns.len();
            for (local_i, f) in raw.idx.fns.iter().enumerate() {
                let mut cf = f.clone();
                cf.id = fn_offset + local_i;
                // Keep untyped trait/inherent method names file-local so `.execute()` on a mock
                // in one module is not conflated with `.execute()` on an I/O action in another.
                cf.method_callees.clear();
                combined_fns.push(cf);
                combined_blocks.push(raw.blocks[local_i]);
                fn_origins.push((k, local_i));
            }
            for b in &raw.idx.bindings {
                let mut cb = b.clone();
                cb.fn_id = cb.fn_id.map(|id| fn_offset + id);
                combined_bindings.push(cb);
            }
            for (local_j, s) in raw.idx.structs.iter().enumerate() {
                combined_structs.push(s.clone());
                struct_origins.push((k, local_j));
            }
        }

        let mut combined = Self {
            line_starts: Vec::new(),
            test_spans: Vec::new(),
            use_aliases: combined_use_aliases,
            command_types: HashSet::new(),
            macro_taint: HashMap::new(),
            fns: combined_fns,
            structs: combined_structs,
            safe_enums,
            stmts: Vec::new(),
            macro_calls: Vec::new(),
            bindings: combined_bindings,
            call_arg_spans: Vec::new(),
            assign_targets: Vec::new(),
            ident_uses: HashMap::new(),
            file_has_wlan_get_profile: false,
            file_has_verified_wlan: false,
            file_has_verified_primary: false,
            file_has_verified_validator: false,
            verified_wlan_idents: HashSet::new(),
            verified_wlan_non_fn_idents: HashSet::new(),
            verified_wlan_spans: Vec::new(),
            unsafe_wlan_fn_ids: HashSet::new(),
            concat_strings: Vec::new(),
            include_str_paths: Vec::new(),
            is_path_test: false,
            src_len: 0,
        };

        combined.propagate_call_graph_sinks();
        combined.verify_wlan_components(&combined_blocks, &combined_leaking);

        for raw in &mut raws {
            if raw.idx.file_has_wlan_get_profile {
                continue;
            }
            raw.idx.file_has_verified_wlan = combined.file_has_verified_wlan;
            raw.idx.file_has_verified_primary = combined.file_has_verified_primary;
            raw.idx.file_has_verified_validator = combined.file_has_verified_validator;
            raw.idx.verified_wlan_idents = combined.verified_wlan_idents.clone();
        }

        for (global_j, &(k, local_j)) in struct_origins.iter().enumerate() {
            let is_ver = combined.structs[global_j].is_verified_tag_struct;
            let idx_k = &mut raws[k].idx;
            idx_k.structs[local_j].is_verified_tag_struct = is_ver;
            if is_ver {
                let s_name = idx_k.structs[local_j].name.clone();
                let s_span = idx_k.structs[local_j].span;
                idx_k.verified_wlan_non_fn_idents.insert(s_name);
                idx_k.verified_wlan_spans.push(s_span);
            }
        }

        for (global_i, &(k, local_i)) in fn_origins.iter().enumerate() {
            let cf = &combined.fns[global_i];
            let idx_k = &mut raws[k].idx;
            idx_k.fns[local_i].has_exec_sink = cf.has_exec_sink;
            idx_k.fns[local_i].has_io_sink = cf.has_io_sink;
            idx_k.fns[local_i].is_verified_wlan = cf.is_verified_wlan;
            idx_k.fns[local_i].has_unsafe_wlan_extraction = cf.has_unsafe_wlan_extraction;
            if cf.has_unsafe_wlan_extraction || (cf.wlan_kind.is_some() && !cf.is_verified_wlan) {
                idx_k.unsafe_wlan_fn_ids.insert(local_i);
            }
            if cf.is_verified_wlan {
                let f_span = idx_k.fns[local_i].span;
                idx_k.verified_wlan_spans.push(f_span);
                let p_names = idx_k.fns[local_i].param_names.clone();
                for p in p_names {
                    idx_k.verified_wlan_non_fn_idents.insert(p);
                }
                for b in &idx_k.bindings {
                    if b.fn_id == Some(local_i) {
                        idx_k.verified_wlan_non_fn_idents.insert(b.ident.clone());
                    }
                }
            }
        }

        let mut out = HashMap::with_capacity(files.len());
        for ((p, _, _), raw) in files.iter().zip(raws) {
            out.insert(p.clone(), raw.idx);
        }
        Some(out)
    }

    pub fn abs_byte_from_line_offset(&self, line_idx: usize, col_byte: usize) -> usize {
        let base = self
            .line_starts
            .get(line_idx)
            .copied()
            .unwrap_or(self.src_len);
        (base + col_byte).min(self.src_len)
    }

    pub fn in_test_context(&self, byte_pos: usize) -> bool {
        self.is_path_test
            || self
                .test_spans
                .iter()
                .any(|&(s, e)| byte_pos >= s && byte_pos < e)
    }

    pub fn enclosing_fn(&self, byte_pos: usize) -> Option<&FnInfo> {
        self.fns
            .iter()
            .filter(|f| byte_pos >= f.span.0 && byte_pos < f.span.1)
            .min_by_key(|f| f.span.1 - f.span.0)
    }

    pub fn in_verified_wlan_item(&self, byte_pos: usize) -> bool {
        self.verified_wlan_spans
            .iter()
            .any(|&(s, e)| byte_pos >= s && byte_pos < e)
    }
    pub(crate) fn propagate_call_graph_sinks(&mut self) {
        let mut free_map: HashMap<String, Vec<usize>> = HashMap::new();
        let mut method_map: HashMap<String, Vec<usize>> = HashMap::new();
        for f in &self.fns {
            if f.is_method {
                method_map.entry(f.name.clone()).or_default().push(f.id);
            } else {
                free_map.entry(f.name.clone()).or_default().push(f.id);
            }
        }

        let mut changed = true;
        while changed {
            changed = false;
            let snapshot: Vec<(bool, bool)> = self
                .fns
                .iter()
                .map(|f| (f.has_exec_sink, f.has_io_sink))
                .collect();

            for f in &mut self.fns {
                for callee in &f.callees {
                    let resolved = self.use_aliases.get(callee).unwrap_or(callee);
                    if let Some(ids) = free_map.get(resolved).or_else(|| free_map.get(callee)) {
                        for &cid in ids {
                            if cid == f.id {
                                continue;
                            }
                            let (c_exec, c_io) = snapshot[cid];
                            if c_exec && !f.has_exec_sink {
                                f.has_exec_sink = true;
                                changed = true;
                            }
                            if c_io && !f.has_io_sink {
                                f.has_io_sink = true;
                                changed = true;
                            }
                        }
                    }
                }
                for m_callee in &f.method_callees {
                    if let Some(ids) = method_map.get(m_callee) {
                        for &cid in ids {
                            if cid == f.id {
                                continue;
                            }
                            let (c_exec, c_io) = snapshot[cid];
                            if c_exec && !f.has_exec_sink {
                                f.has_exec_sink = true;
                                changed = true;
                            }
                            if c_io && !f.has_io_sink {
                                f.has_io_sink = true;
                                changed = true;
                            }
                        }
                    }
                }
            }
        }
    }

    pub(crate) fn verify_wlan_components(
        &mut self,
        blocks: &[&Block],
        impl_has_leaking_method: &HashSet<String>,
    ) {
        if self.file_has_wlan_get_profile {
            return;
        }

        let local_fn_names: HashSet<String> = self.fns.iter().map(|f| f.name.clone()).collect();
        let seed_cross_crate: HashSet<String> = [
            "sanitize_wlan_profile_xml",
            "sanitize_http_header",
            "sanitize_escaped_keymaterial_in_str",
            "sanitize_escaped_keymaterial_in_str_with_marker_and_origin",
            "sanitize_string_r4",
            "sanitize_string_r4_inner",
            "sanitize_string_r4_inner_with_origin",
            "sanitize_html_fragment_r4",
            "sanitize_html_fragment_r4_with_origin",
            "sanitize_html_tag_attributes_r4",
            "sanitize_json_value_r4",
            "sanitize_json_value_r4_inner",
            "sanitize_table_for_report",
            "sanitize_export_options",
            "assert_r4_clean_report_text",
            "assert_r4_clean_json",
            "assert_r4_clean_str",
            "assert_r4_clean_html",
            "assert_r4_clean_csv",
            "verify_html_document_or_fragment",
        ]
        .into_iter()
        .filter(|n| !local_fn_names.contains(*n))
        .map(str::to_string)
        .collect();

        let mut verified_sanitizers: HashSet<String> = seed_cross_crate
            .iter()
            .filter(|n| n.starts_with("sanitize_"))
            .cloned()
            .collect();
        let mut verified_validators: HashSet<String> = seed_cross_crate
            .iter()
            .filter(|n| {
                n.starts_with("assert_r4_clean_") || *n == "verify_html_document_or_fragment"
            })
            .cloned()
            .collect();
        let mut verified_tag_helpers: HashSet<String> = HashSet::new();

        let mut primary_verified = vec![false; self.fns.len()];
        let mut validator_verified = vec![false; self.fns.len()];
        let mut unsafe_extractions = vec![false; self.fns.len()];

        let mut all_tag_helpers = HashSet::new();
        for f in &self.fns {
            if f.wlan_kind == Some(WlanHelperKind::TagHelperFn) {
                all_tag_helpers.insert(f.name.clone());
            }
        }

        let mut fp_changed = true;
        let mut verified_tag_structs = HashSet::new();
        for s in &mut self.structs {
            let lower = s.name.to_ascii_lowercase();
            if (lower.contains("keymaterial") || s.name == "OpeningTagMatch")
                && !impl_has_leaking_method.contains(&s.name)
                && s.fields.iter().all(|ty| ty.is_safe_index(&self.safe_enums))
            {
                verified_tag_structs.insert(s.name.clone());
            }
        }

        let memo_struct_safe = !self.structs.iter().any(|s| {
            s.name == "JsonMarkerMemo" && s.fields.iter().any(|ft| match ft {
                SimpleType::PrimitiveSafe | SimpleType::ByteVec => false,
                SimpleType::Named(n) => n != "JsonContainerMemo",
                SimpleType::Option(inner) => {
                    !matches!(
                        inner.as_ref(),
                        SimpleType::PrimitiveSafe | SimpleType::ByteVec
                    ) && !matches!(inner.as_ref(), SimpleType::Named(n) if n == "JsonContainerMemo")
                }
                _ => true,
            })
        });

        let safe_memo_helpers: HashSet<String> = self
            .fns
            .iter()
            .enumerate()
            .filter(|(idx, fn_i)| {
                memo_struct_safe
                    && !fn_i.has_io_sink
                    && !fn_i.has_exec_sink
                    && !fn_i.has_thread_spawn
                    && !fn_i.has_global_state_sink
                    && !has_dangerous_wlan_fn_verb(&fn_i.name, true)
                    && (fn_i
                        .mut_param_types
                        .iter()
                        .any(|t| t == "&mutJsonMarkerMemo")
                        || fn_i.name.ends_with("_memo"))
                    && fn_i
                        .mut_param_types
                        .iter()
                        .all(|t| t == "&mutJsonMarkerMemo" || t == "Option<&mutJsonMarkerMemo>")
                    && fn_i.ret_type_str.as_deref() == Some("bool")
                    && block_is_safe_memo_helper(blocks[*idx], &fn_i.mut_param_names)
            })
            .map(|(_, fn_i)| fn_i.name.clone())
            .collect();

        let mask_json_span_safe = self
            .fns
            .iter()
            .enumerate()
            .find(|(_, fn_i)| fn_i.name == "mask_json_span_preserving_delims")
            .is_some_and(|(idx, fn_i)| {
                !fn_i.has_io_sink
                    && !fn_i.has_exec_sink
                    && !fn_i.has_thread_spawn
                    && !fn_i.has_global_state_sink
                    && fn_i.mut_param_types == ["&mut[u8]"]
                    && fn_i.ret_type_str.as_deref() == Some("bool")
                    && block_is_safe_mask_json_span(blocks[idx], &fn_i.mut_param_names)
            });

        while fp_changed {
            fp_changed = false;

            for (i, f) in self.fns.iter().enumerate() {
                if f.wlan_kind == Some(WlanHelperKind::TagHelperFn)
                    && !verified_tag_helpers.contains(&f.name)
                {
                    let th_mut_ok = !f.has_mut_param
                        || (f.ret_type_str.as_deref() == Some("bool")
                            && f.mut_param_types
                                .iter()
                                .all(|t| t == "&mut[u8]" || t == "&mutJsonMarkerMemo")
                            && block_mut_u8_only_safe_bitmask_or_fill(
                                blocks[i],
                                &f.name,
                                &f.mut_param_names,
                                &f.mut_param_types,
                                &verified_tag_helpers,
                                &safe_memo_helpers,
                            ))
                        || (f.name == "scan_unquoted_html_token_end_cached"
                            && f.ret_type_str.as_deref() == Some("usize")
                            && f.mut_param_types.iter().all(|t| {
                                t == "&mutOption<Vec<u8>>"
                                    || t == "&mut[Option<Option<usize>>;_]"
                                    || t == "&mut[Option<Option<usize>>;2]"
                                    || t == "&mut[bool;_]"
                                    || t == "&mut[bool;2]"
                            }))
                        || (f.name == "analyze_cross_cell_segment"
                            && f.ret_type_str.as_deref() == Some("(bool,bool)")
                            && f.mut_param_types == ["&mutVec<(usize,usize)>"])
                        || (f.name == "mask_clean_km_at"
                            && f.ret_type_str.is_none()
                            && f.mut_param_types == ["&mut[u8]", "&mutVec<(usize,usize)>"]
                            && block_mut_u8_only_safe_bitmask_or_fill(
                                blocks[i],
                                &f.name,
                                &f.mut_param_names,
                                &f.mut_param_types,
                                &verified_tag_helpers,
                                &safe_memo_helpers,
                            ));
                    let sets = VerifiedWlanSets {
                        sanitizers: &verified_sanitizers,
                        validators: &verified_validators,
                        tag_helpers: &verified_tag_helpers,
                        tag_structs: &verified_tag_structs,
                        all_fns: &self.fns,
                    };
                    let has_unsafe_flow = block_has_unsafe_wlan_slice_flow(blocks[i], f, &sets);
                    unsafe_extractions[i] = has_unsafe_flow;
                    if !f.has_exec_sink
                        && !f.has_io_sink
                        && !f.has_thread_spawn
                        && !f.has_global_state_sink
                        && th_mut_ok
                        && !has_dangerous_wlan_fn_verb(&f.name, true)
                        && !has_unsafe_flow
                        && is_safe_tag_helper_return(
                            f,
                            blocks[i],
                            &verified_tag_structs,
                            &self.safe_enums,
                            &verified_tag_helpers,
                        )
                    {
                        verified_tag_helpers.insert(f.name.clone());
                        fp_changed = true;
                    }
                }
            }

            let mut any_primary = false;
            let mut any_validator = false;
            for (i, f) in self.fns.iter().enumerate() {
                if f.has_thread_spawn || f.has_global_state_sink {
                    unsafe_extractions[i] = true;
                    continue;
                }
                let block = blocks[i];
                let sets = VerifiedWlanSets {
                    sanitizers: &verified_sanitizers,
                    validators: &verified_validators,
                    tag_helpers: &verified_tag_helpers,
                    tag_structs: &verified_tag_structs,
                    all_fns: &self.fns,
                };
                let has_unsafe_flow = block_has_unsafe_wlan_slice_flow(block, f, &sets);
                unsafe_extractions[i] = has_unsafe_flow;

                match f.wlan_kind {
                    Some(WlanHelperKind::PrimarySanitizer) => {
                        let calls_unverified_tag_helper = f.callees.iter().any(|c| {
                            all_tag_helpers.contains(c) && !verified_tag_helpers.contains(c)
                        });
                        let primary_ok = block_is_genuine_primary_sanitizer(block, f, &sets);
                        let wrap_ok = !primary_ok
                            && (any_primary || self.file_has_verified_primary)
                            && block_is_valid_sanitizer_wrapper(
                                block,
                                f,
                                &verified_sanitizers,
                                &verified_validators,
                            );
                        if !f.has_exec_sink
                            && !f.has_io_sink
                            && !has_dangerous_wlan_fn_verb(&f.name, false)
                            && wlan_mut_params_ok(f, true)
                            && !calls_unverified_tag_helper
                            && !has_unsafe_flow
                            && (primary_ok || wrap_ok)
                        {
                            if !primary_verified[i] {
                                primary_verified[i] = true;
                                fp_changed = true;
                            }
                            if verified_sanitizers.insert(f.name.clone()) {
                                fp_changed = true;
                            }
                            any_primary = true;
                        }
                    }
                    Some(WlanHelperKind::Validator)
                        if is_genuine_validator_fn(
                            f,
                            block,
                            has_unsafe_flow,
                            any_validator || self.file_has_verified_validator,
                            &sets,
                            mask_json_span_safe,
                        ) =>
                    {
                        if !validator_verified[i] {
                            validator_verified[i] = true;
                            fp_changed = true;
                        }
                        if verified_validators.insert(f.name.clone()) {
                            fp_changed = true;
                        }
                        any_validator = true;
                    }
                    _ => {}
                }
            }

            if any_primary {
                self.file_has_verified_primary = true;
            }
            if any_validator {
                self.file_has_verified_validator = true;
            }
            self.file_has_verified_wlan =
                self.file_has_verified_primary || self.file_has_verified_validator;
        }

        if !self.file_has_verified_wlan {
            verified_tag_helpers.clear();
            verified_tag_structs.clear();
        } else {
            for s in &mut self.structs {
                if verified_tag_structs.contains(&s.name) {
                    s.is_verified_tag_struct = true;
                    self.verified_wlan_idents.insert(s.name.clone());
                    self.verified_wlan_non_fn_idents.insert(s.name.clone());
                    self.verified_wlan_spans.push(s.span);
                }
            }
        }

        {
            let sets = VerifiedWlanSets {
                sanitizers: &verified_sanitizers,
                validators: &verified_validators,
                tag_helpers: &verified_tag_helpers,
                tag_structs: &verified_tag_structs,
                all_fns: &self.fns,
            };
            for (i, f) in self.fns.iter().enumerate() {
                unsafe_extractions[i] = f.has_thread_spawn
                    || f.has_global_state_sink
                    || block_has_unsafe_wlan_slice_flow(blocks[i], f, &sets);
            }
        }

        let mut wrapper_verified = primary_verified.clone();
        let mut w_changed = true;
        while w_changed {
            w_changed = false;
            let known_sanitizers: HashSet<String> = self
                .fns
                .iter()
                .enumerate()
                .filter(|(i, _)| wrapper_verified[*i])
                .map(|(_, f)| f.name.clone())
                .chain(
                    seed_cross_crate
                        .iter()
                        .filter(|n| n.starts_with("sanitize_"))
                        .cloned(),
                )
                .collect();

            {
                let cur_sets = VerifiedWlanSets {
                    sanitizers: &known_sanitizers,
                    validators: &verified_validators,
                    tag_helpers: &verified_tag_helpers,
                    tag_structs: &verified_tag_structs,
                    all_fns: &self.fns,
                };
                for (i, f) in self.fns.iter().enumerate() {
                    if !wrapper_verified[i]
                        && unsafe_extractions[i]
                        && !f.has_thread_spawn
                        && !f.has_global_state_sink
                        && (f.wlan_kind == Some(WlanHelperKind::PrimarySanitizer)
                            || f.name.starts_with("sanitize_")
                            || f.name.starts_with("redact_"))
                    {
                        unsafe_extractions[i] =
                            block_has_unsafe_wlan_slice_flow(blocks[i], f, &cur_sets);
                    }
                }
            }

            for (i, f) in self.fns.iter().enumerate() {
                if wrapper_verified[i] {
                    continue;
                }
                let lower = f.name.to_ascii_lowercase();
                let is_sanitizer_named = f.wlan_kind == Some(WlanHelperKind::PrimarySanitizer)
                    || (!lower.contains("unredact")
                        && (lower.starts_with("sanitize_") || lower.starts_with("redact_")));
                if !is_sanitizer_named {
                    continue;
                }
                if f.has_exec_sink
                    || f.has_io_sink
                    || f.has_thread_spawn
                    || f.has_global_state_sink
                    || has_dangerous_wlan_fn_verb(&f.name, false)
                    || !wlan_mut_params_ok(f, true)
                {
                    continue;
                }
                let calls_unverified_tag_helper = f
                    .callees
                    .iter()
                    .any(|c| all_tag_helpers.contains(c) && !verified_tag_helpers.contains(c));
                if calls_unverified_tag_helper {
                    continue;
                }
                let block = blocks[i];
                let has_unsafe_flow = unsafe_extractions[i];
                let mut_json_ok = self.file_has_verified_primary
                    && !has_unsafe_flow
                    && f.ret_type_str
                        .as_deref()
                        .is_none_or(|r| r == "()" || is_non_secret_error_result(r))
                    && !f.mut_param_types.is_empty()
                    && f.mut_param_types
                        .iter()
                        .all(|t| t == "&mutValue" || t == "&mutserde_json::Value")
                    && !f.has_slice_or_split
                    && f.callees.iter().any(|c| known_sanitizers.contains(c));
                let json_mask_helper_ok = f.name == "sanitize_json_substrings_and_mask"
                    && known_sanitizers.contains("sanitize_json_value_r4_inner")
                    && f.ret_type_str.as_deref() == Some("(String,String,Vec<String>)")
                    && block_has_live_deserializer_cursor_loop(block);
                if mut_json_ok
                    || (!has_unsafe_flow
                        && self.file_has_verified_primary
                        && (json_mask_helper_ok
                            || block_is_valid_sanitizer_wrapper(
                                block,
                                f,
                                &known_sanitizers,
                                &verified_validators,
                            )))
                {
                    wrapper_verified[i] = true;
                    verified_sanitizers.insert(f.name.clone());
                    w_changed = true;
                }
            }
        }

        let mut val_wrapper = validator_verified.clone();
        let mut vw_changed = true;
        while vw_changed {
            vw_changed = false;
            let mut newly_verified_vals: Vec<(usize, String)> = Vec::new();
            {
                let sets = VerifiedWlanSets {
                    sanitizers: &verified_sanitizers,
                    validators: &verified_validators,
                    tag_helpers: &verified_tag_helpers,
                    tag_structs: &verified_tag_structs,
                    all_fns: &self.fns,
                };
                for (i, f) in self.fns.iter().enumerate() {
                    if val_wrapper[i]
                        || f.wlan_kind != Some(WlanHelperKind::Validator)
                        || f.has_thread_spawn
                        || f.has_global_state_sink
                    {
                        continue;
                    }
                    if is_genuine_validator_fn(
                        f,
                        blocks[i],
                        unsafe_extractions[i],
                        self.file_has_verified_validator,
                        &sets,
                        mask_json_span_safe,
                    ) && f.callees.iter().any(|c| verified_validators.contains(c))
                    {
                        newly_verified_vals.push((i, f.name.clone()));
                    }
                }
            }
            for (i, name) in newly_verified_vals {
                val_wrapper[i] = true;
                verified_validators.insert(name);
                vw_changed = true;
            }
        }

        let mut mask_verified = vec![false; self.fns.len()];
        for (i, f) in self.fns.iter().enumerate() {
            if f.name.starts_with("mask_")
                && !f.has_exec_sink
                && !f.has_io_sink
                && !f.has_thread_spawn
                && !f.has_global_state_sink
                && !f.has_mut_param
                && !unsafe_extractions[i]
                && (f.ret_type_str.as_deref() == Some("Option<Vec<u8>>")
                    || (f.name == "mask_html_tags_for_json_scan_with_options"
                        && f.ret_type_str.as_deref() == Some("(Vec<u8>,bool)")
                        && self.file_has_verified_wlan)
                    || (f.name == "mask_html_tags_for_json_scan_detailed"
                        && f.ret_type_str.as_deref() == Some("MaskHtmlJsonResult")
                        && self.file_has_verified_wlan))
                && block_is_safe_mask_helper(blocks[i])
            {
                mask_verified[i] = true;
            }
        }

        let mut unverified_fn_names = HashSet::new();
        for i in 0..self.fns.len() {
            let is_ver = wrapper_verified[i]
                || val_wrapper[i]
                || mask_verified[i]
                || (verified_tag_helpers.contains(&self.fns[i].name) && !unsafe_extractions[i]);
            if !is_ver {
                unverified_fn_names.insert(self.fns[i].name.clone());
            }
        }

        for i in 0..self.fns.len() {
            let is_ver = (wrapper_verified[i]
                || val_wrapper[i]
                || mask_verified[i]
                || (verified_tag_helpers.contains(&self.fns[i].name) && !unsafe_extractions[i]))
                && !unverified_fn_names.contains(&self.fns[i].name);
            self.fns[i].is_verified_wlan = is_ver;
            self.fns[i].has_unsafe_wlan_extraction = unsafe_extractions[i];
            if unsafe_extractions[i] || (self.fns[i].wlan_kind.is_some() && !is_ver) {
                self.unsafe_wlan_fn_ids.insert(self.fns[i].id);
            }
            if is_ver {
                self.verified_wlan_idents.insert(self.fns[i].name.clone());
                self.verified_wlan_spans.push(self.fns[i].span);
                for p in &self.fns[i].param_names {
                    self.verified_wlan_non_fn_idents.insert(p.clone());
                }
                let fn_id = self.fns[i].id;
                for b in &self.bindings {
                    if b.fn_id == Some(fn_id) {
                        self.verified_wlan_non_fn_idents.insert(b.ident.clone());
                    }
                }
            }
        }
    }

    pub fn is_safe_string_literal(
        &self,
        content: &str,
        lit_start: usize,
        lit_end: usize,
        rule_id: &str,
        matched: &str,
    ) -> bool {
        let in_test = self.in_test_context(lit_start);
        let enc_fn = self.enclosing_fn(lit_start);

        if let Some(f) = enc_fn {
            if f.has_exec_sink || f.has_io_sink {
                return false;
            }
            if rule_id == "R4-API-CRED-05"
                && (f.has_unsafe_wlan_extraction || (in_test && f.has_slice_or_split))
            {
                return false;
            }
        }

        if rule_id == "R4-API-CRED-05"
            && matched.eq_ignore_ascii_case("keymaterial")
            && !self.file_has_wlan_get_profile
        {
            let exact_lit = content.get(lit_start..lit_end).unwrap_or("");
            let exact_lower = exact_lit.to_ascii_lowercase();
            let lit_unprefixed = exact_lower.strip_prefix('b').unwrap_or(&exact_lower);

            if let Some(f) = enc_fn
                && f.is_verified_wlan
                && (exact_lower.contains("[redacted]")
                    || lit_unprefixed == "\"keymaterial\""
                    || lit_unprefixed == "\":keymaterial\""
                    || lit_unprefixed == "\"<keymaterial\""
                    || lit_unprefixed == "\"<keymaterial>\""
                    || lit_unprefixed == "\"<keymaterial/>\""
                    || lit_unprefixed == "\"</keymaterial\""
                    || lit_unprefixed == "\"</keymaterial>\""
                    || (f.wlan_kind == Some(WlanHelperKind::Validator)
                        && self.is_lit_in_safe_assertion_or_rejection_stmt(
                            f.id, lit_start, lit_end, rule_id,
                        )))
            {
                return true;
            }

            if self.call_arg_spans.iter().any(|ca| {
                !ca.is_empty_str_only
                    && !ca.has_return_or_block
                    && lit_start >= ca.span.0
                    && lit_end <= ca.span.1
                    && (ca.callee_name == "sanitize_wlan_profile_xml"
                        || ca.callee_name.starts_with("redact_wlan"))
                    && (self.fns.iter().any(|f| {
                        f.name == ca.callee_name
                            && f.is_verified_wlan
                            && f.wlan_kind == Some(WlanHelperKind::PrimarySanitizer)
                    }) || (!self.fns.iter().any(|f| f.name == ca.callee_name)
                        && is_known_cross_crate_wlan_ident(&ca.callee_name)))
            }) {
                return true;
            }

            if in_test {
                if let Some(f) = enc_fn {
                    if !f.has_exec_sink
                        && !f.has_io_sink
                        && !f.has_slice_or_split
                        && !has_dangerous_wlan_test_fn_verb(&f.name)
                        && (exact_lower.contains("[redacted]")
                            || self.fn_is_genuine_keymaterial_test(f, lit_start, lit_end))
                    {
                        return true;
                    }
                } else if self.is_binding_used_safely_in_keymaterial_tests(lit_start, lit_end) {
                    return true;
                }
            }
        }

        if self.is_denylist_binding_safe(lit_start, lit_end, in_test) {
            return true;
        }

        if in_test && let Some(f) = enc_fn {
            if f.has_exec_sink || f.has_io_sink {
                return false;
            }
            if rule_id == "R4-API-CRED-05" && f.has_slice_or_split {
                return false;
            }
            if self.is_lit_in_safe_assertion_or_rejection_stmt(f.id, lit_start, lit_end, rule_id) {
                return true;
            }
            if self.is_lit_bound_only_to_safe_assertions(f.id, lit_start, lit_end, rule_id) {
                return true;
            }
        }

        false
    }

    pub fn fn_is_genuine_keymaterial_test(
        &self,
        f: &FnInfo,
        lit_start: usize,
        lit_end: usize,
    ) -> bool {
        let fn_has_check = f.callees.iter().any(|c| {
            c.starts_with("sanitize_")
                || c.starts_with("redact_")
                || c.starts_with("parse_wlan")
                || c.starts_with("set_connection_mode")
                || c.starts_with("assert_r4_clean")
                || c == "render_report"
                || c == "verify_markdown_table_cell"
                || c == "check_html_tag_attributes"
                || c == "assert_leaks_redacted"
                || c == "assert_clean_csv_preserved"
        }) || self.macro_calls.iter().any(|m| {
            m.span.0 >= f.span.0
                && m.span.1 <= f.span.1
                && (m.name == "assert" || m.name == "assert_eq" || m.name == "assert_ne")
        });
        if !fn_has_check {
            return false;
        }
        let in_call_or_macro = self
            .call_arg_spans
            .iter()
            .any(|ca| lit_start >= ca.span.0 && lit_end <= ca.span.1)
            || self
                .macro_calls
                .iter()
                .any(|m| lit_start >= m.span.0 && lit_end <= m.span.1);
        if in_call_or_macro {
            return true;
        }
        if let Some(b) = self.bindings.iter().find(|b| {
            b.fn_id == Some(f.id) && lit_start >= b.init_span.0 && lit_end <= b.init_span.1
        }) {
            if b.ident.starts_with('_') {
                return false;
            }
            return self.ident_uses.get(&b.ident).is_some_and(|uses| {
                uses.iter()
                    .any(|&(pos, fid)| fid == Some(f.id) && pos > b.decl_span.1)
            });
        }
        if let Some((_, rsp, base)) = self
            .assign_targets
            .iter()
            .find(|(fid, rsp, _)| *fid == f.id && lit_start >= rsp.0 && lit_end <= rsp.1)
        {
            if base.starts_with('_') {
                return false;
            }
            return self.ident_uses.get(base).is_some_and(|uses| {
                uses.iter()
                    .any(|&(pos, fid)| fid == Some(f.id) && pos > rsp.1)
            });
        }
        false
    }
}
