use super::*;

pub(crate) fn lc_to_byte_in_str(
    content: &str,
    line_starts: &[usize],
    lc: proc_macro2::LineColumn,
) -> usize {
    if lc.line == 0 || line_starts.is_empty() {
        return 0;
    }
    let line_idx = (lc.line - 1).min(line_starts.len() - 1);
    let ls = line_starts[line_idx];
    let le = if line_idx + 1 < line_starts.len() {
        line_starts[line_idx + 1]
    } else {
        content.len()
    };
    let line_str = &content[ls..le];
    match line_str.char_indices().nth(lc.column) {
        Some((off, _)) => ls + off,
        None => le,
    }
}

pub(crate) fn attrs_indicate_test(attrs: &[Attribute]) -> bool {
    for attr in attrs {
        if attr.path().is_ident("test") {
            return true;
        }
        if attr
            .path()
            .segments
            .last()
            .is_some_and(|s| s.ident == "test")
        {
            return true;
        }
        if attr.path().is_ident("cfg")
            && let Ok(list) = attr.meta.require_list()
            && cfg_tokens_have_positive_test(&list.tokens)
        {
            return true;
        }
    }
    false
}

pub(crate) fn split_cfg_predicates(tokens: &TokenStream) -> Vec<Vec<TokenTree>> {
    let mut preds: Vec<Vec<TokenTree>> = Vec::new();
    let mut cur: Vec<TokenTree> = Vec::new();
    for tt in tokens.clone() {
        if let TokenTree::Punct(p) = &tt
            && p.as_char() == ','
        {
            if !cur.is_empty() {
                preds.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(tt);
        }
    }
    if !cur.is_empty() {
        preds.push(cur);
    }
    preds
}

pub(crate) fn single_cfg_pred_is_test_only(tts: &[TokenTree]) -> bool {
    match tts {
        [TokenTree::Ident(id)] => id == "test",
        [TokenTree::Ident(id), TokenTree::Group(g)] => {
            if id == "not" {
                false
            } else if id == "all" {
                cfg_tokens_have_positive_test(&g.stream())
            } else if id == "any" {
                let preds = split_cfg_predicates(&g.stream());
                !preds.is_empty() && preds.iter().all(|p| single_cfg_pred_is_test_only(p))
            } else {
                false
            }
        }
        _ => false,
    }
}

pub(crate) fn cfg_tokens_have_positive_test(tokens: &TokenStream) -> bool {
    let preds = split_cfg_predicates(tokens);
    !preds.is_empty() && preds.iter().any(|p| single_cfg_pred_is_test_only(p))
}

pub(crate) struct RawFnEntry<'a> {
    pub(crate) name: String,
    pub(crate) is_method: bool,
    pub(crate) span: (usize, usize),
    pub(crate) header_end: usize,
    pub(crate) has_mut_param: bool,
    pub(crate) mut_param_types: Vec<String>,
    pub(crate) param_names: Vec<String>,
    pub(crate) mut_param_names: Vec<String>,
    pub(crate) ret_type_str: Option<String>,
    pub(crate) block: &'a Block,
}

pub(crate) struct FileCollector<'b, 'a> {
    pub(crate) content: &'a str,
    pub(crate) line_starts: &'b [usize],
    pub(crate) test_spans: Vec<(usize, usize)>,
    pub(crate) use_aliases: HashMap<String, String>,
    pub(crate) command_types: HashSet<String>,
    pub(crate) raw_type_aliases: Vec<(String, String)>,
    pub(crate) raw_macros: Vec<(String, TokenStream)>,
    pub(crate) enums: Vec<&'a ItemEnum>,
    pub(crate) raw_structs: Vec<StructInfo>,
    pub(crate) impl_has_leaking_method: HashSet<String>,
    pub(crate) raw_fns: Vec<RawFnEntry<'a>>,
    pub(crate) concat_strings: Vec<(usize, String)>,
    pub(crate) include_str_paths: Vec<(usize, String, bool)>,
}

pub(crate) fn eval_const_str_expr(e: &Expr) -> Option<String> {
    match e {
        Expr::Lit(el) => match &el.lit {
            syn::Lit::Str(ls) => Some(ls.value()),
            syn::Lit::Char(lc) => Some(lc.value().to_string()),
            syn::Lit::Int(li) => Some(li.base10_digits().to_string()),
            syn::Lit::Bool(lb) => Some(if lb.value { "true" } else { "false" }.to_string()),
            _ => None,
        },
        Expr::Paren(p) => eval_const_str_expr(&p.expr),
        Expr::Group(g) => eval_const_str_expr(&g.expr),
        Expr::Macro(em) => {
            if em
                .mac
                .path
                .segments
                .last()
                .is_some_and(|s| s.ident == "concat")
            {
                eval_concat_tokens(&em.mac.tokens)
            } else {
                None
            }
        }
        _ => None,
    }
}

pub(crate) fn eval_concat_tokens(tokens: &TokenStream) -> Option<String> {
    let parser = syn::punctuated::Punctuated::<syn::Expr, syn::Token![,]>::parse_terminated;
    let exprs = syn::parse::Parser::parse2(parser, tokens.clone()).ok()?;
    let mut joined = String::new();
    for e in exprs {
        if let Some(part) = eval_const_str_expr(&e) {
            joined.push_str(&part);
        }
    }
    (!joined.is_empty()).then_some(joined)
}

impl<'b, 'a> FileCollector<'b, 'a> {
    pub(crate) fn span_pair(&self, sp_start: Span, sp_end: Span) -> (usize, usize) {
        let s = lc_to_byte_in_str(self.content, self.line_starts, sp_start.start());
        let e = lc_to_byte_in_str(self.content, self.line_starts, sp_end.end());
        (s, e.max(s))
    }

    pub(crate) fn attr_start(&self, attrs: &[Attribute], fallback: Span) -> Span {
        attrs.first().map_or(fallback, |a| a.pound_token.span)
    }

    pub(crate) fn record_test_attrs(
        &mut self,
        attrs: &[Attribute],
        sp_start: Span,
        sp_end: Span,
        allow_span: bool,
    ) {
        if allow_span && attrs_indicate_test(attrs) {
            self.test_spans
                .push(self.span_pair(self.attr_start(attrs, sp_start), sp_end));
        }
    }

    pub(crate) fn record_fn(
        &mut self,
        name: String,
        is_method: bool,
        attrs: &[Attribute],
        sig: &syn::Signature,
        block: &'a Block,
    ) {
        let mut has_mut_param = false;
        let mut mut_param_types = Vec::new();
        let mut param_names = Vec::new();
        let mut mut_param_names = Vec::new();
        for arg in &sig.inputs {
            match arg {
                FnArg::Receiver(r) => {
                    param_names.push("self".to_string());
                    if r.mutability.is_some() {
                        has_mut_param = true;
                        mut_param_types.push("&mut self".to_string());
                        mut_param_names.push("self".to_string());
                    }
                }
                FnArg::Typed(pt) => {
                    let mut p_idents = Vec::new();
                    collect_pat_idents(&pt.pat, &mut p_idents);
                    param_names.extend(p_idents.iter().cloned());
                    if let Type::Reference(tr) = pt.ty.as_ref()
                        && tr.mutability.is_some()
                    {
                        has_mut_param = true;
                        mut_param_types.push(compact_type_str(&pt.ty));
                        mut_param_names.extend(p_idents);
                    }
                }
            }
        }
        let ret_type_str = match &sig.output {
            ReturnType::Default => None,
            ReturnType::Type(_, ty) => Some(compact_type_str(ty)),
        };
        let span = self.span_pair(
            self.attr_start(attrs, sig.fn_token.span),
            block.brace_token.span.close(),
        );
        let header_end = lc_to_byte_in_str(
            self.content,
            self.line_starts,
            block.brace_token.span.open().start(),
        );
        self.raw_fns.push(RawFnEntry {
            name,
            is_method,
            span,
            header_end,
            has_mut_param,
            mut_param_types,
            param_names,
            mut_param_names,
            ret_type_str,
            block,
        });
    }

    pub(crate) fn record_macro_name_tokens(
        &mut self,
        name: &str,
        span: Span,
        tokens: &TokenStream,
    ) {
        let pos = lc_to_byte_in_str(self.content, self.line_starts, span.start());
        if name == "concat" {
            if let Some(joined) = eval_concat_tokens(tokens) {
                self.concat_strings.push((pos, joined));
            }
            return;
        }
        if (name == "include_str" || name == "include_bytes")
            && let Ok(expr) = syn::parse2::<syn::Expr>(tokens.clone())
            && let Some(path_str) = eval_const_str_expr(&expr)
        {
            self.include_str_paths
                .push((pos, path_str, name == "include_bytes"));
        }
    }

    pub(crate) fn scan_token_stream_for_macros(&mut self, ts: &TokenStream) {
        let tts: Vec<TokenTree> = ts.clone().into_iter().collect();
        let mut i = 0usize;
        while i < tts.len() {
            match &tts[i] {
                TokenTree::Ident(id)
                    if matches!(tts.get(i + 1), Some(TokenTree::Punct(p)) if p.as_char() == '!')
                        && matches!(tts.get(i + 2), Some(TokenTree::Group(_))) =>
                {
                    if let Some(TokenTree::Group(g)) = tts.get(i + 2) {
                        let name = id.to_string();
                        self.record_macro_name_tokens(&name, id.span(), &g.stream());
                        if name != "concat" {
                            self.scan_token_stream_for_macros(&g.stream());
                        }
                        i += 3;
                        continue;
                    }
                }
                TokenTree::Group(g) => {
                    self.scan_token_stream_for_macros(&g.stream());
                }
                _ => {}
            }
            i += 1;
        }
    }

    pub(crate) fn record_concat_or_include(&mut self, mac: &syn::Macro) {
        let Some(last) = mac.path.segments.last() else {
            return;
        };
        let name = last.ident.to_string();
        self.record_macro_name_tokens(&name, last.ident.span(), &mac.tokens);
        if name != "concat" {
            self.scan_token_stream_for_macros(&mac.tokens);
        }
    }
}

impl<'b, 'a> Visit<'a> for FileCollector<'b, 'a> {
    fn visit_item(&mut self, item: &'a Item) {
        match item {
            Item::Mod(m) => {
                let end_sp = m.content.as_ref().map_or_else(
                    || m.semi.as_ref().map_or(m.ident.span(), |s| s.span),
                    |(brace, _)| brace.span.close(),
                );
                self.record_test_attrs(&m.attrs, m.mod_token.span, end_sp, m.content.is_some());
                visit::visit_item_mod(self, m);
            }
            Item::Fn(f) => {
                self.record_test_attrs(
                    &f.attrs,
                    f.sig.fn_token.span,
                    f.block.brace_token.span.close(),
                    true,
                );
                self.record_fn(f.sig.ident.to_string(), false, &f.attrs, &f.sig, &f.block);
                visit::visit_item_fn(self, f);
            }
            Item::Struct(s) => {
                let end_sp = match &s.fields {
                    Fields::Named(n) => n.brace_token.span.close(),
                    Fields::Unnamed(u) => s
                        .semi_token
                        .as_ref()
                        .map_or(u.paren_token.span.close(), |sm| sm.span),
                    Fields::Unit => s.semi_token.as_ref().map_or(s.ident.span(), |sm| sm.span),
                };
                self.record_test_attrs(&s.attrs, s.struct_token.span, end_sp, true);
                let fields = match &s.fields {
                    Fields::Named(n) => n
                        .named
                        .iter()
                        .map(|f| SimpleType::from_syn(&f.ty))
                        .collect(),
                    Fields::Unnamed(u) => u
                        .unnamed
                        .iter()
                        .map(|f| SimpleType::from_syn(&f.ty))
                        .collect(),
                    Fields::Unit => Vec::new(),
                };
                self.raw_structs.push(StructInfo {
                    name: s.ident.to_string(),
                    span: self.span_pair(self.attr_start(&s.attrs, s.struct_token.span), end_sp),
                    fields,
                    is_verified_tag_struct: false,
                });
            }
            Item::Enum(e) => {
                self.record_test_attrs(
                    &e.attrs,
                    e.enum_token.span,
                    e.brace_token.span.close(),
                    true,
                );
                self.enums.push(e);
            }
            Item::Impl(imp) => {
                self.record_test_attrs(
                    &imp.attrs,
                    imp.impl_token.span,
                    imp.brace_token.span.close(),
                    true,
                );
                let self_ty_name = last_path_ident(&imp.self_ty);
                for ii in &imp.items {
                    if let syn::ImplItem::Fn(mf) = ii {
                        if let Some(ref st_name) = self_ty_name
                            && matches!(&mf.sig.output, ReturnType::Type(_, ty) if {
                                let ct = compact_type_str(ty);
                                ct.contains("String") || ct.contains("&str") || ct.contains("Vec<u8>") || ct.contains("&[")
                            })
                        {
                            self.impl_has_leaking_method.insert(st_name.clone());
                        }
                        self.record_test_attrs(
                            &mf.attrs,
                            mf.sig.fn_token.span,
                            mf.block.brace_token.span.close(),
                            true,
                        );
                        self.record_fn(
                            mf.sig.ident.to_string(),
                            true,
                            &mf.attrs,
                            &mf.sig,
                            &mf.block,
                        );
                        visit::visit_impl_item_fn(self, mf);
                    }
                }
            }
            Item::Trait(tr) => {
                self.record_test_attrs(
                    &tr.attrs,
                    tr.trait_token.span,
                    tr.brace_token.span.close(),
                    true,
                );
                for ti in &tr.items {
                    if let syn::TraitItem::Fn(tf) = ti
                        && let Some(ref blk) = tf.default
                    {
                        self.record_fn(tf.sig.ident.to_string(), true, &tf.attrs, &tf.sig, blk);
                        visit::visit_trait_item_fn(self, tf);
                    }
                }
            }
            Item::Use(u) => {
                self.record_test_attrs(&u.attrs, u.use_token.span, u.semi_token.span, true);
                collect_use_tree(
                    &u.tree,
                    &mut Vec::new(),
                    &mut self.use_aliases,
                    &mut self.command_types,
                );
            }
            Item::Type(t) => {
                self.record_test_attrs(&t.attrs, t.type_token.span, t.semi_token.span, true);
                if let Some(last) = last_path_ident(&t.ty) {
                    self.raw_type_aliases.push((t.ident.to_string(), last));
                }
            }
            Item::Macro(m) => {
                let end_sp = m.semi_token.as_ref().map_or_else(
                    || match &m.mac.delimiter {
                        syn::MacroDelimiter::Paren(p) => p.span.close(),
                        syn::MacroDelimiter::Brace(b) => b.span.close(),
                        syn::MacroDelimiter::Bracket(b) => b.span.close(),
                    },
                    |s| s.span,
                );
                let start_sp = m
                    .mac
                    .path
                    .segments
                    .first()
                    .map_or(end_sp, |s| s.ident.span());
                self.record_test_attrs(&m.attrs, start_sp, end_sp, true);
                if m.mac.path.is_ident("macro_rules")
                    && let Some(id) = &m.ident
                {
                    self.raw_macros.push((id.to_string(), m.mac.tokens.clone()));
                } else {
                    self.record_concat_or_include(&m.mac);
                }
            }
            Item::Const(c) => {
                self.record_test_attrs(&c.attrs, c.const_token.span, c.semi_token.span, true);
                visit::visit_item_const(self, c);
            }
            Item::Static(st) => {
                self.record_test_attrs(&st.attrs, st.static_token.span, st.semi_token.span, true);
                visit::visit_item_static(self, st);
            }
            _ => visit::visit_item(self, item),
        }
    }

    fn visit_macro(&mut self, mac: &'a syn::Macro) {
        self.record_concat_or_include(mac);
        visit::visit_macro(self, mac);
    }

    fn visit_item_mod(&mut self, i: &'a ItemMod) {
        let end_sp = i.content.as_ref().map_or_else(
            || i.semi.as_ref().map_or(i.ident.span(), |s| s.span),
            |(brace, _)| brace.span.close(),
        );
        self.record_test_attrs(&i.attrs, i.mod_token.span, end_sp, i.content.is_some());
        visit::visit_item_mod(self, i);
    }

    fn visit_item_fn(&mut self, i: &'a ItemFn) {
        self.record_test_attrs(
            &i.attrs,
            i.sig.fn_token.span,
            i.block.brace_token.span.close(),
            true,
        );
        self.record_fn(i.sig.ident.to_string(), false, &i.attrs, &i.sig, &i.block);
        visit::visit_item_fn(self, i);
    }

    fn visit_impl_item_fn(&mut self, i: &'a ImplItemFn) {
        self.record_test_attrs(
            &i.attrs,
            i.sig.fn_token.span,
            i.block.brace_token.span.close(),
            true,
        );
        self.record_fn(i.sig.ident.to_string(), true, &i.attrs, &i.sig, &i.block);
        visit::visit_impl_item_fn(self, i);
    }

    fn visit_trait_item_fn(&mut self, i: &'a TraitItemFn) {
        if let Some(ref blk) = i.default {
            self.record_fn(i.sig.ident.to_string(), true, &i.attrs, &i.sig, blk);
        }
        visit::visit_trait_item_fn(self, i);
    }

    fn visit_item_use(&mut self, i: &'a ItemUse) {
        collect_use_tree(
            &i.tree,
            &mut Vec::new(),
            &mut self.use_aliases,
            &mut self.command_types,
        );
    }

    fn visit_item_type(&mut self, i: &'a ItemType) {
        if let Some(last) = last_path_ident(&i.ty) {
            self.raw_type_aliases.push((i.ident.to_string(), last));
        }
    }

    fn visit_item_struct(&mut self, i: &'a ItemStruct) {
        let end_sp = match &i.fields {
            Fields::Named(n) => n.brace_token.span.close(),
            Fields::Unnamed(u) => i
                .semi_token
                .as_ref()
                .map_or(u.paren_token.span.close(), |sm| sm.span),
            Fields::Unit => i.semi_token.as_ref().map_or(i.ident.span(), |sm| sm.span),
        };
        let fields = match &i.fields {
            Fields::Named(n) => n
                .named
                .iter()
                .map(|f| SimpleType::from_syn(&f.ty))
                .collect(),
            Fields::Unnamed(u) => u
                .unnamed
                .iter()
                .map(|f| SimpleType::from_syn(&f.ty))
                .collect(),
            Fields::Unit => Vec::new(),
        };
        self.raw_structs.push(StructInfo {
            name: i.ident.to_string(),
            span: self.span_pair(self.attr_start(&i.attrs, i.struct_token.span), end_sp),
            fields,
            is_verified_tag_struct: false,
        });
    }

    fn visit_item_macro(&mut self, i: &'a ItemMacro) {
        if i.mac.path.is_ident("macro_rules")
            && let Some(id) = &i.ident
        {
            self.raw_macros.push((id.to_string(), i.mac.tokens.clone()));
        }
    }
}
pub(crate) fn collect_use_tree(
    tree: &UseTree,
    prefix: &mut Vec<String>,
    use_aliases: &mut HashMap<String, String>,
    command_types: &mut HashSet<String>,
) {
    match tree {
        UseTree::Path(p) => {
            prefix.push(p.ident.to_string());
            collect_use_tree(&p.tree, prefix, use_aliases, command_types);
            prefix.pop();
        }
        UseTree::Name(n) => {
            let name = n.ident.to_string();
            if name == "Command" && prefix.iter().any(|s| s == "process") {
                command_types.insert(name);
            }
        }
        UseTree::Rename(r) => {
            let orig = r.ident.to_string();
            let ren = r.rename.to_string();
            use_aliases.insert(ren.clone(), orig.clone());
            if orig == "Command" {
                command_types.insert(ren);
            }
        }
        UseTree::Group(g) => {
            for item in &g.items {
                collect_use_tree(item, prefix, use_aliases, command_types);
            }
        }
        UseTree::Glob(_) => {}
    }
}

pub(crate) fn last_path_ident(ty: &Type) -> Option<String> {
    match ty {
        Type::Path(tp) => tp.path.segments.last().map(|s| s.ident.to_string()),
        Type::Reference(tr) => last_path_ident(&tr.elem),
        Type::Paren(tp) => last_path_ident(&tp.elem),
        Type::Group(tg) => last_path_ident(&tg.elem),
        _ => None,
    }
}

pub(crate) fn compact_type_str(ty: &Type) -> String {
    let ts = quote_type_compact(ty);
    ts.chars().filter(|c| !c.is_ascii_whitespace()).collect()
}

pub(crate) fn quote_type_compact(ty: &Type) -> String {
    match ty {
        Type::Path(tp) => {
            let mut out = String::new();
            for (idx, seg) in tp.path.segments.iter().enumerate() {
                if idx > 0 {
                    out.push_str("::");
                }
                out.push_str(&seg.ident.to_string());
                if let PathArguments::AngleBracketed(ab) = &seg.arguments {
                    out.push('<');
                    for (ai, arg) in ab.args.iter().enumerate() {
                        if ai > 0 {
                            out.push(',');
                        }
                        match arg {
                            GenericArgument::Lifetime(lt) => {
                                out.push('\'');
                                out.push_str(&lt.ident.to_string());
                            }
                            GenericArgument::Type(inner) => {
                                out.push_str(&quote_type_compact(inner))
                            }
                            _ => out.push('_'),
                        }
                    }
                    out.push('>');
                }
            }
            out
        }
        Type::Reference(tr) => {
            let mut out = String::from("&");
            if let Some(lt) = &tr.lifetime {
                out.push('\'');
                out.push_str(&lt.ident.to_string());
            }
            if tr.mutability.is_some() {
                out.push_str("mut");
            }
            out.push_str(&quote_type_compact(&tr.elem));
            out
        }
        Type::Tuple(tt) => {
            if tt.elems.is_empty() {
                return "()".to_string();
            }
            let inner: Vec<String> = tt.elems.iter().map(quote_type_compact).collect();
            format!("({})", inner.join(","))
        }
        Type::Slice(ts) => format!("[{}]", quote_type_compact(&ts.elem)),
        Type::Array(ta) => format!("[{};_]", quote_type_compact(&ta.elem)),
        Type::Ptr(tp) => {
            let mut_s = if matches!(tp.mutability, syn::PointerMutability::Mut(_)) {
                "*mut"
            } else {
                "*const"
            };
            format!("{mut_s}{}", quote_type_compact(&tp.elem))
        }
        _ => "Other".to_string(),
    }
}

#[derive(Debug, Clone)]
pub(crate) enum FlatTok {
    Ident(String),
    Punct(char),
    Group(Delimiter, Vec<FlatTok>),
}

pub(crate) fn flatten_tokens(ts: &TokenStream) -> Vec<FlatTok> {
    let mut out = Vec::new();
    for tt in ts.clone() {
        match tt {
            TokenTree::Ident(id) => out.push(FlatTok::Ident(id.to_string())),
            TokenTree::Punct(p) => out.push(FlatTok::Punct(p.as_char())),
            TokenTree::Group(g) => {
                out.push(FlatTok::Group(g.delimiter(), flatten_tokens(&g.stream())));
            }
            TokenTree::Literal(_) => {}
        }
    }
    out
}

pub(crate) fn scan_tokens_for_sinks(
    ts: &TokenStream,
    command_types: &HashSet<String>,
    use_aliases: &HashMap<String, String>,
) -> (SinkFlags, Vec<String>) {
    let flat = flatten_tokens(ts);
    let mut flags = SinkFlags::default();
    let mut invoked_macros = Vec::new();
    scan_flat_toks(
        &flat,
        command_types,
        use_aliases,
        &mut flags,
        &mut invoked_macros,
    );
    (flags, invoked_macros)
}

pub(crate) fn scan_flat_toks(
    toks: &[FlatTok],
    command_types: &HashSet<String>,
    use_aliases: &HashMap<String, String>,
    flags: &mut SinkFlags,
    invoked_macros: &mut Vec<String>,
) {
    for (i, tok) in toks.iter().enumerate() {
        match tok {
            FlatTok::Group(_, inner) => {
                scan_flat_toks(inner, command_types, use_aliases, flags, invoked_macros);
            }
            FlatTok::Ident(id) => {
                if matches!(toks.get(i + 1), Some(FlatTok::Punct('!'))) {
                    if matches!(id.as_str(), "println" | "eprintln" | "print" | "dbg") {
                        flags.io = true;
                    } else if id != "macro_rules" {
                        invoked_macros.push(id.clone());
                    }
                }
                if id.starts_with("CreateProcess")
                    || id.starts_with("ShellExecute")
                    || id.starts_with("WinExec")
                    || id.starts_with("NtCreateProcess")
                    || id.starts_with("NtCreateUserProcess")
                {
                    flags.exec = true;
                }
                let resolved = use_aliases.get(id).unwrap_or(id);
                if (command_types.contains(id) || command_types.contains(resolved))
                    && matches!(toks.get(i + 1), Some(FlatTok::Punct(':')))
                    && matches!(toks.get(i + 2), Some(FlatTok::Punct(':')))
                    && let Some(FlatTok::Ident(m)) = toks.get(i + 3)
                    && matches!(m.as_str(), "new" | "spawn" | "output" | "status")
                {
                    flags.exec = true;
                }
                if matches!(id.as_str(), "spawn" | "output" | "status")
                    && i >= 3
                    && matches!(toks.get(i - 1), Some(FlatTok::Punct(':')))
                    && matches!(toks.get(i - 2), Some(FlatTok::Punct(':')))
                    && let Some(FlatTok::Ident(prev_seg)) = toks.get(i - 3)
                    && prev_seg != "thread"
                    && prev_seg != "Builder"
                {
                    flags.exec = true;
                }
                if matches!(id.as_str(), "spawn" | "output" | "status")
                    && i >= 1
                    && matches!(toks.get(i - 1), Some(FlatTok::Punct('.')))
                    && matches!(
                        toks.get(i + 1),
                        Some(FlatTok::Group(Delimiter::Parenthesis, _))
                    )
                {
                    let is_thread_builder = i >= 4
                        && matches!(toks.get(i - 4), Some(FlatTok::Ident(b)) if b == "Builder");
                    if !is_thread_builder {
                        flags.exec = true;
                    }
                }
                if matches!(
                    id.as_str(),
                    "OpenOptions"
                        | "BufWriter"
                        | "TcpStream"
                        | "UdpSocket"
                        | "Mutex"
                        | "RwLock"
                        | "OnceLock"
                        | "OnceCell"
                        | "RefCell"
                        | "Cell"
                        | "static"
                ) {
                    flags.io = true;
                }
                let prev_resolved = use_aliases.get(id).unwrap_or(id);
                if prev_resolved == "fs"
                    && matches!(toks.get(i + 1), Some(FlatTok::Punct(':')))
                    && matches!(toks.get(i + 2), Some(FlatTok::Punct(':')))
                    && let Some(FlatTok::Ident(m)) = toks.get(i + 3)
                    && matches!(m.as_str(), "write" | "copy" | "rename")
                {
                    flags.io = true;
                }
                if prev_resolved == "File"
                    && matches!(toks.get(i + 1), Some(FlatTok::Punct(':')))
                    && matches!(toks.get(i + 2), Some(FlatTok::Punct(':')))
                    && let Some(FlatTok::Ident(m)) = toks.get(i + 3)
                    && matches!(m.as_str(), "create" | "create_new" | "options")
                {
                    flags.io = true;
                }
                if prev_resolved == "io"
                    && matches!(toks.get(i + 1), Some(FlatTok::Punct(':')))
                    && matches!(toks.get(i + 2), Some(FlatTok::Punct(':')))
                    && let Some(FlatTok::Ident(m)) = toks.get(i + 3)
                    && matches!(m.as_str(), "copy" | "stdout" | "stderr")
                {
                    flags.io = true;
                }
                if prev_resolved == "Write"
                    && matches!(toks.get(i + 1), Some(FlatTok::Punct(':')))
                    && matches!(toks.get(i + 2), Some(FlatTok::Punct(':')))
                    && let Some(FlatTok::Ident(m)) = toks.get(i + 3)
                    && matches!(
                        m.as_str(),
                        "write" | "write_all" | "write_fmt" | "write_vectored"
                    )
                {
                    flags.io = true;
                }
                if matches!(prev_resolved.as_str(), "stdout" | "stderr")
                    && matches!(
                        toks.get(i + 1),
                        Some(FlatTok::Group(Delimiter::Parenthesis, _))
                    )
                {
                    flags.io = true;
                }
                if matches!(
                    id.as_str(),
                    "write" | "write_all" | "write_fmt" | "write_vectored"
                ) && i >= 1
                    && matches!(toks.get(i - 1), Some(FlatTok::Punct('.')))
                {
                    flags.io = true;
                }
                if id == "from_utf8_unchecked" {
                    flags.io = true;
                }
            }
            FlatTok::Punct(_) => {}
        }
    }
}

pub(crate) struct TopBindingVisitor<'a> {
    pub(crate) ctx: &'a AstCtx<'a>,
    pub(crate) bindings: Vec<BindingInfo>,
    pub(crate) ident_uses: HashMap<String, Vec<(usize, Option<usize>)>>,
    pub(crate) call_arg_spans: Vec<CallArgSpan>,
    pub(crate) file_has_wlan_get_profile: bool,
}

impl<'a> Visit<'a> for TopBindingVisitor<'a> {
    fn visit_item_fn(&mut self, _i: &'a ItemFn) {}
    fn visit_impl_item_fn(&mut self, _i: &'a ImplItemFn) {}
    fn visit_trait_item_fn(&mut self, _i: &'a TraitItemFn) {}

    fn visit_item_const(&mut self, c: &'a syn::ItemConst) {
        let ident = c.ident.to_string();
        let decl_span = (
            lc_to_byte_in_str(
                self.ctx.content,
                self.ctx.line_starts,
                c.const_token.span.start(),
            ),
            lc_to_byte_in_str(
                self.ctx.content,
                self.ctx.line_starts,
                c.semi_token.span.end(),
            ),
        );
        let init_span = self.ctx.expr_bytes(&c.expr);
        self.bindings.push(BindingInfo {
            is_denylist_name: is_denylist_ident(&ident),
            ident,
            decl_span,
            init_span,
            fn_id: None,
            is_array_or_vec: expr_is_array_or_vec(&c.expr),
            is_const_or_static: true,
        });
        visit::visit_expr(self, &c.expr);
    }

    fn visit_item_static(&mut self, s: &'a syn::ItemStatic) {
        let ident = s.ident.to_string();
        let decl_span = (
            lc_to_byte_in_str(
                self.ctx.content,
                self.ctx.line_starts,
                s.static_token.span.start(),
            ),
            lc_to_byte_in_str(
                self.ctx.content,
                self.ctx.line_starts,
                s.semi_token.span.end(),
            ),
        );
        let init_span = self.ctx.expr_bytes(&s.expr);
        self.bindings.push(BindingInfo {
            is_denylist_name: is_denylist_ident(&ident),
            ident,
            decl_span,
            init_span,
            fn_id: None,
            is_array_or_vec: expr_is_array_or_vec(&s.expr),
            is_const_or_static: true,
        });
        visit::visit_expr(self, &s.expr);
    }

    fn visit_expr_path(&mut self, ep: &'a syn::ExprPath) {
        if let Some(last) = ep.path.segments.last() {
            let name = last.ident.to_string();
            if name == "WlanGetProfile" || name == "WLAN_PROFILE_GET_PLAINTEXT_KEY" {
                self.file_has_wlan_get_profile = true;
            }
            let pos = self.ctx.span_bytes(last.ident.span()).0;
            self.ident_uses.entry(name).or_default().push((pos, None));
        }
        visit::visit_expr_path(self, ep);
    }

    fn visit_expr_call(&mut self, call: &'a syn::ExprCall) {
        if let Expr::Path(ep) = call.func.as_ref()
            && let Some(last) = ep.path.segments.last()
        {
            let callee_name = last.ident.to_string();
            for arg in &call.args {
                let sp = self.ctx.expr_bytes(arg);
                self.call_arg_spans.push(CallArgSpan {
                    span: sp,
                    callee_name: callee_name.clone(),
                    is_empty_str_only: is_empty_str_expr(arg),
                    has_return_or_block: matches!(arg, Expr::Block(_) | Expr::Return(_))
                        || expr_contains_return(arg),
                });
            }
        }
        visit::visit_expr_call(self, call);
    }
}

pub(crate) struct FnBodyVisitor<'a> {
    pub(crate) ctx: &'a AstCtx<'a>,
    pub(crate) fn_id: usize,
    pub(crate) direct_exec_sink: bool,
    pub(crate) direct_io_sink: bool,
    pub(crate) has_thread_spawn: bool,
    pub(crate) has_global_state_sink: bool,
    pub(crate) has_slice_or_split: bool,
    pub(crate) has_wlan_get_profile: bool,
    pub(crate) callees: Vec<String>,
    pub(crate) method_callees: Vec<String>,
    pub(crate) stmts: Vec<StmtEntry>,
    pub(crate) macro_calls: Vec<MacroCallSpan>,
    pub(crate) bindings: Vec<BindingInfo>,
    pub(crate) call_arg_spans: Vec<CallArgSpan>,
    pub(crate) assign_targets: Vec<(usize, (usize, usize), String)>,
    pub(crate) ident_uses: HashMap<String, Vec<(usize, Option<usize>)>>,
}

impl<'a> FnBodyVisitor<'a> {
    pub(crate) fn check_macro(&mut self, mac: &'a syn::Macro, stmt_semi: Option<Span>) {
        let name = mac
            .path
            .segments
            .last()
            .map(|s| s.ident.to_string())
            .unwrap_or_default();
        if matches!(name.as_str(), "println" | "eprintln" | "print" | "dbg") {
            self.direct_io_sink = true;
        }
        if let Some(taint) = self.ctx.macro_taint.get(&name) {
            if taint.exec {
                self.direct_exec_sink = true;
            }
            if taint.io {
                self.direct_io_sink = true;
            }
        }
        let (tok_flags, invoked) =
            scan_tokens_for_sinks(&mac.tokens, self.ctx.command_types, self.ctx.use_aliases);
        if tok_flags.exec {
            self.direct_exec_sink = true;
        }
        if tok_flags.io {
            self.direct_io_sink = true;
        }
        for m_inv in invoked {
            if let Some(t) = self.ctx.macro_taint.get(&m_inv) {
                if t.exec {
                    self.direct_exec_sink = true;
                }
                if t.io {
                    self.direct_io_sink = true;
                }
            }
        }

        let start_sp = mac
            .path
            .segments
            .first()
            .map_or(mac.bang_token.span, |s| s.ident.span());
        let end_sp = stmt_semi.unwrap_or_else(|| match &mac.delimiter {
            syn::MacroDelimiter::Paren(p) => p.span.close(),
            syn::MacroDelimiter::Brace(b) => b.span.close(),
            syn::MacroDelimiter::Bracket(b) => b.span.close(),
        });
        let sp = (
            self.ctx.span_bytes(start_sp).0,
            self.ctx.span_bytes(end_sp).1,
        );
        let raw_text = self.ctx.content.get(sp.0..sp.1).unwrap_or("");
        let has_sink = tok_flags.exec
            || tok_flags.io
            || matches!(name.as_str(), "println" | "eprintln" | "print" | "dbg");
        let is_assert = matches!(
            name.as_str(),
            "assert"
                | "assert_eq"
                | "assert_ne"
                | "debug_assert"
                | "debug_assert_eq"
                | "debug_assert_ne"
        );
        let is_negative_assert =
            is_assert && !has_sink && is_genuine_negative_assert_tokens(&mac.tokens, raw_text);

        self.macro_calls.push(MacroCallSpan {
            span: sp,
            name,
            is_negative_assert,
            has_sink,
        });

        self.record_idents_in_tokens(&mac.tokens);
    }

    pub(crate) fn record_idents_in_tokens(&mut self, ts: &TokenStream) {
        for tt in ts.clone() {
            match tt {
                TokenTree::Ident(id) => {
                    let s = id.to_string();
                    if s == "WlanGetProfile" || s == "WLAN_PROFILE_GET_PLAINTEXT_KEY" {
                        self.has_wlan_get_profile = true;
                    }
                    if s == "set_var" || s == "mpsc" || s.starts_with("Atomic") {
                        self.has_global_state_sink = true;
                    }
                    let pos = self.ctx.span_bytes(id.span()).0;
                    self.ident_uses
                        .entry(s.clone())
                        .or_default()
                        .push((pos, Some(self.fn_id)));
                    self.callees.push(s);
                }
                TokenTree::Group(g) => self.record_idents_in_tokens(&g.stream()),
                _ => {}
            }
        }
    }
}

impl<'a> Visit<'a> for FnBodyVisitor<'a> {
    fn visit_item(&mut self, item: &'a Item) {
        match item {
            Item::Static(_) => {
                self.direct_io_sink = true;
            }
            Item::Const(c) => {
                let ident = c.ident.to_string();
                let decl_span = (
                    self.ctx.span_bytes(c.const_token.span).0,
                    self.ctx.span_bytes(c.semi_token.span).1,
                );
                let init_span = self.ctx.expr_bytes(&c.expr);
                self.bindings.push(BindingInfo {
                    is_denylist_name: is_denylist_ident(&ident),
                    ident,
                    decl_span,
                    init_span,
                    fn_id: Some(self.fn_id),
                    is_array_or_vec: expr_is_array_or_vec(&c.expr),
                    is_const_or_static: true,
                });
                visit::visit_expr(self, &c.expr);
            }
            _ => {}
        }
    }

    fn visit_stmt(&mut self, s: &'a Stmt) {
        let sp = self.ctx.stmt_bytes(s);
        let raw_text = self.ctx.content.get(sp.0..sp.1).unwrap_or("");
        let compact: String = raw_text
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        let is_rej = stmt_is_rejection_expr(s, &compact);
        let is_rt_rej = expr_or_stmt_is_genuine_rejection(s, false);
        self.stmts.push(StmtEntry {
            span: sp,
            fn_id: Some(self.fn_id),
            is_rejection_stmt: is_rej,
            is_runtime_rejection: is_rt_rej,
            text_compact: compact,
        });

        match s {
            Stmt::Local(loc) => {
                let mut idents = Vec::new();
                collect_pat_idents(&loc.pat, &mut idents);
                if let Some(init) = &loc.init {
                    let decl_span = sp;
                    let init_span = self.ctx.expr_bytes(&init.expr);
                    let is_arr = expr_is_array_or_vec(&init.expr);
                    for ident in idents {
                        self.bindings.push(BindingInfo {
                            is_denylist_name: is_denylist_ident(&ident),
                            ident,
                            decl_span,
                            init_span,
                            fn_id: Some(self.fn_id),
                            is_array_or_vec: is_arr,
                            is_const_or_static: false,
                        });
                    }
                }
                visit::visit_stmt(self, s);
            }
            Stmt::Macro(sm) => {
                self.check_macro(&sm.mac, sm.semi_token.as_ref().map(|t| t.span));
            }
            Stmt::Item(item) => {
                self.visit_item(item);
            }
            _ => visit::visit_stmt(self, s),
        }
    }

    fn visit_expr(&mut self, e: &'a Expr) {
        match e {
            Expr::Unsafe(eu) => {
                let sp = (
                    self.ctx.span_bytes(eu.unsafe_token.span).0,
                    self.ctx.span_bytes(eu.block.brace_token.span.close()).1,
                );
                let raw = self.ctx.content.get(sp.0..sp.1).unwrap_or("");
                if raw.contains("from_utf8_unchecked") {
                    self.direct_io_sink = true;
                }
                visit::visit_expr_unsafe(self, eu);
            }
            Expr::Macro(em) => {
                self.check_macro(&em.mac, None);
            }
            Expr::Index(ei) => {
                if expr_is_range_or_slice_index(&ei.index) {
                    self.has_slice_or_split = true;
                }
                visit::visit_expr_index(self, ei);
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
                        let resolved_last = self.ctx.use_aliases.get(last).unwrap_or(last);
                        self.callees.push(resolved_last.clone());

                        if last.starts_with("CreateProcess")
                            || last.starts_with("ShellExecute")
                            || last.starts_with("WinExec")
                            || last.starts_with("NtCreateProcess")
                            || last.starts_with("NtCreateUserProcess")
                        {
                            self.direct_exec_sink = true;
                        }
                        if last == "new" && segs.len() >= 2 {
                            let prev = &segs[segs.len() - 2];
                            let prev_res = self.ctx.use_aliases.get(prev).unwrap_or(prev);
                            if self.ctx.command_types.contains(prev)
                                || self.ctx.command_types.contains(prev_res)
                            {
                                self.direct_exec_sink = true;
                            }
                        }
                        if matches!(last.as_str(), "spawn" | "output" | "status") {
                            let is_thread = segs.len() >= 2
                                && matches!(segs[segs.len() - 2].as_str(), "thread" | "Builder");
                            if is_thread {
                                self.has_thread_spawn = true;
                            } else {
                                self.direct_exec_sink = true;
                            }
                        }
                        if last == "from_utf8_unchecked"
                            || matches!(resolved_last.as_str(), "stdout" | "stderr")
                        {
                            self.direct_io_sink = true;
                        }
                        if last == "set_var"
                            || last == "remove_var"
                            || matches!(last.as_str(), "channel" | "sync_channel")
                                && segs.iter().any(|s| s == "mpsc")
                            || segs.iter().any(|s| {
                                s == "mpsc"
                                    || s == "Sender"
                                    || s == "SyncSender"
                                    || s.starts_with("Atomic")
                            })
                        {
                            self.has_global_state_sink = true;
                        }
                        if last == "from_iter" && segs.iter().any(|s| s == "String") {
                            self.has_slice_or_split = true;
                        }
                        if segs.len() >= 2 {
                            let prev = &segs[segs.len() - 2];
                            let prev_res = self.ctx.use_aliases.get(prev).unwrap_or(prev);
                            if (prev_res == "fs"
                                && matches!(last.as_str(), "write" | "copy" | "rename"))
                                || (prev_res == "File"
                                    && matches!(last.as_str(), "create" | "create_new" | "options"))
                                || (prev_res == "io"
                                    && matches!(last.as_str(), "copy" | "stdout" | "stderr"))
                                || (prev_res == "Write"
                                    && matches!(
                                        last.as_str(),
                                        "write" | "write_all" | "write_fmt" | "write_vectored"
                                    ))
                                || matches!(
                                    prev_res.as_str(),
                                    "OpenOptions"
                                        | "BufWriter"
                                        | "TcpStream"
                                        | "UdpSocket"
                                        | "Mutex"
                                        | "RwLock"
                                        | "OnceLock"
                                        | "OnceCell"
                                        | "RefCell"
                                        | "Cell"
                                )
                            {
                                self.direct_io_sink = true;
                            }
                        }
                        for arg in &call.args {
                            let sp = self.ctx.expr_bytes(arg);
                            self.call_arg_spans.push(CallArgSpan {
                                span: sp,
                                callee_name: resolved_last.clone(),
                                is_empty_str_only: is_empty_str_expr(arg),
                                has_return_or_block: matches!(
                                    arg,
                                    Expr::Block(_) | Expr::Return(_)
                                ) || expr_contains_return(arg),
                            });
                        }
                    }
                }
                visit::visit_expr_call(self, call);
            }
            Expr::MethodCall(mc) => {
                let m = mc.method.to_string();
                self.method_callees.push(m.clone());
                if matches!(m.as_str(), "spawn" | "output" | "status") {
                    let recv_sp = self.ctx.expr_bytes(&mc.receiver);
                    let recv_txt = self.ctx.content.get(recv_sp.0..recv_sp.1).unwrap_or("");
                    let is_thread_builder =
                        recv_txt.contains("thread::Builder") || recv_txt.contains("std::thread");
                    if is_thread_builder {
                        self.has_thread_spawn = true;
                    } else {
                        self.direct_exec_sink = true;
                    }
                }
                if matches!(
                    m.as_str(),
                    "write" | "write_all" | "write_fmt" | "write_vectored"
                ) {
                    self.direct_io_sink = true;
                }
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
                ) {
                    self.has_slice_or_split = true;
                }
                if matches!(
                    m.as_str(),
                    "store" | "swap" | "compare_exchange" | "compare_exchange_weak"
                ) {
                    self.has_global_state_sink = true;
                }
                if m == "get" && mc.args.first().is_some_and(expr_is_range_or_slice_index) {
                    self.has_slice_or_split = true;
                }
                if m == "collect" && receiver_has_chars_call(&mc.receiver) {
                    self.has_slice_or_split = true;
                }
                if matches!(m.as_str(), "contains" | "starts_with" | "ends_with") {
                    for arg in &mc.args {
                        let sp = self.ctx.expr_bytes(arg);
                        self.call_arg_spans.push(CallArgSpan {
                            span: sp,
                            callee_name: m.clone(),
                            is_empty_str_only: is_empty_str_expr(arg),
                            has_return_or_block: matches!(arg, Expr::Block(_) | Expr::Return(_))
                                || expr_contains_return(arg),
                        });
                    }
                }
                visit::visit_expr_method_call(self, mc);
            }
            Expr::Path(ep) => {
                let segs: Vec<String> = ep
                    .path
                    .segments
                    .iter()
                    .map(|s| s.ident.to_string())
                    .collect();
                for s in &segs {
                    if s == "WlanGetProfile" || s == "WLAN_PROFILE_GET_PLAINTEXT_KEY" {
                        self.has_wlan_get_profile = true;
                    }
                    if matches!(
                        s.as_str(),
                        "OpenOptions"
                            | "BufWriter"
                            | "TcpStream"
                            | "UdpSocket"
                            | "Mutex"
                            | "RwLock"
                            | "OnceLock"
                            | "OnceCell"
                            | "RefCell"
                            | "Cell"
                    ) {
                        self.direct_io_sink = true;
                    }
                    if s == "mpsc" || s == "Sender" || s == "SyncSender" || s.starts_with("Atomic")
                    {
                        self.has_global_state_sink = true;
                    }
                }
                if let Some(last) = ep.path.segments.last() {
                    let pos = self.ctx.span_bytes(last.ident.span()).0;
                    self.ident_uses
                        .entry(last.ident.to_string())
                        .or_default()
                        .push((pos, Some(self.fn_id)));
                }
                visit::visit_expr_path(self, ep);
            }
            Expr::Assign(ea) => {
                if let Some(base) = expr_base_ident(&ea.left) {
                    let rsp = self.ctx.expr_bytes(&ea.right);
                    self.assign_targets.push((self.fn_id, rsp, base));
                }
                visit::visit_expr_assign(self, ea);
            }
            Expr::ForLoop(fl) => {
                let mut idents = Vec::new();
                collect_pat_idents(&fl.pat, &mut idents);
                let init_span = self.ctx.expr_bytes(&fl.expr);
                let decl_span = (self.ctx.span_bytes(fl.for_token.span).0, init_span.1);
                let is_arr = expr_is_array_or_vec(&fl.expr);
                for ident in idents {
                    self.bindings.push(BindingInfo {
                        is_denylist_name: is_denylist_ident(&ident),
                        ident,
                        decl_span,
                        init_span,
                        fn_id: Some(self.fn_id),
                        is_array_or_vec: is_arr,
                        is_const_or_static: false,
                    });
                }
                visit::visit_expr_for_loop(self, fl);
            }
            _ => visit::visit_expr(self, e),
        }
    }
}
pub(crate) fn is_empty_str_expr(e: &Expr) -> bool {
    if let Expr::Lit(el) = e
        && let syn::Lit::Str(ls) = &el.lit
    {
        return ls.value().is_empty();
    }
    false
}

pub(crate) fn expr_is_range_or_slice_index(e: &Expr) -> bool {
    match e {
        Expr::Range(_) => true,
        Expr::Paren(p) => expr_is_range_or_slice_index(&p.expr),
        Expr::Group(g) => expr_is_range_or_slice_index(&g.expr),
        _ => false,
    }
}

pub(crate) fn receiver_has_chars_call(e: &Expr) -> bool {
    match e {
        Expr::MethodCall(mc) => mc.method == "chars" || receiver_has_chars_call(&mc.receiver),
        Expr::Paren(p) => receiver_has_chars_call(&p.expr),
        _ => false,
    }
}

pub(crate) fn expr_is_array_or_vec(e: &Expr) -> bool {
    match e {
        Expr::Array(_) => true,
        Expr::Reference(r) => expr_is_array_or_vec(&r.expr),
        Expr::Macro(m) => m.mac.path.segments.last().is_some_and(|s| s.ident == "vec"),
        Expr::Paren(p) => expr_is_array_or_vec(&p.expr),
        _ => false,
    }
}

pub(crate) fn is_denylist_ident(ident: &str) -> bool {
    let lower = ident.to_ascii_lowercase();
    lower.contains("r4_forbidden")
        || lower.contains("r4_prohibited")
        || lower.contains("r4_excluded")
        || lower.contains("r4_banned")
        || lower.contains("forbidden")
        || lower.contains("prohibited")
        || lower.contains("excluded_tools")
        || lower.contains("denylist")
        || lower.contains("blocklist")
        || lower.contains("banned")
}

pub(crate) fn collect_pat_idents(pat: &Pat, out: &mut Vec<String>) {
    match pat {
        Pat::Ident(pi) => out.push(pi.ident.to_string()),
        Pat::Tuple(pt) => {
            for p in &pt.elems {
                collect_pat_idents(p, out);
            }
        }
        Pat::TupleStruct(pts) => {
            for p in &pts.elems {
                collect_pat_idents(p, out);
            }
        }
        Pat::Reference(pr) => collect_pat_idents(&pr.pat, out),
        Pat::Type(pt) => collect_pat_idents(&pt.pat, out),
        Pat::Slice(ps) => {
            for p in &ps.elems {
                collect_pat_idents(p, out);
            }
        }
        _ => {}
    }
}

pub(crate) fn assert_non_lit_tokens_before_msg(
    tokens: &TokenStream,
    is_eq_or_ne: bool,
) -> Vec<TokenTree> {
    let max_commas = if is_eq_or_ne { 1usize } else { 0usize };
    let mut commas = 0usize;
    let mut out = Vec::new();
    for tt in tokens.clone() {
        if let TokenTree::Punct(p) = &tt
            && p.as_char() == ','
        {
            commas += 1;
            if commas > max_commas {
                break;
            }
        }
        out.push(tt);
    }
    out
}

pub(crate) fn token_trees_have_rejection_signal(tts: &[TokenTree]) -> bool {
    fn visit_tts(tts: &[TokenTree], saw_violations: &mut bool, saw_is_empty: &mut bool) -> bool {
        for (idx, tt) in tts.iter().enumerate() {
            match tt {
                TokenTree::Ident(id) => {
                    let s = id.to_string();
                    let lower = s.to_ascii_lowercase();
                    if matches!(
                        lower.as_str(),
                        "is_err" | "unwrap_err" | "expect_err" | "policydenied" | "policy_denied"
                    ) || lower.starts_with("assert_r4_clean")
                    {
                        return true;
                    }
                    if s == "Err"
                        && matches!(tts.get(idx + 1), Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Parenthesis)
                    {
                        return true;
                    }
                    if lower == "violations" {
                        *saw_violations = true;
                    }
                    if lower == "is_empty" {
                        *saw_is_empty = true;
                    }
                    if lower == "false"
                        && idx > 0
                        && matches!(tts.get(idx - 1), Some(TokenTree::Punct(p)) if p.as_char() == ',')
                    {
                        return true;
                    }
                }
                TokenTree::Group(g) => {
                    let inner: Vec<TokenTree> = g.stream().into_iter().collect();
                    if visit_tts(&inner, saw_violations, saw_is_empty) {
                        return true;
                    }
                }
                TokenTree::Punct(_) | TokenTree::Literal(_) => {}
            }
        }
        false
    }
    let mut clauses: Vec<&[TokenTree]> = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    while i + 1 < tts.len() {
        if let (TokenTree::Punct(p1), TokenTree::Punct(p2)) = (&tts[i], &tts[i + 1]) {
            if p1.as_char() == '|' && p2.as_char() == '|' {
                return false;
            }
            if p1.as_char() == '&' && p2.as_char() == '&' {
                clauses.push(&tts[start..i]);
                i += 2;
                start = i;
                continue;
            }
        }
        i += 1;
    }
    clauses.push(&tts[start..]);

    let clause_ok = |clause: &[TokenTree]| -> bool {
        let mut saw_violations = false;
        let mut saw_is_empty = false;
        if visit_tts(clause, &mut saw_violations, &mut saw_is_empty) {
            return true;
        }
        if saw_violations && saw_is_empty {
            return true;
        }
        matches!(clause.first(), Some(TokenTree::Punct(p)) if p.as_char() == '!')
            && !matches!(clause.get(1), Some(TokenTree::Ident(id)) if id == "false" || id == "true")
    };

    !clauses.is_empty() && clauses.iter().all(|c| !c.is_empty() && clause_ok(c))
}

pub(crate) fn is_genuine_negative_assert_tokens(tokens: &TokenStream, raw_text: &str) -> bool {
    let trimmed = raw_text.trim_start();
    let is_eq_or_ne = trimmed.starts_with("assert_eq!")
        || trimmed.starts_with("assert_ne!")
        || trimmed.starts_with("debug_assert_eq!")
        || trimmed.starts_with("debug_assert_ne!");
    let expr_tts = assert_non_lit_tokens_before_msg(tokens, is_eq_or_ne);
    token_trees_have_rejection_signal(&expr_tts)
}

pub(crate) fn expr_or_stmt_is_genuine_rejection(stmt: &Stmt, allow_assert_macros: bool) -> bool {
    struct RejVis {
        hit: bool,
        allow_assert_macros: bool,
    }
    impl<'a> Visit<'a> for RejVis {
        fn visit_item(&mut self, _: &'a Item) {}
        fn visit_lit(&mut self, _: &'a syn::Lit) {}
        fn visit_expr_method_call(&mut self, mc: &'a syn::ExprMethodCall) {
            let m = mc.method.to_string();
            if matches!(m.as_str(), "unwrap_err" | "expect_err") {
                self.hit = true;
            }
            visit::visit_expr_method_call(self, mc);
        }
        fn visit_expr_call(&mut self, call: &'a syn::ExprCall) {
            if let Expr::Path(ep) = call.func.as_ref()
                && let Some(last) = ep.path.segments.last()
            {
                let s = last.ident.to_string();
                if s == "Err" || s == "PolicyDenied" || s.starts_with("assert_r4_clean") {
                    self.hit = true;
                }
            }
            visit::visit_expr_call(self, call);
        }
        fn visit_expr_path(&mut self, ep: &'a syn::ExprPath) {
            if let Some(last) = ep.path.segments.last() {
                let s = last.ident.to_string();
                if s == "PolicyDenied" || s == "POLICY_DENIED" {
                    self.hit = true;
                }
            }
            visit::visit_expr_path(self, ep);
        }
        fn visit_expr_macro(&mut self, em: &'a syn::ExprMacro) {
            let name = em
                .mac
                .path
                .segments
                .last()
                .map(|i| i.ident.to_string())
                .unwrap_or_default();
            if name == "matches" {
                let inner: Vec<TokenTree> = em.mac.tokens.clone().into_iter().collect();
                if token_trees_have_rejection_signal(&inner) {
                    self.hit = true;
                }
            } else if self.allow_assert_macros
                && matches!(
                    name.as_str(),
                    "assert"
                        | "assert_eq"
                        | "assert_ne"
                        | "debug_assert"
                        | "debug_assert_eq"
                        | "debug_assert_ne"
                )
            {
                let is_eq = name.ends_with("_eq") || name.ends_with("_ne");
                let expr_tts = assert_non_lit_tokens_before_msg(&em.mac.tokens, is_eq);
                if token_trees_have_rejection_signal(&expr_tts) {
                    self.hit = true;
                }
            }
        }
    }
    let mut v = RejVis {
        hit: false,
        allow_assert_macros,
    };
    v.visit_stmt(stmt);
    v.hit
}

pub(crate) fn stmt_is_rejection_expr(stmt: &Stmt, _compact: &str) -> bool {
    if let Stmt::Macro(sm) = stmt {
        let name = sm
            .mac
            .path
            .segments
            .last()
            .map(|i| i.ident.to_string())
            .unwrap_or_default();
        if matches!(
            name.as_str(),
            "assert"
                | "assert_eq"
                | "assert_ne"
                | "debug_assert"
                | "debug_assert_eq"
                | "debug_assert_ne"
        ) {
            let is_eq = name.ends_with("_eq") || name.ends_with("_ne");
            let expr_tts = assert_non_lit_tokens_before_msg(&sm.mac.tokens, is_eq);
            return token_trees_have_rejection_signal(&expr_tts);
        }
        if name == "matches" {
            let inner: Vec<TokenTree> = sm.mac.tokens.clone().into_iter().collect();
            return token_trees_have_rejection_signal(&inner);
        }
    }
    expr_or_stmt_is_genuine_rejection(stmt, true)
}
