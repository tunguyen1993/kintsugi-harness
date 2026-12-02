//! Architectural `RuleIR/1` `import_boundary` evaluator (`rule_ir_arch_imp`).
//!
//! Separated from `rule_ir_arch` for Software Garden modularity; re-exported at `rule_ir_arch::eval_import_boundary`.

use std::collections::HashSet;

use crate::rule_ir::normalize_rule_lang;
use crate::rule_ir_arch::{
    build_next_non_nl, collect_rust_use_targets, path_matches_exclude_patterns,
    read_dotted_or_colon_chain, resolve_rel_mod, target_matches_forbidden, tok_str,
    CompiledImportBoundary,
};
use crate::rule_ir_arch_lex::{lex_arch_tokens, TokKind};

fn push_snip(lines: &[&str], line_no: usize, fallback: &str, hits: &mut Vec<(usize, String)>) {
    let snip: String = lines
        .get(line_no.saturating_sub(1))
        .copied()
        .unwrap_or(fallback)
        .trim()
        .chars()
        .take(120)
        .collect();
    hits.push((line_no, snip));
}

fn tick_budget(step_budget: &mut usize) -> Result<(), String> {
    if *step_budget == 0 {
        return Err("RuleIR import_boundary eval step budget exhausted".to_string());
    }
    *step_budget -= 1;
    Ok(())
}

pub fn eval_import_boundary(
    rule: &CompiledImportBoundary,
    code_text: &str,
    file_path: &str,
    lang: &str,
    step_budget: &mut usize,
) -> Result<Vec<(usize, String)>, String> {
    if file_path.is_empty() || !path_matches_exclude_patterns(file_path, &rule.from_paths) {
        return Ok(Vec::new());
    }
    let norm_lang = normalize_rule_lang(lang);
    let is_js_ts = matches!(norm_lang, "javascript" | "typescript");
    let is_go = norm_lang == "go";
    let is_py = norm_lang == "python";
    let is_rust = norm_lang == "rust";
    let is_ruby = norm_lang == "ruby";
    let toks = lex_arch_tokens(code_text, lang, step_budget)?;
    let next_non_nl = build_next_non_nl(&toks);
    let lines: Vec<&str> = code_text.lines().collect();
    let mut hits: Vec<(usize, String)> = Vec::new();
    let mut py_dyn_aliases: HashSet<String> = HashSet::from(["__import__".to_string()]);
    let mut i = 0usize;
    let mut at_stmt = true;

    while i < toks.len() {
        tick_budget(step_budget)?;
        let tok = &toks[i];
        if matches!(tok.kind, TokKind::Newline | TokKind::Semi | TokKind::LBrace | TokKind::RBrace | TokKind::RBracket | TokKind::Colon) {
            at_stmt = true;
            i += 1;
            continue;
        }
        if is_rust && matches!(tok.kind, TokKind::LBracket) {
            let p1 = next_non_nl[i + 1];
            let p2 = if p1 < toks.len() { next_non_nl[p1 + 1] } else { toks.len() };
            let p3 = if p2 < toks.len() { next_non_nl[p2 + 1] } else { toks.len() };
            if matches!(toks.get(p1).map(|t| &t.kind), Some(TokKind::Ident(k)) if k == "path")
                && matches!(toks.get(p2).map(|t| &t.kind), Some(TokKind::Eq))
            {
                if let Some(p_str) = toks.get(p3).and_then(|t| tok_str(&t.kind)) {
                    if target_matches_forbidden(p_str, file_path, &rule.forbidden_imports) {
                        push_snip(&lines, tok.line, p_str, &mut hits);
                    }
                }
            }
        }
        if at_stmt {
            if let TokKind::Ident(ref kw) = tok.kind {
                if kw == "pub" {
                    let mut j = i + 1;
                    if matches!(toks.get(j).map(|t| &t.kind), Some(TokKind::LParen)) {
                        j += 1;
                        while j < toks.len() && !matches!(toks[j].kind, TokKind::RParen | TokKind::Newline | TokKind::Semi) {
                            tick_budget(step_budget)?;
                            j += 1;
                        }
                        if matches!(toks.get(j).map(|t| &t.kind), Some(TokKind::RParen)) {
                            j += 1;
                        }
                    }
                    i = j;
                    at_stmt = true;
                    continue;
                }
                if kw == "extern" && matches!(toks.get(i + 1).map(|t| &t.kind), Some(TokKind::Ident(c)) if c == "crate") {
                    if let Some(TokKind::Ident(cr)) = toks.get(i + 2).map(|t| &t.kind) {
                        if target_matches_forbidden(cr, file_path, &rule.forbidden_imports) {
                            push_snip(&lines, tok.line, cr.as_str(), &mut hits);
                        }
                    }
                    i += 3;
                    at_stmt = false;
                    continue;
                }
                if is_py && kw == "from" {
                    let mut j = i + 1;
                    let mut dots = 0usize;
                    while matches!(toks.get(j).map(|t| &t.kind), Some(TokKind::Dot)) {
                        tick_budget(step_budget)?;
                        dots += 1;
                        j += 1;
                    }
                    let (mod_path, next_i) = if matches!(toks.get(j).map(|t| &t.kind), Some(TokKind::Ident(w)) if w == "import") {
                        (String::new(), j)
                    } else {
                        read_dotted_or_colon_chain(&toks, &next_non_nl, j, step_budget)?
                    };
                    let resolved_mod = if dots > 0 {
                        resolve_rel_mod(file_path, dots.saturating_sub(1), &mod_path, ".")
                    } else {
                        None
                    };
                    let mut matched_hit = false;
                    for mp in [Some(mod_path.as_str()), resolved_mod.as_deref()].into_iter().flatten() {
                        if !mp.is_empty() && target_matches_forbidden(mp, file_path, &rule.forbidden_imports) {
                            push_snip(&lines, tok.line, mp, &mut hits);
                            matched_hit = true;
                            break;
                        }
                    }
                    let mut end_i = next_i;
                    if matches!(toks.get(next_i).map(|t| &t.kind), Some(TokKind::Ident(w)) if w == "import") {
                        let mut k = next_i + 1;
                        let paren = matches!(toks.get(k).map(|t| &t.kind), Some(TokKind::LParen));
                        if paren {
                            k += 1;
                        }
                        while k < toks.len() {
                            tick_budget(step_budget)?;
                            if paren && matches!(toks[k].kind, TokKind::RParen) {
                                k += 1;
                                break;
                            }
                            if !paren && matches!(toks[k].kind, TokKind::Newline | TokKind::Semi) {
                                break;
                            }
                            if is_py && matches!(toks[k].kind, TokKind::Op) {
                                if mod_path == "importlib" {
                                    py_dyn_aliases.insert("import_module".to_string());
                                    py_dyn_aliases.insert("__import__".to_string());
                                } else if mod_path == "runpy" {
                                    py_dyn_aliases.insert("run_module".to_string());
                                }
                            }
                            if let TokKind::Ident(ref item) = toks[k].kind {
                                if item == "as" {
                                    k += 2;
                                    continue;
                                }
                                if is_py {
                                    let alias_nm = if matches!(toks.get(k + 1).map(|t| &t.kind), Some(TokKind::Ident(a)) if a == "as") {
                                        if let Some(TokKind::Ident(ref a_nm)) = toks.get(k + 2).map(|t| &t.kind) { a_nm.clone() } else { item.clone() }
                                    } else {
                                        item.clone()
                                    };
                                    if matches!((mod_path.as_str(), item.as_str()), ("importlib" | "builtins", "__import__") | ("importlib", "import_module") | ("importlib._bootstrap", "_gcd_import") | ("runpy", "run_module")) {
                                        py_dyn_aliases.insert(alias_nm);
                                    }
                                }
                                let base_p = resolved_mod.as_deref().unwrap_or(mod_path.as_str());
                                let cand = if base_p.is_empty() { item.clone() } else { format!("{base_p}.{item}") };
                                let raw_c = if mod_path.is_empty() { item.clone() } else { format!("{mod_path}.{item}") };
                                if !matched_hit
                                    && (target_matches_forbidden(&cand, file_path, &rule.forbidden_imports)
                                        || target_matches_forbidden(&raw_c, file_path, &rule.forbidden_imports))
                                {
                                    push_snip(&lines, tok.line, cand.as_str(), &mut hits);
                                    matched_hit = true;
                                }
                            }
                            k += 1;
                        }
                        end_i = k;
                    }
                    at_stmt = false;
                    i = end_i;
                    continue;
                }
                if (is_rust || norm_lang == "php") && kw == "use" {
                    let u_start = if matches!(toks.get(next_non_nl[i + 1]).map(|t| &t.kind), Some(TokKind::ColonColon)) {
                        next_non_nl[i + 1] + 1
                    } else {
                        next_non_nl[i + 1]
                    };
                    let (mod_path, next_i) = read_dotted_or_colon_chain(&toks, &next_non_nl, u_start, step_budget)?;
                    let mut use_targets: Vec<(usize, String)> = Vec::new();
                    let mut end_i = next_i;
                    let after_mod = next_non_nl[next_i];
                    if !mod_path.is_empty() {
                        if matches!(toks.get(after_mod).map(|t| &t.kind), Some(TokKind::ColonColon))
                            && matches!(toks.get(next_non_nl[after_mod + 1]).map(|t| &t.kind), Some(TokKind::LBrace))
                        {
                            end_i = collect_rust_use_targets(
                                &toks, &next_non_nl, next_non_nl[after_mod + 1] + 1, &mod_path, &mut use_targets, 0, step_budget,
                            )?;
                        } else {
                            use_targets.push((tok.line, mod_path));
                        }
                    } else if matches!(toks.get(u_start).map(|t| &t.kind), Some(TokKind::LBrace)) {
                        end_i = collect_rust_use_targets(&toks, &next_non_nl, u_start + 1, "", &mut use_targets, 0, step_budget)?;
                    }
                    for (t_line, target_path) in use_targets {
                        if check_rust_path(&target_path, file_path, &rule.forbidden_imports) {
                            push_snip(&lines, t_line, target_path.as_str(), &mut hits);
                            break;
                        }
                    }
                    i = end_i;
                    at_stmt = false;
                    continue;
                }
                if kw == "import" || kw == "export" {
                    let stmt_line = tok.line;
                    if kw == "export" {
                        let a = next_non_nl[i + 1];
                        let is_decl = matches!(
                            toks.get(a).map(|t| &t.kind),
                            Some(TokKind::Ident(w)) if matches!(w.as_str(), "function" | "async" | "const" | "let" | "var" | "class" | "default" | "interface" | "enum" | "abstract" | "declare")
                        );
                        if is_decl {
                            i += 1;
                            at_stmt = false;
                            continue;
                        }
                    }
                    let lp_i = next_non_nl[i + 1];
                    if kw == "import" && matches!(toks.get(lp_i).map(|t| &t.kind), Some(TokKind::LParen)) {
                        if is_go {
                            let (mut k, mut pd) = (lp_i + 1, 1usize);
                            while k < toks.len() && pd > 0 {
                                tick_budget(step_budget)?;
                                match &toks[k].kind {
                                    TokKind::LParen => pd += 1,
                                    TokKind::RParen => pd -= 1,
                                    kind => {
                                        if let Some(spec) = tok_str(kind) {
                                            if target_matches_forbidden(spec, file_path, &rule.forbidden_imports) {
                                                push_snip(&lines, toks[k].line, spec, &mut hits);
                                            }
                                        }
                                    }
                                }
                                k += 1;
                            }
                            i = k;
                            at_stmt = false;
                            continue;
                        }
                        let arg_i = next_non_nl[lp_i + 1];
                        if let Some(spec) = toks.get(arg_i).and_then(|t| tok_str(&t.kind)) {
                            if target_matches_forbidden(spec, file_path, &rule.forbidden_imports) {
                                push_snip(&lines, stmt_line, spec, &mut hits);
                            }
                            i = arg_i + 1;
                            at_stmt = false;
                            continue;
                        }
                    }
                    let mut end_j = i + 1;
                    let mut brace_depth = 0usize;
                    let mut is_js_spec_stmt = kw == "export";
                    let mut last_sig: Option<TokKind> = None;
                    while end_j < toks.len() {
                        tick_budget(step_budget)?;
                        match &toks[end_j].kind {
                            TokKind::Semi if brace_depth == 0 => break,
                            TokKind::Newline if brace_depth == 0 => {
                                let after_nl = next_non_nl[end_j];
                                let cont = is_js_ts
                                    && ((last_sig.is_none()
                                        && after_nl < toks.len()
                                        && !matches!(&toks[after_nl].kind, TokKind::Semi | TokKind::RBrace)
                                        && !matches!(&toks[after_nl].kind, TokKind::Ident(w) if matches!(w.as_str(), "function" | "const" | "let" | "var" | "class" | "import" | "export")))
                                        || matches!(last_sig, Some(TokKind::Comma | TokKind::Op))
                                        || matches!(last_sig, Some(TokKind::Ident(ref w)) if matches!(w.as_str(), "from" | "as" | "type"))
                                        || matches!(toks.get(after_nl).map(|t| &t.kind), Some(TokKind::Ident(w)) if matches!(w.as_str(), "from" | "as")));
                                if !cont {
                                    break;
                                }
                                end_j = after_nl;
                                continue;
                            }
                            TokKind::LBrace => {
                                brace_depth += 1;
                                is_js_spec_stmt = true;
                                last_sig = Some(toks[end_j].kind.clone());
                            }
                            TokKind::RBrace => {
                                brace_depth = brace_depth.saturating_sub(1);
                                last_sig = Some(toks[end_j].kind.clone());
                            }
                            TokKind::Str(_) | TokKind::TplStr(_) | TokKind::Eq => {
                                is_js_spec_stmt = true;
                                last_sig = Some(toks[end_j].kind.clone());
                            }
                            TokKind::Ident(w) if w == "from" => {
                                is_js_spec_stmt = true;
                                last_sig = Some(toks[end_j].kind.clone());
                            }
                            k => {
                                last_sig = Some(k.clone());
                            }
                        }
                        end_j += 1;
                    }
                    let mut j = i + 1;
                    let mut spec_brace_depth = 0usize;
                    while j < end_j {
                        tick_budget(step_budget)?;
                        match &toks[j].kind {
                            TokKind::LBrace => {
                                spec_brace_depth += 1;
                                j += 1;
                            }
                            TokKind::RBrace => {
                                spec_brace_depth = spec_brace_depth.saturating_sub(1);
                                j += 1;
                            }
                            TokKind::Ident(w) if w == "require" && matches!(toks.get(next_non_nl[j + 1]).map(|t| &t.kind), Some(TokKind::LParen)) => {
                                let arg_i = next_non_nl[next_non_nl[j + 1] + 1];
                                if let Some(spec) = toks.get(arg_i).and_then(|t| tok_str(&t.kind)) {
                                    if target_matches_forbidden(spec, file_path, &rule.forbidden_imports) {
                                        push_snip(&lines, stmt_line, spec, &mut hits);
                                    }
                                    j = arg_i + 1;
                                    continue;
                                }
                                j += 1;
                            }
                            TokKind::Ident(w) if spec_brace_depth == 0 && !is_js_spec_stmt && w != "as" && w != "from" && w != "type" => {
                                let (mod_path, nj) = read_dotted_or_colon_chain(&toks, &next_non_nl, j, step_budget)?;
                                if target_matches_forbidden(&mod_path, file_path, &rule.forbidden_imports) {
                                    push_snip(&lines, stmt_line, mod_path.as_str(), &mut hits);
                                }
                                j = nj;
                                if matches!(toks.get(j).map(|t| &t.kind), Some(TokKind::Ident(a)) if a == "as") {
                                    j += 2;
                                }
                            }
                            TokKind::Ident(w) if spec_brace_depth == 0 && w == "from" => {
                                let spec_i = next_non_nl[j + 1];
                                if let Some(spec) = toks.get(spec_i).and_then(|t| tok_str(&t.kind)) {
                                    if target_matches_forbidden(spec, file_path, &rule.forbidden_imports) {
                                        push_snip(&lines, stmt_line, spec, &mut hits);
                                    }
                                    j = spec_i + 1;
                                    continue;
                                }
                                j += 1;
                            }
                            TokKind::Str(spec) | TokKind::TplStr(spec) if kw == "import" && (is_go || j == next_non_nl[i + 1]) => {
                                if target_matches_forbidden(spec, file_path, &rule.forbidden_imports) {
                                    push_snip(&lines, stmt_line, spec.as_str(), &mut hits);
                                }
                                j += 1;
                            }
                            _ => j += 1,
                        }
                    }
                    i = end_j;
                    at_stmt = false;
                    continue;
                }
            }
        }
        if is_rust && matches!(tok.kind, TokKind::Ident(_) | TokKind::ColonColon) {
            let start_i = if matches!(tok.kind, TokKind::ColonColon) { next_non_nl[i + 1] } else { i };
            if matches!(toks.get(start_i).map(|t| &t.kind), Some(TokKind::Ident(_))) {
                let (qpath, next_q) = read_dotted_or_colon_chain(&toks, &next_non_nl, start_i, step_budget)?;
                if qpath.contains("::") && check_rust_path(&qpath, file_path, &rule.forbidden_imports) {
                    push_snip(&lines, tok.line, qpath.as_str(), &mut hits);
                }
                i = next_q.max(i + 1);
                at_stmt = false;
                continue;
            }
        }
        if is_py && matches!(tok.kind, TokKind::Ident(_)) {
            if let TokKind::Ident(ref lhs) = tok.kind {
                let eq_i = next_non_nl[i + 1];
                if matches!(toks.get(eq_i).map(|t| &t.kind), Some(TokKind::Eq)) {
                    let rhs_i = next_non_nl[eq_i + 1];
                    if matches!(toks.get(rhs_i).map(|t| &t.kind), Some(TokKind::Ident(_))) {
                        let (rhs, after_r) = read_dotted_or_colon_chain(&toks, &next_non_nl, rhs_i, step_budget)?;
                        if !matches!(toks.get(next_non_nl[after_r]).map(|t| &t.kind), Some(TokKind::LParen))
                            && (py_dyn_aliases.contains(&rhs)
                                || matches!(rhs.as_str(), "importlib.import_module" | "builtins.__import__" | "importlib._bootstrap._gcd_import" | "runpy.run_module"))
                        {
                            py_dyn_aliases.insert(lhs.clone());
                        }
                    }
                }
            }
            let (chain, next_c) = read_dotted_or_colon_chain(&toks, &next_non_nl, i, step_budget)?;
            let is_dyn = py_dyn_aliases.contains(&chain) || chain.ends_with(".__import__") || chain.ends_with(".import_module") || chain.ends_with(".run_module") || chain.ends_with("._gcd_import");
            if is_dyn {
                let lp = next_non_nl[next_c];
                if matches!(toks.get(lp).map(|t| &t.kind), Some(TokKind::LParen)) {
                    let arg_i = next_non_nl[lp + 1];
                    if let Some(spec) = toks.get(arg_i).and_then(|t| tok_str(&t.kind)) {
                        if target_matches_forbidden(spec, file_path, &rule.forbidden_imports) {
                            push_snip(&lines, tok.line, spec, &mut hits);
                        }
                    }
                }
            }
        }
        if is_ruby && matches!(tok.kind, TokKind::Ident(ref w) if matches!(w.as_str(), "require" | "require_relative" | "load")) {
            let mut arg_i = next_non_nl[i + 1];
            if matches!(toks.get(arg_i).map(|t| &t.kind), Some(TokKind::LParen)) {
                arg_i = next_non_nl[arg_i + 1];
            }
            if let Some(spec) = toks.get(arg_i).and_then(|t| tok_str(&t.kind)) {
                if target_matches_forbidden(spec, file_path, &rule.forbidden_imports) {
                    push_snip(&lines, tok.line, spec, &mut hits);
                }
            }
        }
        if norm_lang == "php"
            && matches!(tok.kind, TokKind::Ident(ref w) if matches!(w.as_str(), "require" | "require_once" | "include" | "include_once"))
        {
            let mut arg_i = next_non_nl[i + 1];
            if matches!(toks.get(arg_i).map(|t| &t.kind), Some(TokKind::LParen)) {
                arg_i = next_non_nl[arg_i + 1];
            }
            if let Some(spec) = toks.get(arg_i).and_then(|t| tok_str(&t.kind)) {
                if target_matches_forbidden(spec, file_path, &rule.forbidden_imports) {
                    push_snip(&lines, tok.line, spec, &mut hits);
                }
            }
            at_stmt = false;
            i += 1;
            continue;
        }
        if !is_ruby && matches!(tok.kind, TokKind::Ident(ref w) if w == "import" || w == "require")
            && matches!(toks.get(next_non_nl[i + 1]).map(|t| &t.kind), Some(TokKind::LParen))
        {
            let arg_i = next_non_nl[next_non_nl[i + 1] + 1];
            if let Some(spec) = toks.get(arg_i).and_then(|t| tok_str(&t.kind)) {
                if target_matches_forbidden(spec, file_path, &rule.forbidden_imports) {
                    push_snip(&lines, tok.line, spec, &mut hits);
                }
            }
        }
        at_stmt = false;
        i += 1;
    }
    Ok(hits)
}

fn check_rust_path(target_path: &str, file_path: &str, forbidden: &[String]) -> bool {
    let mut cands = vec![target_path.to_string()];
    let mut p: &str = target_path;
    let mut sup_cnt = 0usize;
    let mut saw_rel = false;
    while let Some(rest) = p.strip_prefix("super::") {
        sup_cnt += 1;
        saw_rel = true;
        p = rest;
    }
    while let Some(rest) = p.strip_prefix("self::") {
        saw_rel = true;
        p = rest;
    }
    if saw_rel && !p.is_empty() {
        cands.push(p.to_string());
        if let Some(res) = resolve_rel_mod(file_path, sup_cnt, p, "::") {
            cands.push(res);
        }
    }
    cands.iter().any(|c| target_matches_forbidden(c, file_path, forbidden))
}
