//! Architectural `RuleIR/1` predicates (`import_boundary`, `banned_api`) & lexical path confinement.
//!
//! Pure `std` implementation (MSRV `1.75.0`), O(N) budgeted scanning, cross-language alias resolution.

use std::collections::{BTreeMap, HashMap};

use crate::json_dom::JsonValue;
use crate::rule_ir::normalize_rule_lang;
use crate::rule_ir_arch_lex::{lex_arch_tokens, ArchTok, TokKind};

pub use crate::rule_ir_arch_imp::eval_import_boundary;

pub fn normalize_lexical_segments(raw: &str) -> Option<Vec<String>> {
    if raw.contains('\0') {
        return None;
    }
    let mut stack: Vec<String> = Vec::new();
    for seg in raw.replace('\\', "/").split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            stack.pop()?;
        } else {
            stack.push(seg.to_string());
        }
    }
    Some(stack)
}

pub fn path_matches_exclude_patterns(file_path: &str, patterns: &[String]) -> bool {
    if file_path.is_empty() || patterns.is_empty() {
        return false;
    }
    let Some(f_segs) = normalize_lexical_segments(file_path) else {
        return false;
    };
    if f_segs.is_empty() {
        return false;
    }
    let norm = f_segs.iter().map(|s| s.to_ascii_lowercase()).collect::<Vec<_>>().join("/");
    patterns.iter().any(|pat| {
        let Some(p_segs) = normalize_lexical_segments(pat) else {
            return false;
        };
        if p_segs.is_empty() {
            return false;
        }
        let p = p_segs.iter().map(|s| s.to_ascii_lowercase()).collect::<Vec<_>>().join("/");
        norm == p
            || norm.starts_with(&format!("{p}/"))
            || norm.ends_with(&format!("/{p}"))
            || norm.contains(&format!("/{p}/"))
    })
}

#[derive(Debug, Clone)]
pub struct CompiledImportBoundary {
    pub from_paths: Vec<String>,
    pub forbidden_imports: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct CompiledBannedApi {
    pub apis: Vec<String>,
    pub call_only: bool,
}

fn validate_str_list(
    match_obj: &BTreeMap<String, JsonValue>,
    key: &str,
    max_items: usize,
    reject_parent_dot: bool,
    reject_globs: bool,
) -> Result<Vec<String>, String> {
    let Some(arr) = match_obj.get(key).and_then(|v| v.as_array()) else {
        return Err(format!("RuleIR match.{key} must be a non-empty array of strings"));
    };
    if arr.is_empty() || arr.len() > max_items {
        return Err(format!("RuleIR match.{key} must have 1..={max_items} items"));
    }
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let Some(s) = item.as_str() else {
            return Err(format!("RuleIR match.{key} entries must be strings"));
        };
        let tr = s.trim();
        if tr.is_empty() || tr.len() > 256 || tr.chars().any(|c| c.is_control()) {
            return Err(format!("Invalid entry in RuleIR match.{key}"));
        }
        if reject_globs && tr.chars().any(|c| matches!(c, '*' | '?' | '[' | ']')) {
            return Err(format!("Glob characters (*?[]) not allowed in RuleIR match.{key}: {tr}"));
        }
        if reject_parent_dot && tr.split(['/', '\\']).any(|seg| seg == "..") {
            return Err(format!("Parent traversal not allowed in RuleIR match.{key}: {tr}"));
        }
        out.push(tr.to_string());
    }
    Ok(out)
}

pub fn compile_import_boundary(match_obj: &BTreeMap<String, JsonValue>) -> Result<CompiledImportBoundary, String> {
    for k in match_obj.keys() {
        if !matches!(k.as_str(), "from_paths" | "forbidden_imports") {
            return Err(format!("Unknown RuleIR match[import_boundary] field '{k}'"));
        }
    }
    let from_paths = validate_str_list(match_obj, "from_paths", 64, true, true)?;
    let forbidden_imports = validate_str_list(match_obj, "forbidden_imports", 128, true, true)?;
    for forb in &forbidden_imports {
        if forb.starts_with('.') || forb.contains("..") || forb.ends_with('/') || forb.ends_with(':') {
            return Err(format!("Invalid forbidden_import pattern in RuleIR: {forb}"));
        }
        if !forb.split("::").all(|p| !p.is_empty()) {
            return Err(format!("Invalid empty :: segment in forbidden_imports: {forb}"));
        }
    }
    Ok(CompiledImportBoundary { from_paths, forbidden_imports })
}

pub fn compile_banned_api(match_obj: &BTreeMap<String, JsonValue>) -> Result<CompiledBannedApi, String> {
    for k in match_obj.keys() {
        if !matches!(k.as_str(), "apis" | "match_mode") {
            return Err(format!("Unknown RuleIR match[banned_api] field '{k}'"));
        }
    }
    let apis = validate_str_list(match_obj, "apis", 128, false, false)?;
    for api in &apis {
        if !api.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | ':' | '$')) {
            return Err(format!("Invalid identifier/API name in RuleIR match.apis: {api}"));
        }
        if !api.split("::").all(|p| !p.is_empty() && p.split('.').all(|s| !s.is_empty()) && !p.contains(':')) {
            return Err(format!("Malformed API path in RuleIR match.apis: {api}"));
        }
    }
    let call_only = match match_obj.get("match_mode") {
        None => false,
        Some(v) => match v.as_str() {
            Some("call_or_ident") => false,
            Some("call_only") => true,
            _ => return Err("Unsupported or non-string RuleIR match.match_mode".to_string()),
        },
    };
    Ok(CompiledBannedApi { apis, call_only })
}

pub(crate) fn normalize_import_path_segments(raw: &str) -> Option<Vec<String>> {
    if raw.contains('\0') {
        return None;
    }
    let mut stack: Vec<String> = Vec::new();
    for seg in raw.replace('\\', "/").split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            let _ = stack.pop();
        } else {
            stack.push(seg.to_string());
        }
    }
    Some(stack)
}

fn strip_code_ext_segments(segs: &[String]) -> Vec<String> {
    let mut out = segs.to_vec();
    if let Some(last) = out.last_mut() {
        for ext in [".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".py"] {
            if let Some(stripped) = last.strip_suffix(ext) {
                if !stripped.is_empty() {
                    *last = stripped.to_string();
                }
                break;
            }
        }
    }
    out
}

pub(crate) fn resolve_relative_import(file_path: &str, import_spec: &str) -> Option<Vec<String>> {
    if file_path.is_empty() || import_spec.contains('\0') {
        return None;
    }
    let trimmed = import_spec.trim();
    if !(trimmed.starts_with("./") || trimmed.starts_with("../") || trimmed.starts_with(".\\") || trimmed.starts_with("..\\")) {
        return None;
    }
    let mut stack = normalize_lexical_segments(file_path)?;
    let _ = stack.pop();
    for seg in trimmed.replace('\\', "/").split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            let _ = stack.pop();
        } else {
            stack.push(seg.to_string());
        }
    }
    Some(stack)
}

fn path_segments_match_forbidden(c_segs: &[String], f_segs: &[String]) -> bool {
    if c_segs.is_empty() || f_segs.is_empty() {
        return false;
    }
    let stripped = strip_code_ext_segments(c_segs);
    for cand in [c_segs, stripped.as_slice()] {
        let norm = cand.iter().map(|s| s.to_ascii_lowercase()).collect::<Vec<_>>().join("/");
        let p = f_segs.iter().map(|s| s.to_ascii_lowercase()).collect::<Vec<_>>().join("/");
        if norm == p || norm.starts_with(&format!("{p}/")) || norm.ends_with(&format!("/{p}")) || norm.contains(&format!("/{p}/")) {
            return true;
        }
    }
    false
}

pub(crate) fn target_matches_forbidden(target: &str, file_path: &str, forbidden: &[String]) -> bool {
    let clean = target.trim();
    if clean.is_empty() {
        return false;
    }
    let no_node = clean.strip_prefix("node:").unwrap_or(clean);
    let no_crate_tmp = no_node.strip_prefix("::").unwrap_or(no_node);
    let no_crate = no_crate_tmp.strip_prefix("crate::").unwrap_or(no_crate_tmp);
    forbidden.iter().any(|f| {
        if no_node.contains('/') || no_node.contains('\\') {
            let Some(f_segs) = normalize_lexical_segments(f) else { return false; };
            let raw_hit = normalize_import_path_segments(no_node).is_some_and(|c| path_segments_match_forbidden(&c, &f_segs));
            let rel_hit = resolve_relative_import(file_path, no_node).is_some_and(|c| path_segments_match_forbidden(&c, &f_segs));
            return raw_hit || rel_hit;
        }
        let strip_ext = |s: &str| -> String {
            for ext in [".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".py"] {
                if let Some(st) = s.strip_suffix(ext) {
                    if !st.is_empty() {
                        return st.to_string();
                    }
                }
            }
            s.to_string()
        };
        let no_ext = strip_ext(no_node);
        let c_ext = strip_ext(clean);
        for cand in [clean, no_node, no_crate, no_ext.as_str(), c_ext.as_str()] {
            if cand == f || cand.starts_with(&format!("{f}.")) || cand.starts_with(&format!("{f}::")) {
                return true;
            }
        }
        false
    })
}

pub(crate) fn resolve_rel_mod(file_path: &str, up_levels: usize, suffix: &str, sep: &str) -> Option<String> {
    let mut stack = normalize_lexical_segments(file_path)?;
    let _ = stack.pop();
    for _ in 0..up_levels {
        stack.pop()?;
    }
    if stack.first().is_some_and(|s| s == "src") && (stack.len() > 1 || !suffix.is_empty()) {
        stack.remove(0);
    }
    if suffix.is_empty() {
        if stack.is_empty() { None } else { Some(stack.join(sep)) }
    } else if stack.is_empty() {
        Some(suffix.to_string())
    } else {
        Some(format!("{}{}{}", stack.join(sep), sep, suffix))
    }
}

pub(crate) fn tok_str(k: &TokKind) -> Option<&str> {
    match k {
        TokKind::Str(s) | TokKind::TplStr(s) => Some(s.as_str()),
        _ => None,
    }
}

pub(crate) fn skip_turbofish(toks: &[ArchTok], next_non_nl: &[usize], start: usize, step_budget: &mut usize) -> Result<Option<usize>, String> {
    let mut k = start;
    let mut depth = 0usize;
    while k < toks.len() {
        if *step_budget == 0 {
            return Err("RuleIR step budget exhausted in skip_turbofish".to_string());
        }
        *step_budget -= 1;
        k = next_non_nl[k];
        let Some(tk) = toks.get(k) else { return Ok(None) };
        match tk.kind {
            TokKind::LAngle => depth += 1,
            TokKind::RAngle => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Ok(Some(k + 1));
                }
            }
            TokKind::Semi | TokKind::LBrace | TokKind::RBrace => return Ok(None),
            _ => {}
        }
        k += 1;
    }
    Ok(None)
}

pub(crate) fn read_dotted_or_colon_chain(
    toks: &[ArchTok],
    next_non_nl: &[usize],
    mut i: usize,
    step_budget: &mut usize,
) -> Result<(String, usize), String> {
    let mut parts = Vec::new();
    while let Some(TokKind::Ident(id)) = toks.get(i).map(|t| &t.kind) {
        parts.push(id.clone());
        i += 1;
        loop {
            if *step_budget == 0 {
                return Err("RuleIR step budget exhausted in chain reader".to_string());
            }
            *step_budget -= 1;
            let sep_i = next_non_nl[i];
            let Some(sep) = toks.get(sep_i).map(|t| &t.kind) else {
                return Ok((parts.concat(), i));
            };
            let after_i = next_non_nl[sep_i + 1];
            if matches!(sep, TokKind::Dot | TokKind::OptChain) && matches!(toks.get(after_i).map(|t| &t.kind), Some(TokKind::Ident(_))) {
                parts.push(".".to_string());
                i = after_i;
                break;
            }
            let br_i = if matches!(sep, TokKind::Dot | TokKind::OptChain) && matches!(toks.get(after_i).map(|t| &t.kind), Some(TokKind::LBracket)) {
                Some(after_i)
            } else if matches!(sep, TokKind::LBracket) {
                Some(sep_i)
            } else {
                None
            };
            if let Some(bi) = br_i {
                let prop_i = next_non_nl[bi + 1];
                let close_i = if prop_i < toks.len() { next_non_nl[prop_i + 1] } else { toks.len() };
                if let Some(prop) = toks.get(prop_i).and_then(|t| tok_str(&t.kind)) {
                    if matches!(toks.get(close_i).map(|t| &t.kind), Some(TokKind::RBracket)) {
                        parts.push(format!(".{prop}"));
                        i = close_i + 1;
                        continue;
                    }
                }
            }
            if matches!(sep, TokKind::ColonColon) {
                if matches!(toks.get(after_i).map(|t| &t.kind), Some(TokKind::LAngle)) {
                    if let Some(after_tf) = skip_turbofish(toks, next_non_nl, after_i, step_budget)? {
                        i = after_tf;
                        continue;
                    }
                }
                if matches!(toks.get(after_i).map(|t| &t.kind), Some(TokKind::Ident(_))) {
                    parts.push("::".to_string());
                    i = after_i;
                    break;
                }
            }
            return Ok((parts.concat(), i));
        }
    }
    Ok((parts.concat(), i))
}

pub(crate) fn build_next_non_nl(toks: &[ArchTok]) -> Vec<usize> {
    let mut next_non_nl = vec![toks.len(); toks.len() + 1];
    let mut cur = toks.len();
    for idx in (0..toks.len()).rev() {
        if !matches!(toks[idx].kind, TokKind::Newline) {
            cur = idx;
        }
        next_non_nl[idx] = cur;
    }
    next_non_nl
}

pub(crate) fn collect_rust_use_targets(
    toks: &[ArchTok], next_non_nl: &[usize], i: usize, prefix: &str,
    out: &mut Vec<(usize, String)>, depth: usize, step_budget: &mut usize,
) -> Result<usize, String> {
    collect_rust_use_entries(toks, next_non_nl, i, prefix, out, None, None, depth, step_budget)
}

fn collect_rust_use_aliases(
    toks: &[ArchTok], next_non_nl: &[usize], i: usize, prefix: &str,
    aliases: &mut HashMap<String, String>, globs: &mut Vec<String>, depth: usize, step_budget: &mut usize,
) -> Result<usize, String> {
    let mut tmp = Vec::new();
    collect_rust_use_entries(toks, next_non_nl, i, prefix, &mut tmp, Some(aliases), Some(globs), depth, step_budget)
}

fn collect_rust_use_entries(
    toks: &[ArchTok],
    next_non_nl: &[usize],
    mut i: usize,
    prefix: &str,
    out: &mut Vec<(usize, String)>,
    mut aliases: Option<&mut HashMap<String, String>>,
    mut globs: Option<&mut Vec<String>>,
    depth: usize,
    step_budget: &mut usize,
) -> Result<usize, String> {
    if depth > 16 { return Ok(i); }
    while i < toks.len() {
        if *step_budget == 0 { return Err("RuleIR step budget exhausted in collect_rust_use_targets".to_string()); }
        *step_budget -= 1;
        i = next_non_nl[i];
        let Some(tok) = toks.get(i) else { break };
        match &tok.kind {
            TokKind::RBrace => return Ok(i + 1),
            TokKind::Semi => return Ok(i),
            TokKind::Comma | TokKind::ColonColon => i += 1,
            TokKind::Op => {
                if !prefix.is_empty() {
                    if let Some(ref mut gvec) = globs { gvec.push(prefix.to_string()); }
                }
                i += 1;
            }
            TokKind::LBrace => {
                i = collect_rust_use_entries(toks, next_non_nl, i + 1, prefix, out, aliases.as_deref_mut(), globs.as_deref_mut(), depth + 1, step_budget)?;
            }
            TokKind::Ident(_) => {
                let item_line = tok.line;
                let (seg, ni) = read_dotted_or_colon_chain(toks, next_non_nl, i, step_budget)?;
                let full = if seg == "self" {
                    prefix.to_string()
                } else if prefix.is_empty() {
                    seg
                } else {
                    format!("{prefix}::{seg}")
                };
                i = next_non_nl[ni];
                if matches!(toks.get(i).map(|t| &t.kind), Some(TokKind::ColonColon))
                    && matches!(toks.get(next_non_nl[i + 1]).map(|t| &t.kind), Some(TokKind::LBrace))
                {
                    i = collect_rust_use_entries(
                        toks, next_non_nl, next_non_nl[i + 1] + 1, &full, out, aliases.as_deref_mut(), globs.as_deref_mut(), depth + 1, step_budget,
                    )?;
                } else if matches!(toks.get(i).map(|t| &t.kind), Some(TokKind::ColonColon))
                    && matches!(toks.get(next_non_nl[i + 1]).map(|t| &t.kind), Some(TokKind::Op))
                {
                    if let Some(ref mut gvec) = globs { if !full.is_empty() { gvec.push(full); } }
                    i = next_non_nl[i + 1] + 1;
                } else {
                    let mut bound = full.rsplit("::").next().unwrap_or("").to_string();
                    if matches!(toks.get(i).map(|t| &t.kind), Some(TokKind::Ident(a)) if a == "as") {
                        i = next_non_nl[i + 1];
                        if let Some(TokKind::Ident(al)) = toks.get(i).map(|t| &t.kind) {
                            bound = al.clone();
                            i += 1;
                        }
                    }
                    if !full.is_empty() {
                        out.push((item_line, full.clone()));
                        if let Some(ref mut amap) = aliases {
                            if !bound.is_empty() && bound != "*" {
                                amap.insert(bound, full);
                            }
                        }
                    }
                }
            }
            _ => i += 1,
        }
    }
    Ok(i)
}

fn collect_api_aliases(toks: &[ArchTok], next_non_nl: &[usize], step_budget: &mut usize) -> Result<(HashMap<String, String>, Vec<String>), String> {
    let mut map = HashMap::new();
    let mut globs = Vec::new();
    let mut i = 0usize;
    while i < toks.len() {
        if *step_budget == 0 { return Err("RuleIR step budget exhausted in alias scan".to_string()); }
        *step_budget -= 1;
        if let TokKind::Ident(kw) = &toks[i].kind {
            if kw == "from" {
                if let Ok((mp, ni)) = read_dotted_or_colon_chain(toks, next_non_nl, next_non_nl[i + 1], step_budget) {
                    let imp_i = next_non_nl[ni];
                    if !mp.is_empty() && matches!(toks.get(imp_i).map(|t| &t.kind), Some(TokKind::Ident(w)) if w == "import") {
                        let mut k = next_non_nl[imp_i + 1];
                        let paren = matches!(toks.get(k).map(|t| &t.kind), Some(TokKind::LParen));
                        if paren { k += 1; }
                        while k < toks.len() {
                            if *step_budget == 0 { return Err("RuleIR step budget exhausted in alias scan".to_string()); }
                            *step_budget -= 1;
                            if paren && matches!(toks[k].kind, TokKind::RParen) { break; }
                            if !paren && matches!(toks[k].kind, TokKind::Newline | TokKind::Semi) { break; }
                            if let TokKind::Ident(item) = &toks[k].kind {
                                let target = format!("{mp}.{item}");
                                let next_k = next_non_nl[k + 1];
                                if matches!(toks.get(next_k).map(|t| &t.kind), Some(TokKind::Ident(a)) if a == "as") {
                                    if let Some(TokKind::Ident(al)) = toks.get(next_non_nl[next_k + 1]).map(|t| &t.kind) {
                                        map.insert(al.clone(), target);
                                        k = next_non_nl[next_k + 1] + 1;
                                        continue;
                                    }
                                }
                                map.insert(item.clone(), target);
                            }
                            k += 1;
                        }
                    }
                }
            } else if kw == "import" {
                let mut end_j = i + 1;
                let (mut bdepth, mut pdepth) = (0usize, 0usize);
                let mut from_spec: Option<(String, usize)> = None;
                while end_j < toks.len() {
                    if *step_budget == 0 { return Err("RuleIR step budget exhausted in alias scan".to_string()); }
                    *step_budget -= 1;
                    match &toks[end_j].kind {
                        TokKind::LBrace => bdepth += 1,
                        TokKind::RBrace => bdepth = bdepth.saturating_sub(1),
                        TokKind::LParen => pdepth += 1,
                        TokKind::RParen => pdepth = pdepth.saturating_sub(1),
                        TokKind::Semi => break,
                        TokKind::Newline if bdepth == 0 && pdepth == 0 => break,
                        TokKind::Ident(w) if bdepth == 0 && w == "from" => {
                            if let Some(sp) = toks.get(next_non_nl[end_j + 1]).and_then(|t| tok_str(&t.kind)) {
                                from_spec = Some((sp.to_string(), end_j));
                            }
                            break;
                        }
                        _ => {}
                    }
                    end_j += 1;
                }
                if let Some((spec, from_idx)) = from_spec {
                    let mut j = next_non_nl[i + 1];
                    let mut in_br = false;
                    while j < from_idx {
                        match &toks[j].kind {
                            TokKind::LBrace => { in_br = true; j += 1; }
                            TokKind::RBrace => { in_br = false; j += 1; }
                            TokKind::Op if !in_br => {
                                let nx = next_non_nl[j + 1];
                                if matches!(toks.get(nx).map(|t| &t.kind), Some(TokKind::Ident(a)) if a == "as") {
                                    if let Some(TokKind::Ident(al)) = toks.get(next_non_nl[nx + 1]).map(|t| &t.kind) {
                                        map.insert(al.clone(), spec.clone());
                                        j = next_non_nl[nx + 1] + 1;
                                        continue;
                                    }
                                }
                                j += 1;
                            }
                            TokKind::Ident(item) if item != "type" && item != "as" => {
                                let target = if in_br { format!("{spec}.{item}") } else { format!("{spec}.default") };
                                let nx = next_non_nl[j + 1];
                                if matches!(toks.get(nx).map(|t| &t.kind), Some(TokKind::Ident(a)) if a == "as") {
                                    if let Some(TokKind::Ident(al)) = toks.get(next_non_nl[nx + 1]).map(|t| &t.kind) {
                                        map.insert(al.clone(), target);
                                        j = next_non_nl[nx + 1] + 1;
                                        continue;
                                    }
                                }
                                map.insert(item.clone(), target);
                                j += 1;
                            }
                            _ => j += 1,
                        }
                    }
                } else {
                    let s1 = next_non_nl[i + 1];
                    if let Ok((mp, ni)) = read_dotted_or_colon_chain(toks, next_non_nl, s1, step_budget) {
                        let a_i = next_non_nl[ni];
                        if matches!(toks.get(a_i).map(|t| &t.kind), Some(TokKind::Ident(a)) if a == "as") {
                            if let Some(TokKind::Ident(al)) = toks.get(next_non_nl[a_i + 1]).map(|t| &t.kind) {
                                map.insert(al.clone(), mp);
                            }
                        }
                    }
                }
            } else if kw == "extern"
                && matches!(toks.get(next_non_nl[i + 1]).map(|t| &t.kind), Some(TokKind::Ident(c)) if c == "crate")
            {
                let cr_i = next_non_nl[next_non_nl[i + 1] + 1];
                if let Some(TokKind::Ident(cr)) = toks.get(cr_i).map(|t| &t.kind) {
                    let as_i = next_non_nl[cr_i + 1];
                    if matches!(toks.get(as_i).map(|t| &t.kind), Some(TokKind::Ident(a)) if a == "as") {
                        if let Some(TokKind::Ident(al)) = toks.get(next_non_nl[as_i + 1]).map(|t| &t.kind) {
                            map.insert(al.clone(), cr.clone());
                        }
                    }
                }
            } else if kw == "use" {
                let u_start = if matches!(toks.get(next_non_nl[i + 1]).map(|t| &t.kind), Some(TokKind::ColonColon)) {
                    next_non_nl[i + 1] + 1
                } else {
                    next_non_nl[i + 1]
                };
                if matches!(toks.get(u_start).map(|t| &t.kind), Some(TokKind::LBrace)) {
                    collect_rust_use_aliases(toks, next_non_nl, u_start + 1, "", &mut map, &mut globs, 0, step_budget)?;
                } else if let Ok((mp, ni)) = read_dotted_or_colon_chain(toks, next_non_nl, u_start, step_budget) {
                    if !mp.is_empty() {
                        let a_i = next_non_nl[ni];
                        if matches!(toks.get(a_i).map(|t| &t.kind), Some(TokKind::ColonColon))
                            && matches!(toks.get(next_non_nl[a_i + 1]).map(|t| &t.kind), Some(TokKind::LBrace))
                        {
                            collect_rust_use_aliases(toks, next_non_nl, next_non_nl[a_i + 1] + 1, &mp, &mut map, &mut globs, 0, step_budget)?;
                        } else if matches!(toks.get(a_i).map(|t| &t.kind), Some(TokKind::ColonColon))
                            && matches!(toks.get(next_non_nl[a_i + 1]).map(|t| &t.kind), Some(TokKind::Op))
                        {
                            globs.push(mp);
                        } else if let Some((_, tail)) = mp.rsplit_once("::") {
                            if matches!(toks.get(a_i).map(|t| &t.kind), Some(TokKind::Ident(a)) if a == "as") {
                                if let Some(TokKind::Ident(al)) = toks.get(next_non_nl[a_i + 1]).map(|t| &t.kind) {
                                    map.insert(al.clone(), mp);
                                }
                            } else {
                                map.insert(tail.to_string(), mp);
                            }
                        }
                    }
                }
            }
        }
        i += 1;
    }
    Ok((map, globs))
}

fn is_def_or_method(
    toks: &[ArchTok],
    next_non_nl: &[usize],
    last_sig: &Option<TokKind>,
    call_i: usize,
    is_js_ts: bool,
    step_budget: &mut usize,
) -> Result<bool, String> {
    if matches!(last_sig, Some(TokKind::Ident(w)) if matches!(w.as_str(), "def" | "fn" | "function" | "class" | "interface" | "struct" | "enum" | "trait")) {
        return Ok(true);
    }
    if !is_js_ts || !matches!(toks.get(call_i).map(|t| &t.kind), Some(TokKind::LParen)) {
        return Ok(false);
    }
    let header_ok = matches!(last_sig, None | Some(TokKind::LBrace | TokKind::RBrace | TokKind::Semi))
        || matches!(last_sig, Some(TokKind::Ident(w)) if matches!(w.as_str(), "async" | "static" | "public" | "private" | "protected" | "override" | "get" | "set"));
    if !header_ok {
        return Ok(false);
    }
    let (mut p, mut pd) = (call_i + 1, 1usize);
    while p < toks.len() && pd > 0 {
        if *step_budget == 0 { return Err("RuleIR step budget exhausted in method guard".to_string()); }
        *step_budget -= 1;
        match toks[p].kind { TokKind::LParen => pd += 1, TokKind::RParen => pd -= 1, _ => {} }
        p += 1;
    }
    Ok(matches!(toks.get(next_non_nl[p]).map(|t| &t.kind), Some(TokKind::LBrace))
        && toks[next_non_nl[p]].line == toks[p.saturating_sub(1)].line)
}

fn is_call_after(
    toks: &[ArchTok],
    next_non_nl: &[usize],
    expr_start: usize,
    call_i: usize,
    is_js_ts: bool,
    is_rust: bool,
    step_budget: &mut usize,
) -> Result<bool, String> {
    let has_invoke = |idx: usize| -> bool {
        matches!(toks.get(idx).map(|t| &t.kind), Some(TokKind::LParen))
            || (matches!(toks.get(idx).map(|t| &t.kind), Some(TokKind::OptChain))
                && matches!(toks.get(next_non_nl[idx + 1]).map(|t| &t.kind), Some(TokKind::LParen)))
            || (is_js_ts && matches!(toks.get(idx).map(|t| &t.kind), Some(TokKind::TplStr(_))))
    };
    if has_invoke(call_i) { return Ok(true); }
    if is_rust && matches!(toks.get(call_i).map(|t| &t.kind), Some(TokKind::RAngle)) {
        let gt_after = next_non_nl[call_i + 1];
        if matches!(toks.get(gt_after).map(|t| &t.kind), Some(TokKind::ColonColon)) {
            let fn_i = next_non_nl[gt_after + 1];
            if matches!(toks.get(fn_i).map(|t| &t.kind), Some(TokKind::Ident(_)))
                && has_invoke(next_non_nl[fn_i + 1])
            {
                return Ok(true);
            }
        }
    }
    if is_js_ts && matches!(toks.get(call_i).map(|t| &t.kind), Some(TokKind::LAngle)) {
        if skip_turbofish(toks, next_non_nl, call_i, step_budget)?
            .is_some_and(|aft| matches!(toks.get(next_non_nl[aft]).map(|t| &t.kind), Some(TokKind::LParen)))
        {
            return Ok(true);
        }
    }
    if !matches!(toks.get(call_i).map(|t| &t.kind), Some(TokKind::RParen)) { return Ok(false); }
    let (mut k, mut rp) = (call_i, 0usize);
    while matches!(toks.get(k).map(|t| &t.kind), Some(TokKind::RParen)) {
        if *step_budget == 0 { return Err("RuleIR step budget exhausted in is_call_after".to_string()); }
        *step_budget -= 1;
        rp += 1;
        k = next_non_nl[k + 1];
    }
    if !has_invoke(k) { return Ok(false); }
    let (mut bal, mut p, mut open_idx) = (0isize, expr_start, None);
    while p > 0 {
        if *step_budget == 0 { return Err("RuleIR step budget exhausted in is_call_after".to_string()); }
        *step_budget -= 1;
        p -= 1;
        match toks[p].kind {
            TokKind::RParen => bal += 1,
            TokKind::LParen if bal == 0 => { rp -= 1; if rp == 0 { open_idx = Some(p); break; } }
            TokKind::LParen => bal -= 1,
            TokKind::Semi | TokKind::LBrace | TokKind::RBrace => break,
            _ => {}
        }
    }
    let Some(oi) = open_idx else { return Ok(false); };
    let mut q = oi;
    while q > 0 && matches!(toks[q - 1].kind, TokKind::Newline) { q -= 1; }
    if q == 0 { return Ok(true); }
    Ok(match &toks[q - 1].kind {
        TokKind::RParen | TokKind::RBracket | TokKind::Str(_) | TokKind::TplStr(_) | TokKind::Num => false,
        TokKind::Ident(w) => matches!(w.as_str(), "return" | "throw" | "yield" | "await" | "typeof" | "void" | "delete" | "in" | "of" | "case" | "else" | "export" | "default" | "not" | "and" | "or"),
        _ => true,
    })
}

pub fn eval_banned_api(
    rule: &CompiledBannedApi,
    code_text: &str,
    lang: &str,
    step_budget: &mut usize,
) -> Result<Vec<(usize, String)>, String> {
    let norm_l = normalize_rule_lang(lang);
    let is_js_ts = matches!(norm_l, "javascript" | "typescript");
    let is_rust = norm_l == "rust";
    let toks = lex_arch_tokens(code_text, lang, step_budget)?;
    let next_non_nl = build_next_non_nl(&toks);
    let (aliases, globs) = collect_api_aliases(&toks, &next_non_nl, step_budget)?;
    let lines: Vec<&str> = code_text.lines().collect();
    let mut hits: Vec<(usize, String)> = Vec::new();
    let mut last_sig: Option<TokKind> = None;
    let mut i = 0usize;

    while i < toks.len() {
        if *step_budget == 0 { return Err("RuleIR banned_api eval step budget exhausted".to_string()); }
        *step_budget -= 1;
        if matches!(toks[i].kind, TokKind::Ident(_)) {
            let line_no = toks[i].line;
            let (chain, next_i) = read_dotted_or_colon_chain(&toks, &next_non_nl, i, step_budget)?;
            let call_i = next_non_nl[next_i];
            let def_skip = rule.call_only && is_def_or_method(&toks, &next_non_nl, &last_sig, call_i, is_js_ts, step_budget)?;
            let is_call = !def_skip && is_call_after(&toks, &next_non_nl, i, call_i, is_js_ts, is_rust, step_budget)?;
            let mut cands = vec![chain.clone()];
            if let Some((head, rest)) = chain.split_once('.') {
                if let Some(exp) = aliases.get(head) { cands.push(format!("{exp}.{rest}")); }
            } else if let Some((head, rest)) = chain.split_once("::") {
                if let Some(exp) = aliases.get(head) { cands.push(format!("{exp}::{rest}")); }
            } else if let Some(exp) = aliases.get(&chain) {
                cands.push(exp.clone());
            }
            for g in &globs {
                cands.push(format!("{g}::{chain}"));
            }
            let matched = rule.apis.iter().any(|api| {
                cands.iter().any(|c| {
                    if c == api || c.ends_with(&format!(".{api}")) || c.ends_with(&format!("::{api}"))
                        || (api.contains("::") && (c.starts_with(&format!("{api}::")) || c.contains(&format!("::{api}::"))))
                    { return true; }
                    if !rule.call_only && (c.starts_with(&format!("{api}.")) || c.starts_with(&format!("{api}::")) || c.contains(&format!(".{api}.")) || c.contains(&format!("::{api}::"))) {
                        return true;
                    }
                    rule.call_only && ["call", "apply", "bind"].iter().any(|m| *c == format!("{api}.{m}") || c.ends_with(&format!(".{api}.{m}")))
                })
            });
            if (!rule.call_only || is_call) && matched {
                let snip = lines.get(line_no.saturating_sub(1)).copied().unwrap_or(chain.as_str()).trim().chars().take(120).collect();
                hits.push((line_no, snip));
            }
            if next_i > i { last_sig = Some(toks[next_i - 1].kind.clone()); }
            i = next_i;
            continue;
        }
        if !matches!(toks[i].kind, TokKind::Newline) { last_sig = Some(toks[i].kind.clone()); }
        i += 1;
    }
    Ok(hits)
}
