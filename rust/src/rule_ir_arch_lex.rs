//! Pure-`std` architectural lexer for `RuleIR/1` (`import_boundary`, `banned_api`).
//!
//! Handles comments, escape decoding (hex/unicode/octal), Rust raw strings & lifetimes,
//! JS/TS template `${...}` & Python `f"{...}"` recursive lexing, and identifier normalization.

use crate::rule_ir::normalize_rule_lang;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokKind {
    Ident(String), Str(String), TplStr(String), Num,
    Dot, OptChain, ColonColon, LParen, RParen, LBrace, RBrace, LBracket, RBracket,
    Colon, Comma, Semi, Eq, LAngle, RAngle, Op, Newline,
}

#[derive(Debug, Clone)]
pub struct ArchTok {
    pub kind: TokKind,
    pub line: usize,
}

fn fold_math_alnum(ch: char) -> char {
    let cp = ch as u32;
    let ranges: [(u32, u32, u8); 15] = [
        (0x1D400, 26, b'A'), (0x1D41A, 26, b'a'),
        (0x1D434, 26, b'A'), (0x1D44E, 26, b'a'),
        (0x1D468, 26, b'A'), (0x1D482, 26, b'a'),
        (0x1D5A0, 26, b'A'), (0x1D5BA, 26, b'a'),
        (0x1D5D4, 26, b'A'), (0x1D5EE, 26, b'a'),
        (0x1D608, 26, b'A'), (0x1D622, 26, b'a'),
        (0x1D63C, 26, b'A'), (0x1D656, 26, b'a'),
        (0x1D670, 26, b'A'),
    ];
    for (start, len, base) in ranges {
        if cp >= start && cp < start + len {
            return (base + (cp - start) as u8) as char;
        }
    }
    if (0x1D68A..0x1D6A4).contains(&cp) {
        return (b'a' + (cp - 0x1D68A) as u8) as char;
    }
    for dstart in [0x1D7CEu32, 0x1D7D8, 0x1D7E2, 0x1D7EC, 0x1D7F6] {
        if cp >= dstart && cp < dstart + 10 {
            return (b'0' + (cp - dstart) as u8) as char;
        }
    }
    ch
}

fn fold_ident_char(ch: char) -> char {
    if ('\u{FF01}'..='\u{FF5E}').contains(&ch) {
        char::from_u32((ch as u32) - 0xFEE0).unwrap_or(ch)
    } else if ('\u{1D400}'..='\u{1D7FF}').contains(&ch) {
        fold_math_alnum(ch)
    } else {
        ch
    }
}

fn is_ident_start_lang(ch: char, allow_non_ascii: bool) -> bool {
    let f = fold_ident_char(ch);
    f.is_ascii_alphabetic()
        || matches!(f, '_' | '$')
        || (allow_non_ascii && f == ch && !ch.is_ascii() && (ch.is_alphabetic() || ch.is_numeric()))
}

fn is_ident_cont_lang(ch: char, allow_non_ascii: bool) -> bool {
    let f = fold_ident_char(ch);
    f.is_ascii_alphanumeric()
        || matches!(f, '_' | '$')
        || (allow_non_ascii && f == ch && !ch.is_ascii() && (ch.is_alphabetic() || ch.is_numeric()))
}

fn parse_strict_hex(chars: &[char], start: usize, len: usize) -> Option<u32> {
    let end = start.checked_add(len)?;
    if end > chars.len() {
        return None;
    }
    let slice = &chars[start..end];
    if !slice.iter().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let s: String = slice.iter().collect();
    u32::from_str_radix(&s, 16).ok()
}

fn decode_braced_unicode(chars: &[char], start: usize) -> Option<(char, usize)> {
    if chars.get(start) != Some(&'{') {
        return None;
    }
    let mut end = start + 1;
    let mut digits = 0usize;
    let mut nz_seen = false;
    let mut sig = 0usize;
    while end < chars.len() && chars[end] != '}' && digits < 32 {
        if !chars[end].is_ascii_hexdigit() {
            return None;
        }
        digits += 1;
        if chars[end] != '0' || nz_seen {
            nz_seen = true;
            sig += 1;
            if sig > 6 {
                return None;
            }
        }
        end += 1;
    }
    if digits == 0 || end >= chars.len() || chars[end] != '}' {
        return None;
    }
    let mut val = 0u32;
    for &c in &chars[start + 1..end] {
        val = val.checked_mul(16)?.checked_add(c.to_digit(16)?)?;
    }
    let cp = char::from_u32(val)?;
    Some((cp, (end + 1) - start))
}

fn decode_str_escape(chars: &[char], i: usize, val: &mut String, line: &mut usize) -> usize {
    let esc = chars[i + 1];
    match esc {
        '\r' => { *line += 1; if chars.get(i + 2) == Some(&'\n') { 3 } else { 2 } }
        '\n' => { *line += 1; 2 }
        'n' => { val.push('\n'); 2 }
        'r' => { val.push('\r'); 2 }
        't' => { val.push('\t'); 2 }
        '0'..='7' => {
            let mut k = 1usize;
            while k < 3 && i + 1 + k < chars.len() && matches!(chars[i + 1 + k], '0'..='7') {
                if k == 2 && matches!(chars[i + 1], '4'..='7') { break; }
                k += 1;
            }
            let oct: String = chars[i + 1..i + 1 + k].iter().collect();
            if let Ok(code) = u8::from_str_radix(&oct, 8) { val.push(code as char); } else { val.push(esc); }
            1 + k
        }
        'x' => {
            if let Some(c) = parse_strict_hex(chars, i + 2, 2).and_then(char::from_u32) { val.push(c); return 4; }
            val.push(esc); 2
        }
        'u' if chars.get(i + 2) == Some(&'{') => {
            if let Some((cp, used)) = decode_braced_unicode(chars, i + 2) { val.push(cp); return 2 + used; }
            val.push(esc); 2
        }
        'u' => {
            if let Some(c) = parse_strict_hex(chars, i + 2, 4).and_then(char::from_u32) { val.push(c); return 6; }
            val.push(esc); 2
        }
        'U' => {
            if let Some(c) = parse_strict_hex(chars, i + 2, 8).and_then(char::from_u32) { val.push(c); return 10; }
            val.push(esc); 2
        }
        'N' if chars.get(i + 2) == Some(&'{') => {
            let mut end = i + 3;
            while end < chars.len() && chars[end] != '}' && chars[end] != '\n' && (end - (i + 3)) < 128 { end += 1; }
            if chars.get(end) == Some(&'}') { val.push('?'); return (end + 1) - i; }
            val.push(esc); 2
        }
        _ => { val.push(esc); 2 }
    }
}

fn try_lex_rust_raw_str(chars: &[char], start: usize, line: &mut usize) -> Result<Option<(String, usize)>, String> {
    let mut k = if chars.get(start) == Some(&'b') && chars.get(start + 1) == Some(&'r') { start + 2 }
        else if chars.get(start) == Some(&'r') { start + 1 } else { return Ok(None); };
    let mut hashes = 0usize;
    while chars.get(k) == Some(&'#') { hashes += 1; k += 1; }
    if chars.get(k) != Some(&'"') { return Ok(None); }
    k += 1;
    let mut val = String::new();
    while k < chars.len() {
        if chars[k] == '"' && (0..hashes).all(|h| chars.get(k + 1 + h) == Some(&'#')) { return Ok(Some((val, k + 1 + hashes))); }
        if chars[k] == '\n' { *line += 1; }
        val.push(chars[k]); k += 1;
    }
    Err("RuleIR fail-closed: unterminated Rust raw string".to_string())
}

fn python_f_prefix_len(chars: &[char], i: usize) -> Option<(usize, bool)> {
    let c0 = chars.get(i)?.to_ascii_lowercase();
    let (c1, c2) = (chars.get(i + 1).copied(), chars.get(i + 2).copied());
    if matches!(c0, 'f' | 't') && matches!(c1, Some('"' | '\'')) { return Some((1, false)); }
    if let (Some(ch1), Some(ch2)) = (c1, c2) {
        if matches!((c0, ch1.to_ascii_lowercase()), ('r', 'f') | ('f', 'r') | ('r', 't') | ('t', 'r')) && matches!(ch2, '"' | '\'') {
            return Some((2, true));
        }
    }
    None
}

fn python_raw_prefix_len(chars: &[char], i: usize) -> Option<usize> {
    let c0 = chars.get(i)?.to_ascii_lowercase();
    let (c1, c2) = (chars.get(i + 1).copied(), chars.get(i + 2).copied());
    if c0 == 'r' && matches!(c1, Some('"' | '\'')) { return Some(1); }
    if let (Some(ch1), Some(ch2)) = (c1, c2) {
        if matches!((c0, ch1.to_ascii_lowercase()), ('r', 'b') | ('b', 'r')) && matches!(ch2, '"' | '\'') { return Some(2); }
    }
    None
}

fn is_regex_pre_kw(w: &str) -> bool {
    matches!(w, "return" | "case" | "throw" | "in" | "of" | "typeof" | "void" | "delete" | "new" | "else" | "yield" | "await" | "export" | "default")
}

fn is_hash_comment_start(chars: &[char], idx: usize, norm: &str) -> bool {
    if chars.get(idx) != Some(&'#') {
        return false;
    }
    if norm == "php" && chars.get(idx + 1) == Some(&'[') {
        return false;
    }
    if norm != "shell" || idx == 0 {
        return true;
    }
    if !matches!(chars[idx - 1], ' ' | '\t' | '\n' | '\r' | ';' | '&' | '|' | '(' | ')') {
        return false;
    }
    let (mut bs, mut p) = (0usize, idx - 1);
    while p > 0 && chars[p - 1] == '\\' {
        bs += 1;
        p -= 1;
    }
    bs % 2 == 0
}

fn extract_braced_expr_end(
    chars: &[char],
    open_brace_idx: usize,
    norm: &str,
    step_budget: &mut usize,
    depth: usize,
) -> Result<(usize, bool), String> {
    if depth >= 16 { return Err("RuleIR architectural lexer recursion depth exceeded".to_string()); }
    let mut k = open_brace_idx + 1;
    let (mut brace_depth, mut paren_depth, mut bracket_depth) = (1usize, 0usize, 0usize);
    let mut fmt_spec_depth: Option<usize> = None;
    let mut in_q: Option<(char, bool)> = None;
    let mut allows_regex = true;
    let allow_hash = matches!(norm, "python" | "shell" | "ruby" | "yaml");
    let allow_non_ascii = norm != "python";
    while k < chars.len() && brace_depth > 0 {
        if *step_budget == 0 { return Err("RuleIR architectural lexer step budget exhausted".to_string()); }
        *step_budget -= 1;
        let c = chars[k];
        if let Some((q, triple)) = in_q {
            if !(norm == "shell" && q == '\'') && c == '\\' && k + 1 < chars.len() { k += 2; continue; }
            if ((q == '`' && !triple && c == '$') || (norm == "ruby" && matches!(q, '"' | '`') && c == '#')) && chars.get(k + 1) == Some(&'{') {
                let (e, ok) = extract_braced_expr_end(chars, k + 1, norm, step_budget, depth + 1)?;
                if !ok { return Err("RuleIR fail-closed: unterminated interpolation".to_string()); }
                k = e;
                continue;
            }
            if triple && c == q && chars.get(k + 1) == Some(&q) && chars.get(k + 2) == Some(&q) {
                in_q = None; k += 3; continue;
            }
            if !triple && c == q { in_q = None; }
            k += 1;
            continue;
        }
        if allow_hash && is_hash_comment_start(chars, k, norm) && !fmt_spec_depth.is_some_and(|d| brace_depth == d) {
            while k < chars.len() && chars[k] != '\n' { k += 1; }
            continue;
        }
        if !allow_hash && c == '/' && chars.get(k + 1) == Some(&'/') {
            while k < chars.len() && chars[k] != '\n' { k += 1; }
            continue;
        }
        if !allow_hash && c == '/' && chars.get(k + 1) == Some(&'*') {
            k += 2;
            let mut cdepth = 1usize;
            while k < chars.len() && cdepth > 0 {
                if *step_budget == 0 { return Err("RuleIR architectural lexer step budget exhausted".to_string()); }
                *step_budget -= 1;
                if norm == "rust" && chars[k] == '/' && chars.get(k + 1) == Some(&'*') { cdepth += 1; k += 2; continue; }
                if chars[k] == '*' && chars.get(k + 1) == Some(&'/') { cdepth -= 1; k += 2; continue; }
                k += 1;
            }
            if cdepth > 0 { return Err("RuleIR fail-closed: unterminated block comment".to_string()); }
            continue;
        }
        if matches!(norm, "javascript" | "typescript" | "ruby") && c == '/' && allows_regex {
            if let Some(end_rx) = try_lex_js_regex(chars, k, step_budget)? { k = end_rx; allows_regex = false; continue; }
        }
        if matches!(c, '"' | '\'' | '`') {
            let triple = norm == "python" && c != '`' && chars.get(k + 1) == Some(&c) && chars.get(k + 2) == Some(&c);
            in_q = Some((c, triple));
            allows_regex = false;
            k += if triple { 3 } else { 1 };
            continue;
        }
        if is_ident_start_lang(c, allow_non_ascii) {
            let mut w = String::new();
            while k < chars.len() && is_ident_cont_lang(chars[k], allow_non_ascii) {
                w.push(fold_ident_char(chars[k])); k += 1;
            }
            allows_regex = is_regex_pre_kw(&w);
            continue;
        }
        match c {
            '{' => { brace_depth += 1; allows_regex = true; }
            '}' => {
                brace_depth -= 1;
                if fmt_spec_depth.is_some_and(|d| brace_depth < d) { fmt_spec_depth = None; }
                allows_regex = true;
            }
            '(' => { paren_depth += 1; allows_regex = true; }
            ')' => { paren_depth = paren_depth.saturating_sub(1); allows_regex = false; }
            '[' => { bracket_depth += 1; allows_regex = true; }
            ']' => { bracket_depth = bracket_depth.saturating_sub(1); allows_regex = false; }
            ':' if norm == "python" && fmt_spec_depth.is_none() && brace_depth == 1 && paren_depth == 0 && bracket_depth == 0 => {
                fmt_spec_depth = Some(brace_depth);
                allows_regex = true;
            }
            ',' | ';' | ':' | '=' | '<' | '>' | '+' | '-' | '*' | '/' | '%' | '!' | '?' | '&' | '|' | '~' | '^' => allows_regex = true,
            _ if c.is_ascii_digit() => allows_regex = false,
            '\n' => fmt_spec_depth = None,
            _ => {}
        }
        k += 1;
    }
    Ok((k, brace_depth == 0 && in_q.is_none()))
}

fn scan_paren_expr_end(chars: &[char], open_idx: usize, step_budget: &mut usize) -> Result<(usize, bool), String> {
    let mut k = open_idx + 1;
    let mut pdepth = 1usize;
    let mut in_q: Option<char> = None;
    while k < chars.len() && pdepth > 0 {
        if *step_budget == 0 {
            return Err("RuleIR architectural lexer step budget exhausted".to_string());
        }
        *step_budget -= 1;
        let c = chars[k];
        if let Some(q) = in_q {
            if q != '\'' && c == '\\' && k + 1 < chars.len() { k += 2; continue; }
            if c == q { in_q = None; }
        } else if c == '\\' && k + 1 < chars.len() {
            k += 2;
            continue;
        } else if matches!(c, '\'' | '"') {
            in_q = Some(c);
        } else if c == '(' {
            pdepth += 1;
        } else if c == ')' {
            pdepth -= 1;
        }
        k += 1;
    }
    Ok((k, pdepth == 0))
}

fn can_start_js_regex(out: &[ArchTok]) -> bool {
    for (idx, tok) in out.iter().enumerate().rev() {
        if matches!(tok.kind, TokKind::Newline) {
            continue;
        }
        return match &tok.kind {
            TokKind::LParen | TokKind::LBrace | TokKind::RBrace | TokKind::LBracket | TokKind::Comma
            | TokKind::Semi | TokKind::Colon | TokKind::Eq | TokKind::LAngle | TokKind::RAngle
            | TokKind::Op => true,
            TokKind::Ident(w) => is_regex_pre_kw(w.as_str()),
            TokKind::RParen => {
                let mut depth = 1usize;
                let mut steps = 0usize;
                let mut j = idx;
                while j > 0 && steps < 256 {
                    j -= 1;
                    steps += 1;
                    match out[j].kind {
                        TokKind::RParen => depth += 1,
                        TokKind::LParen => {
                            depth -= 1;
                            if depth == 0 {
                                let mut p = j;
                                while p > 0 && matches!(out[p - 1].kind, TokKind::Newline) {
                                    p -= 1;
                                }
                                return p > 0
                                    && matches!(&out[p - 1].kind, TokKind::Ident(w) if matches!(w.as_str(), "if" | "while" | "for" | "with"));
                            }
                        }
                        _ => {}
                    }
                }
                false
            }
            _ => false,
        };
    }
    true
}

fn try_lex_js_regex(chars: &[char], start: usize, step_budget: &mut usize) -> Result<Option<usize>, String> {
    let mut k = start + 1;
    let mut in_cls = false;
    while k < chars.len() {
        if *step_budget == 0 {
            return Err("RuleIR architectural lexer step budget exhausted".to_string());
        }
        *step_budget -= 1;
        let c = chars[k];
        if c == '\n' || c == '\r' {
            return Ok(None);
        }
        if c == '\\' {
            if k + 1 >= chars.len() || matches!(chars[k + 1], '\n' | '\r') {
                return Ok(None);
            }
            k += 2;
            continue;
        }
        if c == '[' { in_cls = true; }
        else if c == ']' { in_cls = false; }
        else if c == '/' && !in_cls {
            k += 1;
            while k < chars.len() && chars[k].is_ascii_alphabetic() {
                k += 1;
            }
            return Ok(Some(k));
        }
        k += 1;
    }
    Ok(None)
}

pub fn lex_arch_tokens(code: &str, lang: &str, step_budget: &mut usize) -> Result<Vec<ArchTok>, String> {
    lex_arch_tokens_depth(code, lang, step_budget, 1, 0)
}

fn lex_arch_tokens_depth(
    code: &str,
    lang: &str,
    step_budget: &mut usize,
    start_line: usize,
    depth: usize,
) -> Result<Vec<ArchTok>, String> {
    if depth >= 16 {
        return Err("RuleIR architectural lexer recursion depth exceeded".to_string());
    }
    let norm = normalize_rule_lang(lang);
    let allow_hash_comment = matches!(norm, "python" | "shell" | "ruby" | "yaml" | "php");
    let allow_slash_comment = !matches!(norm, "python" | "shell" | "ruby" | "yaml");
    let chars: Vec<char> = code.chars().collect();
    let (mut i, mut line) = (0usize, start_line);
    let mut php_in_html = norm == "php" && depth == 0 && code.contains("<?");
    let mut out = Vec::new();

    while i < chars.len() {
        if *step_budget == 0 {
            return Err("RuleIR architectural lexer step budget exhausted".to_string());
        }
        *step_budget -= 1;
        if php_in_html {
            if chars[i] == '<' && chars.get(i + 1) == Some(&'?') {
                php_in_html = false;
                i += if chars[i + 2..].starts_with(&['p', 'h', 'p']) { 5 }
                    else if chars.get(i + 2) == Some(&'=') { 3 } else { 2 };
                continue;
            }
            if chars[i] == '\n' { line += 1; }
            i += 1;
            continue;
        }
        let ch = chars[i];
        if norm == "php" && ch == '?' && chars.get(i + 1) == Some(&'>') {
            php_in_html = true;
            i += 2;
            continue;
        }
        if matches!(ch, ' ' | '\t' | '\r') { i += 1; continue; }
        if ch == '\n' {
            out.push(ArchTok { kind: TokKind::Newline, line });
            line += 1;
            i += 1;
            continue;
        }
        if matches!(norm, "python" | "shell") && ch == '\\' {
            if chars.get(i + 1) == Some(&'\n') { line += 1; i += 2; continue; }
            if chars.get(i + 1) == Some(&'\r') && chars.get(i + 2) == Some(&'\n') { line += 1; i += 3; continue; }
            if norm == "shell" && i + 1 < chars.len() {
                i += if is_ident_start_lang(chars[i + 1], true) { 1 } else { 2 };
                continue;
            }
        }
        if allow_hash_comment && is_hash_comment_start(&chars, i, norm) {
            while i < chars.len() && chars[i] != '\n' { i += 1; }
            continue;
        }
        if allow_slash_comment && ch == '/' && chars.get(i + 1) == Some(&'/') {
            while i < chars.len() && chars[i] != '\n' { i += 1; }
            continue;
        }
        if allow_slash_comment && ch == '/' && chars.get(i + 1) == Some(&'*') {
            i += 2;
            let mut cdepth = 1usize;
            while i < chars.len() && cdepth > 0 {
                if *step_budget == 0 { return Err("RuleIR architectural lexer step budget exhausted".to_string()); }
                *step_budget -= 1;
                if chars[i] == '\n' { line += 1; }
                if norm == "rust" && chars[i] == '/' && chars.get(i + 1) == Some(&'*') { cdepth += 1; i += 2; continue; }
                if chars[i] == '*' && chars.get(i + 1) == Some(&'/') { cdepth -= 1; i += 2; continue; }
                i += 1;
            }
            if cdepth > 0 { return Err("RuleIR fail-closed: unterminated block comment".to_string()); }
            continue;
        }
        if matches!(norm, "javascript" | "typescript" | "ruby") && ch == '/' && can_start_js_regex(&out) {
            if let Some(end_rx) = try_lex_js_regex(&chars, i, step_budget)? {
                out.push(ArchTok { kind: TokKind::Str("<regex>".to_string()), line });
                i = end_rx;
                continue;
            }
        }
        if (norm == "shell" && ch == '<' && chars.get(i + 1) == Some(&'<') && chars.get(i + 2) != Some(&'<') && {
                let mut k = i + 2;
                while k < chars.len() && matches!(chars[k], ' ' | '\t') { k += 1; }
                k < chars.len() && !chars[k].is_ascii_digit()
            })
            || (norm == "ruby" && ch == '<' && chars.get(i + 1) == Some(&'<') && (
                matches!(chars.get(i + 2), Some('~' | '\'' | '"' | '`'))
                || (chars.get(i + 2) == Some(&'-') && chars.get(i + 3).is_some_and(|c| c.is_ascii_alphabetic() || matches!(c, '_' | '\'' | '"' | '`')))
                || chars.get(i + 2).is_some_and(|c| c.is_ascii_alphabetic() || *c == '_')
            ))
        {
            return Err("RuleIR fail-closed: unsupported heredoc".to_string());
        }
        if norm == "ruby" && ch == '%' && (
            (chars.get(i + 1).is_some_and(|c| matches!(c, 'q' | 'Q' | 'w' | 'W' | 'x' | 'i' | 'I' | 'r' | 's'))
                && chars.get(i + 2).is_some_and(|c| !c.is_ascii_alphanumeric() && !c.is_whitespace() && *c != '_'))
            || ((can_start_js_regex(&out) || (i > 0 && chars[i - 1].is_whitespace()))
                && chars.get(i + 1).is_some_and(|c| !c.is_ascii_alphanumeric() && !c.is_whitespace() && !matches!(c, '_' | '=')))
        ) {
            return Err("RuleIR fail-closed: unsupported Ruby percent literal".to_string());
        }
        if norm == "ruby"
            && ch == '?'
            && can_start_js_regex(&out)
            && (i == 0 || !is_ident_cont_lang(chars[i - 1], true))
            && chars.get(i + 1).is_some_and(|&c| !c.is_whitespace())
        {
            let mut j = i + 1;
            let mut need_ch = true;
            while chars.get(j) == Some(&'\\') && j + 1 < chars.len() {
                let esc = chars[j + 1];
                j += 2;
                if matches!(esc, 'C' | 'M') && chars.get(j) == Some(&'-') {
                    j += 1;
                    need_ch = true;
                } else {
                    need_ch = esc == 'c';
                }
            }
            if need_ch && j < chars.len() { j += 1; }
            out.push(ArchTok { kind: TokKind::Str("<char>".to_string()), line });
            i = j.min(chars.len());
            continue;
        }
        if norm == "rust" && ch == 'r' && chars.get(i + 1) == Some(&'#') && chars.get(i + 2).is_some_and(|&c| is_ident_start_lang(c, true)) {
            i += 2;
        }
        let ch = chars[i];
        if norm == "rust" && matches!(ch, 'r' | 'b') {
            let tok_line = line;
            if let Some((val, next_i)) = try_lex_rust_raw_str(&chars, i, &mut line)? {
                out.push(ArchTok { kind: TokKind::Str(val), line: tok_line });
                i = next_i;
                continue;
            }
        }
        if norm == "rust" && ch == '\'' {
            if chars.get(i + 1) == Some(&'\\') {
                i += 2;
                if chars.get(i) == Some(&'x') { i += 3.min(chars.len() - i); }
                else if chars.get(i) == Some(&'u') && chars.get(i + 1) == Some(&'{') {
                    while i < chars.len() && chars[i] != '}' && chars[i] != '\n' { i += 1; }
                    if chars.get(i) == Some(&'}') { i += 1; }
                } else if i < chars.len() {
                    i += 1;
                }
                if chars.get(i) == Some(&'\'') { i += 1; }
                continue;
            }
            if chars.get(i + 1).is_some_and(|&c| c != '\'' && c != '\n') && chars.get(i + 2) == Some(&'\'') {
                i += 3;
                continue;
            }
            i += 1;
            while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '_') { i += 1; }
            continue;
        }
        let py_f_meta = if norm == "python" { python_f_prefix_len(&chars, i) } else { None };
        let py_raw_len = if norm == "python" && py_f_meta.is_none() { python_raw_prefix_len(&chars, i) } else { None };
        let allow_bt = matches!(norm, "javascript" | "typescript" | "ruby" | "shell" | "go");
        if py_f_meta.is_some() || py_raw_len.is_some() || matches!(ch, '\'' | '"') || (ch == '`' && allow_bt) {
            let is_fstr = py_f_meta.is_some();
            let is_raw = py_raw_len.is_some() || py_f_meta.is_some_and(|(_, r)| r);
            if let Some((plen, _)) = py_f_meta {
                i += plen;
            } else if let Some(rlen) = py_raw_len {
                i += rlen;
            }
            let qch = chars[i];
            let tok_line = line;
            let triple = ((norm == "python" && qch != '`') || (norm == "java" && qch == '"'))
                && chars.get(i + 1) == Some(&qch)
                && chars.get(i + 2) == Some(&qch);
            let shell_sq = norm == "shell" && qch == '\'' && !(i > 0 && chars[i - 1] == '$');
            let go_raw = norm == "go" && qch == '`';
            let mut val = String::new();
            let mut sub_toks: Vec<ArchTok> = Vec::new();
            let mut closed = false;
            i += if triple { 3 } else { 1 };
            while i < chars.len() {
                if triple && chars[i] == qch && chars.get(i + 1) == Some(&qch) && chars.get(i + 2) == Some(&qch) {
                    i += 3; closed = true; break;
                }
                if !triple && chars[i] == qch { i += 1; closed = true; break; }
                if !triple && chars[i] == '\n' && qch != '`' {
                    if matches!(norm, "rust" | "ruby" | "shell" | "php") {
                        line += 1; val.push('\n'); i += 1; continue;
                    }
                    return Err("RuleIR fail-closed: unterminated string".to_string());
                }
                if !shell_sq && !go_raw && chars[i] == '\\' && i + 1 < chars.len() {
                    if is_raw {
                        if chars[i + 1] == qch || chars[i + 1] == '\\' { val.push('\\'); val.push(chars[i + 1]); i += 2; }
                        else { val.push('\\'); i += 1; }
                        continue;
                    }
                    if is_fstr && chars[i + 1] == '{' { val.push('\\'); i += 1; continue; }
                    i += decode_str_escape(&chars, i, &mut val, &mut line);
                    continue;
                }
                if is_fstr && chars[i] == '{' && chars.get(i + 1) == Some(&'{') { val.push('{'); i += 2; continue; }
                if (qch == '`' && matches!(norm, "javascript" | "typescript" | "shell") && chars[i] == '$' && chars.get(i + 1) == Some(&'{'))
                    || (norm == "ruby" && matches!(qch, '"' | '`') && chars[i] == '#' && chars.get(i + 1) == Some(&'{'))
                    || (is_fstr && chars[i] == '{')
                {
                    let b_idx = if qch == '`' || norm == "ruby" { i + 1 } else { i };
                    let (end, br_ok) = extract_braced_expr_end(&chars, b_idx, norm, step_budget, depth + 1)?;
                    if !br_ok || end <= b_idx + 1 { return Err("RuleIR fail-closed: unterminated interpolation".to_string()); }
                    let inner: String = chars[b_idx + 1..end - 1].iter().collect();
                    sub_toks.extend(lex_arch_tokens_depth(&inner, lang, step_budget, line, depth + 1)?);
                    for &c in &chars[b_idx..end] { if c == '\n' { line += 1; } }
                    i = end;
                    continue;
                }
                if norm == "shell" && qch == '"' && chars[i] == '$' && chars.get(i + 1) == Some(&'(') {
                    let p_idx = i + 1;
                    let (end, p_ok) = scan_paren_expr_end(&chars, p_idx, step_budget)?;
                    if !p_ok || end <= p_idx + 1 { return Err("RuleIR fail-closed: unterminated subshell".to_string()); }
                    let inner: String = chars[p_idx + 1..end - 1].iter().collect();
                    sub_toks.extend(lex_arch_tokens_depth(&inner, lang, step_budget, line, depth + 1)?);
                    for &c in &chars[p_idx..end] { if c == '\n' { line += 1; } }
                    i = end;
                    continue;
                }
                if norm == "shell" && qch == '"' && chars[i] == '`' {
                    let mut b = i + 1;
                    while b < chars.len() {
                        if *step_budget == 0 { return Err("RuleIR architectural lexer step budget exhausted".to_string()); }
                        *step_budget -= 1;
                        if chars[b] == '\\' && b + 1 < chars.len() { b += 2; continue; }
                        if chars[b] == '`' { break; }
                        b += 1;
                    }
                    if b >= chars.len() { return Err("RuleIR fail-closed: unterminated shell backtick".to_string()); }
                    let inner: String = chars[i + 1..b].iter().collect();
                    sub_toks.extend(lex_arch_tokens_depth(&inner, lang, step_budget, line, depth + 1)?);
                    for &c in &chars[i + 1..b] { if c == '\n' { line += 1; } }
                    i = b + 1;
                    continue;
                }
                if chars[i] == '\n' { line += 1; }
                val.push(chars[i]);
                i += 1;
            }
            if !closed { return Err("RuleIR fail-closed: unterminated string".to_string()); }
            let stok = if qch == '`' { TokKind::TplStr(val.clone()) } else { TokKind::Str(val.clone()) };
            out.push(ArchTok { kind: stok, line: tok_line });
            if norm == "shell" && qch == '`' {
                out.extend(lex_arch_tokens_depth(&val, lang, step_budget, tok_line, depth + 1)?);
            }
            out.extend(sub_toks);
            continue;
        }
        let allow_non_ascii = norm != "python";
        if is_ident_start_lang(ch, allow_non_ascii) || (ch == '\\' && chars.get(i + 1) == Some(&'u')) {
            let mut ident = String::new();
            while i < chars.len() {
                if chars[i] == '\\' && chars.get(i + 1) == Some(&'u') {
                    if chars.get(i + 2) == Some(&'{') {
                        if let Some((cp, used)) = decode_braced_unicode(&chars, i + 2) {
                            ident.push(fold_ident_char(cp));
                            i += 2 + used;
                            continue;
                        }
                    } else if let Some(cp) = parse_strict_hex(&chars, i + 2, 4).and_then(char::from_u32) {
                        ident.push(fold_ident_char(cp));
                        i += 6;
                        continue;
                    }
                    break;
                }
                if norm == "shell" && chars[i] == '\\' && i + 1 < chars.len() && !matches!(chars[i + 1], '\n' | '\r')
                    && is_ident_cont_lang(chars[i + 1], true)
                {
                    ident.push(fold_ident_char(chars[i + 1]));
                    i += 2;
                    continue;
                }
                if is_ident_cont_lang(chars[i], allow_non_ascii) || (!ident.is_empty() && chars[i].is_ascii_digit()) {
                    ident.push(fold_ident_char(chars[i]));
                    i += 1;
                } else {
                    break;
                }
            }
            if !ident.is_empty() {
                if norm == "python" && i < chars.len() && !chars[i].is_ascii() && (chars[i].is_alphabetic() || chars[i].is_numeric()) {
                    return Err("RuleIR fail-closed: unsupported non-ASCII Python identifier".to_string());
                }
                out.push(ArchTok { kind: TokKind::Ident(ident), line });
                continue;
            }
        }
        if ch.is_ascii_digit() {
            let c1 = chars.get(i + 1).copied();
            if ch == '0' && matches!(c1, Some('x' | 'X')) && chars.get(i + 2).is_some_and(|c| c.is_ascii_hexdigit() || *c == '_') {
                i += 2;
                while i < chars.len() && (chars[i].is_ascii_hexdigit() || chars[i] == '_') { i += 1; }
            } else if ch == '0' && matches!(c1, Some('b' | 'B')) && chars.get(i + 2).is_some_and(|c| matches!(c, '0' | '1' | '_')) {
                i += 2;
                while i < chars.len() && matches!(chars[i], '0' | '1' | '_') { i += 1; }
            } else if ch == '0' && matches!(c1, Some('o' | 'O')) && chars.get(i + 2).is_some_and(|c| matches!(c, '0'..='7' | '_')) {
                i += 2;
                while i < chars.len() && matches!(chars[i], '0'..='7' | '_') { i += 1; }
            } else {
                while i < chars.len() && (chars[i].is_ascii_digit() || chars[i] == '_') { i += 1; }
                if chars.get(i) == Some(&'.') && chars.get(i + 1).is_some_and(|c| c.is_ascii_digit()) {
                    i += 1;
                    while i < chars.len() && (chars[i].is_ascii_digit() || chars[i] == '_') { i += 1; }
                }
                if chars.get(i).is_some_and(|c| matches!(c, 'e' | 'E')) {
                    let s_off = if chars.get(i + 1).is_some_and(|c| matches!(c, '+' | '-')) { 2 } else { 1 };
                    if chars.get(i + s_off).is_some_and(|c| c.is_ascii_digit()) {
                        i += s_off;
                        while i < chars.len() && (chars[i].is_ascii_digit() || chars[i] == '_') { i += 1; }
                    }
                }
            }
            if chars.get(i).is_some_and(|c| matches!(c, 'n' | 'j' | 'J' | 'i' | 'u' | 'f')) {
                while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '_') { i += 1; }
            }
            out.push(ArchTok { kind: TokKind::Num, line });
            continue;
        }
        if norm == "python" && !ch.is_ascii() && (ch.is_alphabetic() || ch.is_numeric()) {
            return Err("RuleIR fail-closed: unsupported non-ASCII Python identifier".to_string());
        }
        match ch {
            '.' => out.push(ArchTok { kind: TokKind::Dot, line }),
            '?' if chars.get(i + 1) == Some(&'.') => { out.push(ArchTok { kind: TokKind::OptChain, line }); i += 2; continue; }
            ':' if chars.get(i + 1) == Some(&':') => { out.push(ArchTok { kind: TokKind::ColonColon, line }); i += 2; continue; }
            ':' => out.push(ArchTok { kind: TokKind::Colon, line }),
            '(' => out.push(ArchTok { kind: TokKind::LParen, line }),
            ')' => out.push(ArchTok { kind: TokKind::RParen, line }),
            '{' => out.push(ArchTok { kind: TokKind::LBrace, line }),
            '}' => out.push(ArchTok { kind: TokKind::RBrace, line }),
            '[' => out.push(ArchTok { kind: TokKind::LBracket, line }),
            ']' => out.push(ArchTok { kind: TokKind::RBracket, line }),
            '<' => out.push(ArchTok { kind: TokKind::LAngle, line }),
            '>' => out.push(ArchTok { kind: TokKind::RAngle, line }),
            ',' => out.push(ArchTok { kind: TokKind::Comma, line }),
            ';' => out.push(ArchTok { kind: TokKind::Semi, line }),
            '=' => out.push(ArchTok { kind: TokKind::Eq, line }),
            '+' | '-' | '*' | '/' | '%' | '!' | '?' | '&' | '|' | '~' | '^' | '@' => out.push(ArchTok { kind: TokKind::Op, line }),
            _ => {}
        }
        i += 1;
    }
    Ok(out)
}
