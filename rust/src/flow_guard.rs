//! Native Rust `FlowEngine 4.3` guards: 5-language Test Weakening Guard,
//! deterministic `tree_hash`, chunked 512 KiB outbound leak scanner, and risk tiering (`MSRV 1.75.0`, pure `std`).

use std::collections::BTreeSet;
use std::fs;
use std::io::Read;
use std::path::{Component, Path};

#[cfg(unix)]
use crate::io_json::{open_regular_nofollow, verify_unix_regular_identity};
#[cfg(windows)]
use crate::io_json::win_nofollow;
use crate::io_json::{read_regular_bytes_fd_verified, read_regular_file_fd_verified};
use crate::kernels::sha256_hw::sha256_hex_fast;
use crate::scanner::MAX_SOURCE_FILE_BYTES;

pub const MAX_LEAK_SCAN_BYTES: usize = 32 * 1024 * 1024;
pub const LEAK_CHUNK_BYTES: usize = 512 * 1024;
pub const LEAK_OVERLAP_BYTES: usize = 8400;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestMetrics {
    pub language: &'static str,
    pub test_count: usize,
    pub assertion_count: usize,
    pub skip_count: usize,
    pub tautology_count: usize,
}

pub fn detect_test_language(rel_path: &str, src: &str) -> Option<&'static str> {
    let norm = rel_path.replace('\\', "/").to_ascii_lowercase();
    let name = norm.rsplit('/').next().unwrap_or(&norm);
    if (name.starts_with("test_") && name.ends_with(".py")) || name.ends_with("_test.py") {
        return Some("python");
    }
    if name.ends_with(".rs")
        && (norm.contains("/tests/")
            || norm.starts_with("tests/")
            || name.ends_with("_test.rs")
            || src.contains("#[test]")
            || src.contains("#[tokio::test]"))
    {
        return Some("rust");
    }
    for ext in [".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs"] {
        if name.ends_with(&format!(".test{ext}")) || name.ends_with(&format!(".spec{ext}")) {
            return Some("jsts");
        }
    }
    if name.ends_with(".t.sol")
        || name.ends_with("_test.sol")
        || name.ends_with(".test.sol")
        || ((norm.contains("/test/") || norm.starts_with("test/")) && name.ends_with(".sol"))
    {
        return Some("solidity");
    }
    if name.ends_with("_test.go") {
        return Some("go");
    }
    None
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn scan_source_tokens(lang: &str, src: &str, mask_strings: bool) -> String {
    let b = src.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0usize;
    let hash_comments = lang == "python";
    let slash_comments = matches!(lang, "rust" | "jsts" | "solidity" | "go");
    let mut quote: Option<(u8, usize)> = None; // (quote_byte, delimiter_len: 1 or 3)

    while i < b.len() {
        let c = b[i];
        if let Some((q, qlen)) = quote {
            if qlen == 3 && i + 2 < b.len() && b[i] == q && b[i + 1] == q && b[i + 2] == q {
                out.extend_from_slice(&[q, q, q]);
                quote = None;
                i += 3;
                continue;
            }
            if !(lang == "go" && q == b'`') && c == b'\\' && i + 1 < b.len() {
                if mask_strings {
                    out.push(b' ');
                    out.push(if b[i + 1] == b'\n' { b'\n' } else { b' ' });
                } else {
                    out.push(c);
                    out.push(b[i + 1]);
                }
                i += 2;
                continue;
            }
            if qlen == 1 && c == q {
                out.push(c);
                quote = None;
            } else if mask_strings {
                out.push(if c == b'\n' { b'\n' } else { b' ' });
            } else {
                out.push(c);
            }
            i += 1;
            continue;
        }
        if slash_comments && c == b'/' && i + 1 < b.len() && b[i + 1] == b'/' {
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if slash_comments && c == b'/' && i + 1 < b.len() && b[i + 1] == b'*' {
            i += 2;
            while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') {
                if b[i] == b'\n' {
                    out.push(b'\n');
                }
                i += 1;
            }
            if i + 1 < b.len() {
                i += 2;
            } else {
                i = b.len();
            }
            continue;
        }
        if hash_comments && c == b'#' {
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Rust raw string literals: r"...", r#"..."#, r##"..."##
        if lang == "rust" && c == b'r' && (i == 0 || !is_ident_byte(b[i - 1])) {
            let mut j = i + 1;
            while j < b.len() && b[j] == b'#' {
                j += 1;
            }
            if j < b.len() && b[j] == b'"' {
                let hashes = j - (i + 1);
                out.extend_from_slice(&b[i..=j]);
                i = j + 1;
                while i < b.len() {
                    if b[i] == b'"' && b[i + 1..].len() >= hashes && b[i + 1..i + 1 + hashes].iter().all(|&x| x == b'#') {
                        out.push(b'"');
                        for _ in 0..hashes {
                            out.push(b'#');
                        }
                        i += 1 + hashes;
                        break;
                    }
                    out.push(if mask_strings && b[i] != b'\n' { b' ' } else { b[i] });
                    i += 1;
                }
                continue;
            }
        }
        if c == b'"' || c == b'\'' || (matches!(lang, "jsts" | "go") && c == b'`') {
            if lang == "python" && i + 2 < b.len() && b[i + 1] == c && b[i + 2] == c {
                out.extend_from_slice(&[c, c, c]);
                quote = Some((c, 3));
                i += 3;
                continue;
            }
            let is_lifetime = lang == "rust"
                && c == b'\''
                && (i + 2 >= b.len() || b[i + 2] != b'\'')
                && (i + 1 >= b.len() || b[i + 1] != b'\\');
            if !is_lifetime {
                quote = Some((c, 1));
            }
        }
        out.push(c);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn strip_comments(lang: &str, src: &str) -> String {
    scan_source_tokens(lang, src, false)
}

pub fn strip_comments_and_strings(lang: &str, src: &str) -> String {
    scan_source_tokens(lang, src, true)
}

fn count_python_tautologies(stripped: &str, low_compact: &str) -> usize {
    let mut count = count_raw_matches(
        low_compact,
        &["self.asserttrue(true)", "assert1==1", "assert0==0"],
    );
    let sb = stripped.as_bytes();
    let mut pos = 0usize;
    while let Some(rel) = stripped[pos..].find("assert") {
        let start = pos + rel;
        let end = start + 6;
        let left_ok = start == 0
            || (!(sb[start - 1].is_ascii_alphanumeric() || sb[start - 1] == b'_' || sb[start - 1] == b'.'));
        let right_ok = end == sb.len() || sb[end].is_ascii_whitespace() || sb[end] == b'(';
        if left_ok && right_ok {
            let mut j = end;
            while j < sb.len() && matches!(sb[j], b' ' | b'\t') {
                j += 1;
            }
            let wrapped = j < sb.len() && sb[j] == b'(';
            if wrapped {
                j += 1;
                while j < sb.len() && matches!(sb[j], b' ' | b'\t') {
                    j += 1;
                }
            }
            if sb[j..].len() >= 4 && sb[j..j + 4].eq_ignore_ascii_case(b"true") {
                let mut k = j + 4;
                if wrapped {
                    while k < sb.len() && matches!(sb[k], b' ' | b'\t') {
                        k += 1;
                    }
                    if k < sb.len() && sb[k] == b')' {
                        k += 1;
                    } else {
                        k = usize::MAX;
                    }
                }
                if k != usize::MAX {
                    while k < sb.len() && matches!(sb[k], b' ' | b'\t') {
                        k += 1;
                    }
                    if k == sb.len() || matches!(sb[k], b'\n' | b'\r' | b';' | b',' | b'#') {
                        count += 1;
                    }
                }
            }
        }
        pos = end;
    }
    count
}

fn count_word_matches(haystack: &str, needle: &str) -> usize {
    let hb = haystack.as_bytes();
    let nb = needle.as_bytes();
    if nb.is_empty() || hb.len() < nb.len() {
        return 0;
    }
    let mut count = 0usize;
    let mut pos = 0usize;
    while let Some(found) = haystack[pos..].find(needle) {
        let start = pos + found;
        let end = start + nb.len();
        let left_ok = start == 0 || !(hb[start - 1].is_ascii_alphanumeric() || hb[start - 1] == b'_');
        let right_ok =
            end == hb.len() || !(hb[end].is_ascii_alphanumeric() || hb[end] == b'_');
        if left_ok && right_ok {
            count += 1;
        }
        pos = start + nb.len();
    }
    count
}

fn count_raw_matches(haystack: &str, needles: &[&str]) -> usize {
    needles.iter().map(|n| haystack.matches(n).count()).sum()
}

pub fn analyze_test_source(rel_path: &str, src: &str) -> Option<TestMetrics> {
    let lang = detect_test_language(rel_path, src)?;
    let stripped = strip_comments_and_strings(lang, src);
    let compact: String = stripped.chars().filter(|ch| !ch.is_ascii_whitespace()).collect();
    let low_compact = compact.to_ascii_lowercase();

    let (test_count, assertion_count, skip_count, tautology_count) = match lang {
        "python" => (
            count_raw_matches(&stripped, &["def test_", "async def test_"]),
            count_word_matches(&stripped, "assert")
                + count_raw_matches(&stripped, &["self.assert", "pytest.raises("]),
            count_raw_matches(
                &stripped,
                &["pytest.mark.skip", "unittest.skip", "@skip", ".skip("],
            ),
            count_python_tautologies(&stripped, &low_compact),
        ),
        "rust" => (
            count_raw_matches(&stripped, &["#[test]", "#[tokio::test]", "#[async_test]"]),
            count_raw_matches(
                &stripped,
                &["assert!", "assert_eq!", "assert_ne!", "debug_assert!"],
            ),
            count_raw_matches(&stripped, &["#[ignore"]),
            count_raw_matches(&compact, &["assert!(true)", "assert_eq!(1,1)", "assert_eq!(true,true)"]),
        ),
        "jsts" => (
            count_raw_matches(&stripped, &["test(", "it("]),
            count_raw_matches(&stripped, &["expect(", "assert.", "assert("]),
            count_raw_matches(
                &stripped,
                &["test.skip(", "it.skip(", "describe.skip(", ".only(", "xit(", "xdescribe("],
            ),
            count_raw_matches(
                &compact,
                &["expect(true).toBe(true)", "expect(1).toBe(1)", "assert(true)"],
            ),
        ),
        "solidity" => (
            count_raw_matches(&stripped, &["function test", "function invariant_"]),
            count_raw_matches(
                &stripped,
                &["assertEq", "assertTrue", "assertFalse", "assertGt", "assertLt", "assertGe", "assertLe", "vm.expectRevert"],
            ),
            count_raw_matches(&stripped, &["vm.skip(", "vm.assume(false)"]),
            count_raw_matches(&compact, &["assertTrue(true)", "assertEq(1,1)", "assertEq(true,true)"]),
        ),
        "go" => (
            count_raw_matches(&stripped, &["func Test", "t.Run("]),
            count_raw_matches(
                &stripped,
                &["t.Fatal", "t.Error", "require.", "assert."],
            ),
            count_raw_matches(&stripped, &["t.Skip(", "t.SkipNow(", "t.Skipf(", "sub.Skip("]),
            count_raw_matches(&compact, &["assert.True(t,true)", "require.True(t,true)"]),
        ),
        _ => return None,
    };

    Some(TestMetrics { language: lang, test_count, assertion_count, skip_count, tautology_count })
}

pub fn compare_weakening(rel_path: &str, baseline: &TestMetrics, current: &TestMetrics) -> Vec<String> {
    let mut issues = Vec::new();
    if current.test_count < baseline.test_count {
        issues.push(format!("test_weakening:test_case_deleted:{rel_path}"));
    }
    if current.assertion_count < baseline.assertion_count {
        issues.push(format!("test_weakening:assertion_count_dropped:{rel_path}"));
    }
    if current.skip_count > baseline.skip_count {
        issues.push(format!("test_weakening:skip_or_only_added:{rel_path}"));
    }
    if current.tautology_count > baseline.tautology_count {
        issues.push(format!("test_weakening:tautology_assertion_added:{rel_path}"));
    }
    issues
}

pub fn analyze_weakening_files(
    baseline_path: &Path,
    current_path: &Path,
    rel_path: &str,
) -> Result<(Option<TestMetrics>, Option<TestMetrics>, Vec<String>), String> {
    let base_src = read_regular_file_fd_verified(baseline_path, MAX_SOURCE_FILE_BYTES)?;
    let curr_src = read_regular_file_fd_verified(current_path, MAX_SOURCE_FILE_BYTES)?;
    let base_m = analyze_test_source(rel_path, &base_src);
    let curr_m = analyze_test_source(rel_path, &curr_src);
    let issues = match (&base_m, &curr_m) {
        (Some(b), Some(c)) => compare_weakening(rel_path, b, c),
        (Some(_), None) => vec![format!("test_weakening:test_case_deleted:{rel_path}")],
        _ => Vec::new(),
    };
    Ok((base_m, curr_m, issues))
}

fn validate_safe_rel_path(rel_path: &str) -> Result<String, String> {
    let trimmed = rel_path.trim().replace('\\', "/");
    if trimmed.is_empty() {
        return Err("EMPTY_RELATIVE_PATH".to_string());
    }
    let p = Path::new(&trimmed);
    if p.is_absolute() {
        return Err(format!("ABSOLUTE_PATH_FORBIDDEN:{trimmed}"));
    }
    for comp in p.components() {
        match comp {
            Component::Normal(_) => {}
            _ => return Err(format!("PATH_TRAVERSAL_FORBIDDEN:{trimmed}")),
        }
    }
    Ok(trimmed)
}

pub fn assert_confined_regular_file(root: &Path, rel_path: &str) -> Result<std::path::PathBuf, String> {
    let clean = validate_safe_rel_path(rel_path)?;
    let root_meta = fs::symlink_metadata(root)
        .map_err(|e| format!("ROOT_STAT_FAILED:{}:{e}", root.display()))?;
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        return Err(format!("INVALID_CONFINEMENT_ROOT:{}", root.display()));
    }
    let canon_root = root
        .canonicalize()
        .map_err(|e| format!("ROOT_CANON_FAILED:{}:{e}", root.display()))?;

    let mut cur = root.to_path_buf();
    for part in clean.split('/') {
        cur.push(part);
        let meta = fs::symlink_metadata(&cur)
            .map_err(|e| format!("CONFINED_STAT_FAILED:{}:{e}", cur.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!("SYMLINK_FORBIDDEN:{clean}"));
        }
    }
    let final_meta = fs::symlink_metadata(&cur)
        .map_err(|e| format!("FILE_STAT_FAILED:{}:{e}", cur.display()))?;
    if !final_meta.is_file() {
        return Err(format!("NOT_REGULAR_FILE:{clean}"));
    }
    let canon_target = cur
        .canonicalize()
        .map_err(|e| format!("TARGET_CANON_FAILED:{}:{e}", cur.display()))?;
    if !canon_target.starts_with(&canon_root) {
        return Err(format!("CONFINEMENT_ESCAPE:{clean}"));
    }
    Ok(canon_target)
}

pub fn compute_tree_hash(root: &Path, rel_files: &[String]) -> Result<(String, usize), String> {
    let mut unique = BTreeSet::new();
    for raw in rel_files {
        unique.insert(validate_safe_rel_path(raw)?);
    }
    let mut manifest = String::new();
    for rel in &unique {
        let abs = assert_confined_regular_file(root, rel)?;
        let bytes = read_regular_bytes_fd_verified(&abs, MAX_LEAK_SCAN_BYTES)?;
        let fsha = sha256_hex_fast(&bytes);
        manifest.push_str(rel);
        manifest.push('\0');
        manifest.push_str(&fsha);
        manifest.push('\n');
    }
    Ok((sha256_hex_fast(manifest.as_bytes()), unique.len()))
}

fn has_jwt_tok(s: &str, idx: usize) -> bool {
    let rest = &s[idx..];
    if !rest.starts_with("eyJ") {
        return false;
    }
    let tok_len = rest
        .bytes()
        .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-' || *b == b'.')
        .count();
    let tok = &rest[..tok_len];
    let mut segs = tok.split('.');
    match (segs.next(), segs.next(), segs.next(), segs.next()) {
        (Some(a), Some(b), Some(c), None) => {
            a.len() >= 16 && b.starts_with("eyJ") && b.len() >= 16 && c.len() >= 16
        }
        _ => false,
    }
}

const EXAMPLE_PROJECT_SUFFIX: &str = "proj-EXAMPLE_PLACEHOLDER";

fn has_prefix_tok(s: &str, idx: usize, prefix: &str, min_tail: usize) -> bool {
    let Some(tail) = s[idx..].strip_prefix(prefix) else {
        return false;
    };
    if prefix == "sk-" && tail.starts_with(EXAMPLE_PROJECT_SUFFIX) {
        return false;
    }
    let ok_len = tail
        .bytes()
        .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-' || *b == b'.')
        .count();
    ok_len >= min_tail
}

fn contains_rfc1918(text: &str) -> bool {
    for tok in text.split(|c: char| !c.is_ascii_digit() && c != '.') {
        let parts: Vec<&str> = tok.split('.').collect();
        if parts.len() != 4 || parts.iter().any(|p| p.is_empty() || p.len() > 3) {
            continue;
        }
        let nums: Option<Vec<u16>> = parts.iter().map(|p| p.parse::<u16>().ok()).collect();
        if let Some(oct) = nums {
            if oct.iter().all(|&v| v <= 255) {
                let (a, b) = (oct[0], oct[1]);
                if a == 10 || (a == 192 && b == 168) || (a == 172 && (16..=31).contains(&b)) {
                    return true;
                }
            }
        }
    }
    false
}

pub fn scan_text_leaks(text: &str, public_external: bool) -> BTreeSet<String> {
    let mut hits = BTreeSet::new();
    if text.contains("-----BEGIN ") && text.contains("PRIVATE KEY-----") {
        hits.insert("secret_leak:PEM_PRIVATE_KEY".to_string());
    }
    for (i, _) in text.char_indices() {
        let boundary_ok = i == 0
            || !text.as_bytes()[i - 1].is_ascii_alphanumeric() && text.as_bytes()[i - 1] != b'_';
        if !boundary_ok {
            continue;
        }
        if has_prefix_tok(text, i, "sk-", 16) {
            hits.insert("secret_leak:OPENAI_OR_ANTHROPIC_KEY".to_string());
        }
        if has_prefix_tok(text, i, "sk_live_", 16) || has_prefix_tok(text, i, "rk_live_", 16) {
            hits.insert("secret_leak:STRIPE_LIVE_KEY".to_string());
        }
        if has_prefix_tok(text, i, "ghp_", 20)
            || has_prefix_tok(text, i, "gho_", 20)
            || has_prefix_tok(text, i, "ghu_", 20)
            || has_prefix_tok(text, i, "ghs_", 20)
            || has_prefix_tok(text, i, "ghr_", 20)
            || has_prefix_tok(text, i, "github_pat_", 22)
        {
            hits.insert("secret_leak:GITHUB_TOKEN".to_string());
        }
        if has_prefix_tok(text, i, "AKIA", 16) {
            hits.insert("secret_leak:AWS_ACCESS_KEY".to_string());
        }
        if has_prefix_tok(text, i, "AIza", 30)
            || has_prefix_tok(text, i, "xoxb-", 16)
            || has_prefix_tok(text, i, "xoxp-", 16)
            || has_prefix_tok(text, i, "xoxa-", 16)
            || has_prefix_tok(text, i, "xoxr-", 16)
            || has_prefix_tok(text, i, "xoxs-", 16)
        {
            hits.insert("secret_leak:GOOGLE_OR_SLACK_TOKEN".to_string());
        }
        if has_jwt_tok(text, i) {
            hits.insert("secret_leak:JWT_BEARER_TOKEN".to_string());
        }
    }
    if contains_rfc1918(text) {
        hits.insert("network_leak:PRIVATE_RFC1918_IPV4".to_string());
    }
    if public_external && (text.contains("/Users/") || text.contains(":\\Users\\")) {
        hits.insert("local_path_leak:LOCAL_USER_PATH".to_string());
    }
    hits
}

pub fn scan_file_leaks_chunked(path: &Path, public_external: bool) -> Result<Vec<String>, String> {
    let max_u64 = MAX_LEAK_SCAN_BYTES as u64;
    #[cfg(unix)]
    let mut fh = {
        let sym = fs::symlink_metadata(path)
            .map_err(|e| format!("LEAK_SCAN_STAT_FAILED:{}:{e}", path.display()))?;
        if sym.file_type().is_symlink() || !sym.is_file() {
            return Err(format!("LEAK_SCAN_SYMLINK_OR_NON_REGULAR:{}", path.display()));
        }
        if sym.len() > max_u64 {
            return Err(format!("LEAK_SCAN_FILE_TOO_LARGE:{}:{}", sym.len(), path.display()));
        }
        let fh = open_regular_nofollow(path)
            .map_err(|e| format!("LEAK_SCAN_OPEN_FAILED:{}:{e}", path.display()))?;
        let meta = fh.metadata().map_err(|e| format!("LEAK_SCAN_META_FAILED:{e}"))?;
        verify_unix_regular_identity(&sym, &meta)
            .map_err(|e| format!("LEAK_SCAN_TOCTOU_MISMATCH:{}:{e}", path.display()))?;
        if meta.len() > max_u64 {
            return Err(format!("LEAK_SCAN_FILE_TOO_LARGE:{}", meta.len()));
        }
        fh
    };
    #[cfg(windows)]
    let mut fh = {
        let (fh, sz) = win_nofollow::open_verified_disk_handle(path)?;
        if sz > max_u64 {
            return Err(format!("LEAK_SCAN_FILE_TOO_LARGE:{sz}:{}", path.display()));
        }
        fh
    };
    let mut hits = BTreeSet::new();
    let mut overlap: Vec<u8> = Vec::new();
    let mut buf = vec![0u8; LEAK_CHUNK_BYTES];
    loop {
        let n = fh.read(&mut buf).map_err(|e| format!("LEAK_SCAN_READ_FAILED:{e}"))?;
        if n == 0 {
            break;
        }
        let mut window = Vec::with_capacity(overlap.len() + n);
        window.extend_from_slice(&overlap);
        window.extend_from_slice(&buf[..n]);
        let chunk_str = String::from_utf8_lossy(&window);
        hits.extend(scan_text_leaks(&chunk_str, public_external));
        let keep = window.len().min(LEAK_OVERLAP_BYTES);
        overlap.clear();
        overlap.extend_from_slice(&window[window.len() - keep..]);
    }
    Ok(hits.into_iter().collect())
}

pub fn classify_risk_tier(rel_files: &[String], protected_scope: bool) -> &'static str {
    let mut is_code = false;
    let mut has_critical = false;
    let mut has_high = false;
    for raw in rel_files {
        let norm = raw.replace('\\', "/").to_ascii_lowercase();
        for ext in [".py", ".rs", ".js", ".ts", ".jsx", ".tsx", ".go", ".sol", ".sh"] {
            if norm.ends_with(ext) {
                is_code = true;
            }
        }
        for kw in ["auth", "crypto", "ed25519", "policy", "hook", "flow", "guard", "dlp", "security"] {
            if norm.contains(kw) {
                has_high = true;
            }
        }
        if norm.contains("keypair") || norm.contains("release-binaries") || norm.contains("publish-packages") {
            has_critical = true;
        }
    }
    if has_critical || (protected_scope && has_high && rel_files.len() > 3) {
        "T4"
    } else if has_high || (protected_scope && rel_files.len() > 3) {
        "T3"
    } else if is_code || protected_scope || rel_files.len() > 3 {
        "T2"
    } else {
        "T1"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multi_language_weakening_catches_all_five_languages() {
        let cases = [
            ("tests/test_app.py", "def test_a():\n    assert 1 == 2\n", "def test_a():\n    assert True\n"),
            ("src/lib_test.rs", "#[test]\nfn ok() { assert_eq!(1, 1); assert!(true); }\n", "#[test]\n#[ignore]\nfn ok() { assert_eq!(1, 1); }\n"),
            ("src/App.test.tsx", "test('x', () => { expect(2).toBe(2); });\n", "test.skip('x', () => { expect(true).toBe(true); });\n"),
            ("test/Vault.t.sol", "contract T { function testWithdraw() public { assertEq(10, 10); } }\n", "contract T { function testWithdraw() public { vm.skip(true, 'wip'); assertTrue(true); } }\n"),
            ("pkg/router_test.go", "package p\nfunc TestR(t *testing.T) { t.Fatalf(\"x\") }\n", "package p\nfunc TestR(t *testing.T) { sub.Skip(); }\n"),
        ];
        for (path, base, curr) in cases {
            let b = analyze_test_source(path, base).unwrap();
            let c = analyze_test_source(path, curr).unwrap();
            let issues = compare_weakening(path, &b, &c);
            assert!(!issues.is_empty(), "Expected weakening issues for {path}");
        }
    }

    #[test]
    fn strip_comments_preserves_rust_attributes() {
        let src = "// comment\n#[test]\nfn a() { assert_eq!(1, 1); /* block */ }\n";
        let stripped = strip_comments("rust", src);
        assert!(stripped.contains("#[test]"));
        assert!(!stripped.contains("comment"));
        assert!(!stripped.contains("block"));
    }

    #[test]
    fn chunked_leak_scanner_distinguishes_public_local_path() {
        let ts = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let dir = std::env::temp_dir().join(format!("kg-fg-test-{ts}"));
        fs::create_dir_all(&dir).unwrap();
        let p = dir.join("sample.txt");
        let leak_sample = ["Local dev trace /", "Users", "/alice/work/file.py clean token sk-", EXAMPLE_PROJECT_SUFFIX, "\n"].concat();
        fs::write(&p, leak_sample).unwrap();
        let internal = scan_file_leaks_chunked(&p, false).unwrap();
        assert!(internal.is_empty(), "Unexpected internal leak: {internal:?}");
        let public = scan_file_leaks_chunked(&p, true).unwrap();
        assert!(public.contains(&"local_path_leak:LOCAL_USER_PATH".to_string()));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn string_literal_assertion_spoofing_blocked_across_languages() {
        let base_py = "def test_a():\n    assert security_invariant()\n";
        let fake_py = "def test_a():\n    \"assert security_invariant()\"\n";
        assert!(!compare_weakening(
            "tests/test_sec.py",
            &analyze_test_source("tests/test_sec.py", base_py).unwrap(),
            &analyze_test_source("tests/test_sec.py", fake_py).unwrap(),
        )
        .is_empty());

        let base_rs = "#[test]\nfn ok() { assert_eq!(1, 2); }\n";
        let fake_rs = "#[test]\nfn ok() { let _ = r#\"assert_eq!(1, 2)\"#; }\n";
        assert!(!compare_weakening(
            "tests/lib_test.rs",
            &analyze_test_source("tests/lib_test.rs", base_rs).unwrap(),
            &analyze_test_source("tests/lib_test.rs", fake_rs).unwrap(),
        )
        .is_empty());
    }

    #[test]
    fn tree_hash_is_deterministic_and_blocks_traversal() {
        let ts = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let dir = std::env::temp_dir().join(format!("kg-fg-hash-{ts}"));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("a.md"), b"hello\n").unwrap();
        let h1 = compute_tree_hash(&dir, &["a.md".to_string()]).unwrap();
        let h2 = compute_tree_hash(&dir, &["a.md".to_string()]).unwrap();
        assert_eq!(h1, h2);
        assert!(compute_tree_hash(&dir, &["../a.md".to_string()]).is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}
