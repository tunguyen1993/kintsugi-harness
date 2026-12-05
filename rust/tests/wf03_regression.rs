// kintsugi: ignore-file
#![cfg(all(feature = "audit", feature = "rule-ir", feature = "logforge"))]

use kintsugi_core::{compile_rule_ir_strict, evaluate_rule_ir_json_no_fs, sha256_hex};

fn build_not_regex_eval_rule() -> String {
    let core = "{\"conditions\":{\"not_regex\":\"SAFE_OK\"},\"language\":[\"python\"],\"match\":{\"regex\":\"eval\\\\([^)]*\\\\)\"},\"predicate_kind\":\"bounded_regex\",\"response\":{\"decision\":\"DENY\",\"reason_code\":\"EVAL_NOT_REGEX_UTF8\"},\"severity\":\"HIGH\"}";
    let hash = format!("sha256:{}", sha256_hex(core.as_bytes()));
    format!(
        "{{\"schema\":\"RuleIR/1\",\"rule_id\":\"KS-EVO-WF0301\",\"language\":[\"python\"],\"severity\":\"HIGH\",\"predicate_kind\":\"bounded_regex\",\"match\":{{\"regex\":\"eval\\\\([^)]*\\\\)\"}},\"conditions\":{{\"not_regex\":\"SAFE_OK\"}},\"response\":{{\"decision\":\"DENY\",\"reason_code\":\"EVAL_NOT_REGEX_UTF8\"}},\"rule_hash\":\"{hash}\"}}"
    )
}

#[test]
fn rule_ir_not_regex_preserves_utf8_in_quoted_segment_matching() {
    let rule_json = build_not_regex_eval_rule();
    let compiled = compile_rule_ir_strict(&rule_json).unwrap();

    // 1. False-negative (security bypass) regression:
    // Segment 0 contains SAFE_OK, while Segment 1 contains eval("café") with multi-byte UTF-8.
    // `not_regex` must evaluate against Segment 1 (not fall back to Segment 0 due to UTF-8 mojibake).
    for vuln_line in [
        "guard = SAFE_OK; eval(\"café\")\n",
        "guard = SAFE_OK; eval(\"lỗi🚀\")\n",
        "guard = SAFE_OK; eval(\"a\\é🚀\\\"b\")\n",
    ] {
        let res = evaluate_rule_ir_json_no_fs(&rule_json, vuln_line, "python").unwrap();
        assert!(
            res.contains("\"matched\":true") && res.contains("\"decision\":\"DENY\""),
            "Expected DENY/matched=true on {vuln_line:?}, got: {res}"
        );

        let mut budget = 10_000;
        let hits = compiled.eval_compiled_no_fs(vuln_line, "python", &mut budget).unwrap();
        assert_eq!(
            hits.len(),
            1,
            "Expected 1 compiled hit on {vuln_line:?}, got: {hits:?}"
        );
    }

    // 2. False-positive regression:
    // Segment 0 is unrelated, while Segment 1 has UTF-8 string AND SAFE_OK guard outside the string.
    let safe_line = "x = 1; eval(\"café\", SAFE_OK)\n";
    let safe_res = evaluate_rule_ir_json_no_fs(&rule_json, safe_line, "python").unwrap();
    assert!(
        safe_res.contains("\"matched\":false") && safe_res.contains("\"decision\":\"ALLOW\""),
        "Expected ALLOW/matched=false on {safe_line:?}, got: {safe_res}"
    );

    let mut budget = 10_000;
    let safe_hits = compiled.eval_compiled_no_fs(safe_line, "python", &mut budget).unwrap();
    assert!(
        safe_hits.is_empty(),
        "Expected 0 compiled hits on {safe_line:?}, got: {safe_hits:?}"
    );
}
