//! `kintsugi-rs flow-guard` CLI subcommand handler (`weakening` | `leak-scan` | `tree-hash` | `risk-tier`).

use std::path::Path;
use std::process;

use kintsugi_core::flow_guard::{
    analyze_weakening_files, classify_risk_tier, compute_tree_hash, scan_file_leaks_chunked,
};
use kintsugi_core::io_json::{write_stdout_ln, JsonArr, JsonObj};

use super::{emit_cli_error_json, reject_unknown_flag, ArgCursor, CliToken};

fn parse_csv_list(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

pub fn run_flow_guard_cmd(args: &[String]) {
    let mode = args.get(1).map(String::as_str).unwrap_or("");
    let rest = if args.len() >= 2 { &args[2..] } else { &[] };
    match mode {
        "weakening" => cmd_weakening(rest),
        "leak-scan" => cmd_leak_scan(rest),
        "tree-hash" => cmd_tree_hash(rest),
        "risk-tier" => cmd_risk_tier(rest),
        _ => emit_cli_error_json(
            "INVALID_FLOW_GUARD_MODE",
            "Expected: kintsugi-rs flow-guard <weakening|leak-scan|tree-hash|risk-tier>",
            2,
        ),
    }
}

fn cmd_weakening(rest: &[String]) {
    let mut cursor = ArgCursor::new(rest);
    let mut baseline = String::new();
    let mut current = String::new();
    let mut rel_path = String::new();
    while let Some(tok) = cursor.next_item() {
        match tok {
            CliToken::Flag("--baseline") => baseline = cursor.require_value("--baseline").to_string(),
            CliToken::Flag("--current") => current = cursor.require_value("--current").to_string(),
            CliToken::Flag("--rel-path") => rel_path = cursor.require_value("--rel-path").to_string(),
            CliToken::Flag("--json") => {}
            CliToken::Flag(f) | CliToken::Positional(f) => reject_unknown_flag(f),
        }
    }
    if baseline.is_empty() || current.is_empty() {
        emit_cli_error_json("MISSING_REQUIRED_OPTION", "--baseline and --current are required", 2);
    }
    let rel = if rel_path.is_empty() { current.clone() } else { rel_path };
    let (base_m, curr_m, issues) =
        analyze_weakening_files(Path::new(&baseline), Path::new(&current), &rel)
            .unwrap_or_else(|e| emit_cli_error_json("FLOW_WEAKENING_ERROR", &e, 2));

    let mut arr = JsonArr::new();
    for iss in &issues {
        arr = arr.str(iss);
    }
    let ok = issues.is_empty();
    let b_tests = base_m.as_ref().map_or(0, |m| m.test_count);
    let c_tests = curr_m.as_ref().map_or(0, |m| m.test_count);
    let payload = JsonObj::new()
        .bool("ok", ok)
        .str("schema", "KintsugiFlowWeakening/1")
        .str("rel_path", &rel)
        .usize("baseline_tests", b_tests)
        .usize("current_tests", c_tests)
        .arr("issues", arr)
        .finish();
    write_stdout_ln(&payload);
    if !ok {
        process::exit(1);
    }
}

fn cmd_leak_scan(rest: &[String]) {
    let mut cursor = ArgCursor::new(rest);
    let mut file = String::new();
    let mut public_ext = false;
    while let Some(tok) = cursor.next_item() {
        match tok {
            CliToken::Flag("--file") => file = cursor.require_value("--file").to_string(),
            CliToken::Flag("--public") => public_ext = true,
            CliToken::Flag("--json") => {}
            CliToken::Flag(f) | CliToken::Positional(f) => reject_unknown_flag(f),
        }
    }
    if file.is_empty() {
        emit_cli_error_json("MISSING_REQUIRED_OPTION", "--file is required", 2);
    }
    let findings = scan_file_leaks_chunked(Path::new(&file), public_ext)
        .unwrap_or_else(|e| emit_cli_error_json("FLOW_LEAK_SCAN_ERROR", &e, 2));
    let mut arr = JsonArr::new();
    for f in &findings {
        arr = arr.str(f);
    }
    let ok = findings.is_empty();
    let payload = JsonObj::new()
        .bool("ok", ok)
        .str("schema", "KintsugiFlowLeakScan/1")
        .str("file", &file)
        .bool("public_external", public_ext)
        .arr("findings", arr)
        .finish();
    write_stdout_ln(&payload);
    if !ok {
        process::exit(1);
    }
}

fn cmd_tree_hash(rest: &[String]) {
    let mut cursor = ArgCursor::new(rest);
    let mut root = String::new();
    let mut files = Vec::new();
    while let Some(tok) = cursor.next_item() {
        match tok {
            CliToken::Flag("--root") => root = cursor.require_value("--root").to_string(),
            CliToken::Flag("--files") => files.extend(parse_csv_list(cursor.require_value("--files"))),
            CliToken::Flag("--json") => {}
            CliToken::Flag(f) | CliToken::Positional(f) => reject_unknown_flag(f),
        }
    }
    if root.is_empty() || files.is_empty() {
        emit_cli_error_json("MISSING_REQUIRED_OPTION", "--root and --files are required", 2);
    }
    let (tree_hash, count) = compute_tree_hash(Path::new(&root), &files)
        .unwrap_or_else(|e| emit_cli_error_json("FLOW_TREE_HASH_ERROR", &e, 2));
    let payload = JsonObj::new()
        .bool("ok", true)
        .str("schema", "KintsugiFlowTreeHash/1")
        .str("tree_hash", &tree_hash)
        .usize("file_count", count)
        .finish();
    write_stdout_ln(&payload);
}

fn cmd_risk_tier(rest: &[String]) {
    let mut cursor = ArgCursor::new(rest);
    let mut files = Vec::new();
    let mut protected = false;
    while let Some(tok) = cursor.next_item() {
        match tok {
            CliToken::Flag("--files") => files.extend(parse_csv_list(cursor.require_value("--files"))),
            CliToken::Flag("--protected") => protected = true,
            CliToken::Flag("--json") => {}
            CliToken::Flag(f) | CliToken::Positional(f) => reject_unknown_flag(f),
        }
    }
    let tier = classify_risk_tier(&files, protected);
    let payload = JsonObj::new()
        .bool("ok", true)
        .str("schema", "KintsugiFlowRiskTier/1")
        .str("risk_tier", tier)
        .bool("protected_scope", protected)
        .usize("file_count", files.len())
        .finish();
    write_stdout_ln(&payload);
}
