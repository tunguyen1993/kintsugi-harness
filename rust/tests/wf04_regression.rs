#![cfg(feature = "audit")]

use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

use kintsugi_core::policy::{audit_shell_command_argv_with_ws, split_shell_stages_and_pipelines};
use kintsugi_core::{evaluate_pre_tool_detailed, JsonObj, Severity};

#[test]
fn split_shell_stages_and_pipelines_preserves_utf8() {
    let (pipelines, stages) =
        split_shell_stages_and_pipelines("echo 'café 🚀' | wc -c && rm -rf build/dự_án && echo \\é");
    assert_eq!(stages, vec!["echo 'café 🚀'", "wc -c", "rm -rf build/dự_án", "echo \\é"]);
    assert_eq!(pipelines, vec![vec!["echo 'café 🚀'", "wc -c"]]);
}

#[cfg(unix)]
#[test]
fn audit_shell_command_blocks_utf8_symlink_rm_and_pretool_denies() {
    let uniq = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let ws = std::env::temp_dir().join(format!("kintsugi_wf04_{}_{uniq}", std::process::id()));
    let build_dir = ws.join("build");
    let src_dir = ws.join("src");
    fs::create_dir_all(&build_dir).unwrap();
    fs::create_dir_all(&src_dir).unwrap();
    let regular_cache = build_dir.join("dự_án");
    fs::create_dir_all(&regular_cache).unwrap();
    let sym = build_dir.join("café");
    std::os::unix::fs::symlink(&src_dir, &sym).unwrap();

    // Positive control: non-symlink UTF-8 subpath inside build/ remains allowed.
    assert!(
        audit_shell_command_argv_with_ws("rm -rf build/dự_án", &ws, false).is_none(),
        "non-symlink UTF-8 subdir inside build/ should remain allowed"
    );

    let cmd = "rm -rf build/café";
    assert!(
        audit_shell_command_argv_with_ws(cmd, &ws, false).is_some(),
        "rm -rf targeting UTF-8 symlink to protected src/ must be blocked"
    );

    let payload = JsonObj::new()
        .str("tool_name", "Bash")
        .raw(
            "tool_input",
            &JsonObj::new()
                .str("command", cmd)
                .str("cwd", &ws.to_string_lossy())
                .finish(),
        )
        .finish();
    let hook_eval = evaluate_pre_tool_detailed(&payload, Severity::High, Some(&ws));
    assert!(
        !hook_eval.allowed,
        "PreToolUse must deny rm -rf targeting UTF-8 symlink to protected src/"
    );

    let _ = fs::remove_dir_all(&ws);
}
