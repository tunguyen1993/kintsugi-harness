"""Tests for generic Apache-2.0 Outbound GitHub Pre-Push DLP & Secret-Stripping Firewall."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
import pytest

from kintsugi.cli import main as cli_main
from kintsugi.outbound_dlp import (
    install_pre_push_hook,
    scan_git_repository_outbound,
    scan_text_for_secrets,
    scrub_sensitive_text,
)


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True).stdout.strip()


def test_secret_detection_encrypted_pems_and_scrubbing() -> None:
    fake_openai = "sk-" + "TestSyntheticLeakValue99887766"
    fake_gh = "gh" + "p_" + "AbCdEfGhIjKlMnOpQrStUvWxYz1234"
    fake_aws = "AKIA" + "0123456789ABCDEF"
    b64 = "QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFB" * 2
    pems = [
        "-----BEGIN " + "PRIVATE KEY-----\n" + b64 + "\n-----END " + "PRIVATE KEY-----",
        "-----BEGIN ENCRYPTED " + "PRIVATE KEY-----\n" + b64 + "\n-----END ENCRYPTED " + "PRIVATE KEY-----",
        "-----BEGIN DSA " + "PRIVATE KEY-----\n" + b64 + "\n-----END DSA " + "PRIVATE KEY-----",
        "-----BEGIN RSA " + "PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0123456789ABCDEF\n\n" + b64 + "\n-----END RSA " + "PRIVATE KEY-----",
    ]
    for pem in pems:
        assert any(h["category"] == "PRIVATE_KEY_PEM" for h in scan_text_for_secrets(pem))
        scrubbed_pem, _ = scrub_sensitive_text(pem)
        assert scan_text_for_secrets(scrubbed_pem) == []

    sample = (
        f"openai={fake_openai} gh={fake_gh} aws={fake_aws}\n"
        f"host=192." + "168.10.20 path=" + "/Users" + "/demo_dev/project\n"
        f"{pems[0]}\n"
    )
    hits = scan_text_for_secrets(sample)
    cats = {h["category"] for h in hits}
    assert {"PRIVATE_KEY_PEM", "OPENAI_OR_ANTHROPIC_KEY", "GITHUB_TOKEN", "AWS_ACCESS_KEY", "PRIVATE_RFC1918_IPV4", "LOCAL_USER_PATH"} <= cats
    scrubbed, red_cats = scrub_sensitive_text(sample)
    assert scan_text_for_secrets(scrubbed) == [] and len(red_cats) >= 6


def test_pre_push_fail_closed_no_upstream_non_ascii_deleted_env_and_non_git(tmp_path: Path, capsys) -> None:
    # 0. Non-existent or non-git dir MUST fail closed (never pass!)
    assert scan_git_repository_outbound(tmp_path / "does_not_exist")["ok"] is False
    plain_dir = tmp_path / "plain"
    plain_dir.mkdir()
    assert scan_git_repository_outbound(plain_dir)["ok"] is False
    with pytest.raises(ValueError):
        install_pre_push_hook(plain_dir)

    bare = tmp_path / "remote.git"
    bare.mkdir()
    _git(bare, "init", "--bare")

    repo = tmp_path / "work"
    repo.mkdir()
    _git(repo, "init")
    _git(repo, "config", "core.excludesfile", "/dev/null")
    _git(repo, "config", "user.name", "Test Dev")
    _git(repo, "config", "user.email", "test@users.noreply.github.com")
    _git(repo, "remote", "add", "origin", str(bare))

    (repo / "README.md").write_text("# Clean Repo\n", encoding="utf-8")
    _git(repo, "add", "README.md")
    _git(repo, "commit", "-m", "initial clean commit")
    _git(repo, "branch", "-M", "main")
    # Push WITHOUT `-u` so `main` has NO upstream `@{u}` configured (repro for P0-1!)
    _git(repo, "push", "origin", "main")
    assert scan_git_repository_outbound(repo)["ok"] is True

    # 1. Non-ASCII filename (Vietnamese) `.env` MUST be caught even with default core.quotepath=true (P0-3!)
    vn_dir = repo / "báo_cáo"
    vn_dir.mkdir()
    (vn_dir / ".env").write_text("PORT=8080\n", encoding="utf-8")
    _git(repo, "add", "báo_cáo/.env")
    vn_rep = scan_git_repository_outbound(repo)
    assert vn_rep["ok"] is False
    assert any(l["category"] == "SENSITIVE_FILE_PATH" for l in vn_rep["leaks"])
    _git(repo, "reset", "HEAD", "--", "báo_cáo/.env")
    (vn_dir / ".env").unlink()

    # 2. Sensitive file committed in commit 1 & deleted in commit 2 on a branch with NO upstream `@{u}` MUST STILL be caught (P0-1 & P0-2!)
    (repo / "secret.p12").write_bytes(b"dummy-p12-bytes")
    _git(repo, "add", "secret.p12")
    _git(repo, "commit", "-m", "commit p12")
    _git(repo, "rm", "secret.p12")
    _git(repo, "commit", "-m", "delete p12")
    del_rep = scan_git_repository_outbound(repo)
    assert del_rep["ok"] is False
    assert any(l["source"] == "unpushed_commit_file" and l["category"] == "SENSITIVE_FILE_PATH" for l in del_rep["leaks"])

    # 3. Secret committed in earlier unpushed commit + pre-push stdin range MUST fail closed
    fake_tok = "gh" + "p_" + "ZzYyXxWwVvUuTtSsRrQqPpOoNnMm12"
    (repo / "leak.txt").write_text(f"token={fake_tok}\n", encoding="utf-8")
    _git(repo, "add", "leak.txt")
    _git(repo, "commit", "-m", "oops commit secret")
    head_sha = _git(repo, "rev-parse", "HEAD")
    stdin_rep = scan_git_repository_outbound(repo, pre_push_refs=[f"refs/heads/main {head_sha} refs/heads/main {'0'*40}"])
    assert stdin_rep["ok"] is False
    assert any(l["category"] == "GITHUB_TOKEN" for l in stdin_rep["leaks"])

    # 4. Malformed pre-push stdin line MUST fail closed (never silently skip!)
    mal_rep = scan_git_repository_outbound(repo, pre_push_refs=["bad_ref_only_two_cols abc"])
    assert mal_rep["ok"] is False
    assert any(l["category"] == "MALFORMED_PRE_PUSH_REF" for l in mal_rep["leaks"])

    # 5. Evil merge commit introducing a secret (and removing it later) MUST be caught via `git log -m`!
    repo_m = tmp_path / "merge_work"
    repo_m.mkdir()
    bare_m = tmp_path / "merge_remote.git"
    bare_m.mkdir()
    _git(bare_m, "init", "--bare")
    _git(repo_m, "init")
    _git(repo_m, "config", "user.name", "Test Dev")
    _git(repo_m, "config", "user.email", "test@users.noreply.github.com")
    _git(repo_m, "remote", "add", "origin", str(bare_m))
    (repo_m / "base.txt").write_text("v1\n", encoding="utf-8")
    _git(repo_m, "add", "base.txt")
    _git(repo_m, "commit", "-m", "base")
    _git(repo_m, "branch", "-M", "main")
    _git(repo_m, "push", "-u", "origin", "main")
    _git(repo_m, "checkout", "-b", "feat")
    (repo_m / "feat.txt").write_text("feat\n", encoding="utf-8")
    _git(repo_m, "add", "feat.txt")
    _git(repo_m, "commit", "-m", "feat")
    _git(repo_m, "checkout", "main")
    (repo_m / "main.txt").write_text("main\n", encoding="utf-8")
    _git(repo_m, "add", "main.txt")
    _git(repo_m, "commit", "-m", "main")
    _git(repo_m, "merge", "--no-ff", "--no-commit", "feat")
    evil_tok = "gh" + "p_" + "EvilMergeLeakSecretValue998877"
    (repo_m / "evil_merge.txt").write_text(f"leak={evil_tok}\n", encoding="utf-8")
    _git(repo_m, "add", "evil_merge.txt")
    _git(repo_m, "commit", "-m", "evil merge commit")
    # Remove file in next commit — secret is STILL in merge commit history!
    _git(repo_m, "rm", "evil_merge.txt")
    _git(repo_m, "commit", "-m", "hide evil merge leak")
    merge_rep = scan_git_repository_outbound(repo_m)
    assert merge_rep["ok"] is False
    assert any(l["category"] == "GITHUB_TOKEN" for l in merge_rep["leaks"])

    # 6. Binary `.so` file MUST NEVER be corrupted by `scrub=True`, while strict UTF-8 file scrubs & forces recommit
    repo_s = tmp_path / "scrub_work"
    repo_s.mkdir()
    _git(repo_s, "init")
    _git(repo_s, "config", "user.name", "Test Dev")
    _git(repo_s, "config", "user.email", "test@users.noreply.github.com")
    fake_so_bytes = b"\x7fELF\x00\x01\x02" + ("gh" + "p_" + "BinaryPayloadNotText1234567890").encode("ascii") + b"\x00\xff\xfe"
    (repo_s / "native.so").write_bytes(fake_so_bytes)
    (repo_s / "note.txt").write_text("k=" + "gh" + "p_" + "ScrubMeSecretToken1234567890AB\n", encoding="utf-8")
    _git(repo_s, "add", "native.so", "note.txt")
    sc_rep = scan_git_repository_outbound(repo_s, scrub=True)
    assert sc_rep["ok"] is False
    assert sc_rep["status"] == "BLOCKED_OUTBOUND_DLP_SCRUBBED_RECOMMIT_REQUIRED"
    assert "note.txt" in sc_rep["scrubbed_files"]
    assert "native.so" not in sc_rep["scrubbed_files"]
    assert (repo_s / "native.so").read_bytes() == fake_so_bytes
    assert any(s["source"] == "native.so" and s["reason"] == "SKIPPED_BINARY_SUFFIX" for s in sc_rep["skipped_files"])

    # 6a. UTF-16 BOM text file with a secret MUST be decoded and caught (not silently skipped as binary!)
    repo_u16 = tmp_path / "utf16_work"
    repo_u16.mkdir()
    _git(repo_u16, "init")
    _git(repo_u16, "config", "user.name", "Test Dev")
    _git(repo_u16, "config", "user.email", "test@users.noreply.github.com")
    u16_tok = "gh" + "p_" + "Utf16SecretTokenLeak9876543210"
    (repo_u16 / "win_cfg.txt").write_bytes(f"token={u16_tok}\n".encode("utf-16"))
    _git(repo_u16, "add", "win_cfg.txt")
    u16_rep = scan_git_repository_outbound(repo_u16)
    assert u16_rep["ok"] is False
    assert any(l["source"] == "win_cfg.txt" and l["category"] == "GITHUB_TOKEN" for l in u16_rep["leaks"])

    # 6b. Deleting a `-- comment` line in a staged diff MUST NOT trigger false-positive leak
    repo_d = tmp_path / "diff_comment_work"
    repo_d.mkdir()
    _git(repo_d, "init")
    _git(repo_d, "config", "user.name", "Test Dev")
    _git(repo_d, "config", "user.email", "test@users.noreply.github.com")
    (repo_d / "q.sql").write_text("-- old comment\nSELECT 1;\n", encoding="utf-8")
    _git(repo_d, "add", "q.sql")
    _git(repo_d, "commit", "-m", "init sql")
    (repo_d / "q.sql").write_text("SELECT 2;\n", encoding="utf-8")
    _git(repo_d, "add", "q.sql")
    assert scan_git_repository_outbound(repo_d)["ok"] is True

    # 7. Worktree-safe hook installation MUST refuse symlinks, backup existing custom hook & pin sys.executable
    sym_repo = tmp_path / "sym_hook_work"
    sym_repo.mkdir()
    _git(sym_repo, "init")
    outside_target = tmp_path / "outside_file.sh"
    outside_target.write_text("#!/bin/sh\necho untouched\n", encoding="utf-8")
    (sym_repo / ".git" / "hooks" / "pre-push").symlink_to(outside_target)
    with pytest.raises(PermissionError):
        install_pre_push_hook(sym_repo)
    assert "untouched" in outside_target.read_text(encoding="utf-8")

    existing_hook = repo / ".git" / "hooks" / "pre-push"
    existing_hook.parent.mkdir(parents=True, exist_ok=True)
    existing_hook.write_text("#!/bin/sh\necho custom-hook\n", encoding="utf-8")
    hp = install_pre_push_hook(repo)
    assert hp.is_file() and (hp.stat().st_mode & 0o111) != 0
    backups = list(hp.parent.glob("pre-push.bak.*"))
    assert len(backups) == 1 and "custom-hook" in backups[0].read_text(encoding="utf-8")
    hook_txt = hp.read_text(encoding="utf-8")
    assert "--pre-push-stdin" in hook_txt and "--remote-name" in hook_txt and "PY_BIN=" in hook_txt
    rc = cli_main(["pre-push-scan", "--workspace", str(repo), "--json"])
    assert rc == 1
    assert json.loads(capsys.readouterr().out)["ok"] is False
