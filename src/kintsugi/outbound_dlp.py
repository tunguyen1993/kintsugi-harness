"""Generic Apache-2.0 Outbound GitHub Pre-Push DLP & Secret-Stripping Firewall (`kintsugi.outbound_dlp`).

Fail-closed repository DLP scanner inspecting:
- Tracked files (`git -c core.quotepath=false ls-files -z`)
- Staged diffs & paths (`git -c core.quotepath=false diff --cached`)
- Unpushed commit patches, commit messages, AND touched/deleted file paths (supporting exact git
  `pre-push` stdin `<local_ref> <local_sha> <remote_ref> <remote_sha>` ref ranges, `@{u}..HEAD`,
  and automatic `HEAD --not --remotes` fallback for branches without upstream configured!)

Fails closed on non-git directories, git command failures, timeouts, losslessly decoded non-ASCII
sensitive filenames (`-c core.quotepath=false -z`), encrypted/unencrypted PEM private keys,
API/GitHub/AWS/Stripe/JWT tokens, high-entropy secrets, RFC1918 IPv4 addresses, and local
workstation paths. Safely skips binary/oversized files and never overwrites non-UTF-8 binaries.
"""

from __future__ import annotations

import os
import re
import shlex
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from kintsugi.paranoid_core import shannon_entropy as _shannon_entropy

# Catches unencrypted, PKCS#8 encrypted, OpenSSL traditional encrypted (Proc-Type/DEK-Info), DSA, EC, RSA, OpenSSH PEM blocks
REAL_PEM_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PRIVATE )?PRIVATE KEY-----(?:\r?\n|\\n)"
    r"[\s\S]{24,8192}?-----END (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PRIVATE )?PRIVATE KEY-----"
)

GENERIC_SECRET_PATTERNS: Tuple[Tuple[str, re.Pattern[str], str], ...] = (
    ("PRIVATE_KEY_PEM", REAL_PEM_PRIVATE_KEY_RE, "<REDACTED_PRIVATE_KEY_PEM>"),
    ("OPENAI_OR_ANTHROPIC_KEY", re.compile(r"\bsk-(?!proj-EXAMPLE_PLACEHOLDER)[A-Za-z0-9_-]{16,}\b"), "<REDACTED_API_KEY>"),
    ("GITHUB_TOKEN", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_" + r"pat_[A-Za-z0-9_]{22,})\b"), "<REDACTED_GITHUB_TOKEN>"),
    ("AWS_ACCESS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "<REDACTED_AWS_KEY>"),
    ("STRIPE_LIVE_KEY", re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b"), "<REDACTED_STRIPE_KEY>"),
    ("GOOGLE_OR_SLACK_TOKEN", re.compile(r"\b(?:AIza[0-9A-Za-z_-]{30,}|xox[baprs]-[0-9A-Za-z-]{16,})\b"), "<REDACTED_API_TOKEN>"),
    ("JWT_BEARER_TOKEN", re.compile(r"\beyJ[A-Za-z0-9_-]{15,}\.eyJ[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{15,}\b"), "<REDACTED_JWT_TOKEN>"),
    ("PRIVATE_RFC1918_IPV4", re.compile(r"\b(?:192\.168\.\d{1,3}\.\d{1,3}|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3})\b"), "203.0.113.1"),
    ("LOCAL_USER_PATH", re.compile(r"(?:/Users/[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*|[A-Za-z]:\\Users\\[A-Za-z0-9._-]+(?:\\[A-Za-z0-9._-]+)*)"), "/workspace/project"),
)

SENSITIVE_FILE_PATH_RE = re.compile(
    r"(?:^|/)(?:\.env(?:\..+)?|.*\.(?:pem|key|p12|pfx|keystore)|.*(?:secret|credential|wallet_key|private_key).*)$",
    re.IGNORECASE,
)

HIGH_ENTROPY_ASSIGNMENT_RE = re.compile(
    r"""(?ix)(?:key|token|secret|password|passwd)["']?\s*[:=]\s*["']([A-Za-z0-9_!@#$%^&*+=-]{16,128})["']"""
)
SAFE_PLACEHOLDER_RE = re.compile(
    r"(?:EXAMPLE_PLACEHOLDER|YOUR_API_KEY|YOUR_FREE_KEY|REDACTED|0{12,})|^(?:[a-z]+(?:_[a-z]+){1,6}|[A-Z]+(?:_[A-Z]+){1,6})$",
    re.IGNORECASE,
)
_BINARY_SUFFIXES = frozenset({
    ".png", ".jpg", ".jpeg", ".gif", ".ico", ".webp", ".bmp", ".svgz",
    ".zip", ".tar", ".gz", ".bz2", ".xz", ".7z", ".whl", ".egg", ".jar", ".war", ".class",
    ".kpack", ".rlib", ".wasm", ".pdf", ".xlsx", ".xls", ".docx", ".pptx",
    ".so", ".dylib", ".dll", ".exe", ".bin", ".o", ".a", ".lib", ".node", ".pyd",
    ".pyc", ".pyo", ".db", ".sqlite", ".sqlite3", ".woff", ".woff2", ".ttf", ".otf", ".eot",
})
MAX_SCAN_FILE_BYTES = 2 * 1024 * 1024  # 2 MiB cap per tracked text file
_HOOK_MANAGED_MARKER = "# KINTSUGI_OUTBOUND_DLP_HOOK"
_HEX_SHA_RE = re.compile(r"^[0-9a-fA-F]{40,64}$")
_SAFE_REMOTE_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")


def _is_utf16_bom(raw: bytes) -> bool:
    return raw.startswith((b"\xff\xfe", b"\xfe\xff")) and not raw.startswith(b"\xff\xfe\x00\x00")


def _is_binary_bytes(raw: bytes) -> bool:
    """Detect binary payloads by NUL bytes in the leading 8 KiB (UTF-16 BOM text files are NOT treated as binary)."""
    if _is_utf16_bom(raw):
        return False
    return b"\x00" in raw[:8192]


def _extract_diff_added_and_headers(raw_diff: str) -> str:
    """Extract ONLY commit headers/messages and newly added (`+`) hunk lines; ignore all deleted (`-`) lines including `-- comments`."""
    kept: List[str] = []
    in_hunk = False
    for ln in raw_diff.splitlines():
        if ln.startswith("diff --git ") or ln.startswith("commit "):
            in_hunk = False
            kept.append(ln)
            continue
        if ln.startswith("@@ "):
            in_hunk = True
            continue
        if in_hunk:
            if ln.startswith("+"):
                kept.append(ln[1:])
            # Skip deleted (`-`, including `-- comment`) and unchanged context lines
        else:
            if not ln.startswith("--- ") and not ln.startswith("+++ ") and not ln.startswith("index "):
                kept.append(ln)
    return "\n".join(kept)


def scan_text_for_secrets(text: str) -> List[Dict[str, str]]:
    """Return list of secret/privacy findings in `text` (empty list means clean)."""
    if not text:
        return []
    findings: List[Dict[str, str]] = []
    for cat, pat, _ in GENERIC_SECRET_PATTERNS:
        m = pat.search(text)
        if m:
            findings.append({"category": cat, "snippet": m.group(0)[:40]})
    low = text.lower()
    if any(k in low for k in ("key", "token", "secret", "pass")):
        for m in HIGH_ENTROPY_ASSIGNMENT_RE.finditer(text):
            cand = m.group(1)
            if SAFE_PLACEHOLDER_RE.search(cand):
                continue
            digits = sum(1 for c in cand if c.isdigit())
            if digits < 2 and not (any(c.isupper() for c in cand) and any(c.islower() for c in cand) and digits >= 1):
                continue
            ent = _shannon_entropy(cand)
            if ent >= 3.30:
                findings.append({"category": "HIGH_ENTROPY_SECRET", "snippet": f"{m.group(0)[:40]} (H={ent:.2f})"})
                break
    return findings


def scrub_sensitive_text(text: str) -> Tuple[str, List[str]]:
    """Redact detected secrets, private IPs, and local workstation paths from `text`."""
    if not text:
        return text, []
    out = text
    cats: List[str] = []
    for cat, pat, repl in GENERIC_SECRET_PATTERNS:
        if pat.search(out):
            out = pat.sub(repl, out)
            cats.append(cat)
    return out, cats


def _run_git(repo: Path, args: Sequence[str], timeout: int = 15) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        ["git", "-C", str(repo), "-c", "core.quotepath=false", *args],
        capture_output=True,
        timeout=timeout,
        check=False,
    )


def _is_zero_sha(sha: str) -> bool:
    return bool(sha) and set(sha) == {"0"} and len(sha) in (40, 64)


def _resolve_unpushed_rev_specs(
    repo: Path,
    pre_push_refs: Optional[Sequence[str]] = None,
    remote_name: Optional[str] = None,
) -> Tuple[List[List[str]], List[str], List[Dict[str, str]]]:
    """Determine exact git revision ranges & pushed local SHAs (fail closed on malformed pre-push stdin)."""
    specs: List[List[str]] = []
    pushed_shas: List[str] = []
    errors: List[Dict[str, str]] = []

    scoped_remotes_arg: Optional[str] = "--remotes"
    if remote_name:
        rname = remote_name.strip()
        if _SAFE_REMOTE_NAME_RE.match(rname):
            chk = _run_git(repo, ["remote", "get-url", rname], timeout=5)
            scoped_remotes_arg = f"--remotes={rname}" if chk.returncode == 0 else None
        else:
            # Direct URL push (not a configured remote name): audit all commits reachable from local_sha!
            scoped_remotes_arg = None

    if pre_push_refs is not None:
        for raw_line in pre_push_refs:
            line = raw_line.strip()
            if not line:
                continue
            parts = line.split()
            if len(parts) != 4 or not _HEX_SHA_RE.match(parts[1]) or not _HEX_SHA_RE.match(parts[3]):
                errors.append({"source": "pre_push_stdin", "category": "MALFORMED_PRE_PUSH_REF", "snippet": line[:80]})
                continue
            local_sha, remote_sha = parts[1], parts[3]
            if _is_zero_sha(local_sha):
                continue  # remote ref deletion
            pushed_shas.append(local_sha)
            if _is_zero_sha(remote_sha):
                specs.append([local_sha, "--not", scoped_remotes_arg] if scoped_remotes_arg else [local_sha])
            else:
                specs.append([f"{remote_sha}..{local_sha}"])
        return specs, pushed_shas, errors

    # Non-hook invocation: prefer @{u}..HEAD if upstream exists, else HEAD --not --remotes
    up = _run_git(repo, ["rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{u}"], timeout=5)
    if up.returncode == 0 and up.stdout.strip():
        specs.append(["@{u}..HEAD"])
    else:
        has_head = _run_git(repo, ["rev-parse", "--verify", "HEAD"], timeout=5)
        if has_head.returncode == 0:
            specs.append(["HEAD", "--not", scoped_remotes_arg] if scoped_remotes_arg else ["HEAD"])
    return specs, pushed_shas, errors


def scan_git_repository_outbound(
    repo_root: Path,
    scrub: bool = False,
    pre_push_refs: Optional[Sequence[str]] = None,
    remote_name: Optional[str] = None,
) -> Dict[str, Any]:
    """Fail-closed audit of tracked files, staged diff/paths, AND unpushed commit history (including merge commits via `-m`)."""
    repo = repo_root.resolve()
    if not repo.is_dir():
        return {"ok": False, "status": "BLOCKED_NOT_A_GIT_REPO", "files_audited": 0, "scrubbed_files": [], "leak_count": 1, "leaks": [{"source": str(repo), "category": "GIT_ERROR", "snippet": "Directory does not exist"}]}

    try:
        top = _run_git(repo, ["rev-parse", "--is-inside-work-tree"], timeout=5)
        if top.returncode != 0 or top.stdout.strip() != b"true":
            return {"ok": False, "status": "BLOCKED_NOT_A_GIT_REPO", "files_audited": 0, "scrubbed_files": [], "leak_count": 1, "leaks": [{"source": str(repo), "category": "GIT_ERROR", "snippet": "Not inside a git work tree"}]}

        leaks: List[Dict[str, str]] = []
        scrubbed_files: List[str] = []
        skipped_files: List[Dict[str, str]] = []

        p_ls = _run_git(repo, ["ls-files", "-z"], timeout=10)
        if p_ls.returncode != 0:
            return {"ok": False, "status": "BLOCKED_GIT_CMD_FAILED", "files_audited": 0, "scrubbed_files": [], "skipped_files": [], "leak_count": 1, "leaks": [{"source": "git ls-files", "category": "GIT_ERROR", "snippet": p_ls.stderr.decode("utf-8", "replace")[:80]}]}
        rel_files = [x for x in p_ls.stdout.decode("utf-8", "surrogateescape").split("\0") if x]

        for rel in rel_files:
            if SENSITIVE_FILE_PATH_RE.search(rel):
                leaks.append({"source": rel, "category": "SENSITIVE_FILE_PATH", "snippet": rel})
                continue
            fp = repo / rel
            if fp.is_symlink():
                try:
                    target = os.readlink(fp)
                except OSError as exc:
                    leaks.append({"source": rel, "category": "UNREADABLE_TRACKED_FILE", "snippet": str(exc)[:80]})
                    continue
                if SENSITIVE_FILE_PATH_RE.search(target):
                    leaks.append({"source": rel, "category": "SENSITIVE_FILE_PATH", "snippet": target[:80]})
                for h in scan_text_for_secrets(target):
                    leaks.append({"source": rel, **h})
                continue
            if not fp.is_file():
                continue
            if fp.suffix.lower() in _BINARY_SUFFIXES:
                skipped_files.append({"source": rel, "reason": "SKIPPED_BINARY_SUFFIX"})
                continue
            try:
                fsize = fp.stat().st_size
                if fsize > MAX_SCAN_FILE_BYTES:
                    skipped_files.append({"source": rel, "reason": f"SKIPPED_OVERSIZED:{fsize}"})
                    continue
                raw_bytes = fp.read_bytes()
            except OSError as exc:
                leaks.append({"source": rel, "category": "UNREADABLE_TRACKED_FILE", "snippet": str(exc)[:80]})
                continue
            if _is_binary_bytes(raw_bytes):
                skipped_files.append({"source": rel, "reason": "SKIPPED_BINARY_CONTENT"})
                continue
            strict_utf8 = True
            if _is_utf16_bom(raw_bytes):
                strict_utf8 = False  # Scan UTF-16 secrets cleanly, but never overwrite as UTF-8
                txt = raw_bytes.decode("utf-16", errors="replace")
            else:
                try:
                    txt = raw_bytes.decode("utf-8")
                except UnicodeDecodeError:
                    strict_utf8 = False
                    txt = raw_bytes.decode("utf-8", errors="replace")
            hits = scan_text_for_secrets(txt)
            if hits and scrub and strict_utf8:
                # Never mutate non-UTF-8 or binary files; only redact strict UTF-8 text files
                new_txt, _ = scrub_sensitive_text(txt)
                if new_txt != txt:
                    fp.write_text(new_txt, encoding="utf-8")
                    scrubbed_files.append(rel)
                    hits = scan_text_for_secrets(new_txt)
            for h in hits:
                leaks.append({"source": rel, **h})
                if not scrub and len(leaks) >= 20:
                    break
            if not scrub and len(leaks) >= 20:
                break

        # Staged paths & staged diff
        if len(leaks) < 20:
            p_st = _run_git(repo, ["diff", "--cached", "--name-only", "-z"], timeout=5)
            if p_st.returncode != 0:
                leaks.append({"source": "staged_files", "category": "GIT_ERROR", "snippet": "git diff --cached --name-only failed"})
            else:
                for sp in (x for x in p_st.stdout.decode("utf-8", "surrogateescape").split("\0") if x):
                    if SENSITIVE_FILE_PATH_RE.search(sp):
                        leaks.append({"source": "staged_file", "category": "SENSITIVE_FILE_PATH", "snippet": sp})
            p_sd = _run_git(repo, ["diff", "--cached", "--no-color"], timeout=15)
            if p_sd.returncode != 0:
                leaks.append({"source": "staged_diff", "category": "GIT_ERROR", "snippet": "git diff --cached failed"})
            elif p_sd.stdout:
                added = _extract_diff_added_and_headers(p_sd.stdout.decode("utf-8", "replace"))
                for h in scan_text_for_secrets(added):
                    leaks.append({"source": "staged_diff", **h})

        # Unpushed commits (including merge commits via `-m` + full pushed tree filenames via `ls-tree`)
        if len(leaks) < 20:
            rev_specs, pushed_shas, ref_errors = _resolve_unpushed_rev_specs(
                repo, pre_push_refs=pre_push_refs, remote_name=remote_name
            )
            leaks.extend(ref_errors)
            for lsha in pushed_shas:
                p_tree = _run_git(repo, ["ls-tree", "-r", "--name-only", "-z", lsha], timeout=10)
                if p_tree.returncode != 0:
                    leaks.append({"source": "pushed_tree", "category": "GIT_ERROR", "snippet": p_tree.stderr.decode("utf-8", "replace")[:80]})
                    continue
                for tp in (x for x in p_tree.stdout.decode("utf-8", "surrogateescape").split("\0") if x):
                    if SENSITIVE_FILE_PATH_RE.search(tp):
                        leaks.append({"source": "pushed_tree_file", "category": "SENSITIVE_FILE_PATH", "snippet": tp})
            for rspec in rev_specs:
                p_nm = _run_git(repo, ["log", *rspec, "-m", "--name-only", "--pretty=format:", "-z"], timeout=15)
                if p_nm.returncode != 0:
                    leaks.append({"source": "unpushed_commits", "category": "GIT_ERROR", "snippet": p_nm.stderr.decode("utf-8", "replace")[:80]})
                    continue
                for cp in (x.strip() for x in p_nm.stdout.decode("utf-8", "surrogateescape").replace("\n", "\0").split("\0") if x.strip()):
                    if SENSITIVE_FILE_PATH_RE.search(cp):
                        leaks.append({"source": "unpushed_commit_file", "category": "SENSITIVE_FILE_PATH", "snippet": cp})
                p_log = _run_git(repo, ["log", *rspec, "-m", "-p", "--no-color"], timeout=20)
                if p_log.returncode != 0:
                    leaks.append({"source": "unpushed_commits", "category": "GIT_ERROR", "snippet": p_log.stderr.decode("utf-8", "replace")[:80]})
                    continue
                if p_log.stdout:
                    added = _extract_diff_added_and_headers(p_log.stdout.decode("utf-8", "replace"))
                    for h in scan_text_for_secrets(added):
                        leaks.append({"source": "unpushed_commits", **h})
    except (OSError, subprocess.SubprocessError) as exc:
        return {"ok": False, "status": "BLOCKED_GIT_SUBPROCESS_ERROR", "files_audited": 0, "scrubbed_files": [], "leak_count": 1, "leaks": [{"source": "git", "category": "GIT_ERROR", "snippet": str(exc)[:100]}]}

    if scrubbed_files:
        return {
            "ok": False,
            "status": "BLOCKED_OUTBOUND_DLP_SCRUBBED_RECOMMIT_REQUIRED",
            "files_audited": len(rel_files),
            "scrubbed_files": scrubbed_files,
            "skipped_files": skipped_files,
            "leak_count": len(leaks),
            "leaks": leaks[:20],
        }

    ok = len(leaks) == 0
    return {
        "ok": ok,
        "status": "PASS_OUTBOUND_DLP_CLEAN" if ok else "BLOCKED_OUTBOUND_SECRET_LEAK",
        "files_audited": len(rel_files),
        "scrubbed_files": scrubbed_files,
        "skipped_files": skipped_files,
        "leak_count": len(leaks),
        "leaks": leaks[:20],
    }


def install_pre_push_hook(repo_root: Path) -> Path:
    """Install a worktree-safe fail-closed `.git/hooks/pre-push` hook, refusing symlinks, backing up any existing hook & pinning `sys.executable`."""
    repo = repo_root.resolve()
    p = _run_git(repo, ["rev-parse", "--git-path", "hooks/pre-push"], timeout=5)
    if p.returncode != 0 or not p.stdout.strip():
        raise ValueError(f"Target is not a valid git repository: {repo}")
    raw_hp = Path(p.stdout.decode("utf-8", "surrogateescape").strip())
    hook_path = raw_hp if raw_hp.is_absolute() else (repo / raw_hp)
    hook_path.parent.mkdir(parents=True, exist_ok=True)
    if hook_path.is_symlink():
        raise PermissionError(f"SECURITY_SYMLINK_REFUSED: Refusing to overwrite symlinked hook: {hook_path}")
    if hook_path.exists():
        existing_txt = hook_path.read_text(encoding="utf-8", errors="replace")
        if _HOOK_MANAGED_MARKER not in existing_txt:
            backup_path = hook_path.with_name(f"pre-push.bak.{int(time.time())}")
            shutil.copy2(str(hook_path), str(backup_path))
    py_exe = shlex.quote(sys.executable or "python3")
    script = (
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        f"{_HOOK_MANAGED_MARKER}\n"
        f'PY_BIN={py_exe}\n'
        'if [ ! -x "$PY_BIN" ]; then PY_BIN="python3"; fi\n'
        'exec "$PY_BIN" -m kintsugi pre-push-scan --pre-push-stdin --remote-name "${1:-}" --workspace "$(git rev-parse --show-toplevel)"\n'
    )
    hook_path.write_text(script, encoding="utf-8")
    os.chmod(hook_path, 0o755)
    return hook_path
