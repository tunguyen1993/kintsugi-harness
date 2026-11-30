#!/usr/bin/env python3
"""Generate or verify `cloud-sandbox/manifest.json` SHA-256 digests cleanly.

Usage:
  python3 scripts/refresh_manifest.py                  # Refresh from live working tree
  python3 scripts/refresh_manifest.py --from-git-head  # Refresh strictly from committed git HEAD blobs
  python3 scripts/refresh_manifest.py --check          # CI gate: exit 1 if manifest.json is stale
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path
from typing import Dict

REPO_ROOT = Path(__file__).resolve().parent.parent
MANIFEST_PATH = REPO_ROOT / "cloud-sandbox" / "manifest.json"
SKIP_SANDBOX_NAMES = frozenset({"manifest.json", ".DS_Store", ".kintsugi_sandbox_install.json"})


def compute_files_map_live(repo_root: Path = REPO_ROOT) -> Dict[str, str]:
    sandbox_dir = repo_root / "cloud-sandbox"
    src_dir = repo_root / "src" / "kintsugi"
    files_map: Dict[str, str] = {}
    for p in sorted(sandbox_dir.rglob("*")):
        if not p.is_file() or "__pycache__" in p.parts or p.name in SKIP_SANDBOX_NAMES:
            continue
        rel = p.relative_to(sandbox_dir).as_posix()
        files_map[rel] = hashlib.sha256(p.read_bytes()).hexdigest()
    for p in sorted(src_dir.rglob("*.py")):
        if "__pycache__" in p.parts or p.name == ".DS_Store":
            continue
        rel = p.relative_to(repo_root).as_posix()
        files_map[rel] = hashlib.sha256(p.read_bytes()).hexdigest()
    return dict(sorted(files_map.items()))


def compute_files_map_git_head(repo_root: Path = REPO_ROOT) -> Dict[str, str]:
    ls = subprocess.run(
        ["git", "-C", str(repo_root), "-c", "core.quotepath=false", "ls-tree", "-r", "--name-only", "-z", "HEAD"],
        capture_output=True,
        check=True,
    ).stdout
    files_map: Dict[str, str] = {}
    for rel in sorted(x for x in ls.decode("utf-8", "surrogateescape").split("\0") if x):
        if rel.startswith("cloud-sandbox/"):
            sub = rel[len("cloud-sandbox/"):]
            if sub in SKIP_SANDBOX_NAMES or "__pycache__" in sub.split("/"):
                continue
            blob = subprocess.run(
                ["git", "-C", str(repo_root), "show", f"HEAD:{rel}"], capture_output=True, check=True
            ).stdout
            files_map[sub] = hashlib.sha256(blob).hexdigest()
        elif rel.startswith("src/kintsugi/") and rel.endswith(".py") and "__pycache__" not in rel.split("/"):
            blob = subprocess.run(
                ["git", "-C", str(repo_root), "show", f"HEAD:{rel}"], capture_output=True, check=True
            ).stdout
            files_map[rel] = hashlib.sha256(blob).hexdigest()
    return dict(sorted(files_map.items()))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Refresh or verify cloud-sandbox/manifest.json SHA-256 pins")
    parser.add_argument("--check", action="store_true", help="Exit 1 if manifest.json does not match computed hashes")
    parser.add_argument("--from-git-head", action="store_true", help="Compute hashes from committed git HEAD blobs")
    args = parser.parse_args(argv)

    cur = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    computed = compute_files_map_git_head(REPO_ROOT) if args.from_git_head else compute_files_map_live(REPO_ROOT)

    if args.check:
        existing = cur.get("files") or {}
        missing = sorted(set(computed) - set(existing))
        extra = sorted(set(existing) - set(computed))
        changed = sorted(k for k in (set(computed) & set(existing)) if computed[k] != existing[k])
        count_ok = cur.get("total_files") == len(computed)
        if missing or extra or changed or not count_ok:
            print(
                json.dumps(
                    {
                        "ok": False,
                        "status": "MANIFEST_DRIFT_DETECTED",
                        "missing": missing,
                        "extra": extra,
                        "changed": changed,
                        "hint": "Run: python3 scripts/refresh_manifest.py",
                    },
                    indent=2,
                )
            )
            return 1
        print(json.dumps({"ok": True, "status": "MANIFEST_IN_SYNC", "total_files": len(computed)}, indent=2))
        return 0

    cur["files"] = computed
    cur["total_files"] = len(computed)
    MANIFEST_PATH.write_text(json.dumps(cur, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps({"ok": True, "status": "MANIFEST_REFRESHED", "total_files": len(computed)}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
