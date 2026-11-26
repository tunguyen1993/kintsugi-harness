#!/usr/bin/env python3
"""Reproducible real-world OSS security scanner benchmark.

Compares `kintsugi-rs` (zero-dependency Rust engine) against `ruff` (`--select S`)
and `bandit` (`-ll`, medium/high severity) on pinned public open-source repositories:

  1. pallets/flask        (src/flask)
  2. psf/requests         (src/requests)
  3. tiangolo/fastapi     (fastapi/ core and full 1,233-file repository)
  4. adeyosemanputra/pygoat (full OWASP deliberately vulnerable Python application)

Zero third-party Python dependencies (pure Python 3.9+ standard library).
Usage:
  python3 benchmarks/real_world_oss_benchmark.py --clone --bench-dir /tmp/kintsugi_real_bench \
      --out benchmarks/real_world_oss_benchmark_v3.json
"""

from __future__ import annotations

import argparse
import collections
import datetime
import json
import os
import platform
import shutil
import statistics
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


REPO_ROOT = Path(__file__).resolve().parent.parent

PINNED_TARGETS: List[Dict[str, str]] = [
    {
        "id": "flask_src",
        "repo": "pallets/flask",
        "url": "https://github.com/pallets/flask.git",
        "dir": "flask",
        "subpath": "src/flask",
        "commit": "49943b5a94413a530761350f04e896f76e8d620e",
        "kind": "production_oss",
    },
    {
        "id": "requests_src",
        "repo": "psf/requests",
        "url": "https://github.com/psf/requests.git",
        "dir": "requests",
        "subpath": "src/requests",
        "commit": "3c7baaa05ab4aa49cc819ce3a819d260de19c157",
        "kind": "production_oss",
    },
    {
        "id": "fastapi_core",
        "repo": "tiangolo/fastapi",
        "url": "https://github.com/tiangolo/fastapi.git",
        "dir": "fastapi",
        "subpath": "fastapi",
        "commit": "05e6df7e906c3decba377c37548019973f40bf15",
        "kind": "production_oss",
    },
    {
        "id": "fastapi_full",
        "repo": "tiangolo/fastapi",
        "url": "https://github.com/tiangolo/fastapi.git",
        "dir": "fastapi",
        "subpath": ".",
        "commit": "05e6df7e906c3decba377c37548019973f40bf15",
        "kind": "production_oss_large",
    },
    {
        "id": "owasp_pygoat",
        "repo": "adeyosemanputra/pygoat",
        "url": "https://github.com/adeyosemanputra/pygoat.git",
        "dir": "pygoat",
        "subpath": ".",
        "commit": "2aa4cc14f251e4a780e94e200aed6b36a5b15c21",
        "kind": "owasp_vulnerable_app",
    },
]


def _run_with_rusage(cmd: List[str], cwd: Optional[Path] = None) -> Tuple[int, bytes, bytes, float, float]:
    """Run subprocess and measure wall-clock ms and child Peak RSS MiB via os.wait4."""
    t0 = time.perf_counter()
    proc = subprocess.Popen(
        cmd,
        cwd=str(cwd) if cwd else None,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    assert proc.stdout is not None and proc.stderr is not None
    # Drain stdout/stderr cleanly using threads/selectors? Since outputs are <= a few MB,
    # communicate() would reap the child; instead read pipes concurrently then wait4.
    import selectors

    sel = selectors.DefaultSelector()
    sel.register(proc.stdout, selectors.EVENT_READ, data="out")
    sel.register(proc.stderr, selectors.EVENT_READ, data="err")
    out_chunks: List[bytes] = []
    err_chunks: List[bytes] = []
    while sel.get_map():
        for key, _ in sel.select():
            chunk = os.read(key.fd, 65536)
            if not chunk:
                sel.unregister(key.fileobj)
                key.fileobj.close()
            elif key.data == "out":
                out_chunks.append(chunk)
            else:
                err_chunks.append(chunk)
    sel.close()

    _, status, rusage = os.wait4(proc.pid, 0)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    if os.WIFEXITED(status):
        rc = os.WEXITSTATUS(status)
    elif os.WIFSIGNALED(status):
        rc = -os.WTERMSIG(status)
    else:
        rc = 1

    # macOS reports ru_maxrss in bytes; Linux reports KiB.
    if sys.platform == "darwin":
        rss_mib = rusage.ru_maxrss / (1024.0 * 1024.0)
    else:
        rss_mib = rusage.ru_maxrss / 1024.0
    return rc, b"".join(out_chunks), b"".join(err_chunks), elapsed_ms, rss_mib


def _ensure_repos_cloned(bench_dir: Path, do_clone: bool) -> Dict[str, str]:
    bench_dir.mkdir(parents=True, exist_ok=True)
    seen: Dict[str, str] = {}
    for spec in PINNED_TARGETS:
        repo_dir = bench_dir / spec["dir"]
        if spec["dir"] in seen:
            continue
        if not repo_dir.exists():
            if not do_clone:
                raise SystemExit(
                    f"Missing benchmark repo {repo_dir}. Re-run with --clone to fetch pinned commits."
                )
            subprocess.run(
                ["git", "clone", "--depth", "1", spec["url"], str(repo_dir)],
                check=True,
            )
            # Checkout exact pinned commit if shallow clone HEAD moved ahead.
            head = subprocess.check_output(
                ["git", "-C", str(repo_dir), "rev-parse", "HEAD"], text=True
            ).strip()
            if head != spec["commit"]:
                subprocess.run(
                    ["git", "-C", str(repo_dir), "fetch", "--depth", "1", "origin", spec["commit"]],
                    check=True,
                )
                subprocess.run(
                    ["git", "-C", str(repo_dir), "checkout", "--detach", spec["commit"]],
                    check=True,
                )
        head = subprocess.check_output(
            ["git", "-C", str(repo_dir), "rev-parse", "HEAD"], text=True
        ).strip()
        seen[spec["dir"]] = head
    return seen


def _count_source_stats(target_dir: Path) -> Dict[str, int]:
    py_files = 0
    total_lines = 0
    total_bytes = 0
    skip = {".git", "__pycache__", ".venv", "venv", "node_modules", "target"}
    for root, dirs, files in os.walk(target_dir):
        dirs[:] = [d for d in dirs if d not in skip]
        for name in files:
            if name.endswith(".py"):
                p = Path(root) / name
                if p.is_symlink():
                    continue
                py_files += 1
                raw = p.read_bytes()
                total_bytes += len(raw)
                total_lines += raw.count(b"\n")
    return {"py_files": py_files, "py_lines": total_lines, "py_bytes": total_bytes}


def _bench_cmd(cmd: List[str], runs: int, warmup: int) -> Dict[str, Any]:
    for _ in range(warmup):
        _run_with_rusage(cmd)
    times: List[float] = []
    rss_vals: List[float] = []
    last_out = b""
    last_err = b""
    last_rc = 0
    for _ in range(runs):
        rc, out, err, ms, rss = _run_with_rusage(cmd)
        times.append(ms)
        rss_vals.append(rss)
        last_rc, last_out, last_err = rc, out, err
    sorted_t = sorted(times)
    p95_idx = min(len(sorted_t) - 1, max(0, int(round(0.95 * (len(sorted_t) - 1)))))
    return {
        "exit_code": last_rc,
        "median_ms": round(statistics.median(times), 2),
        "min_ms": round(min(times), 2),
        "p95_ms": round(sorted_t[p95_idx], 2),
        "peak_rss_mib": round(max(rss_vals), 2),
        "stdout": last_out,
        "stderr": last_err,
    }


def _parse_kintsugi_scan(raw: bytes) -> Dict[str, Any]:
    data = json.loads(raw.decode("utf-8"))
    findings = data.get("findings", [])
    by_rule = collections.Counter(f.get("rule_id") or f.get("scar_id") for f in findings)
    return {
        "scanned_files": data.get("scanned_files", 0),
        "findings_count": len(findings),
        "by_rule": dict(sorted(by_rule.items())),
    }


def _parse_kintsugi_s3(raw: bytes) -> Dict[str, Any]:
    data = json.loads(raw.decode("utf-8"))
    return {
        "verdict": data.get("verdict", ""),
        "strict_verdict": data.get("strict_verdict", ""),
        "files_scanned": data.get("files_scanned", 0),
        "functions_scanned": data.get("total_functions", 0),
        "seams_total": data.get("total_seams", 0),
        "s3_proven": data.get("proven_s3_seams", 0),
        "s3_unproven": data.get("unproven_seams", 0),
        "s0_unguarded": data.get("unguarded_s0_seams", 0),
    }


def _parse_ruff(raw: bytes) -> Dict[str, Any]:
    data = json.loads(raw.decode("utf-8") or "[]")
    by_rule = collections.Counter(item.get("code", "?") for item in data)
    top_rules = dict(by_rule.most_common(12))
    return {
        "findings_count": len(data),
        "non_s101_count": sum(v for k, v in by_rule.items() if k != "S101"),
        "top_rules": top_rules,
    }


def _parse_bandit(raw: bytes) -> Dict[str, Any]:
    data = json.loads(raw.decode("utf-8") or "{}")
    results = data.get("results", [])
    by_rule = collections.Counter(item.get("test_id", "?") for item in results)
    return {
        "findings_count": len(results),
        "by_rule": dict(sorted(by_rule.items())),
    }


def _file_size_mib(path: Optional[str]) -> Optional[float]:
    if not path or not Path(path).exists():
        return None
    return round(Path(path).stat().st_size / (1024.0 * 1024.0), 2)


def _dir_size_mib(path: Path) -> float:
    total = 0
    for root, _, files in os.walk(path):
        for f in files:
            p = Path(root) / f
            if not p.is_symlink():
                try:
                    total += p.stat().st_size
                except OSError:
                    pass
    return round(total / (1024.0 * 1024.0), 2)


def _tool_version(cmd: List[str]) -> str:
    try:
        out = subprocess.check_output(cmd, stderr=subprocess.STDOUT, text=True).strip()
        return out.splitlines()[0] if out else "unknown"
    except Exception:
        return "unavailable"


def main() -> int:
    parser = argparse.ArgumentParser(description="Reproducible real-world OSS scanner benchmark.")
    parser.add_argument("--bench-dir", default="/tmp/kintsugi_real_bench", help="Directory containing cloned OSS repos")
    parser.add_argument("--clone", action="store_true", help="Shallow-clone missing pinned OSS repos")
    parser.add_argument(
        "--kintsugi-bin",
        default=str(REPO_ROOT / "target" / "release" / "kintsugi-rs"),
        help="Path to native kintsugi-rs binary",
    )
    parser.add_argument("--ruff-bin", default=shutil.which("ruff") or "", help="Optional path to ruff binary")
    parser.add_argument("--bandit-bin", default=shutil.which("bandit") or "", help="Optional path to bandit binary")
    parser.add_argument("--runs", type=int, default=5, help="Timed runs per tool per target")
    parser.add_argument("--warmup", type=int, default=1, help="Warmup runs per tool per target")
    parser.add_argument("--out", default="", help="Optional path to write JSON report")
    args = parser.parse_args()

    kintsugi_bin = args.kintsugi_bin
    if not Path(kintsugi_bin).is_file():
        raise SystemExit(f"kintsugi-rs binary not found at {kintsugi_bin}. Build with: cargo build --release --all-features")

    bench_dir = Path(args.bench_dir).resolve()
    actual_commits = _ensure_repos_cloned(bench_dir, args.clone)

    ruff_bin = args.ruff_bin if args.ruff_bin and Path(args.ruff_bin).is_file() else ""
    bandit_bin = args.bandit_bin if args.bandit_bin and Path(args.bandit_bin).is_file() else ""

    bandit_venv_mib: Optional[float] = None
    if bandit_bin:
        venv_root = Path(bandit_bin).resolve().parent.parent
        if (venv_root / "pyvenv.cfg").exists():
            bandit_venv_mib = _dir_size_mib(venv_root)

    tools_meta: Dict[str, Any] = {
        "kintsugi_rs": {
            "version": _tool_version([kintsugi_bin, "--version"]),
            "binary_size_mib": _file_size_mib(kintsugi_bin),
            "runtime_dependencies": 0,
            "invocation": "kintsugi-rs scan <target> --min-severity HIGH --format json",
        },
        "kintsugi_s3_audit": {
            "version": _tool_version([kintsugi_bin, "--version"]),
            "invocation": "kintsugi-rs s3-audit <target> --format json",
        },
    }
    if ruff_bin:
        tools_meta["ruff"] = {
            "version": _tool_version([ruff_bin, "--version"]),
            "binary_size_mib": _file_size_mib(ruff_bin),
            "invocation": "ruff check --select S --output-format json --no-cache <target>",
        }
    if bandit_bin:
        tools_meta["bandit"] = {
            "version": _tool_version([bandit_bin, "--version"]),
            "venv_size_mib": bandit_venv_mib,
            "invocation": "bandit -r -q -ll -f json <target>",
        }

    results: List[Dict[str, Any]] = []
    for spec in PINNED_TARGETS:
        target_path = (bench_dir / spec["dir"] / spec["subpath"]).resolve()
        stats = _count_source_stats(target_path)
        entry: Dict[str, Any] = {
            "id": spec["id"],
            "repo": spec["repo"],
            "commit": actual_commits[spec["dir"]],
            "pinned_commit": spec["commit"],
            "subpath": spec["subpath"],
            "kind": spec["kind"],
            "source_stats": stats,
            "tools": {},
        }

        # 1. kintsugi-rs scan (HIGH+)
        ks = _bench_cmd([kintsugi_bin, "scan", str(target_path), "--min-severity", "HIGH", "--format", "json"], args.runs, args.warmup)
        ks_parsed = _parse_kintsugi_scan(ks["stdout"])
        entry["tools"]["kintsugi_rs_scan"] = {
            "median_ms": ks["median_ms"],
            "min_ms": ks["min_ms"],
            "p95_ms": ks["p95_ms"],
            "peak_rss_mib": ks["peak_rss_mib"],
            **ks_parsed,
        }

        # 2. kintsugi-rs s3-audit (7-domain typed obligation prover)
        s3 = _bench_cmd([kintsugi_bin, "s3-audit", str(target_path), "--format", "json"], args.runs, args.warmup)
        s3_parsed = _parse_kintsugi_s3(s3["stdout"])
        entry["tools"]["kintsugi_rs_s3_audit"] = {
            "median_ms": s3["median_ms"],
            "min_ms": s3["min_ms"],
            "p95_ms": s3["p95_ms"],
            "peak_rss_mib": s3["peak_rss_mib"],
            **s3_parsed,
        }

        # 3. ruff --select S (optional)
        if ruff_bin:
            rf = _bench_cmd([ruff_bin, "check", "--select", "S", "--output-format", "json", "--no-cache", str(target_path)], args.runs, args.warmup)
            rf_parsed = _parse_ruff(rf["stdout"])
            entry["tools"]["ruff_select_S"] = {
                "median_ms": rf["median_ms"],
                "min_ms": rf["min_ms"],
                "p95_ms": rf["p95_ms"],
                "peak_rss_mib": rf["peak_rss_mib"],
                **rf_parsed,
            }

        # 4. bandit -r -q -ll (optional)
        if bandit_bin:
            bd = _bench_cmd([bandit_bin, "-r", "-q", "-ll", "-f", "json", str(target_path)], args.runs, args.warmup)
            bd_parsed = _parse_bandit(bd["stdout"])
            entry["tools"]["bandit_ll"] = {
                "median_ms": bd["median_ms"],
                "min_ms": bd["min_ms"],
                "p95_ms": bd["p95_ms"],
                "peak_rss_mib": bd["peak_rss_mib"],
                **bd_parsed,
            }
            if ks["median_ms"] > 0:
                entry["speedup_kintsugi_vs_bandit_x"] = round(bd["median_ms"] / ks["median_ms"], 2)

        results.append(entry)

    report = {
        "schema_version": "1.0",
        "benchmark_name": "kintsugi_real_world_oss_head_to_head",
        "generated_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "environment": {
            "os": platform.system(),
            "arch": platform.machine(),
            "python_version": platform.python_version(),
            "cpu_count": os.cpu_count(),
            "runs_per_target": args.runs,
            "warmup_runs": args.warmup,
        },
        "caveats": [
            "Tools have different rule scopes: kintsugi-rs runs 36 built-in multi-language AI-agent security rules (incl. prompt injection & Trojan Source Bidi) plus a 7-domain typed obligation prover (s3-audit); ruff --select S runs flake8-bandit Python AST checks (including S101 assert checks); bandit -ll runs Python AST security checks at medium/high severity.",
            "All latencies are measured end-to-end subprocess wall-clock times (median of 5 runs after 1 warmup) with child Peak RSS measured via POSIX os.wait4.",
        ],
        "tools": tools_meta,
        "targets": results,
    }

    encoded = json.dumps(report, indent=2) + "\n"
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(encoded, encoding="utf-8")
        print(f"Wrote benchmark report to {out_path}")
    else:
        sys.stdout.write(encoded)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
