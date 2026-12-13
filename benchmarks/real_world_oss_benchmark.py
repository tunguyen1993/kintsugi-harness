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
import selectors
import shutil
import statistics
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple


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


def _run_with_rusage(
    cmd: List[str], cwd: Optional[Path] = None, timeout: float = 120.0,
) -> Tuple[int, bytes, bytes, float, float]:
    """Drain both pipes before wait4 so each RSS measurement belongs to this child."""
    t0 = time.perf_counter()
    out, err = bytearray(), bytearray()
    with subprocess.Popen(cmd, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
        try:
            with selectors.DefaultSelector() as sel:
                sel.register(proc.stdout, selectors.EVENT_READ, out)
                sel.register(proc.stderr, selectors.EVENT_READ, err)
                while sel.get_map():
                    remaining = timeout - (time.perf_counter() - t0)
                    if remaining <= 0:
                        raise subprocess.TimeoutExpired(cmd, timeout)
                    for key, _ in sel.select(remaining):
                        chunk = os.read(key.fd, 65536)
                        if chunk:
                            key.data.extend(chunk)
                        else:
                            sel.unregister(key.fileobj)
            # A child may close both streams and keep running.
            while True:
                pid, status, rusage = os.wait4(proc.pid, os.WNOHANG)
                if pid:
                    proc.returncode = os.waitstatus_to_exitcode(status)
                    break
                if time.perf_counter() - t0 >= timeout:
                    raise subprocess.TimeoutExpired(cmd, timeout)
                time.sleep(0.001)
        finally:
            if proc.returncode is None:
                proc.kill()
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    # macOS reports ru_maxrss in bytes; Linux reports KiB.
    if sys.platform == "darwin":
        rss_mib = rusage.ru_maxrss / (1024.0 * 1024.0)
    else:
        rss_mib = rusage.ru_maxrss / 1024.0
    return proc.returncode, bytes(out), bytes(err), elapsed_ms, rss_mib


def _ensure_repos_cloned(bench_dir: Path, do_clone: bool) -> Dict[str, str]:
    bench_dir.mkdir(parents=True, exist_ok=True)
    seen: Dict[str, str] = {}
    for spec in PINNED_TARGETS:
        repo_dir = bench_dir / spec["dir"]
        pin = spec["commit"]
        if spec["dir"] in seen:
            if seen[spec["dir"]] != pin:
                raise SystemExit(f"Conflicting commits for {repo_dir}")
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
        git = ["git", "-C", str(repo_dir)]
        root = subprocess.check_output(git + ["rev-parse", "--show-toplevel"], text=True).strip()
        if Path(root).resolve() != repo_dir.resolve():
            raise SystemExit(f"Expected a repository root at {repo_dir}")
        status = git + ["status", "--porcelain", "--untracked-files=all"]
        if subprocess.check_output(status):
            raise SystemExit(f"Refusing to benchmark dirty working tree: {repo_dir}")
        rev = git + ["rev-parse", "HEAD"]
        head = subprocess.check_output(rev, text=True).strip()
        if head != pin:
            if subprocess.run(git + ["cat-file", "-e", pin + "^{commit}"], stderr=subprocess.DEVNULL).returncode:
                subprocess.run(git + ["fetch", "--depth", "1", "origin", pin], check=True)
            subprocess.run(git + ["checkout", "--detach", "--no-overwrite-ignore", pin], check=True)
            head = subprocess.check_output(rev, text=True).strip()
            if head != pin or subprocess.check_output(status):
                raise SystemExit(f"Expected clean checkout of {pin} at {repo_dir}")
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


Parser = Callable[[bytes], Dict[str, Any]]


def _tool_run(cmd: List[str], parse: Parser) -> Dict[str, Any]:
    try:
        rc, out, _, ms, rss = _run_with_rusage(cmd)
    except (subprocess.TimeoutExpired, TimeoutError):
        return {"status": "TIMEOUT", "exit_code": None}
    except OSError as exc:
        return {"status": "TOOL_ERROR", "exit_code": None, "error": str(exc)}
    if rc not in (0, 1):
        return {"status": "TOOL_ERROR", "exit_code": rc}
    try:
        parsed = parse(out)
        # HIGH+ scan, Ruff and Bandit exit 1 for findings. S3 uses its verdict.
        if "findings_count" in parsed:
            expected_rc = int(parsed["findings_count"] > 0)
        else:
            expected_rc = int(parsed["verdict"] != "PASS_S3_LOCKED")
        if rc != expected_rc:
            raise ValueError("exit code contradicts JSON result")
    except (ValueError, KeyError, TypeError, RecursionError) as exc:
        return {"status": "INVALID_OUTPUT", "exit_code": rc, "error": str(exc)}
    except RuntimeError as exc:
        return {"status": "TOOL_ERROR", "exit_code": rc, "error": str(exc)}
    return {"status": "SUCCESS", "exit_code": rc, "elapsed_ms": ms, "peak_rss_mib": rss, **parsed}


def _bench_cmd(cmd: List[str], runs: int, warmup: int, parse: Parser) -> Dict[str, Any]:
    warmups = [_tool_run(cmd, parse) for _ in range(warmup)]
    samples = [_tool_run(cmd, parse) for _ in range(runs)]
    valid = [s for s in samples if s["status"] == "SUCCESS"]
    summary = {"runs": samples, "warmups": warmups, "successful_runs": len(valid)}
    if not valid:
        return {**summary, **samples[-1]}
    times = sorted(s["elapsed_ms"] for s in valid)
    latest = valid[-1].copy()
    del latest["elapsed_ms"]
    return {
        **summary,
        **latest,
        "median_ms": round(statistics.median(times), 2),
        "min_ms": round(times[0], 2),
        "p95_ms": round(times[round(0.95 * (len(times) - 1))], 2),
        "peak_rss_mib": round(max(s["peak_rss_mib"] for s in valid), 2),
    }


def _tool_json(raw: bytes) -> Any:
    # Duplicate keys can turn a nonempty results array into an empty one.
    def unique_object(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
        obj = dict(pairs)
        if len(obj) != len(pairs):
            raise ValueError("duplicate JSON key")
        return obj

    def invalid_number(value: str) -> None:
        raise ValueError(f"invalid JSON number: {value}")

    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object, parse_constant=invalid_number)


def _rule_counts(items: Any, *keys: str) -> collections.Counter:
    if not isinstance(items, list):
        raise ValueError("expected a list of findings")
    counts = collections.Counter()
    for item in items:
        if not isinstance(item, dict):
            raise ValueError("expected a finding object")
        rule = next((item[k] for k in keys if item.get(k)), None)
        if not isinstance(rule, str) or not rule.strip():
            raise ValueError("missing or invalid rule ID")
        counts[rule] += 1
    return counts


def _count(data: Dict[str, Any], key: str) -> int:
    value = data[key]
    minimum = 1 if key in ("scanned_files", "files_scanned") else 0
    if type(value) is not int or value < minimum:
        raise ValueError(f"invalid {key}")
    return value


def _parse_kintsugi_scan(raw: bytes) -> Dict[str, Any]:
    data = _tool_json(raw)
    findings = data["findings"]
    by_rule = _rule_counts(findings, "rule_id", "scar_id")
    return {
        "scanned_files": _count(data, "scanned_files"),
        "findings_count": len(findings),
        "by_rule": dict(sorted(by_rule.items())),
    }


def _parse_kintsugi_s3(raw: bytes) -> Dict[str, Any]:
    data = _tool_json(raw)
    # Valid pairs from compute_s3_verdicts in rust/src/audit/s3.rs.
    if (data["verdict"], data["strict_verdict"]) not in {
        ("PASS_S3_LOCKED", "PASS_S3_PROVEN"),
        ("PASS_S3_LOCKED", "PASS_S3_UNPROVEN_ALLOWED"),
        ("FAIL_S0_EXPOSED", "FAIL_S0_EXPOSED"),
        ("QUARANTINED_IGNORE_OVERRIDE", "QUARANTINED_IGNORE_OVERRIDE"),
        ("FAIL_UNPROVEN_SEAMS", "FAIL_UNPROVEN_SEAMS"),
    }:
        raise ValueError("invalid S3 verdict pair")
    return {
        "verdict": data["verdict"],
        "strict_verdict": data["strict_verdict"],
        "files_scanned": _count(data, "files_scanned"),
        "functions_scanned": _count(data, "total_functions"),
        "seams_total": _count(data, "total_seams"),
        "s3_proven": _count(data, "proven_s3_seams"),
        "s3_unproven": _count(data, "unproven_seams"),
        "s0_unguarded": _count(data, "unguarded_s0_seams"),
    }


def _parse_ruff(raw: bytes) -> Dict[str, Any]:
    data = _tool_json(raw)
    by_rule = _rule_counts(data, "code")
    return {
        "findings_count": len(data),
        "non_s101_count": sum(v for k, v in by_rule.items() if k != "S101"),
        "top_rules": dict(by_rule.most_common(12)),
    }


def _parse_bandit(raw: bytes) -> Dict[str, Any]:
    data = _tool_json(raw)
    results = data["results"]
    errors = data.get("errors", [])
    if not isinstance(errors, list):
        raise ValueError("invalid Bandit errors")
    if errors:
        raise RuntimeError("Bandit reported scan errors")
    by_rule = _rule_counts(results, "test_id")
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
        out = subprocess.check_output(cmd, stderr=subprocess.STDOUT, text=True, timeout=10).strip()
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
    if args.runs < 1 or args.warmup < 0:
        parser.error("--runs must be positive and --warmup must be nonnegative")

    kintsugi_bin = args.kintsugi_bin
    if not Path(kintsugi_bin).is_file():
        raise SystemExit(f"kintsugi-rs binary not found at {kintsugi_bin}. Build with: cargo build --release --all-features")

    bench_dir = Path(args.bench_dir).resolve()
    actual_commits = _ensure_repos_cloned(bench_dir, args.clone)

    ruff_bin, bandit_bin = args.ruff_bin, args.bandit_bin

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
        if not target_path.is_dir():
            raise SystemExit(f"Missing benchmark target: {target_path}")
        stats = _count_source_stats(target_path)
        if not stats["py_files"]:
            raise SystemExit(f"No Python sources in benchmark target: {target_path}")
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

        tools = entry["tools"]
        tools["kintsugi_rs_scan"] = _bench_cmd(
            [kintsugi_bin, "scan", str(target_path), "--min-severity", "HIGH", "--format", "json"],
            args.runs, args.warmup, _parse_kintsugi_scan,
        )
        tools["kintsugi_rs_s3_audit"] = _bench_cmd(
            [kintsugi_bin, "s3-audit", str(target_path), "--format", "json"],
            args.runs, args.warmup, _parse_kintsugi_s3,
        )
        if ruff_bin:
            tools["ruff_select_S"] = _bench_cmd(
                [ruff_bin, "check", "--select", "S", "--output-format", "json", "--no-cache", str(target_path)],
                args.runs, args.warmup, _parse_ruff,
            )
        if bandit_bin:
            tools["bandit_ll"] = _bench_cmd(
                [bandit_bin, "-r", "-q", "-ll", "-f", "json", str(target_path)],
                args.runs, args.warmup, _parse_bandit,
            )
            ks, bd = tools["kintsugi_rs_scan"], tools["bandit_ll"]
            if ks["status"] == bd["status"] == "SUCCESS" and ks["median_ms"] > 0:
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
            "Only successful timed runs contribute to latency, peak RSS (POSIX os.wait4) and speedup. Findings reflect the last successful timed run.",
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
