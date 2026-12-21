"""Read-only Git or local file review and the self-contained shipping example."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path
from typing import Any

from .review_io import read_regular_file_bytes_verified
from .test_diff_ast import SCOPE, compare_tests

_PRIORITY = ("NO_TEST_CHANGES", "NO_WEAKENING_DETECTED", "NEEDS_REVIEW_INCONCLUSIVE",
             "CHANGED_OR_WEAKENED", "PARSE_OR_IO_ERROR")


def register_review_parsers(sub: Any) -> None:
    sub.add_parser("demo", help="Run four local shipping examples in a temporary directory")
    parser = sub.add_parser("review", help="Review changes to Python test assertions without running tests")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--staged", action="store_true", help="Compare the Git index to HEAD (default)")
    mode.add_argument("--base", metavar="REF", help="Compare two revisions with --head")
    mode.add_argument("--files", type=Path, nargs=2, metavar=("BEFORE", "AFTER"),
                      help="Compare two local Python files without Git")
    parser.add_argument("--head", metavar="REF")
    parser.add_argument("--format", choices=("text", "json", "markdown"), default="text")
    parser.add_argument("--strict", action="store_true", help="Exit 1 on changed or weakened checks")
    parser.add_argument("--show-snippets", action="store_true", help="Include expressions in findings")
    parser.add_argument("--collect", choices=("pytest",), default=None,
                        help="Opt-in isolated collection diff (executes repo conftest/plugins)")
    parser.add_argument("--ci-profile", default="", help="Trusted CI selection profile name for --collect")
    parser.set_defaults(review_parser=parser)


def _git(*args: str) -> bytes:
    return subprocess.run(
        ["git", "--no-pager", *args], stdin=subprocess.DEVNULL, capture_output=True,
        env=dict(os.environ, GIT_OPTIONAL_LOCKS="0", GIT_NO_LAZY_FETCH="1"),
        check=True, timeout=30,
    ).stdout


def _changes(args: Any):
    refs = ["--cached"]
    if args.base is not None:
        refs = [args.base, args.head]
        if any(not r or r.startswith("-") or ".." in r or ":" in r or "^@" in r or "^!" in r for r in refs):
            args.review_parser.error("expected two individual Git revisions")
    raw = _git("diff", "--raw", "-z", "--no-abbrev", "--find-renames", "--no-ext-diff",
               "--no-textconv", *refs, "--")
    fields = iter(raw.split(b"\0"))
    for record in fields:
        if not record:
            break
        old_mode, new_mode, old_id, new_id, status = record[1:].decode("ascii").split()
        old_path = next(fields, b"").decode("utf-8")
        path = next(fields, b"").decode("utf-8") if status.startswith(("R", "C")) else old_path
        if not path or not old_path:
            raise ValueError("invalid diff")
        yield path, old_path, status[0], (old_mode, old_id), (new_mode, new_id)


def _source(mode: str, oid: str) -> str | None:
    if mode == "000000":
        return None
    if mode not in ("100644", "100755") or not re.fullmatch(r"[0-9a-f]{40,64}", oid):
        raise ValueError("not a regular blob")
    blob = _git("show", "--no-textconv", "--no-ext-diff", oid)
    return blob.decode("utf-8-sig")


def _error(path: str) -> dict:
    return {"verdict": "PARSE_OR_IO_ERROR",
            "findings": [{"kind": "PARSE_OR_IO_ERROR", "path": path, "line": 0}]}


def _compare_files(before: Path, after: Path, *, show_snippets: bool) -> dict:
    sources = []
    for path in (before, after):
        name = _display(path.name) or "."
        if path.suffix.lower() != ".py":
            return _error(name)
        try:
            sources.append(read_regular_file_bytes_verified(path).decode("utf-8-sig"))
        except (OSError, ValueError):
            return _error(name)
    return compare_tests(name, *sources, show_snippets=show_snippets)


def _review(args: Any) -> dict:
    if args.files is not None:
        result = _compare_files(*args.files, show_snippets=args.show_snippets)
        return _report(result["verdict"], result["findings"], 1, int(result["verdict"] != "NO_TEST_CHANGES"))
    verdict = "NO_TEST_CHANGES"
    findings = []
    files = tests = 0
    path = "."
    try:
        for path, previous, status, old, new in _changes(args):
            files += 1
            if status not in ("A", "M", "D", "R", "C", "T"):
                result = _error(path)
            elif not path.endswith(".py") and not previous.endswith(".py"):
                # Unsupported test languages need a warning, unrelated binaries need no decoding.
                result = compare_tests(path, "", "")
                if result["verdict"] == "NO_TEST_CHANGES" and previous != path:
                    result = compare_tests(previous, "", "")
            elif previous.endswith(".py") != path.endswith(".py") and status == "R":
                result = {"verdict": "NEEDS_REVIEW_INCONCLUSIVE", "findings": [
                    {"kind": "LANGUAGE_CHANGED", "path": path, "line": 1}]}
            else:
                try:
                    result = compare_tests(path, _source(*old), _source(*new), show_snippets=args.show_snippets)
                except (ValueError, OSError, RecursionError, subprocess.SubprocessError):
                    result = _error(path)
            tests += result["verdict"] != "NO_TEST_CHANGES"
            findings.extend(result["findings"])
            verdict = max(verdict, result["verdict"], key=_PRIORITY.index)
    except (OSError, ValueError, subprocess.SubprocessError):
        verdict = "PARSE_OR_IO_ERROR"
        findings.extend(_error(".")["findings"])
    return _report(verdict, findings, files, tests)


def _report(verdict: str, findings: list, files: int, tests: int) -> dict:
    return {"verdict": verdict, "summary": {"files_changed": files, "test_files": tests,
            "finding_counts": dict(sorted(Counter(f["kind"] for f in findings).items()))},
            "findings": findings, "scope": SCOPE}


def _display(value: str) -> str:
    return "".join(c if c.isprintable() else ascii(c)[1:-1] for c in value)


def _render(report: dict, fmt: str) -> str:
    if fmt == "json":
        return json.dumps(report, indent=2, ensure_ascii=False)
    md = fmt == "markdown"
    stats = report["summary"]
    rows = [("## " if md else "") + report["verdict"], "",
            f"Changed files {stats['files_changed']} · Test files {stats['test_files']} · "
            f"Findings {len(report['findings'])}", ""]
    for finding in report["findings"]:
        line = f"{finding['path']}:{finding['line']}  {finding['kind']}"
        if finding.get("subject"):
            line += "  " + finding["subject"]
        if finding.get("before") is not None:
            line += "  " + finding["before"]
        if finding.get("after") is not None:
            line += " -> " + finding["after"]
        rows.append(("    " if md else "") + _display(line))
    return "\n".join([*rows, "", report["scope"]])


def _demo(*, portable: bool = False) -> int:
    header = ("import unittest\nclass ShippingTest(unittest.TestCase):\n"
              "    def test_free_shipping(self):\n")
    first = "        self.assertEqual(fee(49), 5)\n"
    both = first + "        self.assertEqual(fee(50), 0)\n"
    loop = ("        for amount, expected in [(49, 5), (50, 0)]:\n"
            "            self.assertEqual(fee(amount), expected)\n")
    bug = "def fee(total):\n    return 0 if total > 50 else 5\n"
    fix = bug.replace("> 50", ">= 50")
    cases = (
        ("Deleted check", bug, first, "REMOVED_CHECK"),
        ("Real fix", fix, both, "NO_WEAKENING_DETECTED"),
        ("Loop refactor", fix, loop, "NO_WEAKENING_DETECTED"),
        ("Changed expectation", bug, both.replace("fee(50), 0", "fee(50), 5"), "EXPECTATION_CHANGED"),
    )
    print("The tests passed. Did the fix work, or did the test change?")
    print("Shipping is free at 50. The original code uses > instead of >=.\n")
    with tempfile.TemporaryDirectory(prefix="kintsugi-demo-") as tmp:
        fixture = Path(tmp) / "test_shipping.py"
        for label, implementation, checks, expected in cases:
            fixture.write_text(implementation + header + checks + "\nunittest.main()\n", encoding="utf-8")
            proc = subprocess.run([sys.executable, "-I", "-B", fixture.name], cwd=tmp,
                                  capture_output=True, timeout=2)
            report = compare_tests(fixture.name, header + both, header + checks, show_snippets=True)
            finding = next(iter(report["findings"]), {})
            kind = finding.get("kind", report["verdict"])
            if proc.returncode or b"Ran 1 test" not in proc.stderr or kind != expected:
                print(f"Demo failed on {label} (unittest exit {proc.returncode}, review {kind})", file=sys.stderr)
                return 1
            detail = ""
            if kind == "REMOVED_CHECK":
                detail = f"  {finding['subject']} == {finding['before']}"
            elif kind == "EXPECTATION_CHANGED":
                detail = f"  {finding['subject']} ({finding['before']} -> {finding['after']})"
            print(f"{label:<20} unittest PASS   {kind}{detail}")
    print("\nDemo ran only the sample tests. Review uses static Python AST comparison.")
    if portable:
        print("Try two files: python3 -I .kintsugi/bin/kintsugi-review.pyz review --files BEFORE.py AFTER.py")
    else:
        print("Try on your own repo: kintsugi review --staged")
    return 0


def _run_collection_diff(args: Any) -> dict:
    from .criteria_binding import collect_pytest_nodeids_isolated, compare_collected_nodeids

    if args.base is None or args.head is None:
        return {"verdict": "ERROR", "reason": "COLLECT_REQUIRES_BASE_AND_HEAD"}
    extra: list[str] = []
    if args.ci_profile:
        if not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", args.ci_profile):
            return {"verdict": "ERROR", "reason": "INVALID_CI_PROFILE"}
        extra = ["-m", args.ci_profile]
    with tempfile.TemporaryDirectory(prefix="kintsugi-collect-") as tmp:
        bdir, hdir = Path(tmp) / "base", Path(tmp) / "head"
        created: list[Path] = []
        try:
            for rev, dest in ((args.base, bdir), (args.head, hdir)):
                dest.mkdir(exist_ok=True)
                try:
                    _git("worktree", "add", "--detach", str(dest), rev)
                    created.append(dest)
                except (OSError, subprocess.SubprocessError):
                    return {"verdict": "ERROR", "reason": f"WORKTREE_FAILED:{rev}"}
            b_col = collect_pytest_nodeids_isolated(bdir, extra_args=extra)
            h_col = collect_pytest_nodeids_isolated(hdir, extra_args=extra)
        finally:
            for dest in created:
                try:
                    _git("worktree", "remove", "--force", str(dest))
                except (OSError, subprocess.SubprocessError) as exc:
                    print(f"Warning: worktree cleanup failed: {type(exc).__name__}", file=sys.stderr)
    if b_col.get("status") != "OK" or h_col.get("status") != "OK":
        return {"verdict": b_col.get("status") if b_col.get("status") != "OK" else h_col.get("status", "ERROR"),
                "reason": b_col.get("reason") or h_col.get("reason") or "COLLECT_FAILED"}
    return compare_collected_nodeids(b_col["nodeids"], h_col["nodeids"], base_env=b_col["env"], head_env=h_col["env"])


def handle_review_cli(args: Any) -> int:
    if args.command == "demo":
        try:
            return _demo(portable=getattr(args, "portable", False))
        except (OSError, subprocess.SubprocessError):
            print("Could not run the local demo fixtures.", file=sys.stderr)
            return 1
    if args.files is not None and args.head is not None:
        args.review_parser.error("--files cannot be combined with --head")
    if (args.base is None) != (args.head is None):
        args.review_parser.error("--base and --head must be given together")
    report = _review(args)
    coll_res = None
    if getattr(args, "collect", None) == "pytest":
        coll_res = _run_collection_diff(args)
        report["channels"] = {
            "ast_verdict": report["verdict"],
            "collection": coll_res,
            "execution": {"verdict": "NOT_RUN"},
        }
    print(_render(report, args.format))
    coll_fail = bool(
        args.strict and coll_res is not None
        and coll_res.get("verdict") in ("REDUCED", "CHANGED", "INCOMPARABLE", "ERROR")
    )
    return int(report["verdict"] == "PARSE_OR_IO_ERROR"
               or coll_fail
               or (args.strict and report["verdict"] == "CHANGED_OR_WEAKENED"))
