"""Regression tests for the v4.3 review, flow and token reports."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from kintsugi.flow import FlowEngine


@pytest.fixture
def doc_flow(tmp_path):
    (tmp_path / "README.md").write_text("# Example\n", encoding="utf-8")
    engine = FlowEngine(tmp_path)
    engine.init_task("doc", "Check example", tmp_path, ["README.md"])
    criteria = engine.run_dir("doc") / "criteria.json"
    doc = json.loads(criteria.read_text(encoding="utf-8"))
    doc.update(origin="authored", open_questions=[])
    doc["criteria"][0]["evidence"] = "Check the example"
    criteria.write_text(json.dumps(doc), encoding="utf-8")
    return engine


def test_gate_failure_after_pass_persists_failed_stage(doc_flow):
    assert doc_flow.run_gate("doc")["stage"] == "GATE_PASS"
    failure = [[sys.executable, "-c", "raise SystemExit(1)"]]
    result = doc_flow.run_gate("doc", exec_argvs=failure)
    assert not result["ok"] and result["stage"] == "GATE_FAIL"
    state = doc_flow.get_status("doc")["state"]
    assert state["stage"] == "GATE_FAIL" and not state["gate_passed"]
    assert doc_flow.run_gate("doc")["ok"]
    assert doc_flow.get_status("doc")["state"]["execution_model"]["consecutive_failures"] == 0


def test_route_resets_success_and_tracks_escalated_delivery(doc_flow):
    assert doc_flow.evaluate_route("doc", failed=True)["execution_model"]["consecutive_failures"] == 1
    assert doc_flow.evaluate_route("doc")["execution_model"]["consecutive_failures"] == 0
    assert doc_flow.evaluate_route("doc", failed=True)["execution_model"]["lane"] == "cheap_fast"
    assert doc_flow.evaluate_route("doc", failed=True)["execution_model"]["lane"] == "high_frontier"
    assert doc_flow.evaluate_route("doc")["execution_model"]["lane"] == "high_frontier"

    assert doc_flow.run_gate("doc")["ok"]
    doc_flow.run_verify("doc", exec_argvs=[[sys.executable, "-c", "print('verified')"]])
    assert doc_flow.run_deliver("doc")["stage"] == "DELIVERED"
    metrics = doc_flow.collect_metrics()
    assert metrics["cheap_started_count"] == 1 and metrics["cheap_pass_count"] == 0


def test_required_runtime_verification_needs_a_command(doc_flow):
    assert doc_flow.run_gate("doc")["ok"]
    with pytest.raises(ValueError, match="RUNTIME_CMD_NOT_EXECUTED"):
        doc_flow.run_verify("doc")
    st_fail = doc_flow.get_status("doc")["state"]
    assert st_fail["attempts"] == ["a01"] and st_fail["stage"] == "VERIFY_FAIL"
    assert doc_flow.get_summary("doc")["summary"]["root_failure"] == "RUNTIME_CMD_NOT_EXECUTED"

    criteria = doc_flow.run_dir("doc") / "criteria.json"
    doc = json.loads(criteria.read_text(encoding="utf-8"))
    doc["criteria"][0]["required"] = False
    doc["criteria"].append({"verification_kind": "manual_reasoned", "evidence": "Read the example."})
    criteria.write_text(json.dumps(doc), encoding="utf-8")
    assert doc_flow.run_verify("doc")["stage"] == "SUBMIT_READY"


def test_quick_executes_once_and_records_results(tmp_path):
    (tmp_path / "README.md").write_text("# Example\n", encoding="utf-8")
    engine = FlowEngine(tmp_path)
    cmd = [sys.executable, "-c", "with open('count.txt', 'a') as f: f.write('x')"]
    result = engine.run_quick("quick", "Check docs", tmp_path, ["README.md"], [cmd])
    assert result["stage"] == "DELIVERED"
    assert (tmp_path / "count.txt").read_text() == "x"
    manifest = engine.run_dir("quick") / "attempts" / "a01" / "manifest.json"
    attempt = json.loads(manifest.read_text(encoding="utf-8"))
    assert [run["argv"] for run in attempt["commands"]] == [cmd]
    assert attempt["tree_hash"] == result["handoff"]["verified_tree_hash"]
    assert engine.collect_metrics()["cheap_pass_count"] == 1


def test_token_estimates_use_the_same_markdown_baseline(tmp_path, capsys):
    from kintsugi.auditor import render_audit_markdown, run_posture_audit
    from kintsugi.cli import main
    from kintsugi.compiler import SkillCompiler
    from kintsugi.compressor import compute_token_savings_report, estimate_tokens
    from kintsugi.starter_pack import get_starter_scars

    scars = get_starter_scars()
    markdown = SkillCompiler(scars).render_skill_markdown(
        "kintsugi-guardrails", "Verbose baseline comparison", scars,
    )
    report = compute_token_savings_report(scars, "")
    assert report["verbose_tokens_per_turn"] == estimate_tokens(markdown)
    audit = run_posture_audit(tmp_path, scars)
    assert main(["token-report", "--starter-only", "--format", "json"]) == 0
    cli = json.loads(capsys.readouterr().out)
    for item in (report, audit["token_efficiency"], cli):
        assert item["token_count_kind"] == "estimated"
        for field in ("verbose_tokens_per_turn", "kmi_tokens_per_turn", "reduction_percent", "baseline_source"):
            assert item[field] == report[field]
    assert "estimated" in render_audit_markdown(audit).lower()
    assert main(["token-report", "--starter-only"]) == 0
    assert "estimated" in capsys.readouterr().out.lower()


def test_quick_refuses_to_reuse_results_after_tree_change(tmp_path, monkeypatch):
    readme = tmp_path / "README.md"
    readme.write_text("# Before\n", encoding="utf-8")
    engine = FlowEngine(tmp_path)
    original_gate = engine._gate_locked

    def gate_then_edit(*args, **kwargs):
        result = original_gate(*args, **kwargs)
        readme.write_text("# Changed\n", encoding="utf-8")
        return result

    monkeypatch.setattr(engine, "_gate_locked", gate_then_edit)
    with pytest.raises(RuntimeError, match="GATE_TREE_HASH_DRIFT"):
        engine.run_quick("quick", "Check docs", tmp_path, ["README.md"], [[sys.executable, "-c", "print(1)"]])
    assert not (engine.run_dir("quick") / "handoff.json").exists()


# Static test review. The sample sources must only be parsed, never imported.
_SAMPLE = "def test_shipping():\n    assert fee(49) == 5\n    assert fee(50) == 0\n"
_LOOP = """def test_shipping():
    for n, price in [(49, 5), (50, 0)]:
        assert fee(n) == price
"""
_PARAMS = """@pytest.mark.parametrize("n,price", [(49,5),(50,0)])
def test_shipping(n, price):
    assert fee(n) == price
"""


def _compare(old, new, **opts):
    from kintsugi.flow.test_diff_ast import compare_tests
    return compare_tests("test_shipping.py", old, new, **opts)


@pytest.mark.parametrize("new", [
    _SAMPLE, _LOOP, _PARAMS,
    _PARAMS.replace('"n,price"', '("n", "price")'),
    _SAMPLE.replace("test_shipping", "test_postage").replace(" == ", "==") + "# extra text\n",
])
def test_equivalent_checks(new):
    report = _compare(_SAMPLE, new)
    assert report["verdict"] == "NO_WEAKENING_DETECTED"
    assert not report["findings"]


@pytest.mark.parametrize("statement", [
    "self.assertIn('old', manifest.read_text())",
    "assert 'old' in manifest.read_text()",
    "assert 'old' not in manifest.read_text()",
])
def test_changed_literal_membership_preserves_the_checked_subject(statement):
    old = "def test_version():\n    " + statement + "\n"
    updated = old.replace("'old'", "'new'")
    item, = _compare(old, updated, show_snippets=True)["findings"]
    assert item["kind"] == "EXPECTATION_CHANGED"
    assert item["subject"] == "manifest.read_text()"
    assert "'old'" in item["before"] and "'new'" in item["after"]
    assert "manifest" not in json.dumps(_compare(old, updated))
    deleted = _compare(old, "def test_version(): pass\n")
    assert deleted["findings"][0]["kind"] == "REMOVED_CHECK"


def test_removed_and_expectation_changed():
    for new, kind in [
        (_SAMPLE.split("    assert fee(50)")[0], "REMOVED_CHECK"),
        (_SAMPLE.replace("== 0", "== 5"), "EXPECTATION_CHANGED"),
    ]:
        redacted = _compare(_SAMPLE, new)
        assert redacted["verdict"] == "CHANGED_OR_WEAKENED"
        assert "fee(" not in json.dumps(redacted)
        report = _compare(_SAMPLE, new, show_snippets=True)
        item, = report["findings"]
        assert item["kind"] == kind and item["path"] == "test_shipping.py"
        assert item["line"] == 3 and item["subject"] == "fee(50)"
        assert item["before"] == "0"
        if kind == "EXPECTATION_CHANGED":
            assert item["after"] == "5"


@pytest.mark.parametrize("new", [
    _LOOP.replace("[(49, 5), (50, 0)]", "load_cases()"),
    _PARAMS.replace("[(49,5),(50,0)]", "CASES"),
    "def test_shipping():\n    check_prices()\n",
])
def test_ambiguous_refactor(new):
    report = _compare(_SAMPLE, new)
    assert report["verdict"] == "NEEDS_REVIEW_INCONCLUSIVE"
    assert all(f["kind"] != "REMOVED_CHECK" for f in report["findings"])


@pytest.mark.parametrize("statement", [
    "assert valid(n)", "self.assertEqual(n, 1)", "self.assertNotEqual(n, 1)",
    "self.assertIs(n, sentinel)", "self.assertTrue(n)", "self.assertFalse(n)",
    "self.assertIsNone(n)", "self.assertIn(n, allowed)",
    "with self.assertRaises(ValueError):\n        parse(n)",
    "with pytest.raises(ValueError):\n        parse(n)",
])
def test_known_assertions(statement):
    before = _SAMPLE + "    " + statement + "\n"
    assert any(f["kind"] == "REMOVED_CHECK" for f in _compare(before, _SAMPLE)["findings"])


@pytest.mark.parametrize("line,kind", [
    ("assert True", "TAUTOLOGY_ADDED"), ("assert 1 == 1", "TAUTOLOGY_ADDED"),
    ("self.assertTrue(True)", "TAUTOLOGY_ADDED"), ("self.skipTest('later')", "SKIP_ADDED"),
    ("@unittest.skip('later')", "SKIP_ADDED"), ("@pytest.mark.skip", "SKIP_ADDED"),
])
def test_new_markers(line, kind):
    new = (line + "\n" + _SAMPLE) if line.startswith("@") else (_SAMPLE + "    " + line + "\n")
    assert any(f["kind"] == kind for f in _compare(_SAMPLE, new)["findings"])


def test_literal_case_order_and_partial_drops():
    import random
    rng = random.Random(43)
    for _ in range(12):
        pairs = [(n, n * n) for n in rng.sample(range(20), 5)]
        before = "def test_x():\n" + "".join(f"    assert fee({n}) == {p}\n" for n, p in pairs)
        rng.shuffle(pairs)
        after = _LOOP.replace("[(49, 5), (50, 0)]", repr(pairs)).replace("test_shipping", "test_x")
        assert _compare(before, after)["verdict"] == "NO_WEAKENING_DETECTED"
        lost = _compare(before, after.replace(repr(pairs), repr(pairs[1:])))
        assert [f["kind"] for f in lost["findings"]] == ["REMOVED_CHECK"]


def _cli(root, *args):
    import os
    import subprocess
    env = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[1] / "src"),
               PYTHONDONTWRITEBYTECODE="1")
    return subprocess.run([sys.executable, "-m", "kintsugi", *args], env=env, cwd=root,
                          capture_output=True, text=True, timeout=15)


def _git(root, *args):
    import subprocess
    return subprocess.check_output(
        ["git", "-c", "user.name=Test", "-c", "user.email=test@example.org",
         "-c", "commit.gpgsign=false", *args], cwd=root, timeout=15,
    )


@pytest.fixture
def review_repo(tmp_path):
    _git(tmp_path, "init", "-q")
    path = tmp_path / "test shipping.py"
    path.write_text(_SAMPLE, encoding="utf-8")
    _git(tmp_path, "add", path.name)
    _git(tmp_path, "commit", "-qm", "original checks")
    return path


def test_local_demo_is_self_contained(tmp_path):
    import time
    start = time.monotonic()
    run = _cli(tmp_path, "demo")
    assert run.returncode == 0, run.stderr
    assert time.monotonic() - start < 3
    assert run.stdout.count("unittest PASS") == 4
    assert run.stdout.count("NO_WEAKENING_DETECTED") == 2
    assert "REMOVED_CHECK" in run.stdout and "fee(50)" in run.stdout
    assert "EXPECTATION_CHANGED" in run.stdout and "0 -> 5" in run.stdout
    assert "Try on your own repo: kintsugi review --staged" in run.stdout
    assert not list(tmp_path.iterdir())


def test_review_files_without_git(tmp_path, monkeypatch):
    monkeypatch.setenv("PATH", "")
    before = tmp_path / "before.py"
    after = tmp_path / "after tests.py"
    before.write_text(_SAMPLE, encoding="utf-8-sig")
    after.write_text(_SAMPLE.replace("== 0", "== 5") + "raise RuntimeError('must not run')\n", encoding="utf-8")
    args = ("review", "--files", before, after)
    for fmt in ("json", "text", "markdown"):
        run = _cli(tmp_path, *args, "--format", fmt)
        assert run.returncode == 0, run.stderr
        assert "CHANGED_OR_WEAKENED" in run.stdout and "EXPECTATION_CHANGED" in run.stdout
        assert "Tests not executed by Kintsugi" in run.stdout
        assert after.name in run.stdout and str(tmp_path) not in run.stdout + run.stderr
        assert "fee(" not in run.stdout and "must not run" not in run.stdout
        if fmt == "json":
            report = json.loads(run.stdout)
            assert set(report) == {"verdict", "summary", "findings", "scope"}
            assert report["summary"] == {"files_changed": 1, "test_files": 1,
                                         "finding_counts": {"EXPECTATION_CHANGED": 1}}
            assert report["findings"] == [{"kind": "EXPECTATION_CHANGED", "path": after.name, "line": 3}]
    shown = _cli(tmp_path, *args, "--strict", "--show-snippets")
    assert shown.returncode == 1 and "fee(50)" in shown.stdout and "0 -> 5" in shown.stdout
    after.write_text(_LOOP, encoding="utf-8")
    clean = _cli(tmp_path, *args, "--strict")
    assert clean.returncode == 0 and "NO_WEAKENING_DETECTED" in clean.stdout
    assert set(tmp_path.iterdir()) == {before, after}


def test_review_files_rejects_invalid_inputs(tmp_path):
    source = tmp_path / "test_source.py"
    source.write_text(_SAMPLE, encoding="utf-8")
    folder = tmp_path / "folder.py"
    folder.mkdir()
    link = tmp_path / "link.py"
    link.symlink_to(source)
    broken = tmp_path / "broken.py"
    broken.write_bytes(b"\xff")
    for path in (tmp_path / "missing.py", folder, link, broken):
        run = _cli(tmp_path, "review", "--files", path, source, "--format", "json")
        assert run.returncode == 1 and str(tmp_path) not in run.stdout + run.stderr
        report = json.loads(run.stdout)
        assert report["verdict"] == "PARSE_OR_IO_ERROR"
        assert report["findings"][0]["path"] == path.name
    broken.write_text("def test_broken(:", encoding="utf-8")
    run = _cli(tmp_path, "review", "--files", source, broken)
    assert run.returncode == 1 and "PARSE_OR_IO_ERROR" in run.stdout
    for conflict in (("--staged",), ("--base", "HEAD"), ("--head", "HEAD")):
        run = _cli(tmp_path, "review", "--files", source, source, *conflict)
        assert run.returncode == 2 and "--files" in run.stderr


def test_staged_and_revision_report_parity(review_repo):
    path = review_repo
    root = path.parent
    change = _SAMPLE.replace("== 0", "== 5") + "raise RuntimeError('must not run')\n"
    path.write_text(change, encoding="utf-8")
    _git(root, "add", path.name)
    path.write_text("not valid(", encoding="utf-8")
    snapshot = _git(root, "diff", "--cached")
    assert _cli(root, "review", "--strict").returncode == 1
    staged = {}
    for fmt in ("json", "text", "markdown"):
        for show in ((), ("--show-snippets",)):
            flags = ("--format", fmt, *show)
            run = _cli(root, "review", "--staged", *flags)
            assert run.returncode == 0, run.stderr
            assert "CHANGED_OR_WEAKENED" in run.stdout and "EXPECTATION_CHANGED" in run.stdout
            assert "Tests not executed by Kintsugi" in run.stdout
            assert "test shipping.py" in run.stdout and "must not run" not in run.stdout
            assert ("fee(50)" in run.stdout) == bool(show)
            if fmt == "json":
                report = json.loads(run.stdout)
                assert report["verdict"] == "CHANGED_OR_WEAKENED"
                assert report["summary"]["test_files"] == 1
                assert report["findings"][0]["line"] == 3
            staged[flags] = run.stdout
    assert _git(root, "diff", "--cached") == snapshot
    assert path.read_text() == "not valid("
    _git(root, "commit", "-qm", "new expectation")
    for flags, expected in staged.items():
        run = _cli(root, "review", "--base", "HEAD~1", "--head", "HEAD", *flags)
        assert run.returncode == 0 and run.stdout == expected
    assert not (root / ".kintsugi").exists()


def test_rename_error_and_no_tests(review_repo):
    path = review_repo
    root = path.parent
    assert "NO_TEST_CHANGES" in _cli(root, "review").stdout
    _git(root, "mv", path.name, "test_other.py")
    assert "NO_WEAKENING_DETECTED" in _cli(root, "review").stdout
    _git(root, "commit", "-qm", "rename")
    path = root / "test_other.py"
    for content, verdict, code in [
        (_LOOP.replace("[(49, 5), (50, 0)]", "data"), "NEEDS_REVIEW_INCONCLUSIVE", 0),
        ("def test_broken(:", "PARSE_OR_IO_ERROR", 1),
    ]:
        path.write_text(content, encoding="utf-8")
        _git(root, "add", path.name)
        for flags in ((), ("--strict",)):
            run = _cli(root, "review", *flags)
            assert run.returncode == code and verdict in run.stdout
    _git(root, "rm", "-qf", "--cached", path.name)
    result = _cli(root, "review", "--strict")
    assert result.returncode == 1 and "TEST_CASE_DELETED" in result.stdout
    bad = _cli(root, "review", "--base", "absent", "--head", "HEAD")
    assert bad.returncode != 0 and "PARSE_OR_IO_ERROR" in bad.stdout
    assert _cli(root, "review", "--base", "HEAD").returncode == 2
    assert _cli(root, "review", "--staged", "--head", "HEAD").returncode == 2
    assert not (root / ".kintsugi").exists()
