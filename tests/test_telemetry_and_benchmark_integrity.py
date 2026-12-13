"""Regression checks for delivery, benchmark and token accounting."""

import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest

from kintsugi.compressor import compute_token_savings_report
from kintsugi.evolution.delivery_telemetry import build_telemetry_report, record_telemetry_event

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
try:
    from benchmarks import real_world_oss_benchmark as oss
    from benchmarks import run_verifiable_arena_cert_suite as arena
finally:
    sys.path.pop(0)


@pytest.fixture(scope="module")
def rust_telemetry(tmp_path_factory):
    # Build the exact checkout once, independent of any earlier binary in target/.
    target = tmp_path_factory.mktemp("telemetry-build")
    subprocess.run(
        ["cargo", "build", "--quiet", "--locked", "--bin", "kintsugi-rs", "--target-dir", str(target)],
        cwd=ROOT, check=True, timeout=180,
    )
    binary = target / "debug" / ("kintsugi-rs.exe" if sys.platform == "win32" else "kintsugi-rs")

    def run(store, action="report", **fields):
        args = [str(binary), "telemetry", action, "--store", str(store)]
        for field, value in fields.items():
            args.extend(["--" + field.replace("_", "-"), str(value).lower() if isinstance(value, bool) else value])
        return json.loads(subprocess.check_output(args, cwd=ROOT, timeout=15))

    return run


@pytest.mark.parametrize("reverse", [False, True])
def test_telemetry_parity(tmp_path, reverse, rust_telemetry):
    envelopes = {}

    def add(key, digest, passed, client="local_cli", session="s", **fields):
        envelopes[key] = dict(
            client=client, session_id=session, envelope_id=key, patch_digest=digest,
            patch_bound=passed is not None, passed=passed,
            stage="issued" if passed is None else "patch_bound", **fields,
        )

    add("A", "P1", True, first_patch=True)
    add("B", "P1", True)
    add("C", "P2", False, patch_bound_at_utc=1)
    # A later pass on the same patch cannot undo a failure.
    add("D", "P1", False, "claude_code")
    add("E", "P1", True, "claude_code")
    # Legacy records without first_patch use binding time, independent of key order.
    add("F", "P2", False, "antigravity", patch_bound_at_utc=2)
    add("G", "P1", True, "antigravity", patch_bound_at_utc=0)
    add("H", "P2", True, "antigravity", session="s2")
    add("I", "P3", None, "antigravity", session="s3")
    add("J", "", True, "antigravity", session="s3")
    if reverse:
        envelopes = dict(reversed(list(envelopes.items())))
    store = tmp_path / "telemetry.json"
    store.write_text(json.dumps({
        "schema": "DeliveryTelemetry/1", "envelopes": envelopes, "efficacy": {},
    }), encoding="utf-8")
    report = build_telemetry_report(store)
    assert rust_telemetry(store) == report
    clients = report["clients"]
    local = clients["local_cli"]
    assert (local["patch_bound_count"], local["patch_passed_count"]) == (3, 2)
    assert local["patch_pass_rate"] == local["envelope_pass_rate"] == 0.6667
    assert (local["unique_patch_count"], local["unique_patch_passed_count"]) == (2, 1)
    assert local["unique_patch_pass_rate"] == 0.5
    assert local["first_patch_pass_rate"] == 1.0
    assert local["session_success_rate"] == 0.0
    conflict = clients["claude_code"]
    assert conflict["envelope_pass_rate"] == 0.5
    assert conflict["unique_patch_count"] == 1
    assert conflict["unique_patch_pass_rate"] == conflict["first_patch_pass_rate"] == 0.0
    assert conflict["session_success_rate"] == 0.0
    mixed = clients["antigravity"]
    assert mixed["patch_bound_count"] == 4
    assert mixed["unique_patch_count"] == 3
    assert mixed["unique_patch_pass_rate"] == 0.6667
    assert mixed["first_patch_pass_rate"] == 1.0
    assert mixed["session_success_rate"] == 0.3333
    empty = clients["cloud_sandbox"]
    assert empty["unique_patch_count"] == 0
    assert empty["unique_patch_pass_rate"] == empty["first_patch_pass_rate"] == 0.0
    assert empty["session_success_rate"] == 0.0


def test_capsule_and_pitfall_replay_across_writers(tmp_path, rust_telemetry):
    reports = []
    for writer in ("python", "rust"):
        for first_passes in (True, False):
            store = tmp_path / f"{writer}-{first_passes}.json"
            for session in ("s1", "s2"):
                ids = [session + suffix for suffix in ("a", "b", "c")]
                for eid in ids:
                    # Only a carries the capsule, only b carries the pitfall.
                    record_telemetry_event(
                        store, stage="issued", client="local_cli", session_id=session, envelope_id=eid,
                        capsule_ids=["CAP"] if eid.endswith("a") else [],
                        pitfall_ids=["LT"] if eid.endswith("b") else [],
                    )
                    record_telemetry_event(store, stage="included_in_input", client="local_cli", envelope_id=eid)
                for eid, passed in zip(ids, (first_passes, not first_passes, False)):
                    fields = dict(stage="patch_bound", client="local_cli", envelope_id=eid,
                                  patch_digest="digest", passed=passed)
                    if writer == "rust":
                        res = rust_telemetry(store, "record", **fields)
                    else:
                        res = record_telemetry_event(store, **fields)
                assert res["efficacy_updated"] is False
                report = build_telemetry_report(store)
                assert rust_telemetry(store) == report
                assert report["clients"]["local_cli"]["unique_patch_pass_rate"] == 0.0
                assert report["frozen_ids"] == (["CAP", "LT"] if session == "s2" else [])
            assert len(report["efficacy_table"]) == 2
            for row in report["efficacy_table"]:
                assert row["wins"] == 0 and row["losses"] == row["trials"] == 2
                assert row["consecutive_losses"] == 2 and row["efficacy_pct"] == 0
            assert json.loads(store.read_text())["efficacy"]["CAP"]["frozen"] is True
            reports.append(report)
    assert all(report == reports[0] for report in reports)


def test_legacy_efficacy_repaired_in_patch_order(tmp_path, rust_telemetry):
    store = tmp_path / "legacy.json"
    envs = {}
    for session, ok, at in [("B", True, 3), ("C", False, 2), ("A", True, 2), ("A", False, 5)]:
        eid = str(len(envs))
        envs[eid] = dict(client="local_cli", session_id=session, envelope_id=eid, patch_bound=True,
                         patch_digest="p", stage="patch_bound", patch_bound_at_utc=at, passed=ok,
                         included_before_first_patch=True, capsule_ids=["CAP"])
    # The old cache trusted the first A receipt. Chronological replay is A fail, C fail, B pass.
    stale = {"CAP": dict(wins=2, losses=1, trials=3, frozen=False, consecutive_losses=0)}
    for rows in (envs, dict(reversed(list(envs.items())))):
        store.write_text(json.dumps({"schema": "DeliveryTelemetry/1", "envelopes": rows, "efficacy": stale}))
        report = build_telemetry_report(store)
        assert report == rust_telemetry(store)
        assert report["frozen_ids"] == ["CAP"]
        row, = report["efficacy_table"]
        assert (row["wins"], row["losses"], row["trials"], row["consecutive_losses"]) == (1, 2, 3, 0)


def test_token_expansion():
    report = compute_token_savings_report([], "x", active_domain="security")
    baseline = report["verbose_tokens_per_turn"]
    size = report["kmi_tokens_per_turn"]
    assert report["tokens_saved_per_turn"] == 0
    assert report["net_token_delta"] == size - baseline > 0
    assert report["compression_ratio"] == round(size / baseline, 4) > 1
    for domain in report["domain_partitions"].values():
        size = domain["domain_kmi_tokens_per_turn"]
        assert domain["domain_tokens_saved_per_turn"] == 0
        assert domain["domain_net_token_delta"] == size - baseline > 0
        assert domain["domain_compression_ratio"] == round(size / baseline, 4) > 1
    smaller = compute_token_savings_report([], "word " * 500)
    assert smaller["net_token_delta"] == -smaller["tokens_saved_per_turn"] < 0
    assert 0 < smaller["compression_ratio"] < 1
    empty = compute_token_savings_report([], "", active_domain="security")
    assert empty["compression_ratio"] == empty["active_domain_report"]["domain_compression_ratio"] == 0.0


def test_arena_proof(monkeypatch):
    def short(x):
        return x

    def longer(x):
        value = x
        return value

    spec = dict(arena.ARENA_SUITE[0], baseline_loc=2)
    monkeypatch.setattr(arena, "ARENA_SUITE", [spec])

    def run(fn, output):
        spec.update(ways=[("fixed", fn, 99)], vectors=lambda seed: [(output, output)])
        return arena.run_suite()["arena_results"][0]

    original = run(short, 1)
    changed = run(longer, 1)
    winner = original["selected_pareto_winner"]
    assert winner["actual_src_loc"] == 2
    assert winner["clean_score"] == 98
    assert winner["output_sha256"] == hashlib.sha256(b"[1]").hexdigest()
    assert changed["selected_pareto_winner"]["clean_score"] == 97
    assert changed["reduction_pct"] == -50.0
    assert changed["loc_reduction"] == "2 LOC -> 3 LOC (+50.0%)"
    assert original["proof_hash"] == run(short, 1)["proof_hash"]
    assert original["proof_hash"] != changed["proof_hash"]
    changed_output = run(short, 2)
    assert original["proof_hash"] != changed_output["proof_hash"]
    assert arena.run_suite()["benchmark_kind"] == "internal_regression_suite"

    spec.update(ways=[("fixed", short, 1)])
    assert arena.run_suite()["arena_results"][0]["proof_hash"] == changed_output["proof_hash"]


@pytest.mark.parametrize("parser,rc,raw,status", [
    (oss._parse_ruff, 0, b"", "INVALID_OUTPUT"),
    (oss._parse_bandit, 0, b"", "INVALID_OUTPUT"),
    (oss._parse_ruff, 0, b"[", "INVALID_OUTPUT"),
    (oss._parse_bandit, 0, b"{}", "INVALID_OUTPUT"),
    (oss._parse_bandit, 0, b'{"results":[{"test_id":"B101"}],"results":[]}', "INVALID_OUTPUT"),
    (oss._parse_kintsugi_scan, 0, b'{"scanned_files":0,"findings":[]}', "INVALID_OUTPUT"),
    (oss._parse_kintsugi_scan, 0, b'{"findings": {}}', "INVALID_OUTPUT"),
    (oss._parse_kintsugi_s3, 0, b"{}", "INVALID_OUTPUT"),
    (oss._parse_ruff, 1, b"[{}]", "INVALID_OUTPUT"),
    (oss._parse_ruff, 1, b"[]", "INVALID_OUTPUT"),
    (oss._parse_bandit, 0, b'{"results":[{"test_id":"B101"}]}', "INVALID_OUTPUT"),
    (oss._parse_ruff, 2, b"[]", "TOOL_ERROR"),
    (oss._parse_bandit, 2, b"", "TOOL_ERROR"),
    (oss._parse_bandit, 0, b'{"errors":[{}],"results":[]}', "TOOL_ERROR"),
])
def test_invalid_tool_runs(monkeypatch, parser, rc, raw, status):
    monkeypatch.setattr(oss, "_run_with_rusage", lambda cmd: (rc, raw, b"", 1.0, 2.0))
    result = oss._bench_cmd(["tool"], 1, 0, parser)
    assert result["status"] == status
    assert result["exit_code"] == rc
    assert result.get("findings_count") is None
    assert result.get("median_ms") is None


@pytest.mark.parametrize("verdict,strict,rc,status", [
    ("PASS_S3_LOCKED", "PASS_S3_PROVEN", 0, "SUCCESS"),
    ("FAIL_S0_EXPOSED", "FAIL_S0_EXPOSED", 1, "SUCCESS"),
    ("ERROR", "ERROR", 1, "INVALID_OUTPUT"),
    ("PASS_S3_LOCKED", "FAIL_S0_EXPOSED", 0, "INVALID_OUTPUT"),
])
def test_s3_verdicts(monkeypatch, verdict, strict, rc, status):
    payload = dict(verdict=verdict, strict_verdict=strict, files_scanned=1,
                   total_functions=1, total_seams=1, proven_s3_seams=1 - rc,
                   unproven_seams=0, unguarded_s0_seams=rc)
    raw = json.dumps(payload).encode()
    monkeypatch.setattr(oss, "_run_with_rusage", lambda cmd: (rc, raw, b"", 1, 2))
    assert oss._tool_run(["s3-audit"], oss._parse_kintsugi_s3)["status"] == status


def test_timeout_and_launch_error(monkeypatch, tmp_path):
    command = [sys.executable, "-c", "import time; time.sleep(10)"]
    run = oss._run_with_rusage
    monkeypatch.setattr(oss, "_run_with_rusage", lambda cmd: run(cmd, timeout=0.1))
    result = oss._bench_cmd(command, 1, 0, oss._parse_ruff)
    assert result["status"] == "TIMEOUT"
    assert result.get("findings_count") is None
    missing = oss._bench_cmd([str(tmp_path / "missing")], 1, 0, oss._parse_bandit)
    assert missing["status"] == "TOOL_ERROR"


def test_benchmark_aggregates_successful_runs_only(monkeypatch):
    samples = iter([
        (0, b"[]", b"", 100, 100),
        (1, b'[{"code":"S101"}]', b"", 2, 8),
        (2, b"[]", b"", 400, 400),
        (1, b'[{"code":"S101"}]', b"", 4, 6),
        (0, b"", b"", 500, 500),
    ])
    monkeypatch.setattr(oss, "_run_with_rusage", lambda cmd: next(samples))
    result = oss._bench_cmd(["ruff"], 4, 1, oss._parse_ruff)
    assert result["median_ms"] == 3 and result["peak_rss_mib"] == 8
    assert result["findings_count"] == 1
    assert [run["status"] for run in result["runs"]] == [
        "SUCCESS", "TOOL_ERROR", "SUCCESS", "INVALID_OUTPUT"
    ]


def test_existing_checkout_is_pinned_and_dirty_checkout_is_kept(tmp_path, monkeypatch):
    repo = tmp_path / "sample"
    repo.mkdir()

    def git(*args):
        return subprocess.check_output(
            ["git", "-C", str(repo), "-c", "user.name=Test", "-c",
             "user.email=test@example.org", "-c", "commit.gpgsign=false", *args],
            text=True, timeout=10,
        ).strip()

    git("init", "-q")
    git("commit", "--allow-empty", "-qm", "pinned")
    pin = git("rev-parse", "HEAD")
    git("commit", "--allow-empty", "-qm", "moved")
    moved = git("rev-parse", "HEAD")
    monkeypatch.setattr(oss, "PINNED_TARGETS", [{"dir": repo.name, "commit": pin}])
    untracked = repo / "extra.py"
    untracked.write_text("local changes")
    with pytest.raises(SystemExit, match="dirty"):
        oss._ensure_repos_cloned(tmp_path, False)
    assert git("rev-parse", "HEAD") == moved
    assert untracked.read_text() == "local changes"
    untracked.unlink()
    assert oss._ensure_repos_cloned(tmp_path, False) == {repo.name: pin}
    assert git("rev-parse", "HEAD") == pin
    assert git("rev-parse", "--abbrev-ref", "HEAD") == "HEAD"


@pytest.mark.parametrize("scan_rc,bandit_rc,expected", [(0, 1, 3.0), (2, 1, None), (0, 2, None)])
def test_speedup_requires_success_on_both_sides(tmp_path, monkeypatch, capsys, scan_rc, bandit_rc, expected):
    tool = tmp_path / "tool"
    tool.touch()
    spec = dict(id="one", repo="r", dir="r", subpath=".", commit="abc", kind="test")
    (tmp_path / "r").mkdir()
    (tmp_path / "r" / "sample.py").write_text("n = 1")
    monkeypatch.setattr(oss, "PINNED_TARGETS", [spec])
    monkeypatch.setattr(oss, "_ensure_repos_cloned", lambda *args: {"r": "abc"})
    monkeypatch.setattr(oss, "_tool_version", lambda cmd: "test")
    monkeypatch.setattr(sys, "argv", [
        "bench", "--bench-dir", str(tmp_path), "--kintsugi-bin", str(tool),
        "--bandit-bin", str(tool), "--ruff-bin", "", "--runs", "1", "--warmup", "0",
    ])
    outputs = {
        "scan": (scan_rc, b'{"scanned_files":1,"findings":[]}', b"", 2, 1),
        "s3-audit": (2, b"", b"", 1, 1),
        "-r": (bandit_rc, b'{"results":[{"test_id":"B101"}]}', b"", 6, 1),
    }
    monkeypatch.setattr(oss, "_run_with_rusage", lambda cmd: outputs[cmd[1]])
    assert oss.main() == 0
    target = json.loads(capsys.readouterr().out)["targets"][0]
    assert target.get("speedup_kintsugi_vs_bandit_x") == expected

    spec["subpath"] = "absent"
    with pytest.raises(SystemExit, match="Missing benchmark target"):
        oss.main()
