"""v4.3.0 regression suite: FlowEngine 4.3, native Rust flow-guard, Two-Track Speed-Race Fast Lane & 4.3.0 parity."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent


def _kintsugi_rs_bin() -> Path:
    exe = "kintsugi-rs.exe" if os.name == "nt" else "kintsugi-rs"
    cand = REPO_ROOT / "target" / "release" / exe
    if cand.is_file():
        return cand
    cand_dbg = REPO_ROOT / "target" / "debug" / exe
    if cand_dbg.is_file():
        return cand_dbg
    pytest.skip("kintsugi-rs binary not built")
    return cand


def _run_py_cli(*args: str, cwd: Path = REPO_ROOT) -> tuple[int, dict, str]:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(REPO_ROOT / "src")
    proc = subprocess.run(
        [sys.executable, "-m", "kintsugi", *args],
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    payload = {}
    out = (proc.stdout or "").strip()
    if out.startswith("{"):
        payload = json.loads(out)
    return proc.returncode, payload, proc.stderr


def _run_rs(*args: str, cwd: Path = REPO_ROOT) -> tuple[int, dict, str]:
    proc = subprocess.run(
        [str(_kintsugi_rs_bin()), *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    payload = {}
    raw = (proc.stdout or "").strip() or (proc.stderr or "").strip()
    if raw.startswith("{"):
        payload = json.loads(raw)
    return proc.returncode, payload, proc.stderr


def test_v43_01_multi_lang_weakening_parity_python_and_rust():
    from kintsugi.flow.guards import analyze_test_source, compare_weakening

    # unittest self.assertTrue(expr) MUST NOT trigger tautology false positives in Python or Rust
    ut_src = "def test_u(self):\n    self.assertTrue(a == b)\n"
    m_ut = analyze_test_source("tests/test_unit.py", ut_src)
    assert m_ut is not None and m_ut.tautology_count == 0
    assert compare_weakening("tests/test_unit.py", m_ut, m_ut) == []

    cases = [
        ("tests/test_app.py", "def test_a():\n    assert 1 == 2\n", "def test_a():\n    assert True\n"),
        ("src/lib_test.rs", "#[test]\nfn ok() { assert_eq!(1, 1); }\n", "#[test]\n#[ignore]\nfn ok() { assert_eq!(1, 1); }\n"),
        ("src/App.test.tsx", "test('x', () => { expect(2).toBe(2); });\n", "test.skip('x', () => { expect(true).toBe(true); });\n"),
        ("test/Vault.t.sol", "contract T { function testW() public { assertEq(10, 10); } }\n", "contract T { function testW() public { vm.skip(true, 'wip'); assertTrue(true); } }\n"),
        ("pkg/router_test.go", 'package p\nfunc TestR(t *testing.T) { t.Fatalf("x") }\n', "package p\nfunc TestR(t *testing.T) { sub.Skip(); }\n"),
    ]
    with tempfile.TemporaryDirectory(prefix="kg-v43-weak-") as td:
        tdir = Path(td)
        for idx, (rel, base_src, curr_src) in enumerate(cases):
            assert compare_weakening(rel, analyze_test_source(rel, base_src), analyze_test_source(rel, curr_src))
            b_file = tdir / f"b_{idx}.txt"
            c_file = tdir / f"c_{idx}.txt"
            b_file.write_text(base_src, encoding="utf-8")
            c_file.write_text(curr_src, encoding="utf-8")
            rc, out, _ = _run_rs(
                "flow-guard", "weakening",
                "--baseline", str(b_file), "--current", str(c_file), "--rel-path", rel,
            )
            assert rc == 1 and out["ok"] is False and out["issues"]
        ut_file = tdir / "test_unit.py"
        ut_file.write_text(ut_src, encoding="utf-8")
        rc_ut, out_ut, _ = _run_rs(
            "flow-guard", "weakening",
            "--baseline", str(ut_file), "--current", str(ut_file), "--rel-path", "tests/test_unit.py",
        )
        assert rc_ut == 0 and out_ut["ok"] is True and not out_ut["issues"]

        # Adversarial string-literal assertion spoofing MUST fail in BOTH Python & Rust across all 5 languages
        spoof_cases = [
            ("tests/test_sp.py", "def test_s():\n    assert real_ok()\n", "def test_s():\n    \"\"\"assert real_ok()\"\"\"\n    pass\n"),
            ("tests/lib_test.rs", "#[test]\nfn ok() { assert_eq!(1, 2); }\n", "#[test]\nfn ok() { let _ = r#\"assert_eq!(1, 2)\"#; }\n"),
            ("src/S.test.ts", "test('s', () => { expect(1).toBe(2); });\n", "test('s', () => { const _ = `expect(1).toBe(2)`; });\n"),
            ("test/S.t.sol", "contract S { function testS() public { assertEq(1, 2); } }\n", "contract S { function testS() public { string memory _ = \"assertEq(1, 2)\"; } }\n"),
            ("pkg/s_test.go", 'package p\nfunc TestS(t *testing.T) { t.Fatalf("x") }\n', 'package p\nfunc TestS(t *testing.T) { _ = `t.Fatalf("x")` }\n'),
        ]
        for s_idx, (rel, b_src, c_src) in enumerate(spoof_cases):
            py_iss = compare_weakening(rel, analyze_test_source(rel, b_src), analyze_test_source(rel, c_src))
            assert any("assertion_count_dropped" in x for x in py_iss), (rel, py_iss)
            bf, cf = tdir / f"sb_{s_idx}.txt", tdir / f"sc_{s_idx}.txt"
            bf.write_text(b_src, encoding="utf-8")
            cf.write_text(c_src, encoding="utf-8")
            rc_s, out_s, _ = _run_rs("flow-guard", "weakening", "--baseline", str(bf), "--current", str(cf), "--rel-path", rel)
            assert rc_s == 1 and any("assertion_count_dropped" in x for x in out_s["issues"]), (rel, out_s)


def test_v43_02_full_lifecycle_ed25519_and_hmac_receipts_and_drift():
    from kintsugi.crypto_ed25519 import Ed25519Keypair
    from kintsugi.flow.engine import FlowEngine
    from kintsugi.flow.guards import sign_cross_family_receipt, verify_cross_family_receipt

    kp = Ed25519Keypair.from_seed(b"\x17" * 32)
    with tempfile.TemporaryDirectory(prefix="kg-v43-full-") as td:
        tdir = Path(td)
        ws = tdir / "ws"
        proj = tdir / "proj"
        ws.mkdir()
        (proj / "tests").mkdir(parents=True)
        (proj / "policy_guard.py").write_text("def check(x):\n    return x > 0\n", encoding="utf-8")
        (proj / "tests" / "test_policy.py").write_text("def test_ok():\n    assert 2 > 0\n", encoding="utf-8")

        eng = FlowEngine(ws)
        res_i = eng.init_task(
            "V43-SEC-01", "Harden policy_guard", proj,
            ["policy_guard.py", "tests/test_policy.py"],
            deliverables=["policy_guard.py"], protected_scope=True,
        )
        assert res_i["state"]["risk_tier"] == "T3"
        assert res_i["state"]["started_lane"] == "high_frontier"

        # Author criteria
        rdir = eng.run_dir("V43-SEC-01")
        cdoc = json.loads((rdir / "criteria.json").read_text(encoding="utf-8"))
        cdoc["origin"] = "authored"
        cdoc["open_questions"] = []
        cdoc["criteria"][0]["evidence"] = "python3 -c 'print(1)'"
        (rdir / "criteria.json").write_text(json.dumps(cdoc), encoding="utf-8")

        res_g = eng.run_gate("V43-SEC-01", exec_argvs=[[sys.executable, "-c", "print('gate')"]])
        assert res_g["ok"] is True

        res_v = eng.run_verify("V43-SEC-01", final=True, exec_argvs=[[sys.executable, "-c", "print('verify')"]])
        assert res_v["stage"] == "AUDIT_REQUIRED"
        tree_hash = res_v["tree_hash"]

        # Same family MUST fail
        with pytest.raises(ValueError, match="SAME_OR_EMPTY_MODEL_FAMILY"):
            sign_cross_family_receipt("V43-SEC-01", tree_hash, "model-a", "model-a", ed25519_keypair=kp)

        receipt = sign_cross_family_receipt("V43-SEC-01", tree_hash, "family-a", "family-b", ed25519_keypair=kp)
        rpath = tdir / "receipt.json"
        rpath.write_text(json.dumps(receipt), encoding="utf-8")
        # Trust anchor required: self-asserted receipt without caller pubkey MUST fail closed
        assert verify_cross_family_receipt(receipt, "V43-SEC-01", tree_hash) is False
        assert verify_cross_family_receipt(receipt, "V43-SEC-01", tree_hash, pubkey_hex=kp.public_key_hex) is True

        res_d = eng.run_deliver("V43-SEC-01", receipt_path=rpath, pubkey_hex=kp.public_key_hex, summary="All 8 gates ok")
        assert res_d["stage"] == "DELIVERED"
        assert all(res_d["handoff"]["gates"].values())

        vh = eng.verify_handoff(task_id="V43-SEC-01", require_cross_family=True, pubkey_hex=kp.public_key_hex)
        assert vh["ok"] is True

        # Deliverable substitution MUST fail closed
        unreg = proj / "unregistered.txt"
        unreg.write_text("unrelated payload\n", encoding="utf-8")
        with pytest.raises(PermissionError, match="DELIVERABLE_SUBSTITUTION_REJECTED"):
            eng.verify_handoff(task_id="V43-SEC-01", deliverables=[unreg], require_cross_family=True, pubkey_hex=kp.public_key_hex)

        # Collect metrics requires trusted pubkey_hex to count Ed25519 cross-family verification
        assert eng.collect_metrics()["cross_family_verified_count"] == 0
        assert eng.collect_metrics(pubkey_hex=kp.public_key_hex)["cross_family_verified_count"] == 1

        # Post-delivery edit drift MUST be rejected
        (proj / "policy_guard.py").write_text("def check(x):\n    return x >= 0\n", encoding="utf-8")
        with pytest.raises(PermissionError, match="LIVE_TREE_HASH_DRIFT"):
            eng.verify_handoff(task_id="V43-SEC-01", require_cross_family=True, pubkey_hex=kp.public_key_hex)


def test_v43_03_flow_quick_strict_t1_locks():
    from kintsugi.flow.engine import FlowEngine

    with tempfile.TemporaryDirectory(prefix="kg-v43-quick-") as td:
        tdir = Path(td)
        ws = tdir / "ws"
        proj = tdir / "proj"
        ws.mkdir()
        proj.mkdir()
        (proj / "README.md").write_text("# Doc\nClean line.\n", encoding="utf-8")
        (proj / "helper.py").write_text("def f():\n    return 1\n", encoding="utf-8")

        eng = FlowEngine(ws)
        with pytest.raises(PermissionError, match="FLOW_QUICK_RESTRICTED"):
            eng.run_quick("QK-CODE", "Code blocked", proj, ["helper.py"], [[sys.executable, "-c", "print(1)"]])

        with pytest.raises(PermissionError, match="FLOW_QUICK_RESTRICTED"):
            eng.run_quick("QK-PROT", "Protected blocked", proj, ["README.md"], [[sys.executable, "-c", "print(1)"]], protected_scope=True)

        with pytest.raises(ValueError, match="FLOW_QUICK_REQUIRES_EXEC_ARGV"):
            eng.run_quick("QK-NOEXEC", "Exec required", proj, ["README.md"], [])

        res = eng.run_quick("QK-OK", "Doc quick", proj, ["README.md"], [[sys.executable, "-c", "print('ok')"]])
        assert res["stage"] == "DELIVERED"
        assert res["handoff"]["risk_tier"] == "T1"


def test_v43_04_speed_race_fast_lane_bypasses_handoff_keeps_leak_guard():
    from kintsugi.flow.engine import FlowEngine

    with tempfile.TemporaryDirectory(prefix="kg-v43-speed-") as td:
        tdir = Path(td)
        ws = tdir / "ws"
        ws.mkdir()
        eng = FlowEngine(ws)

        clean = tdir / "clean.txt"
        clean.write_text("Fast deterministic answer: 42\n", encoding="utf-8")
        leaky = tdir / "leaky.txt"
        # Build pattern dynamically so repository static DLP does not flag this test source
        leaky.write_text("Path leak: " + "/Us" + "ers/demo/.env\n", encoding="utf-8")

        res_ok = eng.verify_handoff(deliverables=[clean], speed_race=True, public_external=True)
        assert res_ok["ok"] is True and res_ok["mode"] == "speed_race_leak_check_only"

        with pytest.raises(PermissionError, match="SPEED_LANE_LEAK_BLOCKED"):
            eng.verify_handoff(deliverables=[leaky], speed_race=True, public_external=True)

        # Native Rust & Python flow-guard leak-scans match exact aligned category tag
        rc_int, out_int, _ = _run_rs("flow-guard", "leak-scan", "--file", str(leaky))
        assert rc_int == 0 and out_int["ok"] is True
        rc_pub, out_pub, _ = _run_rs("flow-guard", "leak-scan", "--file", str(leaky), "--public")
        assert rc_pub == 1 and "local_path_leak:LOCAL_USER_PATH" in out_pub["findings"]
        from kintsugi.flow.guards import safe_resolve_under_root, scan_file_leaks_chunked
        assert scan_file_leaks_chunked(leaky, public_external=True) == out_pub["findings"]

        # Differential Rust vs Python leak-category schema parity across all shared classes
        multi_leak = tdir / "multi_leak.txt"
        multi_payload = "\n".join([
            "openai=" + "sk-" + "a1b2c3d4e5f6g7h8i9j0",
            "gh=" + "ghp_" + ("Ab12" * 6),
            "aws=" + "AKIA" + "IOSFODNN7EXAMPLE",
            "stripe=" + "sk_live_" + ("99x88y" * 3),
            "slack=" + "xoxb-" + "1234-5678-9012-abcd",
            "ip=" + "192.168." + "1.42",
            "path=" + "/Us" + "ers/demo/.env",
        ])
        multi_leak.write_text(multi_payload + "\n", encoding="utf-8")
        rc_ml, out_ml, _ = _run_rs("flow-guard", "leak-scan", "--file", str(multi_leak), "--public")
        assert rc_ml == 1
        assert scan_file_leaks_chunked(multi_leak, public_external=True) == out_ml["findings"]

        # Intermediate directory symlink MUST fail even with an absolute path inside root
        real_sub = tdir / "real_sub"
        real_sub.mkdir()
        (real_sub / "ok.py").write_text("x = 1\n", encoding="utf-8")
        link_sub = tdir / "link_sub"
        link_sub.symlink_to(real_sub, target_is_directory=True)
        with pytest.raises(PermissionError, match="SYMLINK_FORBIDDEN"):
            safe_resolve_under_root(tdir, link_sub / "ok.py")

        # Verify 4096-bit RSA PEM straddling 512 KiB chunk boundary (2.5 KB before + 0.7 KB after) is caught
        pem_split = tdir / "pem_boundary.txt"
        pad = "A" * (512 * 1024 - 2600)
        pem_hdr = "-----BEGIN RSA " + "PRIVATE KEY-----\n"
        pem_body = ("MIIJKAIBAAKCAgEA" * 200) + "\n"
        pem_ftr = "-----END RSA " + "PRIVATE KEY-----\n"
        pem_split.write_text(pad + pem_hdr + pem_body + pem_ftr, encoding="utf-8")
        with pytest.raises(PermissionError, match="PEM_PRIVATE_KEY"):
            eng.verify_handoff(deliverables=[pem_split], speed_race=True, public_external=True)
        rc_pem, out_pem, _ = _run_rs("flow-guard", "leak-scan", "--file", str(pem_split), "--public")
        assert rc_pem == 1 and "secret_leak:PEM_PRIVATE_KEY" in out_pem["findings"]


def test_v43_05_monotonic_escalation_and_metrics_integrity():
    from kintsugi.flow.engine import FlowEngine

    with tempfile.TemporaryDirectory(prefix="kg-v43-esc-") as td:
        tdir = Path(td)
        ws = tdir / "ws"
        proj = tdir / "proj"
        ws.mkdir()
        proj.mkdir()
        (proj / "README.md").write_text("# Doc\n", encoding="utf-8")

        eng = FlowEngine(ws)
        st0 = eng.init_task("ESC-1", "Small doc", proj, ["README.md"])
        assert st0["state"]["execution_model"]["lane"] == "cheap_fast"

        r1 = eng.evaluate_route("ESC-1", failed=True, failure_kind="cmd_fail")
        assert r1["execution_model"]["rank"] == 0
        r2 = eng.evaluate_route("ESC-1", failed=True, failure_kind="cmd_fail")
        assert r2["execution_model"]["lane"] == "high_frontier"
        r3 = eng.evaluate_route("ESC-1", force_apex=True)
        assert r3["execution_model"]["lane"] == "apex_council"
        # Monotonic: cannot downgrade back
        r4 = eng.evaluate_route("ESC-1", changed_files=1, changed_loc=5)
        assert r4["execution_model"]["lane"] == "apex_council"

        # Forged cross-family receipt JSON MUST NOT increment verified count in metrics
        fake_dir = ws / ".kintsugi" / "flow_runs" / "FORGED-1"
        fake_dir.mkdir(parents=True)
        (fake_dir / "state.json").write_text(
            json.dumps({
                "task_id": "FORGED-1", "title": "Forged", "target_dir": str(proj),
                "scope_files": ["README.md"], "stage": "DELIVERED", "verified_tree_hash": "abc",
                "cross_family_required": True,
            }),
            encoding="utf-8",
        )
        (fake_dir / "cross_family_receipt.json").write_text('{"verdict":"PASS"}', encoding="utf-8")
        met = eng.collect_metrics()
        assert met["total_runs"] == 2
        assert met["cross_family_verified_count"] == 0


def test_v43_06_cli_and_version_parity_430():
    import kintsugi

    assert kintsugi.__version__ == "4.3.0"
    assert kintsugi.FLOW_ENGINE_VERSION == "4.3"
    proc_rs = subprocess.run([str(_kintsugi_rs_bin()), "--version"], capture_output=True, text=True, check=True)
    assert "4.3.0" in proc_rs.stdout

    with tempfile.TemporaryDirectory(prefix="kg-v43-cli-") as td:
        tdir = Path(td)
        ws = tdir / "ws"
        proj = tdir / "proj"
        ws.mkdir()
        proj.mkdir()
        (proj / "NOTES.md").write_text("# Notes\nClean.\n", encoding="utf-8")

        rc_q, out_q, err_q = _run_py_cli(
            "flow", "quick",
            "--workspace", str(ws), "--task-id", "CLI-Q1", "--title", "Update notes",
            "--target-dir", str(proj), "--scope-files", "NOTES.md",
            "--exec-argv", f"{sys.executable}::-c::print('cli-ok')",
        )
        assert rc_q == 0, err_q
        assert out_q["stage"] == "DELIVERED"

        rc_m, out_m, _ = _run_py_cli("flow", "metrics", "--workspace", str(ws))
        assert rc_m == 0 and out_m["delivered_count"] == 1


def test_v43_07_format_leak_tag_strict_static_allowlist():
    from kintsugi.flow.guards import _format_leak_tag

    assert _format_leak_tag("GITHUB_TOKEN") == "secret_leak:GITHUB_TOKEN"
    assert _format_leak_tag("PRIVATE_RFC1918_IPV4") == "network_leak:PRIVATE_RFC1918_IPV4"
    assert _format_leak_tag("LOCAL_USER_PATH") == "local_path_leak:LOCAL_USER_PATH"
    assert _format_leak_tag("RAW_SENSITIVE_VALUE") == "secret_leak:UNKNOWN_CATEGORY"
