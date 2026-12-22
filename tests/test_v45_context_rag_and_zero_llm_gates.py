"""Kintsugi Harness v4.5.0 comprehensive adversarial suite (Token/RAG/Focus + Zero-LLM Risk Gates)."""

from __future__ import annotations

import json
import sys
import tempfile
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest

from kintsugi.flow.atomic_patch import (
    apply_planned_writes,
    rollback_planned_writes,
    validate_and_plan_edits,
    with_cpu_slot,
    with_step_lease,
)
from kintsugi.flow.cli_flow import handle_flow_cli
from kintsugi.flow.document_rag import (
    candidate_doc_files,
    lookup_document_by_id,
    refresh_document_rag,
    select_relevant_documents,
    source_stat_fingerprint,
)
from kintsugi.flow.engine import FlowEngine
from kintsugi.flow.patch_preflight import CatalogStatCache, audit_patch_bundle
from kintsugi.flow.red_and_coverage import (
    RUNTIME_EDGE_CLASSES,
    classify_red_on_base_outcome,
    derive_required_edge_classes,
    plan_runtime_case_coverage,
    verify_red_on_base,
    verify_runtime_case_coverage,
)
from kintsugi.flow.review_snapshot import (
    build_agent_memory_pack,
    build_review_task_snapshot,
    distill_skill_card,
    resolve_skill_route,
)
from kintsugi.flow.risk_gates import (
    evaluate_blindspot_score,
    scan_diff_cybersecurity,
    scan_diff_log_hygiene,
)
from kintsugi.flow.zero_token_diag import (
    compress_diagnostic_output,
    focus_code_outline,
    format_metrics_brief,
    format_status_brief,
    strip_ansi,
)


def test_document_rag_round_robin_merge_prune_same_size_and_lookup_guards():
    with tempfile.TemporaryDirectory() as td:
        base = Path(td)
        r_big, r_small = base / "big", base / "small"
        r_big.mkdir()
        r_small.mkdir()
        for i in range(10):
            (r_big / f"doc_{i}.md").write_text(f"# Shipping Rule {i}\nDetails {i}\n", encoding="utf-8")
        (r_big / ".env.md").write_text("# Secret env\n", encoding="utf-8")
        (r_small / "guide.md").write_text("# Payment Rounding Guide\nRounding rules\n", encoding="utf-8")
        (r_small / "extra.md").write_text("# Invoice Policy\nExtra\n", encoding="utf-8")
        cache = base / "rag.json"

        # Round-robin fairness ensures small repo is represented even under tiny cap
        cands = candidate_doc_files({"big": r_big, "small": r_small}, max_docs=4)
        repos = [r for r, _ in cands]
        assert "small" in repos and "big" in repos
        assert all(".env" not in rel for _, rel in cands)

        # Concurrent repo-scoped refresh preserves sibling repo entries
        errs = []

        def _ref(name, path):
            try:
                refresh_document_rag(cache, {name: path}, scope_repos=[name])
            except Exception as exc:
                errs.append(exc)

        t1 = threading.Thread(target=_ref, args=("big", r_big))
        t2 = threading.Thread(target=_ref, args=("small", r_small))
        t1.start()
        t2.start()
        t1.join()
        t2.join()
        assert not errs

        # Pointer-only caps (T1/T2=2, T3/T4=3) & zero inline snippet
        ptrs_t1 = select_relevant_documents(cache, "shipping rule rounding", risk_tier="T1")
        ptrs_t3 = select_relevant_documents(cache, "shipping rule rounding", risk_tier="T3")
        assert len(ptrs_t1) == 2 and len(ptrs_t3) == 3
        assert all(p["untrusted_ref"] is True and "content" not in p and "snippet" not in p for p in ptrs_t3)

        # Lookup works cleanly with untrusted label & control-token defanging
        p_small = select_relevant_documents(cache, "payment rounding", risk_tier="T1")[0]
        looked = lookup_document_by_id(cache, p_small["doc_id"], {"small": r_small}, brief=True)
        assert looked["ok"] is True and looked["trust_label"] == "UNTRUSTED_REFERENCE"

        # Same-size replacement detected by stat fingerprint & fails closed on stale SHA lookup
        old_fp = source_stat_fingerprint(r_small, ["guide.md"])
        (r_small / "guide.md").write_text("# Payment Rounding XXXXX\nRounding rules\n", encoding="utf-8")
        new_fp = source_stat_fingerprint(r_small, ["guide.md"])
        assert new_fp != old_fp
        with pytest.raises(PermissionError, match="DOC_SHA_MISMATCH_OR_STALE"):
            lookup_document_by_id(cache, p_small["doc_id"], {"small": r_small})

        # Scoped refresh prunes deleted doc from small repo while preserving big repo docs
        (r_small / "extra.md").unlink()
        rep = refresh_document_rag(cache, {"small": r_small}, scope_repos=["small"])
        assert rep["pruned"] == 1
        cat = json.loads(cache.read_text(encoding="utf-8"))
        assert any(v["repo"] == "big" for v in cat["docs"].values())
        assert not any(v["rel_path"] == "extra.md" for v in cat["docs"].values())


def test_zero_token_diag_code_focus_and_brief_projections():
    raw_pass = "\x1b[32myarn run test\x1b[0m\n" + ("progress line\n" * 40) + "\x1b[32mDone in 1.2s\x1b[0m\n"
    assert "\x1b" not in strip_ansi(raw_pass)
    p_res = compress_diagnostic_output(raw_pass, passed=True, max_pass_tokens=35)
    assert p_res["status"] == "PASS" and p_res["estimated_tokens"] <= 35

    raw_fail = "\n".join(
        ["yarn run pytest", "at foo (node_modules/pkg/index.js:12:3)"]
        + [f"FAILED tests/test_mod.py::test_{i}: AssertionError expected {i} got {i + 1}" for i in range(40)]
    )
    f_res = compress_diagnostic_output(raw_fail, passed=False, max_fail_tokens=180)
    assert f_res["status"] == "FAIL" and f_res["estimated_tokens"] <= 180 and f_res["truncated"] is True
    assert all("node_modules" not in ln for ln in f_res["error_lines"])

    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        (root / "a.py").write_text("class Ship:\n    pass\ndef fee():\n    return 0\n", encoding="utf-8")
        (root / "b.rs").write_text("pub struct Guard;\npub fn check() {}\n", encoding="utf-8")
        (root / "c.ts").write_text("export interface Order { id: string }\nexport function calc() {}\n", encoding="utf-8")
        (root / "d.go").write_text("type Store struct{}\nfunc Run() {}\n", encoding="utf-8")
        (root / "e.sol").write_text("contract Vault {\nfunction deposit() external {}\n}\n", encoding="utf-8")
        outline = focus_code_outline(root, ["a.py", "b.rs", "c.ts", "d.go", "e.sol"])
        assert outline["file_count"] == 5
        sym_map = {f["path"]: {s["name"] for s in f["symbols"]} for f in outline["files"]}
        assert "Ship" in sym_map["a.py"] and "check" in sym_map["b.rs"]
        assert "Order" in sym_map["c.ts"] and "Run" in sym_map["d.go"] and "Vault" in sym_map["e.sol"]

    sb = format_status_brief({"ok": True, "state": {"task_id": "T1", "stage": "INIT", "risk_tier": "T1", "attempts": ["a01"], "execution_model": {"lane": "cheap_fast"}}, "live_tree_hash": "abcdef1234567890"})
    mb = format_metrics_brief({"ok": True, "total_runs": 5, "delivered_count": 4, "cheap_pass_rate_pct": 80.0})
    assert sb["tree_hash_short"] == "abcdef123456" and sb["attempts"] == 1
    assert mb["delivered"] == 4 and mb["cheap_pass_rate_pct"] == 80.0


def test_review_snapshot_agent_memory_pack_skill_card_and_explicit_routing():
    bloated_task = {
        "task_id": "ERP-1",
        "title": "Fix rounding",
        "risk_tier": "T2",
        "scope_files": ["a.py"],
        "criteria": [{"id": "C1"}],
        "planner_noise": ["x" * 2000 for _ in range(25)],
        "body": "secret-verbatim-body",
        "permissions": {"allow_all": True},
    }
    snap = build_review_task_snapshot(bloated_task)
    assert len(json.dumps(snap)) < len(json.dumps(bloated_task)) * 0.05
    assert "planner_noise" not in snap and "body" not in snap and "permissions" not in snap

    with tempfile.TemporaryDirectory() as td:
        proj = Path(td)
        (proj / "README.md").write_text("# Demo\n", encoding="utf-8")
        lessons = [{"id": f"L{i}", "text": f"Rule {i}"} for i in range(12)]
        reused = build_agent_memory_pack(
            task_id="M1", risk_tier="T1", target_dir=proj, scope_files=["README.md"],
            existing_pack_sha="a" * 64, expected_pack_sha="a" * 64, context_pack_stale=False,
        )
        assert reused["mode"] == "POINTER_ONLY" and reused["reused"] is True

        rebuilt_t1 = build_agent_memory_pack(
            task_id="M1", risk_tier="T1", target_dir=proj, scope_files=["README.md"],
            lessons=lessons, existing_pack_sha="a" * 64, expected_pack_sha="b" * 64,
            document_pointers=[{"doc_id": "DOC-1234567890", "repo": "r", "rel_path": "a.md", "section": "S", "line": 3, "short_sha": "abcdef123456"}],
        )
        assert rebuilt_t1["mode"] == "FULL_REBUILD" and len(rebuilt_t1["context_pack"]["lessons"]) == 3
        assert len(rebuilt_t1["context_pack"]["document_pointers"]) == 1

        rebuilt_t3 = build_agent_memory_pack(
            task_id="M2", risk_tier="T3", target_dir=proj, scope_files=["README.md"],
            lessons=lessons, context_pack_stale=True,
        )
        assert len(rebuilt_t3["context_pack"]["lessons"]) == 5

    card = distill_skill_card("# Title\n- Must validate inputs.\n" + ("- Extra detail line\n" * 60), skill_id="sec-check", max_tokens=80)
    assert card["estimated_tokens"] <= 80 and "Must validate inputs." in card["card_text"]

    catalog = [{"id": "gemini-vision", "path": "_catalog/gemini-vision/SKILL.md"}, {"id": "sql-audit", "path": "_catalog/sql-audit/SKILL.md"}]
    r_none = resolve_skill_route("refactor shipping fee helper", catalog)
    assert r_none["active_prompt_injection"] is False and r_none["selected_count"] == 0
    r_exp = resolve_skill_route("use gemini-vision for screenshot", catalog)
    assert r_exp["selected_count"] == 1 and r_exp["matched_skills"][0]["id"] == "gemini-vision"


def test_atomic_patch_rollback_and_cpu_slot_lease():
    with tempfile.TemporaryDirectory() as td:
        proj = Path(td) / "proj"
        locks = Path(td) / "locks"
        proj.mkdir()
        (proj / "f1.py").write_text("x = 1\n", encoding="utf-8")

        # Reject protected scope & >3 files & leak & symlink traversal
        with pytest.raises(PermissionError, match="PROTECTED_SCOPE"):
            validate_and_plan_edits(proj, [{"path": "f1.py", "content": "x = 2\n"}], protected_scope=True)
        with pytest.raises(PermissionError, match="EDIT_FILE_LIMIT_EXCEEDED"):
            validate_and_plan_edits(proj, [{"path": f"f{i}.py", "content": "x = 1\n"} for i in range(4)])
        with pytest.raises(PermissionError, match="EDIT_LEAK_BLOCKED"):
            validate_and_plan_edits(proj, [{"path": "f1.py", "content": "k = 'ghp_" + "A1B2C3D4E5F6G7H8I9J0K1'\n"}])

        plan = validate_and_plan_edits(proj, [{"path": "f1.py", "content": "x = 2\n"}, {"path": "new.py", "content": "y = 3\n"}])
        applied = apply_planned_writes(plan)
        assert (proj / "f1.py").read_text(encoding="utf-8") == "x = 2\n" and (proj / "new.py").is_file()
        rb = rollback_planned_writes(applied)
        assert rb["ok"] is True and (proj / "f1.py").read_text(encoding="utf-8") == "x = 1\n" and not (proj / "new.py").exists()

        # Exclusive CPU slot & timeout
        with with_cpu_slot(locks, max_slots=1, timeout_sec=0.5) as slot:
            assert slot == 0
            with pytest.raises(TimeoutError, match="CPU_SLOT_TIMEOUT"):
                with with_cpu_slot(locks, max_slots=1, timeout_sec=0.1):
                    pass
        with with_step_lease(locks, "build/app") as lp:
            assert lp.is_file()


def test_blindspot_cyber_gate_and_log_hygiene():
    diff_risky = "\n".join([
        "diff --git a/src/auth/guard.py b/src/auth/guard.py",
        "+++ b/src/auth/guard.py",
        "@@ -1,3 +1,5 @@",
        "-assert user.is_admin",
        "+subprocess.run(cmd, shell=True)",
        "+logger.info('auth', authorization=token)",
        "+DB_QUERY_LOGGING=true",
    ])
    bs = evaluate_blindspot_score(diff_risky, guard_paths=["src/auth/guard.py"])
    assert bs["guard_touched"] is True and bs["route"] == "L3_DUAL" and bs["score"] >= 75

    cg_bad = scan_diff_cybersecurity(diff_risky, justifications={"auth_rbac_guard": "N/A"})
    assert cg_bad["ok"] is False and "auth_rbac_guard" in cg_bad["blocked_surfaces"]
    assert any(f["kind"] == "DANGEROUS_SINK" for f in cg_bad["findings"])

    lh = scan_diff_log_hygiene(diff_risky)
    assert lh["ok"] is False
    kinds = {f["kind"] for f in lh["findings"]}
    assert "SENSITIVE_LOG_FIELD" in kinds and "DB_QUERY_LOGGING_ENABLED" in kinds


def test_red_on_base_and_runtime_case_coverage_13_classes():
    assert classify_red_on_base_outcome(0, "ok", "") == "PASS_ON_BASE"
    assert classify_red_on_base_outcome(1, "", "SyntaxError: invalid syntax") == "SYNTAX_OR_IMPORT_ERROR"
    assert classify_red_on_base_outcome(2, "", "ERROR collecting test_a.py") == "COLLECTION_ERROR"
    assert classify_red_on_base_outcome(1, "FAILED test_a.py::test_x\nAssertionError: 1 != 2", "") == "RED_ASSERTION_FAIL"

    with tempfile.TemporaryDirectory() as td:
        red = verify_red_on_base([sys.executable, "-c", "assert 1 == 2"], td)
        assert red["ok"] is True and red["outcome"] == "RED_ASSERTION_FAIL"
        green = verify_red_on_base([sys.executable, "-c", "assert 1 == 1"], td)
        assert green["ok"] is False and green["outcome"] == "PASS_ON_BASE"

    assert len(RUNTIME_EDGE_CLASSES) == 13
    req = derive_required_edge_classes("T1", "check auth role and decimal rounding")
    assert "permission" in req and "boundary" in req

    cases = [
        {"id": "c1", "kind": "happy", "edge_class": "empty"},
        {"id": "c2", "kind": "negative", "edge_class": "special_chars"},
        {"id": "c3", "kind": "edge", "edge_class": "permission"},
        {"id": "c4", "kind": "edge", "edge_class": "boundary"},
    ]
    plan = plan_runtime_case_coverage("COV-1", "T1", cases, diff_text="auth decimal")
    ok_res = verify_runtime_case_coverage(plan, {"plan_sha256": plan["plan_sha256"], "cases": [{"id": c["id"], "status": "passed"} for c in cases]})
    assert ok_res["ok"] is True

    tampered = dict(plan, task_id="TAMPERED")
    assert verify_runtime_case_coverage(tampered, {"plan_sha256": plan["plan_sha256"], "cases": []})["reason"] == "PLAN_SHA_MISMATCH"
    missing = verify_runtime_case_coverage(plan, {"plan_sha256": plan["plan_sha256"], "cases": [{"id": "c1", "status": "passed"}]})
    assert missing["ok"] is False and "c2" in missing["missing_cases"]


def test_patch_audit_catalog_stat_cache_and_cli_brief(capsys):
    bad_patch = "diff --git a/x.py b/x.py\n+p = '/Us" + "ers/alice/secret'\n+ip = '192.168" + ".1.50'\nGIT binary patch\n"
    pa = audit_patch_bundle(bad_patch, pr_body="token=ghp_" + "A1B2C3D4E5F6G7H8I9J0K1")
    assert pa["ok"] is False
    kinds = {f["kind"] for f in pa["findings"]}
    assert "LOCAL_PATH_LEAK" in kinds and "PRIVATE_LAN_IP_LEAK" in kinds and "BINARY_PATCH_FORBIDDEN" in kinds
    assert audit_patch_bundle("diff --git a/x.py b/x.py\n+x = 1\n")["ok"] is True

    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        doc = root / "rules.json"
        doc.write_text('{"v": 1}\n', encoding="utf-8")
        cache = CatalogStatCache()
        calls = 0

        def _load(r: Path):
            nonlocal calls
            calls += 1
            return json.loads((r / "rules.json").read_text(encoding="utf-8"))

        assert cache.get_or_load(root, ["rules.json"], _load)["v"] == 1
        assert cache.get_or_load(root, ["rules.json"], _load)["v"] == 1
        assert cache.stat_hits == 1 and calls == 1
        # Same-size replacement triggers reload
        doc.write_text('{"v": 2}\n', encoding="utf-8")
        assert cache.get_or_load(root, ["rules.json"], _load)["v"] == 2
        assert cache.reloads == 2

        # End-to-end CLI --brief smoke check
        ws, proj = root / "ws", root / "proj"
        ws.mkdir()
        proj.mkdir()
        (proj / "README.md").write_text("# Doc\n", encoding="utf-8")
        FlowEngine(ws).init_task("B1", "Brief test", proj, ["README.md"])
        rc = handle_flow_cli(SimpleNamespace(command="flow", flow_action="status", workspace=str(ws), task_id="B1", brief=True))
        assert rc == 0
        out = json.loads(capsys.readouterr().out)
        assert out["task_id"] == "B1" and "tree_hash_short" in out


def test_gpt_round1_adversarial_closures(capsys):
    import os
    import stat

    # AP-01..05: stale pre-image conflict, symlink root/parent rejection, 0o755 mode preservation,
    # interior-unchanged LOC diff
    with tempfile.TemporaryDirectory() as td:
        proj = Path(td) / "proj"
        outside = Path(td) / "outside"
        proj.mkdir()
        outside.mkdir()
        sym_root = Path(td) / "sym_root"
        sym_root.symlink_to(outside)

        with pytest.raises(PermissionError, match="SYMLINK_ROOT"):
            validate_and_plan_edits(sym_root, [{"path": "a.py", "content": "x=1\n"}])

        # Executable mode 0o755 preserved on edit & rollback
        sh = proj / "run.sh"
        sh.write_text("#!/bin/sh\necho hi\n", encoding="utf-8")
        os.chmod(sh, 0o755)
        plan_sh = validate_and_plan_edits(proj, [{"path": "run.sh", "content": "#!/bin/sh\necho bye\n"}])
        applied_sh = apply_planned_writes(plan_sh)
        assert stat.S_IMODE(os.lstat(sh).st_mode) == 0o755
        rollback_planned_writes(applied_sh)
        assert stat.S_IMODE(os.lstat(sh).st_mode) == 0o755

        # Concurrent creation conflict on new file
        plan_new = validate_and_plan_edits(proj, [{"path": "race.py", "content": "a=1\n"}])
        (proj / "race.py").write_text("other=1\n", encoding="utf-8")
        with pytest.raises(RuntimeError, match="EDIT_CONFLICT_ALREADY_EXISTS"):
            apply_planned_writes(plan_new)
        assert (proj / "race.py").read_text(encoding="utf-8") == "other=1\n"

        # 2-line edit on 200-line file reports line_delta == 2 (not 200)
        lines = [f"v{i} = {i}" for i in range(200)]
        big = proj / "big.py"
        big.write_text("\n".join(lines) + "\n", encoding="utf-8")
        lines[0] = "v0 = 999"
        lines[199] = "v199 = 999"
        big_plan = validate_and_plan_edits(proj, [{"path": "big.py", "content": "\n".join(lines) + "\n"}], max_loc=10)
        assert big_plan["total_line_delta"] == 2

    # RG-01..05: deleted guard file, removed security check, multiline PII logger, requirements.txt placeholder
    del_diff = "\n".join([
        "diff --git a/src/auth/guard.py b/src/auth/guard.py",
        "--- a/src/auth/guard.py",
        "+++ /dev/null",
        "@@ -1,2 +0,0 @@",
        "-if not require_auth(user):",
        "-    raise PermissionError()",
        "diff --git a/requirements.txt b/requirements.txt",
        "--- a/requirements.txt",
        "+++ b/requirements.txt",
        "@@ -1,1 +1,2 @@",
        "+badpkg==1.0",
        "diff --git a/app.py b/app.py",
        "--- a/app.py",
        "+++ b/app.py",
        "@@ -1,1 +1,4 @@",
        "+logger.info(",
        "+    'user',",
        "+    customer_phone=phone,",
        "+)",
    ])
    bs_del = evaluate_blindspot_score(del_diff, guard_paths=["src/auth/guard.py"])
    assert bs_del["guard_touched"] is True and bs_del["route"] == "L3_DUAL"
    cg_del = scan_diff_cybersecurity(del_diff, justifications={"auth_rbac_guard": "skip", "supply_chain_infra": "unchanged"})
    assert cg_del["ok"] is False and "auth_rbac_guard" in cg_del["blocked_surfaces"] and "supply_chain_infra" in cg_del["blocked_surfaces"]
    assert any(f["kind"] == "SECURITY_FILE_DELETED" for f in cg_del["findings"])
    lh_del = scan_diff_log_hygiene(del_diff)
    assert lh_del["ok"] is False and any(f["kind"] == "SENSITIVE_LOG_FIELD" for f in lh_del["findings"])

    # RC-01..07: generic failure rejected, forged empty T4 plan rejected, duplicate result rejected, invalid tier rejected
    assert classify_red_on_base_outcome(1, "error: invalid flag --foo", "") == "ENV_OR_TOOL_ERROR"
    with pytest.raises(ValueError, match="INVALID_RISK_TIER"):
        derive_required_edge_classes("T99")
    empty_t4 = {"schema": "RuntimeCaseCoverage/1", "task_id": "X", "risk_tier": "T4", "required_edge_classes": [], "cases": []}
    assert verify_runtime_case_coverage(empty_t4, {"plan_sha256": "", "cases": []})["reason"] == "EMPTY_OR_INVALID_PLAN_CASES"
    t1_cases = [{"id": "c1", "kind": "happy", "edge_class": "empty"}, {"id": "c2", "kind": "negative", "edge_class": "special_chars"}, {"id": "c3", "kind": "edge", "edge_class": "empty"}]
    p_t1 = plan_runtime_case_coverage("DUP", "T1", t1_cases)
    dup_res = verify_runtime_case_coverage(p_t1, {"plan_sha256": p_t1["plan_sha256"], "cases": [{"id": "c1", "status": "failed"}, {"id": "c1", "status": "passed"}, {"id": "c2", "status": "passed"}, {"id": "c3", "status": "passed"}]})
    assert dup_res["ok"] is False and dup_res["reason"] == "DUPLICATE_RESULT_CASE_IDS"

    # DR-01, DR-04, DR-05, RS-01..04, ZD-01, ZD-04, PP-01..04
    with tempfile.TemporaryDirectory() as td:
        base = Path(td)
        repo = base / "repo"
        repo.mkdir()
        (repo / "guide.md").write_text("# Guide\nBody\n", encoding="utf-8")
        cache = base / "rag.json"
        refresh_document_rag(cache, {"r1": repo})
        assert select_relevant_documents(cache, "guide", repo_filter=[]) == []
        with pytest.raises(FileNotFoundError, match="MISSING_REPO_ROOT"):
            refresh_document_rag(cache, {"r1": base / "does-not-exist"})
        sym_r = base / "sym_repo"
        sym_r.symlink_to(repo)
        with pytest.raises(PermissionError, match="SYMLINK_REPO_ROOT"):
            refresh_document_rag(cache, {"r1": sym_r})

        # RS-01: invalid non-64-hex SHA never triggers pointer reuse
        mem = build_agent_memory_pack(
            task_id="R1", risk_tier="T1", target_dir=repo, scope_files=["guide.md"],
            existing_pack_sha="not-a-sha", expected_pack_sha="not-a-sha",
        )
        assert mem["mode"] == "FULL_REBUILD"

        # RS-04: negated mention does not activate catalog skill
        cat = [{"id": "gemini-vision", "path": "_catalog/gemini-vision/SKILL.md"}]
        assert resolve_skill_route("do not use gemini-vision here", cat)["selected_count"] == 0

        # RS-02/RS-03: SkillCard preserves newline rule prioritization and respects tight budget
        sc = distill_skill_card("# Header\n- Must validate.\n- Extra " + ("word " * 100), skill_id="s1", max_tokens=40)
        assert sc["estimated_tokens"] <= 40 and "Must validate." in sc["card_text"]

        # ZD-01: multiline synthetic key block redacted before line splitting
        hdr = "-----BEGIN " + "RSA PRIVATE KEY-----"
        ftr = "-----END " + "RSA PRIVATE KEY-----"
        body_tok = "SYNTH" + "1234567890" + "ABCDEF"
        zd = compress_diagnostic_output(f"{hdr}\n{body_tok}\n{ftr}\nAssertionError: boom", passed=False)
        assert body_tok not in json.dumps(zd)

        # ZD-04: commented-out Rust fn ignored
        (repo / "lib.rs").write_text("// pub fn fake() {}\n/* pub fn fake2() {} */\npub fn real() {}\n", encoding="utf-8")
        ol = focus_code_outline(repo, ["lib.rs"])
        assert [s["name"] for s in ol["files"][0]["symbols"]] == ["real"]

        # PP-02 & PP-03: standard Binary files summary & /home path caught
        assert audit_patch_bundle("Binary files a/x.png and b/x.png differ\n")["ok"] is False
        assert audit_patch_bundle("", pr_body="see /home/bob/work/app.py")["ok"] is False

        # PP-04: symlinked catalog rejected
        sym_doc = repo / "sym.json"
        sym_doc.symlink_to(repo / "guide.md")
        with pytest.raises(PermissionError, match="SYMLINK_CATALOG"):
            CatalogStatCache().get_or_load(repo, ["sym.json"], lambda r: {})

        # RC-07: coverage-verify CLI consumes raw coverage-plan JSON output
        in_p = base / "cov_in.json"
        plan_p = base / "cov_plan.json"
        res_p = base / "cov_res.json"
        in_p.write_text(json.dumps({"task_id": "CLI-COV", "risk_tier": "T1", "cases": t1_cases}), encoding="utf-8")
        assert handle_flow_cli(SimpleNamespace(command="flow", flow_action="coverage-plan", file=str(in_p))) == 0
        raw_plan_out = json.loads(capsys.readouterr().out)
        plan_p.write_text(json.dumps(raw_plan_out), encoding="utf-8")
        res_p.write_text(json.dumps({"plan_sha256": raw_plan_out["plan"]["plan_sha256"], "cases": [{"id": c["id"], "status": "passed"} for c in t1_cases]}), encoding="utf-8")
        assert handle_flow_cli(SimpleNamespace(command="flow", flow_action="coverage-verify", plan=str(plan_p), results=str(res_p))) == 0
        assert json.loads(capsys.readouterr().out)["ok"] is True


def test_gpt_round2_p1_and_p2_closures(monkeypatch):
    from kintsugi.flow.cli_flow import _parse_repo_map
    import kintsugi.flow.atomic_patch as ap_mod

    # P1-01: failed write inside _exclusive_create_bytes cleans up partial file
    with tempfile.TemporaryDirectory() as td:
        import os
        proj = Path(td).resolve()
        def _boom_fdopen(fd, mode):
            os.close(fd)
            class _F:
                def __enter__(self): return self
                def __exit__(self, *a): return False
                def write(self, data): raise OSError("ENOSPC")
            return _F()
        monkeypatch.setattr(ap_mod.os, "fdopen", _boom_fdopen)
        with pytest.raises(OSError, match="ENOSPC"):
            ap_mod._exclusive_create_bytes(proj, "partial.txt", b"abc")
        assert not (proj / "partial.txt").exists()

    # P1-02: plan pins canonical target_dir even after os.chdir
    with tempfile.TemporaryDirectory() as td:
        repo = Path(td) / "repo"
        sub = repo / "src"
        repo.mkdir()
        sub.mkdir()
        old_cwd = Path.cwd()
        try:
            import os
            os.chdir(repo)
            plan = validate_and_plan_edits(".", [{"path": "root_only.txt", "content": "ok\n"}])
            os.chdir(sub)
            assert Path(plan["target_dir"]).resolve() == repo.resolve()
        finally:
            os.chdir(old_cwd)

    # P1-03: commenting out a security check (space or tab) triggers SECURITY_CHECK_REMOVED & BlindSpot L3
    for repl in ("# verify_signature(data)", "pass # verify_signature(data)", "pass\t# verify_signature(data)"):
        cmt_diff = f"diff --git a/x.py b/x.py\n--- a/x.py\n+++ b/x.py\n@@ -1 +1 @@\n-verify_signature(data)\n+{repl}\n"
        assert evaluate_blindspot_score(cmt_diff)["route"] in ("L3", "L3_DUAL")
        assert any(f["kind"] == "SECURITY_CHECK_REMOVED" for f in scan_diff_cybersecurity(cmt_diff)["findings"])

    # P1-04: adding sensitive field inside existing context-opened logger call is caught
    ctx_log_diff = "diff --git a/x.py b/x.py\n--- a/x.py\n+++ b/x.py\n@@ -1,3 +1,3 @@\n logger.info(\n-    order.id,\n+    customer.email,\n )\n"
    assert scan_diff_log_hygiene(ctx_log_diff)["ok"] is False

    # P1-05: ReferenceError/TypeError with expect(...) excerpt is NOT RED_ASSERTION_FAIL
    assert classify_red_on_base_outcome(1, "ReferenceError: value is not defined\n> 12 | expect(value).toBe(true)", "") == "SYNTAX_OR_IMPORT_ERROR"
    assert classify_red_on_base_outcome(1, "TypeError: x is not a function\n> 12 | expect(x()).toBe(true)", "") == "SYNTAX_OR_IMPORT_ERROR"

    # P1-06: empty repo spec rejected
    with pytest.raises(ValueError, match="INVALID_REPO_SPEC"):
        _parse_repo_map(["missing="])

    # P1-07 & ZD-02..05: plaintext password & bare token redacted, 1-token budget honored, AssertionError prioritized, TS typed const, path scrubbed
    pw_tok = "A7mV9Qxr43Tbf57IzLdHc2ow"
    zd_pw = compress_diagnostic_output(f'Error: password="{pw_tok}" token=examplevalue', passed=False)
    assert pw_tok not in json.dumps(zd_pw) and "examplevalue" not in json.dumps(zd_pw)
    assert compress_diagnostic_output("Error: x", passed=True, max_pass_tokens=1)["estimated_tokens"] <= 1
    assert compress_diagnostic_output("Error: x", passed=False, max_fail_tokens=1)["estimated_tokens"] <= 1
    zd_tiny = compress_diagnostic_output("Error: very long failure message text here", passed=False, max_fail_tokens=4)
    assert zd_tiny["estimated_tokens"] <= 4
    zd_prio = compress_diagnostic_output("Error: unrelated\nAssertionError: bad", passed=False)
    assert "AssertionError: bad" in zd_prio["summary"]

    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        (root / "m.ts").write_text("export const port: number = 1;\n", encoding="utf-8")
        ol = focus_code_outline(root, ["m.ts", "/home/alice/private.py"])
        ts_entry = [f for f in ol["files"] if f["path"] == "m.ts"][0]
        bad_entry = [f for f in ol["files"] if f["status"] == "UNREADABLE"][0]
        assert any(s["name"] == "port" for s in ts_entry["symbols"])
        assert "alice" not in bad_entry["path"]

    # RS-03, RS-04, PP-02, PP-03, PP-04
    assert distill_skill_card("long text " * 20, skill_id="s", max_tokens=8)["estimated_tokens"] <= 8
    cat = [{"id": "gemini-vision", "path": "_catalog/gemini-vision/SKILL.md"}]
    for neg in ("do not use `gemini-vision`", "never use $gemini-vision", "do not use the gemini-vision skill"):
        assert resolve_skill_route(neg, cat)["selected_count"] == 0
    assert audit_patch_bundle("", pr_body='"/home/alice"')["ok"] is False
    assert audit_patch_bundle("Binary files a/x and b/x differ\r\n")["ok"] is False
    with tempfile.TemporaryDirectory() as td:
        with pytest.raises(ValueError):
            CatalogStatCache().get_or_load(td, ["../README.md"], lambda r: {})
