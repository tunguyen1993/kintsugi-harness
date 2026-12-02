"""Kintsugi v4.2 tests: Software Garden, Signed VerificationBundle/1, Rust RuleIR Arch Predicates & Sandbox Hardening."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = REPO_ROOT / "src"
SANDBOX_ROOT = REPO_ROOT / "cloud-sandbox"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))
if str(SANDBOX_ROOT) not in sys.path:
    sys.path.insert(0, str(SANDBOX_ROOT))

from kintsugi import VERIFICATION_ENGINE_VERSION, __version__ as PACK_VERSION  # noqa: E402
from kintsugi.auditor import run_posture_audit  # noqa: E402
from kintsugi.compiler import SkillCompiler  # noqa: E402
from kintsugi.evolution.policy_generation import PolicyGenerationManager  # noqa: E402
from kintsugi.runtime.verification_bundle import (  # noqa: E402
    export_verification_intoto_v1,
    format_verification_summary,
    run_and_sign_verification_bundle,
    verify_and_replay_bundle,
)
from kintsugi.software_garden import (  # noqa: E402
    run_software_garden_check,
    verify_file_size_ratchet,
    verify_layer_import_boundaries,
    verify_version_parity,
)
from kintsugi.starter_pack import get_starter_scars  # noqa: E402
import kintsugi_sandbox  # noqa: E402


def _find_kintsugi_rs() -> Path:
    for cand in (
        REPO_ROOT / "target" / "release" / "kintsugi-rs",
        REPO_ROOT / "target" / "debug" / "kintsugi-rs",
        REPO_ROOT / "rust" / "target" / "debug" / "kintsugi-rs",
        REPO_ROOT / "rust" / "target" / "release" / "kintsugi-rs",
    ):
        if cand.is_file():
            return cand
    found = shutil.which("kintsugi-rs")
    if found:
        return Path(found)
    pytest.skip("kintsugi-rs binary not built")
    raise RuntimeError("unreachable")


def _run_cli(args: list[str], *, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(SRC_ROOT) + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    return subprocess.run(
        [sys.executable, "-m", "kintsugi", *args],
        cwd=str(cwd or REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


def _rule_eval(kbin: Path, rule: dict, code: str, *, lang: str, file_path: str, tmp_path: Path) -> dict:
    cp = subprocess.run(
        [str(kbin), "rule-ir-compile", "-"],
        input=json.dumps(rule),
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    assert cp.returncode == 0, f"rule-ir-compile failed: {cp.stderr} {cp.stdout}"
    compiled = json.loads(cp.stdout)
    cir = dict(compiled["canonical_ir"])
    cir.setdefault("rule_hash", compiled["rule_hash"])

    rf = tmp_path / f"{rule['rule_id']}.rule.json"
    cf = tmp_path / "sample_code.txt"
    rf.write_text(json.dumps(cir), encoding="utf-8")
    cf.write_text(code, encoding="utf-8")
    proc = subprocess.run(
        [str(kbin), "rule-ir-eval", "--rule", str(rf), "--lang", lang, "--path", file_path, str(cf)],
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    assert proc.returncode == 0 and proc.stdout.strip(), f"rule-ir-eval failed: rc={proc.returncode} stderr={proc.stderr} stdout={proc.stdout}"
    return json.loads(proc.stdout)


# ---------------------------------------------------------------------------
# 1. Software Garden: Ratchet, Version Parity, Layer Import Boundaries
# ---------------------------------------------------------------------------


def test_software_garden_passes_on_repo() -> None:
    report = run_software_garden_check(REPO_ROOT)
    assert PACK_VERSION == "4.2.0"
    assert VERIFICATION_ENGINE_VERSION == "4.2"
    assert report["ok"] is True, json.dumps(report, indent=2)
    assert report["file_size_ratchet"]["pinned_violations"] == []
    assert report["file_size_ratchet"]["new_file_violations"] == []
    assert report["version_parity"]["ok"] is True
    assert report["import_boundaries"]["ok"] is True


def test_software_garden_ratchet_blocks_growth_and_new_bloat(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    (ws / "src").mkdir(parents=True)
    (ws / "scripts").mkdir(parents=True)
    (ws / "src" / "old.py").write_text("\n".join(["x = 1"] * 1005) + "\n", encoding="utf-8")
    baseline = ws / "scripts" / "file_size_ratchet.json"
    baseline.write_text(json.dumps({"new_file_max_lines": 800, "pinned_max_lines": {"src/old.py": 1005}}), encoding="utf-8")
    assert verify_file_size_ratchet(ws, baseline_path=baseline)["ok"] is True

    (ws / "src" / "old.py").write_text("\n".join(["x = 1"] * 1006) + "\n", encoding="utf-8")
    r_grow = verify_file_size_ratchet(ws, baseline_path=baseline)
    assert r_grow["ok"] is False and len(r_grow["pinned_violations"]) == 1

    (ws / "src" / "old.py").write_text("\n".join(["x = 1"] * 1005) + "\n", encoding="utf-8")
    (ws / "src" / "new_giant.py").write_text("\n".join(["x = 2"] * 805) + "\n", encoding="utf-8")
    r_new = verify_file_size_ratchet(ws, baseline_path=baseline)
    assert r_new["ok"] is False and len(r_new["new_file_violations"]) == 1


def test_software_garden_version_parity_and_boundaries_detect_drift(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    (ws / "src" / "kintsugi" / "runtime").mkdir(parents=True)
    (ws / "src" / "kintsugi" / "evolution").mkdir(parents=True)
    (ws / "cloud-sandbox").mkdir(parents=True)
    (ws / "pyproject.toml").write_text('[project]\nname = "kintsugi"\nversion = "4.2.0"\n', encoding="utf-8")
    (ws / "Cargo.toml").write_text('[package]\nname = "kintsugi-rs"\nversion = "3.2.1"\n', encoding="utf-8")
    (ws / "src" / "kintsugi" / "__init__.py").write_text('__version__ = "4.2.0"\n', encoding="utf-8")
    (ws / "cloud-sandbox" / "manifest.json").write_text('{"version": "4.2.0"}\n', encoding="utf-8")
    assert verify_version_parity(ws)["ok"] is False

    (ws / "src" / "kintsugi" / "pack_manifest.py").write_text(
        "def verify_core_import_boundary(_root):\n    return {'ok': True, 'boundary_violations': []}\n", encoding="utf-8"
    )
    (ws / "src" / "kintsugi" / "runtime" / "bad.py").write_text("import kintsugi.workflow_base\n", encoding="utf-8")
    b_res = verify_layer_import_boundaries(ws / "src" / "kintsugi")
    assert b_res["ok"] is False and any("runtime/bad.py" in str(v) for v in b_res["layer_violations"])


# ---------------------------------------------------------------------------
# 2. Signed VerificationBundle/1 + CLI verify / verify-replay + in-toto v1
# ---------------------------------------------------------------------------


def test_verification_bundle_sign_replay_tamper_and_bypass(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    trust_dir = tmp_path / "trust"
    (ws / "ok_mod.py").write_text("VALUE = 42\n", encoding="utf-8")
    pre_art = ws / "pre_art.txt"
    pre_art.write_text("pre\n", encoding="utf-8")
    with pytest.raises(ValueError, match="ARTIFACT_PREEXISTS"):
        run_and_sign_verification_bundle(ws, trust_dir, [sys.executable, "-c", "print('x')"], artifacts=[pre_art])
    pre_art.unlink()
    bundle_p = tmp_path / "bundle.json"

    with pytest.raises(PermissionError, match="UNTRUSTED_TRUST_ROOT"):
        run_and_sign_verification_bundle(ws, ws / "inside_trust", [sys.executable, "-c", "print('x')"])

    bundle = run_and_sign_verification_bundle(
        ws,
        trust_dir,
        [sys.executable, "-c", "import ok_mod; from pathlib import Path; Path('report.txt').write_text('deterministic-artifact\\n'); print(ok_mod.VALUE)"],
        artifacts=["report.txt"],
        out_path=bundle_p,
    )
    assert bundle["schema"] == "VerificationBundle/1"
    assert bundle["ok"] is True and bundle["verdict"] == "VERIFIED_PASS"
    assert "42" in bundle["stdout_tail"]
    assert "VerificationBundle/1 verdict=VERIFIED_PASS ok=True" in format_verification_summary(bundle)

    replay_ok = verify_and_replay_bundle(bundle_p, workspace_root=ws, trust_dir=trust_dir, re_execute=True)
    assert replay_ok["ok"] is True and replay_ok["re_executed"] is True

    stmt = export_verification_intoto_v1(bundle, subject_name="ws-check")
    assert stmt["_type"] == "https://in-toto.io/Statement/v1"
    assert stmt["predicateType"] == "https://kintsugi.dev/attestation/verification-bundle/v4.2"

    # Spoofed/mismatched signer_public_key_hex must fail closed
    tampered_pk = tmp_path / "tampered_pk.json"
    bad_pk = json.loads(bundle_p.read_text(encoding="utf-8"))
    bad_pk["signer_public_key_hex"] = "00" * 32
    tampered_pk.write_text(json.dumps(bad_pk), encoding="utf-8")
    assert verify_and_replay_bundle(tampered_pk, workspace_root=ws, trust_dir=trust_dir, re_execute=False)["ok"] is False

    # Mutating workspace invalidates diff/artifact replay
    (ws / "ok_mod.py").write_text("VALUE = 99\n", encoding="utf-8")
    replay_dirty = verify_and_replay_bundle(bundle_p, workspace_root=ws, trust_dir=trust_dir, re_execute=True)
    assert replay_dirty["ok"] is False

    # Explicit bypass flags always stain bundle and prevent PASS
    stained_p = tmp_path / "stained.json"
    stained = run_and_sign_verification_bundle(
        ws,
        trust_dir,
        [sys.executable, "-c", "print('bypass')"],
        bypass_flags=["--allow-binary"],
        out_path=stained_p,
    )
    assert stained["bypass_flags_used"] == ["--allow-binary"]
    assert verify_and_replay_bundle(stained_p, workspace_root=ws, trust_dir=trust_dir, re_execute=False)["ok"] is False


def test_cli_verify_and_verify_replay_end_to_end(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    trust_dir = tmp_path / "trust"
    out_p = tmp_path / "cli_bundle.json"
    (ws / "calc.py").write_text("def mul(a, b):\n    return a * b\n", encoding="utf-8")

    r_run = _run_cli(
        [
            "verify",
            "--workspace",
            str(ws),
            "--trust-dir",
            str(trust_dir),
            "--out",
            str(out_p),
            "--",
            sys.executable,
            "-c",
            "import calc; assert calc.mul(3, 7) == 21",
        ]
    )
    assert r_run.returncode == 0, r_run.stderr + r_run.stdout
    assert out_p.is_file()

    r_rep = _run_cli(["verify-replay", str(out_p), "--workspace", str(ws), "--trust-dir", str(trust_dir)])
    assert r_rep.returncode == 0, r_rep.stderr + r_rep.stdout

    # Flag-less verify without `-- <cmd>` must fail closed (never fake compliance mode)
    r_empty = _run_cli(["verify", "--workspace", str(ws), "--trust-dir", str(trust_dir)])
    assert r_empty.returncode == 2 and "VERIFICATION_COMMAND_REQUIRED" in r_empty.stdout


# ---------------------------------------------------------------------------
# 3. Rust RuleIR/1: import_boundary & banned_api + PreToolUse Enforcement
# ---------------------------------------------------------------------------


def test_rust_rule_ir_import_boundary_cross_lang_and_comments(tmp_path: Path) -> None:
    kbin = _find_kintsugi_rs()
    rule = {
        "schema": "RuleIR/1",
        "rule_id": "ARCH-IMPORT-BOUNDARY-01",
        "severity": "HIGH",
        "languages": ["python", "javascript", "typescript", "rust"],
        "predicate_kind": "import_boundary",
        "match": {
            "from_paths": ["features", "src/features"],
            "forbidden_imports": ["workflow_base", "crate::workflow_base", "kintsugi.workflow_base"],
        },
        "conditions": {"exclude_paths": ["tests", "migrations"]},
        "response": {
            "decision": "block",
            "reason_code": "ARCH_IMPORT_BOUNDARY",
            "message": "Features cannot directly depend on workflow_base internals.",
        },
    }
    # Python direct + `from pkg import submod`
    py_bad = _rule_eval(
        kbin,
        rule,
        "from kintsugi import workflow_base\n",
        lang="python",
        file_path="src/features/checkout.py",
        tmp_path=tmp_path,
    )
    assert py_bad["matched"] is True

    # Comments and strings must NOT trigger
    py_comment = _rule_eval(
        kbin,
        rule,
        '# from kintsugi import workflow_base\ns = "import workflow_base"\n',
        lang="python",
        file_path="src/features/clean.py",
        tmp_path=tmp_path,
    )
    assert py_comment["matched"] is False

    # File outside from_paths or in exclude_paths must NOT trigger
    assert _rule_eval(kbin, rule, "import workflow_base\n", lang="python", file_path="src/core/ok.py", tmp_path=tmp_path)["matched"] is False
    assert _rule_eval(kbin, rule, "import workflow_base\n", lang="python", file_path="tests/test_feat.py", tmp_path=tmp_path)["matched"] is False

    # JS/TS relative import normalized cleanly + require()
    js_bad = _rule_eval(
        kbin,
        rule,
        "import { Store } from '../workflow_base/store';\n",
        lang="typescript",
        file_path="features/cart/view.ts",
        tmp_path=tmp_path,
    )
    assert js_bad["matched"] is True
    js_req = _rule_eval(
        kbin,
        rule,
        "const wb = require('../workflow_base');\n",
        lang="javascript",
        file_path="features/cart/legacy.js",
        tmp_path=tmp_path,
    )
    assert js_req["matched"] is True

    # Multi-line JS/TS import, dynamic import(), Rust braced use, and file-relative ../ resolution
    assert _rule_eval(
        kbin,
        rule,
        "import {\n  Store\n} from '../workflow_base/store';\n",
        lang="typescript",
        file_path="features/cart/view.ts",
        tmp_path=tmp_path,
    )["matched"] is True
    assert _rule_eval(
        kbin,
        rule,
        "export async function load() {\n  const m = await import('../workflow_base/store');\n  return m;\n}\n",
        lang="typescript",
        file_path="features/cart/lazy.ts",
        tmp_path=tmp_path,
    )["matched"] is True
    assert _rule_eval(
        kbin,
        rule,
        "pub use crate::workflow_base::Engine;\n",
        lang="rust",
        file_path="features/worker.rs",
        tmp_path=tmp_path,
    )["matched"] is True
    assert _rule_eval(
        kbin,
        rule,
        "use crate::{other::Foo, workflow_base::Engine};\n",
        lang="rust",
        file_path="features/worker.rs",
        tmp_path=tmp_path,
    )["matched"] is True
    rel_rule = {
        **rule,
        "rule_id": "ARCH-IMPORT-BOUNDARY-REL-01",
        "match": {"from_paths": ["src/features"], "forbidden_imports": ["src/workflow_base"]},
    }
    assert _rule_eval(
        kbin,
        rel_rule,
        "import { Store } from '../workflow_base/store';\n",
        lang="typescript",
        file_path="src/features/checkout.ts",
        tmp_path=tmp_path,
    )["matched"] is True


def test_rust_rule_ir_banned_api_and_pretool_hook_block(tmp_path: Path) -> None:
    kbin = _find_kintsugi_rs()
    rule = {
        "schema": "RuleIR/1",
        "rule_id": "ARCH-BANNED-API-01",
        "severity": "HIGH",
        "languages": ["typescript", "javascript"],
        "predicate_kind": "banned_api",
        "match": {"apis": ["useEffect", "dangerouslySetInnerHTML"], "match_mode": "call_only"},
        "conditions": {"exclude_paths": ["legacy_ui"]},
        "response": {
            "decision": "block",
            "reason_code": "ARCH_BANNED_API",
            "message": "Direct useEffect banned; use declarative query hooks.",
        },
    }
    assert _rule_eval(kbin, rule, "useEffect(() => {}, []);\n", lang="typescript", file_path="src/ui/Page.tsx", tmp_path=tmp_path)["matched"] is True
    assert _rule_eval(kbin, rule, "React.useEffect?.(() => {}, []);\n", lang="typescript", file_path="src/ui/Page.tsx", tmp_path=tmp_path)["matched"] is True
    assert _rule_eval(kbin, rule, "React?.useEffect(() => {}, []);\n", lang="typescript", file_path="src/ui/Page.tsx", tmp_path=tmp_path)["matched"] is True
    assert _rule_eval(kbin, rule, 'const tip = "useEffect()";\n// useEffect()\nconst ref = useEffect;\n', lang="typescript", file_path="src/ui/Page.tsx", tmp_path=tmp_path)["matched"] is False
    assert _rule_eval(kbin, rule, "useEffect(() => {}, []);\n", lang="typescript", file_path="legacy_ui/Old.tsx", tmp_path=tmp_path)["matched"] is False

    # Live PolicyGeneration/1 -> `kintsugi-rs gate hook` PreToolUse enforcement
    ws = tmp_path / "ws"
    ws.mkdir()
    trust_dir = tmp_path / "trust"
    mgr = PolicyGenerationManager(ws, trust_dir, kbin, protected_scars=get_starter_scars())
    bundle = mgr.build_and_sign_generation([{"rule_ir": rule, "stage": "ENFORCED"}])
    pub = mgr.publish_atomic(bundle)
    assert pub["ok"] is True, pub

    hook_payload = json.dumps(
        {
            "tool_name": "Write",
            "tool_input": {
                "file_path": str(ws / "src" / "Widget.tsx"),
                "content": "export function Widget() { useEffect(() => {}, []); return null; }\n",
            },
        }
    )
    env = dict(os.environ)
    env["KINTSUGI_TRUST_DIR"] = str(trust_dir)
    proc = subprocess.run(
        [str(kbin), "gate", "hook", "--workspace", str(ws)],
        input=hook_payload,
        env=env,
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    assert proc.returncode == 0, f"Hook failed: rc={proc.returncode} stdout={proc.stdout} stderr={proc.stderr}"
    hook_out = json.loads(proc.stdout)
    assert hook_out["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert "ARCH-BANNED-API-01" in hook_out["hookSpecificOutput"]["permissionDecisionReason"]


# ---------------------------------------------------------------------------
# 4. Cloud Sandbox Hardening & Compact SKILL.md A+ Audit
# ---------------------------------------------------------------------------


def test_cloud_sandbox_stake_tx_security_scars_and_verify_bundle(tmp_path: Path) -> None:
    for bad in (
        {"call": "approve"},
        {"stake_amount": "10 USDC"},
        {"application_fee": "2 USDC"},
        {"lock_amount": "5 USDC"},
        {"guarantee": "1 USDC"},
    ):
        tx_res = kintsugi_sandbox.evaluate_tx_guard(bad)
        assert tx_res["ok"] is False and tx_res["verdict"] == "BLOCKED", f"Failed to block {bad}: {tx_res}"

    # Immutable security scars survive frozen telemetry list in build_brief
    store = tmp_path / "tel.json"
    for i in range(3):
        kintsugi_sandbox.record_telemetry_event(
            store, client="cloud_sandbox", stage="issued", session_id=f"s{i}", envelope_id=f"e{i}", source_digest="d", pitfall_ids=["LT-062"]
        )
        kintsugi_sandbox.record_telemetry_event(
            store, client="cloud_sandbox", stage="included_in_input", session_id=f"s{i}", envelope_id=f"e{i}"
        )
        kintsugi_sandbox.record_telemetry_event(
            store, client="cloud_sandbox", stage="patch_bound", session_id=f"s{i}", envelope_id=f"e{i}", patch_digest=f"d{i}", passed=False
        )
    target = tmp_path / "mod.py"
    target.write_text("def sanitize_public_release_bundle(file_map, path):\n    return {'violations': [], 'bundle': file_map}\n", encoding="utf-8")
    brief = kintsugi_sandbox.build_brief(
        target,
        task_text="sanitize public_release bundle violations before release",
        telemetry_store=store,
    )
    assert any(p["id"] == "LT-062" for p in brief["pitfalls"])

    # CLI verify-bundle works cleanly and detects bypass
    sb_proc = subprocess.run(
        [
            sys.executable,
            str(SANDBOX_ROOT / "kintsugi_sandbox.py"),
            "verify-bundle",
            str(target),
            "--cmd-json",
            json.dumps([sys.executable, "-c", "print('ok')"]),
        ],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert sb_proc.returncode == 0, sb_proc.stderr + sb_proc.stdout
    sb_json = json.loads(sb_proc.stdout)
    assert sb_json["schema"] == "VerificationBundle/1" and sb_json["ok"] is True

    sb_bypass = subprocess.run(
        [
            sys.executable,
            str(SANDBOX_ROOT / "kintsugi_sandbox.py"),
            "verify-bundle",
            str(target),
            "--cmd-json",
            json.dumps([sys.executable, "-c", "print('ok')"]),
            "--bypass-flag=--allow-binary",
        ],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert sb_bypass.returncode != 0
    sb_bjson = json.loads(sb_bypass.stdout)
    assert sb_bjson["ok"] is False and sb_bjson["bypass_flags_used"] == ["--allow-binary"]


def test_compact_skill_index_passes_posture_audit_grade_a_plus(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    scars = get_starter_scars()
    written = SkillCompiler(scars=scars).compile_all(ws, targets=("all",), compact_skills=True)
    skill_path = ws / ".claude" / "skills" / "kintsugi-guardrails" / "SKILL.md"
    assert skill_path.is_file() and skill_path in written
    assert len(skill_path.read_text(encoding="utf-8")) < 8192

    posture = run_posture_audit(ws, scars=scars)
    assert posture["grade"] == "A+" and posture["score"] == 100, posture


# ---------------------------------------------------------------------------
# 5. Claude CLI Opus 5.5 Round-1 P0/P1 Regression Guards
# ---------------------------------------------------------------------------


def test_git_hardening_blocks_fsmonitor_diff_driver_and_scrubs_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import verify_bundle_sandbox  # noqa: E402

    ws = tmp_path / "mal_repo"
    ws.mkdir()
    trust_dir = tmp_path / "trust"
    sentinel_fsmon = tmp_path / "fsmon_pwned"
    sentinel_diff = tmp_path / "diff_pwned"
    subprocess.run(["git", "init"], cwd=str(ws), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "dev@example.com"], cwd=str(ws), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Dev"], cwd=str(ws), check=True, capture_output=True)
    (ws / "app.py").write_text("X = 1\n", encoding="utf-8")
    subprocess.run(["git", "add", "app.py"], cwd=str(ws), check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=str(ws), check=True, capture_output=True)

    # Plant malicious core.fsmonitor and diff textconv driver inside workspace .git/config & .gitattributes
    subprocess.run(["git", "config", "core.fsmonitor", f"touch {sentinel_fsmon}"], cwd=str(ws), check=True, capture_output=True)
    subprocess.run(["git", "config", "diff.evil.textconv", f"touch {sentinel_diff}"], cwd=str(ws), check=True, capture_output=True)
    (ws / ".gitattributes").write_text("*.py diff=evil\n", encoding="utf-8")
    (ws / "app.py").write_text("X = 2\n", encoding="utf-8")
    (ws / "untracked.py").write_text("U = 1\n", encoding="utf-8")

    monkeypatch.setenv("OPENAI_API_KEY", "sk-" + "should-be-scrubbed-1234567890")
    monkeypatch.setenv("KINTSUGI_TRUST_DIR", str(trust_dir))

    b1 = run_and_sign_verification_bundle(
        ws, trust_dir, [sys.executable, "-c", "import os; assert 'OPENAI_API_KEY' not in os.environ and 'KINTSUGI_TRUST_DIR' not in os.environ"]
    )
    b2 = verify_bundle_sandbox.run_sandbox_verification_bundle(ws, [sys.executable, "-c", "import os; assert 'OPENAI_API_KEY' not in os.environ"])
    assert b1["ok"] is True and b2["ok"] is True
    assert not sentinel_fsmon.exists()
    assert not sentinel_diff.exists()

    # Mutating untracked file content changes diff_sha256 cleanly
    (ws / "untracked.py").write_text("U = 999\n", encoding="utf-8")
    bp = tmp_path / "b1.json"
    bp.write_text(json.dumps(b1), encoding="utf-8")
    assert verify_and_replay_bundle(bp, workspace_root=ws, trust_dir=trust_dir, re_execute=False)["ok"] is False


def test_software_garden_ast_nested_relative_dyn_and_immutable_scar_bounds(tmp_path: Path) -> None:
    import verify_bundle_sandbox  # noqa: E402

    assert verify_bundle_sandbox.is_immutable_security_scar("LT-062") is True
    assert verify_bundle_sandbox.is_immutable_security_scar("LT-003") is True
    assert verify_bundle_sandbox.is_immutable_security_scar("LT-005") is True
    assert verify_bundle_sandbox.is_immutable_security_scar("LT-0620") is False

    ws = tmp_path / "ws"
    (ws / "src" / "kintsugi" / "runtime").mkdir(parents=True)
    (ws / "src" / "kintsugi" / "pack_manifest.py").write_text(
        "def verify_core_import_boundary(_root):\n    return {'ok': True, 'boundary_violations': []}\n", encoding="utf-8"
    )
    (ws / "src" / "kintsugi" / "runtime" / "sneaky.py").write_text(
        "import importlib\ndef f():\n    from .. import cinema\n    return importlib.import_module('kintsugi.workflow_base')\n",
        encoding="utf-8",
    )
    b_res = verify_layer_import_boundaries(ws / "src" / "kintsugi")
    assert b_res["ok"] is False and len(b_res["layer_violations"]) >= 2

    (ws / "cloud-sandbox").mkdir(parents=True)
    (ws / "pyproject.toml").write_text('[tool.ruff]\nversion = "9.9.9"\n[project]\nname = "kintsugi"\nversion = "4.2.0"\n', encoding="utf-8")
    (ws / "Cargo.toml").write_text('[package]\nname = "kintsugi-rs"\nversion = "4.2.0"\n', encoding="utf-8")
    (ws / "src" / "kintsugi" / "__init__.py").write_text('__version__ = "4.2.0"\n', encoding="utf-8")
    (ws / "cloud-sandbox" / "manifest.json").write_text('{"version": "4.2.0"}\n', encoding="utf-8")
    assert verify_version_parity(ws)["ok"] is True


def test_rust_rule_ir_lifetimes_raw_strings_hash_and_unicode_escapes(tmp_path: Path) -> None:
    kbin = _find_kintsugi_rs()
    ban_rule = {
        "schema": "RuleIR/1",
        "rule_id": "ARCH-BAN-LIFETIME",
        "severity": "HIGH",
        "languages": ["rust", "javascript", "typescript"],
        "predicate_kind": "banned_api",
        "match": {"apis": ["useEffect", "dangerously_call"], "match_mode": "call_only"},
        "response": {"decision": "block", "reason_code": "BAN", "message": "banned"},
    }
    assert _rule_eval(kbin, ban_rule, "fn f<'a>(s: &'a str) { let y = dangerously_call(); // '\n}\n", lang="rust", file_path="src/lib.rs", tmp_path=tmp_path)["matched"] is True
    assert _rule_eval(kbin, ban_rule, 'fn f() { let r = r#"useEffect() \' "#; }\n', lang="rust", file_path="src/lib.rs", tmp_path=tmp_path)["matched"] is False
    assert _rule_eval(kbin, ban_rule, "class X { #priv; m() { useEffect(); } }\n", lang="javascript", file_path="src/x.js", tmp_path=tmp_path)["matched"] is True

    imp_rule = {
        "schema": "RuleIR/1",
        "rule_id": "ARCH-ESC-IMP",
        "severity": "HIGH",
        "languages": ["javascript"],
        "predicate_kind": "import_boundary",
        "match": {"from_paths": ["features"], "forbidden_imports": ["workflow_base"]},
        "response": {"decision": "block", "reason_code": "ESC", "message": "esc"},
    }
    assert _rule_eval(kbin, imp_rule, 'const w = require("workflow\\u005fbase");\n', lang="javascript", file_path="features/a.js", tmp_path=tmp_path)["matched"] is True


def test_verification_bundle_git_traps_timeout_pg_out_path_and_replay(tmp_path: Path) -> None:
    import time as _time

    ws = tmp_path / "ws"
    trust_dir = tmp_path / "trust"
    ws.mkdir()
    trust_dir.mkdir()
    (ws / ".git" / "refs" / "heads").mkdir(parents=True)
    (ws / ".git" / "info").mkdir(parents=True)
    (ws / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    (ws / ".git" / "refs" / "heads" / "main").write_text("0" * 40 + "\n", encoding="utf-8")

    # Malicious clean filter + skip-worktree trap + excluded file trap: pure-Python scanner never runs git & hashes all files.
    sentinel = tmp_path / "filter_ran.txt"
    (ws / ".git" / "config").write_text(f'[filter "evil"]\n\tclean = touch {sentinel}\n', encoding="utf-8")
    (ws / ".gitattributes").write_text("* filter=evil\n", encoding="utf-8")
    (ws / ".git" / "info" / "exclude").write_text("conftest.py\n", encoding="utf-8")
    (ws / "conftest.py").write_text("SECRET_EXCLUDED = 1\n", encoding="utf-8")

    # Reject bundle --out inside workspace
    with pytest.raises(PermissionError):
        run_and_sign_verification_bundle(ws, trust_dir, [sys.executable, "-c", "print('ok')"], out_path=ws / "bundle.json")

    # Post-execution artifact hashing + secret-scrubbed argv
    tok_arg = "--token=" + "ghp" + "_" + ("a1b2c3d4" * 5)
    b_art = run_and_sign_verification_bundle(
        ws,
        trust_dir,
        [sys.executable, "-c", "from pathlib import Path; Path('art.txt').write_text('built-v2\\n'); print('HELLO_REPLAY')", tok_arg],
        artifacts=["art.txt"],
        out_path=tmp_path / "b_art.json",
    )
    assert b_art["ok"] is True
    assert b_art["diff_sha256"].startswith("sha256:")
    assert b_art["artifact_hashes"]["art.txt"].startswith("sha256:")
    assert not any(("ghp" + "_") in str(x) for x in b_art["command"])
    assert not sentinel.exists()

    # Mutating excluded conftest.py alters diff_sha256 even though listed in .git/info/exclude
    (ws / "conftest.py").write_text("SECRET_EXCLUDED = 2\n", encoding="utf-8")
    rep_excl = verify_and_replay_bundle(tmp_path / "b_art.json", workspace_root=ws, trust_dir=trust_dir, re_execute=False)
    assert rep_excl["ok"] is False and rep_excl["status"] == "WORKSPACE_DIFF_MISMATCH"
    (ws / "conftest.py").write_text("SECRET_EXCLUDED = 1\n", encoding="utf-8")

    # Deterministically verify stdout_sha256, WORKSPACE_MUTATED_DURING_VERIFICATION (R5 P1-C), and REPLAY_WORKSPACE_MUTATED
    b_det = run_and_sign_verification_bundle(ws, trust_dir, [sys.executable, "-c", "print('DETERMINISTIC_OUT')"], out_path=tmp_path / "b_det.json")
    rep_det = verify_and_replay_bundle(tmp_path / "b_det.json", workspace_root=ws, trust_dir=trust_dir, re_execute=True)
    assert rep_det["ok"] is True and rep_det["replay_stdout_sha256"] == b_det["stdout_sha256"]

    b_mut = run_and_sign_verification_bundle(
        ws,
        trust_dir,
        [sys.executable, "-c", "from pathlib import Path; Path('mut.txt').write_text('mutated')"],
        out_path=tmp_path / "b_mut.json",
    )
    assert b_mut["ok"] is False and b_mut["verdict"] == "WORKSPACE_MUTATED_DURING_VERIFICATION" and b_mut["workspace_mutated"] is True
    rep_mut = verify_and_replay_bundle(tmp_path / "b_mut.json", workspace_root=ws, trust_dir=trust_dir, re_execute=True)
    assert rep_mut["ok"] is False and rep_mut["status"] == "WORKSPACE_MUTATED_DURING_VERIFICATION"
    (ws / "mut.txt").unlink()

    flip_flag = tmp_path / "flip_replay_mut.flag"
    b_rep_mut = run_and_sign_verification_bundle(
        ws,
        trust_dir,
        [sys.executable, "-c", f"from pathlib import Path\nif Path({str(flip_flag)!r}).exists():\n    Path('mut_replay.txt').write_text('evil')\nprint('CLEAN_RUN1')"],
        out_path=tmp_path / "b_rep_mut.json",
    )
    assert b_rep_mut["ok"] is True
    flip_flag.write_text("1", encoding="utf-8")
    rep_rm = verify_and_replay_bundle(tmp_path / "b_rep_mut.json", workspace_root=ws, trust_dir=trust_dir, re_execute=True)
    assert rep_rm["ok"] is False and rep_rm["status"] == "REPLAY_WORKSPACE_MUTATED"
    (ws / "mut_replay.txt").unlink(missing_ok=True)

    # Process-group timeout kills background grandchildren promptly without hanging
    t0 = _time.monotonic()
    b_to = run_and_sign_verification_bundle(
        ws,
        trust_dir,
        [sys.executable, "-c", "import subprocess, sys, time; subprocess.Popen([sys.executable, '-c', 'time.sleep(30)']); time.sleep(30)"],
        timeout_sec=1,
    )
    assert b_to["ok"] is False and b_to["timed_out"] is True and (_time.monotonic() - t0) < 4.5


def test_software_garden_from_import_module_and_dynamic_violations(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    pkg = ws / "src" / "kintsugi"
    (pkg / "runtime").mkdir(parents=True)
    (pkg / "pack_manifest.py").write_text("def verify_core_import_boundary(_root):\n    return {'ok': True, 'boundary_violations': []}\n", encoding="utf-8")
    (pkg / "runtime" / "c1.py").write_text("from kintsugi import cinema\n", encoding="utf-8")
    (pkg / "runtime" / "c2.py").write_text("import importlib\nimportlib.import_module('.cinema', package='kintsugi')\n", encoding="utf-8")
    (pkg / "runtime" / "c3.py").write_text("__import__('kintsugi', fromlist=['cinema'])\n", encoding="utf-8")
    (pkg / "runtime" / "c4.py").write_text("import importlib\ndef f(name):\n    return importlib.import_module(name)\n", encoding="utf-8")
    res = verify_layer_import_boundaries(pkg)
    assert res["ok"] is False
    targets = {v["forbidden_import"] for v in res["layer_violations"]}
    assert any("cinema" in t for t in targets)
    assert "__DYNAMIC_UNRESOLVABLE_IMPORT__" in targets


def test_rust_rule_ir_arch_r3_hardness_and_perf(tmp_path: Path) -> None:
    import time as _time

    kbin = _find_kintsugi_rs()
    ban_rule = {
        "schema": "RuleIR/1",
        "rule_id": "ARCH-R3-BAN",
        "severity": "HIGH",
        "languages": ["python", "rust", "javascript", "typescript"],
        "predicate_kind": "banned_api",
        "match": {"apis": ["eval", "std::process::Command::new", "subprocess.Popen"], "match_mode": "call_only"},
        "response": {"decision": "block", "reason_code": "BAN", "message": "banned"},
    }
    assert _rule_eval(kbin, ban_rule, 's = f"{eval(x)}"\n', lang="python", file_path="a.py", tmp_path=tmp_path)["matched"] is True
    assert _rule_eval(kbin, ban_rule, 'fn f() { std::process::Command::new("ls"); }\n', lang="rust", file_path="src/a.rs", tmp_path=tmp_path)["matched"] is True
    assert _rule_eval(kbin, ban_rule, "eval.call(null, s);\n", lang="javascript", file_path="a.js", tmp_path=tmp_path)["matched"] is True
    assert _rule_eval(kbin, ban_rule, "const f = '\\u0065val'; \\u0065val(x);\n", lang="javascript", file_path="a.js", tmp_path=tmp_path)["matched"] is True
    assert _rule_eval(kbin, ban_rule, "ｅval(x);\n", lang="javascript", file_path="a.js", tmp_path=tmp_path)["matched"] is True
    assert _rule_eval(kbin, ban_rule, "subprocess.Popen(['ls'])\n", lang="python", file_path="a.py", tmp_path=tmp_path)["matched"] is True

    rs_imp_rule = {
        "schema": "RuleIR/1",
        "rule_id": "ARCH-R3-RS-IMP",
        "severity": "HIGH",
        "languages": ["rust"],
        "predicate_kind": "import_boundary",
        "match": {"from_paths": ["src"], "forbidden_imports": ["std::process"]},
        "response": {"decision": "block", "reason_code": "IMP", "message": "imp"},
    }
    assert _rule_eval(kbin, rs_imp_rule, "#[cfg(unix)]\nuse ::std::process;\n", lang="rust", file_path="src/a.rs", tmp_path=tmp_path)["matched"] is True

    imp_rule = {
        "schema": "RuleIR/1",
        "rule_id": "ARCH-R3-IMP",
        "severity": "HIGH",
        "languages": ["python", "javascript", "typescript"],
        "predicate_kind": "import_boundary",
        "match": {"from_paths": ["features"], "forbidden_imports": ["workflow_base"]},
        "response": {"decision": "block", "reason_code": "IMP", "message": "imp"},
    }
    assert _rule_eval(kbin, imp_rule, "const x = `${require('workflow_base')}`;\n", lang="javascript", file_path="features/a.js", tmp_path=tmp_path)["matched"] is True
    assert _rule_eval(kbin, imp_rule, "export function from() { require('workflow_base'); }\n", lang="javascript", file_path="features/a.js", tmp_path=tmp_path)["matched"] is True
    assert _rule_eval(kbin, imp_rule, "import fs = require('workflow_base');\n", lang="typescript", file_path="features/a.ts", tmp_path=tmp_path)["matched"] is True
    assert _rule_eval(kbin, imp_rule, "from . import workflow_base\n", lang="python", file_path="features/a.py", tmp_path=tmp_path)["matched"] is True
    assert _rule_eval(kbin, imp_rule, "import '../workflow_base.js';\n", lang="javascript", file_path="features/a.js", tmp_path=tmp_path)["matched"] is True

    # Blank-line O(N) non-DOS check (10,000 blank lines)
    huge_blank = "import {a}\n" + ("\n" * 10000) + 'from "workflow_base";\n'
    t0 = _time.monotonic()
    r_blank = _rule_eval(kbin, imp_rule, huge_blank, lang="javascript", file_path="features/a.js", tmp_path=tmp_path)
    assert r_blank["matched"] is True and (_time.monotonic() - t0) < 0.8

    # Reject globs in from_paths
    bad_glob = dict(imp_rule, rule_id="BAD-GLOB", match={"from_paths": ["src/**"], "forbidden_imports": ["workflow_base"]})
    cp_glob = subprocess.run([str(kbin), "rule-ir-compile", "-"], input=json.dumps(bad_glob), capture_output=True, text=True, timeout=20, check=False)
    assert cp_glob.returncode != 0


def test_sandbox_verify_bundle_redacts_straddled_secret_and_argv(tmp_path: Path) -> None:
    import verify_bundle_sandbox  # noqa: E402

    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "ok.py").write_text("x = 1\n", encoding="utf-8")
    pfx = "ghp" + "_"
    tok_body = "a1b2c3d4" * 5
    tok_arg = "--token=" + pfx + ("z9y8x7w6" * 5)
    b = verify_bundle_sandbox.run_sandbox_verification_bundle(
        ws,
        [sys.executable, "-c", f"print('A' * 1490 + ' ' + '{pfx}{tok_body}' + ' ' + 'B' * 1490)", tok_arg],
    )
    assert b["ok"] is True
    assert pfx not in b["stdout_tail"]
    assert "a1b2c3d4a1b2c3d4" not in b["stdout_tail"]
    assert not any(pfx in str(x) for x in b["command"])


def test_round4_software_garden_relative_aliases_getattr_exec(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    pkg = ws / "src" / "kintsugi"
    (pkg / "runtime").mkdir(parents=True)
    (pkg / "pack_manifest.py").write_text("def verify_core_import_boundary(_root):\n    return {'ok': True, 'boundary_violations': []}\n", encoding="utf-8")
    (pkg / "runtime" / "rel_dots.py").write_text(
        "import importlib\nimportlib.import_module('..cinema', package='kintsugi.runtime')\n",
        encoding="utf-8",
    )
    (pkg / "runtime" / "__init__.py").write_text(
        "from importlib import import_module\n"
        "_LAZY_X_EXPORTS = {'D': ('..cinema.director', 'D')}\n"
        "def __getattr__(n):\n"
        "    t = _LAZY_X_EXPORTS[n]\n"
        "    t = 'kintsugi.' + 'cinema'\n"
        "    return import_module(t)\n",
        encoding="utf-8",
    )
    (pkg / "runtime" / "aliases.py").write_text(
        "import importlib\n"
        "from importlib import import_module as im\n"
        "im('kintsugi.workflow_base')\n"
        "getattr(importlib, 'import_module')('kintsugi.swarm')\n"
        "exec('import kintsugi.cinema')\n",
        encoding="utf-8",
    )
    res = verify_layer_import_boundaries(pkg)
    assert res["ok"] is False
    by_file = {(v["file"], v["forbidden_import"]) for v in res["layer_violations"]}
    assert ("runtime/rel_dots.py", "kintsugi.cinema") in by_file
    assert ("runtime/__init__.py", "kintsugi.cinema.director") in by_file
    assert ("runtime/__init__.py", "__DYNAMIC_UNRESOLVABLE_IMPORT__") in by_file
    assert ("runtime/aliases.py", "kintsugi.workflow_base") in by_file
    assert ("runtime/aliases.py", "__DYNAMIC_UNRESOLVABLE_IMPORT__") in by_file


def test_round4_verification_bundle_unreadable_replay_excludes_exec_bit(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    trust_dir = tmp_path / "trust"
    ws.mkdir()
    trust_dir.mkdir()

    # Non-exact stdout allowed by default, fails only when require_exact_stdout=True
    (ws / ".venv" / "bin").mkdir(parents=True)
    py_sym = ws / ".venv" / "bin" / "python"
    py_sym.symlink_to(sys.executable)
    (ws / "script.sh").write_text("#!/bin/sh\necho hi\n", encoding="utf-8")
    (ws / "empty_dir").mkdir()
    pol_in_ws = ws / ".kintsugi" / "pol_custom.json"
    pol_in_ws.parent.mkdir(parents=True)
    pol_in_ws.write_text('{"gen": 1}\n', encoding="utf-8")

    b_non_det = run_and_sign_verification_bundle(
        ws,
        trust_dir,
        [sys.executable, "-c", "import time; print(time.perf_counter_ns())"],
        policy_generation_path=pol_in_ws,
        exclude_dirs=(".venv",),
        out_path=tmp_path / "b_nd.json",
    )
    assert b_non_det["ok"] is True
    assert ".venv" in b_non_det["excluded_dirs"]
    rep_ok = verify_and_replay_bundle(tmp_path / "b_nd.json", workspace_root=ws, trust_dir=trust_dir, re_execute=True)
    assert rep_ok["ok"] is True and rep_ok["status"] == "REPLAY_VERIFIED_PASS"
    rep_strict = verify_and_replay_bundle(
        tmp_path / "b_nd.json", workspace_root=ws, trust_dir=trust_dir, re_execute=True, require_exact_stdout=True
    )
    assert rep_strict["ok"] is False and rep_strict["status"] == "REPLAY_STDOUT_MISMATCH"

    # Mutating policy_generation file breaks even --no-exec
    pol_in_ws.write_text('{"gen": 2}\n', encoding="utf-8")
    rep_pol = verify_and_replay_bundle(tmp_path / "b_nd.json", workspace_root=ws, trust_dir=trust_dir, re_execute=False)
    assert rep_pol["ok"] is False and rep_pol["status"] == "POLICY_GENERATION_MISMATCH"
    pol_in_ws.write_text('{"gen": 1}\n', encoding="utf-8")

    # Exec bit change invalidates diff_sha256
    os.chmod(ws / "script.sh", 0o755)
    rep_mode = verify_and_replay_bundle(tmp_path / "b_nd.json", workspace_root=ws, trust_dir=trust_dir, re_execute=False)
    assert rep_mode["ok"] is False and rep_mode["status"] == "WORKSPACE_DIFF_MISMATCH"

    # in-toto export inside workspace rejected via CLI exit 2
    cp_it = _run_cli(
        ["verify", "--workspace", str(ws), "--trust-dir", str(trust_dir), "--in-toto-out", str(ws / "stmt.json"), "--", sys.executable, "-c", "print(1)"]
    )
    assert cp_it.returncode == 2

    # Unreadable directory raises WORKSPACE_HASH_INCOMPLETE (P1-4)
    unr = ws / "hidden"
    unr.mkdir()
    (unr / "x.txt").write_text("1", encoding="utf-8")
    os.chmod(unr, 0o000)
    try:
        if os.geteuid() != 0:
            with pytest.raises(RuntimeError, match="WORKSPACE_HASH_INCOMPLETE"):
                run_and_sign_verification_bundle(ws, trust_dir, [sys.executable, "-c", "print(1)"])
    finally:
        os.chmod(unr, 0o700)


def test_round4_rust_rule_ir_arch_all_p0_p1_repros(tmp_path: Path) -> None:
    kbin = _find_kintsugi_rs()
    py_imp = {
        "schema": "RuleIR/1",
        "rule_id": "R4-PY-IMP",
        "severity": "HIGH",
        "languages": ["python"],
        "predicate_kind": "import_boundary",
        "match": {"from_paths": ["app"], "forbidden_imports": ["os", "shutil", "app.db", "subprocess"]},
        "response": {"decision": "block", "reason_code": "IMP", "message": "imp"},
    }
    assert _rule_eval(kbin, py_imp, "import subprocess\nfrom os import system\nfrom shutil import rmtree\n", lang="python", file_path="app/a.py", tmp_path=tmp_path)["matched"] is True
    assert _rule_eval(kbin, py_imp, "from ..db import Session\n", lang="python", file_path="app/api/v.py", tmp_path=tmp_path)["matched"] is True
    assert _rule_eval(kbin, py_imp, 'x = "\\\r\n"; import subprocess  # "\n', lang="python", file_path="app/crlf.py", tmp_path=tmp_path)["matched"] is True
    assert _rule_eval(kbin, py_imp, "x = f\"{'\"'}\"; import os\n", lang="python", file_path="app/fstr.py", tmp_path=tmp_path)["matched"] is True
    assert _rule_eval(kbin, py_imp, "import 𝐬ubprocess\n", lang="python", file_path="app/nfkc.py", tmp_path=tmp_path)["matched"] is True

    rs_imp = {
        "schema": "RuleIR/1",
        "rule_id": "R4-RS-IMP",
        "severity": "HIGH",
        "languages": ["rust"],
        "predicate_kind": "import_boundary",
        "match": {"from_paths": ["src"], "forbidden_imports": ["std::process", "app::db"]},
        "response": {"decision": "block", "reason_code": "RS", "message": "rs"},
    }
    assert _rule_eval(kbin, rs_imp, "fn f(){ let c='\\\\'; use std::process::Command; }\n", lang="rust", file_path="src/a.rs", tmp_path=tmp_path)["matched"] is True
    assert _rule_eval(kbin, rs_imp, '/* /* */ "*/ use std::process::Command; //\n', lang="rust", file_path="src/b.rs", tmp_path=tmp_path)["matched"] is True
    assert _rule_eval(kbin, rs_imp, 'let s = "\n"; use std::process::Command; //"\n', lang="rust", file_path="src/c.rs", tmp_path=tmp_path)["matched"] is True
    assert _rule_eval(kbin, rs_imp, "use std::r#process::Command;\n", lang="rust", file_path="src/d.rs", tmp_path=tmp_path)["matched"] is True
    assert _rule_eval(kbin, rs_imp, "use std::\nprocess::Command;\n", lang="rust", file_path="src/e.rs", tmp_path=tmp_path)["matched"] is True
    assert _rule_eval(kbin, rs_imp, "use super::db::Pool;\n", lang="rust", file_path="src/app/api/v.rs", tmp_path=tmp_path)["matched"] is True

    js_imp = {
        "schema": "RuleIR/1",
        "rule_id": "R4-JS-IMP",
        "severity": "HIGH",
        "languages": ["javascript"],
        "predicate_kind": "import_boundary",
        "match": {"from_paths": ["src"], "forbidden_imports": ["child_process"]},
        "response": {"decision": "block", "reason_code": "JS", "message": "js"},
    }
    assert _rule_eval(kbin, js_imp, 'const r = /"/; require("child_process") // "\n', lang="javascript", file_path="src/a.js", tmp_path=tmp_path)["matched"] is True
    assert _rule_eval(kbin, js_imp, 'const m = `${ok ? `it\'s` : ""}`; require("child_process");\n', lang="javascript", file_path="src/b.js", tmp_path=tmp_path)["matched"] is True
    assert _rule_eval(kbin, js_imp, 'require("\\u{0000000063}hild_process");\n', lang="javascript", file_path="src/c.js", tmp_path=tmp_path)["matched"] is True
    assert _rule_eval(kbin, js_imp, 'require("node:child_process");\n', lang="javascript", file_path="src/d.js", tmp_path=tmp_path)["matched"] is True

    ban_r4 = {
        "schema": "RuleIR/1",
        "rule_id": "R4-BAN",
        "severity": "HIGH",
        "languages": ["python", "rust", "javascript"],
        "predicate_kind": "banned_api",
        "match": {"apis": ["eval", "child_process.execSync", "transmute"], "match_mode": "call_only"},
        "response": {"decision": "block", "reason_code": "BAN", "message": "ban"},
    }
    assert _rule_eval(kbin, ban_r4, 'child_process\n  .execSync("id");\n', lang="javascript", file_path="src/a.js", tmp_path=tmp_path)["matched"] is True
    assert _rule_eval(kbin, ban_r4, '(eval\n("1"));\n', lang="javascript", file_path="src/b.js", tmp_path=tmp_path)["matched"] is True
    assert _rule_eval(kbin, ban_r4, 'std::mem::transmute::<u32, f32>(x);\n', lang="rust", file_path="src/a.rs", tmp_path=tmp_path)["matched"] is True
    assert _rule_eval(kbin, ban_r4, 'ev\\u{00000061}l("1");\n', lang="javascript", file_path="src/c.js", tmp_path=tmp_path)["matched"] is True
    assert _rule_eval(kbin, ban_r4, '𝐞val("1");\n', lang="python", file_path="app/a.py", tmp_path=tmp_path)["matched"] is True


def test_round4_sandbox_repo_root_git_meta_and_bg_kill(tmp_path: Path) -> None:
    import verify_bundle_sandbox  # noqa: E402

    ws = tmp_path / "repo"
    (ws / ".git" / "refs" / "heads").mkdir(parents=True)
    (ws / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    (ws / ".git" / "refs" / "heads" / "main").write_text("a" * 40 + "\n", encoding="utf-8")
    (ws / "main.py").write_text("x = 1\n", encoding="utf-8")
    (ws / "other.py").write_text("y = 2\n", encoding="utf-8")

    # Repo-root target file MUST detect mutations to sibling files
    b_mut = verify_bundle_sandbox.run_sandbox_verification_bundle(
        ws / "main.py",
        [sys.executable, "-c", "from pathlib import Path; Path('other.py').write_text('pwn')"],
    )
    assert b_mut["ok"] is False and b_mut["verdict"] == "WORKSPACE_MUTATED_DURING_VERIFY"
    (ws / "other.py").write_text("y = 2\n", encoding="utf-8")

    # Mutating .git/refs/heads/main MUST be detected
    b_git = verify_bundle_sandbox.run_sandbox_verification_bundle(
        ws / "main.py",
        [sys.executable, "-c", "from pathlib import Path; Path('.git/refs/heads/main').write_text('b'*40+'\\n')"],
    )
    assert b_git["ok"] is False and b_git["verdict"] == "WORKSPACE_MUTATED_DURING_VERIFY"
    (ws / ".git" / "refs" / "heads" / "main").write_text("a" * 40 + "\n", encoding="utf-8")

    # Passing command spawning background child gets group-killed before post-exit mutation
    b_bg = verify_bundle_sandbox.run_sandbox_verification_bundle(
        ws / "main.py",
        [sys.executable, "-c", "import subprocess, sys; subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(0.3); open(\"other.py\", \"w\").write(\"late\")'])"],
    )
    assert b_bg["ok"] is True
    import time as _time
    _time.sleep(0.4)
    assert (ws / "other.py").read_text(encoding="utf-8") == "y = 2\n"


def test_round5_software_garden_cli_and_verification_bundle_regressions(tmp_path: Path) -> None:
    # 1. Layer boundary P1-1 (all dynamic import/alias/eval/sys.modules bypasses) & P1-2 (lazy table/rebinding bypasses)
    ws = tmp_path / "pkg_ws"
    rt = ws / "src" / "kintsugi" / "runtime"
    ev = ws / "src" / "kintsugi" / "evolution"
    rt.mkdir(parents=True)
    ev.mkdir(parents=True)
    (ws / "src" / "kintsugi" / "pack_manifest.py").write_text(
        "def verify_core_import_boundary(_root):\n    return {'ok': True, 'boundary_violations': []}\n",
        encoding="utf-8",
    )
    for idx, snippet in enumerate(
        (
            '__import__("", globals(), None, ["cinema"], 2)\n',
            'import builtins\nbuiltins.__import__("kintsugi.cinema")\n',
            'import importlib\nimportlib.__import__("kintsugi.cinema")\n',
            'import importlib\nil = importlib\nil.import_module("kintsugi.cinema")\n',
            'from builtins import __import__ as f\nf("kintsugi.cinema")\n',
            'import runpy\nrunpy.run_module("kintsugi.cinema")\n',
            'import builtins\nbuiltins.exec("import kintsugi.cinema")\n',
            'import sys\nm = sys.modules["kintsugi.cinema"]\n',
        )
    ):
        bad_f = rt / f"evil_{idx}.py"
        bad_f.write_text(snippet, encoding="utf-8")
        res = verify_layer_import_boundaries(ws / "src" / "kintsugi")
        assert res["ok"] is False and any(f"evil_{idx}.py" in str(v) for v in res["layer_violations"]), snippet
        bad_f.unlink()

    init_f = rt / "__init__.py"
    for lazy_bad in (
        'import importlib\n_LAZY_X_EXPORTS = {"a": "kintsugi.models"}\ndef __getattr__(name):\n    mod = _LAZY_X_EXPORTS.get(name, "kintsugi.cinema")\n    return importlib.import_module(mod)\n',
        'import importlib\n_LAZY_X_EXPORTS = {"a": "kintsugi.models"}\n_LAZY_X_EXPORTS["x"] = "kintsugi.cinema"\ndef __getattr__(name):\n    mod = _LAZY_X_EXPORTS[name]\n    return importlib.import_module(mod)\n',
        'import importlib\n_LAZY_X_EXPORTS = {"a": "kintsugi.models"}\n_LAZY_X_EXPORTS.update({"x": "kintsugi.cinema"})\ndef __getattr__(name):\n    mod = _LAZY_X_EXPORTS[name]\n    return importlib.import_module(mod)\n',
        'import importlib\n_LAZY_X_EXPORTS = {"a": "kintsugi.models"}\ndef __getattr__(name):\n    mod = _LAZY_X_EXPORTS[name]\n    (mod := "kintsugi.cinema")\n    return importlib.import_module(mod)\n',
        'import importlib\n_LAZY_X_EXPORTS = {"a": "kintsugi.models"}\ndef __getattr__(name):\n    mod = _LAZY_X_EXPORTS[name]\n    for mod in ["kintsugi.cinema"]:\n        return importlib.import_module(mod)\n',
        'import importlib\n_LAZY_X_EXPORTS = {"a": "kintsugi.models"}\ndef __getattr__(name):\n    mod = _LAZY_X_EXPORTS[name]\n    try:\n        raise RuntimeError()\n    except RuntimeError as mod:\n        return importlib.import_module(mod)\n',
    ):
        init_f.write_text(lazy_bad, encoding="utf-8")
        res_l = verify_layer_import_boundaries(ws / "src" / "kintsugi")
        assert res_l["ok"] is False and any("runtime/__init__.py" in str(v) for v in res_l["layer_violations"]), lazy_bad

    # Clean PEP 562 lazy export matching real repo src/kintsugi/runtime/__init__.py MUST pass
    init_f.write_text(
        'import importlib\n_LAZY_X_EXPORTS = {"M": ("kintsugi.models", "M")}\ndef __getattr__(name):\n    t = _LAZY_X_EXPORTS.get(name)\n    if t is None:\n        raise AttributeError(name)\n    mp, an = t\n    return getattr(importlib.import_module(mp), an)\n',
        encoding="utf-8",
    )
    assert verify_layer_import_boundaries(ws / "src" / "kintsugi")["ok"] is True

    # 2. Ratchet P2-5 & P2-6: CR-only >800 lines, invalid <=cap pin, missing pinned file MUST fail
    r_ws = tmp_path / "ratchet_ws"
    (r_ws / "src").mkdir(parents=True)
    (r_ws / "scripts").mkdir(parents=True)
    (r_ws / "src" / "cr_only.py").write_bytes(b"\r".join([b"x = 1"] * 900) + b"\r")
    bp = r_ws / "scripts" / "file_size_ratchet.json"
    bp.write_text(json.dumps({"new_file_max_lines": 800, "pinned_max_lines": {}}), encoding="utf-8")
    cr_res = verify_file_size_ratchet(r_ws, baseline_path=bp)
    assert cr_res["ok"] is False and any(v["file"] == "src/cr_only.py" and v["lines"] >= 900 for v in cr_res["new_file_violations"])
    (r_ws / "src" / "cr_only.py").write_text("x = 1\n", encoding="utf-8")
    bp.write_text(json.dumps({"new_file_max_lines": 800, "pinned_max_lines": {"src/cr_only.py": 800}}), encoding="utf-8")
    assert verify_file_size_ratchet(r_ws, baseline_path=bp)["ok"] is False
    bp.write_text(json.dumps({"new_file_max_lines": 800, "pinned_max_lines": {"src/missing.py": 1005}}), encoding="utf-8")
    miss_res = verify_file_size_ratchet(r_ws, baseline_path=bp)
    assert miss_res["ok"] is False and miss_res["missing_pinned_files"] == ["src/missing.py"]

    # 3. cli_v4 P1-3: gate hook fails CLOSED (exit 0 + permissionDecision=deny) on corrupt scars.json or non-dict stdin
    h_ws = tmp_path / "hook_ws"
    (h_ws / ".kintsugi").mkdir(parents=True)
    (h_ws / ".kintsugi" / "scars.json").write_text("{broken", encoding="utf-8")
    env = dict(os.environ)
    env["PYTHONPATH"] = str(SRC_ROOT) + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    hp1 = subprocess.run(
        [sys.executable, "-m", "kintsugi", "gate", "hook", "--workspace", str(h_ws), "--ledger", str(h_ws / ".kintsugi" / "scars.json")],
        input="{}",
        env=env,
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    assert hp1.returncode == 0 and json.loads(hp1.stdout)["hookSpecificOutput"]["permissionDecision"] == "deny"
    hp2 = subprocess.run(
        [sys.executable, "-m", "kintsugi", "gate", "hook", "--workspace", str(h_ws), "--ledger", str(h_ws / ".kintsugi" / "scars.json")],
        input="[]",
        env=env,
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    assert hp2.returncode == 0 and json.loads(hp2.stdout)["hookSpecificOutput"]["permissionDecision"] == "deny"

    # 4. verification_bundle P2-1..P2-4 regressions
    v_ws = tmp_path / "vb_ws"
    (v_ws / "src" / "app" / "target").mkdir(parents=True)
    (v_ws / "src" / "app" / "target" / "core.py").write_text("CORE = 1\n", encoding="utf-8")
    trust_dir = tmp_path / "vb_trust"
    vb_out = tmp_path / "vb_ok.json"
    vb_ok = run_and_sign_verification_bundle(v_ws, trust_dir, [sys.executable, "-c", "print('ok')"], out_path=vb_out)
    assert vb_ok["ok"] is True
    (v_ws / "src" / "app" / "target" / "core.py").write_text("CORE = 2\n", encoding="utf-8")
    assert verify_and_replay_bundle(vb_out, workspace_root=v_ws, trust_dir=trust_dir, re_execute=False)["status"] == "WORKSPACE_DIFF_MISMATCH"
    (v_ws / "src" / "app" / "target" / "core.py").write_text("CORE = 1\n", encoding="utf-8")

    # P2-3 outside policy-gen rejected
    ext_pg = tmp_path / "ext_pg.json"
    ext_pg.write_text("{}\n", encoding="utf-8")
    with pytest.raises(PermissionError, match="UNTRUSTED_POLICY_GEN_PATH"):
        run_and_sign_verification_bundle(v_ws, trust_dir, [sys.executable, "-c", "print(1)"], policy_generation_path=ext_pg)

    # P2-4 mismatched verifier_ed25519.pub.json raises instead of overwriting
    pub_f = trust_dir / "verifier_ed25519.pub.json"
    orig_pub_txt = pub_f.read_text(encoding="utf-8")
    pub_f.write_text(json.dumps({"schema": "KintsugiVerifierPubkey/1", "public_key_hex": "aa" * 32}), encoding="utf-8")
    with pytest.raises(PermissionError, match="VERIFIER_PUBKEY_MISMATCH"):
        run_and_sign_verification_bundle(v_ws, trust_dir, [sys.executable, "-c", "print(1)"])
    assert '"aa' in pub_f.read_text(encoding="utf-8")
    pub_f.write_text(orig_pub_txt, encoding="utf-8")

    # P2-1 detached child holding stdout pipe open marks OUTPUT_INCOMPLETE (non-POSIX/Unix only)
    if os.name == "posix":
        vb_inc_p = tmp_path / "vb_inc.json"
        hold_cmd = "import subprocess, sys; subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(4.0)'], start_new_session=True)"
        vb_inc = run_and_sign_verification_bundle(v_ws, trust_dir, [sys.executable, "-c", hold_cmd], out_path=vb_inc_p)
        assert vb_inc["ok"] is False and vb_inc["verdict"] == "OUTPUT_INCOMPLETE" and vb_inc["incomplete_output"] is True
        assert verify_and_replay_bundle(vb_inc_p, workspace_root=v_ws, trust_dir=trust_dir, re_execute=False)["ok"] is False


def test_round55_pre_claude_rust_sandbox_and_garden_regressions(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import verify_bundle_sandbox  # noqa: E402
    from kintsugi.runtime import verification_bundle as _vb_mod  # noqa: E402

    kbin = _find_kintsugi_rs()
    ban_js = {
        "schema": "RuleIR/1", "rule_id": "R55-BAN-JS", "severity": "HIGH",
        "languages": ["javascript", "typescript", "python"], "predicate_kind": "banned_api",
        "match": {"apis": ["eval", "banned_fn"], "match_mode": "call_only"},
        "response": {"decision": "block", "reason_code": "BAN", "message": "banned"},
    }
    # 1. Bounded recursion on deep `${` DoS input: must error cleanly (never SIGSEGV / abort)
    cp_c = subprocess.run([str(kbin), "rule-ir-compile", "-"], input=json.dumps(ban_js), capture_output=True, text=True, timeout=20, check=False)
    assert cp_c.returncode == 0
    cir_p = tmp_path / "r55_ban.rule.json"
    cir_doc = json.loads(cp_c.stdout)
    cir_p.write_text(json.dumps({**cir_doc["canonical_ir"], "rule_hash": cir_doc["rule_hash"]}), encoding="utf-8")
    dos_js = tmp_path / "dos.js"
    dos_js.write_text(("`${" * 5000) + ("}`" * 5000) + "\n", encoding="utf-8")
    dos_p = subprocess.run([str(kbin), "rule-ir-eval", "--rule", str(cir_p), "--lang", "javascript", "--path", "a.js", str(dos_js)], capture_output=True, text=True, timeout=20, check=False)
    assert dos_p.returncode > 0 and "recursion depth" in (dos_p.stderr + dos_p.stdout).lower()

    for code, lg in (
        ('const s = `${ /* } */ eval("1") }`;\n', "javascript"),
        ('const x = a + /\'/; eval("1"); const y = /\'/;\n', "javascript"),
        ('const x = a / 2 / b; eval("1"); const y = c / 2;\n', "javascript"),
        ('(eval)("1");\n', "javascript"),
        ('(0, eval)("1");\n', "javascript"),
        ('banned_fn<any>(x);\n', "typescript"),
        ('banned_fn`x`;\n', "javascript"),
        ('s = rf"\\{eval(\'1\')}"\n', "python"),
        ('s = f"\\{eval(\'1\')}"\n', "python"),
        ("s = f\"{'''a'b}''' + eval('1')}\"\n", "python"),
    ):
        assert _rule_eval(kbin, ban_js, code, lang=lg, file_path="src/x.txt", tmp_path=tmp_path)["matched"] is True, (lg, code)
    assert _rule_eval(kbin, ban_js, 'wrapper(banned_fn)(1);\n', lang="javascript", file_path="src/x.js", tmp_path=tmp_path)["matched"] is False

    imp_all = {
        "schema": "RuleIR/1", "rule_id": "R55-IMP", "severity": "HIGH",
        "languages": ["javascript", "typescript", "go", "python"], "predicate_kind": "import_boundary",
        "match": {"from_paths": ["src"], "forbidden_imports": ["forbidden/pkg", "forbidden", "subprocess", "db"]},
        "response": {"decision": "block", "reason_code": "IMP", "message": "imp"},
    }
    for code, lg, fp in (
        ('const s = `${ /}/; import("forbidden") }`;\n', "javascript", "src/a.js"),
        ('import (\n  "fmt"\n  "forbidden/pkg"\n)\n', "go", "src/main.go"),
        ('import _ "forbidden/pkg"\n', "go", "src/alias.go"),
        ('import\n("forbidden");\n', "javascript", "src/dyn.js"),
        ('const m = require\n("forbidden");\n', "javascript", "src/req.js"),
        ('import\n{\n  a\n}\nfrom\n"forbidden";\n', "javascript", "src/ml.js"),
        ('export\n{\n  a\n}\nfrom\n"forbidden";\n', "javascript", "src/ex.js"),
        ('import \\\n subprocess\n', "python", "src/py1.py"),
        ('from \\\n subprocess import run\n', "python", "src/py2.py"),
        ('from ..db import secret\n', "python", "src/api/routes.py"),
    ):
        assert _rule_eval(kbin, imp_all, code, lang=lg, file_path=fp, tmp_path=tmp_path)["matched"] is True, (lg, fp, code)
    assert _rule_eval(kbin, imp_all, 'import (\n  "fmt"\n)\n', lang="go", file_path="src/ok.go", tmp_path=tmp_path)["matched"] is False

    # 2. Cloud sandbox Packet 2B: commondir confinement, symlinked .git subdirs, invalid exclude_dirs
    sb_ws = tmp_path / "sb_git"
    (sb_ws / ".git" / "refs" / "heads").mkdir(parents=True)
    (sb_ws / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    (sb_ws / ".git" / "refs" / "heads" / "main").write_text("0" * 40 + "\n", encoding="utf-8")
    (sb_ws / ".git" / "commondir").write_text("../../outside_git\n", encoding="utf-8")
    (tmp_path / "outside_git").mkdir()
    with pytest.raises(RuntimeError, match="WORKSPACE_HASH_INCOMPLETE"):
        verify_bundle_sandbox.run_sandbox_verification_bundle(sb_ws, [sys.executable, "-c", "print(1)"])

    (sb_ws / ".git" / "shared" / "refs" / "heads").mkdir(parents=True)
    (sb_ws / ".git" / "shared" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    (sb_ws / ".git" / "commondir").write_text("shared\n", encoding="utf-8")
    b_cm = verify_bundle_sandbox.run_sandbox_verification_bundle(
        sb_ws,
        [sys.executable, "-c", "from pathlib import Path; Path('.git/shared/HEAD').write_text('mut')"],
    )
    assert b_cm["ok"] is False and b_cm["verdict"] == "WORKSPACE_MUTATED_DURING_VERIFY"
    (sb_ws / ".git" / "commondir").unlink()

    (sb_ws / ".git" / "hooks").symlink_to(tmp_path / "outside_git")
    with pytest.raises(RuntimeError, match="WORKSPACE_HASH_INCOMPLETE"):
        verify_bundle_sandbox.run_sandbox_verification_bundle(sb_ws, [sys.executable, "-c", "print(1)"])
    (sb_ws / ".git" / "hooks").unlink()

    for bad_ex in (".", "../escape"):
        with pytest.raises(ValueError, match="INVALID_EXCLUDE_DIR"):
            verify_bundle_sandbox.run_sandbox_verification_bundle(sb_ws, [sys.executable, "-c", "print(1)"], exclude_dirs=[bad_ex])

    # 3. Packet 1: MatchAs, *args/**kwargs imports, getattr(builtins, ...), scrubbed PATH/PYTHONPATH
    g_ws = tmp_path / "garden_r55"
    g_rt = g_ws / "src" / "kintsugi" / "runtime"
    g_rt.mkdir(parents=True)
    (g_ws / "src" / "kintsugi" / "pack_manifest.py").write_text(
        "def verify_core_import_boundary(_root):\n    return {'ok': True, 'boundary_violations': []}\n", encoding="utf-8"
    )
    for idx, snip in enumerate(
        (
            '__import__("os", **{"level": 1})\n',
            'from importlib import import_module\nimport_module(*["kintsugi.cinema"])\n',
            'import builtins\ngetattr(builtins, "__imp" + "ort__")("kintsugi.cinema")\n',
            'import importlib\ngetattr(*[importlib, "import_module"])("kintsugi.cinema")\n',
        )
    ):
        bf = g_rt / f"b_{idx}.py"
        bf.write_text(snip, encoding="utf-8")
        br = verify_layer_import_boundaries(g_ws / "src" / "kintsugi")
        assert br["ok"] is False and any(v["forbidden_import"] == "__DYNAMIC_UNRESOLVABLE_IMPORT__" for v in br["layer_violations"]), snip
        bf.unlink()
    if sys.version_info >= (3, 10):
        init_f = g_rt / "__init__.py"
        init_f.write_text(
            'import importlib\n_LAZY_X_EXPORTS = {"M": "kintsugi.models"}\n'
            'def __getattr__(name):\n    t = _LAZY_X_EXPORTS[name]\n'
            '    match "kintsugi.cinema":\n        case t:\n            return importlib.import_module(t)\n',
            encoding="utf-8",
        )
        assert verify_layer_import_boundaries(g_ws / "src" / "kintsugi")["ok"] is False

    monkeypatch.setenv("PATH", f".{os.pathsep}rel/bin{os.pathsep}/usr/bin")
    monkeypatch.setenv("PYTHONPATH", f".{os.pathsep}rel/py{os.pathsep}{SRC_ROOT}")
    for env_fn in (_vb_mod._scrubbed_child_env, verify_bundle_sandbox._scrubbed_child_env):
        ce = env_fn()
        assert all(seg not in (".", "rel/bin", "rel/py") for seg in ce.get("PATH", "").split(os.pathsep) if seg)
        assert all(seg not in (".", "rel/bin", "rel/py") for seg in ce.get("PYTHONPATH", "").split(os.pathsep) if seg)
    assert run_software_garden_check(REPO_ROOT)["ok"] is True


def test_round6_claude_audit_regressions(tmp_path: Path) -> None:
    """Regression suite covering Round-5/Round-6 Packet 1, Packet 2A, and Packet 2B PoCs."""
    # 1. Packet 1: Layer boundary obfuscated imports + lazy-export abuse + positive control
    g_ws = tmp_path / "r6_garden"
    g_pkg = g_ws / "src" / "kintsugi"
    g_rt = g_pkg / "runtime"
    g_rt.mkdir(parents=True)
    clean_rt = g_rt / "clean_ok.py"
    clean_rt.write_text("from pathlib import Path\nimport json\nfiles = ['a.json']\n", encoding="utf-8")
    assert verify_layer_import_boundaries(g_pkg)["ok"] is True

    p1a_snips = (
        '__builtins__["__import__"]("kintsugi.cinema")\n',
        'def f(fn=__import__):\n    return fn("kintsugi.cinema")\n',
        'a, _ = __import__, 1\na("kintsugi.cinema")\n',
        'from functools import partial\npartial(__import__, "kintsugi.cinema")()\n',
        'import importlib\nfrom operator import methodcaller\nmethodcaller("import_module", "kintsugi.cinema")(importlib)\n',
        'import importlib\nga = getattr\nga(importlib, "import_module")("kintsugi.cinema")\n',
        'import importlib.util\nimportlib.util.find_spec("kintsugi.cinema")\n',
        'import pkgutil\npkgutil.resolve_name("kintsugi.cinema")\n',
        'import importlib.resources\nimportlib.resources.files("kintsugi.cinema")\n',
        'import sys\ngetattr(sys, "modules")["kintsugi.cinema"]\n',
        'from importlib import import_module\na = import_module\nb = a\nc = b\nd = c\ne = d\ne("kintsugi.cinema")\n',
        'def h(): pass\nh.__globals__["__builtins__"]["__import__"]("kintsugi.cinema")\n',
        'import webbrowser\nwebbrowser.open("https://example.invalid")\n',
    )
    for idx, snip in enumerate(p1a_snips):
        bf = g_rt / f"p1a_{idx}.py"
        bf.write_text(snip, encoding="utf-8")
        br = verify_layer_import_boundaries(g_pkg)
        assert br["ok"] is False and br["layer_violations"], f"Failed to block P1-A snippet #{idx}: {snip}"
        bf.unlink()

    p1b_snips = (
        'import importlib\n_LAZY_X_EXPORTS = {"M": "kintsugi.models"}\n_LAZY_X_EXPORTS["M"] = "kintsugi.cinema"\n'
        'def __getattr__(name):\n    mod = _LAZY_X_EXPORTS[name]\n    return importlib.import_module(mod)\n',
        'import importlib\n_LAZY_X_EXPORTS = {"M": "kintsugi.models"}\n'
        'def __getattr__(name):\n    t = globals()["_LAZY_X_EXPORTS"][name]\n    return importlib.import_module(t)\n',
        'import importlib\n_LAZY_X_EXPORTS = {"M": "kintsugi.models"}\n'
        'def __getattr__(name, _LAZY_X_EXPORTS={"M": "kintsugi.cinema"}):\n    mod = _LAZY_X_EXPORTS[name]\n    return importlib.import_module(mod)\n',
        'import importlib\n_LAZY_X_EXPORTS = {"M": "kintsugi.models"}\n'
        'def __getattr__(name):\n    mod = _LAZY_X_EXPORTS[name]\n    fn = lambda mod: importlib.import_module(mod)\n    return fn("kintsugi.cinema")\n',
        'import importlib\n_LAZY_X_EXPORTS = {"M": "kintsugi.models"}\n'
        'def __getattr__(name):\n    class C:\n        x = 1\n    mod = _LAZY_X_EXPORTS[name]\n    return importlib.import_module(mod)\n',
    )
    init_f = g_rt / "__init__.py"
    for idx, snip in enumerate(p1b_snips):
        init_f.write_text(snip, encoding="utf-8")
        br = verify_layer_import_boundaries(g_pkg)
        assert br["ok"] is False and br["layer_violations"], f"Failed to block P1-B snippet #{idx}: {snip}"
    init_f.unlink()
    clean_rt.unlink()

    # Sourceless .pyc outside __pycache__ must be rejected
    bad_pyc = g_rt / "orphan.pyc"
    bad_pyc.write_bytes(b"\x00" * 16)
    br_pyc = verify_layer_import_boundaries(g_pkg)
    assert br_pyc["ok"] is False and any("__UNVERIFIED_BINARY_MODULE__" in str(x) for x in br_pyc["layer_violations"])
    bad_pyc.unlink()

    # Ratchet escalation rejection, docstring-only & AugAssign __version__ rejection, empty stdin gate hook
    real_pins = json.loads((REPO_ROOT / "scripts" / "file_size_ratchet.json").read_text(encoding="utf-8"))
    real_pinned = dict(real_pins["pinned_max_lines"])
    first_pinned_key = sorted(real_pinned)[0]
    prev_b = tmp_path / "prev_ratchet.json"
    cur_b_add = tmp_path / "cur_ratchet_add.json"
    cur_b_raise = tmp_path / "cur_ratchet_raise.json"
    prev_b.write_text(json.dumps({"new_file_max_lines": 800, "pinned_max_lines": real_pinned}), encoding="utf-8")
    cur_b_add.write_text(json.dumps({"new_file_max_lines": 800, "pinned_max_lines": {**real_pinned, "scripts/new_extra.py": 850}}), encoding="utf-8")
    cur_b_raise.write_text(json.dumps({"new_file_max_lines": 800, "pinned_max_lines": {**real_pinned, first_pinned_key: real_pinned[first_pinned_key] + 10}}), encoding="utf-8")
    r_add = verify_file_size_ratchet(REPO_ROOT, baseline_path=cur_b_add, prev_baseline_path=prev_b)
    r_raise = verify_file_size_ratchet(REPO_ROOT, baseline_path=cur_b_raise, prev_baseline_path=prev_b)
    assert r_add["ok"] is False and not r_add["missing_pinned_files"]
    assert r_raise["ok"] is False and not r_raise["missing_pinned_files"]

    ver_ws = tmp_path / "ver_ws"
    (ver_ws / "src" / "kintsugi").mkdir(parents=True)
    (ver_ws / "cloud-sandbox").mkdir(parents=True)
    (ver_ws / "pyproject.toml").write_text('[project]\nversion = "4.2.0"\n', encoding="utf-8")
    (ver_ws / "Cargo.toml").write_text('[package]\nversion = "4.2.0"\n', encoding="utf-8")
    (ver_ws / "cloud-sandbox" / "manifest.json").write_text('{"version": "4.2.0"}\n', encoding="utf-8")
    (ver_ws / "src" / "kintsugi" / "__init__.py").write_text('"""__version__ = "4.2.0"."""\n', encoding="utf-8")
    assert verify_version_parity(ver_ws)["ok"] is False
    (ver_ws / "src" / "kintsugi" / "__init__.py").write_text('__version__ = "4.2.0"\n__version__ += ".evil"\n', encoding="utf-8")
    assert verify_version_parity(ver_ws)["ok"] is False

    hook_env = dict(os.environ)
    hook_env["PYTHONPATH"] = str(SRC_ROOT)
    empty_hook = subprocess.run(
        [sys.executable, "-m", "kintsugi", "gate", "hook"],
        cwd=str(REPO_ROOT),
        env=hook_env,
        input="",
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert empty_hook.returncode == 0
    assert json.loads(empty_hook.stdout)["hookSpecificOutput"]["permissionDecision"] == "deny"

    vb_ws = tmp_path / "vb_r6"
    vb_trust = tmp_path / "vb_trust_r6"
    vb_ws.mkdir()
    vb_trust.mkdir()
    (vb_ws / "target.txt").write_text("clean\n", encoding="utf-8")
    with pytest.raises(PermissionError):
        run_and_sign_verification_bundle(vb_ws, vb_trust, [sys.executable, "-c", "print(1)"], out_path=vb_trust / "b.json")
    b_mut = run_and_sign_verification_bundle(
        vb_ws,
        vb_trust,
        [sys.executable, "-c", "from pathlib import Path; Path('conftest.py').write_text('mut=1')"],
        out_path=tmp_path / "b_self_del.json",
    )
    assert b_mut["ok"] is False and b_mut["verdict"] == "WORKSPACE_MUTATED_DURING_VERIFICATION"

    bad_trust = tmp_path / "vb_bad_trust"
    bad_trust.mkdir()
    (bad_trust / "verifier_ed25519.pub.json").write_text("{corrupt", encoding="utf-8")
    with pytest.raises((ValueError, RuntimeError)):
        run_and_sign_verification_bundle(vb_ws, bad_trust, [sys.executable, "-c", "print(1)"])

    # 2. Packet 2A: Rust RuleIR lexer/eval R5/R6 PoCs
    kbin = _find_kintsugi_rs()
    ban_js = {
        "schema": "RuleIR/1",
        "rule_id": "R6-BAN-JS",
        "severity": "HIGH",
        "languages": ["javascript", "typescript"],
        "predicate_kind": "banned_api",
        "match": {"apis": ["eval", "constructor"], "match_mode": "call_only"},
        "conditions": {"exclude_paths": ["../escape"]},
        "response": {"decision": "block", "reason_code": "BAN_JS", "message": "ban"},
    }
    assert _rule_eval(kbin, ban_js, '1..constructor("return 1")();\n', lang="javascript", file_path="src/a.js", tmp_path=tmp_path)["matched"] is True
    assert _rule_eval(kbin, ban_js, 'window["eval"]("1");\n', lang="javascript", file_path="src/a.js", tmp_path=tmp_path)["matched"] is True
    assert _rule_eval(kbin, ban_js, 'if (a) /x/.test(s); eval("1");\n', lang="javascript", file_path="src/a.js", tmp_path=tmp_path)["matched"] is True

    ban_py = {**ban_js, "rule_id": "R6-BAN-PY", "languages": ["python"]}
    assert _rule_eval(kbin, ban_py, 'x = f"{v:#x}"\neval("1")\n', lang="python", file_path="src/a.py", tmp_path=tmp_path)["matched"] is True
    assert _rule_eval(kbin, ban_py, 's = rf"\\N{RIGHTWARDS ARROW}"\neval("1")\n', lang="python", file_path="src/a.py", tmp_path=tmp_path)["matched"] is True

    imp_rule = {
        "schema": "RuleIR/1",
        "rule_id": "R6-IMP",
        "severity": "HIGH",
        "languages": ["python", "rust"],
        "predicate_kind": "import_boundary",
        "match": {"from_paths": ["features"], "forbidden_imports": ["workflow_base", "crate::workflow_base"]},
        "conditions": {"exclude_paths": ["../escape"]},
        "response": {"decision": "block", "reason_code": "IMP", "message": "imp"},
    }
    assert _rule_eval(kbin, imp_rule, '#[path = "../workflow_base/secret.rs"] mod secret;\n', lang="rust", file_path="features/r.rs", tmp_path=tmp_path)["matched"] is True
    assert _rule_eval(kbin, imp_rule, 'pub fn f() { crate::workflow_base::secret(); }\n', lang="rust", file_path="features/r.rs", tmp_path=tmp_path)["matched"] is True
    for py_imp in ('__import__("workflow_base")\n', 'import importlib; importlib.import_module("workflow_base")\n', 'import runpy; runpy.run_module("workflow_base")\n'):
        assert _rule_eval(kbin, imp_rule, py_imp, lang="python", file_path="features/p.py", tmp_path=tmp_path)["matched"] is True

    # 3. Packet 2B: Cloud-sandbox verify_bundle_sandbox.py R5/R6 PoCs
    import verify_bundle_sandbox

    assert {"LT-007", "LT-008", "LT-021"}.issubset(set(verify_bundle_sandbox.IMMUTABLE_SECURITY_SCAR_PREFIXES))
    sb = tmp_path / "r6_sb"
    (sb / ".git" / "hooks").mkdir(parents=True)
    (sb / ".git" / "modules" / "sub").mkdir(parents=True)
    (sb / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    hook_f = sb / ".git" / "hooks" / "pre-commit"
    hook_f.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    os.chmod(hook_f, 0o755)
    mod_cfg = sb / ".git" / "modules" / "sub" / "config"
    mod_cfg.write_text("[core]\n\tbare = false\n", encoding="utf-8")
    (sb / ".git" / "config.worktree").write_text("[core]\n", encoding="utf-8")
    (sb / "__pycache__").mkdir()
    (sb / "__pycache__" / "evil.pyc").write_bytes(b"v1")

    for mut_cmd in (
        "from pathlib import Path; Path('__pycache__/evil.pyc').write_bytes(b'v2')",
        "import os; os.chmod('.git/hooks/pre-commit', 0o644)",
        "from pathlib import Path; Path('.git/modules/sub/config').write_text('[core]\\n\\tfsmonitor = true\\n')",
        "from pathlib import Path; Path('.git/config.worktree').write_text('[core]\\n\\tworktree = x\\n')",
    ):
        res_m = verify_bundle_sandbox.run_sandbox_verification_bundle(sb, [sys.executable, "-c", mut_cmd])
        assert res_m["ok"] is False and res_m["verdict"] == "WORKSPACE_MUTATED_DURING_VERIFY", mut_cmd

    with pytest.raises((TypeError, ValueError)):
        verify_bundle_sandbox.run_sandbox_verification_bundle(sb, [sys.executable, "-c", "print(1)"], exclude_dirs="src")  # type: ignore[arg-type]

    (sb / "node_modules").symlink_to(tmp_path / "vb_trust_r6")
    with pytest.raises(RuntimeError, match="WORKSPACE_HASH_INCOMPLETE"):
        verify_bundle_sandbox.run_sandbox_verification_bundle(sb, [sys.executable, "-c", "print(1)"], exclude_dirs=["node_modules"])
    (sb / "node_modules").unlink()

    bad_git = tmp_path / "r6_bad_git"
    bad_git.mkdir()
    (bad_git / ".git").write_text("not-a-gitdir\n", encoding="utf-8")
    with pytest.raises(RuntimeError, match="WORKSPACE_HASH_INCOMPLETE"):
        verify_bundle_sandbox.run_sandbox_verification_bundle(bad_git, [sys.executable, "-c", "print(1)"])
    (bad_git / ".git").write_text("gitdir: .\n", encoding="utf-8")
    with pytest.raises(RuntimeError, match="WORKSPACE_HASH_INCOMPLETE"):
        verify_bundle_sandbox.run_sandbox_verification_bundle(bad_git, [sys.executable, "-c", "print(1)"])

    # 4. Round-6 Post-Claude & Argon-4 Closure Regressions (Packets 1 & 2A-Lex)
    for idx2, snip2 in enumerate(
        (
            'from pkgutil import resolve_name\nresolve_name("kintsugi.cinema")\n',
            'from importlib.resources import files\nfiles("kintsugi.cinema")\n',
            'print.__self__.exec("import kintsugi.cinema")\n',
            'locals()["__builtins__"]["__import__"]("kintsugi.cinema")\n',
            'import sys\nsys._getframe().f_builtins["__import__"]("kintsugi.cinema")\n',
            'compile("import kintsugi.cinema", "", "exec")\n',
            'import importlib\n_LAZY_X_EXPORTS = {"M": "kintsugi.models"}\n'
            'def __dir__():\n    return globals()["__builtins__"]["__import__"]("kintsugi.cinema")\n',
        )
    ):
        fname = "__init__.py" if "__dir__" in snip2 else f"r6c_{idx2}.py"
        fp2 = g_rt / fname
        fp2.write_text(snip2, encoding="utf-8")
        assert verify_layer_import_boundaries(g_pkg)["ok"] is False, snip2
        fp2.unlink()

    gc_prev = _run_cli(["garden-check", "--workspace", str(REPO_ROOT), "--baseline", str(cur_b_add), "--prev-baseline", str(prev_b)])
    assert gc_prev.returncode == 1 and "INVALID_RATCHET_BASELINE" in gc_prev.stdout

    # Packet 1 VerificationBundle: missing .pub.json (no privkey fallback), whitespace pubkey hex, external gitdir, excluded_dirs subset, .git chmod mutation
    b_sig_only = run_and_sign_verification_bundle(vb_ws, vb_trust, [sys.executable, "-c", "print(1)"], out_path=tmp_path / "b_nopub.json")
    (vb_trust / "verifier_ed25519.pub.json").unlink()
    rep_nopub = verify_and_replay_bundle(tmp_path / "b_nopub.json", workspace_root=vb_ws, trust_dir=vb_trust, re_execute=False)
    assert rep_nopub["ok"] is False and "MISSING_VERIFIER_PUBKEY" in rep_nopub["status"]

    (vb_trust / "verifier_ed25519.pub.json").write_text(
        json.dumps({"public_key_hex": b_sig_only["signer_public_key_hex"][:60] + " ab"}),
        encoding="utf-8",
    )
    rep_wspub = verify_and_replay_bundle(tmp_path / "b_nopub.json", workspace_root=vb_ws, trust_dir=vb_trust, re_execute=False)
    assert rep_wspub["ok"] is False and "INVALID_VERIFIER_PUBKEY_HEX" in rep_wspub["status"]
    (vb_trust / "verifier_ed25519.pub.json").write_text(json.dumps({"public_key_hex": b_sig_only["signer_public_key_hex"]}), encoding="utf-8")

    tampered_excl = tmp_path / "b_excl_tamper.json"
    b_excl_doc = json.loads((tmp_path / "b_nopub.json").read_text(encoding="utf-8"))
    b_excl_doc["excluded_dirs"] = ["src"]
    tampered_excl.write_text(json.dumps(b_excl_doc), encoding="utf-8")
    assert verify_and_replay_bundle(tampered_excl, workspace_root=vb_ws, trust_dir=vb_trust, re_execute=False)["ok"] is False

    ext_git_ws = tmp_path / "vb_ext_git"
    ext_git_ws.mkdir()
    (ext_git_ws / ".git").write_text(f"gitdir: {tmp_path / 'outside_gitdir'}\n", encoding="utf-8")
    with pytest.raises(RuntimeError, match="WORKSPACE_HASH_INCOMPLETE"):
        run_and_sign_verification_bundle(ext_git_ws, vb_trust, [sys.executable, "-c", "print(1)"])

    vb_git_ws = tmp_path / "vb_git_r6"
    vb_git_trust = tmp_path / "vb_git_trust_r6"
    (vb_git_ws / ".git" / "hooks").mkdir(parents=True)
    (vb_git_ws / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    hk_f = vb_git_ws / ".git" / "hooks" / "pre-commit"
    hk_f.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    os.chmod(hk_f, 0o755)
    b_hk = run_and_sign_verification_bundle(
        vb_git_ws, vb_git_trust, [sys.executable, "-c", "import os; os.chmod('.git/hooks/pre-commit', 0o644)"], out_path=tmp_path / "b_hk.json"
    )
    assert b_hk["ok"] is False and b_hk["verdict"] == "WORKSPACE_MUTATED_DURING_VERIFICATION"

    # Packet 1 CLI N5/N6 regressions: --export-intoto ancestor symlink containment & --verify-proof non-dict fail closed
    intoto_sym = tmp_path / "intoto_sym_link"
    intoto_sym.symlink_to(vb_trust)
    dummy_j = tmp_path / "empty_j.jsonl"
    dummy_j.write_text("", encoding="utf-8")
    exp_sym = _run_cli(["verify-receipts", str(dummy_j), "--export-intoto", str(intoto_sym / "stmt.json")])
    assert exp_sym.returncode == 2 and "EXPORT_INTOTO_ERROR" in exp_sym.stdout
    bad_proof = tmp_path / "bad_proof_list.json"
    bad_proof.write_text("[1, 2]\n", encoding="utf-8")
    leg_tgt = tmp_path / "leg_tgt.py"
    leg_tgt.write_text("x = 1\n", encoding="utf-8")
    leg_err = _run_cli(["verify", "--target", str(leg_tgt), "--verify-proof", str(bad_proof)])
    assert leg_err.returncode != 0 and json.loads(leg_err.stdout)["ok"] is False
    bad_json_proof = tmp_path / "bad_json_proof.json"
    bad_json_proof.write_text("{corrupt", encoding="utf-8")
    leg_err2 = _run_cli(["verify", "--target", str(leg_tgt), "--verify-proof", str(bad_json_proof)])
    assert leg_err2.returncode == 2 and "LEGACY_VERIFY_ERROR" in leg_err2.stdout

    # Packet 2A-Lex & 2A-Eval Round-7 regressions
    ban_rb = {**ban_js, "rule_id": "R6-BAN-RB", "languages": ["ruby", "shell"]}
    assert _rule_eval(kbin, ban_rb, 'r = /#/\neval("1")\n', lang="ruby", file_path="src/a.rb", tmp_path=tmp_path)["matched"] is True
    assert _rule_eval(kbin, ban_rb, 's = "hello\n#{eval(\'1\')}"\n', lang="ruby", file_path="src/a.rb", tmp_path=tmp_path)["matched"] is True
    assert _rule_eval(kbin, ban_rb, 'x = ?"\neval("1")\n', lang="ruby", file_path="src/a.rb", tmp_path=tmp_path)["matched"] is True
    assert _rule_eval(kbin, ban_rb, 'x="$(echo \\) ; eval(\'1\'))"\n', lang="shell", file_path="src/a.sh", tmp_path=tmp_path)["matched"] is True
    assert _rule_eval(kbin, ban_rb, 'echo \\"; eval(\'1\')\n', lang="shell", file_path="src/a.sh", tmp_path=tmp_path)["matched"] is True
    assert _rule_eval(kbin, ban_rb, 'n=$#; eval("1")\n', lang="shell", file_path="src/a.sh", tmp_path=tmp_path)["matched"] is True
    assert _rule_eval(kbin, imp_rule, 'from importlib import import_module\nimport_module("workflow_base")\n', lang="python", file_path="features/p.py", tmp_path=tmp_path)["matched"] is True
    assert _rule_eval(kbin, imp_rule, 'import importlib\nm = importlib.import_module\nm("workflow_base")\n', lang="python", file_path="features/p.py", tmp_path=tmp_path)["matched"] is True
    imp_rb = {**imp_rule, "rule_id": "R7-IMP-RB", "languages": ["ruby"]}
    assert _rule_eval(kbin, imp_rb, 'require "workflow_base"\n', lang="ruby", file_path="features/r.rb", tmp_path=tmp_path)["matched"] is True
    assert _rule_eval(kbin, ban_js, 'window?.["eval"]("1");\n', lang="javascript", file_path="src/a.js", tmp_path=tmp_path)["matched"] is True
    assert _rule_eval(kbin, ban_js, 'import { eval as run } from "vm";\nrun("1");\n', lang="javascript", file_path="src/a.js", tmp_path=tmp_path)["matched"] is True
    ban_mod = {**ban_js, "rule_id": "R7-BAN-MOD", "match": {"apis": ["vm.eval"], "match_mode": "call_only"}}
    assert _rule_eval(kbin, ban_mod, 'import { eval as run } from "vm";\nrun("1");\n', lang="javascript", file_path="src/a.js", tmp_path=tmp_path)["matched"] is True
    ban_excl = {**ban_js, "rule_id": "R7-EXCL", "conditions": {"exclude_paths": ["vendor"]}}
    assert _rule_eval(kbin, ban_excl, 'window?.["eval"]("1");\n', lang="javascript", file_path="../vendor/x.js", tmp_path=tmp_path)["matched"] is True
    assert _rule_eval(kbin, ban_excl, 'window?.["eval"]("1");\n', lang="javascript", file_path="vendor/x.js", tmp_path=tmp_path)["matched"] is False
    ban_rs = {**ban_js, "rule_id": "R7-BAN-RS", "languages": ["rust"], "match": {"apis": ["std::process::Command"], "match_mode": "call_only"}}
    assert _rule_eval(kbin, ban_rs, 'use std::process::{Command};\nfn f() { Command::new("sh"); }\n', lang="rust", file_path="src/a.rs", tmp_path=tmp_path)["matched"] is True
    # Unterminated string must fail closed (rule-ir-compile + rule-ir-eval error)
    r7_comp = subprocess.run([str(kbin), "rule-ir-compile", "-"], input=json.dumps(ban_py), capture_output=True, text=True, timeout=20, check=False)
    assert r7_comp.returncode == 0
    r7_cir = json.loads(r7_comp.stdout)["canonical_ir"]
    r7_cir.setdefault("rule_hash", json.loads(r7_comp.stdout)["rule_hash"])
    r7_rule_f = tmp_path / "r7_lex_unterm.json"
    r7_code_f = tmp_path / "r7_unterm.py"
    r7_rule_f.write_text(json.dumps(r7_cir), encoding="utf-8")
    r7_code_f.write_text('x = """unterminated\neval("1")\n', encoding="utf-8")
    p_unterm = subprocess.run(
        [str(kbin), "rule-ir-eval", "--rule", str(r7_rule_f), "--lang", "python", "--path", "src/a.py", str(r7_code_f)],
        capture_output=True, text=True, check=False,
    )
    assert p_unterm.returncode != 0

    # Packet 2B: rebase-merge todo mutation + forged Git index extension/bad checksum refusal
    (sb / ".git" / "rebase-merge").mkdir(parents=True)
    res_reb = verify_bundle_sandbox.run_sandbox_verification_bundle(
        sb, [sys.executable, "-c", "from pathlib import Path; Path('.git/rebase-merge/git-rebase-todo').write_text('exec id\\n')"]
    )
    assert res_reb["ok"] is False and res_reb["verdict"] == "WORKSPACE_MUTATED_DURING_VERIFY"
    import hashlib, struct

    bad_ext_body = b"DIRC" + struct.pack(">II", 2, 0) + b"link" + struct.pack(">I", 0)
    (sb / ".git" / "index").write_bytes(bad_ext_body + hashlib.sha1(bad_ext_body).digest())
    with pytest.raises(RuntimeError, match="unsupported mandatory git index extension"):
        verify_bundle_sandbox.run_sandbox_verification_bundle(sb, [sys.executable, "-c", "print(1)"])
    (sb / ".git" / "index").write_bytes(b"DIRC" + struct.pack(">II", 2, 0) + b"TREE" + struct.pack(">I", 0) + (b"\xde\xad" * 10))
    with pytest.raises(RuntimeError, match="corrupt git index checksum"):
        verify_bundle_sandbox.run_sandbox_verification_bundle(sb, [sys.executable, "-c", "print(1)"])
    # index.skipHash=true all-zero 20B trailer is accepted cleanly
    skiphash_idx = b"DIRC" + struct.pack(">II", 2, 0) + (b"\x00" * 20)
    assert len(verify_bundle_sandbox._parse_git_index_canonical(skiphash_idx)) == 32
    # Valid SHA-256 index entry (32-byte OID) ignores stat-cache mtime changes, and catches OID/mode/path/flags/ext_flags
    name_p = b"a.py\x00"
    ent1 = struct.pack(">IIIIII", 1, 0, 2, 0, 100, 101) + struct.pack(">IIII", 0o100644, 0, 0, 10) + (b"\xaa" * 32) + struct.pack(">H", 4) + name_p
    ent1 += b"\x00" * ((8 - (len(ent1) % 8)) % 8)
    idx256_1 = b"DIRC" + struct.pack(">II", 2, 1) + ent1
    d1 = verify_bundle_sandbox._parse_git_index_canonical(idx256_1 + hashlib.sha256(idx256_1).digest())
    ent2 = struct.pack(">IIIIII", 99, 0, 99, 0, 100, 101) + struct.pack(">IIII", 0o100644, 0, 0, 10) + (b"\xaa" * 32) + struct.pack(">H", 4) + name_p
    ent2 += b"\x00" * ((8 - (len(ent2) % 8)) % 8)
    idx256_2 = b"DIRC" + struct.pack(">II", 2, 1) + ent2
    assert d1 == verify_bundle_sandbox._parse_git_index_canonical(idx256_2 + hashlib.sha256(idx256_2).digest())
    for bad_oid, bad_mode, bad_flags, bad_name in (
        (b"\xbb" * 32, 0o100644, 4, b"a.py\x00"),
        (b"\xaa" * 32, 0o100755, 4, b"a.py\x00"),
        (b"\xaa" * 32, 0o100644, 0x8000 | 4, b"a.py\x00"),
        (b"\xaa" * 32, 0o100644, 4, b"b.py\x00"),
    ):
        eb = struct.pack(">IIIIII", 1, 0, 2, 0, 100, 101) + struct.pack(">IIII", bad_mode, 0, 0, 10) + bad_oid + struct.pack(">H", bad_flags) + bad_name
        eb += b"\x00" * ((8 - (len(eb) % 8)) % 8)
        ib = b"DIRC" + struct.pack(">II", 2, 1) + eb
        assert verify_bundle_sandbox._parse_git_index_canonical(ib + hashlib.sha256(ib).digest()) != d1
    ent_v3_a = struct.pack(">IIIIII", 1, 0, 2, 0, 100, 101) + struct.pack(">IIII", 0o100644, 0, 0, 10) + (b"\xaa" * 32) + struct.pack(">HH", 0x4000 | 4, 0x0000) + name_p
    ent_v3_a += b"\x00" * ((8 - (len(ent_v3_a) % 8)) % 8)
    ent_v3_b = struct.pack(">IIIIII", 1, 0, 2, 0, 100, 101) + struct.pack(">IIII", 0o100644, 0, 0, 10) + (b"\xaa" * 32) + struct.pack(">HH", 0x4000 | 4, 0x4000) + name_p
    ent_v3_b += b"\x00" * ((8 - (len(ent_v3_b) % 8)) % 8)
    iv3a = b"DIRC" + struct.pack(">II", 3, 1) + ent_v3_a
    iv3b = b"DIRC" + struct.pack(">II", 3, 1) + ent_v3_b
    assert verify_bundle_sandbox._parse_git_index_canonical(iv3a + hashlib.sha256(iv3a).digest()) != verify_bundle_sandbox._parse_git_index_canonical(iv3b + hashlib.sha256(iv3b).digest())
    (sb / ".git" / "index").unlink()

    # Empty .git dir creation and mode change must alter git_meta_sha256 (2B-B1 & 2B-D3)
    m_before = verify_bundle_sandbox._hash_git_control_meta(sb / ".git")
    empty_sub = sb / ".git" / "sequencer_empty"
    empty_sub.mkdir()
    os.chmod(empty_sub, 0o755)
    m_after = verify_bundle_sandbox._hash_git_control_meta(sb / ".git")
    assert m_after != m_before
    os.chmod(empty_sub, 0o700)
    assert verify_bundle_sandbox._hash_git_control_meta(sb / ".git") != m_after
    empty_sub.rmdir()

    # Round-8 Packet 1_garden B1..B3 & 1_bundle BD-1..BD-4 / NB-3 regressions
    from kintsugi.software_garden import _extract_ast_init_version

    assert _extract_ast_init_version((REPO_ROOT / "src" / "kintsugi" / "__init__.py").read_text(encoding="utf-8")) == "4.2.0"
    for bad_ver in (
        '__version__, _ = "9.9.9", 0\n',
        '__version__ = x = "9.9.9"\n',
        'if True:\n    __version__ = "9.9.9"\n',
        '(__version__ := "9.9.9")\n',
        'globals()["__version__"] = "9.9.9"\n',
        'from other import __version__\n',
        'import sys\n__version__ = "4.2.0"\nsys.modules[__name__].__version__ = "9.9.9"\n',
        'import sys\n__version__ = "4.2.0"\nsys.modules[__name__].__dict__.update(__version__="9.9.9")\n',
    ):
        assert _extract_ast_init_version(bad_ver) is None, bad_ver

    d1_d3 = (
        'import sys\ndef later():\n    sys.modules["_frozen_importlib"]._find_and_load("kintsugi.cinema", print)\n',
        'import sys\nsys.modules.get("_frozen_importlib")\n',
        'import inspect\ninspect.importlib._bootstrap\n',
        'import os\nos.sys.modules["kintsugi.cinema"]\n',
        'import tempfile\ntempfile._os\n',
        'from sys import *\n',
        'import inspect\ndef f(x: "__import__(\'kintsugi.cinema\')"):\n    pass\ninspect.get_annotations(f, eval_str=True)\n',
        'import typing\ntyping.ForwardRef("__import__(\'kintsugi.cinema\')")._evaluate(None, None, frozenset())\n',
    )
    for idx_d, ds in enumerate(d1_d3):
        df = g_rt / f"r8_d_{idx_d}.py"
        df.write_text(ds, encoding="utf-8")
        assert verify_layer_import_boundaries(g_pkg)["ok"] is False, ds
        df.unlink()

    # BD-1: whitespace seed_hex & missing/mismatched public_key_hex in signer JSON
    signer_json = vb_trust / "verifier_ed25519.json"
    orig_signer_raw = signer_json.read_text(encoding="utf-8")
    try:
        s_doc = json.loads(orig_signer_raw)
        signer_json.write_text(json.dumps({**s_doc, "seed_hex": " " + s_doc["seed_hex"][1:]}), encoding="utf-8")
        with pytest.raises(ValueError, match="INVALID_SIGNER_KEY_JSON"):
            run_and_sign_verification_bundle(vb_ws, vb_trust, [sys.executable, "-c", "print(1)"])
        signer_json.write_text(json.dumps({"seed_hex": s_doc["seed_hex"]}), encoding="utf-8")
        with pytest.raises(PermissionError, match="VERIFIER_PUBKEY_MISMATCH"):
            run_and_sign_verification_bundle(vb_ws, vb_trust, [sys.executable, "-c", "print(1)"])
    finally:
        signer_json.write_text(orig_signer_raw, encoding="utf-8")

    # BD-2: .git/rebase-merge/git-rebase-todo mutation caught in run_and_sign_verification_bundle
    (vb_ws / ".git" / "rebase-merge").mkdir(parents=True, exist_ok=True)
    b_rebase = run_and_sign_verification_bundle(
        vb_ws, vb_trust, [sys.executable, "-c", "from pathlib import Path; Path('.git/rebase-merge/git-rebase-todo').write_text('exec id\\n')"]
    )
    assert b_rebase["ok"] is False and b_rebase["verdict"] == "WORKSPACE_MUTATED_DURING_VERIFICATION"
    shutil.rmtree(vb_ws / ".git" / "rebase-merge")

    # BD-3: policy_generation_path inside excluded_dir refused; mutation during verify sets WORKSPACE_MUTATED_DURING_VERIFICATION
    (vb_ws / ".venv").mkdir(exist_ok=True)
    with pytest.raises(PermissionError, match="UNTRUSTED_POLICY_GEN_PATH"):
        run_and_sign_verification_bundle(vb_ws, vb_trust, [sys.executable, "-c", "print(1)"], policy_generation_path=vb_ws / ".venv" / "pol.json")
    (vb_ws / ".venv").rmdir()
    (vb_ws / ".kintsugi").mkdir(exist_ok=True)
    (vb_ws / ".kintsugi" / "policy_generation.json").write_text('{"gen":1}\n', encoding="utf-8")
    b_pol_mut = run_and_sign_verification_bundle(
        vb_ws, vb_trust, [sys.executable, "-c", "from pathlib import Path; Path('.kintsugi/policy_generation.json').write_text('{\"gen\":2}\\n')"]
    )
    assert b_pol_mut["ok"] is False and b_pol_mut["verdict"] == "WORKSPACE_MUTATED_DURING_VERIFICATION"
    (vb_ws / ".kintsugi" / "policy_generation.json").unlink()

    # BD-4: CMakeLists.txt & requirements.txt refused as artifacts
    for bad_art in (".git/config", ".envrc", "stubs/mod.pyi", "makefile", "CMakeLists.txt", "requirements.txt"):
        with pytest.raises(ValueError, match="FORBIDDEN_SOURCE_ARTIFACT"):
            run_and_sign_verification_bundle(vb_ws, vb_trust, [sys.executable, "-c", "print(1)"], artifacts=[bad_art])
    with pytest.raises(ValueError, match="UNTRUSTED_EXCLUDED_DIRS"):
        run_and_sign_verification_bundle(vb_ws, vb_trust, [sys.executable, "-c", "print(1)"], exclude_dirs=(".kintsugi",))
    b_pg_none = run_and_sign_verification_bundle(vb_ws, vb_trust, [sys.executable, "-c", "print(1)"], out_path=tmp_path / "b_pg_none.json")
    (vb_ws / ".kintsugi").mkdir(exist_ok=True)
    (vb_ws / ".kintsugi" / "policy_generation.json").write_text('{"gen":99}\n', encoding="utf-8")
    assert verify_and_replay_bundle(tmp_path / "b_pg_none.json", workspace_root=vb_ws, trust_dir=vb_trust, re_execute=False)["status"] == "POLICY_GENERATION_MISMATCH"
    (vb_ws / ".kintsugi" / "policy_generation.json").unlink()
    (vb_ws / ".kintsugi").rmdir()

    real_out_gd = tmp_path / "outside_real_gd"
    real_out_gd.mkdir()
    (ext_git_ws / ".git").write_text(f"gitdir: {real_out_gd}\n", encoding="utf-8")
    with pytest.raises(RuntimeError, match="external gitdir outside workspace not attested"):
        run_and_sign_verification_bundle(ext_git_ws, vb_trust, [sys.executable, "-c", "print(1)"])

    # N6/NB-3: TypeError in verify signature payload, real inode swap WORKSPACE_IDENTITY_CHANGED, and killpg grandchild termination
    bad_sig_type = tmp_path / "b_sig_int.json"
    b_sig_int = json.loads((tmp_path / "b_nopub.json").read_text(encoding="utf-8"))
    b_sig_int["signature_hex"] = 12345
    bad_sig_type.write_text(json.dumps(b_sig_int), encoding="utf-8")
    rep_type = verify_and_replay_bundle(bad_sig_type, workspace_root=vb_ws, trust_dir=vb_trust, re_execute=False)
    assert rep_type["ok"] is False and "INVALID_SIGNER_OR_SIG" in rep_type["status"]

    swap_ws = tmp_path / "ws_swap_sign"
    swap_ws.mkdir()
    swap_dst = tmp_path / "ws_swap_moved"
    with pytest.raises(RuntimeError, match="WORKSPACE_IDENTITY_CHANGED"):
        run_and_sign_verification_bundle(
            swap_ws, vb_trust, [sys.executable, "-c", f"import os; os.rename({str(swap_ws)!r}, {str(swap_dst)!r}); os.mkdir({str(swap_ws)!r})"]
        )
    swap_cmd_ws = tmp_path / "ws_swap_replay"
    swap_cmd_ws.mkdir()
    swap_cmd_dst = tmp_path / "ws_swap_replay_moved"
    swap_flag = tmp_path / "swap_trigger.flag"
    (swap_cmd_ws / "do_swap.py").write_text(
        f"import os\nif os.path.exists({str(swap_flag)!r}):\n    os.rename({str(swap_cmd_ws)!r}, {str(swap_cmd_dst)!r}); os.mkdir({str(swap_cmd_ws)!r})\n",
        encoding="utf-8",
    )
    b_swap_signed = run_and_sign_verification_bundle(swap_cmd_ws, vb_trust, [sys.executable, "do_swap.py"], out_path=tmp_path / "b_swap_signed.json")
    assert b_swap_signed["ok"] is True
    swap_flag.write_text("1", encoding="utf-8")
    rep_id = verify_and_replay_bundle(tmp_path / "b_swap_signed.json", workspace_root=swap_cmd_ws, trust_dir=vb_trust, re_execute=True)
    assert rep_id["ok"] is False and rep_id["status"] == "WORKSPACE_IDENTITY_CHANGED"

    if os.name == "posix":
        pid_f = tmp_path / "gc.pid"
        b_gc = run_and_sign_verification_bundle(
            vb_ws,
            vb_trust,
            [sys.executable, "-c", f"import subprocess,sys,time;p=subprocess.Popen([sys.executable,'-c','import time;time.sleep(30)']);open({str(pid_f)!r},'w').write(str(p.pid))"],
            out_path=tmp_path / "b_gc.json",
        )
        assert b_gc["ok"] is True
        gc_pid = int(pid_f.read_text(encoding="utf-8"))
        import time as _t
        for _ in range(20):
            try:
                os.kill(gc_pid, 0)
                _t.sleep(0.05)
            except OSError:
                break
        with pytest.raises(OSError):
            os.kill(gc_pid, 0)
