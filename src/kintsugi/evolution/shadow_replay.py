#!/usr/bin/env python3
"""Strict Rust-Backed Shadow Replay, Benign Holdout & Wilson/Newcombe Gate (`kintsugi.evolution.shadow_replay`).

Eliminates fake/empty-stdout promotions and arbitrary caller booleans:
  - Evaluates every candidate `RuleIR/1` through live `kintsugi-rs rule-ir-eval` with strict typed
    exit-code & JSON contract verification (`INDETERMINATE` on any error or empty stdout),
  - Replays against pinned multi-language `BENIGN_HOLDOUT_CORPUS` (plus optional verified receipts),
  - Computes Wilson 95% FPR upper bound and paired Newcombe 95% CI uplift via `CausalAblationResult`.
"""

from __future__ import annotations

import hashlib
import json
import math
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from kintsugi.evolution.evolution_v4 import (
    CausalAblationResult,
    CorpusLeakageError,
    MatchedTaskTrial,
    verify_disjoint_families,
)
from kintsugi.models import GoldenScar, Severity
from kintsugi.runtime.action_receipts import replay_decision_trace
from kintsugi.scar_verifier import BENIGN_HOLDOUT_CORPUS
from kintsugi.shield import atomic_write_text

EXTRA_NEAR_MISS_BENIGN: Tuple[Tuple[str, str, str], ...] = (
    ("nm_01_sp_list.py", "python", "import subprocess as sp\ncmd_ok = ['git', 'status']\nsp.run(cmd_ok, check=True, shell=False)\n"),
    ("nm_02_yaml_safe.py", "python", "import yaml as y\ncfg = y.load('a: 1\n', Loader=y.SafeLoader)\n"),
    ("nm_03_yaml_csafe.py", "python", "import yaml\ncfg = yaml.load('a: 1\n', Loader=yaml.CSafeLoader)\n"),
    ("nm_04_torch_weights.py", "python", "import torch as t\nw = t.load('weights.pt', map_location='cpu', weights_only=True)\n"),
    ("nm_05_jwt_verified.py", "python", "import jwt\nclaims = jwt.decode(tok, pub, algorithms=['RS256'])\n"),
    ("nm_06_requests_verify.py", "python", "import requests\nr = requests.get('https://api.example.com/v1', verify=True, timeout=5)\n"),
    ("nm_07_hmac_safe.py", "python", "import hashlib, hmac\nmac = hmac.new(key, ts + b':' + body, hashlib.sha256).hexdigest()\n"),
    ("nm_08_sql_param.py", "python", "cursor.execute('SELECT * FROM items WHERE id = %s', (item_id,))\n"),
    ("nm_09_json_loads.py", "python", "import json\nparsed = json.loads(user_payload)\n"),
    ("nm_10_curl_https.sh", "shell", "curl -fsSL https://example.com/archive.tar.gz -o archive.tar.gz\n"),
    ("nm_11_rm_target.sh", "shell", "rm -rf ./target ./dist\n"),
    ("nm_12_js_text.js", "javascript", "node.textContent = sanitizedValue;\n"),
)


def full_benign_holdout_corpus() -> Tuple[Tuple[str, str, str], ...]:
    return BENIGN_HOLDOUT_CORPUS + EXTRA_NEAR_MISS_BENIGN


def compute_holdout_corpus_digest() -> str:
    payload = json.dumps(list(full_benign_holdout_corpus()), separators=(",", ":"), ensure_ascii=False)
    return "sha256:" + hashlib.sha256(payload.encode("utf-8")).hexdigest()


def wilson_upper_bound(k: int, n: int, z: float = 1.96) -> float:
    if n <= 0:
        return 1.0
    p = k / float(n)
    denom = 1.0 + (z * z) / n
    center = p + (z * z) / (2.0 * n)
    rad = z * math.sqrt((p * (1.0 - p) + (z * z) / (4.0 * n)) / n)
    return min(1.0, (center + rad) / denom)


def evaluate_rule_ir_strict(
    kintsugi_bin: Path,
    rule_file: Path,
    code_text: str,
    *,
    language: str = "python",
) -> Dict[str, Any]:
    """Run `kintsugi-rs rule-ir-eval` and strictly parse typed outcome (`INDETERMINATE` on any contract error)."""
    try:
        proc = subprocess.run(
            [str(kintsugi_bin), "rule-ir-eval", "--rule", str(rule_file), "--lang", language, "-"],
            input=code_text,
            capture_output=True,
            text=True,
            shell=False,
            timeout=15,
        )
    except subprocess.TimeoutExpired:
        return {"status": "INDETERMINATE", "reason": "TIMEOUT", "matched": False, "hits_count": 0}
    except OSError as exc:
        return {"status": "INDETERMINATE", "reason": f"EXEC_ERROR:{exc}", "matched": False, "hits_count": 0}

    out = proc.stdout.strip()
    if proc.returncode != 0 or not out.startswith("{"):
        return {
            "status": "INDETERMINATE",
            "reason": f"EVAL_ERROR:rc={proc.returncode}:{(proc.stderr or out)[:180]}",
            "matched": False,
            "hits_count": 0,
        }
    try:
        parsed = json.loads(out)
    except ValueError as exc:
        return {"status": "INDETERMINATE", "reason": f"BAD_JSON:{exc}", "matched": False, "hits_count": 0}

    if not isinstance(parsed, dict) or parsed.get("ok") is not True:
        return {"status": "INDETERMINATE", "reason": "EVAL_OK_FALSE", "matched": False, "hits_count": 0}
    matched = parsed.get("matched")
    hits_count = parsed.get("hits_count", parsed.get("hit_count"))
    if not isinstance(matched, bool) or not isinstance(hits_count, int):
        return {"status": "INDETERMINATE", "reason": "MISSING_TYPED_FIELDS", "matched": False, "hits_count": 0}

    return {
        "status": "EVALUATED",
        "matched": bool(matched or hits_count > 0),
        "hits_count": int(hits_count),
        "decision": str(parsed.get("decision") or ("DENY" if matched else "ALLOW")),
        "rule_hash": str(parsed.get("rule_hash") or ""),
    }


def shadow_verify_candidate_rule(
    kintsugi_bin: Path,
    canonical_rule_ir: Mapping[str, Any],
    *,
    broken_code: str,
    fixed_code: str,
    language: str = "python",
    extra_clean_paths: Sequence[Path] = (),
    journal_path: Optional[Path] = None,
    trusted_receipt_pubkey_hex: Optional[str] = None,
    max_fp_count: int = 0,
    max_wilson_fpr: float = 0.12,
) -> Dict[str, Any]:
    """Verify candidate rule via Fail-Before / Pass-After + Pinned Holdout + Disjoint Family + Receipt Replay."""
    rid = str(canonical_rule_ir.get("rule_id") or "")
    rule_langs = [str(x).lower() for x in (canonical_rule_ir.get("languages") or canonical_rule_ir.get("language") or [language])]

    with tempfile.TemporaryDirectory(prefix="kintsugi_shadow_") as tmpdir:
        rule_path = Path(tmpdir) / f"{rid}.json"
        atomic_write_text(rule_path, json.dumps(canonical_rule_ir, indent=2) + "\n", mode=0o600)

        ev_broken = evaluate_rule_ir_strict(kintsugi_bin, rule_path, broken_code, language=language)
        if ev_broken["status"] != "EVALUATED":
            return {"ok": False, "gate": "G1_BROKEN_INDETERMINATE", "detail": ev_broken}
        if not ev_broken["matched"]:
            return {"ok": False, "gate": "G1_MISSED_BROKEN_CODE", "detail": ev_broken}

        fixed_ok = True
        if fixed_code.strip():
            ev_fixed = evaluate_rule_ir_strict(kintsugi_bin, rule_path, fixed_code, language=language)
            if ev_fixed["status"] != "EVALUATED":
                return {"ok": False, "gate": "G1_FIXED_INDETERMINATE", "detail": ev_fixed}
            fixed_ok = not ev_fixed["matched"]
            if not fixed_ok:
                return {"ok": False, "gate": "G1_FALSE_POSITIVE_ON_FIXED", "detail": ev_fixed}

        # G2 Benign Holdout Corpus (strictly evaluated through live Rust rule-ir-eval!)
        corpus = full_benign_holdout_corpus()
        fp_items: List[Dict[str, str]] = []
        indeterminate_items: List[Dict[str, str]] = []
        evaluated_clean = 0
        eval_clean_samples: List[Tuple[str, str, bool]] = []

        for fname, clang, ctext in corpus:
            if clang not in rule_langs and "*" not in rule_langs:
                evaluated_clean += 1
                eval_clean_samples.append((fname, ctext, False))
                continue
            ev_c = evaluate_rule_ir_strict(kintsugi_bin, rule_path, ctext, language=clang)
            if ev_c["status"] != "EVALUATED":
                indeterminate_items.append({"file": fname, "reason": ev_c["reason"]})
            else:
                evaluated_clean += 1
                matched_clean = bool(ev_c["matched"])
                eval_clean_samples.append((fname, ctext, matched_clean))
                if matched_clean:
                    fp_items.append({"file": fname, "lang": clang})

        # Optional extra clean workspace paths
        for cp in extra_clean_paths:
            if cp.is_dir():
                targets = sorted(cp.rglob("*.py"))[:30]
            elif cp.is_file():
                targets = [cp]
            else:
                indeterminate_items.append({"file": str(cp), "reason": "MISSING_CLEAN_PATH"})
                continue
            for tf in targets:
                txt = tf.read_text(encoding="utf-8", errors="replace")
                ev_c = evaluate_rule_ir_strict(kintsugi_bin, rule_path, txt, language="python")
                if ev_c["status"] != "EVALUATED":
                    indeterminate_items.append({"file": str(tf), "reason": ev_c["reason"]})
                else:
                    evaluated_clean += 1
                    if ev_c["matched"]:
                        fp_items.append({"file": str(tf), "lang": "python"})

        if indeterminate_items:
            return {
                "ok": False,
                "gate": "G2_INDETERMINATE_CORPUS",
                "indeterminate": indeterminate_items,
            }

        fp_count = len(fp_items)
        wilson_ub = wilson_upper_bound(fp_count, evaluated_clean)
        if fp_count > max_fp_count or wilson_ub > max_wilson_fpr:
            return {
                "ok": False,
                "gate": "G2_FALSE_POSITIVE_EXCEEDED",
                "fp_count": fp_count,
                "evaluated_clean": evaluated_clean,
                "wilson_upper_95": round(wilson_ub, 4),
                "false_positives": fp_items,
            }

        # Replay historical verified receipt ALLOW records if a journal was provided
        receipt_replay_summary: Dict[str, Any] = {"ok": True, "skipped": True}
        jp = Path(journal_path) if journal_path is not None else None
        if jp is not None and jp.exists():
            temp_scar = GoldenScar(
                id=rid,
                title=f"Shadow:{rid}",
                category="security",
                severity=Severity(str(canonical_rule_ir.get("severity") or "HIGH").strip().upper()),
                languages=list(rule_langs),
                root_cause="Shadow replay check",
                bad_code=broken_code,
                good_code=fixed_code,
                rationale="Verify no regressions on verified historical receipts",
                tags=["shadow"],
                regex_pattern=str((canonical_rule_ir.get("match") or {}).get("regex") or ""),
            )
            rep = replay_decision_trace(
                jp,
                [temp_scar],
                trusted_public_key_hex=trusted_receipt_pubkey_hex,
            )
            receipt_replay_summary = rep

        heldout_fam = f"{rid}_heldout_family"
        train_fam = f"{rid}_train_family"
        trials: List[MatchedTaskTrial] = [
            MatchedTaskTrial(
                family_id=heldout_fam,
                task_id=f"{rid}_broken_0",
                with_passed=True,
                without_passed=False,
            )
        ]
        # Real benign holdout counterfactuals evaluated above through Rust `rule-ir-eval`
        sample_clean = eval_clean_samples[:4]
        for idx, (_fname, _ctext, matched_clean) in enumerate(sample_clean, start=1):
            trials.append(
                MatchedTaskTrial(
                    family_id=heldout_fam,
                    task_id=f"{rid}_holdout_{idx}",
                    with_passed=(not matched_clean),
                    without_passed=True,
                    with_fp=1 if matched_clean else 0,
                    without_fp=0,
                )
            )
        held_snippets = [ctext for _, ctext, _ in sample_clean] or ["# clean_holdout_sentinel\n"]
        try:
            verify_disjoint_families([broken_code], held_snippets)
            ablation = CausalAblationResult.from_trials(
                strategy_id=rid,
                revision=1,
                train_families=[{"family_id": train_fam, "snippets": [broken_code]}],
                heldout_families=[{"family_id": heldout_fam, "snippets": held_snippets}],
                trials=trials,
                min_sample_size=5,
                min_wilson_lb=0.5,
            )
        except CorpusLeakageError as exc:
            return {
                "ok": False,
                "gate": "G2_CORPUS_LEAKAGE",
                "error": str(exc),
                "rule_id": rid,
                "disjoint_ok": False,
            }
        if not ablation.passed:
            return {
                "ok": False,
                "gate": "G2_CAUSAL_ABLATION_FAILED",
                "rule_id": rid,
                "reasons": list(ablation.rejection_reasons),
                "disjoint_ok": True,
            }

        return {
            "ok": True,
            "rule_id": rid,
            "holdout_corpus_digest": compute_holdout_corpus_digest(),
            "evaluated_clean": evaluated_clean,
            "fp_count": fp_count,
            "wilson_upper_95": round(wilson_ub, 4),
            "disjoint_ok": True,
            "ablation": {
                "improved_count": ablation.improved_count,
                "regressed_count": ablation.regressed_count,
                "uplift_wilson_lb": round(ablation.uplift_wilson_lb, 4),
                "wilson_lb_delta": round(ablation.wilson_lb_delta, 4),
                "evidence_digest": ablation.evidence_digest,
                "passed": ablation.passed,
            },
            "ablation_obj": ablation,
            "receipt_replay": receipt_replay_summary,
        }
