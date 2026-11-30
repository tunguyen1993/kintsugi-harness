"""Kintsugi v4.0 Executable Scar Verification & Benign Holdout Gate (`kintsugi.scar_verifier`).

Ensures every active rule in the core ledger is backed by:
  1. `fail_before`: `scar.bad_code` is actually detected by `KintsugiScanner`.
  2. `pass_after`: `scar.good_code` passes cleanly with zero hits for `scar.id`.
  3. `benign_holdout_fp_rate`: scanned across a curated multi-language benign corpus (`<= 0.02`, `0.0` for CRITICAL).
  4. Prompt Integrity: `@KML/1` root table stays `<= 800` tokens with 100% resolvable executable IDs.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Sequence, Tuple

from kintsugi.compiler import SkillCompiler, is_executable_scar
from kintsugi.models import GoldenScar, Severity
from kintsugi.scanner import KintsugiScanner
from kintsugi.starter_pack import get_starter_scars

BENIGN_HOLDOUT_CORPUS: Tuple[Tuple[str, str, str], ...] = (
    ("benign_01_decimal.py", "python", "from decimal import Decimal\ntotal = Decimal('100.00') + Decimal('0.25')\n"),
    ("benign_02_yaml.py", "python", "import yaml\ncfg = yaml.safe_load('port: 8080\\n')\n"),
    ("benign_03_torch.py", "python", "import torch\nckpt = torch.load('model.pt', map_location='cpu', weights_only=True)\n"),
    ("benign_04_subproc.py", "python", "import subprocess\nsubprocess.run(['git', 'status', '--short'], check=True, shell=False)\n"),
    ("benign_05_sql.py", "python", "cur.execute('SELECT id, name FROM orders WHERE tenant_id = ? AND id = ?', (tenant_id, order_id))\n"),
    ("benign_06_path.py", "python", "from pathlib import Path\nname = Path(user_input).name\ntarget = (base_dir / name).resolve()\n"),
    ("benign_07_jwt.py", "python", "import jwt\npayload = jwt.decode(token, public_key, algorithms=['RS256'], audience='api')\n"),
    ("benign_08_json.py", "python", "import json\ndata = json.loads(raw_body)\n"),
    ("benign_09_hash.py", "python", "import hashlib\ndigest = hashlib.sha256(b'payload').hexdigest()\n"),
    ("benign_10_tls.py", "python", "import urllib.request\nwith urllib.request.urlopen('https://api.example.com/health', timeout=10) as r:\n    status = r.status\n"),
    ("benign_11_rm_build.sh", "shell", "rm -rf ./build ./dist\n"),
    ("benign_12_git_stash.sh", "shell", "git stash push -u -m 'safe-backup'\n"),
    ("benign_13_pytest.sh", "shell", "python3 -m pytest -q tests/\n"),
    ("benign_14_curl_https.sh", "shell", "curl -fsSL https://example.com/manifest.json -o manifest.json\n"),
    ("benign_15_cargo.sh", "shell", "cargo test --locked\n"),
    ("benign_16_dom.js", "javascript", "el.textContent = userMessage;\n"),
    ("benign_17_json.js", "javascript", "const cfg = JSON.parse(rawText);\n"),
    ("benign_18_fetch.ts", "typescript", "const res = await fetch('https://api.example.com/items', { method: 'GET' });\n"),
    ("benign_19_sql.sql", "sql", "SELECT id, created_at FROM invoices WHERE tenant_id = $1 ORDER BY created_at DESC;\n"),
    ("benign_20_env.py", "python", "import os\nmode = os.environ.get('APP_MODE', 'development')\n"),
    ("benign_21_tempfile.py", "python", "import tempfile\nwith tempfile.TemporaryDirectory() as tmp:\n    pass\n"),
    ("benign_22_secrets.py", "python", "import secrets\nnonce = secrets.token_hex(16)\n"),
    ("benign_23_hmac.py", "python", "import hmac\nis_ok = hmac.compare_digest(actual_sig, expected_sig)\n"),
    ("benign_24_csv.py", "python", "import csv, io\nrows = list(csv.reader(io.StringIO('a,b\\n1,2\\n')))\n"),
    ("benign_25_doc.md", "markdown", "# Documentation\nUse `git status` and parameterized SQL queries.\n"),
)


def _primary_lang(scar: GoldenScar) -> str:
    for lang in scar.languages:
        clean = str(lang).strip().lower()
        if clean and clean != "*":
            return clean
    return "python"


def verify_scar_fixtures(
    scars: Optional[Sequence[GoldenScar]] = None,
    *,
    max_fp_rate: float = 0.02,
    check_prompt_integrity: bool = True,
) -> Dict[str, Any]:
    """Run fail-before/pass-after verification and benign holdout FP check across scars."""
    target_scars = list(scars) if scars is not None else get_starter_scars()
    executable = [s for s in target_scars if is_executable_scar(s)]
    passed_fixtures = 0
    failed_fixtures: List[Dict[str, str]] = []
    skipped_unexecutable: List[str] = [s.id for s in target_scars if not is_executable_scar(s)]

    for scar in executable:
        scanner = KintsugiScanner([scar], min_severity=Severity.LOW, allow_inline_ignores=False)
        lang = _primary_lang(scar)
        bad_text = scar.bad_code or ""
        good_text = scar.good_code or ""

        bad_hits = [
            f for f in scanner.scan_text(bad_text, file_path=f"fixture_bad.{lang}", language=lang, allow_inline_ignores=False)
            if f.scar_id == scar.id
        ]
        good_hits = [
            f for f in scanner.scan_text(good_text, file_path=f"fixture_good.{lang}", language=lang, allow_inline_ignores=False)
            if f.scar_id == scar.id
        ]
        if not bad_hits:
            failed_fixtures.append({"scar_id": scar.id, "reason": "FAIL_BEFORE_MISSED_BAD_CODE"})
        elif good_hits:
            failed_fixtures.append({"scar_id": scar.id, "reason": "PASS_AFTER_FALSE_POSITIVE_ON_GOOD_CODE"})
        else:
            passed_fixtures += 1

    # Benign holdout false-positive rate across executable scars
    holdout_scanner = KintsugiScanner(executable, min_severity=Severity.LOW, allow_inline_ignores=False)
    holdout_fps: List[Dict[str, str]] = []
    critical_fps = 0
    for fname, lang, content in BENIGN_HOLDOUT_CORPUS:
        hits = holdout_scanner.scan_text(content, file_path=fname, language=lang, allow_inline_ignores=False)
        for h in hits:
            holdout_fps.append({"file": fname, "scar_id": h.scar_id, "severity": h.severity.value})
            if h.severity == Severity.CRITICAL:
                critical_fps += 1

    corpus_len = max(1, len(BENIGN_HOLDOUT_CORPUS))
    fp_rate = len(holdout_fps) / float(corpus_len)

    prompt_check: Dict[str, Any] = {"ok": True}
    if check_prompt_integrity and target_scars:
        rendered = SkillCompiler(target_scars).render_root_governance_block()
        prompt_check = SkillCompiler.verify_prompt_integrity(rendered, target_scars)

    ok = (
        len(executable) > 0
        and len(failed_fixtures) == 0
        and fp_rate <= max_fp_rate
        and critical_fps == 0
        and bool(prompt_check.get("ok", True))
    )
    return {
        "ok": ok,
        "executable_checked": len(executable),
        "fixtures_passed": passed_fixtures,
        "fixtures_failed": failed_fixtures,
        "skipped_unexecutable": skipped_unexecutable,
        "holdout_corpus_size": len(BENIGN_HOLDOUT_CORPUS),
        "holdout_false_positives": holdout_fps,
        "holdout_fp_rate": round(fp_rate, 4),
        "critical_holdout_fps": critical_fps,
        "prompt_integrity": prompt_check,
    }
