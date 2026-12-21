"""Fail-closed content-addressed `CrossFamilyReceipt/2` & monotonic audit cache (`kintsugi.flow.audit_cache`)."""

from __future__ import annotations

import hashlib
import hmac
import json
from pathlib import Path
import re
from typing import Any, Dict, Mapping, Optional, Sequence, Tuple

from kintsugi.crypto_ed25519 import Ed25519Keypair, verify_ed25519
from kintsugi.flow.guards import utc_now_iso
from kintsugi.flow.types import atomic_write_json as _atomic_write_json
from kintsugi.flow.types import flow_file_lock as _locked
from kintsugi.flow.types import read_json_regular as _read_json_regular

FLOW_RECEIPT_V2_SCHEMA = "KintsugiCrossFamilyReceipt/2"
FLOW_RECEIPT_V2_DOMAIN = "kintsugi-flow-cross-family-receipt-v2"
AUDIT_HEAD_SCHEMA = "KintsugiAuditHead/1"
AUDIT_RECORD_SCHEMA = "KintsugiAuditRecord/1"

_GEN_FILE_RE = re.compile(r"^g(\d{4,})\.json$")
_RECEIPT_FILE_RE = re.compile(r"^g(\d{4,})\.receipt\.json$")


def _canonical_bytes(obj: Mapping[str, Any]) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def _max_existing_gen(run_dir: Path) -> int:
    aud_dir = run_dir / "audits"
    if not aud_dir.is_dir():
        return 0
    best = 0
    for p in aud_dir.iterdir():
        m = _GEN_FILE_RE.match(p.name) or _RECEIPT_FILE_RE.match(p.name)
        if m:
            best = max(best, int(m.group(1)))
    return best


def build_audit_key(
    *,
    task_id: str,
    tree_hash: str,
    base_hash: str = "",
    spec_hash: str = "",
    criteria_hash: str = "",
    evidence_hash: str = "",
    measurement_sha256: str = "",
    policy_hash: str = "",
    prompt_hash: str = "",
    risk_tier: str = "T2",
    route: str = "cross_family",
    model_families: Sequence[str] = (),
) -> str:
    """Compute canonical content-addressed audit key bound to code, criteria, policy, and environment."""
    body = {
        "task_id": str(task_id or ""),
        "tree_hash": str(tree_hash or ""),
        "base_hash": str(base_hash or ""),
        "spec_hash": str(spec_hash or ""),
        "criteria_hash": str(criteria_hash or ""),
        "evidence_hash": str(evidence_hash or ""),
        "measurement_sha256": str(measurement_sha256 or ""),
        "policy_hash": str(policy_hash or ""),
        "prompt_hash": str(prompt_hash or ""),
        "risk_tier": str(risk_tier or "T2"),
        "route": str(route or "cross_family"),
        "model_families": sorted(set(str(m).strip().lower() for m in model_families if str(m).strip())),
    }
    return hashlib.sha256(_canonical_bytes(body)).hexdigest()


def _receipt_v2_payload(doc: Mapping[str, Any]) -> bytes:
    core = {
        "schema": FLOW_RECEIPT_V2_SCHEMA,
        "task_id": str(doc.get("task_id") or ""),
        "tree_hash": str(doc.get("tree_hash") or ""),
        "audit_key": str(doc.get("audit_key") or ""),
        "criteria_sha256": str(doc.get("criteria_sha256") or ""),
        "measurement_sha256": str(doc.get("measurement_sha256") or ""),
        "evidence_sha256": str(doc.get("evidence_sha256") or ""),
        "policy_sha256": str(doc.get("policy_sha256") or ""),
        "implementer_family": str(doc.get("implementer_family") or "").strip(),
        "auditor_family": str(doc.get("auditor_family") or "").strip(),
        "verdict": str(doc.get("verdict") or ""),
        "audit_gen": int(doc.get("audit_gen") or 0),
    }
    return _canonical_bytes(core)


def sign_cross_family_receipt_v2(
    *,
    task_id: str,
    tree_hash: str,
    audit_key: str,
    criteria_sha256: str = "",
    measurement_sha256: str = "",
    evidence_sha256: str = "",
    policy_sha256: str = "",
    implementer_family: str,
    auditor_family: str,
    audit_gen: int = 1,
    verdict: str = "PASS",
    ed25519_keypair: Optional[Ed25519Keypair] = None,
    hmac_key: Optional[bytes] = None,
) -> Dict[str, Any]:
    """Sign a v2 cross-family receipt binding criteria, measurement provenance, policy, and generation."""
    impl_c = str(implementer_family or "").strip()
    aud_c = str(auditor_family or "").strip()
    if not impl_c or not aud_c or impl_c.lower() == aud_c.lower():
        raise ValueError("SAME_OR_EMPTY_MODEL_FAMILY")
    if verdict != "PASS":
        raise ValueError("ONLY_PASS_RECEIPTS_CAN_BE_SIGNED")
    if not audit_key or int(audit_gen) < 1:
        raise ValueError("VALID_AUDIT_KEY_AND_GEN_REQUIRED")
    doc: Dict[str, Any] = {
        "schema": FLOW_RECEIPT_V2_SCHEMA,
        "task_id": str(task_id),
        "tree_hash": str(tree_hash),
        "audit_key": str(audit_key),
        "criteria_sha256": str(criteria_sha256),
        "measurement_sha256": str(measurement_sha256),
        "evidence_sha256": str(evidence_sha256),
        "policy_sha256": str(policy_sha256),
        "implementer_family": impl_c,
        "auditor_family": aud_c,
        "audit_gen": int(audit_gen),
        "verdict": verdict,
        "signed_at_utc": utc_now_iso(),
    }
    payload = _receipt_v2_payload(doc)
    if ed25519_keypair is not None:
        doc["signature_alg"] = "Ed25519"
        doc["signer_pubkey_hex"] = ed25519_keypair.public_key_hex
        doc["signature_hex"] = ed25519_keypair.sign_hex(payload, domain=FLOW_RECEIPT_V2_DOMAIN)
        return doc
    if hmac_key:
        doc["signature_alg"] = "HMAC-SHA256"
        doc["hmac_sha256"] = hmac.new(hmac_key, payload, hashlib.sha256).hexdigest()
        return doc
    raise ValueError("ED25519_KEYPAIR_OR_HMAC_KEY_REQUIRED")


def verify_cross_family_receipt_v2(
    receipt_doc: Any,
    *,
    expected_task_id: str,
    expected_tree_hash: str,
    expected_audit_key: str,
    expected_criteria_sha256: str = "",
    expected_measurement_sha256: str = "",
    require_bindings: bool = False,
    expected_audit_gen: Optional[int] = None,
    pubkey_hex: Optional[str] = None,
    hmac_key: Optional[bytes] = None,
) -> bool:
    """Strict signature-guarded v2 receipt verifier (legacy `/1` receipts always return False)."""
    if not isinstance(receipt_doc, Mapping):
        return False
    if receipt_doc.get("schema") != FLOW_RECEIPT_V2_SCHEMA:
        return False
    if (
        not expected_audit_key
        or receipt_doc.get("task_id") != expected_task_id
        or receipt_doc.get("tree_hash") != expected_tree_hash
        or receipt_doc.get("audit_key") != expected_audit_key
        or receipt_doc.get("verdict") != "PASS"
    ):
        return False
    rcpt_crit = str(receipt_doc.get("criteria_sha256") or "")
    rcpt_meas = str(receipt_doc.get("measurement_sha256") or "")
    if require_bindings and (not expected_criteria_sha256 or not expected_measurement_sha256 or not rcpt_crit or not rcpt_meas):
        return False
    if expected_criteria_sha256 and rcpt_crit != expected_criteria_sha256:
        return False
    if expected_measurement_sha256 and rcpt_meas != expected_measurement_sha256:
        return False
    try:
        rcpt_gen = int(receipt_doc.get("audit_gen") or 0)
    except (TypeError, ValueError):
        return False
    if rcpt_gen < 1 or (expected_audit_gen is not None and rcpt_gen != int(expected_audit_gen)):
        return False
    impl_c = str(receipt_doc.get("implementer_family") or "").strip().lower()
    aud_c = str(receipt_doc.get("auditor_family") or "").strip().lower()
    if not impl_c or not aud_c or impl_c == aud_c:
        return False
    try:
        payload = _receipt_v2_payload(receipt_doc)
    except (TypeError, ValueError):
        return False
    alg = str(receipt_doc.get("signature_alg") or "").strip()
    if alg == "Ed25519":
        try:
            if not pubkey_hex or not str(pubkey_hex).strip():
                return False
            pub_exp = str(pubkey_hex).strip().lower()
            signer_pub = str(receipt_doc.get("signer_pubkey_hex") or "").strip().lower()
            if not signer_pub or signer_pub != pub_exp:
                return False
            return verify_ed25519(
                bytes.fromhex(pub_exp),
                payload,
                bytes.fromhex(str(receipt_doc.get("signature_hex") or "").strip()),
                domain=FLOW_RECEIPT_V2_DOMAIN,
            )
        except ValueError:
            return False
    if alg == "HMAC-SHA256" and hmac_key:
        expected_mac = hmac.new(hmac_key, payload, hashlib.sha256).hexdigest()
        got_mac = str(receipt_doc.get("hmac_sha256") or "").strip().lower()
        return hmac.compare_digest(expected_mac, got_mac)
    return False


def _read_head_raw(run_dir: Path) -> Tuple[Optional[Dict[str, Any]], str]:
    hp = run_dir / "audit-head.json"
    if not hp.exists():
        if _max_existing_gen(run_dir) > 0:
            return None, "MISSING_AUDIT_HEAD_WITH_EXISTING_RECORDS"
        return None, "NO_AUDIT_HEAD"
    try:
        doc = _read_json_regular(hp)
    except (OSError, ValueError, PermissionError, json.JSONDecodeError):
        return None, "CORRUPT_AUDIT_HEAD"
    if doc.get("schema") != AUDIT_HEAD_SCHEMA:
        return None, "INVALID_AUDIT_HEAD_SCHEMA"
    return doc, ""


def begin_audit(
    run_dir: Path,
    *,
    audit_key: str,
    route: str = "cross_family",
    reviewer_family: str = "",
) -> Dict[str, Any]:
    """Advance monotonic generation under lock and persist `PENDING` BEFORE dispatching an audit."""
    if not audit_key:
        raise ValueError("AUDIT_KEY_REQUIRED")
    with _locked(run_dir / ".audit.lock"):
        head, err = _read_head_raw(run_dir)
        disk_max = _max_existing_gen(run_dir)
        head_gen = int(head.get("latest_gen") or 0) if (head is not None and not err) else 0
        next_gen = max(disk_max, head_gen) + 1
        rec_rel = f"audits/g{next_gen:04d}.json"
        rec = {
            "schema": AUDIT_RECORD_SCHEMA,
            "gen": next_gen,
            "audit_key": str(audit_key),
            "route": str(route),
            "reviewer_family": str(reviewer_family),
            "status": "PENDING",
            "receipt_file": "",
            "recorded_at_utc": utc_now_iso(),
        }
        _atomic_write_json(run_dir / rec_rel, rec)
        head_doc = {
            "schema": AUDIT_HEAD_SCHEMA,
            "latest_gen": next_gen,
            "latest_record": rec_rel,
            "latest_status": "PENDING",
            "latest_audit_key": str(audit_key),
            "updated_at_utc": utc_now_iso(),
        }
        _atomic_write_json(run_dir / "audit-head.json", head_doc)
        return head_doc


def record_audit(
    run_dir: Path,
    *,
    gen: int,
    audit_key: str,
    status: str,
    receipt_doc: Optional[Mapping[str, Any]] = None,
    reason: str = "",
) -> Dict[str, Any]:
    """Finalize the current `PENDING` generation atomically; finalized records are immutable."""
    norm_status = str(status or "").strip().upper()
    if norm_status not in ("PASS", "FAIL", "ERROR"):
        raise ValueError(f"INVALID_TERMINAL_AUDIT_STATUS:{norm_status}")
    gen_i = int(gen)
    with _locked(run_dir / ".audit.lock"):
        head, err = _read_head_raw(run_dir)
        if err or head is None or int(head.get("latest_gen") or 0) != gen_i:
            raise RuntimeError("STALE_OR_CORRUPT_AUDIT_GENERATION")
        if str(head.get("latest_status") or "").upper() != "PENDING":
            raise RuntimeError("AUDIT_GENERATION_ALREADY_FINALIZED")
        if str(head.get("latest_audit_key") or "") != str(audit_key):
            raise RuntimeError("AUDIT_KEY_MISMATCH_ON_FINALIZE")
        rec_rel = f"audits/g{gen_i:04d}.json"
        if str(head.get("latest_record") or "") != rec_rel:
            raise RuntimeError("NON_CANONICAL_AUDIT_RECORD_PATH")
        existing = _read_json_regular(run_dir / rec_rel)
        if existing.get("status") != "PENDING" or int(existing.get("gen") or 0) != gen_i:
            raise RuntimeError("AUDIT_RECORD_NOT_PENDING")
        receipt_rel = ""
        if norm_status == "PASS":
            if receipt_doc is None or int(receipt_doc.get("audit_gen") or 0) != gen_i:
                raise ValueError("PASS_REQUIRES_MATCHING_RECEIPT_GENERATION")
            receipt_rel = f"audits/g{gen_i:04d}.receipt.json"
            _atomic_write_json(run_dir / receipt_rel, dict(receipt_doc))
        rec = {
            "schema": AUDIT_RECORD_SCHEMA,
            "gen": gen_i,
            "audit_key": str(audit_key),
            "status": norm_status,
            "reason": str(reason or ""),
            "receipt_file": receipt_rel,
            "recorded_at_utc": utc_now_iso(),
        }
        _atomic_write_json(run_dir / rec_rel, rec)
        head_doc = {
            "schema": AUDIT_HEAD_SCHEMA,
            "latest_gen": gen_i,
            "latest_record": rec_rel,
            "latest_status": norm_status,
            "latest_audit_key": str(audit_key),
            "updated_at_utc": utc_now_iso(),
        }
        _atomic_write_json(run_dir / "audit-head.json", head_doc)
        return head_doc


def lookup_latest_reusable(
    run_dir: Path,
    *,
    expected_task_id: str,
    expected_tree_hash: str,
    expected_audit_key: str,
    expected_criteria_sha256: str = "",
    expected_measurement_sha256: str = "",
    require_bindings: bool = False,
    pubkey_hex: Optional[str] = None,
    hmac_key: Optional[bytes] = None,
) -> Dict[str, Any]:
    """Fail-closed lookup inspecting ONLY the latest monotonic generation (never searches backward)."""
    head, err = _read_head_raw(run_dir)
    if err or head is None:
        return {"reusable": False, "reason": err or "NO_AUDIT_HEAD", "latest_gen": 0}
    try:
        gen = int(head.get("latest_gen") or 0)
    except (TypeError, ValueError):
        return {"reusable": False, "reason": "INVALID_HEAD_GEN", "latest_gen": 0}
    if gen < 1 or gen < _max_existing_gen(run_dir):
        return {"reusable": False, "reason": "HEAD_BEHIND_DISK_GENERATION", "latest_gen": gen}
    latest_status = str(head.get("latest_status") or "").upper()
    if latest_status != "PASS":
        return {"reusable": False, "reason": f"LATEST_STATUS_{latest_status or 'UNKNOWN'}", "latest_gen": gen}
    if str(head.get("latest_audit_key") or "") != expected_audit_key:
        return {"reusable": False, "reason": "AUDIT_KEY_MISMATCH", "latest_gen": gen}
    expected_rec_rel = f"audits/g{gen:04d}.json"
    if str(head.get("latest_record") or "") != expected_rec_rel:
        return {"reusable": False, "reason": "NON_CANONICAL_RECORD_PATH", "latest_gen": gen}
    try:
        rec = _read_json_regular(run_dir / expected_rec_rel)
    except (OSError, ValueError, PermissionError, json.JSONDecodeError):
        return {"reusable": False, "reason": "CORRUPT_LATEST_RECORD", "latest_gen": gen}
    if (
        rec.get("schema") != AUDIT_RECORD_SCHEMA
        or int(rec.get("gen") or 0) != gen
        or rec.get("status") != "PASS"
        or rec.get("audit_key") != expected_audit_key
    ):
        return {"reusable": False, "reason": "LATEST_RECORD_NOT_MATCHING_PASS", "latest_gen": gen}
    expected_rcpt_rel = f"audits/g{gen:04d}.receipt.json"
    if str(rec.get("receipt_file") or "") != expected_rcpt_rel:
        return {"reusable": False, "reason": "NON_CANONICAL_RECEIPT_PATH", "latest_gen": gen}
    try:
        rcpt = _read_json_regular(run_dir / expected_rcpt_rel)
    except (OSError, ValueError, PermissionError, json.JSONDecodeError):
        return {"reusable": False, "reason": "CORRUPT_RECEIPT_FILE", "latest_gen": gen}
    if not verify_cross_family_receipt_v2(
        rcpt,
        expected_task_id=expected_task_id,
        expected_tree_hash=expected_tree_hash,
        expected_audit_key=expected_audit_key,
        expected_criteria_sha256=expected_criteria_sha256,
        expected_measurement_sha256=expected_measurement_sha256,
        require_bindings=require_bindings,
        expected_audit_gen=gen,
        pubkey_hex=pubkey_hex,
        hmac_key=hmac_key,
    ):
        return {"reusable": False, "reason": "INVALID_OR_LEGACY_RECEIPT", "latest_gen": gen}
    return {"reusable": True, "reason": "CACHE_HIT_V2", "latest_gen": gen, "receipt": rcpt, "receipt_file": expected_rcpt_rel}


def get_audit_cache_status(run_dir: Path) -> Dict[str, Any]:
    """Return read-only status of the monotonic audit cache head."""
    head, err = _read_head_raw(run_dir)
    if err or head is None:
        return {"ok": True, "has_head": False, "status": err or "NO_AUDIT_HEAD", "latest_gen": 0}
    return {
        "ok": True,
        "has_head": True,
        "latest_gen": int(head.get("latest_gen") or 0),
        "latest_status": str(head.get("latest_status") or ""),
        "latest_audit_key": str(head.get("latest_audit_key") or ""),
        "latest_record": str(head.get("latest_record") or ""),
        "updated_at_utc": str(head.get("updated_at_utc") or ""),
    }
