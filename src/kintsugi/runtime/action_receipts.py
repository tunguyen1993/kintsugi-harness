"""Signed Hash-Chained Execution Receipts, Offline Decision Replay & in-toto Attestation (`kintsugi.runtime.action_receipts`).

Hardened for v4.0:
  - Interprocess exclusive file lock (`fcntl`/`msvcrt`) across reading head, signing, appending & fsync.
  - Literal LF (`b"\\n"`) record framing (never `splitlines()`, immune to U+2028/U+2029 inside JSON strings).
  - Torn trailing line recovery under lock when `recover_torn_tail=True`, while rejecting earlier corruption.
  - Signer continuity enforcement against existing journals + optional external `0600` `key_file` persistence.
  - Single-snapshot verification across `verify_receipt_chain`, `replay_decision_trace`, and `export_intoto_statement_v1`.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, List, Mapping, Optional, Sequence, Tuple

from kintsugi.crypto_ed25519 import Ed25519Keypair, verify_ed25519
from kintsugi.models import GoldenScar, Severity
from kintsugi.shield import assert_not_symlink, atomic_write_text

try:
    import fcntl as _fcntl  # type: ignore
except ImportError:  # pragma: no cover
    _fcntl = None  # type: ignore

try:
    import msvcrt as _msvcrt  # type: ignore
except ImportError:  # pragma: no cover
    _msvcrt = None  # type: ignore

RECEIPT_SCHEMA = "KintsugiActionReceipt/4.0"
RECEIPT_SIGNATURE_DOMAIN = "action-receipt/4.0"
GENESIS_RECEIPT_HASH = hashlib.sha256(b"KINTSUGI-V4-GENESIS").hexdigest()
VALID_ENFORCEMENT_MODES = frozenset({"enforced", "advisory"})
VALID_DECISIONS = frozenset({"ALLOW", "DENY", "OVERRIDE_ALLOW", "RECONCILED_NOOP", "RECONCILED_AFTER_CRASH"})


def _canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _sha256_hex(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _utc_iso_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@contextmanager
def _exclusive_file_lock(lock_path: Path) -> Iterator[None]:
    """Acquire an interprocess exclusive lock on `lock_path` (O_NOFOLLOW)."""
    assert_not_symlink(lock_path)
    if lock_path.parent.exists():
        assert_not_symlink(lock_path.parent)
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(lock_path), flags, 0o600)
    try:
        with suppress(OSError):
            os.chmod(lock_path, 0o600)
        if _fcntl is not None:
            _fcntl.flock(fd, _fcntl.LOCK_EX)
        elif _msvcrt is not None:  # pragma: no cover
            _msvcrt.locking(fd, _msvcrt.LK_LOCK, 1)
        yield
    finally:
        try:
            if _fcntl is not None:
                _fcntl.flock(fd, _fcntl.LOCK_UN)
            elif _msvcrt is not None:  # pragma: no cover
                _msvcrt.locking(fd, _msvcrt.LK_UNLCK, 1)
        finally:
            os.close(fd)


def _split_literal_lf_records(raw_bytes: bytes) -> List[bytes]:
    """Split JSONL strictly by literal ASCII newline `0x0A`, preserving U+2028/U+2029 inside JSON."""
    if not raw_bytes:
        return []
    return [chunk for chunk in raw_bytes.split(b"\n") if chunk.strip()]


@dataclass(frozen=True)
class SignedActionReceipt:
    """Hash-chained Ed25519 receipt covering policy, sandbox backend, and resource_metrics."""

    schema: str
    operation_id: str
    seq: int
    timestamp_utc: str
    prev_receipt_hash: str
    principal: str
    action_type: str
    tool_name: str
    normalized_args_sha256: str
    policy_digest: str
    enforcement_mode: str
    sandbox_backend: str
    decision: str
    rule_ids: Tuple[str, ...]
    taint_labels: Tuple[str, ...]
    before_state_sha256: str
    after_state_sha256: str
    resource_metrics: Dict[str, Any]
    replay_input: Dict[str, Any]
    receipt_hash: str
    signer_public_key_hex: str
    signature_hex: str
    generation_digest: str = ""
    evaluator_digest: str = ""
    decision_kind: str = ""

    def body_dict(self) -> Dict[str, Any]:
        body: Dict[str, Any] = {
            "schema": self.schema,
            "operation_id": self.operation_id,
            "seq": int(self.seq),
            "timestamp_utc": self.timestamp_utc,
            "prev_receipt_hash": self.prev_receipt_hash,
            "principal": self.principal,
            "action_type": self.action_type,
            "tool_name": self.tool_name,
            "normalized_args_sha256": self.normalized_args_sha256,
            "policy_digest": self.policy_digest,
            "enforcement_mode": self.enforcement_mode,
            "sandbox_backend": self.sandbox_backend,
            "decision": self.decision,
            "rule_ids": list(self.rule_ids),
            "taint_labels": list(self.taint_labels),
            "before_state_sha256": self.before_state_sha256,
            "after_state_sha256": self.after_state_sha256,
            "resource_metrics": dict(self.resource_metrics),
            "replay_input": dict(self.replay_input),
        }
        if self.generation_digest:
            body["generation_digest"] = self.generation_digest
        if self.evaluator_digest:
            body["evaluator_digest"] = self.evaluator_digest
        if self.decision_kind:
            body["decision_kind"] = self.decision_kind
        return body

    def compute_hash(self) -> str:
        return _sha256_hex(_canonical_json_bytes(self.body_dict()))

    def to_dict(self) -> Dict[str, Any]:
        d = self.body_dict()
        d["receipt_hash"] = self.receipt_hash
        d["signer_public_key_hex"] = self.signer_public_key_hex
        d["signature_hex"] = self.signature_hex
        return d

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "SignedActionReceipt":
        return cls(
            schema=str(data["schema"]),
            operation_id=str(data["operation_id"]),
            seq=int(data["seq"]),
            timestamp_utc=str(data["timestamp_utc"]),
            prev_receipt_hash=str(data["prev_receipt_hash"]),
            principal=str(data["principal"]),
            action_type=str(data["action_type"]),
            tool_name=str(data["tool_name"]),
            normalized_args_sha256=str(data["normalized_args_sha256"]),
            policy_digest=str(data["policy_digest"]),
            enforcement_mode=str(data["enforcement_mode"]),
            sandbox_backend=str(data["sandbox_backend"]),
            decision=str(data["decision"]),
            rule_ids=tuple(str(x) for x in data.get("rule_ids", [])),
            taint_labels=tuple(str(x) for x in data.get("taint_labels", [])),
            before_state_sha256=str(data["before_state_sha256"]),
            after_state_sha256=str(data["after_state_sha256"]),
            resource_metrics=dict(data.get("resource_metrics") or {}),
            replay_input=dict(data.get("replay_input") or {}),
            receipt_hash=str(data["receipt_hash"]),
            signer_public_key_hex=str(data["signer_public_key_hex"]),
            signature_hex=str(data["signature_hex"]),
            generation_digest=str(data.get("generation_digest") or ""),
            evaluator_digest=str(data.get("evaluator_digest") or ""),
            decision_kind=str(data.get("decision_kind") or ""),
        )


def compute_policy_digest(scars: Sequence[GoldenScar]) -> str:
    payload = [
        {"id": s.id, "sev": s.severity.value, "fp": s.fingerprint}
        for s in sorted(scars, key=lambda x: x.id)
    ]
    return _sha256_hex(_canonical_json_bytes(payload))


def load_or_create_signer(key_file: Path | str) -> Ed25519Keypair:
    """Persistently load or create a `0600` Ed25519 signer seed JSON outside workspace/vault."""
    kf = Path(key_file)
    assert_not_symlink(kf)
    if kf.parent.exists():
        assert_not_symlink(kf.parent)
    if kf.exists():
        data = json.loads(kf.read_text(encoding="utf-8"))
        return Ed25519Keypair.from_seed(bytes.fromhex(str(data["seed_hex"])))
    kp = Ed25519Keypair.generate()
    atomic_write_text(
        kf,
        json.dumps({"schema": "KintsugiReceiptSigner/1", "seed_hex": kp.seed.hex(), "public_key_hex": kp.public_key_hex}, indent=2) + "\n",
        mode=0o600,
    )
    return kp


class ActionReceiptJournal:
    """Interprocess-locked crash-durable Ed25519 receipt log (`0600`, `O_NOFOLLOW`, `fsync`)."""

    def __init__(
        self,
        journal_path: Path | str,
        *,
        signer: Optional[Ed25519Keypair] = None,
        key_file: Optional[Path | str] = None,
        recover_torn_tail: bool = True,
        allow_key_rotation: bool = False,
    ) -> None:
        self.path = Path(journal_path)
        self._lock_path = self.path.with_suffix(self.path.suffix + ".lock")
        assert_not_symlink(self.path)
        if self.path.parent.exists():
            assert_not_symlink(self.path.parent)
        if signer is not None and key_file is not None:
            raise ValueError("Pass either signer or key_file, not both.")
        if key_file is not None:
            self.signer = load_or_create_signer(key_file)
        else:
            self.signer = signer or Ed25519Keypair.generate()
        self.recover_torn_tail = bool(recover_torn_tail)
        self.allow_key_rotation = bool(allow_key_rotation)
        with _exclusive_file_lock(self._lock_path):
            self._seq, self._head_hash, existing_pub = self._scan_tail_locked(repair_torn=self.recover_torn_tail)
            if existing_pub is not None and not self.allow_key_rotation:
                if existing_pub.lower() != self.signer.public_key_hex.lower():
                    raise ValueError(
                        "SIGNER_KEY_MISMATCH_ON_EXISTING_JOURNAL: pass matching signer/key_file or allow_key_rotation=True"
                    )

    def _scan_tail_locked(self, *, repair_torn: bool) -> Tuple[int, str, Optional[str]]:
        if not self.path.exists():
            return 0, GENESIS_RECEIPT_HASH, None
        assert_not_symlink(self.path)
        size = self.path.stat().st_size
        if size == 0:
            return 0, GENESIS_RECEIPT_HASH, None

        # O(1) tail fast-path for clean append logs (> 64 KiB) without O(N^2) full-journal reparsing.
        if size > 65_536:
            tail_window = 65_536
            flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(str(self.path), flags)
            try:
                start = max(0, size - tail_window)
                os.lseek(fd, start, os.SEEK_SET)
                tail = os.read(fd, tail_window)
            finally:
                os.close(fd)
            trimmed = tail.rstrip(b"\n\r ")
            if trimmed:
                last_nl = trimmed.rfind(b"\n")
                if start == 0 or last_nl != -1:
                    last_chunk = trimmed[last_nl + 1 :] if last_nl != -1 else trimmed
                    with suppress(Exception):
                        obj = json.loads(last_chunk.decode("utf-8", errors="strict"))
                        if isinstance(obj, dict) and "seq" in obj and "receipt_hash" in obj:
                            return (
                                int(obj["seq"]),
                                str(obj["receipt_hash"]),
                                str(obj.get("signer_public_key_hex") or "") or None,
                            )

        raw = self.path.read_bytes()
        chunks = raw.split(b"\n")
        # Strip trailing empty segments after final `\n`
        while chunks and not chunks[-1].strip():
            chunks.pop()
        if not chunks:
            return 0, GENESIS_RECEIPT_HASH, None

        parsed: List[Dict[str, Any]] = []
        valid_end_offset = 0
        pos = 0
        for idx, raw_chunk in enumerate(chunks):
            is_last = idx == (len(chunks) - 1)
            line_text = raw_chunk.decode("utf-8", errors="strict").strip() if not is_last else raw_chunk.decode("utf-8", errors="replace").strip()
            try:
                obj = json.loads(line_text)
                if not isinstance(obj, dict):
                    raise ValueError("Receipt line must be a JSON object")
                _ = obj["seq"]
                _ = obj["receipt_hash"]
                parsed.append(obj)
                # Advance valid byte offset through the newline if present
                line_bytes_len = len(raw_chunk) + (1 if pos + len(raw_chunk) < len(raw) and raw[pos + len(raw_chunk) : pos + len(raw_chunk) + 1] == b"\n" else 0)
                pos += line_bytes_len
                valid_end_offset = pos
            except Exception as exc:
                if is_last and repair_torn:
                    # Truncate incomplete torn trailing record cleanly under exclusive lock
                    fd = os.open(str(self.path), os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0), 0o600)
                    try:
                        os.ftruncate(fd, valid_end_offset)
                        os.fsync(fd)
                    finally:
                        os.close(fd)
                    break
                raise ValueError(f"Corrupt receipt at index {idx}: {exc}") from exc

        if not parsed:
            return 0, GENESIS_RECEIPT_HASH, None
        last = parsed[-1]
        return int(last["seq"]), str(last["receipt_hash"]), str(last.get("signer_public_key_hex") or "") or None

    @property
    def seq(self) -> int:
        return self._seq

    @property
    def head_hash(self) -> str:
        return self._head_hash

    def append(
        self,
        *,
        operation_id: str,
        principal: str,
        action_type: str,
        tool_name: str,
        normalized_args_sha256: str,
        policy_digest: str,
        enforcement_mode: str,
        sandbox_backend: str,
        decision: str,
        rule_ids: Sequence[str] = (),
        taint_labels: Sequence[str] = ("TRUSTED",),
        before_state_sha256: str = "",
        after_state_sha256: str = "",
        resource_metrics: Optional[Mapping[str, Any]] = None,
        replay_input: Optional[Mapping[str, Any]] = None,
        generation_digest: str = "",
        evaluator_digest: str = "",
        decision_kind: str = "",
    ) -> SignedActionReceipt:
        if enforcement_mode not in VALID_ENFORCEMENT_MODES:
            raise ValueError(f"Invalid enforcement_mode {enforcement_mode!r}")
        if decision not in VALID_DECISIONS:
            raise ValueError(f"Invalid decision {decision!r}")

        self.path.parent.mkdir(parents=True, exist_ok=True)
        with _exclusive_file_lock(self._lock_path):
            cur_seq, cur_head, existing_pub = self._scan_tail_locked(repair_torn=self.recover_torn_tail)
            if existing_pub is not None and not self.allow_key_rotation:
                if existing_pub.lower() != self.signer.public_key_hex.lower():
                    raise ValueError("SIGNER_KEY_MISMATCH_ON_EXISTING_JOURNAL")

            next_seq = cur_seq + 1
            draft = SignedActionReceipt(
                schema=RECEIPT_SCHEMA,
                operation_id=str(operation_id),
                seq=next_seq,
                timestamp_utc=_utc_iso_now(),
                prev_receipt_hash=cur_head,
                principal=str(principal),
                action_type=str(action_type),
                tool_name=str(tool_name),
                normalized_args_sha256=str(normalized_args_sha256),
                policy_digest=str(policy_digest),
                enforcement_mode=enforcement_mode,
                sandbox_backend=str(sandbox_backend),
                decision=decision,
                rule_ids=tuple(str(r) for r in rule_ids),
                taint_labels=tuple(sorted({str(t) for t in taint_labels})),
                before_state_sha256=str(before_state_sha256 or _sha256_hex(b"")),
                after_state_sha256=str(after_state_sha256 or _sha256_hex(b"")),
                resource_metrics=dict(resource_metrics or {"duration_ms": 0.0}),
                replay_input=dict(replay_input or {}),
                receipt_hash="",
                signer_public_key_hex=self.signer.public_key_hex,
                signature_hex="",
                generation_digest=str(generation_digest or ""),
                evaluator_digest=str(evaluator_digest or ""),
                decision_kind=str(decision_kind or ""),
            )
            rhash = draft.compute_hash()
            sig = self.signer.sign_hex(rhash.encode("ascii"), domain=RECEIPT_SIGNATURE_DOMAIN)
            signed = SignedActionReceipt(
                schema=draft.schema,
                operation_id=draft.operation_id,
                seq=draft.seq,
                timestamp_utc=draft.timestamp_utc,
                prev_receipt_hash=draft.prev_receipt_hash,
                principal=draft.principal,
                action_type=draft.action_type,
                tool_name=draft.tool_name,
                normalized_args_sha256=draft.normalized_args_sha256,
                policy_digest=draft.policy_digest,
                enforcement_mode=draft.enforcement_mode,
                sandbox_backend=draft.sandbox_backend,
                decision=draft.decision,
                rule_ids=draft.rule_ids,
                taint_labels=draft.taint_labels,
                before_state_sha256=draft.before_state_sha256,
                after_state_sha256=draft.after_state_sha256,
                resource_metrics=draft.resource_metrics,
                replay_input=draft.replay_input,
                receipt_hash=rhash,
                signer_public_key_hex=draft.signer_public_key_hex,
                signature_hex=sig,
                generation_digest=draft.generation_digest,
                evaluator_digest=draft.evaluator_digest,
                decision_kind=draft.decision_kind,
            )

            assert_not_symlink(self.path)
            flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
            line_bytes = _canonical_json_bytes(signed.to_dict()) + b"\n"
            fd = os.open(str(self.path), flags, 0o600)
            try:
                with suppress(OSError):
                    os.chmod(self.path, 0o600)
                view = memoryview(line_bytes)
                written = 0
                while written < len(line_bytes):
                    written += os.write(fd, view[written:])
                os.fsync(fd)
            finally:
                os.close(fd)

            self._seq = next_seq
            self._head_hash = rhash
            return signed


def load_receipts(journal_path: Path | str) -> List[SignedActionReceipt]:
    p = Path(journal_path)
    assert_not_symlink(p)
    if not p.exists():
        return []
    raw_bytes = p.read_bytes()
    out: List[SignedActionReceipt] = []
    for raw_rec in _split_literal_lf_records(raw_bytes):
        out.append(SignedActionReceipt.from_dict(json.loads(raw_rec.decode("utf-8"))))
    return out


def _verify_receipts_snapshot(
    receipts: Sequence[SignedActionReceipt],
    *,
    trusted_public_key_hex: Optional[str] = None,
) -> Dict[str, Any]:
    if not receipts:
        return {"ok": False, "error": "EMPTY_RECEIPT_JOURNAL", "count": 0}

    expected_prev = GENESIS_RECEIPT_HASH
    trusted_hex = str(trusted_public_key_hex or "").strip().lower() or None

    for idx, rec in enumerate(receipts, start=1):
        if rec.schema != RECEIPT_SCHEMA:
            return {"ok": False, "seq": idx, "error": f"INVALID_SCHEMA: {rec.schema}"}
        if rec.seq != idx:
            return {"ok": False, "seq": idx, "error": f"NON_MONOTONIC_SEQ: got {rec.seq}"}
        if rec.prev_receipt_hash != expected_prev:
            return {"ok": False, "seq": idx, "error": "HASH_CHAIN_BROKEN"}
        if rec.enforcement_mode not in VALID_ENFORCEMENT_MODES:
            return {"ok": False, "seq": idx, "error": f"INVALID_ENFORCEMENT_MODE: {rec.enforcement_mode}"}

        recomputed = rec.compute_hash()
        if recomputed != rec.receipt_hash:
            return {"ok": False, "seq": idx, "error": "RECEIPT_HASH_MISMATCH"}

        if trusted_hex is not None and rec.signer_public_key_hex.lower() != trusted_hex:
            return {"ok": False, "seq": idx, "error": "UNTRUSTED_SIGNER_KEY"}

        try:
            pub = bytes.fromhex(rec.signer_public_key_hex)
            sig = bytes.fromhex(rec.signature_hex)
        except ValueError:
            return {"ok": False, "seq": idx, "error": "MALFORMED_KEY_OR_SIG_HEX"}

        if not verify_ed25519(pub, rec.receipt_hash.encode("ascii"), sig, domain=RECEIPT_SIGNATURE_DOMAIN):
            return {"ok": False, "seq": idx, "error": "INVALID_ED25519_SIGNATURE"}

        expected_prev = rec.receipt_hash

    return {
        "ok": True,
        "schema": RECEIPT_SCHEMA,
        "count": len(receipts),
        "head_receipt_hash": expected_prev,
        "enforcement_modes": sorted({r.enforcement_mode for r in receipts}),
        "signer_public_key_hex": receipts[-1].signer_public_key_hex,
    }


def verify_receipt_chain(
    journal_path: Path | str,
    *,
    trusted_public_key_hex: Optional[str] = None,
) -> Dict[str, Any]:
    """Verify hash-chain continuity, canonical body digests, and Ed25519 signatures offline."""
    p = Path(journal_path)
    try:
        assert_not_symlink(p)
        receipts = load_receipts(p)
    except Exception as exc:
        return {"ok": False, "error": f"RECEIPT_LOAD_ERROR: {exc}", "count": 0}
    return _verify_receipts_snapshot(receipts, trusted_public_key_hex=trusted_public_key_hex)


def replay_decision_trace(
    journal_path: Path | str,
    scars: Sequence[GoldenScar],
    *,
    block_threshold: Severity = Severity.HIGH,
    trusted_public_key_hex: Optional[str] = None,
    require_full_replay: bool = False,
) -> Dict[str, Any]:
    """Deterministically re-evaluate captured policy decisions offline on a single verified snapshot.

    NEVER fabricates a match when `replay_input` is empty or the record is a broker crash-recovery
    reconciliation state: classifies every entry strictly as `MATCH`, `MISMATCH`, or `UNREPLAYABLE`.
    """
    from kintsugi.scanner import KintsugiScanner

    t0 = time.perf_counter()
    try:
        receipts = load_receipts(journal_path)
    except Exception as exc:
        return {"ok": False, "error": f"RECEIPT_LOAD_ERROR: {exc}"}

    chain_check = _verify_receipts_snapshot(receipts, trusted_public_key_hex=trusted_public_key_hex)
    if not chain_check.get("ok"):
        return {
            "ok": False,
            "error": chain_check.get("error", "CHAIN_INVALID"),
            "chain_check": chain_check,
        }

    scanner = KintsugiScanner(scars, min_severity=block_threshold, allow_inline_ignores=False)

    matches = 0
    mismatched = 0
    lifecycle_events = 0
    unreplayable: List[Dict[str, Any]] = []
    regressions: List[Dict[str, Any]] = []
    per_record: List[Dict[str, Any]] = []
    eval_cache: Dict[Tuple[str, str, str], str] = {}

    for rec in receipts:
        if rec.decision in {"RECONCILED_NOOP", "RECONCILED_AFTER_CRASH"}:
            unreplayable.append(
                {
                    "seq": rec.seq,
                    "operation_id": rec.operation_id,
                    "reason": "reconciliation_state_requires_broker_log",
                }
            )
            per_record.append({"seq": rec.seq, "status": "UNREPLAYABLE", "reason": "reconciliation_state_requires_broker_log"})
            continue

        if rec.decision_kind == "GENERATION_ACTIVATED" and rec.action_type == "policy.generation.publish":
            lifecycle_events += 1
            per_record.append(
                {
                    "seq": rec.seq,
                    "status": "LIFECYCLE_VERIFIED",
                    "generation_digest": rec.generation_digest,
                    "evaluator_digest": rec.evaluator_digest,
                }
            )
            continue

        ri = rec.replay_input
        text = str(ri.get("content") or ri.get("command") or "")
        if not text:
            unreplayable.append(
                {
                    "seq": rec.seq,
                    "operation_id": rec.operation_id,
                    "reason": "missing_replay_input",
                }
            )
            per_record.append({"seq": rec.seq, "status": "UNREPLAYABLE", "reason": "missing_replay_input"})
            continue

        lang = str(ri.get("language") or "python")
        rel_path = str(ri.get("file_path") or "<replay>")
        ckey = (rel_path, lang, text)
        replayed_decision = eval_cache.get(ckey)
        if replayed_decision is None:
            findings = scanner.scan_text(text, file_path=rel_path, language=lang, allow_inline_ignores=False)
            replayed_decision = "DENY" if any(f.severity.meets(block_threshold) for f in findings) else "ALLOW"
            eval_cache[ckey] = replayed_decision
        expected_base = "ALLOW" if rec.decision in {"ALLOW", "OVERRIDE_ALLOW"} else "DENY"
        if replayed_decision == expected_base:
            matches += 1
            per_record.append({"seq": rec.seq, "status": "MATCH", "replayed": replayed_decision})
        else:
            mismatched += 1
            regressions.append(
                {
                    "seq": rec.seq,
                    "operation_id": rec.operation_id,
                    "recorded": expected_base,
                    "replayed": replayed_decision,
                }
            )
            per_record.append({"seq": rec.seq, "status": "MISMATCH", "recorded": expected_base, "replayed": replayed_decision})

    total = len(receipts)
    evaluated_count = matches + mismatched
    coverage = round((evaluated_count + lifecycle_events) / float(total), 4) if total > 0 else 1.0
    ok = (
        mismatched == 0
        and (not require_full_replay or len(unreplayable) == 0)
        and (total == 0 or (evaluated_count + lifecycle_events) > 0)
    )
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return {
        "ok": ok,
        "total_replayed": total,
        "evaluated_count": evaluated_count,
        "lifecycle_events": lifecycle_events,
        "matched": matches,
        "mismatched": mismatched,
        "unreplayable": len(unreplayable),
        "unreplayable_details": unreplayable,
        "replay_coverage_ratio": coverage,
        "decision_matches": matches,
        "policy_regressions": regressions,
        "records": per_record,
        "elapsed_ms": elapsed_ms,
        "candidate_policy_digest": compute_policy_digest(scars),
        "zero_side_effects": True,
    }


def export_intoto_statement_v1(
    journal_path: Path | str,
    *,
    subject_name: str,
    subject_sha256: str,
    trusted_public_key_hex: Optional[str] = None,
) -> Dict[str, Any]:
    """Export an `in-toto` Statement v1 attestation strictly from one verified journal snapshot."""
    receipts = load_receipts(journal_path)
    verification = _verify_receipts_snapshot(receipts, trusted_public_key_hex=trusted_public_key_hex)
    if not verification.get("ok"):
        raise ValueError(f"Cannot export attestation for invalid journal: {verification.get('error')}")
    denied = sum(1 for r in receipts if r.decision == "DENY")
    return {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [
            {
                "name": str(subject_name),
                "digest": {"sha256": str(subject_sha256)},
            }
        ],
        "predicateType": "https://kintsugi.dev/attestation/action-receipt-chain/v4.0",
        "predicate": {
            "receipt_schema": RECEIPT_SCHEMA,
            "total_actions": len(receipts),
            "denied_actions": denied,
            "enforcement_modes": verification["enforcement_modes"],
            "policy_digests": sorted({r.policy_digest for r in receipts}),
            "head_receipt_hash": verification["head_receipt_hash"],
            "signer_public_key_hex": verification["signer_public_key_hex"],
        },
    }
