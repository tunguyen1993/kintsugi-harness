#!/usr/bin/env python3
"""Immutable Ed25519-Signed Policy Generation Manager & Thompson Pruner (`kintsugi.evolution.policy_generation`).

Closes the three-way split between Python learners, promotion ledgers, and native Rust hooks:
  - Enforces an out-of-workspace dual-key Ed25519 trust root (`engine` tighten-only vs `owner` relax/rollback).
  - Binds every `PolicyGeneration/1` bundle to `protected_floor_digest`, monotonic generation high-water mark,
    canonical `RuleIR/1` hashes verified via `kintsugi-rs rule-ir-compile`, and kill-switch freezes.
  - Supports atomic CAS publication + O(1) rollback by issuing monotonic `gen = current + 1`.
"""

from __future__ import annotations

import hashlib
import json
import os
import random
import re
import subprocess
from contextlib import contextmanager, suppress
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, Iterator, List, Mapping, Optional, Sequence, Tuple

from kintsugi.crypto_ed25519 import Ed25519Keypair
from kintsugi.models import GoldenScar, Severity
from kintsugi.shield import assert_not_symlink, atomic_write_text

POLICY_GENERATION_SCHEMA = "PolicyGeneration/1"
POLICY_GENERATION_ABI = "kintsugi-rule-ir-v1"
POLICY_GENERATION_SIG_DOMAIN = "policy-generation/1"
VALID_STAGES = frozenset({"SHADOW", "CANARY", "ENFORCED"})
VALID_ACTION_CLASSES = frozenset({"tighten", "relax", "rollback"})

_RESERVED_BUILTIN_RE = re.compile(r"^(?:KL-|CM-|KS-S3-|KS-NET-|KS-SCAN-|KS-GIT-|KS-\d)", re.IGNORECASE)


def _canonical_json_str(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _sha256_prefixed(raw: bytes) -> str:
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def _utc_iso_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def is_reserved_rule_id(rule_id: str) -> bool:
    """Return True if `rule_id` targets a protected built-in/cognitive namespace (`KS-0..9`, `KL-*`, `CM-*`)."""
    clean = str(rule_id or "").strip()
    if not clean:
        return True
    return bool(_RESERVED_BUILTIN_RE.match(clean))


def compute_protected_floor_digest(scars: Optional[Sequence[GoldenScar]] = None) -> str:
    """Compute canonical SHA-256 over all HIGH/CRITICAL built-in/protected scars."""
    if scars is None:
        from kintsugi.starter_pack import get_starter_scars

        scars = get_starter_scars()
    protected = [
        {"id": s.id, "sev": s.severity.value, "fp": s.fingerprint}
        for s in sorted(scars, key=lambda x: x.id)
        if s.severity.meets(Severity.HIGH) or s.id.startswith(("KS-", "KL-"))
    ]
    return _sha256_prefixed(_canonical_json_str(protected).encode("utf-8"))


def compute_rules_merkle_root(rule_entries: Sequence[Mapping[str, Any]]) -> str:
    lines = sorted(
        f"{entry['rule_id']}|{str(entry.get('stage', 'ENFORCED')).upper()}|{entry['rule_hash']}"
        for entry in rule_entries
    )
    payload = "kintsugi-policy-rules-v1\n" + ("\n".join(lines) + "\n" if lines else "")
    return _sha256_prefixed(payload.encode("utf-8"))


def compile_rule_ir_via_rust(kintsugi_bin: Path, draft_rule: Mapping[str, Any]) -> Tuple[Optional[Dict[str, Any]], str]:
    """Validate and canonicalize a `RuleIR/1` draft via `kintsugi-rs rule-ir-compile -`."""
    payload = dict(draft_rule)
    payload.setdefault("schema", "RuleIR/1")
    payload.setdefault("severity", "HIGH")
    if "language" not in payload and "languages" not in payload:
        payload["languages"] = ["python"]
    proc = subprocess.run(
        [str(kintsugi_bin), "rule-ir-compile", "-"],
        input=json.dumps(payload, ensure_ascii=False),
        capture_output=True,
        text=True,
        shell=False,
        timeout=15,
    )
    out = proc.stdout.strip()
    if proc.returncode != 0 or not out.startswith("{"):
        err = (proc.stderr or out or f"exit={proc.returncode}").strip()
        return None, err
    try:
        parsed = json.loads(out)
    except ValueError as exc:
        return None, f"INVALID_COMPILER_JSON: {exc}"
    if not parsed.get("ok") or not isinstance(parsed.get("canonical_ir"), dict):
        return None, str(parsed.get("message") or "RULE_IR_COMPILE_FAILED")
    return parsed["canonical_ir"], str(parsed["rule_hash"])


def ensure_trust_dir_outside_workspace(trust_dir: Path, workspace_root: Path) -> Path:
    assert_not_symlink(trust_dir)
    real_trust = trust_dir.resolve()
    real_ws = workspace_root.resolve()
    if real_trust == real_ws or str(real_trust).startswith(str(real_ws) + os.sep):
        raise PermissionError(
            f"UNTRUSTED_TRUST_ROOT: trust_dir ({real_trust}) MUST reside strictly outside workspace ({real_ws})"
        )
    return real_trust


@contextmanager
def _policy_publish_lock(lock_path: Path) -> Iterator[None]:
    """Cross-process exclusive flock over trust_dir CAS publication and HWM updates."""
    assert_not_symlink(lock_path)
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        fcntl_mod: Any = None
        with suppress(ImportError):
            import fcntl as fcntl_mod

        if fcntl_mod is not None:
            fcntl_mod.flock(fd, fcntl_mod.LOCK_EX)
        yield
    finally:
        with suppress(Exception):
            import fcntl

            fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


class PolicyGenerationManager:
    """Manages out-of-workspace Ed25519 keys, signed `PolicyGeneration/1` bundles, atomic activation & rollback."""

    def __init__(
        self,
        workspace_root: Path,
        trust_dir: Path,
        kintsugi_bin: Path,
        *,
        protected_scars: Optional[Sequence[GoldenScar]] = None,
    ) -> None:
        self.workspace_root = Path(workspace_root)
        self.trust_dir = ensure_trust_dir_outside_workspace(Path(trust_dir), self.workspace_root)
        self.kbin = Path(kintsugi_bin)
        self.protected_floor_digest = compute_protected_floor_digest(protected_scars)
        self.trust_dir.mkdir(parents=True, exist_ok=True)
        with suppress(OSError):
            os.chmod(self.trust_dir, 0o700)
        self._engine_seed_path = self.trust_dir / "engine_seed.json"
        self._owner_seed_path = self.trust_dir / "owner_seed.json"
        self._pubkeys_path = self.trust_dir / "policy_pubkeys.json"
        self._hwm_path = self.trust_dir / "gen_hwm.json"
        self._lock_path = self.trust_dir / ".policy_publish.lock"

    def _load_or_create_keypair(self, path: Path, key_id: str) -> Ed25519Keypair:
        assert_not_symlink(path)
        if path.exists():
            data = json.loads(path.read_text(encoding="utf-8"))
            return Ed25519Keypair.from_seed(bytes.fromhex(str(data["seed_hex"])))
        kp = Ed25519Keypair.generate()
        atomic_write_text(
            path,
            json.dumps(
                {
                    "schema": "KintsugiPolicySigner/1",
                    "key_id": key_id,
                    "seed_hex": kp.seed.hex(),
                    "public_key_hex": kp.public_key_hex,
                },
                indent=2,
            )
            + "\n",
            mode=0o600,
        )
        return kp

    def ensure_trust_initialized(
        self,
        *,
        engine_keypair: Optional[Ed25519Keypair] = None,
        owner_keypair: Optional[Ed25519Keypair] = None,
    ) -> Tuple[Ed25519Keypair, Ed25519Keypair]:
        eng = engine_keypair or self._load_or_create_keypair(self._engine_seed_path, "engine-default")
        own = owner_keypair or self._load_or_create_keypair(self._owner_seed_path, "owner-default")
        pub_doc = {
            "schema": "KintsugiTrustPubkeys/1",
            "engine": [{"key_id": "engine-default", "public_key_hex": eng.public_key_hex}],
            "owner": [{"key_id": "owner-default", "public_key_hex": own.public_key_hex}],
        }
        atomic_write_text(self._pubkeys_path, json.dumps(pub_doc, indent=2) + "\n", mode=0o644)
        if not self._hwm_path.exists():
            hwm_doc = {
                "min_generation": 0,
                "last_digest": "",
                "protected_floor_digest": self.protected_floor_digest,
            }
            atomic_write_text(self._hwm_path, json.dumps(hwm_doc, indent=2) + "\n", mode=0o600)
        return eng, own

    def read_hwm(self) -> Dict[str, Any]:
        self.ensure_trust_initialized()
        return json.loads(self._hwm_path.read_text(encoding="utf-8"))

    def is_frozen(self) -> bool:
        return (self.trust_dir / "EVOLUTION_FREEZE").exists()

    def build_and_sign_generation(
        self,
        rule_specs: Sequence[Mapping[str, Any]],
        *,
        generation: Optional[int] = None,
        parent_digest: Optional[str] = None,
        action_class: str = "tighten",
        signer_role: str = "engine",
        evidence_digests: Sequence[str] = (),
        signer_keypair: Optional[Ed25519Keypair] = None,
    ) -> Dict[str, Any]:
        eng_kp, own_kp = self.ensure_trust_initialized()
        hwm = self.read_hwm()
        gen_num = int(generation) if generation is not None else int(hwm.get("min_generation", 0)) + 1
        p_digest = str(parent_digest if parent_digest is not None else (hwm.get("last_digest") or _sha256_prefixed(b"GENESIS")))
        act = action_class.strip().lower()
        role = signer_role.strip().lower()
        if act not in VALID_ACTION_CLASSES:
            raise ValueError(f"Unsupported action_class '{action_class}'")
        if act != "tighten" and role != "owner":
            raise PermissionError(f"Dual-key invariant: action_class '{act}' requires signer_role='owner'")

        kp = signer_keypair or (own_kp if role == "owner" else eng_kp)
        key_id = "owner-default" if role == "owner" else "engine-default"

        compiled_entries: List[Dict[str, Any]] = []
        seen_ids: set = set()
        for spec in rule_specs:
            raw_ir = spec.get("rule_ir") if isinstance(spec.get("rule_ir"), Mapping) else spec
            stage = str(spec.get("stage") or "ENFORCED").upper()
            if stage not in VALID_STAGES:
                raise ValueError(f"Invalid rule stage '{stage}'")
            rid = str(raw_ir.get("rule_id") or raw_ir.get("id") or "")
            if is_reserved_rule_id(rid):
                raise PermissionError(f"Reserved built-in rule namespace '{rid}' cannot be emitted in PolicyGeneration/1")
            if rid in seen_ids:
                raise ValueError(f"Duplicate rule_id '{rid}' in PolicyGeneration/1")
            seen_ids.add(rid)
            canon_ir, rhash = compile_rule_ir_via_rust(self.kbin, raw_ir)
            if canon_ir is None:
                raise ValueError(f"Rule '{rid}' failed Rust RuleIR compilation: {rhash}")
            compiled_entries.append(
                {
                    "rule_id": rid,
                    "stage": stage,
                    "rule_hash": rhash,
                    "rule_ir": canon_ir,
                }
            )

        merkle_root = compute_rules_merkle_root(compiled_entries)
        body: Dict[str, Any] = {
            "schema": POLICY_GENERATION_SCHEMA,
            "generation": gen_num,
            "parent_digest": p_digest,
            "protected_floor_digest": self.protected_floor_digest,
            "abi": POLICY_GENERATION_ABI,
            "action_class": act,
            "rules_merkle_root": merkle_root,
            "rules": compiled_entries,
            "signer_role": role,
            "signer_key_id": key_id,
            "created_at": _utc_iso_now(),
        }
        if evidence_digests:
            body["evidence_digests"] = sorted({str(d) for d in evidence_digests})

        payload_digest = _sha256_prefixed(_canonical_json_str(body).encode("utf-8"))
        sig_hex = kp.sign_hex(payload_digest.encode("ascii"), domain=POLICY_GENERATION_SIG_DOMAIN)
        bundle = dict(body)
        bundle["payload_digest"] = payload_digest
        bundle["sig_ed25519"] = sig_hex
        return bundle

    def verify_bundle_with_rust(self, bundle_path: Path, *, allow_frozen: bool = False) -> Dict[str, Any]:
        cmd = [
            str(self.kbin),
            "policy-verify",
            "--bundle",
            str(bundle_path),
            "--trust-dir",
            str(self.trust_dir),
            "--workspace",
            str(self.workspace_root),
        ]
        if allow_frozen:
            cmd.append("--allow-frozen")
        proc = subprocess.run(cmd, capture_output=True, text=True, shell=False, timeout=15)
        out = proc.stdout.strip()
        if proc.returncode != 0 or not out.startswith("{"):
            return {"ok": False, "error": (proc.stderr or out or f"exit={proc.returncode}").strip()}
        return json.loads(out)

    def publish_atomic(self, bundle: Mapping[str, Any]) -> Dict[str, Any]:
        if self.is_frozen():
            return {"ok": False, "error": "EVOLUTION_FROZEN"}

        with _policy_publish_lock(self._lock_path):
            if self.is_frozen():
                return {"ok": False, "error": "EVOLUTION_FROZEN"}

            hwm = self.read_hwm()
            gen_num = int(bundle.get("generation", 0))
            min_gen = int(hwm.get("min_generation", 0))
            if gen_num <= min_gen:
                return {"ok": False, "error": f"CAS_ROLLBACK_REJECTED: generation {gen_num} <= current {min_gen}"}
            expected_parent = str(hwm.get("last_digest") or "")
            act = str(bundle.get("action_class") or "").strip().lower()
            role = str(bundle.get("signer_role") or "").strip().lower()
            if expected_parent and not (act == "rollback" and role == "owner"):
                if str(bundle.get("parent_digest") or "") != expected_parent:
                    return {"ok": False, "error": "CAS_PARENT_DIGEST_MISMATCH"}

            kdir = self.workspace_root / ".kintsugi"
            gen_dir = kdir / "policy_generations"
            gen_dir.mkdir(parents=True, exist_ok=True)
            stage_file = gen_dir / f".staging_gen-{gen_num:04d}.json"
            final_gen_file = gen_dir / f"gen-{gen_num:04d}.json"
            active_file = kdir / "policy_generation.json"
            dyn_compat_file = kdir / "dynamic_rules.json"

            serialized = json.dumps(bundle, indent=2, ensure_ascii=False) + "\n"
            atomic_write_text(stage_file, serialized, mode=0o600)
            rust_check = self.verify_bundle_with_rust(stage_file)
            if not rust_check.get("ok"):
                with suppress(OSError):
                    stage_file.unlink()
                return {"ok": False, "error": f"RUST_VERIFY_FAILED: {rust_check.get('error')}"}

            active_rules_meta = {
                str(r["rule_id"]): {
                    "stage": str(r.get("stage", "ENFORCED")).upper(),
                    "rule_hash": str(r["rule_hash"]),
                }
                for r in bundle.get("rules", [])
                if r.get("rule_id") and r.get("rule_hash")
            }
            new_hwm = {
                "min_generation": gen_num,
                "last_digest": str(bundle["payload_digest"]),
                "protected_floor_digest": self.protected_floor_digest,
                "active_rules": active_rules_meta,
            }
            # Commit trusted HWM BEFORE publishing workspace policy_generation.json
            os.replace(stage_file, final_gen_file)
            atomic_write_text(self._hwm_path, json.dumps(new_hwm, indent=2) + "\n", mode=0o600)
            atomic_write_text(active_file, serialized, mode=0o600)
            if dyn_compat_file.exists():
                with suppress(OSError):
                    dyn_compat_file.unlink()

            enforced_irs = [
                r["rule_ir"]
                for r in bundle.get("rules", [])
                if str(r.get("stage", "ENFORCED")).upper() in {"ENFORCED", "CANARY"}
            ]
            return {
                "ok": True,
                "generation": gen_num,
                "payload_digest": str(bundle["payload_digest"]),
                "rules_merkle_root": str(bundle["rules_merkle_root"]),
                "rule_count": len(bundle.get("rules", [])),
                "enforced_count": len(enforced_irs),
                "bundle_path": str(final_gen_file),
                "rust_ack": rust_check,
            }

    def rollback_to(
        self,
        target_generation: int,
        *,
        owner_keypair: Optional[Ed25519Keypair] = None,
    ) -> Dict[str, Any]:
        """Instant monotonic rollback: issues `gen = current + 1` carrying `target_generation`'s verified rules."""
        target_file = self.workspace_root / ".kintsugi" / "policy_generations" / f"gen-{int(target_generation):04d}.json"
        if not target_file.exists():
            return {"ok": False, "error": f"TARGET_GENERATION_NOT_FOUND: {target_generation}"}
        assert_not_symlink(target_file)
        old_bundle = json.loads(target_file.read_text(encoding="utf-8"))
        bundle = self.build_and_sign_generation(
            old_bundle.get("rules", []),
            action_class="rollback",
            signer_role="owner",
            evidence_digests=[str(old_bundle.get("payload_digest") or "")],
            signer_keypair=owner_keypair,
        )
        res = self.publish_atomic(bundle)
        res["rolled_back_to_generation"] = int(target_generation)
        return res

    def status(self) -> Dict[str, Any]:
        hwm = self.read_hwm()
        active_file = self.workspace_root / ".kintsugi" / "policy_generation.json"
        active_meta: Dict[str, Any] = {}
        if active_file.exists():
            active_meta = self.verify_bundle_with_rust(active_file, allow_frozen=True)
        return {
            "ok": True,
            "frozen": self.is_frozen(),
            "hwm": hwm,
            "active": active_meta,
            "trust_dir": str(self.trust_dir),
            "protected_floor_digest": self.protected_floor_digest,
        }


def thompson_prune_rules(
    rule_observations: Sequence[Mapping[str, Any]],
    *,
    seed: int = 42,
    min_observations: int = 30,
    precision_threshold: float = 0.90,
    demote_confidence: float = 0.95,
    mc_draws: int = 400,
) -> Dict[str, Any]:
    """Seeded Beta-Bernoulli Thompson posterior pruning: demote noisy non-protected rules to SHADOW."""
    rng = random.Random(int(seed))
    kept: List[Dict[str, Any]] = []
    demoted: List[Dict[str, Any]] = []

    for row in rule_observations:
        rid = str(row.get("rule_id") or "")
        tp = max(0, int(row.get("tp", row.get("wins", 0))))
        fp = max(0, int(row.get("fp", row.get("losses", 0))))
        consecutive_fp = max(0, int(row.get("consecutive_losses", 0)))
        obs = tp + fp
        sample_draw = rng.betavariate(tp + 1.0, fp + 1.0)

        if is_reserved_rule_id(rid):
            kept.append({"rule_id": rid, "reason": "PROTECTED_FLOOR_NEVER_PRUNED", "tp": tp, "fp": fp, "thompson_sample": round(sample_draw, 4)})
            continue

        below_prob = 0.0
        if obs > 0:
            below = sum(1 for _ in range(mc_draws) if rng.betavariate(tp + 1.0, fp + 1.0) < precision_threshold)
            below_prob = below / float(mc_draws)

        should_demote = (consecutive_fp >= 2 and fp >= 2) or (obs >= min_observations and below_prob >= demote_confidence)
        entry = {
            "rule_id": rid,
            "tp": tp,
            "fp": fp,
            "observations": obs,
            "thompson_sample": round(sample_draw, 4),
            "prob_precision_below_threshold": round(below_prob, 4),
        }
        if should_demote:
            entry["recommended_stage"] = "SHADOW"
            demoted.append(entry)
        else:
            kept.append(entry)

    return {
        "seed": seed,
        "kept_count": len(kept),
        "demoted_count": len(demoted),
        "kept": kept,
        "demoted": demoted,
    }
