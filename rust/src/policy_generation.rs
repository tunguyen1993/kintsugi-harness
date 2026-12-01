//! Cryptographically Signed `PolicyGeneration/1` Verifier & Anti-Rollback Gate (`kintsugi_core::policy_generation`).
//!
//! Enforces out-of-workspace Ed25519 trust roots (`engine` tighten-only vs `owner` relax/rollback),
//! strict monotonic `generation >= hwm`, protected floor digest pinning, and kill-switch freezes.

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use crate::dynamic_rules::{DynamicRuleEntry, DynamicRuleRegistry, RuleStage};
use crate::ed25519::verify_ed25519_hex;
use crate::io_json::read_regular_file_fd_verified;
use crate::json_dom::{compute_rule_ir_canonical_hash, parse_json_value, JsonValue};
use crate::policy::sha256_hex;
use crate::rule_ir::compile_rule_ir_strict;

pub const POLICY_GENERATION_SCHEMA: &str = "PolicyGeneration/1";
pub const POLICY_GENERATION_ABI: &str = "kintsugi-rule-ir-v1";
pub const POLICY_GENERATION_SIG_DOMAIN: &str = "policy-generation/1";
pub const MAX_POLICY_BUNDLE_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Clone)]
pub struct VerifiedPolicyGeneration {
    pub generation: u64,
    pub parent_digest: String,
    pub protected_floor_digest: String,
    pub action_class: String,
    pub signer_role: String,
    pub signer_key_id: String,
    pub payload_digest: String,
    pub rules_merkle_root: String,
    pub registry: DynamicRuleRegistry,
}

#[derive(Debug, Clone, Default)]
struct TrustKeyStore {
    engine_keys: BTreeMap<String, String>,
    owner_keys: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Default)]
struct GenerationHwm {
    min_generation: u64,
    last_digest: String,
    protected_floor_digest: String,
    active_rules: BTreeMap<String, (RuleStage, String)>,
}

fn canonical_path_strict(p: &Path) -> Result<PathBuf, String> {
    if let Ok(meta) = fs::symlink_metadata(p) {
        if meta.file_type().is_symlink() {
            return Err(format!("Symlink refused at {}", p.display()));
        }
    }
    fs::canonicalize(p).map_err(|e| format!("Failed canonicalizing {}: {e}", p.display()))
}

pub fn default_trust_dir() -> Option<PathBuf> {
    let env_dir = env::var_os("KINTSUGI_TRUST_DIR").unwrap_or_default();
    if !env_dir.is_empty() {
        return Some(PathBuf::from(env_dir));
    }
    env::var_os("HOME")
        .map(PathBuf::from)
        .map(|h| h.join(".config").join("kintsugi").join("trust"))
}

pub fn ensure_trust_dir_outside_workspace(trust_dir: &Path, workspace_root: &Path) -> Result<PathBuf, String> {
    let real_trust = canonical_path_strict(trust_dir)?;
    let real_ws = canonical_path_strict(workspace_root)?;
    if real_trust == real_ws || real_trust.starts_with(&real_ws) {
        return Err(format!(
            "UNTRUSTED_TRUST_ROOT: trust_dir ({}) MUST live strictly outside workspace ({})",
            real_trust.display(),
            real_ws.display()
        ));
    }
    Ok(real_trust)
}

fn parse_key_list(val: Option<&JsonValue>, out: &mut BTreeMap<String, String>) -> Result<(), String> {
    let Some(v) = val else { return Ok(()); };
    let arr = v.as_array().ok_or_else(|| "Trust key list must be JSON array".to_string())?;
    for (idx, item) in arr.iter().enumerate() {
        match item {
            JsonValue::Str(pk) => {
                out.insert(format!("key-{idx}"), pk.trim().to_ascii_lowercase());
            }
            JsonValue::Object(obj) => {
                let kid = obj
                    .get("key_id")
                    .and_then(|k| k.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("default")
                    .to_string();
                let pk = obj
                    .get("public_key_hex")
                    .and_then(|k| k.as_str())
                    .map(|s| s.trim().to_ascii_lowercase())
                    .ok_or_else(|| "Trust key entry missing public_key_hex".to_string())?;
                out.insert(kid, pk);
            }
            _ => return Err("Unsupported trust key entry".to_string()),
        }
    }
    Ok(())
}

fn load_trust_keys(real_trust: &Path) -> Result<TrustKeyStore, String> {
    let pub_path = real_trust.join("policy_pubkeys.json");
    let raw = read_regular_file_fd_verified(&pub_path, 65_536)?;
    let val = parse_json_value(raw.trim())?;
    let obj = val
        .as_object()
        .ok_or_else(|| "policy_pubkeys.json must be a JSON object".to_string())?;
    let mut store = TrustKeyStore::default();
    parse_key_list(obj.get("engine"), &mut store.engine_keys)?;
    parse_key_list(obj.get("owner"), &mut store.owner_keys)?;
    if store.engine_keys.is_empty() && store.owner_keys.is_empty() {
        return Err("policy_pubkeys.json contains zero trusted public keys".to_string());
    }
    Ok(store)
}

fn load_hwm(real_trust: &Path) -> Result<Option<GenerationHwm>, String> {
    let hwm_path = real_trust.join("gen_hwm.json");
    match fs::symlink_metadata(&hwm_path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("Cannot stat {}: {e}", hwm_path.display())),
        Ok(m) if m.file_type().is_symlink() => return Err("Symlinked gen_hwm.json refused".to_string()),
        Ok(_) => {}
    }
    let raw = read_regular_file_fd_verified(&hwm_path, 65_536)?;
    let val = parse_json_value(raw.trim())?;
    let obj = val
        .as_object()
        .ok_or_else(|| "gen_hwm.json must be a JSON object".to_string())?;
    let min_generation = match obj.get("min_generation") {
        Some(JsonValue::Number(s)) => s.parse::<u64>().map_err(|_| "Invalid gen_hwm min_generation".to_string())?,
        _ => 0,
    };
    let last_digest = obj
        .get("last_digest")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();
    let protected_floor_digest = obj
        .get("protected_floor_digest")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();
    let mut active_rules = BTreeMap::new();
    if let Some(ar_obj) = obj.get("active_rules").and_then(|v| v.as_object()) {
        for (rid, info) in ar_obj {
            if let Some(m) = info.as_object() {
                let st_str = m.get("stage").and_then(|v| v.as_str()).unwrap_or("ENFORCED");
                if let (Ok(st), Some(rh)) = (parse_stage(st_str), m.get("rule_hash").and_then(|v| v.as_str())) {
                    active_rules.insert(rid.clone(), (st, rh.to_string()));
                }
            }
        }
    }
    Ok(Some(GenerationHwm {
        min_generation,
        last_digest,
        protected_floor_digest,
        active_rules,
    }))
}

pub fn has_committed_hwm(trust_dir: &Path) -> Result<bool, String> {
    match fs::symlink_metadata(trust_dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(format!("Cannot inspect trust_dir {}: {e}", trust_dir.display())),
        Ok(m) if m.file_type().is_symlink() => {
            return Err(format!("Symlinked trust_dir refused at {}", trust_dir.display()));
        }
        Ok(_) => {}
    }
    let real_trust = canonical_path_strict(trust_dir)?;
    Ok(load_hwm(&real_trust)?.is_some_and(|hwm| hwm.min_generation >= 1))
}

pub fn is_evolution_frozen(_workspace_root: &Path, trust_dir: Option<&Path>) -> bool {
    if let Some(td) = trust_dir {
        if td.join("EVOLUTION_FREEZE").exists() {
            return true;
        }
    }
    false
}

fn compute_rules_merkle_root(rule_lines: &[String]) -> String {
    let mut sorted = rule_lines.to_vec();
    sorted.sort();
    let mut buf = Vec::from(b"kintsugi-policy-rules-v1\n".as_slice());
    for ln in sorted {
        buf.extend_from_slice(ln.as_bytes());
        buf.push(b'\n');
    }
    format!("sha256:{}", sha256_hex(&buf))
}

fn parse_stage(raw: &str) -> Result<RuleStage, String> {
    match raw.trim().to_ascii_uppercase().as_str() {
        "SHADOW" => Ok(RuleStage::Shadow),
        "CANARY" => Ok(RuleStage::Canary),
        "ENFORCED" => Ok(RuleStage::Enforced),
        other => Err(format!("Unsupported PolicyGeneration rule stage '{other}'")),
    }
}

pub fn verify_and_compile_policy_generation_str(
    raw_bundle_json: &str,
    trust_dir: &Path,
    workspace_root: &Path,
    enforce_freeze: bool,
) -> Result<VerifiedPolicyGeneration, String> {
    let real_trust = ensure_trust_dir_outside_workspace(trust_dir, workspace_root)?;
    if enforce_freeze && is_evolution_frozen(workspace_root, Some(&real_trust)) {
        return Err("EVOLUTION_FROZEN: kill-switch file active".to_string());
    }

    let val = parse_json_value(raw_bundle_json.trim())?;
    let obj = val
        .as_object()
        .ok_or_else(|| "PolicyGeneration/1 must be a JSON object".to_string())?;
    let schema = obj.get("schema").and_then(|v| v.as_str()).unwrap_or_default();
    if schema != POLICY_GENERATION_SCHEMA {
        return Err(format!("Unsupported PolicyGeneration schema '{schema}'"));
    }
    let abi = obj.get("abi").and_then(|v| v.as_str()).unwrap_or_default();
    if abi != POLICY_GENERATION_ABI {
        return Err(format!("Incompatible PolicyGeneration ABI '{abi}'"));
    }
    let generation = match obj.get("generation") {
        Some(JsonValue::Number(s)) => s
            .parse::<u64>()
            .map_err(|_| "Invalid PolicyGeneration generation number".to_string())?,
        _ => return Err("Missing integer PolicyGeneration generation".to_string()),
    };
    if generation == 0 {
        return Err("PolicyGeneration generation must be >= 1".to_string());
    }

    let parent_digest = obj
        .get("parent_digest")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "Missing parent_digest".to_string())?
        .to_string();
    let protected_floor_digest = obj
        .get("protected_floor_digest")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "Missing protected_floor_digest".to_string())?
        .to_string();
    let action_class = obj
        .get("action_class")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "Missing action_class".to_string())?
        .to_ascii_lowercase();
    if !matches!(action_class.as_str(), "tighten" | "relax" | "rollback") {
        return Err(format!("Unsupported action_class '{action_class}'"));
    }
    let signer_role = obj
        .get("signer_role")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "Missing signer_role".to_string())?
        .to_ascii_lowercase();
    if !matches!(signer_role.as_str(), "engine" | "owner") {
        return Err(format!("Unsupported signer_role '{signer_role}'"));
    }
    let signer_key_id = obj
        .get("signer_key_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "Missing signer_key_id".to_string())?
        .to_string();
    let rules_merkle_root = obj
        .get("rules_merkle_root")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "Missing rules_merkle_root".to_string())?
        .to_string();
    let payload_digest = obj
        .get("payload_digest")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "Missing payload_digest".to_string())?
        .to_string();
    let sig_ed25519 = obj
        .get("sig_ed25519")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "Missing sig_ed25519".to_string())?;

    // Compute canonical body digest excluding payload_digest and sig_ed25519.
    let mut body = obj.clone();
    body.remove("payload_digest");
    body.remove("sig_ed25519");
    let canonical_body = JsonValue::Object(body).to_canonical_json();
    let expected_payload_digest = format!("sha256:{}", sha256_hex(canonical_body.as_bytes()));
    if payload_digest != expected_payload_digest {
        return Err(format!(
            "POLICY_PAYLOAD_DIGEST_MISMATCH: {payload_digest} != {expected_payload_digest}"
        ));
    }

    // Verify Ed25519 signature against out-of-workspace trusted key store.
    let store = load_trust_keys(&real_trust)?;
    let role_keys = if signer_role == "owner" {
        &store.owner_keys
    } else {
        &store.engine_keys
    };
    let Some(pub_hex) = role_keys.get(&signer_key_id) else {
        return Err(format!(
            "UNTRUSTED_SIGNER_KEY_ID: '{signer_key_id}' not registered for role '{signer_role}'"
        ));
    };
    let sig_ok = verify_ed25519_hex(
        pub_hex,
        payload_digest.as_bytes(),
        sig_ed25519,
        Some(POLICY_GENERATION_SIG_DOMAIN),
    )?;
    if !sig_ok {
        return Err("INVALID_POLICY_GENERATION_SIGNATURE".to_string());
    }

    // Dual-key invariant (I2): relax / rollback MUST be signed by `owner` role.
    if action_class != "tighten" && signer_role != "owner" {
        return Err(format!(
            "DUAL_KEY_VIOLATION: action_class '{action_class}' requires owner signature"
        ));
    }

    // Anti-rollback, hash chain, & protected floor invariant (I1, I9).
    let loaded_hwm = load_hwm(&real_trust)?;
    if let Some(ref hwm) = loaded_hwm {
        if generation < hwm.min_generation {
            return Err(format!(
                "ROLLBACK_REJECTED: generation {generation} < high-water mark {}",
                hwm.min_generation
            ));
        }
        if generation == hwm.min_generation
            && !hwm.last_digest.is_empty()
            && payload_digest != hwm.last_digest
        {
            return Err("ROLLBACK_DIGEST_MISMATCH: equivocation at same generation".to_string());
        }
        if generation > hwm.min_generation
            && !hwm.last_digest.is_empty()
            && !(signer_role == "owner" && action_class == "rollback")
            && parent_digest != hwm.last_digest
        {
            return Err(format!(
                "PARENT_DIGEST_CHAIN_BROKEN: parent_digest '{parent_digest}' != hwm.last_digest '{}'",
                hwm.last_digest
            ));
        }
        if !hwm.protected_floor_digest.is_empty()
            && protected_floor_digest != hwm.protected_floor_digest
            && signer_role != "owner"
        {
            return Err(
                "PROTECTED_FLOOR_VIOLATION: engine key cannot alter protected_floor_digest".to_string(),
            );
        }
    }

    let rules_arr = obj
        .get("rules")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "PolicyGeneration rules must be a JSON array".to_string())?;
    let mut rule_manifest_lines = Vec::with_capacity(rules_arr.len());
    let mut entries = Vec::with_capacity(rules_arr.len());
    let mut new_rules_map: BTreeMap<String, (RuleStage, String)> = BTreeMap::new();

    for item in rules_arr {
        let r_obj = item
            .as_object()
            .ok_or_else(|| "Each PolicyGeneration rule entry must be a JSON object".to_string())?;
        let rid = r_obj
            .get("rule_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "PolicyGeneration rule missing rule_id".to_string())?;
        let stage_str = r_obj.get("stage").and_then(|v| v.as_str()).unwrap_or("ENFORCED");
        let stage = parse_stage(stage_str)?;
        let expected_rhash = r_obj
            .get("rule_hash")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "PolicyGeneration rule missing rule_hash".to_string())?;
        let ir_val = r_obj
            .get("rule_ir")
            .ok_or_else(|| "PolicyGeneration rule missing rule_ir object".to_string())?;
        let ir_map = ir_val
            .as_object()
            .ok_or_else(|| "PolicyGeneration rule_ir must be JSON object".to_string())?;
        let ir_json = ir_val.to_canonical_json();
        let computed_ir_hash = compute_rule_ir_canonical_hash(ir_map)?;
        if computed_ir_hash != expected_rhash {
            return Err(format!("Rule '{rid}' rule_hash mismatch in PolicyGeneration"));
        }
        let compiled = compile_rule_ir_strict(&ir_json)?;
        if compiled.rule_id != rid {
            return Err(format!("Rule wrapper id '{rid}' != compiled rule_id '{}'", compiled.rule_id));
        }
        new_rules_map.insert(rid.to_string(), (stage, expected_rhash.to_string()));
        rule_manifest_lines.push(format!("{rid}|{}|{expected_rhash}", stage.as_str()));
        DynamicRuleRegistry::push_entry(&mut entries, DynamicRuleEntry::from_compiled_ir_with_stage(compiled, stage))?;
    }

    // Tighten monotonicity invariant: engine `tighten` cannot drop, demote, or alter active blocking rules.
    if action_class == "tighten" {
        if let Some(ref hwm) = loaded_hwm {
            if generation > hwm.min_generation {
                let stage_rank = |st: RuleStage| -> u8 {
                    match st {
                        RuleStage::Shadow => 0,
                        RuleStage::Canary => 1,
                        RuleStage::Enforced => 2,
                    }
                };
                for (prev_rid, (prev_stage, prev_hash)) in &hwm.active_rules {
                    if !prev_stage.blocks_host() {
                        continue;
                    }
                    let Some((new_stage, new_hash)) = new_rules_map.get(prev_rid) else {
                        return Err(format!(
                            "TIGHTEN_MONOTONICITY_VIOLATION: active blocking rule '{prev_rid}' missing from tighten generation {generation}"
                        ));
                    };
                    if stage_rank(*new_stage) < stage_rank(*prev_stage) || new_hash != prev_hash {
                        return Err(format!(
                            "TIGHTEN_MONOTONICITY_VIOLATION: engine tighten cannot demote or mutate blocking rule '{prev_rid}'"
                        ));
                    }
                }
            }
        }
    }

    let expected_root = compute_rules_merkle_root(&rule_manifest_lines);
    if rules_merkle_root != expected_root {
        return Err(format!(
            "RULES_MERKLE_ROOT_MISMATCH: {rules_merkle_root} != {expected_root}"
        ));
    }

    let registry = DynamicRuleRegistry::build_from_entries(entries)?;
    Ok(VerifiedPolicyGeneration {
        generation,
        parent_digest,
        protected_floor_digest,
        action_class,
        signer_role,
        signer_key_id,
        payload_digest,
        rules_merkle_root,
        registry,
    })
}

pub fn verify_and_compile_policy_generation_file(
    bundle_path: &Path,
    trust_dir: &Path,
    workspace_root: &Path,
    enforce_freeze: bool,
) -> Result<VerifiedPolicyGeneration, String> {
    let raw = read_regular_file_fd_verified(bundle_path, MAX_POLICY_BUNDLE_BYTES)?;
    verify_and_compile_policy_generation_str(&raw, trust_dir, workspace_root, enforce_freeze)
}
