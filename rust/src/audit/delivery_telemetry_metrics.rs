//! Per-client delivery rates and canonical replay of unique patch outcomes.

use super::{EfficacyRecord, EnvelopeTelemetryRecord, TelemetryStore, GATE_3_MIN_SESSIONS};
use crate::io_json::JsonObj;
use std::collections::{BTreeMap, BTreeSet};

struct Patch<'a> {
    at: u64,
    passed: Option<bool>,
    items: BTreeSet<&'a str>,
}

fn merge(previous: Option<bool>, passed: Option<bool>) -> Option<bool> {
    // False dominates true. A missing legacy verdict supplies no evidence.
    if previous == Some(false) {
        previous
    } else {
        passed.or(previous)
    }
}

// Remove represented trials once, retaining older counters and manual freezes.
fn remove_legacy_trial(base: &mut BTreeMap<String, EfficacyRecord>, item: &str, passed: bool) {
    let Some(rec) = base.get_mut(item) else {
        return;
    };
    if rec.trials <= 1 {
        if rec.frozen
            && !matches!(
                rec.freeze_reason.as_deref(),
                Some("two_strike_consecutive_losses" | "dead_scar_low_efficacy")
            )
        {
            rec.trials = 0;
            rec.wins = 0;
            rec.losses = 0;
            rec.consecutive_losses = 0;
        } else {
            base.remove(item);
        }
        return;
    }
    rec.trials -= 1;
    if (passed && rec.wins > 0) || (!passed && rec.losses == 0) {
        rec.wins = rec.wins.saturating_sub(1);
    } else {
        rec.losses = rec.losses.saturating_sub(1);
    }
    rec.consecutive_losses = rec.consecutive_losses.saturating_sub(1);
}

pub(super) fn rebuild_efficacy(store: &mut TelemetryStore, legacy: bool) {
    let mut patches = BTreeMap::new();
    for env in store.envelopes.values() {
        let digest = env.patch_digest.as_str();
        if !env.patch_bound || digest.trim().is_empty() {
            continue;
        }
        let key = (env.client.as_str(), env.session_id.as_str(), digest);
        let at = env.patch_bound_at_utc.unwrap_or(env.timestamp_utc);
        let patch = patches.entry(key).or_insert_with(|| Patch {
            at,
            passed: None,
            items: BTreeSet::new(),
        });
        patch.at = patch.at.min(at);
        patch.passed = merge(patch.passed, env.passed);
        // Any receipt can disprove success. Only IDs shown before the first patch get trials.
        if env.included_before_first_patch {
            patch.items.extend(
                env.capsule_ids
                    .iter()
                    .chain(&env.pitfall_ids)
                    .map(String::as_str),
            );
        }
    }
    let mut trials: Vec<_> = patches.into_iter().collect();
    trials.sort_unstable_by_key(|(key, patch)| (patch.at, *key));
    if legacy {
        store.efficacy_base = std::mem::take(&mut store.efficacy);
        for (_, patch) in trials.iter().rev() {
            for item in &patch.items {
                remove_legacy_trial(&mut store.efficacy_base, item, patch.passed == Some(true));
            }
        }
    }
    store.efficacy.clone_from(&store.efficacy_base);
    for ((client, session, digest), patch) in trials {
        for item in patch.items {
            store
                .applied_outcomes
                .insert(format!("{client}|{session}|{digest}|{item}"));
            let rec = store
                .efficacy
                .entry(item.to_string())
                .or_insert_with(|| EfficacyRecord::new(item.to_string()));
            rec.apply_outcome(patch.passed == Some(true));
        }
    }
}

fn rate(passed: usize, total: usize) -> String {
    let value = if total == 0 {
        0.0
    } else {
        passed as f64 / total as f64
    };
    format!("{value:.4}")
}

pub(super) fn client_report<'a>(
    client: &str,
    envelopes: impl Iterator<Item = &'a EnvelopeTelemetryRecord>,
) -> (usize, String) {
    let (mut sessions, mut included) = (BTreeSet::new(), BTreeSet::new());
    let (mut outcomes, mut first) = (BTreeMap::new(), BTreeMap::new());
    let (mut issued, mut bound, mut passed) = (0, 0, 0);
    for env in envelopes {
        issued += 1;
        let session = env.session_id.as_str();
        sessions.insert(session);
        if env.included_before_first_patch {
            included.insert(session);
        }
        if !env.patch_bound {
            continue;
        }

        bound += 1;
        let ok = env.passed == Some(true);
        passed += usize::from(ok);
        let digest = env.patch_digest.as_str();
        if digest.trim().is_empty() {
            continue;
        }
        let outcome = outcomes.entry((session, digest)).or_insert(None);
        *outcome = merge(*outcome, env.passed);

        // Prefer the recorded first binding. Legacy ties must not depend on JSON order.
        let at = env.patch_bound_at_utc;
        let order = (
            !env.first_patch,
            at.is_none(),
            at.unwrap_or(env.timestamp_utc),
            env.envelope_id.as_str(),
            digest,
        );
        let earliest = first.entry(session).or_insert(order);
        *earliest = (*earliest).min(order);
    }

    let unique_passed = outcomes.values().filter(|&&ok| ok == Some(true)).count();
    let first_passed = first
        .iter()
        .filter(|&(&session, order)| outcomes[&(session, order.4)] == Some(true))
        .count();
    let failed_sessions: BTreeSet<_> = outcomes
        .iter()
        .filter_map(|(&(session, _), &ok)| (ok != Some(true)).then_some(session))
        .collect();
    let total = sessions.len();
    let envelope_rate = rate(passed, bound);
    let report = JsonObj::with_capacity(512)
        .str("client", client)
        .usize("total_sessions", total)
        .usize("issued_count", issued)
        .usize("included_before_first_patch_count", included.len())
        .raw(
            "included_before_first_patch_rate",
            &rate(included.len(), total),
        )
        .usize("patch_bound_count", bound)
        .usize("patch_passed_count", passed)
        .raw("patch_pass_rate", &envelope_rate)
        .raw("envelope_pass_rate", &envelope_rate)
        .usize("unique_patch_count", outcomes.len())
        .usize("unique_patch_passed_count", unique_passed)
        .raw(
            "unique_patch_pass_rate",
            &rate(unique_passed, outcomes.len()),
        )
        .raw("first_patch_pass_rate", &rate(first_passed, first.len()))
        // Sessions without a valid patch remain in the denominator and cannot succeed.
        .raw(
            "session_success_rate",
            &rate(first.len() - failed_sessions.len(), total),
        )
        .bool("gate_3_min_10_sessions_met", total >= GATE_3_MIN_SESSIONS)
        .finish();
    (total, report)
}
