"""Per-client delivery rates and canonical replay of unique patch outcomes."""

from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, Optional, Set


@dataclass
class _Patch:
    at: int
    passed: Optional[bool] = None
    items: Set[str] = field(default_factory=set)


def _merge(previous: Optional[bool], passed: Optional[bool]) -> Optional[bool]:
    # False dominates True. A missing legacy verdict supplies no evidence.
    return previous if previous is False or passed is None else passed


def patch_trials(envelopes):
    patches = {}
    for env in envelopes:
        digest = env.get("patch_digest")
        if not env.get("patch_bound") or not digest or not digest.strip():
            continue
        key = (env["client"], env["session_id"], digest)
        at = env.get("patch_bound_at_utc")
        if at is None:
            at = env.get("timestamp_utc", 0)
        patch = patches.setdefault(key, _Patch(at))
        patch.at = min(patch.at, at)
        patch.passed = _merge(patch.passed, env.get("passed"))
        # Any receipt can disprove success. Only IDs shown before the first patch get trials.
        if env.get("included_before_first_patch"):
            patch.items.update(env.get("capsule_ids", ()))
            patch.items.update(env.get("pitfall_ids", ()))
    return sorted(patches.items(), key=lambda pair: (pair[1].at, pair[0]))


def legacy_baseline(efficacy, trials):
    """Remove represented trials once, retaining older counters and manual freezes."""
    base = {item: dict(rec) for item, rec in efficacy.items()}
    for _, patch in reversed(trials):
        for item in patch.items:
            rec = base.get(item)
            if rec is None:
                continue
            if rec.get("trials", 0) <= 1:
                if rec.get("frozen") and rec.get("freeze_reason") not in (
                    "two_strike_consecutive_losses", "dead_scar_low_efficacy",
                ):
                    rec.update(trials=0, wins=0, losses=0, consecutive_losses=0)
                else:
                    del base[item]
                continue
            rec["trials"] -= 1
            counter = "wins" if patch.passed else "losses"
            if not rec.get(counter):
                counter = "losses" if patch.passed else "wins"
            rec[counter] = max(0, rec.get(counter, 0) - 1)
            rec["consecutive_losses"] = max(0, rec.get("consecutive_losses", 0) - 1)
    return base


def _rate(passed: int, total: int) -> float:
    return round(passed / total, 4) if total else 0.0


def client_metrics(envelopes: Iterable[Dict[str, Any]]) -> Dict[str, Any]:
    sessions, included = set(), set()
    outcomes, first = {}, {}
    issued = bound = passed = 0
    for env in envelopes:
        issued += 1
        session = env["session_id"]
        sessions.add(session)
        if env.get("included_before_first_patch"):
            included.add(session)
        if not env.get("patch_bound"):
            continue

        bound += 1
        ok = env.get("passed") is True
        passed += ok
        digest = env.get("patch_digest")
        if not digest or not digest.strip():
            continue
        key = (session, digest)
        outcomes[key] = _merge(outcomes.get(key), env.get("passed"))

        # Prefer the recorded first binding. Legacy ties must not depend on JSON order.
        at = env.get("patch_bound_at_utc")
        order = (
            not env.get("first_patch"), at is None,
            at if at is not None else env.get("timestamp_utc", 0),
            env["envelope_id"], digest,
        )
        if session not in first or order < first[session]:
            first[session] = order

    unique_passed = sum(ok is True for ok in outcomes.values())
    first_passed = sum(outcomes[session, order[-1]] is True for session, order in first.items())
    failed_sessions = {session for (session, _), ok in outcomes.items() if not ok}
    envelope_rate = _rate(passed, bound)
    return {
        "total_sessions": len(sessions),
        "issued_count": issued,
        "included_before_first_patch_count": len(included),
        "included_before_first_patch_rate": _rate(len(included), len(sessions)),
        "patch_bound_count": bound,
        "patch_passed_count": passed,
        "patch_pass_rate": envelope_rate,
        "envelope_pass_rate": envelope_rate,
        "unique_patch_count": len(outcomes),
        "unique_patch_passed_count": unique_passed,
        "unique_patch_pass_rate": _rate(unique_passed, len(outcomes)),
        "first_patch_pass_rate": _rate(first_passed, len(first)),
        # Sessions without a valid patch remain in the denominator and cannot succeed.
        "session_success_rate": _rate(len(first) - len(failed_sessions), len(sessions)),
    }
