"""Offline regression tests for per-cycle signal accounting."""

from dataclasses import replace
from unittest.mock import patch

import pytest

from kintsugi.evolution import evo_loop
from kintsugi.evolution.signal_miner import EvolutionSignal


FIX = EvolutionSignal(
    sig_id="sum",
    kind="code_pair",
    evidence_ref="test:sum",
    family_id="arithmetic",
    pre_code="total = a - b",
    post_code="total = a + b",
    metadata={"tests": ["addition"]},
)


@pytest.mark.parametrize("limit", [0, 1])
def test_cycle_counts_only_distinct_inputs_reaching_synthesis(tmp_path, limit):
    variants = [FIX, replace(FIX, post_code="total = sum((a, b))"), replace(FIX, evidence_ref="test:other")]
    signals = [FIX, replace(FIX), *variants[1:]]
    with patch.object(evo_loop, "synthesize_rule_candidates", return_value=[]) as synthesize:
        report = evo_loop.run_evolution_cycle(
            tmp_path / "workspace", tmp_path / "trust", kintsugi_bin=tmp_path / "unused",
            signals=signals, max_new_rules=limit,
        )
    expected = variants if limit else []
    assert [call.args for call in synthesize.call_args_list] == [(s.pre_code, s.post_code) for s in expected]
    assert report["status"] == "NO_NEW_VERIFIED_CANDIDATES"
    assert report["signals_collected"] == len(signals)
    assert report["signals_inspected"] == len(expected)
    assert report["signals_skipped_duplicate"] == (1 if limit else 0)
    assert report["signals_skipped_limit"] == (0 if limit else len(signals))


def test_repeated_id_cannot_hide_invalid_evidence(tmp_path):
    with patch.object(evo_loop, "synthesize_rule_candidates", return_value=[]):
        with pytest.raises(ValueError, match="evidence_ref"):
            evo_loop.run_evolution_cycle(
                tmp_path / "workspace", tmp_path / "trust", kintsugi_bin=tmp_path / "unused",
                signals=[FIX, replace(FIX, evidence_ref="")],
            )
