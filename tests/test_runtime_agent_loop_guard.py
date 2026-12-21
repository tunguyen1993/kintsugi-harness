"""Unit & regression tests for kintsugi.runtime.agent_loop_guard (PLE v2.8 backport)."""

from __future__ import annotations

import pytest

import kintsugi
from kintsugi.pack_manifest import verify_core_import_boundary
from kintsugi.runtime import (
    CompactionHysteresis,
    SessionRuntimeScarLedger,
    VerifierStatus,
    build_leaked_tool_recovery_prompt,
    build_packaging_countdown_prompt,
    classify_verifier_verdict,
    compact_anthropic_history,
    compact_openai_history,
    compact_text_middle,
    estimate_message_tokens,
    has_leaked_tool_call,
    is_premature_exit,
    partition_tool_execution_batches,
    strict_utf8_replace,
)


def test_compact_text_middle_strict_length_and_one_pass_convergence() -> None:
    text = "X" * 5000
    out1 = compact_text_middle(text, 400)
    assert len(out1) <= 400
    assert compact_text_middle(out1, 400) == out1

    msgs = [
        {"role": "system", "content": "sys"},
        {"role": "user", "content": "u"},
        {"role": "tool", "tool_call_id": "t1", "content": text},
        {"role": "assistant", "content": "ok"},
        {"role": "user", "content": "next"},
    ]
    assert compact_openai_history(msgs, keep_recent_messages=2, target_tool_chars=400, aggressive=True) is True
    assert len(msgs[2]["content"]) <= 400
    assert compact_openai_history(msgs, keep_recent_messages=2, target_tool_chars=400, aggressive=True) is False


def test_compaction_hysteresis_cooldown_preserves_cache() -> None:
    h = CompactionHysteresis(token_threshold=85_000, cooldown_turns=8)
    assert h.should_proactive_compact(0, 90_000) is True
    h.record_compaction(0)
    for t in range(1, 8):
        assert h.should_proactive_compact(t, 120_000) is False
    assert h.should_proactive_compact(8, 120_000) is True


def test_openai_compaction_strips_old_reasoning_keeps_thought_signature() -> None:
    msgs = [
        {"role": "system", "content": "sys"},
        {"role": "user", "content": "task"},
        {
            "role": "assistant",
            "content": "",
            "reasoning_content": "R" * 4000,
            "extra_content": {"thought_signature": "sig_42"},
            "tool_calls": [{"id": "c1", "type": "function", "function": {"name": "bash", "arguments": "{}"}}],
        },
        {"role": "tool", "tool_call_id": "c1", "content": "A" * 3000},
        {"role": "assistant", "content": "recent", "reasoning_content": "keep"},
        {"role": "user", "content": "next"},
    ]
    assert estimate_message_tokens(msgs) > 1500
    assert compact_openai_history(msgs, keep_recent_messages=2, target_tool_chars=500) is True
    assert "reasoning_content" not in msgs[2]
    assert msgs[2]["extra_content"]["thought_signature"] == "sig_42"
    assert msgs[4]["reasoning_content"] == "keep"


def test_anthropic_compaction_preserves_tool_pairing() -> None:
    msgs = [{"role": "user", "content": "solve"}]
    for i in range(6):
        msgs.append({"role": "assistant", "content": [{"type": "tool_use", "id": f"id_{i}", "name": "bash", "input": {}}]})
        msgs.append({"role": "user", "content": [{"type": "tool_result", "tool_use_id": f"id_{i}", "content": "B" * 3000}]})
    assert compact_anthropic_history(msgs, keep_recent_messages=4, target_tool_chars=400) is True
    for i in range(6):
        assert msgs[2 + 2 * i]["content"][0]["tool_use_id"] == f"id_{i}"
    assert len(msgs[2]["content"][0]["content"]) <= 400
    assert len(msgs[-1]["content"][0]["content"]) == 3000


def test_leaked_tool_call_and_premature_exit_detection() -> None:
    giant = "Building now.<tool_call>bash\n" + ("print(1)\n" * 5000)
    assert has_leaked_tool_call(giant) is True
    assert is_premature_exit(giant, set_final=False, wrapping_up=False, turn=10, short_budget=False) is True
    assert is_premature_exit("Now I will inspect the PDF.", set_final=True, wrapping_up=False, turn=0, short_budget=False) is True
    assert is_premature_exit("# Verified Summary\n" + ("Result ok. " * 40), set_final=True, wrapping_up=False, turn=10, short_budget=False) is False
    assert "structured" in build_leaked_tool_recovery_prompt().lower()
    assert "10 turns" in build_packaging_countdown_prompt(10)


def test_partition_tool_execution_batches_serializes_mutations() -> None:
    calls = [
        {"name": "read_file", "id": 1},
        {"name": "inspect_image", "id": 2},
        {"name": "write_file", "id": 3},
        {"name": "bash", "id": 4},
        {"name": "read_file", "id": 5},
        {"name": "read_file", "id": 6},
    ]
    batches = partition_tool_execution_batches(calls, lambda c: c["name"])
    assert [(is_par, [c["id"] for c in grp]) for is_par, grp in batches] == [
        (True, [1, 2]),
        (False, [3]),
        (False, [4]),
        (True, [5, 6]),
    ]


def test_session_scar_ledger_monotonic_ids_and_error_signals() -> None:
    ledger = SessionRuntimeScarLedger(max_scars=3)
    ids = []
    for i in range(5):
        ledger.observe("bash", {"command": f"cmd_{i}"}, f"exit code 1\nboom {i}")
        ids.append(ledger._scars[ledger._order[-1]].scar_id)
    assert ids == ["RS-01", "RS-02", "RS-03", "RS-04", "RS-05"]
    assert ledger.is_failure("bash", "exit code -1\nkilled") is True
    assert ledger.is_failure("bash", "exit code 0 (TIMED OUT)\nstuck") is True
    # 2-Strike Pivot triggers on 2nd consecutive identical failure
    p1 = ledger.observe("bash", {"command": "pytest"}, "exit code 1\nAssertionError: x")
    p2 = ledger.observe("bash", {"command": "pytest"}, "exit code 1\nAssertionError: x")
    assert p1 is None and p2 is not None and "KINTSUGI_2STRIKE_PIVOT" in p2


def test_verifier_status_and_strict_utf8_replace() -> None:
    assert classify_verifier_verdict("PASS", has_remediation_budget=True) == VerifierStatus.PASS
    assert classify_verifier_verdict("", has_remediation_budget=True) == VerifierStatus.INCOMPLETE_EMPTY
    assert classify_verifier_verdict("CRITICAL: missing zip", has_remediation_budget=True) == VerifierStatus.DEFECTS
    assert classify_verifier_verdict("CRITICAL: missing zip", has_remediation_budget=False) == VerifierStatus.DEFECTS_SKIPPED_BUDGET

    out, count = strict_utf8_replace(b"hello world", "world", "kintsugi")
    assert out == b"hello kintsugi" and count == 1
    with pytest.raises(ValueError, match="not valid UTF-8"):
        strict_utf8_replace(b"hdr\xff\xfe\x80ftr", "hdr", "H")


def test_top_level_lazy_exports_and_core_boundary() -> None:
    assert kintsugi.CompactionHysteresis is CompactionHysteresis
    assert kintsugi.SessionRuntimeScarLedger is SessionRuntimeScarLedger
    assert kintsugi.partition_tool_execution_batches is partition_tool_execution_batches
    report = verify_core_import_boundary()
    assert report["ok"] is True, report
