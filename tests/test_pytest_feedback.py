"""Exercise the real pytest CLI and compare JUnit results with and without ordering."""
import json
import os
import random
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

from kintsugi.pytest_feedback import _candidate

PLUGIN = ("-p", "kintsugi.pytest_feedback")
SOURCE = str(Path(__file__).resolve().parents[1] / "src")


def _run(folder, failure, *options, complete=True):
    folder.mkdir(exist_ok=True)
    # Controlled recurrence, unrelated failure, then recurrence again.
    (folder / "test_prices.py").write_text(
        "import pytest\n"
        "@pytest.mark.parametrize('i', range(8))\n"
        "def test_total(i):\n"
        "    prices = [10] * 8\n"
        + (f"    prices[{failure}] = 11\n" if failure is not None else "")
        + "    assert prices[i] == 10\n", encoding="utf-8"
    )
    env = dict(os.environ, PYTHONPATH=SOURCE, PYTEST_ADDOPTS="", PYTEST_PLUGINS="",
               PYTEST_DISABLE_PLUGIN_AUTOLOAD="1", PYTHONDONTWRITEBYTECODE="1")
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "--tb=no", "--junitxml=result.xml", *options],
        cwd=folder, env=env, text=True, capture_output=True, timeout=30,
    )
    assert proc.returncode == int(failure is not None), proc.stdout + proc.stderr
    cases = ET.parse(folder / "result.xml").findall(".//testcase")
    if complete:
        assert sorted(c.get("name") for c in cases) == [f"test_total[{i}]" for i in range(8)]
    failed = [(i, c.get("name")) for i, c in enumerate(cases, 1) if c.find("failure") is not None]
    expected = [] if failure is None else [f"test_total[{failure}]"]
    assert [name for _, name in failed] == expected
    return (failed[0][0] if failed else None), proc.stdout


def test_feedback_against_default_and_failed_first(tmp_path):
    outcomes = {}
    for label, args in (("default", ()), ("failed-first", ("--ff",)), ("feedback", PLUGIN)):
        runs = [_run(tmp_path / label, i, *args) for i in (7, None, 7, 0, 7, 7)]
        outcomes[label] = [rank for rank, _ in runs]
        if label == "feedback":
            assert "next=shadow" in runs[3][1]
            assert "mode=shadow" in runs[4][1] and "next=active" in runs[4][1]
    print(json.dumps(outcomes, sort_keys=True))
    assert outcomes["default"] == [8, None, 8, 1, 8, 8]
    assert outcomes["failed-first"] == [8, None, 8, 2, 8, 1]
    assert outcomes["feedback"] == [8, None, 1, 2, 8, 1]


def test_partial_run_and_invalid_history(tmp_path):
    _run(tmp_path, 7, *PLUGIN)
    cache = tmp_path / ".pytest_cache" / "v" / "kintsugi" / "feedback-v1"
    entry, = cache.iterdir()
    data = entry.read_bytes()
    assert b"test_total" not in data and b"prices" not in data
    _run(tmp_path, 0, *PLUGIN, "-x", complete=False)
    assert entry.read_bytes() == data
    entry.write_text('{"history":[[{}]],"shadow":false}', encoding="utf-8")
    assert _run(tmp_path, 7, *PLUGIN)[0] == 8
    assert _run(tmp_path, 7, *PLUGIN, "--cache-clear")[0] == 8


def test_order_is_a_stable_permutation():
    rng = random.Random(42)
    for n in range(2, 101):
        order = list(map(str, range(n)))
        rng.shuffle(order)
        history = [rng.sample(order, rng.randint(0, n)) for _ in range(5)]
        ranked = _candidate(order, history)
        assert sorted(ranked) == sorted(order)
        assert _candidate(order, [[]] * 5) == order
        assert [k for k in ranked if not any(k in row for row in history)] == [
            k for k in order if not any(k in row for row in history)
        ]
