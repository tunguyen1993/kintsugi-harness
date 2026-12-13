# Learn which pytest checks to run first

Enable the plugin for one project by adding it to your test command. Use pytest 7.4 or newer in a checkout of this branch.

```sh
PYTHONPATH=src python3 -m pytest -p kintsugi.pytest_feedback -q
```

The first run keeps collection order. On later runs, tests that failed more often in the last five complete runs go first. The most recent failure breaks ties, followed by collection order. A passing run ages the history. Five clean runs clear it. The plugin never selects fewer tests or changes their outcomes.

The terminal prints the position of the first observed failure in the original and proposed orders. That comparison assumes outcomes are independent of ordering. A worse position puts the next run in **shadow** mode. In shadow mode pytest keeps the original order and measures the proposed order without applying it. A better position resumes prioritization on the following run. A tie keeps the current mode.

Only matching sets of node IDs share history. The plugin stores hashes of failed node IDs and a shadow flag in pytest's local cache. The hashes are identifiers, not encryption. No source code, failure text or model call is needed. Use pytest's `--cache-clear` to clear all pytest cache data, or omit the plugin to use normal pytest behavior.

Avoid this plugin for suites that require a specific order or rely on fixture grouping for performance. Incomplete runs do not train it. Duplicate node IDs, disabled cache, distributed workers, collection-only, last-failed, failed-first and new-first modes disable prioritization. Suites with more than 50,000 items are left alone.

## Reproduce the comparison

```sh
PYTHONPATH=src:tests python3 -m pytest -q -s tests/test_pytest_feedback.py tests/test_evo_signal_accounting.py
```

The comparison runs three separate pytest caches and collects real JUnit XML for each invocation. It uses eight parameterized checks and a controlled price mismatch. Every run must report all eight checks and exactly the expected failure, if any. Each cell below is the one-based failure position. The clean run has no failure.

| Mode | Last case fails | Clean | Last case recurs | First case fails | Last case recurs | Same failure |
|---|---:|---:|---:|---:|---:|---:|
| Default | 8 | — | 8 | 1 | 8 | 8 |
| pytest `--ff` | 8 | — | 8 | 2 | 8 | 1 |
| Kintsugi | 8 | — | 1 | 2 | 8 | 1 |

Kintsugi finds the returning failure seven checks earlier in round three. It loses one position to the default in round four, so round five uses the original order. The comparison measures position only. It makes no claim about wall time, compute cost or production failure rates.

To inspect the underlying pytest behavior, see the [cache and failed-first guide](https://docs.pytest.org/en/stable/how-to/cache.html) and [collection hook reference](https://docs.pytest.org/en/stable/reference/reference.html#pytest.hookspec.pytest_collection_modifyitems).

## Replay on the repository's own checks

The [base suite at efbf56f](https://github.com/tunguyen1993/kintsugi-harness/blob/efbf56fc18956806df55ec89d0ca97c43e8e10b4/tests/test_v42_software_garden_verify_bundle_and_arch_rules.py#L106-L159) checks version parity, file sizes and project structure. In a disposable checkout, we changed only the project version in pyproject.toml from 4.2.0 to 4.2.1, restored it, then repeated the change. The original test code stayed unchanged.

| Order | First mismatch | Restored | Returning mismatch |
|---|---:|---:|---:|
| Default | 3 of 3 | All passed | 3 of 3 |
| pytest --ff | 3 of 3 | All passed | 3 of 3 |
| Kintsugi | 3 of 3 | All passed | 1 of 3 |

These are actual failure positions from nine JUnit XML reports on Python 3.9.6 with pytest 8.4.2. This is an induced version mismatch, not a production incident. [Recorded orders, exit codes and input hashes](pytest-feedback-replay.json) are provided for comparison.

To reproduce, start from this branch with the package available through PYTHONPATH. Use a disposable checkout of the base commit as the working directory. Pass these three node IDs to pytest in this order.

```text
tests/test_v42_software_garden_verify_bundle_and_arch_rules.py::test_software_garden_ratchet_blocks_growth_and_new_bloat
tests/test_v42_software_garden_verify_bundle_and_arch_rules.py::test_software_garden_version_parity_and_boundaries_detect_drift
tests/test_v42_software_garden_verify_bundle_and_arch_rules.py::test_software_garden_passes_on_repo
```

Run each of the three modes with a fresh pytest cache, keeping that cache between the three rounds of the mode. Use no ordering options for default, `--ff` for failed-first, and `-p kintsugi.pytest_feedback` for Kintsugi. Set `PYTEST_DISABLE_PLUGIN_AUTOLOAD=1` and use `--junitxml=result.xml` to record each run separately. Read the position of the first failing testcase element in document order. The expected exits are 1, 0 and 1 in all three modes.

## Evolution cycle accounting

`kintsugi evo run` reports `signals_collected`, `signals_inspected`, `signals_skipped_duplicate` and `signals_skipped_limit`. The last three add up to the number collected. Validation runs before duplicate detection for each signal reached. Signals with different code, metadata or evidence remain independent even if they share an ID. Only identical records in one cycle are coalesced. This leaves publication, approval and rollback rules unchanged.

### Check the synthesis call count

With the release binary built, run the following from the checkout. This counts entries into the real synthesis function. It uses temporary workspaces, 999 copies of one arithmetic fix and one distinct fix sharing the ID. No rule is promoted by this input. On the [original loop](https://github.com/tunguyen1993/kintsugi-harness/blob/efbf56fc18956806df55ec89d0ca97c43e8e10b4/src/kintsugi/evolution/evo_loop.py#L197-L214), a limit of five resulted in 1,000 calls. On this branch it resulted in two. With a limit of zero both made zero calls, but only the new report counted zero inspections. This measures redundant work on a deliberately repetitive input. It does not estimate a speedup for typical repositories.

```sh
PYTHONPATH=src python3 - <<'PY'
from dataclasses import replace
from pathlib import Path
import sys
import tempfile
from kintsugi.evolution import evo_loop
from kintsugi.evolution.signal_miner import EvolutionSignal

fix = EvolutionSignal(sig_id="prices", kind="code_pair", evidence_ref="test:prices",
                      family_id="arithmetic", pre_code="total = price - tax",
                      post_code="total = price + tax")
batch = [replace(fix) for _ in range(999)] + [replace(fix, post_code="total = sum((price, tax))")]

def count(frame, event, arg):
    global calls
    if event == "call" and frame.f_code is evo_loop.synthesize_rule_candidates.__code__:
        calls += 1

for limit in (0, 5):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        workspace = root / "workspace"
        workspace.mkdir()
        calls = 0
        sys.setprofile(count)
        try:
            report = evo_loop.run_evolution_cycle(
                workspace, root / "trust", signals=batch, max_new_rules=limit,
                kintsugi_bin=Path("target/release/kintsugi-rs").resolve())
        finally:
            sys.setprofile(None)
        assert report["ok"] and report["promoted_count"] == 0
        print(limit, calls, report["signals_inspected"])
PY
```
