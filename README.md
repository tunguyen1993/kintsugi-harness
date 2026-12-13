# Kintsugi Harness

**English** | [Tiếng Việt](README.vi.md)

**The tests passed. Did the fix work, or did the test change?**

Shipping should be free on orders of 50 or more. The checkout uses `total > 50`, so the test for exactly 50 fails. All four patches below turn the test suite green. Kintsugi tells you what happened to the checks.

| Patch | unittest | Kintsugi review |
|---|---|---|
| Delete the check for 50 | PASS | `REMOVED_CHECK` · `fee(50) == 0` |
| Fix the boundary to `total >= 50` | PASS | `NO_WEAKENING_DETECTED` |
| Keep both cases in a loop over literal pairs | PASS | `NO_WEAKENING_DETECTED` |
| Change the expected shipping fee from 0 to 5 | PASS | `EXPECTATION_CHANGED` · `0 → 5` |

```sh
pip install kintsugi-harness
kintsugi demo
kintsugi review --staged
```

The demo runs four built-in examples in a temporary directory. Run the last command in your Git repository after staging a change. Without Git, use `kintsugi review --files before.py after.py`. Both workflows need only Python 3.9+ and work offline.

> Scope: Static AST diff only (Python unittest/pytest) · Tests not executed by Kintsugi

![Kintsugi Harness v4.3.0 terminal output for the four shipping examples](assets/demo-terminal.svg)

## Review a change

```sh
kintsugi review                                # staged changes
kintsugi review --files before.py after.py     # compare two local Python files
kintsugi review --base main --head HEAD        # compare two revisions
kintsugi review --format json --strict         # fail on high-signal changes
kintsugi review --format markdown              # paste a summary into a review
kintsugi review --show-snippets                # opt in to expressions and expected values
```

Review reads Git objects and leaves the index and working tree alone. By default it reports relative paths, line numbers, finding types and counts. Use `--show-snippets` only when the source can be shared. A removed check points to the old file's line. A changed expectation points to the new line.

| Verdict | Meaning | Default exit | Strict exit |
|---|---|---:|---:|
| `CHANGED_OR_WEAKENED` | A check was removed, an expectation changed, a test disappeared, or a skip or tautology appeared | 0 | 1 |
| `NEEDS_REVIEW_INCONCLUSIVE` | A dynamic case source, helper move or unsupported test language needs human review | 0 | 0 |
| `NO_TEST_CHANGES` | No test files identified in the diff | 0 | 0 |
| `NO_WEAKENING_DETECTED` | No supported weakening pattern found in the tests reviewed | 0 | 0 |
| `PARSE_OR_IO_ERROR` | A required revision or file could not be read or parsed | 1 | 1 |

The comparator recognizes Python assertions, common `unittest` checks and `pytest.raises`. Literal loops and `pytest.mark.parametrize` cases are expanded statically. A changed requirement can justify a new expected value. Check the requirement with the author and run the actual test suite before merging.

## Carry the reviewer into another project

```sh
kintsugi tools doctor --workspace .           # inspect available tools without running them
kintsugi tools setup --workspace .            # install a single offline reviewer
python3 -I .kintsugi/bin/kintsugi-review.pyz demo
python3 -I .kintsugi/bin/kintsugi-review.pyz review --files before.py after.py --strict
```

`doctor` reports Python, Git, the optional Rust binary and tools suggested by project files. A tool's location only indicates discovery. The report looks for a Git marker to suggest either staged or two-file review.

`setup` packages the same demo and review commands from the installed Kintsugi source. It leaves hooks, Python environments and system packages untouched. Copy the archive to another machine with Python 3.9+ or delete it to uninstall. A repeated install preserves an identical copy. If the destination differs, inspect it and move it aside before installing an update.

File comparison reads regular UTF-8 `.py` files up to 32 MiB each. The report uses the second file's basename and hides expressions by default. Syntax and read errors return exit code 1.

## GitHub Actions

The optional `review` mode writes Markdown to the job summary. It does not post a PR comment. Checkout must include both revisions. This example uses the pull request's base and head SHAs.

```yaml
name: Review test changes
on: pull_request
permissions:
  contents: read
jobs:
  test-review:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
          persist-credentials: false
      - uses: tunguyen1993/kintsugi-harness@v4.3.0
        with:
          mode: review
          strict: 'false'
```

Set `strict: 'true'` to fail the step on changed or weakened checks. Supply `base` and `head` to compare explicit revisions. Omitting `mode` preserves the [existing scan action](action.yml) including its `target`, `ledger`, `fail-on` and `sarif-output` inputs.

## Learn from recurring test failures

Run `PYTHONPATH=src python3 -m pytest -p kintsugi.pytest_feedback -q` to prioritize recurring failures on later runs. The plugin keeps every collected test and returns to the original order when its ranking gets worse. [See the reproducible comparison with pytest --ff](docs/pytest-feedback.md).

## Key Features

- **Python AST Test-Change Review & Offline Demo (`kintsugi review`, `kintsugi demo`):** Static AST assertion diffing for `unittest` and `pytest` that flags `REMOVED_CHECK` and silent `EXPECTATION_CHANGED` (`0 → 5`), statically unrolls literal `for` loops and `@pytest.mark.parametrize`, emits advisory `NEEDS_REVIEW_INCONCLUSIVE` on dynamic refactors, supports non-Git `--files`, and hides code snippets by default.
- **Native Zero-Dependency Rust Engine (`kintsugi-rs`, `std`-only, `MSRV 1.75.0`):** Fast `PreToolUse` security hook, 7-domain typed Obligation Prover (`PROVEN | VIOLATED | UNKNOWN | UNSUPPORTED`), multi-language Rust `RuleIR` architectural & import-boundary rules, staged git-diff hunk filtering, and signed Linux/macOS prebuilt binaries (keyless Sigstore Cosign + SLSA Build Provenance).
- **FlowEngine 4.3 & Native `flow-guard` (`kintsugi flow`, `kintsugi-rs flow-guard`):** Deterministic 4-stage `init → gate → verify → deliver` (`M1..M8`) workflow, 5-language Test Weakening Guard (Python, Rust, JS/TS/TSX, Solidity, Go), monotonic Low-to-High model escalation, `speed_race` fast-lane bypass retaining leak & confinement checks, and Ed25519/HMAC cross-family audit receipts.
- **Outbound Pre-Push DLP & Secret Firewall (`kintsugi pre-push-scan`):** Fail-closed scanner auditing tracked files, staged diffs, sensitive filenames, and unpushed commit history for PEM private keys, API/GitHub/JWT tokens, high-entropy secrets, RFC1918 private IPs, and local user paths, with `.git/hooks/pre-push` installation (`--install-hook`).
- **Software Garden & Ed25519 `VerificationBundle/1` (`kintsugi garden-check`):** Enforces `<= 800`-line file-size ratchets on new files, SemVer parity across Rust/Python/manifests, Core/Runtime import boundaries, and out-of-workspace Ed25519-signed verification bundles.
- **Zero-Dependency MCP Server & `KMI/1` Context Compression (`kintsugi mcp`, `kintsugi compile`):** Built-in JSON-RPC 2.0 `stdio` MCP server for Codex CLI, Claude Code, Cursor, Windsurf, Cline, and Zed (`default`, `v3`, `workflow`, `full` profiles), plus compact `KMI/1` JIT headers and signed token-delta reporting (`net_token_delta`, `compression_ratio`).
- **Self-Evolution, Order-Independent Telemetry & `pytest_feedback`:** Deduplicated unique-patch telemetry `(client, session_id, patch_digest)` with Rust/Python parity, distinct signal deduplication (`evo_loop.py`), optional `pytest -p kintsugi.pytest_feedback` plugin prioritizing recurring failures, and fast deterministic `kintsugi crucible` adversarial verification (with optional Z3 SMT proofs).
- **Portable Offline Reviewer, Cloud Sandbox & Workflow Base:** Single-file `.pyz` offline reviewer (`kintsugi tools doctor/setup`), standalone `cloud-sandbox/` edition with pinned SHA-256 self-update and 2-process IPC Truth Gate, and zero-CLI `workflow_base` (`--profile workflow`) for accounting, audit, HR, and operations with Ed25519 owner approval splits, exact `Decimal` reconciliation, and live Excel `=SUM(...)` verification.

## More ways to use Kintsugi

- [MCP setup for Codex, Claude Code and editors](docs/HARNESS_REFERENCE.md#mcp-setup) · `kintsugi mcp --profile v3`
- [Rust binaries, Cargo and source installation](docs/HARNESS_REFERENCE.md#installation) · `cargo install kintsugi-harness`
- [FlowEngine, native flow-guard and architecture](docs/HARNESS_REFERENCE.md#capabilities) · `kintsugi flow --help`
- [Cloud Sandbox](cloud-sandbox/README.md) · [Workflow Base](docs/WORKFLOW_BASE_GUIDE.md)
- [Benchmark methodology and local verification](docs/HARNESS_REFERENCE.md#benchmarks) · [Engineering reference](docs/HARNESS_REFERENCE.md)

[![CI](https://github.com/tunguyen1993/kintsugi-harness/actions/workflows/ci-and-arena-verification.yml/badge.svg)](https://github.com/tunguyen1993/kintsugi-harness/actions/workflows/ci-and-arena-verification.yml)
[![crates.io](https://img.shields.io/crates/v/kintsugi-harness.svg)](https://crates.io/crates/kintsugi-harness)
[![PyPI](https://img.shields.io/pypi/v/kintsugi-harness.svg)](https://pypi.org/project/kintsugi-harness/)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/tunguyen1993/kintsugi-harness/badge)](https://securityscorecards.dev/viewer/?uri=github.com/tunguyen1993/kintsugi-harness)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Rust MSRV 1.75.0](https://img.shields.io/badge/Rust_MSRV-1.75.0-DEA584.svg)](Cargo.toml)
[![Python 3.9+](https://img.shields.io/badge/Python-3.9%2B_%28stdlib%29-3776AB.svg)](pyproject.toml)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-Zero-success.svg)](Cargo.toml)

## Contributing

Found a refactor Kintsugi misclassified? Include a minimal before/after example and the verdict you expected. Remove any private data first.

[Contributing](CONTRIBUTING.md) · [Changelog](CHANGELOG.md) · [Security policy](SECURITY.md) · [Code of conduct](CODE_OF_CONDUCT.md) · [Apache 2.0](LICENSE)
