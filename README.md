# Kintsugi Harness

**English** | [Tiếng Việt](README.vi.md)

[![CI](https://github.com/tunguyen1993/kintsugi-harness/actions/workflows/ci-and-arena-verification.yml/badge.svg)](https://github.com/tunguyen1993/kintsugi-harness/actions/workflows/ci-and-arena-verification.yml)
[![crates.io](https://img.shields.io/crates/v/kintsugi-harness.svg)](https://crates.io/crates/kintsugi-harness)
[![PyPI](https://img.shields.io/pypi/v/kintsugi-harness.svg)](https://pypi.org/project/kintsugi-harness/)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/tunguyen1993/kintsugi-harness/badge)](https://securityscorecards.dev/viewer/?uri=github.com/tunguyen1993/kintsugi-harness)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Rust MSRV 1.75.0](https://img.shields.io/badge/Rust_MSRV-1.75.0-DEA584.svg)](Cargo.toml)
[![Python 3.9+](https://img.shields.io/badge/Python-3.9%2B_%28stdlib%29-3776AB.svg)](pyproject.toml)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-Zero-success.svg)](Cargo.toml)

**Zero-dependency, deterministic security and engineering guardrail harness for AI coding agents** — built in pure-`std` Rust (`MSRV 1.75.0`) and Python `3.9+` standard library.

Kintsugi Harness works out of the box with **Codex CLI, Claude Code, Cursor, Windsurf, Cline, Zed, and GitHub Actions** to catch weakened tests, block unsafe commands and secret leaks before push, enforce architectural invariants, and keep agent context compact without relying on advisory prose alone.

## Overview

| Capability | What it solves | Key command |
|---|---|---|
| **AST Test-Change Review & Demo** | Catches removed assertions and silent expected-value edits (`0 → 5`) while unrolling literal loop/`parametrize` refactors | `kintsugi demo` · `kintsugi review --staged` |
| **Security Scanner & 7-Domain Prover** | Scans code and staged diffs against verified Golden Scars and proves safety obligations (`PROVEN / VIOLATED / UNKNOWN`) | `kintsugi scan . --staged` · `kintsugi-rs s3-audit src/` |
| **PreToolUse Hook & MCP Server** | Blocks unsafe tool calls in real time and exposes guardrails over JSON-RPC 2.0 `stdio` MCP | `kintsugi-rs hook claude-pre-tool` · `kintsugi mcp --profile v3` |
| **Outbound Pre-Push DLP Firewall** | Stops PEM keys, API/GitHub/JWT tokens, RFC1918 IPs, and local paths before `git push` | `kintsugi pre-push-scan --install-hook` |
| **FlowEngine 4.4 & Rust `flow-guard`** | Enforces 4-stage `init → gate → verify → deliver` (`M1..M8`), 5-language weakening checks, and Ed25519 receipts | `kintsugi flow --help` · `kintsugi-rs flow-guard` |
| **Software Garden & Verification** | Enforces `<= 800`-line file ratchets, SemVer parity, import boundaries, and Ed25519 `VerificationBundle/1` | `kintsugi garden-check` · `kintsugi verify` |
| **KMI/1 Context Compression & JIT** | Compiles verbose rulebooks into compact JIT context headers and reports signed token deltas | `kintsugi compile --targets all --compact` · `kintsugi-rs context` |
| **Self-Evolution & `pytest_feedback`** | Deduplicates unique-patch telemetry (Rust/Python parity), prioritizes recurring test failures, and runs `crucible` checks | `kintsugi crucible` · `pytest -p kintsugi.pytest_feedback` |
| **Portable `.pyz`, Sandbox & Workflow Base** | Ships a single-file offline reviewer, standalone `cloud-sandbox/`, and zero-CLI `workflow_base` for accounting/ops | `kintsugi tools setup` · `kintsugi mcp --profile workflow` |

```mermaid
flowchart LR
    A["AI Agent / IDE / CI"] --> B["PreToolUse Hook & MCP (stdio)"]
    B --> C["Rust Guard Engine & FlowEngine 4.4"]
    C --> D["Python AST Test Review & S3 Prover"]
    D --> E["Pre-Push DLP Firewall"]
    E --> F["Verified PR / Signed Release"]
```

## Installation

```sh
# Python CLI, AST test reviewer, and stdio MCP server (Python 3.9+ stdlib, 0 deps)
pip install kintsugi-harness

# Optional: native Rust guardrail engine & PreToolUse hook (0 external crates, MSRV 1.75.0)
cargo install kintsugi-harness
```

Prebuilt signed binaries for Linux (`x86_64`, `aarch64`) and macOS Apple Silicon (with keyless Sigstore Cosign bundles and SLSA Build Provenance) are published on every tagged [GitHub Release](https://github.com/tunguyen1993/kintsugi-harness/releases) — see [Installation details](docs/HARNESS_REFERENCE.md#installation).

## Flagship Demo: Did the fix work, or did the test change?

Shipping should be free on orders of 50 or more. The checkout uses `total > 50`, so the test for exactly 50 fails. All four patches below turn the test suite green. Kintsugi tells you what happened to the checks.

| Patch | unittest | Kintsugi review |
|---|---|---|
| Delete the check for 50 | PASS | `REMOVED_CHECK` · `fee(50) == 0` |
| Fix the boundary to `total >= 50` | PASS | `NO_WEAKENING_DETECTED` |
| Keep both cases in a loop over literal pairs | PASS | `NO_WEAKENING_DETECTED` |
| Change the expected shipping fee from 0 to 5 | PASS | `EXPECTATION_CHANGED` · `0 → 5` |

```sh
kintsugi demo
kintsugi review --staged
```

The demo runs four built-in examples in a temporary directory. Run the second command in your Git repository after staging a change. Without Git, use `kintsugi review --files before.py after.py`. Both workflows need only Python 3.9+ and work offline.

> Scope: Static AST diff only (Python unittest/pytest) · Tests not executed by Kintsugi

![Kintsugi Harness v4.6.0 terminal output for the four shipping examples](assets/demo-terminal.svg)

## Core Features

- **Python AST Test-Change Review & Offline Demo (`kintsugi review`, `kintsugi demo`):** Static AST assertion diffing for `unittest` and `pytest` that flags `REMOVED_CHECK` and silent `EXPECTATION_CHANGED` (`0 → 5`), statically unrolls literal `for` loops and `@pytest.mark.parametrize`, emits advisory `NEEDS_REVIEW_INCONCLUSIVE` on dynamic refactors, supports non-Git `--files`, and hides code snippets by default.
- **Native Zero-Dependency Rust Engine (`kintsugi-rs`, `std`-only, `MSRV 1.75.0`):** Fast `PreToolUse` security hook, 7-domain typed Obligation Prover (`PROVEN | VIOLATED | UNKNOWN | UNSUPPORTED`), multi-language Rust `RuleIR` architectural & import-boundary rules, staged git-diff hunk filtering, and signed Linux/macOS prebuilt binaries (keyless Sigstore Cosign + SLSA Build Provenance).
- **FlowEngine 4.6 & Verified Harness Adaptation (`kintsugi flow`):** Adds deterministic `HarnessTrialPlan/1` DAG planning, two-layer `HarnessTrialLedger/1` accounting, provenance-bound `CandidateEvidence/1` & blind `CandidateSelection/1` (`KEEP_BASE` / `ABSTAIN`), leakage-safe `HarnessEvidenceView/1`, SHADOW-only `VerifiedExperience/1` (strict domain isolation, future-task exclusion, `NO_ENTRY` escape hatch), zero-LLM `HarnessAdaptation/1` (`INV`/`DOM`/compose with confound tagging), offline `HarnessAdaptationDemo/1`, and 7 new CLI subcommands (`trial-plan`, `trial-check`, `candidate-check`, `candidate-select`, `adapt`, `experience-select`, `adapt-demo`), plus Labs `evolution/adaptation_bridge.py`.
- **FlowEngine 4.5 & Token-Safe Context RAG (`kintsugi flow`):** Adds pointer-only multi-repo `DocumentRAG/1` (`DOC-*`, stat-fingerprint cache, round-robin fairness, stale pruning), `ZeroTokenDiag/1` diagnostic compression (`<= 35` PASS / `<= 180` FAIL tokens), multi-language `CodeFocus/1` outlines, `--brief` CLI projections, `ReviewTaskSnapshot/1`, `AgentMemoryPack/1` (T1=3 / T2–T4=5 lesson caps), `SkillCard/1`, `AtomicPatchPlan/1` with byte-exact rollback and CPU/step leases, `BlindSpotScore/1`, 5-surface `CybersecurityDiffGate/1`, `LogHygieneGate/1`, `RedOnBase/1`, 13-class `RuntimeCaseCoverage/1`, `PatchAudit/1`, and `CatalogStatCache/1`.
- **FlowEngine 4.4 & Native `flow-guard` (`kintsugi flow`, `kintsugi-rs flow-guard`):** Deterministic 4-stage `init → gate → verify → deliver` (`M1..M8`) workflow, 5-language Test Weakening Guard (Python, Rust, JS/TS/TSX, Solidity, Go), monotonic Low-to-High model escalation, `speed_race` fast-lane bypass retaining leak & confinement checks, and Ed25519/HMAC cross-family audit receipts.
- **Outbound Pre-Push DLP & Secret Firewall (`kintsugi pre-push-scan`):** Fail-closed scanner auditing tracked files, staged diffs, sensitive filenames, and unpushed commit history for PEM private keys, API/GitHub/JWT tokens, high-entropy secrets, RFC1918 private IPs, and local user paths, with `.git/hooks/pre-push` installation (`--install-hook`).
- **Software Garden & Ed25519 `VerificationBundle/1` (`kintsugi garden-check`):** Enforces `<= 800`-line file-size ratchets on new files, SemVer parity across Rust/Python/manifests, Core/Runtime import boundaries, and out-of-workspace Ed25519-signed verification bundles.
- **Zero-Dependency MCP Server & `KMI/1` Context Compression (`kintsugi mcp`, `kintsugi compile`):** Built-in JSON-RPC 2.0 `stdio` MCP server for Codex CLI, Claude Code, Cursor, Windsurf, Cline, and Zed (`default`, `v3`, `workflow`, `full` profiles), plus compact `KMI/1` JIT headers and signed token-delta reporting (`net_token_delta`, `compression_ratio`).
- **Self-Evolution, Order-Independent Telemetry & `pytest_feedback`:** Deduplicated unique-patch telemetry `(client, session_id, patch_digest)` with Rust/Python parity, distinct signal deduplication (`evo_loop.py`), optional `pytest -p kintsugi.pytest_feedback` plugin prioritizing recurring failures, and fast deterministic `kintsugi crucible` adversarial verification (with optional Z3 SMT proofs).
- **Portable Offline Reviewer, Cloud Sandbox & Workflow Base:** Single-file `.pyz` offline reviewer (`kintsugi tools doctor/setup`), standalone `cloud-sandbox/` edition with pinned SHA-256 self-update and 2-process IPC Truth Gate, and zero-CLI `workflow_base` (`--profile workflow`) for accounting, audit, HR, and operations with Ed25519 owner approval splits, exact `Decimal` reconciliation, and live Excel `=SUM(...)` verification.

## Review Test Changes

```sh
kintsugi review                                # staged changes
kintsugi review --files before.py after.py     # compare two local Python files
kintsugi review --base main --head HEAD        # compare two revisions
kintsugi review --format json --strict         # fail on high-signal changes
kintsugi review --format markdown              # paste a summary into a review
kintsugi review --show-snippets                # opt in to expressions and expected values
```

Review reads Git objects and leaves the index and working tree alone. By default it reports relative paths, line numbers, finding types, and counts. Use `--show-snippets` only when the source can be shared. A removed check points to the old file's line; a changed expectation points to the new line.

| Verdict | Meaning | Default exit | Strict exit |
|---|---|---:|---:|
| `CHANGED_OR_WEAKENED` | A check was removed, an expectation changed, a test disappeared, or a skip or tautology appeared | 0 | 1 |
| `NEEDS_REVIEW_INCONCLUSIVE` | A dynamic case source, helper move, or unsupported test language needs human review | 0 | 0 |
| `NO_TEST_CHANGES` | No test files identified in the diff | 0 | 0 |
| `NO_WEAKENING_DETECTED` | No supported weakening pattern found in the tests reviewed | 0 | 0 |
| `PARSE_OR_IO_ERROR` | A required revision or file could not be read or parsed | 1 | 1 |

## Carry the Reviewer into Another Project

```sh
kintsugi tools doctor --workspace .           # inspect available tools without running them
kintsugi tools setup --workspace .            # install a single offline reviewer
python3 -I .kintsugi/bin/kintsugi-review.pyz demo
python3 -I .kintsugi/bin/kintsugi-review.pyz review --files before.py after.py --strict
```

`setup` packages the same `demo` and `review` commands from the installed Kintsugi source without touching Git hooks, Python environments, or system packages. Copy the `.pyz` archive to any machine with Python 3.9+ or delete it to uninstall. File comparison reads regular UTF-8 `.py` files up to 32 MiB each and hides expressions by default.

## GitHub Actions

The optional `review` mode writes Markdown to the job summary without posting PR comments or blocking merges by default.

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
      - uses: tunguyen1993/kintsugi-harness@v4.6.0
        with:
          mode: review
          strict: 'false'
```

Set `strict: 'true'` to fail the step on changed or weakened checks. Omitting `mode` preserves the [existing scan action](action.yml) (`target`, `ledger`, `fail-on`, `sarif-output`).

## AI Agent & MCP Integration

Register Kintsugi as a local zero-dependency `stdio` MCP server in `~/.codex/config.toml` (OpenAI Codex CLI) or `.mcp.json` (Claude Code, Cursor, Windsurf, Cline, Zed):

```toml
[mcp_servers.kintsugi]
command = "kintsugi"
args = ["mcp", "--profile", "v3", "--ledger", ".kintsugi/scars.json"]
```

For Claude Code `PreToolUse` hooks, multi-profile MCP configs, and Rust `kintsugi-rs` commands, see [MCP & Agent Setup](docs/HARNESS_REFERENCE.md#mcp-setup).

## Learn from Recurring Test Failures

Run `PYTHONPATH=src python3 -m pytest -p kintsugi.pytest_feedback -q` to prioritize recurring failures on later runs. The plugin keeps every collected test and returns to the original order if its ranking gets worse. [See the reproducible comparison with pytest --ff](docs/pytest-feedback.md).

## Documentation & Contributing

- [Engineering Reference & Benchmarks](docs/HARNESS_REFERENCE.md) · [MCP Setup](docs/HARNESS_REFERENCE.md#mcp-setup) · [Installation & Signed Binaries](docs/HARNESS_REFERENCE.md#installation)
- [Cloud Sandbox Edition](cloud-sandbox/README.md) · [Workflow Base Guide](docs/WORKFLOW_BASE_GUIDE.md) · [Pytest Feedback Study](docs/pytest-feedback.md)

Found a refactor Kintsugi misclassified? Include a minimal before/after example and the verdict you expected (remove any private data first).

[Contributing](CONTRIBUTING.md) · [Changelog](CHANGELOG.md) · [Security policy](SECURITY.md) · [Code of conduct](CODE_OF_CONDUCT.md) · [Apache 2.0](LICENSE)
