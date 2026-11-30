---
applyTo: "**/*"
---

## Kintsugi Machine-Language Guardrail Index (`@KML/1`)

> `@GATE: kintsugi scan --staged --fail-on HIGH | @CORPUS: .kintsugi/scars.kml | @SKILLS: .claude/skills/kintsugi-guardrails/SKILL.md`

| ID | SEV | CAT | KML/1 Symbolic Opcode (`@OP/1`) |
| :--- | :--- | :--- | :--- |
| `KL-HIGH-001` | `CRITICAL` | `ai-agents-mcp` | `No Unsupported Promotion Across Scopes or Evidence Types (Lakatosian CEGIS, 4-State Symbolic Path & Brier Second-Moment Guard)` |
| `KL-FIN-005` | `CRITICAL` | `fintech-web3` | `Deterministic Wallet Derivation & Closed-Loop Sign-Recover Gate` |
| `KL-MCP-007` | `CRITICAL` | `ai-agents-mcp` | `Covariance-Aware Equicorrelation BFT Merge (N_eff), Disjoint Scar Holdout & Alpha-Normalized AST Quotient` |
| `KL-CAP-001` | `CRITICAL` | `finance-capital` | `Zero-Advance-Fee Capital Guard: Reject any contract or opportunity requiring an upfront verification deposit` |
| `KL-MCP-006` | `CRITICAL` | `ai-agents-mcp` | `Shadow-Clone Parallel Epistemic Swarm & BFT Synaptic Merge (K=3f+1 Quorum)` |
| `KL-FIN-003` | `CRITICAL` | `fintech-web3` | `Atomic Ledger Locking (TOCTOU) & Symmetric Decimal Scaling Guard` |
| `KL-ML-003` | `CRITICAL` | `data-ml` | `Causal Light-Cone Non-Lookahead, 2nd Law Entropy & Compensated Floating-Point Guard` |
| `KL-CAP-002` | `CRITICAL` | `finance-capital` | `Anti-Martingale Position Sizing: Never double exposure after a losing trade or drawdown` |
| `KL-EPI-002` | `CRITICAL` | `research-epistemology` | `Symplectic Hamiltonian Integration & 1st Law Energy Conservation Guard` |
| `KL-FIN-004` | `CRITICAL` | `fintech-web3` | `Bind cryptographic signatures to (chainId, verifyingContract, nonce, deadline) and update vault shares before external calls` |
| `KL-EPI-003` | `CRITICAL` | `research-epistemology` | `Buckingham Pi Dimensional Homogeneity, Radian Conversion & Mass Continuity Guard` |
| `KL-ZTR-002` | `CRITICAL` | `security-zerotrust` | `Cross-Layer Path Seam Containment: Never concatenate unvalidated user filenames into open()` |
| `KL-ZTR-003` | `CRITICAL` | `security-zerotrust` | `Anti-Mass-Assignment Privilege Boundary: Never merge raw request dicts into user/account records` |
| `KL-API-002` | `CRITICAL` | `backend-api` | `Multi-Tenant Cache & Secondary Query Isolation: Always prefix cache keys with tenant_id` |
| `KL-ZTR-001` | `CRITICAL` | `security-zerotrust` | `Reject JWT verification calls that disable signature checking or allow alg='none'` |
| `KL-LEG-001` | `CRITICAL` | `legal-contracts` | `Contract Liability Cap: Never sign agreements with uncapped consequential damages or unilateral indemnity` |
| `KL-LEG-002` | `CRITICAL` | `legal-contracts` | `Background IP Retention: Carve out pre-existing tools, frameworks, and harnesses from client IP assignment clauses` |
| `KL-SEC-001` | `CRITICAL` | `data-ml` | `Require weights_only=True in PyTorch torch.load() to block pickle RCE` |

*`@DEFERRED_RECORDS: +39 in .kintsugi/scars.kml & .claude/skills/`*

### `@GUIDE/1`, `@SWARM_DISPATCH/1`, `@DUAL_COUNCIL/1` & `@COMPACT/1` Machine-Native Execution Protocol

```text
@GUIDE/1[cmd="kintsugi guide \"<question>\"" | mcp="kintsugi_multi_model_guide"]
@LICENSE/1[license="Apache-2.0" | all_features="UNLOCKED" | co_runners="1..5 local/BYOK" | council="up_to_6_BYOK_official_APIs"]
@BYOK/1[store=".kintsugi/paid_council_pool.json(0600)" | add="kintsugi swarm --add-paid-key <openai_frontier|anthropic_opus|google_gemini_paid|deepseek_paid|openrouter_frontier> <KEY>" | status="--paid-council-status" | run="--co-run --free-runners 3 --paid-council"]
@SWARM_DISPATCH/1[profile="UNLIMITED_LOCAL|HIGH_CONCURRENCY|STANDARD" | max_subagents=8 | auto_split=">=3_indep_or_120s" | step_cap="sub12,task25" | subagent_model="FRONTIER_HIGH(inherit|pro)" | forbid="flash,flash_lite" | matrix="kintsugi swarm --model-matrix" | plan_cmd="kintsugi swarm --swarm-plan \"<task>\""]
@STEP_ECONOMICS/1[shell_target=">=60%" | subagent_cap=12 | task_cap=25 | fail_fast="2_strike_pivot" | cmd="kintsugi swarm --step-audit <path>"]
@DUAL_COUNCIL/1[offline_local="100% offline deterministic AST/Rust/Ollama verification" | byok_frontier="User-supplied official API keys (OpenAI, Anthropic, Gemini, DeepSeek, OpenRouter)" | never_solo="@NEVER_SOLO_GATE/1(cross-verify critical paths)"]
@HARNESS_HOT_RELOAD/1[hook="SessionStart/PreInvocation SHA-256 Digest Check" | idle_token_overhead=0 | domains="docs/domains/01..06_*.kml" | pr_guard="@OSS_PR_LIFECYCLE_GUARD/1(KS-EMP-062)"]
@COMPACT/1[trigger="pressure>=70%_soft|>=85%_hard" | cmd="kintsugi compact --inject-agents" | mcp="kintsugi_compact_context" | preserve="@USER_INTENTS,@HARD_ANCHORS,@ERRORS_AND_FIXES" | out=".kintsugi/context_checkpoints/latest_checkpoint.{md,kml}"]
@WORKFLOW_BUILDER/1[zero_cli="NEVER_ASK_END_USER_TO_RUN_CMD" | on_how_to_create="kintsugi_workflow_intake_guide" | on_files_dropped="kintsugi_workflow_intake_check(FAIL_CLOSED: STOP_AND_ASK_IF_MISSING_INPUT_OUTPUT_OCR_OR_RULES)" | on_edit="kintsugi_workflow_customize" | on_explicit_user_approval_only="kintsugi_workflow_confirm(approved=true)" | skill=".claude/skills/kintsugi-workflow-builder/SKILL.md"]
```

### 5-Pillar Autopoietic Evolution Creed (`@CREED/1` Machine-Native IR)

> `@CREED/1[ver=2.1|axiom="MUTATE_OR_STALL: identical_input => identical_failure | TRY_ALL_PICK_BEST: no_new_way => select_best_tested"|p1=2_STRIKE_PIVOT|p2=2X_TOOL_SYNTH|p3=CRACK_TO_SCAR|p4=SELF_OVERWRITE|p5=TRY_ALL_PICK_BEST]`

| Pillar | `@OP/1` Symbolic Gate | Agent Execution Law (English) |
| :--- | :--- | :--- |
| `P1:MUTATE` | `IF fail(path, n>=2) => KILL(root_assumption) && PIVOT(new_vector)` | Repeating a failed action is a system bug; mutating the approach is intelligence. If two attempts on the same path stall, that path is dead—destroy your root assumption, change the question, and pivot instead of forcing new problems into old tools. |
| `P2:SYNTH` | `IF manual_workaround(count>=2) => SYNTHESIZE(cli_tool \| skill_1step)` | A missing tool is not a blocker; it is a command to synthesize a new one. Any manual workaround executed twice must be distilled into a single-step reusable skill—solving the problem is survival; codifying the capability is evolution. |
| `P3:SCAR` | `ON error_trace(bug) => FIX(bug) && CODIFY(rule -> extinct(bug_class))` | Every error trace is a blueprint for the next version. Fixing a bug is half the work; upgrading internal rules (`scars.kml` / `CM-*`) so that entire class of bug goes extinct is completion. Where a workflow breaks, forge a stronger capability. |
| `P4:PRUNE` | `WHILE verbose(skill) \|\| faster_path_exists => OVERWRITE(yesterday_skill)` | Yesterday's skill is a stepping stone, not a monument. Working code is not the finish line—doubt your defaults, treat every current method as a rough draft, and overwrite fragile or verbose workflows whenever a cleaner, faster path exists. |
| `P5:CONVERGE` | `TRY_ALL(ways) && IF no_new_way_left => PICK_BEST(fastest, cleanest, most_effective)` | Do not hesitate to try every possible way; to find the best approach, dare to test them all. If you have tried every way and no new path remains, do not get stuck—compare what you tested and pick the single most optimal one. |

<!-- KINTSUGI:START -->
## Kintsugi Machine-Language Guardrail Index (`@KML/1`)

> `@GATE: kintsugi scan --staged --fail-on HIGH | @CORPUS: .kintsugi/scars.kml | @SKILLS: .claude/skills/kintsugi-guardrails/SKILL.md`

| ID | SEV | CAT | KML/1 Symbolic Opcode (`@OP/1`) |
| :--- | :--- | :--- | :--- |
| `KS-001` | `CRITICAL` | `security` | `Hardcoded API credential or private key literal` |
| `KS-002` | `CRITICAL` | `safety` | `Destructive shell or irreversible git history wipe` |
| `KS-006` | `CRITICAL` | `security` | `Unsafe dynamic code execution or untrusted deserialization` |
| `KS-007` | `CRITICAL` | `security` | `Raw SQL string interpolation via f-string or format` |
| `KS-012` | `CRITICAL` | `security` | `Prompt-injection or system-override directive embedded in skill or f...` |
| `KS-014` | `CRITICAL` | `security` | `Global TLS certificate verification disabled in Node.js process` |
| `KS-017` | `CRITICAL` | `security` | `Direct OS shell execution via os.system or os.popen` |
| `KS-018` | `CRITICAL` | `security` | `PyTorch torch.load deserialization without weights_only=True` |

*`@DEFERRED_RECORDS: +16 in .kintsugi/scars.kml & .claude/skills/`*

### `@GUIDE/1`, `@SWARM_DISPATCH/1`, `@DUAL_COUNCIL/1` & `@COMPACT/1` Machine-Native Execution Protocol

```text
@GUIDE/1[cmd="kintsugi guide \"<question>\"" | mcp="kintsugi_multi_model_guide"]
@LICENSE/1[license="Apache-2.0" | all_features="UNLOCKED" | co_runners="1..5 local/BYOK" | council="up_to_6_BYOK_official_APIs"]
@BYOK/1[store=".kintsugi/paid_council_pool.json(0600)" | add="kintsugi swarm --add-paid-key <openai_frontier|anthropic_opus|google_gemini_paid|deepseek_paid|openrouter_frontier> <KEY>" | status="--paid-council-status" | run="--co-run --free-runners 3 --paid-council"]
@SWARM_DISPATCH/1[profile="UNLIMITED_LOCAL|HIGH_CONCURRENCY|STANDARD" | max_subagents=8 | auto_split=">=3_indep_or_120s" | step_cap="sub12,task25" | subagent_model="FRONTIER_HIGH(inherit|pro)" | forbid="flash,flash_lite" | matrix="kintsugi swarm --model-matrix" | plan_cmd="kintsugi swarm --swarm-plan \"<task>\""]
@STEP_ECONOMICS/1[shell_target=">=60%" | subagent_cap=12 | task_cap=25 | fail_fast="2_strike_pivot" | cmd="kintsugi swarm --step-audit <path>"]
@DUAL_COUNCIL/1[offline_local="100% offline deterministic AST/Rust/Ollama verification" | byok_frontier="User-supplied official API keys (OpenAI, Anthropic, Gemini, DeepSeek, OpenRouter)" | never_solo="@NEVER_SOLO_GATE/1(cross-verify critical paths)"]
@HARNESS_HOT_RELOAD/1[hook="SessionStart/PreInvocation SHA-256 Digest Check" | idle_token_overhead=0 | domains="docs/domains/01..06_*.kml" | pr_guard="@OSS_PR_LIFECYCLE_GUARD/1(KS-EMP-062)"]
@COMPACT/1[trigger="pressure>=70%_soft|>=85%_hard" | cmd="kintsugi compact --inject-agents" | mcp="kintsugi_compact_context" | preserve="@USER_INTENTS,@HARD_ANCHORS,@ERRORS_AND_FIXES" | out=".kintsugi/context_checkpoints/latest_checkpoint.{md,kml}"]
@WORKFLOW_BUILDER/1[zero_cli="NEVER_ASK_END_USER_TO_RUN_CMD" | on_how_to_create="kintsugi_workflow_intake_guide" | on_files_dropped="kintsugi_workflow_intake_check(FAIL_CLOSED: STOP_AND_ASK_IF_MISSING_INPUT_OUTPUT_OCR_OR_RULES)" | on_edit="kintsugi_workflow_customize" | on_explicit_user_approval_only="kintsugi_workflow_confirm(approved=true)" | skill=".claude/skills/kintsugi-workflow-builder/SKILL.md"]
```

### 5-Pillar Autopoietic Evolution Creed (`@CREED/1` Machine-Native IR)

> `@CREED/1[ver=2.1|axiom="MUTATE_OR_STALL: identical_input => identical_failure | TRY_ALL_PICK_BEST: no_new_way => select_best_tested"|p1=2_STRIKE_PIVOT|p2=2X_TOOL_SYNTH|p3=CRACK_TO_SCAR|p4=SELF_OVERWRITE|p5=TRY_ALL_PICK_BEST]`

| Pillar | `@OP/1` Symbolic Gate | Agent Execution Law (English) |
| :--- | :--- | :--- |
| `P1:MUTATE` | `IF fail(path, n>=2) => KILL(root_assumption) && PIVOT(new_vector)` | Repeating a failed action is a system bug; mutating the approach is intelligence. If two attempts on the same path stall, that path is dead—destroy your root assumption, change the question, and pivot instead of forcing new problems into old tools. |
| `P2:SYNTH` | `IF manual_workaround(count>=2) => SYNTHESIZE(cli_tool \| skill_1step)` | A missing tool is not a blocker; it is a command to synthesize a new one. Any manual workaround executed twice must be distilled into a single-step reusable skill—solving the problem is survival; codifying the capability is evolution. |
| `P3:SCAR` | `ON error_trace(bug) => FIX(bug) && CODIFY(rule -> extinct(bug_class))` | Every error trace is a blueprint for the next version. Fixing a bug is half the work; upgrading internal rules (`scars.kml` / `CM-*`) so that entire class of bug goes extinct is completion. Where a workflow breaks, forge a stronger capability. |
| `P4:PRUNE` | `WHILE verbose(skill) \|\| faster_path_exists => OVERWRITE(yesterday_skill)` | Yesterday's skill is a stepping stone, not a monument. Working code is not the finish line—doubt your defaults, treat every current method as a rough draft, and overwrite fragile or verbose workflows whenever a cleaner, faster path exists. |
| `P5:CONVERGE` | `TRY_ALL(ways) && IF no_new_way_left => PICK_BEST(fastest, cleanest, most_effective)` | Do not hesitate to try every possible way; to find the best approach, dare to test them all. If you have tried every way and no new path remains, do not get stuck—compare what you tested and pick the single most optimal one. |
<!-- KINTSUGI:END -->
