"""Cross-agent Harness & Skill Compiler (Claude Code, Cursor, GitHub Copilot, Windsurf, Codex/AGENTS.md)."""

from __future__ import annotations

import json
import re
import warnings
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, Iterable, List, Sequence

from kintsugi.compressor import render_kmi_index, render_kml_corpus, scar_to_kml_wire
from kintsugi.models import GoldenScar
from kintsugi.shield import assert_not_symlink, atomic_write_json

BOUNDARY_START = "<!-- KINTSUGI:START -->"
BOUNDARY_END = "<!-- KINTSUGI:END -->"

_ROOT_TABLE_ROW_RE = re.compile(r"^\|\s*`([^`]+)`\s*\|\s*`([^`]+)`\s*\|\s*`([^`]+)`\s*\|\s*`([^`]+)`\s*\|$", re.MULTILINE)
_PSEUDOSCIENCE_LABELS = (
    "symplectic hamiltonian",
    "buckingham pi",
    "lakatosian cegis",
    "brier second-moment",
    "causal light-cone",
    "2nd law entropy",
    "synaptic merge",
    "shadow-clone",
    "topological",
    "homotopy",
    "bifurcation",
)


def is_executable_scar(scar: GoldenScar) -> bool:
    """Return True if `scar` has a concrete scanner enforcement primitive (regex_pattern or ast_rule)."""
    has_regex = bool(scar.regex_pattern and str(scar.regex_pattern).strip())
    has_ast = bool(scar.ast_rule and str(scar.ast_rule).strip())
    return has_regex or has_ast


def is_fixture_verified_scar(scar: GoldenScar) -> bool:
    """Return True if `scar` is executable AND its own `bad_code`/`good_code` fixtures pass fail-before/pass-after."""
    if not is_executable_scar(scar):
        return False
    bad_text = str(scar.bad_code or "").strip()
    good_text = str(scar.good_code or "").strip()
    if not bad_text or not good_text:
        return False
    from kintsugi.models import Severity
    from kintsugi.scanner import KintsugiScanner

    lang = "python"
    for item in (scar.languages or []):
        clean = str(item).strip().lower()
        if clean and clean != "*":
            lang = clean
            break
    scanner = KintsugiScanner([scar], min_severity=Severity.LOW, allow_inline_ignores=False)
    bad_hits = [
        f
        for f in scanner.scan_text(
            bad_text, file_path=f"fixture_bad.{lang}", language=lang, allow_inline_ignores=False
        )
        if f.scar_id == scar.id
    ]
    if not bad_hits:
        return False
    good_hits = [
        f
        for f in scanner.scan_text(
            good_text, file_path=f"fixture_good.{lang}", language=lang, allow_inline_ignores=False
        )
        if f.scar_id == scar.id
    ]
    return len(good_hits) == 0


def _upsert_bounded_section(existing_text: str, section_body: str) -> str:
    wrapped = f"{BOUNDARY_START}\n{section_body.rstrip()}\n{BOUNDARY_END}"
    pattern = re.compile(
        rf"{re.escape(BOUNDARY_START)}[\s\S]*?{re.escape(BOUNDARY_END)}",
        re.MULTILINE,
    )
    if pattern.search(existing_text):
        return pattern.sub(lambda _: wrapped, existing_text, count=1)
    trimmed = existing_text.rstrip()
    if not trimmed:
        return wrapped + "\n"
    return f"{trimmed}\n\n{wrapped}\n"


class SkillCompiler:
    """
    Compiles verified GoldenScars into portable, token-budgeted agent skill files
    and IDE governance configs across Claude Code, Cursor, Copilot, Windsurf, and Codex.
    """

    def __init__(
        self,
        scars: Sequence[GoldenScar],
        *,
        max_scars_in_root_doc: int = 10,
        compact_kmi: bool = False,
        executable_only_root: bool = True,
    ) -> None:
        self.scars = sorted(
            scars,
            key=lambda s: (-s.severity.rank, 0 if s.id.startswith("KS-") else 1, -s.hits, s.id),
        )
        self.max_scars_in_root_doc = max_scars_in_root_doc
        self.compact_kmi = compact_kmi
        self.executable_only_root = executable_only_root

    def _select_root_scars(self) -> List[GoldenScar]:
        if not self.executable_only_root:
            return list(self.scars[: self.max_scars_in_root_doc])
        non_pseudo = [
            s
            for s in self.scars
            if is_executable_scar(s)
            and not any(lbl in (s.title or "").lower() for lbl in _PSEUDOSCIENCE_LABELS)
        ]
        # Prefer fixture-verified scars first (especially KS-* rules with fail-before/pass-after proofs)
        verified = [s for s in non_pseudo if is_fixture_verified_scar(s)]
        candidates = verified if verified else non_pseudo
        if not candidates:
            candidates = list(self.scars)
        ks_candidates = [s for s in candidates if s.id.startswith("KS-")]
        other_candidates = [s for s in candidates if not s.id.startswith("KS-")]
        ordered = ks_candidates + other_candidates if ks_candidates else candidates

        selected: List[GoldenScar] = []
        # Reserve token budget <= 780 so @KML/1 root table always passes max_table_tokens=800
        running_chars = 160
        for s in ordered:
            if len(selected) >= self.max_scars_in_root_doc:
                break
            raw_title = str(s.title or "").replace("|", "\\|")
            disp_title = (raw_title[:68] + "...") if len(raw_title) > 71 else raw_title
            row_chars = len(f"| `{s.id}` | `{s.severity.value}` | `{s.category}` | `{disp_title}` |\n")
            if selected and (running_chars + row_chars + 3) // 4 > 780:
                break
            selected.append(s)
            running_chars += row_chars
        return selected

    @staticmethod
    def verify_prompt_integrity(
        rendered_markdown: str,
        scars: Sequence[GoldenScar],
        *,
        max_table_tokens: int = 800,
    ) -> Dict[str, Any]:
        """Verify every `@KML/1` root table row resolves to an executable scar and fits within token budget."""
        scar_by_id = {s.id: s for s in scars}
        rows = _ROOT_TABLE_ROW_RE.findall(rendered_markdown)
        unresolved: List[str] = []
        non_executable: List[str] = []
        pseudoscience_hits: List[str] = []

        for scar_id, _sev, _cat, title in rows:
            lower_title = title.lower()
            if any(lbl in lower_title for lbl in _PSEUDOSCIENCE_LABELS):
                pseudoscience_hits.append(scar_id)
            matched = scar_by_id.get(scar_id)
            if matched is None:
                unresolved.append(scar_id)
            elif not is_executable_scar(matched):
                non_executable.append(scar_id)

        table_lines = [
            ln
            for ln in rendered_markdown.splitlines()
            if ln.startswith("| `") or ln.startswith("## Kintsugi") or ln.startswith("> `@GATE:")
        ]
        table_text = "\n".join(table_lines)
        estimated_tokens = max(1, (len(table_text) + 3) // 4) if table_text else 0
        ok = (
            len(rows) > 0
            and not unresolved
            and not non_executable
            and not pseudoscience_hits
            and estimated_tokens <= max_table_tokens
        )
        return {
            "ok": ok,
            "row_count": len(rows),
            "unresolved_ids": unresolved,
            "non_executable_ids": non_executable,
            "pseudoscience_ids": pseudoscience_hits,
            "estimated_table_tokens": estimated_tokens,
            "max_table_tokens": max_table_tokens,
        }

    def render_root_governance_block(self) -> str:
        """Render KMI/1 ultra-low-token index or KML/1 Machine-Native Opcode Table."""
        if self.compact_kmi:
            return render_kmi_index(self.scars)
        top_scars = self._select_root_scars()
        lines = [
            "## Kintsugi Machine-Language Guardrail Index (`@KML/1`)",
            "",
            "> `@GATE: kintsugi scan --staged --fail-on HIGH | @CORPUS: .kintsugi/scars.kml | @SKILLS: .claude/skills/kintsugi-guardrails/SKILL.md`",
            "",
            "| ID | SEV | CAT | KML/1 Symbolic Opcode (`@OP/1`) |",
            "| :--- | :--- | :--- | :--- |",
        ]
        for s in top_scars:
            raw_title = str(s.title or "").replace("|", "\\|")
            disp_title = (raw_title[:68] + "...") if len(raw_title) > 71 else raw_title
            lines.append(f"| `{s.id}` | `{s.severity.value}` | `{s.category}` | `{disp_title}` |")
        if len(self.scars) > len(top_scars):
            omitted = len(self.scars) - len(top_scars)
            lines.append(
                f"\n*`@DEFERRED_RECORDS: +{omitted} in .kintsugi/scars.kml & .claude/skills/`*"
            )
        lines.extend(
            [
                "",
                "### `@GUIDE/1`, `@SWARM_DISPATCH/1`, `@DUAL_COUNCIL/1` & `@COMPACT/1` Machine-Native Execution Protocol",
                "",
                "```text",
                '@GUIDE/1[cmd="kintsugi guide \\"<question>\\"" | mcp="kintsugi_multi_model_guide"]',
                '@LICENSE/1[license="Apache-2.0" | all_features="UNLOCKED" | co_runners="1..5 local/BYOK" | council="up_to_6_BYOK_official_APIs"]',
                '@BYOK/1[store=".kintsugi/paid_council_pool.json(0600)" | add="kintsugi swarm --add-paid-key <openai_frontier|anthropic_opus|google_gemini_paid|deepseek_paid|openrouter_frontier> <KEY>" | status="--paid-council-status" | run="--co-run --free-runners 3 --paid-council"]',
                '@SWARM_DISPATCH/1[profile="UNLIMITED_LOCAL|HIGH_CONCURRENCY|STANDARD" | max_subagents=8 | auto_split=">=3_indep_or_120s" | step_cap="sub12,task25" | subagent_model="FRONTIER_HIGH(inherit|pro)" | forbid="flash,flash_lite" | matrix="kintsugi swarm --model-matrix" | plan_cmd="kintsugi swarm --swarm-plan \\"<task>\\""]',
                '@STEP_ECONOMICS/1[shell_target=">=60%" | subagent_cap=12 | task_cap=25 | fail_fast="2_strike_pivot" | cmd="kintsugi swarm --step-audit <path>"]',
                '@DUAL_COUNCIL/1[offline_local="100% offline deterministic AST/Rust/Ollama verification" | byok_frontier="User-supplied official API keys (OpenAI, Anthropic, Gemini, DeepSeek, OpenRouter)" | never_solo="@NEVER_SOLO_GATE/1(cross-verify critical paths)"]',
                '@HARNESS_HOT_RELOAD/1[hook="SessionStart/PreInvocation SHA-256 Digest Check" | idle_token_overhead=0 | domains="docs/domains/01..06_*.kml" | pr_guard="@OSS_PR_LIFECYCLE_GUARD/1(KS-EMP-062)"]',
                '@COMPACT/1[trigger="pressure>=70%_soft|>=85%_hard" | cmd="kintsugi compact --inject-agents" | mcp="kintsugi_compact_context" | preserve="@USER_INTENTS,@HARD_ANCHORS,@ERRORS_AND_FIXES" | out=".kintsugi/context_checkpoints/latest_checkpoint.{md,kml}"]',
                '@WORKFLOW_BUILDER/1[zero_cli="NEVER_ASK_END_USER_TO_RUN_CMD" | on_how_to_create="kintsugi_workflow_intake_guide" | on_files_dropped="kintsugi_workflow_intake_check(FAIL_CLOSED: STOP_AND_ASK_IF_MISSING_INPUT_OUTPUT_OCR_OR_RULES)" | on_edit="kintsugi_workflow_customize" | on_explicit_user_approval_only="kintsugi_workflow_confirm(approved=true)" | skill=".claude/skills/kintsugi-workflow-builder/SKILL.md"]',
                "```",
                "",
                "### 5-Pillar Autopoietic Evolution Creed (`@CREED/1` Machine-Native IR)",
                "",
                '> `@CREED/1[ver=2.1|axiom="MUTATE_OR_STALL: identical_input => identical_failure | TRY_ALL_PICK_BEST: no_new_way => select_best_tested"|p1=2_STRIKE_PIVOT|p2=2X_TOOL_SYNTH|p3=CRACK_TO_SCAR|p4=SELF_OVERWRITE|p5=TRY_ALL_PICK_BEST]`',
                "",
                "| Pillar | `@OP/1` Symbolic Gate | Agent Execution Law (English) |",
                "| :--- | :--- | :--- |",
                "| `P1:MUTATE` | `IF fail(path, n>=2) => KILL(root_assumption) && PIVOT(new_vector)` | Repeating a failed action is a system bug; mutating the approach is intelligence. If two attempts on the same path stall, that path is dead—destroy your root assumption, change the question, and pivot instead of forcing new problems into old tools. |",
                "| `P2:SYNTH` | `IF manual_workaround(count>=2) => SYNTHESIZE(cli_tool \\| skill_1step)` | A missing tool is not a blocker; it is a command to synthesize a new one. Any manual workaround executed twice must be distilled into a single-step reusable skill—solving the problem is survival; codifying the capability is evolution. |",
                "| `P3:SCAR` | `ON error_trace(bug) => FIX(bug) && CODIFY(rule -> extinct(bug_class))` | Every error trace is a blueprint for the next version. Fixing a bug is half the work; upgrading internal rules (`scars.kml` / `CM-*`) so that entire class of bug goes extinct is completion. Where a workflow breaks, forge a stronger capability. |",
                "| `P4:PRUNE` | `WHILE verbose(skill) \\|\\| faster_path_exists => OVERWRITE(yesterday_skill)` | Yesterday's skill is a stepping stone, not a monument. Working code is not the finish line—doubt your defaults, treat every current method as a rough draft, and overwrite fragile or verbose workflows whenever a cleaner, faster path exists. |",
                "| `P5:CONVERGE` | `TRY_ALL(ways) && IF no_new_way_left => PICK_BEST(fastest, cleanest, most_effective)` | Do not hesitate to try every possible way; to find the best approach, dare to test them all. If you have tried every way and no new path remains, do not get stuck—compare what you tested and pick the single most optimal one. |",
            ]
        )
        return "\n".join(lines)

    def render_multi_model_guide_skill(self) -> str:
        """Render `.claude/skills/kintsugi-multi-model-council/SKILL.md` in `@GUIDE/1` Machine-Native IR."""
        return (
            "---\n"
            "name: kintsugi-multi-model-council\n"
            'description: "Machine-Native Spec (@GUIDE/1 + @COMPACT/1) for Kintsugi Apache-2.0 Open-Source Multi-Model Co-Execution (BYOK Official Provider APIs + Offline Local Ollama) and Zero-Loss Anti-Overflow Compaction."\n'
            'tags: ["multi-model", "byok", "council", "onboarding", "user-guide", "anti-overflow", "compact"]\n'
            "---\n\n"
            "# `@GUIDE/1` & `@COMPACT/1` Machine-Native Skill Spec\n\n"
            "```text\n"
            '@DISPATCH[on_user_question="kintsugi guide \\"<user_question>\\"" | on_overflow="kintsugi compact --inject-agents"]\n'
            "@OPEN_SOURCE_MODES[\n"
            '  OFFLINE_LOCAL: "Apache-2.0 | 100% offline deterministic Rust/Python verification + local Ollama (http://127.0.0.1:11434/v1)"\n'
            '  BYOK_COUNCIL:  "Apache-2.0 | All features unlocked | up to 5 local/BYOK co-runners + 6 official BYOK provider seats"\n'
            "]\n"
            "@BYOK_COMMANDS[\n"
            '  store:  ".kintsugi/paid_council_pool.json (chmod 0600, local-only, masked)"\n'
            '  add:    "kintsugi swarm --add-paid-key <openai_frontier|anthropic_opus|xai_grok_paid|google_gemini_paid|deepseek_paid|openrouter_frontier> <API_KEY>"\n'
            '  status: "kintsugi swarm --paid-council-status"\n'
            '  exec:   "kintsugi swarm . --co-run --free-runners 3 --paid-council"\n'
            "]\n"
            "@COMPACT_PROTOCOL[\n"
            '  watermarks: "soft>=70% | hard>=85%"\n'
            '  strip:      "verbose_logs, polling_loops, superseded_reads, thinking_chaff"\n'
            '  preserve:   "@USER_INTENTS, @HARD_ANCHORS, @ERRORS_AND_FIXES"\n'
            '  commands:   "kintsugi compact --inject-agents | kintsugi compact --wire"\n'
            "]\n"
            "```\n"
        )

    def render_compact_skill_index(self, skill_name: str, description: str, scars: Sequence[GoldenScar]) -> str:
        """Render compact `<= 6 KB` Agent Skills SKILL.md pointing to CLI gates & `.kintsugi/scars.kml`."""
        all_tags = sorted({t for s in scars for t in s.tags})[:10]
        tags_yaml = ", ".join(f'"{t}"' for t in all_tags)
        kmi_wire = render_kmi_index(scars)
        lines = [
            "---",
            f"name: {skill_name}",
            f'description: "{description}"',
            f"tags: [{tags_yaml}]",
            "---",
            "",
            f"# {skill_name} (Compact Gate & `@KMI/1` Index · `{len(scars)}` Scars)",
            "",
            "Canonical corpus: `.kintsugi/scars.kml` · Signed policy: `.kintsugi/policy_generation.json`",
            "",
            "```bash",
            "kintsugi scan --staged --fail-on HIGH",
            "kintsugi verify --workspace . --trust-dir ~/.config/kintsugi/trust -- pytest -q",
            "kintsugi garden-check --workspace .",
            "```",
            "",
            "## `@KMI/1` Wire Index",
            "",
            "```text",
            kmi_wire.rstrip(),
            "```",
            "",
        ]
        rendered = "\n".join(lines)
        if len(rendered.encode("utf-8")) > 5800:
            header = "\n".join(lines[:15]) + "\n"
            tail_budget = max(200, 5600 - len(header.encode("utf-8")))
            wire_lines: List[str] = ["## `@KMI/1` Wire Index", "", "```text"]
            used = 0
            for ln in kmi_wire.splitlines():
                b = len(ln.encode("utf-8")) + 1
                if used + b > tail_budget:
                    wire_lines.append(f"... ({len(scars)} total rules; run `kintsugi explain <ID>` or read `.kintsugi/scars.kml`)")
                    break
                wire_lines.append(ln)
                used += b
            wire_lines.extend(["```", ""])
            rendered = header + "\n".join(wire_lines)
        return rendered

    def render_skill_markdown(self, skill_name: str, description: str, scars: Sequence[GoldenScar]) -> str:
        """Render an Agent Skills compliant SKILL.md in KML/1 Universal Agent Machine Language."""
        all_tags = sorted({t for s in scars for t in s.tags})[:10]
        tags_yaml = ", ".join(f'"{t}"' for t in all_tags)
        lines = [
            "---",
            f"name: {skill_name}",
            f'description: "{description}"',
            f"tags: [{tags_yaml}]",
            "# kintsugi: ignore-file (generated guardrail reference containing bad_code examples)",
            "---",
            "",
            f"# {skill_name} (`@KML/1` Machine-Native AST-IR)",
            "",
            "```bash",
            "kintsugi scan --staged --fail-on HIGH",
            "```",
            "",
            "## `@KML/1` Symbolic Guardrail Specifications (`NEG_AST => POS_AST`)",
            "",
        ]
        for scar in scars:
            lang_hint = scar.languages[0] if scar.languages else "text"
            lines.extend(
                [
                    f"### `{scar.id}` · `{scar.title}`",
                    f"- `@WIRE`: `{scar_to_kml_wire(scar)}`",
                    f"- `@TRAP`: `{scar.root_cause}`",
                    f"- `@LAW`: `{scar.rationale}`",
                    "",
                    "`@NEG_AST` (`❌ FORBIDDEN`):",
                    f"```{lang_hint}",
                    scar.bad_code.rstrip(),
                    "```",
                    "",
                    "`@POS_AST` (`✅ REQUIRED`):",
                    f"```{lang_hint}",
                    scar.good_code.rstrip(),
                    "```",
                    "",
                ]
            )
        return "\n".join(lines).rstrip() + "\n"

    def render_cursor_mdc(self) -> str:
        """Render `.cursor/rules/kintsugi-guardrails.mdc` for Cursor IDE."""
        body = self.render_root_governance_block()
        return (
            "---\n"
            "description: Kintsugi deterministic safety, security, and reliability guardrails\n"
            'globs: "**/*"\n'
            "alwaysApply: true\n"
            "---\n\n"
            f"{body}\n"
        )

    def render_copilot_instructions(self) -> str:
        """Render `.github/instructions/kintsugi-guardrails.instructions.md` for GitHub Copilot."""
        body = self.render_root_governance_block()
        return (
            "---\n"
            'applyTo: "**/*"\n'
            "---\n\n"
            f"{body}\n"
        )

    def render_windsurf_rules(self) -> str:
        """Render `.windsurfrules` governance block for Windsurf IDE."""
        return self.render_root_governance_block() + "\n"

    def compile_all(
        self,
        workspace_root: str | Path,
        *,
        targets: Iterable[str] = ("skills", "claude", "agents", "cursor"),
        compact_skills: bool = False,
    ) -> List[Path]:
        root = Path(workspace_root)
        target_set = {t.strip().lower() for t in targets}
        if "all" in target_set:
            target_set = {"skills", "claude", "agents", "cursor", "copilot", "windsurf"}
        written: List[Path] = []
        skill_renderer = self.render_compact_skill_index if (compact_skills or self.compact_kmi) else self.render_skill_markdown

        if "skills" in target_set:
            kml_file = root / ".kintsugi" / "scars.kml"
            kml_file.parent.mkdir(parents=True, exist_ok=True)
            kml_scars: Sequence[GoldenScar] = self.scars
            full_ledger_path = root / ".kintsugi" / "scars.json"
            if full_ledger_path.is_file():
                from kintsugi.ledger import ScarLedger

                full_ledger = ScarLedger(full_ledger_path)
                if len(full_ledger.scars) > len(self.scars):
                    kml_scars = full_ledger.scars
            kml_file.write_text(render_kml_corpus(kml_scars), encoding="utf-8")
            written.append(kml_file)

            master_skill = root / ".claude" / "skills" / "kintsugi-guardrails" / "SKILL.md"
            master_skill.parent.mkdir(parents=True, exist_ok=True)
            master_skill.write_text(
                skill_renderer(
                    "kintsugi-guardrails",
                    "Self-evolved security, reliability, and correctness guardrails enforced by Kintsugi AST/Regex scanner. Activate before editing code or running shell commands.",
                    self.scars,
                ),
                encoding="utf-8",
            )
            written.append(master_skill)

            guide_skill = root / ".claude" / "skills" / "kintsugi-multi-model-council" / "SKILL.md"
            guide_skill.parent.mkdir(parents=True, exist_ok=True)
            guide_skill.write_text(self.render_multi_model_guide_skill(), encoding="utf-8")
            written.append(guide_skill)

            guide_cmd = root / ".claude" / "commands" / "kintsugi-multi-model-council.md"
            guide_cmd.parent.mkdir(parents=True, exist_ok=True)
            guide_cmd.write_text(self.render_multi_model_guide_skill(), encoding="utf-8")
            written.append(guide_cmd)

            from kintsugi.workflow_base.intake import render_conversational_workflow_skill_md

            wf_skill_md = render_conversational_workflow_skill_md()
            wf_skill = root / ".claude" / "skills" / "kintsugi-workflow-builder" / "SKILL.md"
            wf_skill.parent.mkdir(parents=True, exist_ok=True)
            wf_skill.write_text(wf_skill_md, encoding="utf-8")
            written.append(wf_skill)

            wf_cmd = root / ".claude" / "commands" / "kintsugi-workflow-builder.md"
            wf_cmd.parent.mkdir(parents=True, exist_ok=True)
            wf_cmd.write_text(wf_skill_md, encoding="utf-8")
            written.append(wf_cmd)

            by_cat: Dict[str, List[GoldenScar]] = defaultdict(list)
            for scar in self.scars:
                slug_cat = re.sub(r"[^a-z0-9]+", "-", scar.category.lower()).strip("-") or "general"
                by_cat[slug_cat].append(scar)
            for cat, cat_scars in sorted(by_cat.items()):
                if len(cat_scars) < 2:
                    continue
                cat_skill = root / ".claude" / "skills" / f"kintsugi-{cat}" / "SKILL.md"
                cat_skill.parent.mkdir(parents=True, exist_ok=True)
                cat_skill.write_text(
                    skill_renderer(
                        f"kintsugi-{cat}",
                        f"Focused {cat} anti-patterns and verified code templates compiled by Kintsugi Harness.",
                        cat_scars,
                    ),
                    encoding="utf-8",
                )
                written.append(cat_skill)

        block = self.render_root_governance_block()

        if "claude" in target_set:
            claude_md = root / "CLAUDE.md"
            existing = claude_md.read_text(encoding="utf-8") if claude_md.exists() else "# CLAUDE.md\n"
            claude_md.write_text(_upsert_bounded_section(existing, block), encoding="utf-8")
            written.append(claude_md)

        if "agents" in target_set:
            agents_md = root / "AGENTS.md"
            existing = agents_md.read_text(encoding="utf-8") if agents_md.exists() else "# AGENTS.md\n"
            agents_md.write_text(_upsert_bounded_section(existing, block), encoding="utf-8")
            written.append(agents_md)

        if "cursor" in target_set:
            cursor_mdc = root / ".cursor" / "rules" / "kintsugi-guardrails.mdc"
            cursor_mdc.parent.mkdir(parents=True, exist_ok=True)
            cursor_mdc.write_text(self.render_cursor_mdc(), encoding="utf-8")
            written.append(cursor_mdc)

        if "copilot" in target_set:
            copilot_file = root / ".github" / "instructions" / "kintsugi-guardrails.instructions.md"
            copilot_file.parent.mkdir(parents=True, exist_ok=True)
            copilot_file.write_text(self.render_copilot_instructions(), encoding="utf-8")
            written.append(copilot_file)

        if "windsurf" in target_set:
            windsurf_path = root / ".windsurfrules"
            existing = windsurf_path.read_text(encoding="utf-8") if windsurf_path.exists() else ""
            windsurf_path.write_text(_upsert_bounded_section(existing, block), encoding="utf-8")
            written.append(windsurf_path)

        return written
