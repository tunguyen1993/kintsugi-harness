---
name: kintsugi-multi-model-council
description: "Machine-Native Spec (@GUIDE/1 + @COMPACT/1) for Kintsugi Apache-2.0 Open-Source Multi-Model Co-Execution (BYOK Official Provider APIs + Offline Local Ollama) and Zero-Loss Anti-Overflow Compaction."
tags: ["multi-model", "byok", "council", "onboarding", "user-guide", "anti-overflow", "compact"]
---

# `@GUIDE/1` & `@COMPACT/1` Machine-Native Skill Spec

```text
@DISPATCH[on_user_question="kintsugi guide \"<user_question>\"" | on_overflow="kintsugi compact --inject-agents"]
@OPEN_SOURCE_MODES[
  OFFLINE_LOCAL: "Apache-2.0 | 100% offline deterministic Rust/Python verification + local Ollama (http://127.0.0.1:11434/v1)"
  BYOK_COUNCIL:  "Apache-2.0 | All features unlocked | up to 5 local/BYOK co-runners + 6 official BYOK provider seats"
]
@BYOK_COMMANDS[
  store:  ".kintsugi/paid_council_pool.json (chmod 0600, local-only, masked)"
  add:    "kintsugi swarm --add-paid-key <openai_frontier|anthropic_opus|xai_grok_paid|google_gemini_paid|deepseek_paid|openrouter_frontier> <API_KEY>"
  status: "kintsugi swarm --paid-council-status"
  exec:   "kintsugi swarm . --co-run --free-runners 3 --paid-council"
]
@COMPACT_PROTOCOL[
  watermarks: "soft>=70% | hard>=85%"
  strip:      "verbose_logs, polling_loops, superseded_reads, thinking_chaff"
  preserve:   "@USER_INTENTS, @HARD_ANCHORS, @ERRORS_AND_FIXES"
  commands:   "kintsugi compact --inject-agents | kintsugi compact --wire"
]
```
