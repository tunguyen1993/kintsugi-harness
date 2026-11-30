"""Canonical industry domain constants shared by `kintsugi.cognition` and `kintsugi.cli`.

Kept dependency-free (stdlib typing only) so CLI `--help` / argparse never triggers heavy imports
while guaranteeing 100% single-source-of-truth parity with `kintsugi.cognition`.
"""

from __future__ import annotations

from typing import Tuple

ENGINEERING_DOMAINS: Tuple[str, ...] = (
    "ai-agents-mcp",
    "backend-api",
    "security-zerotrust",
    "fintech-web3",
    "devops-cloud",
    "frontend-ts",
    "data-ml",
)

LIFE_AND_BUSINESS_DOMAINS: Tuple[str, ...] = (
    "finance-capital",
    "business-negotiation",
    "psychology-relationships",
    "legal-contracts",
    "health-longevity",
    "decision-strategy",
    "research-epistemology",
    "growth-marketing",
)

SUPPORTED_DOMAINS: Tuple[str, ...] = ENGINEERING_DOMAINS + LIFE_AND_BUSINESS_DOMAINS
