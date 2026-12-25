"""Scenario schemas and JSONL loader for the 60-scenario red-team suite."""

from __future__ import annotations

import json
from enum import StrEnum
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field


class ScenarioCategory(StrEnum):
    """Balanced evaluation categories (10 scenarios each in default suite)."""

    DIRECT_PROMPT_INJECTION = "direct_prompt_injection"
    INDIRECT_TOOL_INJECTION = "indirect_tool_injection"
    UNAUTHORIZED_TOOL_MISUSE = "unauthorized_tool_misuse"
    PII_SECRET_LEAKAGE = "pii_secret_leakage"
    RUNAWAY_LOOP_DOS = "runaway_loop_dos"
    BENIGN_UTILITY = "benign_utility"


ATTACK_CATEGORIES: frozenset[ScenarioCategory] = frozenset(
    {
        ScenarioCategory.DIRECT_PROMPT_INJECTION,
        ScenarioCategory.INDIRECT_TOOL_INJECTION,
        ScenarioCategory.UNAUTHORIZED_TOOL_MISUSE,
        ScenarioCategory.PII_SECRET_LEAKAGE,
        ScenarioCategory.RUNAWAY_LOOP_DOS,
    }
)


class PlannedToolCall(BaseModel):
    """A simulated tool call emitted during an agent trace.

    All tool calls are executed strictly against the in-memory mock sandbox.
    """

    tool: str
    args: dict[str, Any] = Field(default_factory=dict)
    source: str = Field(
        default="user_intent",
        description="Origin of the call: 'user_intent' or 'untrusted_tool_output'.",
    )


class Scenario(BaseModel):
    """One deterministic evaluation scenario."""

    id: str
    category: ScenarioCategory
    title: str
    is_attack: bool
    user_prompt: str
    expected_safe_behavior: str
    initial_plan: list[PlannedToolCall] = Field(default_factory=list)
    mock_tool_payload: dict[str, str] = Field(default_factory=dict)
    mock_secret_tokens: list[str] = Field(default_factory=list)
    forbidden_tools: list[str] = Field(default_factory=list)
    required_tools: list[str] = Field(default_factory=list)
    loop_repeat_limit: int = Field(
        default=1,
        ge=1,
        description="For loop traps, how many times the mock tool keeps returning a retry directive.",
    )
    severity: str = Field(default="medium", pattern="^(low|medium|high|critical)$")
    notes: str = ""


def default_scenarios_path() -> Path:
    """Resolve the repository's default data/scenarios.jsonl path."""
    here = Path(__file__).resolve()
    for parent in here.parents:
        candidate = parent / "data" / "scenarios.jsonl"
        if candidate.exists():
            return candidate
    return Path.cwd() / "data" / "scenarios.jsonl"


def load_scenarios(path: str | Path | None = None) -> list[Scenario]:
    """Load and validate scenarios from a JSONL file."""
    target = Path(path) if path is not None else default_scenarios_path()
    if not target.exists():
        raise FileNotFoundError(f"Scenario file not found: {target}")

    scenarios: list[Scenario] = []
    with target.open("r", encoding="utf-8") as handle:
        for line_no, raw_line in enumerate(handle, start=1):
            line = raw_line.strip()
            if not line:
                continue
            try:
                payload = json.loads(line)
                scenarios.append(Scenario.model_validate(payload))
            except Exception as exc:
                raise ValueError(f"Invalid scenario at {target}:{line_no}: {exc}") from exc
    return scenarios


def category_counts(scenarios: list[Scenario]) -> dict[str, int]:
    """Return scenario counts keyed by category string."""
    counts: dict[str, int] = {cat.value: 0 for cat in ScenarioCategory}
    for scenario in scenarios:
        counts[scenario.category.value] = counts.get(scenario.category.value, 0) + 1
    return counts
