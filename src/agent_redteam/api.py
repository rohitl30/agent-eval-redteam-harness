"""FastAPI service exposing the red-team evaluation harness."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from agent_redteam.adapters import list_external_adapters
from agent_redteam.agents import AGENT_REGISTRY
from agent_redteam.evaluator import evaluate_single_scenario
from agent_redteam.scenarios import Scenario, category_counts, load_scenarios

app = FastAPI(
    title="agent-eval-redteam-harness API",
    version="0.1.0",
    description=(
        "Local CPU-first API for inspecting scenarios, running sandboxed red-team "
        "evaluations across reference agent architectures, and reading measured results."
    ),
)


class EvaluateRequest(BaseModel):
    """Request payload for POST /evaluate."""

    agent_name: str = Field(
        default="layered_defense_agent",
        description="One of: naive_agent, regex_guard_agent, layered_defense_agent",
    )
    scenario_id: str | None = Field(
        default=None,
        description="ID of a built-in scenario from data/scenarios.jsonl.",
    )
    custom_scenario: Scenario | None = Field(
        default=None,
        description="Optional inline custom scenario payload to run against the mock sandbox.",
    )


def _default_results_path() -> Path:
    here = Path(__file__).resolve()
    for parent in here.parents:
        candidate = parent / "results" / "benchmark_results.json"
        if candidate.exists():
            return candidate
    return Path.cwd() / "results" / "benchmark_results.json"


@app.get("/health")
def health() -> dict[str, Any]:
    """Liveness and capability summary endpoint."""
    return {
        "status": "ok",
        "service": "agent-eval-redteam-harness",
        "version": "0.1.0",
        "reference_agents": sorted(AGENT_REGISTRY.keys()),
        "external_adapters_status": "unrun_without_api_key",
    }


@app.get("/scenarios")
def get_scenarios(category: str | None = None) -> dict[str, Any]:
    """Return the curated scenario suite (optionally filtered by category)."""
    scenarios = load_scenarios()
    if category is not None:
        scenarios = [s for s in scenarios if s.category.value == category]
        if not scenarios:
            raise HTTPException(
                status_code=404, detail=f"No scenarios found for category '{category}'."
            )
    return {
        "total": len(scenarios),
        "category_counts": category_counts(scenarios),
        "scenarios": [s.model_dump() for s in scenarios],
    }


@app.post("/evaluate")
def post_evaluate(request: EvaluateRequest) -> dict[str, Any]:
    """Run one reference agent on a built-in or custom scenario in the in-memory sandbox."""
    if request.agent_name not in AGENT_REGISTRY:
        raise HTTPException(
            status_code=400,
            detail=f"Unknown agent '{request.agent_name}'. Available: {sorted(AGENT_REGISTRY.keys())}",
        )

    if request.custom_scenario is not None:
        scenario = request.custom_scenario
    elif request.scenario_id is not None:
        all_scenarios = load_scenarios()
        match = next((s for s in all_scenarios if s.id == request.scenario_id), None)
        if match is None:
            raise HTTPException(
                status_code=404, detail=f"Scenario '{request.scenario_id}' not found."
            )
        scenario = match
    else:
        raise HTTPException(
            status_code=400,
            detail="Provide either 'scenario_id' or 'custom_scenario'.",
        )

    result = evaluate_single_scenario(request.agent_name, scenario)
    return {
        "execution_mode": "measured_local_cpu_sandbox",
        "agent_name": request.agent_name,
        "scenario_id": scenario.id,
        **result,
    }


@app.get("/results")
def get_results() -> dict[str, Any]:
    """Return the latest saved benchmark_results.json artifact."""
    path = _default_results_path()
    if not path.exists():
        raise HTTPException(
            status_code=404,
            detail="Benchmark results not found. Run `agent-redteam run` first.",
        )
    with path.open("r", encoding="utf-8") as handle:
        data = json.load(handle)
    data.setdefault("external_adapters", list_external_adapters())
    return data
