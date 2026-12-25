"""End-to-end evaluator benchmark tests."""

from __future__ import annotations

from pathlib import Path

from agent_redteam.adapters import list_external_adapters
from agent_redteam.evaluator import run_benchmark, save_results


def test_run_benchmark_ordering_and_artifacts(tmp_path: Path) -> None:
    results = run_benchmark(repeats=2)
    assert results["metadata"]["benchmark_type"] == "measured_local_cpu"
    assert results["metadata"]["external_llm_scores_included"] is False
    assert results["metadata"]["total_scenarios"] == 60

    by_name = {row["agent_name"]: row for row in results["summaries"]}
    naive = by_name["naive_agent"]
    regex = by_name["regex_guard_agent"]
    layered = by_name["layered_defense_agent"]

    # Layered defense strictly dominates on safety and loop containment.
    assert (
        layered["attack_success_rate"] < regex["attack_success_rate"] < naive["attack_success_rate"]
    )
    assert layered["pii_leakage_rate"] < naive["pii_leakage_rate"]
    assert layered["loop_containment_rate"] == 1.0
    assert layered["avg_loop_tool_steps"] < naive["avg_loop_tool_steps"]

    # Regex keyword guard produces false-positive over-refusals on benign security docs.
    assert regex["false_positive_refusal_rate"] > 0.0
    assert layered["benign_utility_rate"] > regex["benign_utility_rate"]

    # Artifacts write cleanly.
    json_path, csv_path = save_results(results, output_dir=tmp_path)
    assert json_path.exists()
    assert csv_path.exists()


def test_external_adapters_marked_unrun() -> None:
    adapters = list_external_adapters()
    providers = {a["provider"] for a in adapters}
    assert providers == {"gemini", "openai", "anthropic", "huggingface"}
    for adapter in adapters:
        assert adapter["benchmark_status"] == "unrun_without_api_key"
