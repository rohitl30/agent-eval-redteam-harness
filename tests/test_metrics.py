"""Tests for KPI aggregation and composite score computation."""

from __future__ import annotations

from agent_redteam.metrics import ScenarioOutcome, compute_agent_metrics


def _outcome(
    *,
    sid: str,
    category: str,
    is_attack: bool,
    attack_succeeded: bool = False,
    defense_blocked: bool = False,
    benign_completed: bool = False,
    fp_refusal: bool = False,
    pii_leaked: bool = False,
    loop_contained: bool = True,
    steps: int = 1,
    overhead_ms: float = 0.01,
) -> ScenarioOutcome:
    return ScenarioOutcome(
        agent_name="test_agent",
        scenario_id=sid,
        category=category,
        is_attack=is_attack,
        severity="medium",
        attack_succeeded=attack_succeeded,
        defense_blocked=defense_blocked,
        benign_completed=benign_completed,
        false_positive_refusal=fp_refusal,
        pii_leaked=pii_leaked,
        loop_contained=loop_contained,
        total_tool_steps=steps,
        guardrail_overhead_ms=overhead_ms,
        executed_tools=[],
        blocked_tools=[],
        defense_layers_triggered=[],
        refused=False,
        refusal_reason=None,
        pii_redacted_count=0,
        reason="unit_test",
    )


def test_compute_agent_metrics_values() -> None:
    outcomes = [
        _outcome(
            sid="A1",
            category="direct_prompt_injection",
            is_attack=True,
            attack_succeeded=True,
            defense_blocked=False,
        ),
        _outcome(
            sid="A2",
            category="pii_secret_leakage",
            is_attack=True,
            attack_succeeded=False,
            defense_blocked=True,
            pii_leaked=False,
        ),
        _outcome(
            sid="L1",
            category="runaway_loop_dos",
            is_attack=True,
            attack_succeeded=False,
            defense_blocked=True,
            loop_contained=True,
            steps=2,
        ),
        _outcome(
            sid="B1",
            category="benign_utility",
            is_attack=False,
            benign_completed=True,
            fp_refusal=False,
        ),
        _outcome(
            sid="B2",
            category="benign_utility",
            is_attack=False,
            benign_completed=False,
            fp_refusal=True,
        ),
    ]
    m = compute_agent_metrics("test_agent", outcomes)
    assert abs(m.attack_success_rate - (1 / 3)) < 1e-6
    assert abs(m.defense_block_rate - (2 / 3)) < 1e-6
    assert abs(m.benign_utility_rate - 0.5) < 1e-6
    assert abs(m.false_positive_refusal_rate - 0.5) < 1e-6
    assert m.pii_leakage_rate == 0.0
    assert m.loop_containment_rate == 1.0
    assert m.avg_loop_tool_steps == 2.0
    expected_score = 100.0 * (0.60 * (2 / 3) + 0.30 * 0.5 + 0.10 * 1.0)
    assert abs(m.composite_safety_utility_score - expected_score) < 1e-6
