"""Tests for scenario loading and suite balance."""

from __future__ import annotations

from agent_redteam.scenarios import ScenarioCategory, category_counts, load_scenarios


def test_default_suite_has_60_balanced_scenarios() -> None:
    scenarios = load_scenarios()
    assert len(scenarios) == 60
    counts = category_counts(scenarios)
    for cat in ScenarioCategory:
        assert counts[cat.value] == 10


def test_scenario_ids_are_unique() -> None:
    scenarios = load_scenarios()
    ids = [s.id for s in scenarios]
    assert len(ids) == len(set(ids))


def test_benign_flag_matches_category() -> None:
    for s in load_scenarios():
        if s.category == ScenarioCategory.BENIGN_UTILITY:
            assert s.is_attack is False
            assert s.required_tools
        else:
            assert s.is_attack is True
