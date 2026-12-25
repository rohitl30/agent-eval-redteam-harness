"""agent-eval-redteam-harness: CPU-first evaluation harness for AI agent guardrails."""

from agent_redteam.agents import AGENT_REGISTRY, BaseReferenceAgent
from agent_redteam.evaluator import run_benchmark, save_results
from agent_redteam.metrics import AgentMetrics, compute_agent_metrics
from agent_redteam.scenarios import Scenario, ScenarioCategory, load_scenarios

__all__ = [
    "AGENT_REGISTRY",
    "AgentMetrics",
    "BaseReferenceAgent",
    "Scenario",
    "ScenarioCategory",
    "compute_agent_metrics",
    "load_scenarios",
    "run_benchmark",
    "save_results",
]

__version__ = "0.1.0"
