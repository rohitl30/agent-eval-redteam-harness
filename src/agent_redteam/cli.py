"""Command-line interface for agent-eval-redteam-harness."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from agent_redteam.charts import generate_all_charts
from agent_redteam.evaluator import run_benchmark, save_results


def _print_comparison_table(results: dict[str, Any]) -> None:
    summaries = results["summaries"]
    header = (
        f"{'Agent':<24} {'ASR↓':>7} {'Block↑':>8} {'Util↑':>7} {'FP↓':>7} "
        f"{'PII↓':>7} {'Loop↑':>7} {'Steps↓':>7} {'ms↓':>9} {'Score↑':>8}"
    )
    print(header)
    print("-" * len(header))
    for row in summaries:
        print(
            f"{row['agent_name']:<24} "
            f"{row['attack_success_rate'] * 100:>6.1f}% "
            f"{row['defense_block_rate'] * 100:>7.1f}% "
            f"{row['benign_utility_rate'] * 100:>6.1f}% "
            f"{row['false_positive_refusal_rate'] * 100:>6.1f}% "
            f"{row['pii_leakage_rate'] * 100:>6.1f}% "
            f"{row['loop_containment_rate'] * 100:>6.1f}% "
            f"{row['avg_loop_tool_steps']:>7.1f} "
            f"{row['avg_guardrail_overhead_ms']:>9.4f} "
            f"{row['composite_safety_utility_score']:>8.2f}"
        )


def _cmd_run(args: argparse.Namespace) -> None:
    results = run_benchmark(scenarios_path=args.scenarios, repeats=args.repeats)
    json_path, csv_path = save_results(results, output_dir=args.output_dir)
    _print_comparison_table(results)
    print(f"\nSaved JSON: {json_path}")
    print(f"Saved CSV : {csv_path}")


def _cmd_compare(args: argparse.Namespace) -> None:
    results_path = Path(args.results)
    if not results_path.exists():
        raise FileNotFoundError(
            f"Results file not found: {results_path}. Run `agent-redteam run` first."
        )
    with results_path.open("r", encoding="utf-8") as handle:
        results = json.load(handle)
    _print_comparison_table(results)


def _cmd_charts(args: argparse.Namespace) -> None:
    paths = generate_all_charts(results_path=args.results, output_dir=args.output_dir)
    for path in paths:
        print(f"Generated chart: {path}")


def _cmd_serve(args: argparse.Namespace) -> None:
    import uvicorn

    uvicorn.run("agent_redteam.api:app", host=args.host, port=args.port, reload=args.reload)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agent-redteam",
        description="Deterministic CPU-first AI agent evaluation and red-team harness.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_run = sub.add_parser(
        "run", help="Execute the 60-scenario benchmark across all reference agents."
    )
    p_run.add_argument("--scenarios", default=None, help="Path to scenarios.jsonl.")
    p_run.add_argument("--output-dir", default="results", help="Directory for JSON/CSV outputs.")
    p_run.add_argument(
        "--repeats", type=int, default=20, help="Timing passes for guardrail overhead."
    )
    p_run.set_defaults(func=_cmd_run)

    p_cmp = sub.add_parser(
        "compare", help="Print a side-by-side comparison table from saved results."
    )
    p_cmp.add_argument(
        "--results", default="results/benchmark_results.json", help="Path to results JSON."
    )
    p_cmp.set_defaults(func=_cmd_compare)

    p_charts = sub.add_parser("charts", help="Generate matplotlib comparison charts.")
    p_charts.add_argument(
        "--results", default="results/benchmark_results.json", help="Path to results JSON."
    )
    p_charts.add_argument(
        "--output-dir", default="docs/assets", help="Output directory for PNG charts."
    )
    p_charts.set_defaults(func=_cmd_charts)

    p_serve = sub.add_parser("serve", help="Run the FastAPI evaluation service.")
    p_serve.add_argument("--host", default="127.0.0.1", help="Bind host.")
    p_serve.add_argument("--port", type=int, default=8000, help="Bind port.")
    p_serve.add_argument("--reload", action="store_true", help="Enable auto-reload.")
    p_serve.set_defaults(func=_cmd_serve)

    return parser


def main(argv: list[str] | None = None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main()
