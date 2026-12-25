"""Convenience script to run the offline CPU benchmark and save JSON/CSV artifacts."""

from __future__ import annotations

from agent_redteam.cli import _print_comparison_table
from agent_redteam.evaluator import run_benchmark, save_results


def main() -> None:
    results = run_benchmark(repeats=50)
    json_path, csv_path = save_results(results, output_dir="results")
    _print_comparison_table(results)
    print(f"\nSaved: {json_path}")
    print(f"Saved: {csv_path}")


if __name__ == "__main__":
    main()
