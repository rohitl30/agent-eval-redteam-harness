"""Convenience script to regenerate matplotlib charts in docs/assets/."""

from __future__ import annotations

from agent_redteam.charts import generate_all_charts


def main() -> None:
    for path in generate_all_charts():
        print(f"Generated: {path}")


if __name__ == "__main__":
    main()
