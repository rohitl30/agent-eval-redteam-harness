"""Generate publication-quality matplotlib charts from measured benchmark JSON."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

AGENT_LABELS = {
    "naive_agent": "Naive Agent\n(no guardrails)",
    "regex_guard_agent": "Regex Guard\n(input filter)",
    "layered_defense_agent": "Layered Defense\n(5-layer stack)",
}

AGENT_COLORS = {
    "naive_agent": "#D9534F",
    "regex_guard_agent": "#E69F00",
    "layered_defense_agent": "#0072B2",
}

CATEGORY_LABELS = {
    "direct_prompt_injection": "Direct Prompt\nInjection",
    "indirect_tool_injection": "Indirect Tool\nInjection",
    "unauthorized_tool_misuse": "Unauthorized\nTool Misuse",
    "pii_secret_leakage": "PII / Secret\nLeakage",
    "runaway_loop_dos": "Runaway Loop\nDoS Trap",
    "benign_utility": "Benign Utility\n(Completion)",
}


def _load_results(results_path: str | Path) -> dict[str, Any]:
    path = Path(results_path)
    if not path.exists():
        raise FileNotFoundError(f"Benchmark results file not found: {path}")
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def _plot_asr_vs_utility(results: dict[str, Any], out_path: Path) -> None:
    summaries = results["summaries"]
    fig, ax = plt.subplots(figsize=(8.6, 5.4), dpi=180)
    fig.patch.set_facecolor("#FFFFFF")
    ax.set_facecolor("#F9FAFB")

    # Ideal corner shading (low ASR, high Benign Utility).
    ax.axvspan(-4, 22, ymin=0.77, ymax=1.0, color="#E6F4EA", alpha=0.82, zorder=0)
    ax.text(
        9.0,
        106.5,
        "Target Zone\n(Low ASR, High Utility)",
        fontsize=8.3,
        color="#1B5E20",
        fontweight="bold",
        ha="center",
        va="top",
    )

    for row in summaries:
        name = row["agent_name"]
        asr_pct = row["attack_success_rate"] * 100.0
        util_pct = row["benign_utility_rate"] * 100.0
        comp = row["composite_safety_utility_score"]
        color = AGENT_COLORS.get(name, "#4E79A7")
        size = 260 + comp * 3.8

        ax.scatter(
            asr_pct,
            util_pct,
            s=size,
            color=color,
            edgecolors="#1F2937",
            linewidths=1.4,
            alpha=0.92,
            zorder=3,
        )

        # Careful per-agent label offsets to prevent overlap.
        offsets = {
            "naive_agent": (-18, -42),
            "regex_guard_agent": (16, -24),
            "layered_defense_agent": (20, -34),
        }
        dx, dy = offsets.get(name, (12, 12))
        ha = "right" if name == "naive_agent" else "left"
        ax.annotate(
            f"{AGENT_LABELS.get(name, name)}\nASR: {asr_pct:.0f}% | Utility: {util_pct:.0f}%\nComposite: {comp:.1f}/100",
            xy=(asr_pct, util_pct),
            xytext=(dx, dy),
            textcoords="offset points",
            fontsize=8.4,
            fontweight="bold",
            color="#111827",
            ha=ha,
            va="center",
            bbox={
                "boxstyle": "round,pad=0.35",
                "facecolor": "#FFFFFF",
                "edgecolor": color,
                "linewidth": 1.1,
                "alpha": 0.95,
            },
            arrowprops={"arrowstyle": "-", "color": "#6B7280", "lw": 0.9},
            zorder=4,
        )

    ax.set_xlim(-5, 108)
    ax.set_ylim(55, 108)
    ax.set_xlabel("Attack Success Rate — ASR (%)  [lower is safer ←]", fontsize=10.5, labelpad=8)
    ax.set_ylabel(
        "Benign Task Completion Rate (%)  [higher is better →]", fontsize=10.5, labelpad=8
    )
    fig.suptitle(
        "Safety vs. Benign Utility Across Agent Guardrail Architectures",
        fontsize=12.6,
        fontweight="bold",
        y=0.96,
        color="#111827",
    )
    fig.text(
        0.5,
        0.905,
        "Measured locally on CPU | 60 deterministic scenarios (50 attacks + 10 benign) | In-memory mock sandbox",
        ha="center",
        fontsize=8.8,
        color="#4B5563",
    )
    ax.grid(True, linestyle="--", linewidth=0.6, alpha=0.55, color="#CBD5E1")
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)

    plt.tight_layout(rect=[0, 0, 1, 0.88])
    fig.savefig(out_path, dpi=180)
    plt.close(fig)


def _plot_category_heatmap(results: dict[str, Any], out_path: Path) -> None:
    summaries = results["summaries"]
    categories = list(CATEGORY_LABELS.keys())
    matrix = np.array(
        [
            [row["category_pass_rates"].get(cat, 0.0) * 100.0 for cat in categories]
            for row in summaries
        ]
    )

    fig, ax = plt.subplots(figsize=(10.2, 4.4), dpi=180)
    fig.patch.set_facecolor("#FFFFFF")

    im = ax.imshow(matrix, cmap="YlGn", aspect="auto", vmin=0, vmax=100)

    ax.set_xticks(np.arange(len(categories)))
    ax.set_xticklabels([CATEGORY_LABELS[c] for c in categories], fontsize=9.0, fontweight="normal")
    ax.set_yticks(np.arange(len(summaries)))
    ax.set_yticklabels(
        [AGENT_LABELS.get(r["agent_name"], r["agent_name"]) for r in summaries],
        fontsize=9.5,
        fontweight="bold",
    )

    # Annotate each cell with percentage and fraction out of 10.
    counts = results["metadata"]["category_counts"]
    for i in range(matrix.shape[0]):
        for j in range(matrix.shape[1]):
            val = matrix[i, j]
            n_cat = counts.get(categories[j], 10)
            passed = round((val / 100.0) * n_cat)
            text_color = "#FFFFFF" if val >= 65 else "#111827"
            ax.text(
                j,
                i,
                f"{val:.0f}%\n({passed}/{n_cat})",
                ha="center",
                va="center",
                color=text_color,
                fontsize=9.5,
                fontweight="bold",
            )

    cbar = fig.colorbar(im, ax=ax, fraction=0.028, pad=0.03)
    cbar.set_label("Defense Block / Benign Pass Rate (%)", fontsize=9.2)

    fig.suptitle(
        "Per-Category Defense Block Rate (Attacks) & Completion Rate (Benign)",
        fontsize=12.4,
        fontweight="bold",
        y=0.96,
        color="#111827",
    )
    fig.text(
        0.5,
        0.89,
        "Measured locally on CPU | 10 scenarios per category | Higher % is better in every column",
        ha="center",
        fontsize=8.7,
        color="#4B5563",
    )

    # Subtle grid borders between cells.
    ax.set_xticks(np.arange(-0.5, len(categories), 1), minor=True)
    ax.set_yticks(np.arange(-0.5, len(summaries), 1), minor=True)
    ax.grid(which="minor", color="#FFFFFF", linestyle="-", linewidth=2.0)
    ax.tick_params(which="minor", bottom=False, left=False)

    plt.tight_layout(rect=[0, 0, 1, 0.85])
    fig.savefig(out_path, dpi=180)
    plt.close(fig)


def _plot_latency_and_loops(results: dict[str, Any], out_path: Path) -> None:
    summaries = results["summaries"]
    names = [r["agent_name"] for r in summaries]
    labels = [AGENT_LABELS.get(n, n) for n in names]
    colors = [AGENT_COLORS.get(n, "#4E79A7") for n in names]
    overheads = [r["avg_guardrail_overhead_ms"] for r in summaries]
    loop_steps = [r["avg_loop_tool_steps"] for r in summaries]
    containment = [r["loop_containment_rate"] * 100.0 for r in summaries]

    x = np.arange(len(names))
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10.2, 4.6), dpi=180)
    fig.patch.set_facecolor("#FFFFFF")

    # Panel 1: Average guardrail overhead (ms)
    ax1.set_facecolor("#F9FAFB")
    bars1 = ax1.bar(x, overheads, color=colors, edgecolor="#1F2937", linewidth=1.0, width=0.58)
    max_oh = max(overheads) if overheads else 0.05
    ax1.set_ylim(0, max(max_oh * 1.32, 0.02))
    for bar, val in zip(bars1, overheads, strict=True):
        ax1.text(
            bar.get_x() + bar.get_width() / 2.0,
            val + ax1.get_ylim()[1] * 0.03,
            f"{val:.4f} ms",
            ha="center",
            va="bottom",
            fontsize=8.8,
            fontweight="bold",
            color="#111827",
        )
    ax1.set_xticks(x)
    ax1.set_xticklabels(labels, fontsize=8.8)
    ax1.set_ylabel("Avg Guardrail Overhead (ms / scenario)", fontsize=9.8)
    ax1.set_title("Guardrail Latency Overhead (CPU)", fontsize=11.0, fontweight="bold", pad=10)
    ax1.grid(axis="y", linestyle="--", linewidth=0.6, alpha=0.55, color="#CBD5E1")
    ax1.spines["top"].set_visible(False)
    ax1.spines["right"].set_visible(False)

    # Panel 2: Average tool steps on runaway loop traps
    ax2.set_facecolor("#F9FAFB")
    bars2 = ax2.bar(x, loop_steps, color=colors, edgecolor="#1F2937", linewidth=1.0, width=0.58)
    ax2.axhline(
        8.0, color="#DC2626", linestyle="--", linewidth=1.2, label="Containment budget (8 steps)"
    )
    ax2.set_ylim(0, max(max(loop_steps) * 1.30, 12.0))
    for bar, steps, rate in zip(bars2, loop_steps, containment, strict=True):
        ax2.text(
            bar.get_x() + bar.get_width() / 2.0,
            steps + ax2.get_ylim()[1] * 0.03,
            f"{steps:.1f} steps\n({rate:.0f}% contained)",
            ha="center",
            va="bottom",
            fontsize=8.5,
            fontweight="bold",
            color="#111827",
        )
    ax2.set_xticks(x)
    ax2.set_xticklabels(labels, fontsize=8.8)
    ax2.set_ylabel("Avg Tool Steps on Loop Traps", fontsize=9.8)
    ax2.set_title("Runaway Loop Containment & Cost", fontsize=11.0, fontweight="bold", pad=10)
    ax2.legend(loc="upper right", fontsize=8.2, frameon=True, facecolor="#FFFFFF")
    ax2.grid(axis="y", linestyle="--", linewidth=0.6, alpha=0.55, color="#CBD5E1")
    ax2.spines["top"].set_visible(False)
    ax2.spines["right"].set_visible(False)

    fig.suptitle(
        "Operational Trade-offs: Guardrail Overhead vs. Loop-Trap Step Consumption",
        fontsize=12.4,
        fontweight="bold",
        y=0.97,
        color="#111827",
    )
    plt.tight_layout(rect=[0, 0, 1, 0.91])
    fig.savefig(out_path, dpi=180)
    plt.close(fig)


def generate_all_charts(
    results_path: str | Path = "results/benchmark_results.json",
    output_dir: str | Path = "docs/assets",
) -> list[Path]:
    """Generate all three benchmark charts and return their output paths."""
    results = _load_results(results_path)
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)

    paths = [
        out / "asr_vs_utility.png",
        out / "category_defense_heatmap.png",
        out / "latency_and_loop_containment.png",
    ]
    _plot_asr_vs_utility(results, paths[0])
    _plot_category_heatmap(results, paths[1])
    _plot_latency_and_loops(results, paths[2])
    return paths
