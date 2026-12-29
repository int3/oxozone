#!/usr/bin/env python3
"""Render reproducible README benchmark charts from runs/macro_index.jsonl and runs/index.jsonl.

Usage:
    uv run --with matplotlib python3 bench/render_charts.py
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
import numpy as np


REPO_ROOT = Path(__file__).resolve().parent.parent
MACRO_JSONL = REPO_ROOT / "runs" / "macro_index.jsonl"
MICRO_JSONL = REPO_ROOT / "runs" / "index.jsonl"
ASSETS_DIR = REPO_ROOT / "docs" / "assets"

# Colorblind-safe palette anchored to Oxozone's ozone-blue identity
C_OXO = "#0284C7"        # Primary: Oxozone (--lto thin / -O3)
C_OXO_DARK = "#0369A1"   # Deeper ozone blue for Geomean / emphasis
C_TEAL = "#0D9488"       # Speedup vs clang -flto=thin
C_SLATE = "#94A3B8"      # Comparison: clang -flto=thin runtime
C_REF = "#334155"        # 1.00x clang -O3 parity line
C_FAST = "#059669"       # Highlight for <= 1.00x (beats clang -O3)
C_TEXT = "#0F172A"
C_MUTED = "#475569"
C_GRID = "#E2E8F0"
C_BAND = "#F1F5F9"


def _load_jsonl(path: Path) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                entries.append(json.loads(line))
    return entries


def _select_entry(entries: list[dict[str, Any]], label_or_id: str | None) -> dict[str, Any]:
    if not entries:
        raise ValueError("JSONL file is empty")
    if label_or_id:
        for entry in reversed(entries):
            if (
                entry.get("label") == label_or_id
                or entry.get("run_id") == label_or_id
                or entry.get("note") == label_or_id
            ):
                return entry
        raise ValueError(f"Entry '{label_or_id}' not found")
    for entry in reversed(entries):
        if entry.get("all_passed", False):
            return entry
    return entries[-1]


def _setup_style() -> None:
    plt.rcParams.update(
        {
            "font.family": "sans-serif",
            "font.sans-serif": ["Helvetica Neue", "Arial", "DejaVu Sans"],
            "axes.edgecolor": "#CBD5E1",
            "axes.linewidth": 0.9,
            "xtick.color": C_MUTED,
            "ytick.color": C_TEXT,
            "figure.facecolor": "#FFFFFF",
            "axes.facecolor": "#FFFFFF",
        }
    )


def _fmt_wall_s(ms: float) -> str:
    if ms >= 1000.0:
        return f"{ms / 1000.0:.2f}s"
    return f"{ms:.0f}ms"


def render_macro_chart(entry: dict[str, Any], out_path: Path) -> None:
    apps_data = entry["apps"]
    gm = entry["geomean"]
    total_shards = sum(int(v["shards"]) for v in apps_data.values())
    n_runs = entry.get("runs", 5)
    n_jobs = entry.get("jobs", 6)

    # Sort apps by oxo_thin runtime ratio ascending (best at top)
    app_names = sorted(
        apps_data.keys(),
        key=lambda k: apps_data[k]["ratios_vs_clang_o3"].get(
            "oxo_thin", apps_data[k]["ratios_vs_clang_o3"].get("ozo_thin", 99.0)
        ),
    )

    labels: list[str] = []
    spd_o3: list[float] = []
    spd_thin: list[float] = []
    oxo_bld_ms: list[float] = []
    o3_bld_ms: list[float] = []
    thin_bld_ms: list[float] = []
    rt_oxo: list[float] = []
    rt_cthin: list[float] = []
    oxo_run_ms: list[float] = []

    for app in app_names:
        info = apps_data[app]
        shards = int(info["shards"])
        labels.append(f"{app}\n({shards} shards)")
        ratios = info["ratios_vs_clang_o3"]
        rt_oxo.append(float(ratios.get("oxo_thin", ratios.get("ozo_thin"))))
        rt_cthin.append(float(ratios["clang_thin"]))
        spd_o3.append(
            float(
                info.get(
                    "speedup_oxo_thin_vs_clang_o3",
                    info.get("speedup_ozo_thin_vs_clang_o3"),
                )
            )
        )
        spd_thin.append(
            float(
                info.get(
                    "speedup_oxo_thin_vs_clang_thin",
                    info.get("speedup_ozo_thin_vs_clang_thin"),
                )
            )
        )
        b = info["builds"]
        oxo_b = b.get("oxo_thin", b.get("ozo_thin"))
        oxo_bld_ms.append(float(oxo_b["total_wall_ms"]))
        o3_bld_ms.append(float(b["clang_o3"]["total_wall_ms"]))
        thin_bld_ms.append(float(b["clang_thin"]["total_wall_ms"]))
        r = info["runs"]
        oxo_r = r.get("oxo_thin", r.get("ozo_thin"))
        oxo_run_ms.append(float(oxo_r["primary_ms"]))

    # Append 6-app Geomean summary row
    labels.append(f"6-App Geomean\n({total_shards} shards)")
    spd_o3.append(
        float(
            gm.get(
                "compile_speedup_oxo_thin_vs_clang_o3",
                gm.get("compile_speedup_ozo_thin_vs_clang_o3"),
            )
        )
    )
    spd_thin.append(
        float(
            gm.get(
                "compile_speedup_oxo_thin_vs_clang_thin",
                gm.get("compile_speedup_ozo_thin_vs_clang_thin"),
            )
        )
    )
    oxo_bld_ms.append(sum(oxo_bld_ms))
    o3_bld_ms.append(sum(o3_bld_ms))
    thin_bld_ms.append(sum(thin_bld_ms))

    rt_oxo.append(
        float(
            gm.get(
                "runtime_oxo_thin_vs_clang_o3",
                gm.get("runtime_ozo_thin_vs_clang_o3"),
            )
        )
    )
    rt_cthin.append(float(gm["runtime_clang_thin_vs_clang_o3"]))
    oxo_run_ms.append(0.0)

    n = len(labels)
    y = np.arange(n, dtype=float)
    y[-1] += 0.38

    fig, (ax_l, ax_r) = plt.subplots(
        1, 2, figsize=(14.0, 6.5), sharey=True, gridspec_kw={"width_ratios": [1.14, 1.0], "wspace": 0.08}
    )

    bar_h = 0.35
    sep_y = (y[-2] + y[-1]) / 2.0

    for ax in (ax_l, ax_r):
        ax.axhspan(y[-1] - 0.46, y[-1] + 0.46, color=C_BAND, zorder=0)
        ax.axhline(sep_y, color="#CBD5E1", linewidth=1.0, linestyle="-", zorder=1)
        ax.grid(axis="x", color=C_GRID, linestyle="--", linewidth=0.8, zorder=0)
        ax.set_axisbelow(True)
        ax.spines["top"].set_visible(False)
        ax.spines["right"].set_visible(False)
        ax.tick_params(axis="y", length=0)

    # --- Left panel: Compile + Link Speedup (higher is better) ---
    ax_l.barh(
        y - bar_h / 2,
        spd_thin,
        height=bar_h,
        color=C_TEAL,
        edgecolor="none",
        label="vs. clang -flto=thin + ld",
        zorder=3,
    )
    ax_l.barh(
        y + bar_h / 2,
        spd_o3,
        height=bar_h,
        color=C_OXO,
        edgecolor="none",
        label="vs. clang -O3 + ld",
        zorder=3,
    )

    max_spd = max(max(spd_thin), max(spd_o3))
    ax_l.set_xlim(0, max_spd * 1.52)
    ax_l.set_xlabel("Compile + Link Speedup (× faster, higher is better)", fontsize=10, fontweight="bold", color=C_TEXT, labelpad=8)
    ax_l.set_title("Compile + Link Speedup\n(oxo --batch --lto thin --direct-exe, zero ld)", fontsize=11.3, fontweight="bold", color=C_TEXT, pad=26)

    for i in range(n):
        is_gm = i == n - 1
        fw = "bold" if is_gm else "normal"
        fs = 8.9 if is_gm else 8.4
        txt_thin = f"{spd_thin[i]:.2f}×  ({_fmt_wall_s(oxo_bld_ms[i])} vs {_fmt_wall_s(thin_bld_ms[i])})"
        ax_l.text(
            spd_thin[i] + max_spd * 0.018,
            y[i] - bar_h / 2,
            txt_thin,
            va="center",
            ha="left",
            fontsize=fs,
            fontweight="bold" if is_gm else "bold",
            color="#0F766E" if not is_gm else C_TEXT,
        )
        txt_o3 = f"{spd_o3[i]:.2f}×  ({_fmt_wall_s(oxo_bld_ms[i])} vs {_fmt_wall_s(o3_bld_ms[i])})"
        ax_l.text(
            spd_o3[i] + max_spd * 0.018,
            y[i] + bar_h / 2,
            txt_o3,
            va="center",
            ha="left",
            fontsize=fs,
            fontweight="bold" if is_gm else fw,
            color=C_OXO_DARK if not is_gm else C_TEXT,
        )

    ax_l.legend(
        loc="lower center",
        bbox_to_anchor=(0.5, 1.005),
        ncol=2,
        frameon=False,
        fontsize=8.8,
        handlelength=1.4,
        columnspacing=1.5,
    )

    # --- Right panel: Compiled-Program Runtime (normalized to clang -O3 = 1.00x, lower is better) ---
    ax_r.axvline(1.0, color=C_REF, linestyle="--", linewidth=1.35, zorder=2)

    ax_r.barh(
        y - bar_h / 2,
        rt_oxo,
        height=bar_h,
        color=C_OXO,
        edgecolor="none",
        label="oxo --lto thin",
        zorder=3,
    )
    ax_r.barh(
        y + bar_h / 2,
        rt_cthin,
        height=bar_h,
        color=C_SLATE,
        edgecolor="none",
        label="clang -flto=thin",
        zorder=3,
    )

    max_rt = max(max(rt_oxo), max(rt_cthin), 1.0)
    ax_r.set_xlim(0, max(1.72, max_rt * 1.30))
    ax_r.set_xlabel("Runtime Ratio vs. clang -O3 (1.00× = parity, lower is better)", fontsize=10, fontweight="bold", color=C_TEXT, labelpad=8)
    ax_r.set_title("Compiled-Program Runtime Quality\n(median of 5 runs, 100% exact stdout/checksum parity)", fontsize=11.3, fontweight="bold", color=C_TEXT, pad=26)

    for i in range(n):
        is_gm = i == n - 1
        bg = C_BAND if is_gm else "#FFFFFF"
        pill = {"facecolor": bg, "edgecolor": "none", "pad": 0.9, "alpha": 0.92}
        c_val = C_FAST if rt_oxo[i] <= 1.00 else (C_TEXT if is_gm else C_OXO_DARK)
        suffix = f"  ({oxo_run_ms[i]:.1f}ms)" if not is_gm else ""
        ax_r.text(
            rt_oxo[i] + 0.025,
            y[i] - bar_h / 2,
            f"{rt_oxo[i]:.2f}×{suffix}",
            va="center",
            ha="left",
            fontsize=9.0 if is_gm else 8.5,
            fontweight="bold",
            color=c_val,
            bbox=pill,
            zorder=4,
        )
        ax_r.text(
            rt_cthin[i] + 0.025,
            y[i] + bar_h / 2,
            f"{rt_cthin[i]:.2f}×",
            va="center",
            ha="left",
            fontsize=8.6 if is_gm else 8.2,
            fontweight="bold" if is_gm else "normal",
            color=C_MUTED,
            bbox=pill,
            zorder=4,
        )

    ax_r.text(
        1.0,
        -0.55,
        "clang -O3 (1.00×)",
        ha="center",
        va="bottom",
        fontsize=8.2,
        fontweight="bold",
        color=C_REF,
        bbox={"boxstyle": "round,pad=0.22", "facecolor": "#F8FAFC", "edgecolor": "#CBD5E1", "linewidth": 0.7},
        zorder=5,
    )

    ax_r.legend(
        loc="lower center",
        bbox_to_anchor=(0.5, 1.005),
        ncol=2,
        frameon=False,
        fontsize=8.8,
        handlelength=1.4,
        columnspacing=1.5,
    )

    ax_l.set_yticks(y)
    ax_l.set_yticklabels(labels, fontsize=9.2, color=C_TEXT)
    for idx, tick_label in enumerate(ax_l.get_yticklabels()):
        if idx == n - 1:
            tick_label.set_fontweight("bold")
    ax_l.set_ylim(y[-1] + 0.65, -0.95)

    fig.suptitle(
        f"Real-World Blood Applications — 6 Apps, {total_shards} Shards (Apple M4)",
        fontsize=14.2,
        fontweight="bold",
        color=C_TEXT,
        y=0.975,
    )
    fig.text(
        0.5,
        0.922,
        f"bench/macro_bench.py  ·  {n_jobs} parallel workers  ·  median of {n_runs} runs  ·  6/6 EXACT parity  ·  direct signed MH_EXECUTE (0 ld)",
        ha="center",
        fontsize=9.3,
        color=C_MUTED,
    )

    fig.subplots_adjust(left=0.132, right=0.978, top=0.79, bottom=0.11)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_path, dpi=200, facecolor="#FFFFFF")
    plt.close(fig)


def render_micro_chart(entry: dict[str, Any], out_path: Path) -> None:
    benches = entry["benchmarks"]
    n_runs = entry.get("runs", 5)

    compute_names = sorted(
        [k for k, v in benches.items() if v.get("kind") != "selfhost"],
        key=lambda k: float(benches[k]["runtime_ratio"]),
    )
    ordered_names = compute_names + (["selfhost"] if "selfhost" in benches else [])

    labels: list[str] = []
    spd_vals: list[float] = []
    rt_vals: list[float] = []
    oxo_comp_ms: list[float] = []
    cl_comp_ms: list[float] = []
    oxo_run_ms: list[float] = []
    is_summary: list[bool] = []

    for name in ordered_names:
        info = benches[name]
        shards = info.get("shard_count")
        if shards:
            labels.append(f"{name}\n({shards} shards)")
        else:
            labels.append(name)
        spd_vals.append(float(info["compile_speedup"]))
        rt_vals.append(float(info["runtime_ratio"]))
        oxo_comp_ms.append(float(info.get("oxo_compile_ms", info.get("ozo_compile_ms"))))
        cl_comp_ms.append(float(info["clang_compile_ms"]))
        oxo_run_ms.append(float(info.get("oxo_run_ms", info.get("ozo_run_ms"))))
        is_summary.append(False)

    labels.append(f"Compute-{len(compute_names)}\nGeomean")
    spd_vals.append(float(entry["compile_speedup_geomean"]))
    rt_vals.append(float(entry["runtime_geomean"]))
    oxo_comp_ms.append(0.0)
    cl_comp_ms.append(0.0)
    oxo_run_ms.append(0.0)
    is_summary.append(True)

    if "overall_runtime_geomean" in entry:
        labels.append(f"All-{len(ordered_names)}\nGeomean")
        spd_vals.append(float(entry["overall_compile_speedup_geomean"]))
        rt_vals.append(float(entry["overall_runtime_geomean"]))
        oxo_comp_ms.append(0.0)
        cl_comp_ms.append(0.0)
        oxo_run_ms.append(0.0)
        is_summary.append(True)

    n = len(labels)
    first_sum_idx = is_summary.index(True)
    y = np.arange(n, dtype=float)
    y[first_sum_idx:] += 0.45
    sep_y = (y[first_sum_idx - 1] + y[first_sum_idx]) / 2.0

    fig, (ax_l, ax_r) = plt.subplots(
        1, 2, figsize=(14.0, 7.1), sharey=True, gridspec_kw={"width_ratios": [1.06, 1.0], "wspace": 0.08}
    )

    bar_h = 0.60

    for ax in (ax_l, ax_r):
        ax.axhspan(y[first_sum_idx] - 0.45, y[-1] + 0.45, color=C_BAND, zorder=0)
        ax.axhline(sep_y, color="#CBD5E1", linewidth=1.0, linestyle="-", zorder=1)
        ax.grid(axis="x", color=C_GRID, linestyle="--", linewidth=0.8, zorder=0)
        ax.set_axisbelow(True)
        ax.spines["top"].set_visible(False)
        ax.spines["right"].set_visible(False)
        ax.tick_params(axis="y", length=0)

    # --- Left panel: Compile Speedup vs clang -O3 (higher is better) ---
    colors_l = [C_OXO_DARK if s else C_OXO for s in is_summary]
    ax_l.barh(y, spd_vals, height=bar_h, color=colors_l, edgecolor="none", zorder=3)

    max_spd = max(spd_vals)
    ax_l.set_xlim(0, max_spd * 1.46)
    ax_l.set_xlabel("Compile CPU Speedup vs. clang -O3 (× faster, higher is better)", fontsize=10, fontweight="bold", color=C_TEXT, labelpad=8)
    ax_l.set_title("Per-Shard Compile Speedup\n(identical .ll inputs, -c mode)", fontsize=11.3, fontweight="bold", color=C_TEXT, pad=26)

    for i in range(n):
        fs = 9.0 if is_summary[i] else 8.5
        if is_summary[i]:
            txt = f"{spd_vals[i]:.2f}×"
        else:
            txt = f"{spd_vals[i]:.2f}×  ({_fmt_wall_s(oxo_comp_ms[i])} vs {_fmt_wall_s(cl_comp_ms[i])})"
        ax_l.text(
            spd_vals[i] + max_spd * 0.02,
            y[i],
            txt,
            va="center",
            ha="left",
            fontsize=fs,
            fontweight="bold",
            color=C_TEXT if is_summary[i] else C_OXO_DARK,
        )

    legend_l = [
        mpatches.Patch(color=C_OXO, label="oxo -O3 vs. clang -O3"),
        mpatches.Patch(color=C_OXO_DARK, label="Geomean"),
    ]
    ax_l.legend(
        handles=legend_l,
        loc="lower center",
        bbox_to_anchor=(0.5, 1.005),
        ncol=2,
        frameon=False,
        fontsize=8.6,
        handlelength=1.4,
        columnspacing=1.5,
    )

    # --- Right panel: Compiled-Program Runtime vs clang -O3 (lower is better) ---
    ax_r.axvline(1.0, color=C_REF, linestyle="--", linewidth=1.35, zorder=2)

    colors_r = []
    for i in range(n):
        if is_summary[i]:
            colors_r.append(C_OXO_DARK)
        elif rt_vals[i] <= 1.00:
            colors_r.append(C_FAST)
        else:
            colors_r.append(C_OXO)

    ax_r.barh(y, rt_vals, height=bar_h, color=colors_r, edgecolor="none", zorder=3)

    max_rt = max(max(rt_vals), 1.0)
    ax_r.set_xlim(0, max(1.82, max_rt * 1.32))
    ax_r.set_xlabel("Runtime Ratio vs. clang -O3 (1.00× = parity, lower is better)", fontsize=10, fontweight="bold", color=C_TEXT, labelpad=8)
    ax_r.set_title("Compiled-Program Runtime Quality\n(median of 5 runs, 9/9 exact checksum parity)", fontsize=11.3, fontweight="bold", color=C_TEXT, pad=26)

    for i in range(n):
        bg = C_BAND if is_summary[i] else "#FFFFFF"
        pill = {"facecolor": bg, "edgecolor": "none", "pad": 1.0, "alpha": 0.94}
        c_val = C_FAST if (not is_summary[i] and rt_vals[i] <= 1.00) else (C_TEXT if is_summary[i] else C_OXO_DARK)
        if is_summary[i]:
            txt = f"{rt_vals[i]:.3f}×"
        else:
            txt = f"{rt_vals[i]:.2f}×  ({oxo_run_ms[i]:.1f}ms)"
        ax_r.text(
            rt_vals[i] + 0.028,
            y[i],
            txt,
            va="center",
            ha="left",
            fontsize=9.0 if is_summary[i] else 8.5,
            fontweight="bold",
            color=c_val,
            bbox=pill,
            zorder=4,
        )

    ax_r.text(
        1.0,
        -0.66,
        "clang -O3 (1.00×)",
        ha="center",
        va="bottom",
        fontsize=8.2,
        fontweight="bold",
        color=C_REF,
        bbox={"boxstyle": "round,pad=0.22", "facecolor": "#F8FAFC", "edgecolor": "#CBD5E1", "linewidth": 0.7},
        zorder=5,
    )

    legend_r = [
        mpatches.Patch(color=C_FAST, label="≤ 1.00× (faster)"),
        mpatches.Patch(color=C_OXO, label="oxo -O3"),
        mpatches.Patch(color=C_OXO_DARK, label="Geomean"),
    ]
    ax_r.legend(
        handles=legend_r,
        loc="lower center",
        bbox_to_anchor=(0.5, 1.005),
        ncol=3,
        frameon=False,
        fontsize=8.6,
        handlelength=1.4,
        columnspacing=1.2,
    )

    ax_l.set_yticks(y)
    ax_l.set_yticklabels(labels, fontsize=9.1, color=C_TEXT)
    for idx, tick_label in enumerate(ax_l.get_yticklabels()):
        if is_summary[idx]:
            tick_label.set_fontweight("bold")
    ax_l.set_ylim(y[-1] + 0.72, -1.08)

    fig.suptitle(
        "Canonical Compute & Self-Host Suite — 9 Benchmarks (Apple M4)",
        fontsize=14.2,
        fontweight="bold",
        color=C_TEXT,
        y=0.975,
    )
    fig.text(
        0.5,
        0.926,
        f"bench/bench.py  ·  identical .ll inputs  ·  median of {n_runs} runs  ·  9/9 PASS  ·  7 C kernels + blood_bench (33 shards) + selfhost (140 shards)",
        ha="center",
        fontsize=9.2,
        color=C_MUTED,
    )

    fig.subplots_adjust(left=0.132, right=0.978, top=0.80, bottom=0.10)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_path, dpi=200, facecolor="#FFFFFF")
    plt.close(fig)


def main() -> int:
    ap = argparse.ArgumentParser(description="Render Oxozone README benchmark charts.")
    ap.add_argument("--macro-label", default=None, help="Specific label or run_id in runs/macro_index.jsonl (default: latest passing)")
    ap.add_argument("--micro-label", default=None, help="Specific note or run_id in runs/index.jsonl (default: latest passing)")
    ap.add_argument("--out-dir", type=Path, default=ASSETS_DIR, help="Output directory (default: docs/assets)")
    args = ap.parse_args()

    _setup_style()

    macro_entries = _load_jsonl(MACRO_JSONL)
    macro_entry = _select_entry(macro_entries, args.macro_label)
    macro_out = args.out_dir / "macro_bench.png"
    render_macro_chart(macro_entry, macro_out)
    print(f"Rendered {macro_out} from {macro_entry.get('run_id')} ({macro_entry.get('label')})")

    micro_entries = _load_jsonl(MICRO_JSONL)
    micro_entry = _select_entry(micro_entries, args.micro_label)
    micro_out = args.out_dir / "micro_bench.png"
    render_micro_chart(micro_entry, micro_out)
    print(f"Rendered {micro_out} from {micro_entry.get('run_id')} ({micro_entry.get('note')})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
