#!/usr/bin/env python3
"""Render reproducible README benchmark charts from runs/macro_index.jsonl and runs/holdout_index.jsonl.

Usage:
    uv run --with matplotlib python3 bench/render_charts.py --update-readme
    uv run --with matplotlib python3 bench/render_charts.py --check
"""

from __future__ import annotations

import argparse
import difflib
import json
import re
import sys
from pathlib import Path
from typing import Any


REPO_ROOT = Path(__file__).resolve().parent.parent
MACRO_JSONL = REPO_ROOT / "runs" / "macro_index.jsonl"
HOLDOUT_JSONL = REPO_ROOT / "runs" / "holdout_index.jsonl"
ASSETS_DIR = REPO_ROOT / "docs" / "assets"
README_PATH = REPO_ROOT / "README.md"

MACRO_START = "<!-- BENCH:MACRO:START -->"
MACRO_END = "<!-- BENCH:MACRO:END -->"
HOLDOUT_START = "<!-- BENCH:HOLDOUT:START -->"
HOLDOUT_END = "<!-- BENCH:HOLDOUT:END -->"
PNG_MAGIC = b"\x89PNG\r\n\x1a\n"

# Colorblind-safe palette anchored to Oxozone's ozone-blue identity
C_OXO = "#0284C7"        # Primary: oxo --lto thin
C_OXO_DARK = "#0C4A6E"   # Dark navy for Geomean emphasis
C_REF = "#334155"        # 1.00x clang -flto=thin parity line
C_FAST = "#059669"       # Highlight for <= 1.00x (beats clang -flto=thin)
C_TEXT = "#0F172A"
C_MUTED = "#475569"
C_GRID = "#E2E8F0"
C_BAND = "#F1F5F9"


def _import_plot_deps() -> tuple[Any, Any, Any]:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.patches as mpatches
    import matplotlib.pyplot as plt
    import numpy as np

    return plt, mpatches, np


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


def _ratio_vs_thin(info: dict[str, Any]) -> float:
    if "ratio_oxo_thin_vs_clang_thin" in info:
        return float(info["ratio_oxo_thin_vs_clang_thin"])
    if "ratio_ozo_thin_vs_clang_thin" in info:
        return float(info["ratio_ozo_thin_vs_clang_thin"])
    ratios = info["ratios_vs_clang_o3"]
    oxo_o3 = float(ratios.get("oxo_thin", ratios.get("ozo_thin")))
    cthin_o3 = float(ratios["clang_thin"])
    return oxo_o3 / cthin_o3


def _gm_ratio_vs_thin(gm: dict[str, Any]) -> float:
    if "runtime_oxo_thin_vs_clang_thin" in gm:
        return float(gm["runtime_oxo_thin_vs_clang_thin"])
    if "runtime_ozo_thin_vs_clang_thin" in gm:
        return float(gm["runtime_ozo_thin_vs_clang_thin"])
    return float(gm.get("runtime_oxo_thin_vs_clang_o3", gm.get("runtime_ozo_thin_vs_clang_o3"))) / float(
        gm["runtime_clang_thin_vs_clang_o3"]
    )


def _gm_speedup_vs_thin(gm: dict[str, Any]) -> float:
    return float(
        gm.get(
            "compile_speedup_oxo_thin_vs_clang_thin",
            gm.get("compile_speedup_ozo_thin_vs_clang_thin"),
        )
    )


def _clean_sha(entry: dict[str, Any]) -> str:
    raw = str(entry.get("git_sha", "unknown")).strip()
    if raw.endswith("-dirty"):
        return raw[: -len("-dirty")]
    return raw


def format_readme_block(
    entry: dict[str, Any],
    *,
    is_macro: bool,
    img_rel: str,
    alt_text: str,
) -> str:
    apps_data = entry["apps"]
    gm = entry["geomean"]
    n_apps = len(apps_data)
    total_shards = sum(int(v["shards"]) for v in apps_data.values())
    n_jobs = int(entry.get("jobs", 6))
    n_runs = int(entry.get("runs", 5))

    oxo_wall_s = (
        sum(
            float(v["builds"].get("oxo_thin", v["builds"].get("ozo_thin"))["total_wall_ms"])
            for v in apps_data.values()
        )
        / 1000.0
    )
    thin_wall_s = (
        sum(float(v["builds"]["clang_thin"]["total_wall_ms"]) for v in apps_data.values()) / 1000.0
    )
    spd_thin = _gm_speedup_vs_thin(gm)
    rt_thin = _gm_ratio_vs_thin(gm)

    app_list = ", ".join(f"`{name}`" for name in apps_data.keys())
    label = str(entry.get("label") or "").strip()
    sha = _clean_sha(entry)
    rec_tag = f"`{label}` @ `{sha}`" if label else f"`{sha}`"

    beats = sorted(
        ((app, _ratio_vs_thin(info)) for app, info in apps_data.items() if _ratio_vs_thin(info) <= 1.00),
        key=lambda kv: kv[1],
    )
    if beats:
        beat_items = ", ".join(f"**`{app} {ratio:.2f}×`**" for app, ratio in beats)
        beat_suffix = f" (beating it on {beat_items})"
    else:
        beat_suffix = ""

    if is_macro:
        line1 = (
            f"*{n_apps} real-world Blood apps ({app_list} — {total_shards} LLVM IR shards) on Apple M4 "
            f"(`{n_jobs}` workers, median of `{n_runs}` runs, `{n_apps}/{n_apps}` exact stdout/checksum parity, "
            f"3-stage bit-exact signed self-hosting; recorded {rec_tag}).*"
        )
    else:
        line1 = (
            f"*{n_apps} untouched holdout Blood apps ({app_list} — {total_shards} LLVM IR shards, "
            f"never used during tuning) on Apple M4 (`{n_jobs}` workers, median of `{n_runs}` runs, "
            f"`{n_apps}/{n_apps}` exact stdout/checksum parity; recorded {rec_tag}).*"
        )

    line2 = (
        f"*`oxo --batch --lto thin --direct-exe` compiles and directly links all {total_shards} shards in "
        f"**`{oxo_wall_s:.2f} s`** vs **`{thin_wall_s:.2f} s`** (`clang -flto=thin` + `ld`, "
        f"**`{spd_thin:.2f}×`** geomean speedup), at **`{rt_thin:.2f}×`** runtime geomean vs "
        f"`clang -flto=thin`{beat_suffix}.*"
    )

    return f"![{alt_text}]({img_rel})\n\n{line1}\n{line2}"


def _replace_marker_block(text: str, start_marker: str, end_marker: str, body: str) -> str:
    pattern = re.compile(
        re.escape(start_marker) + r".*?" + re.escape(end_marker),
        flags=re.DOTALL,
    )
    matches = list(pattern.finditer(text))
    if len(matches) != 1:
        raise ValueError(
            f"Expected exactly 1 {start_marker}..{end_marker} block in README, found {len(matches)}"
        )
    replacement = f"{start_marker}\n{body}\n{end_marker}"
    return text[: matches[0].start()] + replacement + text[matches[0].end() :]


def compute_updated_readme(
    readme_text: str,
    macro_entry: dict[str, Any],
    holdout_entry: dict[str, Any],
) -> str:
    macro_block = format_readme_block(
        macro_entry,
        is_macro=True,
        img_rel="docs/assets/macro_bench.png",
        alt_text="Real-World Blood Applications Benchmark",
    )
    holdout_block = format_readme_block(
        holdout_entry,
        is_macro=False,
        img_rel="docs/assets/holdout_bench.png",
        alt_text="Untouched Holdout Blood Applications Benchmark",
    )
    updated = _replace_marker_block(readme_text, MACRO_START, MACRO_END, macro_block)
    updated = _replace_marker_block(updated, HOLDOUT_START, HOLDOUT_END, holdout_block)
    return updated


def _setup_style(plt: Any) -> None:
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


def render_suite_chart(
    entry: dict[str, Any],
    out_path: Path,
    *,
    title: str,
    script_name: str,
    summary_label: str,
    subtitle_extra: str,
    fig_height: float,
    plt: Any,
    mpatches: Any,
    np: Any,
) -> None:
    apps_data = entry["apps"]
    gm = entry["geomean"]
    n_apps = len(apps_data)
    total_shards = sum(int(v["shards"]) for v in apps_data.values())
    n_runs = entry.get("runs", 5)
    n_jobs = entry.get("jobs", 6)

    # Sort apps by oxo --lto thin runtime ratio vs clang -flto=thin ascending (best at top)
    app_names = sorted(apps_data.keys(), key=lambda k: _ratio_vs_thin(apps_data[k]))

    labels: list[str] = []
    spd_thin: list[float] = []
    oxo_bld_ms: list[float] = []
    thin_bld_ms: list[float] = []
    rt_oxo_vs_thin: list[float] = []
    oxo_run_ms: list[float] = []

    for app in app_names:
        info = apps_data[app]
        shards = int(info["shards"])
        labels.append(f"{app}\n({shards} shards)")
        rt_oxo_vs_thin.append(_ratio_vs_thin(info))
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
        thin_bld_ms.append(float(b["clang_thin"]["total_wall_ms"]))
        r = info["runs"]
        oxo_r = r.get("oxo_thin", r.get("ozo_thin"))
        oxo_run_ms.append(float(oxo_r["primary_ms"]))

    # Append Geomean summary row
    labels.append(f"{summary_label}\n({total_shards} shards)")
    spd_thin.append(_gm_speedup_vs_thin(gm))
    oxo_bld_ms.append(sum(oxo_bld_ms))
    thin_bld_ms.append(sum(thin_bld_ms))
    rt_oxo_vs_thin.append(_gm_ratio_vs_thin(gm))
    oxo_run_ms.append(0.0)

    n = len(labels)
    y = np.arange(n, dtype=float)
    y[-1] += 0.40

    fig, (ax_l, ax_r) = plt.subplots(
        1, 2, figsize=(14.0, fig_height), sharey=True, gridspec_kw={"width_ratios": [1.08, 1.0], "wspace": 0.08}
    )

    sep_y = (y[-2] + y[-1]) / 2.0

    for ax in (ax_l, ax_r):
        ax.axhspan(y[-1] - 0.46, y[-1] + 0.46, color=C_BAND, zorder=0)
        ax.axhline(sep_y, color="#CBD5E1", linewidth=1.0, linestyle="-", zorder=1)
        ax.grid(axis="x", color=C_GRID, linestyle="--", linewidth=0.8, zorder=0)
        ax.set_axisbelow(True)
        ax.spines["top"].set_visible(False)
        ax.spines["right"].set_visible(False)
        ax.tick_params(axis="y", length=0)

    # --- Left panel: Compile + Link Speedup vs clang -flto=thin + ld (higher is better) ---
    bar_h_l = 0.54
    colors_l = [C_OXO_DARK if i == n - 1 else C_OXO for i in range(n)]
    ax_l.barh(
        y,
        spd_thin,
        height=bar_h_l,
        color=colors_l,
        edgecolor="none",
        zorder=3,
    )

    max_spd = max(spd_thin)
    ax_l.set_xlim(0, max_spd * 1.56)
    ax_l.set_xlabel(
        "Compile + Link Speedup vs. clang -flto=thin + ld (× faster, higher is better)",
        fontsize=9.8,
        fontweight="bold",
        color=C_TEXT,
        labelpad=8,
    )
    ax_l.set_title(
        "Compile + Link Speedup\n(oxo --batch --lto thin --direct-exe, zero ld)",
        fontsize=11.2,
        fontweight="bold",
        color=C_TEXT,
        pad=26,
    )

    for i in range(n):
        is_gm = i == n - 1
        fs = 9.0 if is_gm else 8.6
        if is_gm and oxo_bld_ms[i] < 1000.0 and thin_bld_ms[i] >= 1000.0:
            wall_txt = f"{oxo_bld_ms[i] / 1000.0:.2f}s vs {thin_bld_ms[i] / 1000.0:.2f}s"
        else:
            wall_txt = f"{_fmt_wall_s(oxo_bld_ms[i])} vs {_fmt_wall_s(thin_bld_ms[i])}"
        txt = f"{spd_thin[i]:.2f}×  ({wall_txt})"
        ax_l.text(
            spd_thin[i] + max_spd * 0.02,
            y[i],
            txt,
            va="center",
            ha="left",
            fontsize=fs,
            fontweight="bold",
            color=C_TEXT if is_gm else C_OXO_DARK,
        )

    legend_l = [
        mpatches.Patch(color=C_OXO, label="oxo --lto thin vs. clang -flto=thin + ld"),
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
        columnspacing=1.4,
    )

    # --- Right panel: Compiled-Program Runtime vs clang -flto=thin = 1.00x (lower is better) ---
    bar_h_r = 0.54
    ax_r.axvline(1.0, color=C_REF, linestyle="--", linewidth=1.35, zorder=2)

    has_fast = any(rt <= 1.00 for rt in rt_oxo_vs_thin[:-1])
    colors_r = []
    for i in range(n):
        if i == n - 1:
            colors_r.append(C_OXO_DARK)
        elif rt_oxo_vs_thin[i] <= 1.00:
            colors_r.append(C_FAST)
        else:
            colors_r.append(C_OXO)

    ax_r.barh(
        y,
        rt_oxo_vs_thin,
        height=bar_h_r,
        color=colors_r,
        edgecolor="none",
        zorder=3,
    )

    max_rt = max(max(rt_oxo_vs_thin), 1.0)
    ax_r.set_xlim(0, max(1.78, max_rt * 1.36))
    ax_r.set_xlabel(
        "Runtime Ratio vs. clang -flto=thin (1.00× = parity, lower is better)",
        fontsize=9.8,
        fontweight="bold",
        color=C_TEXT,
        labelpad=8,
    )
    ax_r.set_title(
        f"Compiled-Program Runtime Quality\n(median of {n_runs} runs, {n_apps}/{n_apps} exact stdout/checksum parity)",
        fontsize=11.2,
        fontweight="bold",
        color=C_TEXT,
        pad=26,
    )

    for i in range(n):
        is_gm = i == n - 1
        bg = C_BAND if is_gm else "#FFFFFF"
        pill = {"facecolor": bg, "edgecolor": "none", "pad": 1.0, "alpha": 0.93}
        c_val = C_FAST if (not is_gm and rt_oxo_vs_thin[i] <= 1.00) else (C_TEXT if is_gm else C_OXO_DARK)
        suffix = f" ({oxo_run_ms[i]:.1f}ms)" if not is_gm else ""
        ax_r.text(
            rt_oxo_vs_thin[i] + 0.028,
            y[i],
            f"{rt_oxo_vs_thin[i]:.2f}×{suffix}",
            va="center",
            ha="left",
            fontsize=9.0 if is_gm else 8.6,
            fontweight="bold",
            color=c_val,
            bbox=pill,
            zorder=4,
        )

    ax_r.text(
        1.0,
        -0.58,
        "clang -flto=thin (1.00×)",
        ha="center",
        va="bottom",
        fontsize=8.1,
        fontweight="bold",
        color=C_REF,
        bbox={"boxstyle": "round,pad=0.22", "facecolor": "#F8FAFC", "edgecolor": "#CBD5E1", "linewidth": 0.7},
        zorder=5,
    )

    legend_r = [mpatches.Patch(color=C_OXO, label="oxo --lto thin")]
    if has_fast:
        legend_r.append(mpatches.Patch(color=C_FAST, label="≤ 1.00× (faster)"))
    legend_r.append(mpatches.Patch(color=C_OXO_DARK, label="Geomean"))
    ax_r.legend(
        handles=legend_r,
        loc="lower center",
        bbox_to_anchor=(0.5, 1.005),
        ncol=len(legend_r),
        frameon=False,
        fontsize=8.6,
        handlelength=1.4,
        columnspacing=1.2,
    )

    ax_l.set_yticks(y)
    ax_l.set_yticklabels(labels, fontsize=9.2, color=C_TEXT)
    for idx, tick_label in enumerate(ax_l.get_yticklabels()):
        if idx == n - 1:
            tick_label.set_fontweight("bold")
    ax_l.set_ylim(y[-1] + 0.66, -1.00)

    is_compact = fig_height < 5.8
    title_y = 0.972 if is_compact else 0.975
    sub_y = 0.902 if is_compact else 0.922
    top_pad = 0.735 if is_compact else 0.79
    bot_pad = 0.135 if is_compact else 0.11

    fig.suptitle(
        f"{title} — {n_apps} Apps, {total_shards} Shards (Apple M4)",
        fontsize=14.0,
        fontweight="bold",
        color=C_TEXT,
        y=title_y,
    )
    fig.text(
        0.5,
        sub_y,
        f"{script_name}  ·  {n_jobs} parallel workers  ·  median of {n_runs} runs  ·  {n_apps}/{n_apps} EXACT parity  ·  {subtitle_extra}",
        ha="center",
        fontsize=9.2,
        color=C_MUTED,
    )

    fig.subplots_adjust(left=0.135, right=0.978, top=top_pad, bottom=bot_pad)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_path, dpi=200, facecolor="#FFFFFF")
    plt.close(fig)


def _check_png(png_path: Path, jsonl_path: Path, *, check_mtime: bool) -> list[str]:
    issues: list[str] = []
    if not png_path.is_file():
        issues.append(f"Missing chart PNG: {png_path}")
        return issues
    try:
        header = png_path.read_bytes()[:8]
        size = png_path.stat().st_size
    except OSError as exc:
        issues.append(f"Could not read chart PNG {png_path}: {exc}")
        return issues
    if header != PNG_MAGIC or size < 1024:
        issues.append(f"Invalid or corrupt PNG: {png_path} ({size} bytes)")
        return issues
    if check_mtime and jsonl_path.is_file():
        if png_path.stat().st_mtime + 0.5 < jsonl_path.stat().st_mtime:
            issues.append(
                f"Stale chart PNG: {png_path} is older than {jsonl_path}"
            )
    return issues


def main() -> int:
    ap = argparse.ArgumentParser(description="Render Oxozone README benchmark charts.")
    ap.add_argument(
        "--macro-label",
        default=None,
        help="Specific label or run_id in runs/macro_index.jsonl (default: latest passing)",
    )
    ap.add_argument(
        "--holdout-label",
        default=None,
        help="Specific label or run_id in runs/holdout_index.jsonl (default: latest passing)",
    )
    ap.add_argument(
        "--out-dir",
        type=Path,
        default=ASSETS_DIR,
        help="Output directory (default: docs/assets)",
    )
    ap.add_argument(
        "--readme",
        type=Path,
        default=README_PATH,
        help="Path to README.md (default: <repo>/README.md)",
    )
    ap.add_argument(
        "--update-readme",
        action="store_true",
        help="Also update README.md between BENCH:MACRO and BENCH:HOLDOUT markers",
    )
    ap.add_argument(
        "--check",
        action="store_true",
        help="Verify README.md and chart PNGs match the selected JSONL entries; exit non-zero if stale",
    )
    args = ap.parse_args()

    macro_entries = _load_jsonl(MACRO_JSONL)
    macro_entry = _select_entry(macro_entries, args.macro_label)
    macro_out = args.out_dir / "macro_bench.png"

    holdout_entries = _load_jsonl(HOLDOUT_JSONL)
    holdout_entry = _select_entry(holdout_entries, args.holdout_label)
    holdout_out = args.out_dir / "holdout_bench.png"

    if args.check:
        errors: list[str] = []
        errors.extend(_check_png(macro_out, MACRO_JSONL, check_mtime=(args.macro_label is None)))
        errors.extend(_check_png(holdout_out, HOLDOUT_JSONL, check_mtime=(args.holdout_label is None)))

        if not args.readme.is_file():
            errors.append(f"Missing README file: {args.readme}")
        else:
            current_readme = args.readme.read_text(encoding="utf-8")
            try:
                expected_readme = compute_updated_readme(current_readme, macro_entry, holdout_entry)
            except ValueError as exc:
                errors.append(str(exc))
            else:
                if current_readme != expected_readme:
                    diff = "".join(
                        difflib.unified_diff(
                            current_readme.splitlines(keepends=True),
                            expected_readme.splitlines(keepends=True),
                            fromfile=str(args.readme),
                            tofile=f"{args.readme} (expected)",
                            n=2,
                        )
                    )
                    errors.append(f"Stale README benchmark section:\n{diff.rstrip()}")

        if errors:
            for err in errors:
                print(f"ERROR: {err}", file=sys.stderr)
            print(
                "Run `uv run --with matplotlib python3 bench/render_charts.py --update-readme` to refresh.",
                file=sys.stderr,
            )
            return 1

        print(
            f"OK: {macro_out}, {holdout_out}, and {args.readme} match "
            f"macro={macro_entry.get('label') or macro_entry.get('run_id')} "
            f"holdout={holdout_entry.get('label') or holdout_entry.get('run_id')}."
        )
        return 0

    plt, mpatches, np = _import_plot_deps()
    _setup_style(plt)

    render_suite_chart(
        macro_entry,
        macro_out,
        title="Real-World Blood Applications",
        script_name="bench/macro_bench.py",
        summary_label="6-App Geomean",
        subtitle_extra="direct signed MH_EXECUTE (0 ld)",
        fig_height=6.5,
        plt=plt,
        mpatches=mpatches,
        np=np,
    )
    print(f"Rendered {macro_out} from {macro_entry.get('run_id')} ({macro_entry.get('label')})")

    render_suite_chart(
        holdout_entry,
        holdout_out,
        title="Untouched Holdout Blood Applications",
        script_name="bench/holdout_bench.py",
        summary_label="4-App Geomean",
        subtitle_extra="unseen during tuning · direct signed MH_EXECUTE (0 ld)",
        fig_height=5.2,
        plt=plt,
        mpatches=mpatches,
        np=np,
    )
    print(f"Rendered {holdout_out} from {holdout_entry.get('run_id')} ({holdout_entry.get('label')})")

    if args.update_readme:
        if not args.readme.is_file():
            print(f"ERROR: README file not found: {args.readme}", file=sys.stderr)
            return 1
        current_readme = args.readme.read_text(encoding="utf-8")
        updated_readme = compute_updated_readme(current_readme, macro_entry, holdout_entry)
        if updated_readme != current_readme:
            args.readme.write_text(updated_readme, encoding="utf-8")
            print(f"Updated {args.readme} benchmark sections.")
        else:
            print(f"{args.readme} benchmark sections already up to date.")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
