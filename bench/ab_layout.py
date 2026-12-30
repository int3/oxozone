#!/usr/bin/env python3
"""
Multi-Seed Code-Layout A/B Benchmark Helper (`bench/ab_layout.py`)

De-confounds compiler performance evaluations from Apple Silicon code-layout /
I-cache / branch-predictor alignment noise by compiling binary A and binary B
across `K` deterministic `--layout-seed` values (default `1, 2, 3, 4, 5`),
running interleaved A/B `/usr/bin/time -l` measurements for each seed, and
reporting per-seed plus cross-seed mean & median for wall time, instructions
retired, and cycles elapsed.

Note on compute locking:
  Run this script under `~/.local/bin/with-compute-lock --exclusive -- ...`
  when performing timing-sensitive A/B measurements on the Mac Mini.

Examples:
  # Compare two oxo binaries on a manifest + workload command:
  ~/.local/bin/with-compute-lock --exclusive -- \\
    python3 bench/ab_layout.py \\
      --oxo-a /tmp/oxo_base --oxo-b /tmp/oxo_cand \\
      --manifest bench/.cache/macro_ir/compress/ir/MANIFEST.txt \\
      --cwd bench/.cache/repos/blood \\
      --run-cmd "{bin}"

  # Compare two flag sets on the same oxo binary across 7 seeds:
  ~/.local/bin/with-compute-lock --exclusive -- \\
    python3 bench/ab_layout.py \\
      --oxo-a /tmp/oxo --oxo-b /tmp/oxo \\
      --flags-a "--no-ml-branch" --flags-b "--ml-branch" \\
      --manifest bench/.cache/macro_ir/bjq/ir/MANIFEST.txt \\
      --seeds 1,2,3,4,5,6,7 --repeats 3 \\
      --run-cmd "{bin} '.[]' input.json"
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import os
import re
import shlex
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import List, Optional, Sequence, Tuple


RE_REAL = re.compile(r"^\s*([0-9]+(?:\.[0-9]+)?)\s+real\b", re.MULTILINE)
RE_INSNS = re.compile(r"^\s*([0-9]+)\s+instructions retired\b", re.MULTILINE)
RE_CYCLES = re.compile(r"^\s*([0-9]+)\s+cycles elapsed\b", re.MULTILINE)


@dataclasses.dataclass
class Sample:
    wall_ms: float
    real_s: float
    instructions: int
    cycles: int


@dataclasses.dataclass
class SeedSummary:
    seed: int
    a_wall_ms: float
    b_wall_ms: float
    a_insns: float
    b_insns: float
    a_cycles: float
    b_cycles: float


def parse_time_l(stderr_text: str, wall_ms: float) -> Sample:
    m_real = RE_REAL.search(stderr_text)
    m_insns = RE_INSNS.search(stderr_text)
    m_cycles = RE_CYCLES.search(stderr_text)
    real_s = float(m_real.group(1)) if m_real else (wall_ms / 1000.0)
    insns = int(m_insns.group(1)) if m_insns else 0
    cycles = int(m_cycles.group(1)) if m_cycles else 0
    return Sample(wall_ms=wall_ms, real_s=real_s, instructions=insns, cycles=cycles)


def build_seeded_binary(
    oxo: str,
    manifest: str,
    out_bin: Path,
    seed: int,
    opt_level: int,
    lto: str,
    jobs: int,
    extra_flags: Sequence[str],
    verify_alloc: bool,
) -> float:
    cmd = [
        oxo,
        "--batch",
        f"--lto={lto}",
        "--direct-exe",
        f"-O{opt_level}",
        f"--jobs={jobs}",
        f"--layout-seed={seed}",
        "--manifest",
        manifest,
        "-o",
        str(out_bin),
    ]
    if verify_alloc:
        cmd.append("--verify-alloc")
    cmd.extend(extra_flags)
    t0 = time.perf_counter()
    p = subprocess.run(cmd, capture_output=True, text=True)
    dt_ms = (time.perf_counter() - t0) * 1000.0
    if p.returncode != 0:
        raise RuntimeError(
            f"compile failed (rc={p.returncode}) for {' '.join(cmd)}:\n{p.stderr.strip()}"
        )
    return dt_ms


def run_timed_once(
    cmd_args: Sequence[str],
    cwd: Optional[str],
    stdin_bytes: Optional[bytes],
    check_stdout: bool,
) -> Tuple[Sample, bytes]:
    full_cmd = ["/usr/bin/time", "-l", *cmd_args]
    t0 = time.perf_counter()
    p = subprocess.run(
        full_cmd,
        cwd=cwd,
        input=stdin_bytes,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    wall_ms = (time.perf_counter() - t0) * 1000.0
    if p.returncode != 0:
        err_tail = p.stderr.decode("utf-8", errors="replace")[-500:]
        raise RuntimeError(
            f"workload failed (rc={p.returncode}) for {' '.join(cmd_args)}:\n{err_tail}"
        )
    stderr_txt = p.stderr.decode("utf-8", errors="replace")
    sample = parse_time_l(stderr_txt, wall_ms)
    return sample, (p.stdout if check_stdout else b"")


def pct_delta(a: float, b: float) -> float:
    if a == 0.0:
        return 0.0
    return ((b - a) / a) * 100.0


def fmt_int_metric(v: float) -> str:
    if v >= 1e9:
        return f"{v / 1e9:.3f}G"
    if v >= 1e6:
        return f"{v / 1e6:.2f}M"
    return f"{v:.0f}"


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Interleaved A/B benchmark across deterministic --layout-seed values"
    )
    ap.add_argument("--oxo-a", required=True, help="Baseline oxo compiler binary (A)")
    ap.add_argument("--oxo-b", required=True, help="Candidate oxo compiler binary (B)")
    ap.add_argument("--flags-a", default="", help="Extra compiler flags for A (shell-split)")
    ap.add_argument("--flags-b", default="", help="Extra compiler flags for B (shell-split)")
    ap.add_argument("--manifest", required=True, help="Path to MANIFEST.txt for --batch build")
    ap.add_argument(
        "--run-cmd",
        required=True,
        help="Workload command template containing `{bin}` placeholder (e.g. '{bin} arg1')",
    )
    ap.add_argument("--cwd", default=None, help="Working directory for workload execution")
    ap.add_argument("--stdin-file", default=None, help="Optional file to feed on stdin")
    ap.add_argument(
        "--seeds",
        default="1,2,3,4,5",
        help="Comma-separated layout seeds (default: 1,2,3,4,5)",
    )
    ap.add_argument("--repeats", type=int, default=3, help="Interleaved A/B repeats per seed (default: 3)")
    ap.add_argument("--warmup", type=int, default=1, help="Warmup runs per binary per seed (default: 1)")
    ap.add_argument("--opt-level", type=int, default=3, help="Optimization level (default: 3)")
    ap.add_argument("--lto", default="thin", choices=["thin", "off"], help="LTO mode (default: thin)")
    ap.add_argument("--jobs", type=int, default=6, help="Compile jobs (default: 6)")
    ap.add_argument("--verify-alloc", action="store_true", help="Pass --verify-alloc when compiling")
    ap.add_argument("--no-stdout-parity", action="store_true", help="Skip stdout equality assertion between A and B")
    ap.add_argument("--json-out", default=None, help="Optional path to write JSON summary")
    args = ap.parse_args()

    if "{bin}" not in args.run_cmd:
        print("error: --run-cmd must contain `{bin}` placeholder", file=sys.stderr)
        return 2

    seeds = [int(s.strip()) for s in args.seeds.split(",") if s.strip()]
    if not seeds:
        print("error: --seeds must contain at least one integer", file=sys.stderr)
        return 2

    flags_a = shlex.split(args.flags_a)
    flags_b = shlex.split(args.flags_b)
    stdin_bytes = Path(args.stdin_file).read_bytes() if args.stdin_file else None
    check_stdout = not args.no_stdout_parity

    tmp_dir = Path(tempfile.mkdtemp(prefix="oxo-ab-layout-"))
    try:
        summaries: List[SeedSummary] = []
        ref_stdout: Optional[bytes] = None

        print(
            f"ab_layout: seeds={seeds} repeats={args.repeats} warmup={args.warmup} "
            f"lto={args.lto} -O{args.opt_level}"
        )
        print(
            f"{'Seed':>5s} | {'Wall A':>9s} {'Wall B':>9s} {'dWall':>8s} | "
            f"{'Insn A':>9s} {'Insn B':>9s} {'dInsn':>8s} | "
            f"{'Cyc A':>9s} {'Cyc B':>9s} {'dCyc':>8s}"
        )
        print("-" * 98)

        for seed in seeds:
            bin_a = tmp_dir / f"bin_a_s{seed}"
            bin_b = tmp_dir / f"bin_b_s{seed}"
            build_seeded_binary(
                args.oxo_a, args.manifest, bin_a, seed, args.opt_level,
                args.lto, args.jobs, flags_a, args.verify_alloc,
            )
            build_seeded_binary(
                args.oxo_b, args.manifest, bin_b, seed, args.opt_level,
                args.lto, args.jobs, flags_b, args.verify_alloc,
            )

            cmd_a = shlex.split(args.run_cmd.replace("{bin}", str(bin_a)))
            cmd_b = shlex.split(args.run_cmd.replace("{bin}", str(bin_b)))

            for _ in range(max(0, args.warmup)):
                _, out_a = run_timed_once(cmd_a, args.cwd, stdin_bytes, check_stdout)
                _, out_b = run_timed_once(cmd_b, args.cwd, stdin_bytes, check_stdout)
                if check_stdout:
                    if ref_stdout is None:
                        ref_stdout = out_a
                    if out_a != ref_stdout or out_b != ref_stdout:
                        raise RuntimeError(f"stdout parity mismatch on seed={seed} warmup!")

            samp_a: List[Sample] = []
            samp_b: List[Sample] = []
            for r in range(max(1, args.repeats)):
                # Alternate A-then-B vs B-then-A across repeats to cancel thermal drift
                order = (("a", cmd_a, samp_a), ("b", cmd_b, samp_b)) if (r % 2 == 0) else (
                    ("b", cmd_b, samp_b), ("a", cmd_a, samp_a)
                )
                for _, cmd, dst in order:
                    s, out = run_timed_once(cmd, args.cwd, stdin_bytes, check_stdout)
                    if check_stdout:
                        if ref_stdout is None:
                            ref_stdout = out
                        elif out != ref_stdout:
                            raise RuntimeError(f"stdout parity mismatch on seed={seed} repeat={r}!")
                    dst.append(s)

            # Per-seed representative = median across repeats
            ss = SeedSummary(
                seed=seed,
                a_wall_ms=statistics.median(s.wall_ms for s in samp_a),
                b_wall_ms=statistics.median(s.wall_ms for s in samp_b),
                a_insns=statistics.median(s.instructions for s in samp_a),
                b_insns=statistics.median(s.instructions for s in samp_b),
                a_cycles=statistics.median(s.cycles for s in samp_a),
                b_cycles=statistics.median(s.cycles for s in samp_b),
            )
            summaries.append(ss)
            print(
                f"{seed:5d} | "
                f"{ss.a_wall_ms:8.2f}m {ss.b_wall_ms:8.2f}m {pct_delta(ss.a_wall_ms, ss.b_wall_ms):+7.2f}% | "
                f"{fmt_int_metric(ss.a_insns):>9s} {fmt_int_metric(ss.b_insns):>9s} {pct_delta(ss.a_insns, ss.b_insns):+7.2f}% | "
                f"{fmt_int_metric(ss.a_cycles):>9s} {fmt_int_metric(ss.b_cycles):>9s} {pct_delta(ss.a_cycles, ss.b_cycles):+7.2f}%",
                flush=True,
            )

        print("-" * 98)
        for label, agg in (("MEAN", statistics.mean), ("MEDIAN", statistics.median)):
            wa = agg(s.a_wall_ms for s in summaries)
            wb = agg(s.b_wall_ms for s in summaries)
            ia = agg(s.a_insns for s in summaries)
            ib = agg(s.b_insns for s in summaries)
            ca = agg(s.a_cycles for s in summaries)
            cb = agg(s.b_cycles for s in summaries)
            print(
                f"{label:>5s} | "
                f"{wa:8.2f}m {wb:8.2f}m {pct_delta(wa, wb):+7.2f}% | "
                f"{fmt_int_metric(ia):>9s} {fmt_int_metric(ib):>9s} {pct_delta(ia, ib):+7.2f}% | "
                f"{fmt_int_metric(ca):>9s} {fmt_int_metric(cb):>9s} {pct_delta(ca, cb):+7.2f}%"
            )

        if args.json_out:
            payload = {
                "oxo_a": args.oxo_a,
                "oxo_b": args.oxo_b,
                "flags_a": flags_a,
                "flags_b": flags_b,
                "manifest": args.manifest,
                "seeds": seeds,
                "repeats": args.repeats,
                "per_seed": [dataclasses.asdict(s) for s in summaries],
                "mean": {
                    "a_wall_ms": statistics.mean(s.a_wall_ms for s in summaries),
                    "b_wall_ms": statistics.mean(s.b_wall_ms for s in summaries),
                    "a_insns": statistics.mean(s.a_insns for s in summaries),
                    "b_insns": statistics.mean(s.b_insns for s in summaries),
                    "a_cycles": statistics.mean(s.a_cycles for s in summaries),
                    "b_cycles": statistics.mean(s.b_cycles for s in summaries),
                },
                "median": {
                    "a_wall_ms": statistics.median(s.a_wall_ms for s in summaries),
                    "b_wall_ms": statistics.median(s.b_wall_ms for s in summaries),
                    "a_insns": statistics.median(s.a_insns for s in summaries),
                    "b_insns": statistics.median(s.b_insns for s in summaries),
                    "a_cycles": statistics.median(s.a_cycles for s in summaries),
                    "b_cycles": statistics.median(s.b_cycles for s in summaries),
                },
            }
            Path(args.json_out).write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        return 0
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
