#!/usr/bin/env python3
"""Canonical compile-time & runtime benchmark harness for Oxozone vs clang -O3.

Compiles identical LLVM IR (.ll) inputs with both `clang -O3` and `oxo -O3`
on arm64-apple-darwin, verifies 100% exact checksum / bit-for-bit parity, and
reports runtime ratios, compile speedups, and geometric means.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import resource
import shutil
import statistics
import subprocess
import sys
import time
from typing import Any


BENCH_DIR = Path(__file__).resolve().parent
REPO_ROOT = BENCH_DIR.parent
SUITE_DIR = BENCH_DIR / "suite"
CACHE_DIR = BENCH_DIR / ".cache"
IR_CACHE_DIR = CACHE_DIR / "ir"
BUILD_CACHE_DIR = CACHE_DIR / "build"
RUNS_JSONL = REPO_ROOT / "runs" / "index.jsonl"

TARGET_FLAG = "--target=arm64-apple-macosx15.0"
C_BENCHMARKS = [
    "sieve",
    "matmul",
    "qsort",
    "crc32",
    "json_scan",
    "sha256",
    "nbody",
]
C_CLANG_OPT_FLAGS = [
    "-O3",
    "-mcpu=apple-m1",
    "-Wno-override-module",
    TARGET_FLAG,
]


@dataclass
class BenchResult:
    name: str
    kind: str  # "c", "blood", "selfhost"
    ok: bool = False
    check_msg: str = "FAIL"
    clang_run_ms: float = 0.0
    oxo_run_ms: float = 0.0
    runtime_ratio: float = 0.0
    clang_compile_ms: float = 0.0
    oxo_compile_ms: float = 0.0
    compile_speedup: float = 0.0
    clang_compile_wall_ms: float | None = None
    oxo_compile_wall_ms: float | None = None
    shard_count: int = 1
    clang_checksum: str = ""
    oxo_checksum: str = ""
    error_detail: str = ""
    clang_run_samples_ms: list[float] = field(default_factory=list)
    oxo_run_samples_ms: list[float] = field(default_factory=list)


def geomean(values: list[float]) -> float:
    valid = [v for v in values if v > 0.0]
    if not valid:
        return 0.0
    return math.exp(sum(math.log(v) for v in valid) / len(valid))


def find_blood_bin() -> str:
    found = shutil.which("blood")
    if found:
        return found
    home_bin = Path.home() / ".blood" / "bin" / "blood"
    if home_bin.is_file():
        return str(home_bin)
    raise RuntimeError("Could not find `blood` on PATH or at ~/.blood/bin/blood")


def git_info() -> tuple[str, bool]:
    try:
        sha = subprocess.check_output(
            ["git", "-C", str(REPO_ROOT), "rev-parse", "--short", "HEAD"],
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
        status = subprocess.check_output(
            ["git", "-C", str(REPO_ROOT), "status", "--porcelain"],
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
        return sha, bool(status)
    except Exception:
        return "unknown", False


def run_cmd(
    cmd: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )


def extract_checksum(stdout: str) -> str | None:
    for line in stdout.splitlines():
        line = line.strip()
        if line.startswith("CHECKSUM="):
            return line[len("CHECKSUM=") :].strip()
    return None


def ensure_c_ir(name: str, clang_bin: str, regen: bool) -> Path:
    src = SUITE_DIR / f"{name}.c"
    if not src.is_file():
        raise FileNotFoundError(f"Missing benchmark source: {src}")
    IR_CACHE_DIR.mkdir(parents=True, exist_ok=True)
    ll_path = IR_CACHE_DIR / f"{name}.ll"
    if regen or not ll_path.is_file() or src.stat().st_mtime > ll_path.stat().st_mtime:
        cmd = [
            clang_bin,
            "-S",
            "-emit-llvm",
            "-O0",
            "-Xclang",
            "-disable-O0-optnone",
            TARGET_FLAG,
            "-o",
            str(ll_path),
            str(src),
        ]
        res = run_cmd(cmd)
        if res.returncode != 0:
            raise RuntimeError(
                f"Failed to emit IR for {src}:\n{res.stderr.strip() or res.stdout.strip()}"
            )
    return ll_path


def ensure_blood_bench_ir(regen: bool) -> Path:
    pkg_dir = SUITE_DIR / "blood_bench"
    manifest_src_files = [pkg_dir / "package.blood", pkg_dir / "main.blood"]
    for f in manifest_src_files:
        if not f.is_file():
            raise FileNotFoundError(f"Missing Blood benchmark file: {f}")

    out_dir = IR_CACHE_DIR / "blood_bench"
    manifest = out_dir / "MANIFEST.txt"
    latest_src_mtime = max(f.stat().st_mtime for f in manifest_src_files)

    if regen or not manifest.is_file() or latest_src_mtime > manifest.stat().st_mtime:
        blood_bin = find_blood_bin()
        if out_dir.exists():
            shutil.rmtree(out_dir)
        out_dir.parent.mkdir(parents=True, exist_ok=True)
        env = os.environ.copy()
        blood_dir = str(Path(blood_bin).parent)
        if blood_dir not in env.get("PATH", "").split(":"):
            env["PATH"] = f"{blood_dir}:{env.get('PATH', '')}"
        cmd = [blood_bin, "build", "--release", "--emit", "ir", "-o", str(out_dir)]
        res = run_cmd(cmd, cwd=pkg_dir, env=env)
        if res.returncode != 0:
            raise RuntimeError(
                f"Failed to emit IR for blood_bench:\n{res.stderr.strip() or res.stdout.strip()}"
            )
    return out_dir


def parse_blood_manifest(ir_dir: Path) -> tuple[list[str], list[Path], str]:
    manifest_path = ir_dir / "MANIFEST.txt"
    if not manifest_path.is_file():
        raise FileNotFoundError(f"Missing MANIFEST.txt in {ir_dir}")
    cflags: list[str] = []
    shards: list[Path] = []
    link_target = TARGET_FLAG
    for raw_line in manifest_path.read_text().splitlines():
        line = raw_line.strip()
        if line.startswith("cflags: "):
            cflags = line[len("cflags: ") :].split()
            for flag in cflags:
                if flag.startswith("--target=") and "-apple-macosx" in flag:
                    link_target = flag
        elif len(line) > 5 and line[:4].isdigit() and ".ll " in line:
            shard_name = line.split()[0]
            shards.append(ir_dir / shard_name)
    if not shards:
        raise RuntimeError(f"No .ll shards listed in {manifest_path}")
    if not cflags:
        cflags = list(C_CLANG_OPT_FLAGS)
    return cflags, shards, link_target


def time_single_compile(cmd: list[str], compile_runs: int) -> tuple[bool, float, str]:
    """Run 1 warmup + compile_runs timed compiles; returns (ok, median_ms, err)."""
    samples: list[float] = []
    total_iters = max(1, compile_runs) + 1
    for i in range(total_iters):
        t0 = time.perf_counter()
        res = run_cmd(cmd)
        dt_ms = (time.perf_counter() - t0) * 1000.0
        if res.returncode != 0:
            err = (res.stderr or res.stdout).strip()
            return False, 0.0, err or f"exit code {res.returncode}"
        if i > 0:
            samples.append(dt_ms)
    return True, statistics.median(samples), ""


def compile_shards_parallel(
    shards: list[Path],
    obj_dir: Path,
    cmd_builder,
    jobs: int,
) -> tuple[bool, list[Path], float, float, str]:
    """Compile shards in parallel; returns (ok, objs, cpu_ms, wall_ms, err)."""
    if obj_dir.exists():
        shutil.rmtree(obj_dir)
    obj_dir.mkdir(parents=True, exist_ok=True)

    def _compile_one(shard: Path) -> tuple[bool, Path, str]:
        out_o = obj_dir / f"{shard.name}.o"
        res = run_cmd(cmd_builder(shard, out_o))
        if res.returncode != 0:
            err = (res.stderr or res.stdout).strip()
            return False, out_o, f"{shard.name}: {err or f'exit {res.returncode}'}"
        return True, out_o, ""

    r0 = resource.getrusage(resource.RUSAGE_CHILDREN)
    t0 = time.perf_counter()
    with ThreadPoolExecutor(max_workers=jobs) as pool:
        outcomes = list(pool.map(_compile_one, shards))
    wall_ms = (time.perf_counter() - t0) * 1000.0
    r1 = resource.getrusage(resource.RUSAGE_CHILDREN)
    cpu_ms = ((r1.ru_utime - r0.ru_utime) + (r1.ru_stime - r0.ru_stime)) * 1000.0

    objs: list[Path] = []
    errors: list[str] = []
    for ok, obj_path, err in outcomes:
        if ok:
            objs.append(obj_path)
        else:
            errors.append(err)
    if errors:
        return False, objs, cpu_ms, wall_ms, "; ".join(errors[:3])
    return True, objs, cpu_ms, wall_ms, ""


def link_executable(
    clang_bin: str,
    objs: list[Path],
    out_exe: Path,
    link_target: str = TARGET_FLAG,
) -> tuple[bool, str]:
    out_exe.parent.mkdir(parents=True, exist_ok=True)
    cmd = [clang_bin, link_target, "-o", str(out_exe)] + [str(o) for o in objs] + ["-lm"]
    res = run_cmd(cmd)
    if res.returncode != 0:
        err = (res.stderr or res.stdout).strip()
        return False, err or f"link failed (exit {res.returncode})"
    return True, ""


def time_executable_checksum(
    exe: Path,
    runs: int,
) -> tuple[bool, float, list[float], str, str]:
    """Run 1 warmup + `runs` timed runs; verifies stable CHECKSUM= on every run."""
    samples: list[float] = []
    checksum: str | None = None
    total_iters = max(1, runs) + 1
    for i in range(total_iters):
        t0 = time.perf_counter()
        res = run_cmd([str(exe)])
        dt_ms = (time.perf_counter() - t0) * 1000.0
        if res.returncode != 0:
            err = (res.stderr or res.stdout).strip()
            return False, 0.0, [], "", f"runtime exit {res.returncode}: {err}"
        cs = extract_checksum(res.stdout)
        if cs is None:
            return False, 0.0, [], "", f"missing CHECKSUM= in stdout: {res.stdout.strip()!r}"
        if checksum is None:
            checksum = cs
        elif cs != checksum:
            return False, 0.0, [], cs, f"non-deterministic checksum: {checksum!r} vs {cs!r}"
        if i > 0:
            samples.append(dt_ms)
    return True, statistics.median(samples), samples, checksum or "", ""


def run_c_benchmark(
    name: str,
    *,
    clang_bin: str,
    oxozone_bin: str,
    runs: int,
    compile_runs: int,
    regen_ir: bool,
) -> BenchResult:
    result = BenchResult(name=name, kind="c", shard_count=1)
    try:
        ll_path = ensure_c_ir(name, clang_bin, regen_ir)
    except Exception as exc:
        result.check_msg = "FAIL (ir)"
        result.error_detail = str(exc)
        return result

    work_dir = BUILD_CACHE_DIR / name
    work_dir.mkdir(parents=True, exist_ok=True)
    clang_obj = work_dir / f"{name}_clang.o"
    oxo_obj = work_dir / f"{name}_oxo.o"
    clang_exe = work_dir / f"{name}_clang"
    oxo_exe = work_dir / f"{name}_oxo"

    ok, clang_c_ms, err = time_single_compile(
        [clang_bin] + C_CLANG_OPT_FLAGS + ["-c", str(ll_path), "-o", str(clang_obj)],
        compile_runs,
    )
    if not ok:
        result.check_msg = "FAIL (clang)"
        result.error_detail = f"clang compile failed: {err}"
        return result
    result.clang_compile_ms = clang_c_ms

    ok, oxo_c_ms, err = time_single_compile(
        [oxozone_bin, "-O3", "-c", str(ll_path), "-o", str(oxo_obj)],
        compile_runs,
    )
    if not ok:
        result.check_msg = "FAIL (oxo compile)"
        result.error_detail = f"oxozone compile failed: {err}"
        return result
    result.oxo_compile_ms = oxo_c_ms
    result.compile_speedup = clang_c_ms / oxo_c_ms if oxo_c_ms > 0 else 0.0

    ok, err = link_executable(clang_bin, [clang_obj], clang_exe)
    if not ok:
        result.check_msg = "FAIL (clang link)"
        result.error_detail = err
        return result

    ok, err = link_executable(clang_bin, [oxo_obj], oxo_exe)
    if not ok:
        result.check_msg = "FAIL (oxo link)"
        result.error_detail = err
        return result

    ok, c_run_ms, c_samples, c_cs, err = time_executable_checksum(clang_exe, runs)
    if not ok:
        result.check_msg = "FAIL (clang run)"
        result.error_detail = err
        return result
    result.clang_run_ms = c_run_ms
    result.clang_run_samples_ms = c_samples
    result.clang_checksum = c_cs

    ok, o_run_ms, o_samples, o_cs, err = time_executable_checksum(oxo_exe, runs)
    if not ok:
        result.check_msg = "FAIL (oxo run)"
        result.error_detail = err
        return result
    result.oxo_run_ms = o_run_ms
    result.oxo_run_samples_ms = o_samples
    result.oxo_checksum = o_cs
    result.runtime_ratio = o_run_ms / c_run_ms if c_run_ms > 0 else 0.0

    if c_cs != o_cs:
        result.ok = False
        result.check_msg = "FAIL (mismatch)"
        result.error_detail = f"checksum mismatch: clang={c_cs!r} vs oxozone={o_cs!r}"
        return result

    result.ok = True
    result.check_msg = "PASS"
    return result


def run_blood_benchmark(
    *,
    clang_bin: str,
    oxozone_bin: str,
    runs: int,
    jobs: int,
    regen_ir: bool,
) -> BenchResult:
    result = BenchResult(name="blood_bench", kind="blood")
    try:
        ir_dir = ensure_blood_bench_ir(regen_ir)
        cflags, shards, link_target = parse_blood_manifest(ir_dir)
    except Exception as exc:
        result.check_msg = "FAIL (ir)"
        result.error_detail = str(exc)
        return result

    result.shard_count = len(shards)
    work_dir = BUILD_CACHE_DIR / "blood_bench"
    work_dir.mkdir(parents=True, exist_ok=True)
    clang_exe = work_dir / "blood_bench_clang"
    oxo_exe = work_dir / "blood_bench_oxo"

    ok, clang_objs, c_cpu_ms, c_wall_ms, err = compile_shards_parallel(
        shards,
        work_dir / "obj_clang",
        lambda s, o: [clang_bin, "-c"] + cflags + [str(s), "-o", str(o)],
        jobs,
    )
    if not ok:
        result.check_msg = "FAIL (clang)"
        result.error_detail = err
        return result
    result.clang_compile_ms = c_cpu_ms
    result.clang_compile_wall_ms = c_wall_ms

    ok, oxo_objs, o_cpu_ms, o_wall_ms, err = compile_shards_parallel(
        shards,
        work_dir / "obj_oxo",
        lambda s, o: [oxozone_bin, "-O3", "-c", str(s), "-o", str(o)],
        jobs,
    )
    if not ok:
        result.check_msg = "FAIL (oxo compile)"
        result.error_detail = err
        return result
    result.oxo_compile_ms = o_cpu_ms
    result.oxo_compile_wall_ms = o_wall_ms
    result.compile_speedup = c_cpu_ms / o_cpu_ms if o_cpu_ms > 0 else 0.0

    ok, err = link_executable(clang_bin, clang_objs, clang_exe, link_target)
    if not ok:
        result.check_msg = "FAIL (clang link)"
        result.error_detail = err
        return result

    ok, err = link_executable(clang_bin, oxo_objs, oxo_exe, link_target)
    if not ok:
        result.check_msg = "FAIL (oxo link)"
        result.error_detail = err
        return result

    ok, c_run_ms, c_samples, c_cs, err = time_executable_checksum(clang_exe, runs)
    if not ok:
        result.check_msg = "FAIL (clang run)"
        result.error_detail = err
        return result
    result.clang_run_ms = c_run_ms
    result.clang_run_samples_ms = c_samples
    result.clang_checksum = c_cs

    ok, o_run_ms, o_samples, o_cs, err = time_executable_checksum(oxo_exe, runs)
    if not ok:
        result.check_msg = "FAIL (oxo run)"
        result.error_detail = err
        return result
    result.oxo_run_ms = o_run_ms
    result.oxo_run_samples_ms = o_samples
    result.oxo_checksum = o_cs
    result.runtime_ratio = o_run_ms / c_run_ms if c_run_ms > 0 else 0.0

    if c_cs != o_cs:
        result.ok = False
        result.check_msg = "FAIL (mismatch)"
        result.error_detail = f"checksum mismatch: clang={c_cs!r} vs oxozone={o_cs!r}"
        return result

    result.ok = True
    result.check_msg = "PASS"
    return result


def run_selfhost_benchmark(
    *,
    selfhost_dir: Path,
    clang_bin: str,
    oxozone_bin: str,
    runs: int,
    jobs: int,
) -> BenchResult:
    result = BenchResult(name="selfhost", kind="selfhost")
    try:
        cflags, shards, link_target = parse_blood_manifest(selfhost_dir)
    except Exception as exc:
        result.check_msg = "FAIL (missing)"
        result.error_detail = str(exc)
        return result

    big_shard = selfhost_dir / "0048-shard_50.ll"
    if not big_shard.is_file():
        # Fall back to largest .ll shard if 0048-shard_50.ll is named differently
        big_shard = max(shards, key=lambda p: p.stat().st_size)

    result.shard_count = len(shards)
    work_dir = BUILD_CACHE_DIR / "selfhost"
    work_dir.mkdir(parents=True, exist_ok=True)
    clang_exe = work_dir / "oxozone-by-clang"
    oxo_exe = work_dir / "oxozone-stage1"

    ok, clang_objs, c_cpu_ms, c_wall_ms, err = compile_shards_parallel(
        shards,
        work_dir / "obj_clang",
        lambda s, o: [clang_bin, "-c"] + cflags + [str(s), "-o", str(o)],
        jobs,
    )
    if not ok:
        result.check_msg = "FAIL (clang)"
        result.error_detail = err
        return result
    result.clang_compile_ms = c_cpu_ms
    result.clang_compile_wall_ms = c_wall_ms

    ok, oxo_objs, o_cpu_ms, o_wall_ms, err = compile_shards_parallel(
        shards,
        work_dir / "obj_oxo",
        lambda s, o: [oxozone_bin, "-O3", "-c", str(s), "-o", str(o)],
        jobs,
    )
    if not ok:
        result.check_msg = "FAIL (oxo compile)"
        result.error_detail = err
        return result
    result.oxo_compile_ms = o_cpu_ms
    result.oxo_compile_wall_ms = o_wall_ms
    result.compile_speedup = c_cpu_ms / o_cpu_ms if o_cpu_ms > 0 else 0.0

    ok, err = link_executable(clang_bin, clang_objs, clang_exe, link_target)
    if not ok:
        result.check_msg = "FAIL (clang link)"
        result.error_detail = err
        return result

    ok, err = link_executable(clang_bin, oxo_objs, oxo_exe, link_target)
    if not ok:
        result.check_msg = "FAIL (oxo link)"
        result.error_detail = err
        return result

    def _time_compiler_on_shard(compiler_bin: Path, out_o: Path) -> tuple[bool, float, list[float], str, str]:
        samples: list[float] = []
        digest: str | None = None
        total_iters = max(1, runs) + 1
        for i in range(total_iters):
            t0 = time.perf_counter()
            res = run_cmd([str(compiler_bin), "-O3", "-c", str(big_shard), "-o", str(out_o)])
            dt_ms = (time.perf_counter() - t0) * 1000.0
            if res.returncode != 0:
                err_txt = (res.stderr or res.stdout).strip()
                return False, 0.0, [], "", f"{compiler_bin.name} exit {res.returncode}: {err_txt}"
            cur_digest = hashlib.sha256(out_o.read_bytes()).hexdigest()[:16]
            if digest is None:
                digest = cur_digest
            elif cur_digest != digest:
                return False, 0.0, [], cur_digest, f"non-deterministic .o hash: {digest} vs {cur_digest}"
            if i > 0:
                samples.append(dt_ms)
        return True, statistics.median(samples), samples, digest or "", ""

    ok, c_run_ms, c_samples, c_hash, err = _time_compiler_on_shard(
        clang_exe, work_dir / "shard50_by_clang.o"
    )
    if not ok:
        result.check_msg = "FAIL (clang bin)"
        result.error_detail = err
        return result
    result.clang_run_ms = c_run_ms
    result.clang_run_samples_ms = c_samples
    result.clang_checksum = c_hash

    ok, o_run_ms, o_samples, o_hash, err = _time_compiler_on_shard(
        oxo_exe, work_dir / "shard50_by_stage1.o"
    )
    if not ok:
        result.check_msg = "FAIL (stage1 bin)"
        result.error_detail = err
        return result
    result.oxo_run_ms = o_run_ms
    result.oxo_run_samples_ms = o_samples
    result.oxo_checksum = o_hash
    result.runtime_ratio = o_run_ms / c_run_ms if c_run_ms > 0 else 0.0

    if c_hash != o_hash:
        result.ok = False
        result.check_msg = "FAIL (obj mismatch)"
        result.error_detail = f"stage1 vs clang-built .o sha256 mismatch: {c_hash} vs {o_hash}"
        return result

    result.ok = True
    result.check_msg = "PASS"
    return result


def fmt_ms(v: float) -> str:
    if v <= 0.0:
        return "—"
    return f"{v:.1f}"


def fmt_ratio(v: float) -> str:
    if v <= 0.0:
        return "—"
    return f"{v:.2f}x"


def print_report(results: list[BenchResult]) -> None:
    print()
    print(
        "| Benchmark | clang -O3 (ms) | oxo -O3 (ms) | Runtime Ratio (oxo/clang) "
        "| clang Compile (ms) | oxo Compile (ms) | Compile Speedup | Check |"
    )
    print("|---|---:|---:|---:|---:|---:|---:|:---:|")

    for r in results:
        label = r.name
        if r.kind == "blood":
            label = f"{r.name} ({r.shard_count} shards)"
        elif r.kind == "selfhost":
            label = f"{r.name} ({r.shard_count} shards)"
        print(
            f"| {label} | {fmt_ms(r.clang_run_ms)} | {fmt_ms(r.oxo_run_ms)} "
            f"| {fmt_ratio(r.runtime_ratio)} | {fmt_ms(r.clang_compile_ms)} "
            f"| {fmt_ms(r.oxo_compile_ms)} | {fmt_ratio(r.compile_speedup)} | {r.check_msg} |"
        )

    compute = [r for r in results if r.kind in ("c", "blood") and r.ok]
    all_ok = [r for r in results if r.ok]

    print()
    if compute:
        rt_gm = geomean([r.runtime_ratio for r in compute])
        cp_gm = geomean([r.compile_speedup for r in compute])
        print(
            f"**Geomean Runtime Ratio (compute, {len(compute)} benchmarks):** `{rt_gm:.3f}x` (oxo/clang)  "
        )
        print(
            f"**Geomean Compile Speedup (compute, {len(compute)} benchmarks):** `{cp_gm:.2f}x` (clang/oxo)"
        )

    if any(r.kind == "selfhost" for r in results) and all_ok:
        rt_gm_all = geomean([r.runtime_ratio for r in all_ok])
        cp_gm_all = geomean([r.compile_speedup for r in all_ok])
        print(
            f"**Geomean Runtime Ratio (all incl. selfhost, {len(all_ok)} benchmarks):** `{rt_gm_all:.3f}x` (oxo/clang)  "
        )
        print(
            f"**Geomean Compile Speedup (all incl. selfhost, {len(all_ok)} benchmarks):** `{cp_gm_all:.2f}x` (clang/oxo)"
        )

    # Multi-shard wall vs CPU details
    multi = [r for r in results if r.clang_compile_wall_ms is not None and r.oxo_compile_wall_ms is not None]
    if multi:
        print()
        print("Multi-shard compile notes (table shows total child CPU ms across all shards):")
        for r in multi:
            c_w = r.clang_compile_wall_ms or 0.0
            o_w = r.oxo_compile_wall_ms or 0.0
            w_sp = c_w / o_w if o_w > 0 else 0.0
            extra = (
                f", 0048-shard_50.ll bit-exact sha256={r.oxo_checksum}"
                if r.kind == "selfhost" and r.ok
                else ""
            )
            print(
                f"- `{r.name}` ({r.shard_count} shards): "
                f"wall {c_w:.1f} ms vs {o_w:.1f} ms ({w_sp:.2f}x) | "
                f"CPU {r.clang_compile_ms:.1f} ms vs {r.oxo_compile_ms:.1f} ms ({r.compile_speedup:.2f}x)"
                f"{extra}"
            )

    failures = [r for r in results if not r.ok]
    if failures:
        print("\nFAILURES:", file=sys.stderr)
        for r in failures:
            print(f"  - {r.name} [{r.check_msg}]: {r.error_detail}", file=sys.stderr)


def record_results(
    results: list[BenchResult],
    *,
    oxozone_bin: str,
    runs: int,
    note: str,
) -> None:
    sha, dirty = git_info()
    now = datetime.now(timezone.utc)
    compute_ok = [r for r in results if r.kind in ("c", "blood") and r.ok]
    all_ok = [r for r in results if r.ok]

    bench_map: dict[str, Any] = {}
    for r in results:
        entry: dict[str, Any] = {
            "kind": r.kind,
            "ok": r.ok,
            "check": r.check_msg,
            "clang_run_ms": round(r.clang_run_ms, 3),
            "oxo_run_ms": round(r.oxo_run_ms, 3),
            "runtime_ratio": round(r.runtime_ratio, 4),
            "clang_compile_ms": round(r.clang_compile_ms, 3),
            "oxo_compile_ms": round(r.oxo_compile_ms, 3),
            "compile_speedup": round(r.compile_speedup, 3),
            "checksum": r.oxo_checksum if r.ok else f"clang={r.clang_checksum}|oxo={r.oxo_checksum}",
        }
        if r.clang_compile_wall_ms is not None and r.oxo_compile_wall_ms is not None:
            entry["shard_count"] = r.shard_count
            entry["clang_compile_wall_ms"] = round(r.clang_compile_wall_ms, 3)
            entry["oxo_compile_wall_ms"] = round(r.oxo_compile_wall_ms, 3)
            entry["compile_wall_speedup"] = round(
                r.clang_compile_wall_ms / r.oxo_compile_wall_ms
                if r.oxo_compile_wall_ms > 0
                else 0.0,
                3,
            )
        bench_map[r.name] = entry

    record: dict[str, Any] = {
        "run_id": f"bench-{now.strftime('%Y%m%d-%H%M%S')}-{sha}",
        "date": now.strftime("%Y-%m-%d"),
        "timestamp": now.isoformat(),
        "git_sha": f"{sha}{'-dirty' if dirty else ''}",
        "oxozone_bin": oxozone_bin,
        "runs": runs,
        "all_passed": all(r.ok for r in results),
        "runtime_geomean": round(geomean([r.runtime_ratio for r in compute_ok]), 4),
        "compile_speedup_geomean": round(geomean([r.compile_speedup for r in compute_ok]), 3),
        "overall_runtime_geomean": round(geomean([r.runtime_ratio for r in all_ok]), 4),
        "overall_compile_speedup_geomean": round(geomean([r.compile_speedup for r in all_ok]), 3),
        "benchmarks": bench_map,
    }
    if note:
        record["note"] = note

    RUNS_JSONL.parent.mkdir(parents=True, exist_ok=True)
    with RUNS_JSONL.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, separators=(",", ":")) + "\n")
    print(f"\nRecorded run to {RUNS_JSONL}")


def matches_filter(name: str, filter_spec: str | None) -> bool:
    if not filter_spec:
        return True
    tokens = [tok.strip().lower() for tok in filter_spec.split(",") if tok.strip()]
    low = name.lower()
    return any(tok in low for tok in tokens)


def parse_args(argv: list[str]) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Canonical compile-time & runtime benchmark harness for Oxozone vs clang -O3."
    )
    p.add_argument(
        "--oxo",
        "--oxozone",
        dest="oxo",
        default="/tmp/oxo",
        help="Path to oxo compiler binary (default: /tmp/oxo)",
    )
    p.add_argument(
        "--clang",
        default="clang",
        help="Path to clang compiler binary (default: clang)",
    )
    p.add_argument(
        "--runs",
        type=int,
        default=3,
        help="Number of timed runtime iterations per benchmark (median reported; default: 3)",
    )
    p.add_argument(
        "--compile-runs",
        type=int,
        default=3,
        help="Number of timed compile iterations for single-file C benchmarks (default: 3)",
    )
    p.add_argument(
        "--jobs",
        type=int,
        default=os.cpu_count() or 4,
        help="Parallel worker count for multi-shard benchmarks (default: CPU count)",
    )
    p.add_argument(
        "--include-selfhost",
        action="store_true",
        help="Also benchmark compiling & running the 70-shard self-host corpus",
    )
    p.add_argument(
        "--selfhost-dir",
        default="/tmp/oxozone-selfhost",
        help="Directory holding self-host .ll shards and MANIFEST.txt (default: /tmp/oxozone-selfhost)",
    )
    p.add_argument(
        "--filter",
        default=None,
        help="Comma-separated substring filter for benchmark names (e.g. 'sieve,nbody')",
    )
    p.add_argument(
        "--regen-ir",
        action="store_true",
        help="Force regeneration of cached .ll inputs from C/Blood sources",
    )
    p.add_argument(
        "--record",
        action="store_true",
        help="Append benchmark summary JSON line to runs/index.jsonl",
    )
    p.add_argument(
        "--note",
        default="",
        help="Optional annotation string stored with --record",
    )
    return p.parse_args(argv)


def main(argv: list[str]) -> int:
    args = parse_args(argv)

    oxozone_bin = args.oxo
    if not Path(oxozone_bin).is_file():
        print(f"error: oxo binary not found: {oxozone_bin}", file=sys.stderr)
        return 2
    clang_bin = shutil.which(args.clang) or args.clang
    if not shutil.which(clang_bin) and not Path(clang_bin).is_file():
        print(f"error: clang binary not found: {args.clang}", file=sys.stderr)
        return 2

    t_suite_start = time.perf_counter()
    results: list[BenchResult] = []

    for name in C_BENCHMARKS:
        if not matches_filter(name, args.filter):
            continue
        results.append(
            run_c_benchmark(
                name,
                clang_bin=clang_bin,
                oxozone_bin=oxozone_bin,
                runs=args.runs,
                compile_runs=args.compile_runs,
                regen_ir=args.regen_ir,
            )
        )

    if matches_filter("blood_bench", args.filter):
        results.append(
            run_blood_benchmark(
                clang_bin=clang_bin,
                oxozone_bin=oxozone_bin,
                runs=args.runs,
                jobs=args.jobs,
                regen_ir=args.regen_ir,
            )
        )

    if args.include_selfhost and matches_filter("selfhost", args.filter):
        results.append(
            run_selfhost_benchmark(
                selfhost_dir=Path(args.selfhost_dir),
                clang_bin=clang_bin,
                oxozone_bin=oxozone_bin,
                runs=args.runs,
                jobs=args.jobs,
            )
        )

    if not results:
        print(f"error: no benchmarks matched --filter={args.filter!r}", file=sys.stderr)
        return 2

    print_report(results)
    elapsed_s = time.perf_counter() - t_suite_start
    print(f"\nTotal benchmark wall time: {elapsed_s:.2f}s (runs={args.runs}, jobs={args.jobs})")

    if args.record:
        record_results(
            results,
            oxozone_bin=oxozone_bin,
            runs=args.runs,
            note=args.note,
        )

    return 0 if all(r.ok for r in results) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
