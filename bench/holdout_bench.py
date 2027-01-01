#!/usr/bin/env python3
"""UNTOUCHED HOLDOUT BENCHMARK SUITE for Oxozone vs clang (-O3 -flto=thin by default; --include-o3 adds -O3 & --lto off).

================================================================================
STRICT HOLDOUT DISCIPLINE — READ BEFORE TOUCHING ANYTHING
================================================================================
The 4 pure-Blood applications in this suite (`bsort`, `bdiff`, `bmd`, `btoml`)
are STRICTLY HELD-OUT out-of-distribution generalization benchmarks:

  - NEVER profile these apps (no `/usr/bin/sample`, no perf counters).
  - NEVER disassemble or inspect generated IR/assembly for these apps.
  - NEVER tune compiler heuristics, thresholds, ML weights, or pass ordering
    against these apps.
  - ONLY run `bench/holdout_bench.py` at wave checkpoints to measure true
    out-of-distribution generalization and append results to
    `runs/holdout_index.jsonl`.
================================================================================

Measures BOTH:
  1. Compiled-Program Runtime Quality (adaptive warmup + N timed runs, median ms,
     100% exact exit-code + stdout SHA-256 parity)
  2. Compile + Link Wall Time (parallel build at --jobs workers, cold ThinLTO)

across 4 pure-Blood workspace applications from `bench/.cache/repos/blood`:
  - bsort  (apps/bsort, entry `bsort.main`)  -- numeric & line sorting (`--parallel=1`)
  - bdiff  (apps/bdiff, entry `bdiff.main`)  -- unified diff (`-u`, exit code 1)
  - bmd    (apps/bmd,   entry `bmd.main`)    -- GFM Markdown -> HTML5 (`--gfm --html`)
  - btoml  (apps/btoml, entry `btoml.main`)  -- canonical TOML formatter (`fmt`)
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
import math
import os
from pathlib import Path
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from typing import Any


BENCH_DIR = Path(__file__).resolve().parent
REPO_ROOT = BENCH_DIR.parent
CACHE_DIR = BENCH_DIR / ".cache"
HOLDOUT_IR_DIR = CACHE_DIR / "holdout_ir"
HOLDOUT_BIN_DIR = CACHE_DIR / "holdout_bin"
HOLDOUT_CORPUS_DIR = CACHE_DIR / "holdout_corpus"
BLOOD_REPO_DIR = CACHE_DIR / "repos" / "blood"
RUNS_JSONL = REPO_ROOT / "runs" / "holdout_index.jsonl"

TARGET_FLAG = "--target=arm64-apple-macosx15.0"
CLANG_O3_COMPILE_FLAGS = [
    "-O3",
    "-mcpu=apple-m1",
    "-ffp-contract=off",
    "-Wno-override-module",
    TARGET_FLAG,
]
CLANG_THIN_COMPILE_FLAGS = [
    "-O3",
    "-flto=thin",
    "-mcpu=apple-m1",
    "-ffp-contract=off",
    "-Wno-override-module",
    TARGET_FLAG,
]
CLANG_O3_LINK_FLAGS = [TARGET_FLAG]
CLANG_THIN_LINK_FLAGS = ["-flto=thin", "-mcpu=apple-m1", TARGET_FLAG]

THIN_MODES = ("clang_thin", "oxo_thin")
ALL_MODES = ("clang_o3", "clang_thin", "oxo_off", "oxo_thin")
MODES = ALL_MODES
APP_ORDER = ("bsort", "bdiff", "bmd", "btoml")
APP_ENTRIES = {
    "bsort": "bsort.main",
    "bdiff": "bdiff.main",
    "bmd": "bmd.main",
    "btoml": "btoml.main",
}

HOLDOUT_CORPUS_VERSION = "holdout-corpus-v3"

WARMUP_FAST_THRESHOLD_MS = 50.0
WARMUP_PROBE_MAX_MS = 500.0
WARMUP_MAX_RUNS = 8
WARMUP_BUDGET_MS = 250.0


@dataclass
class BuildOutcome:
    mode: str
    ok: bool = False
    exe_path: Path | None = None
    total_wall_ms: float = 0.0
    compile_wall_ms: float = 0.0
    link_wall_ms: float = 0.0
    cached: bool = False
    codesign_ok: bool = True
    error: str = ""


@dataclass
class SubWorkloadRun:
    name: str
    ok: bool = False
    median_ms: float = 0.0
    samples_ms: list[float] = field(default_factory=list)
    digest: str = ""
    exit_code: int = 0
    error: str = ""


@dataclass
class ModeRunOutcome:
    mode: str
    ok: bool = False
    primary_ms: float = 0.0
    samples_ms: list[float] = field(default_factory=list)
    sub_workloads: dict[str, SubWorkloadRun] = field(default_factory=dict)
    breakdown_ms: dict[str, float] = field(default_factory=dict)
    parity_signature: Any = None
    error: str = ""


@dataclass
class AppResult:
    name: str
    shard_count: int = 0
    builds: dict[str, BuildOutcome] = field(default_factory=dict)
    runs: dict[str, ModeRunOutcome] = field(default_factory=dict)
    parity_ok: bool = False
    parity_msg: str = "FAIL"
    parity_errors: list[str] = field(default_factory=list)
    ratios_vs_clang_o3: dict[str, float] = field(default_factory=dict)
    ratio_oxo_thin_vs_clang_thin: float = 0.0
    speedup_oxo_off_vs_clang_o3: float = 0.0
    speedup_oxo_thin_vs_clang_o3: float = 0.0
    speedup_oxo_thin_vs_clang_thin: float = 0.0


def geomean(values: list[float]) -> float:
    valid = [v for v in values if v > 0.0 and math.isfinite(v)]
    if not valid:
        return 0.0
    return math.exp(sum(math.log(v) for v in valid) / len(valid))


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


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


def run_cmd_text(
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


def run_cmd_bytes(
    cmd: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        env=env,
        text=False,
        capture_output=True,
        check=False,
    )


def find_manifest(ir_dir: Path) -> Path:
    for name in ("manifest.txt", "MANIFEST.txt"):
        p = ir_dir / name
        if p.is_file():
            return p
    raise FileNotFoundError(f"Missing manifest.txt / MANIFEST.txt in {ir_dir}")


def parse_manifest(ir_dir: Path) -> tuple[Path, list[Path], dict[str, str]]:
    manifest_path = find_manifest(ir_dir)
    headers: dict[str, str] = {}
    shards: list[Path] = []
    for raw_line in manifest_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if len(line) > 5 and line[:4].isdigit() and ".ll " in line:
            shard_name = line.split()[0]
            shard_path = ir_dir / shard_name
            if not shard_path.is_file():
                raise FileNotFoundError(f"Manifest shard missing: {shard_path}")
            shards.append(shard_path)
        elif ": " in line:
            k, v = line.split(": ", 1)
            headers[k.strip()] = v.strip()
    if not shards:
        raise RuntimeError(f"No .ll shards listed in {manifest_path}")
    return manifest_path, shards, headers


def ensure_holdout_ir(app: str, refresh: bool = False) -> Path:
    ir_dir = HOLDOUT_IR_DIR / app / "ir"
    has_manifest = any((ir_dir / n).is_file() for n in ("manifest.txt", "MANIFEST.txt"))
    if refresh or not has_manifest:
        if not BLOOD_REPO_DIR.is_dir():
            raise FileNotFoundError(f"Missing Blood workspace repo at {BLOOD_REPO_DIR}")
        blood_bin = find_blood_bin()
        entry = APP_ENTRIES[app]
        if ir_dir.exists():
            shutil.rmtree(ir_dir)
        ir_dir.parent.mkdir(parents=True, exist_ok=True)
        env = os.environ.copy()
        blood_dir = str(Path(blood_bin).parent)
        if blood_dir not in env.get("PATH", "").split(":"):
            env["PATH"] = f"{blood_dir}:{env.get('PATH', '')}"
        print(f"[ir] Emitting {app} ({entry}) IR -> {ir_dir}", flush=True)
        t0 = time.perf_counter()
        res = run_cmd_text(
            [blood_bin, "build", entry, "--release", "--emit", "ir", "-o", str(ir_dir)],
            cwd=BLOOD_REPO_DIR,
            env=env,
        )
        if res.returncode != 0:
            raise RuntimeError(
                f"Failed to emit {app} IR:\n{(res.stderr or res.stdout).strip()}"
            )
        dt = time.perf_counter() - t0
        _, shards, _ = parse_manifest(ir_dir)
        print(f"[ir] Emitted {app}: {len(shards)} shards in {dt:.2f}s", flush=True)
    return ir_dir


def ensure_holdout_corpus(refresh: bool = False) -> Path:
    """Generate deterministic corpora for bsort, bdiff, bmd, and btoml."""
    version_file = HOLDOUT_CORPUS_DIR / ".version"
    required_files = (
        "nums500k.txt",
        "lines_5m.txt",
        "old_diff.txt",
        "new_diff.txt",
        "md_corpus.md",
        "toml_corpus.toml",
    )
    if (
        not refresh
        and version_file.is_file()
        and version_file.read_text(encoding="utf-8").strip() == HOLDOUT_CORPUS_VERSION
        and all((HOLDOUT_CORPUS_DIR / f).is_file() for f in required_files)
    ):
        return HOLDOUT_CORPUS_DIR

    HOLDOUT_CORPUS_DIR.mkdir(parents=True, exist_ok=True)
    if version_file.exists():
        version_file.unlink()

    t0 = time.perf_counter()
    print(f"[corpus] Generating deterministic holdout corpora in {HOLDOUT_CORPUS_DIR}...", flush=True)

    # 1. bsort_nums: nums500k.txt (500,000 signed/unsigned numbers via two-LCG)
    s1, s2 = 13, 29
    with (HOLDOUT_CORPUS_DIR / "nums500k.txt").open("w", encoding="ascii", buffering=1 << 20) as fh:
        buf: list[str] = []
        for i in range(500_000):
            s1 = (s1 * 251 + 11) % 32749
            s2 = (s2 * 241 + 7) % 32719
            r = s1 * 32719 + s2
            rem = r % 10
            if rem < 4:
                val = -(r % 500_000_000)
            elif rem == 4:
                val = 0
            else:
                val = r % 1_000_000_000
            buf.append(f"{val}\n")
            if len(buf) >= 25_000:
                fh.write("".join(buf))
                buf.clear()
        if buf:
            fh.write("".join(buf))

    # 2. bsort_lines: lines_5m.txt (~10 MB, 200,000 log/path lines with shared prefixes via two-LCG)
    prefixes = (
        "alpha", "bravo", "charlie", "delta", "echo", "foxtrot",
        "golf", "hotel", "india", "juliet", "kilo", "lima",
        "mike", "november", "oscar", "papa", "quebec", "romeo",
        "sierra", "tango", "uniform", "victor", "whiskey", "xray",
        "yankee", "zulu",
    )
    tags = ("core", "net", "disk", "auth", "sched", "cache", "rpc", "sql", "tls", "io")
    s1, s2 = 31, 47
    with (HOLDOUT_CORPUS_DIR / "lines_5m.txt").open("w", encoding="ascii", buffering=1 << 20) as fh:
        buf = []
        for i in range(200_000):
            s1 = (s1 * 251 + 11) % 32749
            s2 = (s2 * 241 + 7) % 32719
            r = s1 * 32719 + s2
            p1 = prefixes[r % len(prefixes)]
            p2 = prefixes[(r // 29) % len(prefixes)]
            tag = tags[(r // 7) % len(tags)]
            buf.append(
                f"2026-12-29T12:{r % 4:02d} /{p1}/{tag}/{p2}-{r % 9973:04d} key={r:08x}\n"
            )
            if len(buf) >= 20_000:
                fh.write("".join(buf))
                buf.clear()
        if buf:
            fh.write("".join(buf))

    # 3. bdiff: old_diff.txt & new_diff.txt (~450,000 realistic code-like lines with ~5% edits/inserts/deletes)
    verbs = ("load", "store", "parse", "emit", "check", "merge", "split", "flush", "scan", "hash")
    nouns = ("block", "frame", "node", "edge", "slot", "page", "chunk", "record", "table", "index")
    s1, s2 = 53, 67
    old_lines: list[str] = []
    for i in range(450_000):
        s1 = (s1 * 251 + 11) % 32749
        s2 = (s2 * 241 + 7) % 32719
        r = s1 * 32719 + s2
        mod = i % 16
        if mod == 0:
            old_lines.append(f"fn block_{i // 16:04d}(ctx: &mut Ctx) -> i64 {{\n")
        elif mod == 15:
            old_lines.append("    return acc;\n}\n")
        elif mod == 7:
            old_lines.append("    if acc < 0 { acc = -acc; }\n")
        elif mod == 11:
            old_lines.append("    ctx.commit();\n")
        else:
            v = verbs[r % len(verbs)]
            n = nouns[(r // 11) % len(nouns)]
            old_lines.append(
                f"    acc += {v}_{n}(ctx, {r % 64}, 0x{r % 16:02x});\n"
            )

    new_lines: list[str] = []
    s1, s2 = 71, 89
    idx = 0
    total_old = len(old_lines)
    while idx < total_old:
        s1 = (s1 * 251 + 11) % 32749
        s2 = (s2 * 241 + 7) % 32719
        r = s1 * 32719 + s2
        roll = r % 200
        if roll < 5:
            # ~2.5% single-line edit
            new_lines.append(old_lines[idx].rstrip("\n") + f" // rev={r % 100}\n")
            idx += 1
        elif roll < 7:
            # ~1.0% delete 1-3 lines
            skip = 1 + (r % 3)
            idx += skip
        elif roll < 10:
            # ~1.5% insert 1-3 lines before current line
            ins_n = 1 + (r % 3)
            for k in range(ins_n):
                new_lines.append(
                    f"    acc ^= patch_node(ctx, {(r + k * 17) % 64}, 2);\n"
                )
            new_lines.append(old_lines[idx])
            idx += 1
        else:
            new_lines.append(old_lines[idx])
            idx += 1

    (HOLDOUT_CORPUS_DIR / "old_diff.txt").write_text("".join(old_lines), encoding="ascii")
    (HOLDOUT_CORPUS_DIR / "new_diff.txt").write_text("".join(new_lines), encoding="ascii")

    # 4. bmd: md_corpus.md (~3.0 MB rich GFM + Blood repo .md docs repeated deterministically)
    gfm_seed = """\
## Overview & Feature Matrix

This section exercises **bold**, *italic*, ***bold-italic***, ~~strikethrough~~,
`inline_code(x + 1)`, [Markdown links](https://example.org/docs/guide?v=1&ref=gfm),
and autolinks like https://example.org/status/ok.

| Component | Target | Latency (ms) | Status | Notes |
| :--- | :---: | ---: | :---: | :--- |
| Parser | `arm64` | 12.4 | **pass** | Zero-copy slices |
| Optimizer | `arm64` | 18.9 | *active* | SSA + KnownBits |
| Codegen | `arm64` | 9.1 | ~~legacy~~ | 2-sweep linear |
| Linker | `macho` | 3.2 | `ready` | Direct MH_EXECUTE |

> Nested blockquote with **emphasis**, `code`, and a [reference link](https://example.org/spec).
>
> - [x] Parse CommonMark 0.31.2 blocks and inlines
> - [x] Render GFM tables, strikethrough, and task lists
> - [ ] Stream very large documents without quadratic scans

1. First ordered item with nested bullets:
   - Sub-item A with `foo_bar_baz(1, 2, 3)`
   - Sub-item B with *nested **strong** text*
2. Second ordered item with fenced code:

```blood
fn sum_squares(xs: &[i64]) -> i64 {
    let mut acc: i64 = 0;
    for x in xs {
        acc += x * x;
    }
    acc
}
```

---

"""
    doc_chunks: list[str] = [gfm_seed]
    if BLOOD_REPO_DIR.is_dir():
        candidates: list[Path] = []
        top_readme = BLOOD_REPO_DIR / "README.md"
        if top_readme.is_file():
            candidates.append(top_readme)
        docs_dir = BLOOD_REPO_DIR / "docs"
        if docs_dir.is_dir():
            candidates.extend(sorted(docs_dir.glob("*.md")))
        for p in candidates:
            try:
                doc_chunks.append(p.read_text(encoding="utf-8"))
            except Exception:
                pass
    unit_md = "\n\n".join(doc_chunks) + "\n\n"
    target_md_bytes = 14_000_000
    md_parts: list[str] = []
    md_size = 0
    sec_idx = 0
    while md_size < target_md_bytes:
        hdr = f"# Holdout Document Part {sec_idx:03d}\n\n"
        piece = hdr + unit_md
        md_parts.append(piece)
        md_size += len(piece.encode("utf-8"))
        sec_idx += 1
    (HOLDOUT_CORPUS_DIR / "md_corpus.md").write_text("".join(md_parts), encoding="utf-8")

    # 5. btoml: toml_corpus.toml (~2.0 MB valid TOML 1.1 with unnormalized formatting)
    s1, s2 = 97, 101
    regions = ("us-east-1", "us-west-2", "eu-west-1", "eu-central-1", "ap-northeast-1")
    protocols = ("http2", "grpc", "quic", "tcp")
    toml_parts: list[str] = [
        "# Synthetic TOML 1.1 holdout corpus for canonical formatting\n",
        'schema_version   =   "1.1"\n',
        "generated_at = 2026-12-29T12:00:00Z\n\n",
    ]
    toml_bytes = sum(len(p) for p in toml_parts)
    target_toml_bytes = 11_000_000
    blk = 0
    while toml_bytes < target_toml_bytes:
        s1 = (s1 * 251 + 11) % 32749
        s2 = (s2 * 241 + 7) % 32719
        r = s1 * 32719 + s2
        reg = regions[r % len(regions)]
        proto = protocols[(r // 5) % len(protocols)]
        port = 8000 + (r % 2000)
        enabled = "true" if (r % 3 != 0) else "false"
        ratio = f"{(r % 1000) / 100.0:.2f}"
        sci = f"{(r % 90 + 10) / 10.0:.1f}e-{(r % 4) + 1}"
        day = (blk % 28) + 1
        hr = blk % 24
        mn = r % 60
        sc = (r // 60) % 60
        chunk = (
            f"# Configuration block {blk}\n"
            f"[service_{blk:04d}]\n"
            f'name   =   "svc-{blk:04d}\\t\\"{reg}\\"\\n\\\\root"  # inline comment\n'
            f"raw_path = '/var/lib/services/svc_{blk:04d}/data'\n"
            f"enabled  =  {enabled}\n"
            f"port = {port}\n"
            f"max_bytes = 1_048_{500 + (r % 499):03d}\n"
            f"mask = 0x{r & 0xFFFF:04x}\n"
            f"load_factor   =   {ratio}\n"
            f"epsilon = {sci}\n"
            f"updated_at = 2026-12-{day:02d}T{hr:02d}:{mn:02d}:{sc:02d}Z\n"
            f"release_date = 2026-12-{day:02d}\n"
            f'tags   =   [ "{reg}",   "{proto}",  "tier-{r % 4}",   "v{blk % 9}" ]\n'
            f'endpoint = {{ host = "node-{r % 256:03d}.internal", port = {port}, tls = {enabled}, weight = {1 + (r % 10)} }}\n'
            f"\n"
            f"[[service_{blk:04d}.routes]]\n"
            f'path = "/api/v1/items/{blk}"\n'
            f"timeout_ms   =   {50 + (r % 950)}\n"
            f"retries = {r % 5}\n"
            f"\n"
            f"[[service_{blk:04d}.routes]]\n"
            f'path = "/healthz/{blk}"\n'
            f"timeout_ms = {10 + (r % 90)}\n"
            f"retries   =   0\n\n"
        )
        toml_parts.append(chunk)
        toml_bytes += len(chunk)
        blk += 1
    (HOLDOUT_CORPUS_DIR / "toml_corpus.toml").write_text("".join(toml_parts), encoding="utf-8")

    version_file.write_text(f"{HOLDOUT_CORPUS_VERSION}\n", encoding="utf-8")
    dt = time.perf_counter() - t0
    sizes = ", ".join(
        f"{f}={(HOLDOUT_CORPUS_DIR / f).stat().st_size / (1024 * 1024):.2f}MB"
        for f in required_files
    )
    print(f"[corpus] Done in {dt:.2f}s ({sizes})", flush=True)
    return HOLDOUT_CORPUS_DIR


def clang_version_string(clang_bin: str) -> str:
    res = run_cmd_text([clang_bin, "--version"])
    if res.returncode != 0:
        return "unknown"
    return (res.stdout.splitlines()[0] if res.stdout else "unknown").strip()


def verify_codesign(exe: Path) -> tuple[bool, str]:
    res = run_cmd_text(["codesign", "--verify", "--strict", str(exe)])
    if res.returncode != 0:
        return False, (res.stderr or res.stdout).strip() or f"codesign exit {res.returncode}"
    return True, ""


def build_clang_mode(
    app: str,
    mode: str,
    *,
    clang_bin: str,
    clang_ver: str,
    manifest_path: Path,
    manifest_hash: str,
    shards: list[Path],
    jobs: int,
    skip_if_cached: bool,
) -> BuildOutcome:
    assert mode in ("clang_o3", "clang_thin")
    out_dir = HOLDOUT_BIN_DIR / app
    out_dir.mkdir(parents=True, exist_ok=True)
    exe_path = out_dir / f"{app}_{mode}"
    meta_path = out_dir / f"{app}_{mode}.meta.json"

    compile_flags = CLANG_O3_COMPILE_FLAGS if mode == "clang_o3" else CLANG_THIN_COMPILE_FLAGS
    link_flags = CLANG_O3_LINK_FLAGS if mode == "clang_o3" else CLANG_THIN_LINK_FLAGS

    if skip_if_cached and exe_path.is_file() and meta_path.is_file():
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            if (
                meta.get("manifest_sha256") == manifest_hash
                and meta.get("clang_version") == clang_ver
                and meta.get("compile_flags") == compile_flags
                and meta.get("link_flags") == link_flags
            ):
                return BuildOutcome(
                    mode=mode,
                    ok=True,
                    exe_path=exe_path,
                    total_wall_ms=float(meta.get("total_wall_ms", 0.0)),
                    compile_wall_ms=float(meta.get("compile_wall_ms", 0.0)),
                    link_wall_ms=float(meta.get("link_wall_ms", 0.0)),
                    cached=True,
                    codesign_ok=True,
                )
        except Exception:
            pass

    outcome = BuildOutcome(mode=mode, exe_path=exe_path)
    if exe_path.exists():
        exe_path.unlink()

    with tempfile.TemporaryDirectory(prefix=f"holdout_{app}_{mode}_") as tmp:
        obj_dir = Path(tmp)

        def _compile_one(shard: Path) -> tuple[bool, Path, str]:
            out_o = obj_dir / f"{shard.name}.o"
            cmd = [clang_bin] + compile_flags + ["-c", str(shard), "-o", str(out_o)]
            res = run_cmd_text(cmd)
            if res.returncode != 0:
                err = (res.stderr or res.stdout).strip()
                return False, out_o, f"{shard.name}: {err or f'exit {res.returncode}'}"
            return True, out_o, ""

        t_start = time.perf_counter()
        with ThreadPoolExecutor(max_workers=jobs) as pool:
            results = list(pool.map(_compile_one, shards))
        t_compiled = time.perf_counter()

        objs: list[Path] = []
        errors: list[str] = []
        for ok, obj_p, err in results:
            if ok:
                objs.append(obj_p)
            else:
                errors.append(err)
        if errors:
            outcome.error = "; ".join(errors[:3])
            return outcome

        # No -cache_path_lto passed for clang_thin so ThinLTO runs 100% cold without cache hits.
        link_cmd = [clang_bin] + link_flags + [str(o) for o in objs] + ["-o", str(exe_path)]
        link_res = run_cmd_text(link_cmd)
        t_end = time.perf_counter()

        if link_res.returncode != 0:
            err = (link_res.stderr or link_res.stdout).strip()
            outcome.error = f"link failed: {err or f'exit {link_res.returncode}'}"
            return outcome

        outcome.compile_wall_ms = (t_compiled - t_start) * 1000.0
        outcome.link_wall_ms = (t_end - t_compiled) * 1000.0
        outcome.total_wall_ms = (t_end - t_start) * 1000.0
        outcome.ok = True

    meta = {
        "app": app,
        "mode": mode,
        "manifest_path": str(manifest_path),
        "manifest_sha256": manifest_hash,
        "clang_version": clang_ver,
        "compile_flags": compile_flags,
        "link_flags": link_flags,
        "jobs": jobs,
        "total_wall_ms": round(outcome.total_wall_ms, 3),
        "compile_wall_ms": round(outcome.compile_wall_ms, 3),
        "link_wall_ms": round(outcome.link_wall_ms, 3),
    }
    meta_path.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    return outcome


def build_oxozone_mode(
    app: str,
    mode: str,
    *,
    oxozone_bin: str,
    manifest_path: Path,
    jobs: int,
) -> BuildOutcome:
    assert mode in ("oxo_off", "oxo_thin")
    lto_arg = "off" if mode == "oxo_off" else "thin"
    out_dir = HOLDOUT_BIN_DIR / app
    out_dir.mkdir(parents=True, exist_ok=True)
    exe_path = out_dir / f"{app}_{mode}"
    if exe_path.exists():
        exe_path.unlink()

    outcome = BuildOutcome(mode=mode, exe_path=exe_path)
    cmd = [
        oxozone_bin,
        "--batch",
        "--manifest",
        str(manifest_path),
        "--lto",
        lto_arg,
        "--direct-exe",
        "--jobs",
        str(jobs),
        "-o",
        str(exe_path),
    ]
    t0 = time.perf_counter()
    res = run_cmd_text(cmd)
    t1 = time.perf_counter()
    if res.returncode != 0:
        err = (res.stderr or res.stdout).strip()
        outcome.error = f"oxozone failed (exit {res.returncode}): {err}"
        return outcome

    outcome.total_wall_ms = (t1 - t0) * 1000.0
    outcome.compile_wall_ms = outcome.total_wall_ms
    outcome.link_wall_ms = 0.0

    cs_ok, cs_err = verify_codesign(exe_path)
    outcome.codesign_ok = cs_ok
    if not cs_ok:
        outcome.ok = False
        outcome.error = f"codesign --verify --strict failed: {cs_err}"
        return outcome

    outcome.ok = True
    return outcome


def should_continue_warmup(
    warmup_count: int,
    last_dt_ms: float,
    post_cold_warmup_ms: float,
    fast_seen: bool,
) -> bool:
    """Adaptive warmup matching macro_bench.py to eliminate macOS fresh-inode / AMFI ramp tails."""
    if warmup_count >= WARMUP_MAX_RUNS:
        return False
    if warmup_count == 1:
        return last_dt_ms < WARMUP_PROBE_MAX_MS
    return fast_seen and (post_cold_warmup_ms + last_dt_ms <= WARMUP_BUDGET_MS)


def rotated_mode_order(modes: list[str], round_idx: int) -> list[str]:
    """Rotate mode execution order each round to cancel thermal/background drift."""
    if not modes:
        return []
    offset = round_idx % len(modes)
    return modes[offset:] + modes[:offset]


def run_cli_subworkload_interleaved(
    name: str,
    mode_cmds: dict[str, list[str]],
    *,
    runs: int,
    expected_exit_codes: tuple[int, ...] = (0,),
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
) -> dict[str, SubWorkloadRun]:
    modes = list(mode_cmds.keys())
    outcomes: dict[str, SubWorkloadRun] = {m: SubWorkloadRun(name=name) for m in modes}
    samples: dict[str, list[float]] = {m: [] for m in modes}
    ref_digest: dict[str, str | None] = {m: None for m in modes}
    ref_rc: dict[str, int | None] = {m: None for m in modes}
    timed_runs = max(1, runs)

    def _exec_once(mode: str) -> tuple[float, str | None]:
        t0 = time.perf_counter()
        res = run_cmd_bytes(mode_cmds[mode], cwd=cwd, env=env)
        dt_ms = (time.perf_counter() - t0) * 1000.0
        if res.returncode not in expected_exit_codes:
            err = (res.stderr or res.stdout).decode("utf-8", errors="replace").strip()
            outcomes[mode].exit_code = res.returncode
            return (
                dt_ms,
                f"unexpected exit {res.returncode} (expected {expected_exit_codes}): {err[:400]}",
            )
        digest = sha256_bytes(res.stdout)
        if ref_digest[mode] is None:
            ref_digest[mode] = digest
            ref_rc[mode] = res.returncode
        elif digest != ref_digest[mode] or res.returncode != ref_rc[mode]:
            prev = ref_digest[mode] or ""
            return (
                dt_ms,
                f"non-deterministic output: rc {ref_rc[mode]}->{res.returncode}, "
                f"sha {prev[:16]} vs {digest[:16]}",
            )
        return dt_ms, None

    # Adaptive warmup per mode first to eliminate cold-start / AMFI ramp tails.
    for mode in modes:
        warmup_count = 0
        post_cold_warmup_ms = 0.0
        fast_seen = False
        while True:
            dt_ms, err = _exec_once(mode)
            if err is not None:
                outcomes[mode].error = err
                break
            warmup_count += 1
            if warmup_count >= 2:
                post_cold_warmup_ms += dt_ms
            if dt_ms < WARMUP_FAST_THRESHOLD_MS:
                fast_seen = True
            if not should_continue_warmup(warmup_count, dt_ms, post_cold_warmup_ms, fast_seen):
                break

    # Interleaved timed rounds with rotating mode order across rounds.
    active_modes = [m for m in modes if not outcomes[m].error]
    for r in range(timed_runs):
        for mode in rotated_mode_order(active_modes, r):
            if outcomes[mode].error:
                continue
            dt_ms, err = _exec_once(mode)
            if err is not None:
                outcomes[mode].error = err
                continue
            samples[mode].append(dt_ms)

    for mode in modes:
        out = outcomes[mode]
        if out.error:
            continue
        out.ok = True
        out.samples_ms = samples[mode]
        out.median_ms = statistics.median(samples[mode])
        out.digest = ref_digest[mode] or ""
        out.exit_code = ref_rc[mode] if ref_rc[mode] is not None else 0
    return outcomes


def run_multi_subworkload_app_interleaved(
    mode_exes: dict[str, Path],
    specs: list[tuple[str, list[str], dict[str, str], tuple[int, ...]]],
    runs: int,
) -> dict[str, ModeRunOutcome]:
    modes = list(mode_exes.keys())
    outcomes: dict[str, ModeRunOutcome] = {m: ModeRunOutcome(mode=m) for m in modes}
    sig_items: dict[str, list[tuple[str, int, str]]] = {m: [] for m in modes}

    for sub_name, args, extra_env, expected_rcs in specs:
        live_modes = [m for m in modes if not outcomes[m].error]
        if not live_modes:
            break
        env = os.environ.copy()
        env.update(extra_env)
        mode_cmds = {m: [str(mode_exes[m])] + args for m in live_modes}
        sub_outcomes = run_cli_subworkload_interleaved(
            sub_name,
            mode_cmds,
            runs=runs,
            expected_exit_codes=expected_rcs,
            env=env,
        )
        for m in live_modes:
            sub = sub_outcomes[m]
            outcomes[m].sub_workloads[sub_name] = sub
            if not sub.ok:
                outcomes[m].error = f"{sub_name}: {sub.error}"
            else:
                outcomes[m].breakdown_ms[sub_name] = sub.median_ms
                sig_items[m].append((sub_name, sub.exit_code, sub.digest))

    for m in modes:
        out = outcomes[m]
        if out.error:
            continue
        out.ok = True
        out.primary_ms = sum(sw.median_ms for sw in out.sub_workloads.values())
        if len(out.sub_workloads) == 1:
            only_sw = next(iter(out.sub_workloads.values()))
            out.samples_ms = list(only_sw.samples_ms)
        out.parity_signature = tuple(sig_items[m])
    return outcomes


def run_app_runtime_interleaved(
    app: str,
    mode_exes: dict[str, Path],
    *,
    corpus_dir: Path,
    runs: int,
) -> dict[str, ModeRunOutcome]:
    if not mode_exes:
        return {}
    c_env = {"LC_ALL": "C"}
    if app == "bsort":
        specs = [
            ("bsort_nums", ["--parallel=1", "-n", str(corpus_dir / "nums500k.txt")], c_env, (0,)),
            ("bsort_lines", ["--parallel=1", str(corpus_dir / "lines_5m.txt")], c_env, (0,)),
        ]
        return run_multi_subworkload_app_interleaved(mode_exes, specs, runs)
    if app == "bdiff":
        specs = [
            (
                "bdiff_unified",
                [
                    "-u",
                    "--label",
                    "old",
                    "--label",
                    "new",
                    str(corpus_dir / "old_diff.txt"),
                    str(corpus_dir / "new_diff.txt"),
                ],
                c_env,
                (1,),
            ),
        ]
        return run_multi_subworkload_app_interleaved(mode_exes, specs, runs)
    if app == "bmd":
        specs = [
            ("bmd_gfm", ["--gfm", "--html", str(corpus_dir / "md_corpus.md")], c_env, (0,)),
        ]
        return run_multi_subworkload_app_interleaved(mode_exes, specs, runs)
    if app == "btoml":
        specs = [
            ("btoml_fmt", ["fmt", str(corpus_dir / "toml_corpus.toml")], c_env, (0,)),
        ]
        return run_multi_subworkload_app_interleaved(mode_exes, specs, runs)
    raise ValueError(f"Unknown holdout app: {app}")


def compute_app_metrics(app_res: AppResult, modes: tuple[str, ...] = THIN_MODES) -> None:
    b_co3 = app_res.builds.get("clang_o3")
    b_cthin = app_res.builds.get("clang_thin")
    b_ooff = app_res.builds.get("oxo_off")
    b_othin = app_res.builds.get("oxo_thin")
    if b_co3 and b_co3.ok and b_ooff and b_ooff.ok and b_ooff.total_wall_ms > 0:
        app_res.speedup_oxo_off_vs_clang_o3 = b_co3.total_wall_ms / b_ooff.total_wall_ms
    if b_co3 and b_co3.ok and b_othin and b_othin.ok and b_othin.total_wall_ms > 0:
        app_res.speedup_oxo_thin_vs_clang_o3 = b_co3.total_wall_ms / b_othin.total_wall_ms
    if b_cthin and b_cthin.ok and b_othin and b_othin.ok and b_othin.total_wall_ms > 0:
        app_res.speedup_oxo_thin_vs_clang_thin = b_cthin.total_wall_ms / b_othin.total_wall_ms

    errors: list[str] = []
    for m in modes:
        b = app_res.builds.get(m)
        if not b or not b.ok:
            errors.append(f"{m} build failed: {b.error if b else 'missing'}")
            continue
        r = app_res.runs.get(m)
        if not r or not r.ok:
            errors.append(f"{m} runtime failed: {r.error if r else 'missing'}")

    baseline_mode = "clang_o3" if "clang_o3" in modes else "clang_thin"
    r_base = app_res.runs.get(baseline_mode)
    if r_base and r_base.ok:
        for m in modes:
            if m == baseline_mode:
                continue
            rm = app_res.runs.get(m)
            if rm and rm.ok and rm.parity_signature != r_base.parity_signature:
                errors.append(
                    f"PARITY MISMATCH {m} vs {baseline_mode}: {rm.parity_signature!r} != {r_base.parity_signature!r}"
                )

    app_res.parity_errors = errors
    if not errors:
        app_res.parity_ok = True
        app_res.parity_msg = "EXACT"
    else:
        app_res.parity_ok = False
        if any("PARITY MISMATCH" in e for e in errors):
            app_res.parity_msg = "FAIL (MISMATCH)"
        elif any("codesign" in e for e in errors):
            app_res.parity_msg = "FAIL (codesign)"
        elif any("build failed" in e for e in errors):
            app_res.parity_msg = "FAIL (build)"
        else:
            app_res.parity_msg = "FAIL (run)"

    def _ratio_between(num: ModeRunOutcome | None, den: ModeRunOutcome | None) -> float:
        if not num or not num.ok or not den or not den.ok:
            return 0.0
        if num.sub_workloads and den.sub_workloads:
            sub_ratios = []
            for k, sw_den in den.sub_workloads.items():
                sw_num = num.sub_workloads.get(k)
                if sw_num and sw_num.ok and sw_den.ok and sw_den.median_ms > 0:
                    sub_ratios.append(sw_num.median_ms / sw_den.median_ms)
            return geomean(sub_ratios)
        if den.primary_ms > 0:
            return num.primary_ms / den.primary_ms
        return 0.0

    r_co3 = app_res.runs.get("clang_o3")
    if "clang_o3" in modes:
        for m in modes:
            app_res.ratios_vs_clang_o3[m] = _ratio_between(app_res.runs.get(m), r_co3)
    app_res.ratio_oxo_thin_vs_clang_thin = _ratio_between(
        app_res.runs.get("oxo_thin"), app_res.runs.get("clang_thin")
    )


def benchmark_app(
    app: str,
    *,
    clang_bin: str,
    clang_ver: str,
    oxozone_bin: str,
    jobs: int,
    runs: int,
    skip_clang_build: bool,
    refresh_ir: bool,
    corpus_dir: Path,
    modes: tuple[str, ...] = THIN_MODES,
) -> AppResult:
    app_res = AppResult(name=app)
    try:
        ir_dir = ensure_holdout_ir(app, refresh=refresh_ir)
        manifest_path, shards, _headers = parse_manifest(ir_dir)
    except Exception as exc:
        app_res.parity_ok = False
        app_res.parity_msg = "FAIL (ir)"
        app_res.parity_errors.append(str(exc))
        return app_res

    app_res.shard_count = len(shards)
    manifest_hash = sha256_file(manifest_path)

    print(f"\n=== [{app}] ({len(shards)} shards) ===", flush=True)
    for mode in modes:
        if mode in ("clang_o3", "clang_thin"):
            b = build_clang_mode(
                app,
                mode,
                clang_bin=clang_bin,
                clang_ver=clang_ver,
                manifest_path=manifest_path,
                manifest_hash=manifest_hash,
                shards=shards,
                jobs=jobs,
                skip_if_cached=skip_clang_build,
            )
        else:
            b = build_oxozone_mode(
                app,
                mode,
                oxozone_bin=oxozone_bin,
                manifest_path=manifest_path,
                jobs=jobs,
            )
        app_res.builds[mode] = b
        if b.ok:
            tag = " [cached]" if b.cached else ""
            extra = (
                f" (compile {b.compile_wall_ms:.0f} + link {b.link_wall_ms:.0f})"
                if mode in ("clang_o3", "clang_thin")
                else ""
            )
            print(f"  build {mode:<10}: {b.total_wall_ms:8.1f} ms{extra}{tag}", flush=True)
        else:
            print(f"  build {mode:<10}: FAIL ({b.error})", flush=True)

    runnable_exes: dict[str, Path] = {}
    for mode in modes:
        b = app_res.builds[mode]
        if not b.ok or b.exe_path is None:
            app_res.runs[mode] = ModeRunOutcome(mode=mode, ok=False, error="build failed")
        else:
            runnable_exes[mode] = b.exe_path

    run_outcomes = run_app_runtime_interleaved(
        app,
        runnable_exes,
        corpus_dir=corpus_dir,
        runs=runs,
    )
    for mode in modes:
        if mode not in run_outcomes:
            continue
        r = run_outcomes[mode]
        app_res.runs[mode] = r
        if r.ok:
            print(f"  run   {mode:<10}: {r.primary_ms:8.2f} ms", flush=True)
        else:
            print(f"  run   {mode:<10}: FAIL ({r.error})", flush=True)

    compute_app_metrics(app_res, modes)
    print(f"  parity          : {app_res.parity_msg}", flush=True)
    if app_res.parity_errors:
        for e in app_res.parity_errors:
            print(f"    ! {e}", file=sys.stderr, flush=True)
    return app_res


def fmt_ms(v: float, decimals: int = 1) -> str:
    if v <= 0.0:
        return "—"
    return f"{v:.{decimals}f}"


def fmt_x(v: float) -> str:
    if v <= 0.0:
        return "—"
    return f"{v:.2f}×"


def print_report(
    results: list[AppResult],
    jobs: int,
    runs: int,
    modes: tuple[str, ...] = THIN_MODES,
) -> None:
    include_o3 = "clang_o3" in modes
    base_mode = "clang_o3" if include_o3 else "clang_thin"

    print()
    print(
        f"## Holdout Table 1: Compiled-Program Runtime Quality "
        f"(median of {runs} runs after adaptive warmup; lower is better; 1.00× = parity)"
    )
    print()
    if include_o3:
        print(
            "| App | clang -O3 (ms) | clang -flto=thin (ms) | oxo --lto off (ms, vs O3) "
            "| oxo --lto thin (ms, vs O3, vs thin) | Parity |"
        )
        print("|---|---:|---:|---:|---:|:---:|")
    else:
        print("| App | clang -flto=thin (ms) | oxo --lto thin (ms, vs thin) | Parity |")
        print("|---|---:|---:|:---:|")

    for r in results:
        r_co3 = r.runs.get("clang_o3")
        r_ct = r.runs.get("clang_thin")
        r_oo = r.runs.get("oxo_off")
        r_ot = r.runs.get("oxo_thin")

        if include_o3:
            co3_s = fmt_ms(r_co3.primary_ms) if (r_co3 and r_co3.ok) else "FAIL"
            ct_ratio = r.ratios_vs_clang_o3.get("clang_thin", 0.0)
            ct_s = (
                f"{fmt_ms(r_ct.primary_ms)} ({fmt_x(ct_ratio)})"
                if (r_ct and r_ct.ok)
                else "FAIL"
            )
            oo_ratio = r.ratios_vs_clang_o3.get("oxo_off", 0.0)
            oo_s = (
                f"{fmt_ms(r_oo.primary_ms)} ({fmt_x(oo_ratio)})"
                if (r_oo and r_oo.ok)
                else "FAIL"
            )
            ot_o3 = r.ratios_vs_clang_o3.get("oxo_thin", 0.0)
            ot_ct = r.ratio_oxo_thin_vs_clang_thin
            ot_s = (
                f"{fmt_ms(r_ot.primary_ms)} ({fmt_x(ot_o3)} vs O3, {fmt_x(ot_ct)} vs thin)"
                if (r_ot and r_ot.ok)
                else "FAIL"
            )
            print(f"| {r.name} | {co3_s} | {ct_s} | {oo_s} | {ot_s} | {r.parity_msg} |")
        else:
            ct_s = fmt_ms(r_ct.primary_ms) if (r_ct and r_ct.ok) else "FAIL"
            ot_ct = r.ratio_oxo_thin_vs_clang_thin
            ot_s = (
                f"{fmt_ms(r_ot.primary_ms)} ({fmt_x(ot_ct)})"
                if (r_ot and r_ot.ok)
                else "FAIL"
            )
            print(f"| {r.name} | {ct_s} | {ot_s} | {r.parity_msg} |")

    ok_apps = [r for r in results if r.parity_ok]
    if ok_apps:
        gm_ot_ct = geomean([r.ratio_oxo_thin_vs_clang_thin for r in ok_apps])
        if include_o3:
            gm_ct = geomean([r.ratios_vs_clang_o3.get("clang_thin", 0.0) for r in ok_apps])
            gm_oo = geomean([r.ratios_vs_clang_o3.get("oxo_off", 0.0) for r in ok_apps])
            gm_ot_o3 = geomean([r.ratios_vs_clang_o3.get("oxo_thin", 0.0) for r in ok_apps])
            print(
                f"| **{len(ok_apps)}-app geomean** | **1.00×** | **{fmt_x(gm_ct)}** "
                f"| **{fmt_x(gm_oo)}** | **{fmt_x(gm_ot_o3)} vs O3, {fmt_x(gm_ot_ct)} vs thin** | **{len(ok_apps)}/{len(results)}** |"
            )
        else:
            print(
                f"| **{len(ok_apps)}-app geomean** | **1.00×** "
                f"| **{fmt_x(gm_ot_ct)}** | **{len(ok_apps)}/{len(results)}** |"
            )
    print()
    print(
        "_Notes: STRICTLY HELD-OUT generalization suite (never profiled or tuned against). "
        "For `bsort`, ms shows the sum of `bsort_nums` + `bsort_lines` medians while ratios "
        "are the geomean of sub-workload ratios. `bdiff` verifies exact exit code `1` + stdout SHA-256._"
    )

    print()
    print(f"## Holdout Table 2: Compile + Link Wall Time ({jobs} workers; higher speedup is better)")
    print()
    if include_o3:
        print(
            "| App | Shards | clang -O3 (ms) | clang -flto=thin (ms) "
            "| oxo --lto off (ms, speedup) | oxo --lto thin (ms, vs O3, vs thin) |"
        )
        print("|---|---:|---:|---:|---:|---:|")
    else:
        print("| App | Shards | clang -flto=thin (ms) | oxo --lto thin (ms, speedup) |")
        print("|---|---:|---:|---:|")

    total_shards = 0
    for r in results:
        total_shards += r.shard_count
        b_co3 = r.builds.get("clang_o3")
        b_ct = r.builds.get("clang_thin")
        b_oo = r.builds.get("oxo_off")
        b_ot = r.builds.get("oxo_thin")

        def _b_ms(b: BuildOutcome | None) -> str:
            if not b or not b.ok:
                return "FAIL"
            return f"{fmt_ms(b.total_wall_ms)}{'*' if b.cached else ''}"

        ct_s = _b_ms(b_ct)
        if include_o3:
            co3_s = _b_ms(b_co3)
            oo_s = (
                f"{fmt_ms(b_oo.total_wall_ms)} ({fmt_x(r.speedup_oxo_off_vs_clang_o3)})"
                if (b_oo and b_oo.ok)
                else "FAIL"
            )
            ot_s = (
                f"{fmt_ms(b_ot.total_wall_ms)} ({fmt_x(r.speedup_oxo_thin_vs_clang_o3)} vs O3, "
                f"{fmt_x(r.speedup_oxo_thin_vs_clang_thin)} vs thin)"
                if (b_ot and b_ot.ok)
                else "FAIL"
            )
            print(f"| {r.name} | {r.shard_count} | {co3_s} | {ct_s} | {oo_s} | {ot_s} |")
        else:
            ot_s = (
                f"{fmt_ms(b_ot.total_wall_ms)} ({fmt_x(r.speedup_oxo_thin_vs_clang_thin)})"
                if (b_ot and b_ot.ok)
                else "FAIL"
            )
            print(f"| {r.name} | {r.shard_count} | {ct_s} | {ot_s} |")

    build_ok = [
        r for r in results if all(r.builds.get(m) and r.builds[m].ok for m in modes)
    ]
    if build_ok:
        sum_ct = sum(r.builds["clang_thin"].total_wall_ms for r in build_ok)
        sum_ot = sum(r.builds["oxo_thin"].total_wall_ms for r in build_ok)
        gm_ot_ct_sp = geomean([r.speedup_oxo_thin_vs_clang_thin for r in build_ok])
        if include_o3:
            sum_co3 = sum(r.builds["clang_o3"].total_wall_ms for r in build_ok)
            sum_oo = sum(r.builds["oxo_off"].total_wall_ms for r in build_ok)
            gm_oo_sp = geomean([r.speedup_oxo_off_vs_clang_o3 for r in build_ok])
            gm_ot_o3_sp = geomean([r.speedup_oxo_thin_vs_clang_o3 for r in build_ok])
            print(
                f"| **Total / {len(build_ok)}-app geomean** | **{total_shards}** "
                f"| **{fmt_ms(sum_co3)}** | **{fmt_ms(sum_ct)}** "
                f"| **{fmt_ms(sum_oo)} ({fmt_x(gm_oo_sp)} gm)** "
                f"| **{fmt_ms(sum_ot)} ({fmt_x(gm_ot_o3_sp)} vs O3, {fmt_x(gm_ot_ct_sp)} vs thin gm)** |"
            )
        else:
            print(
                f"| **Total / {len(build_ok)}-app geomean** | **{total_shards}** "
                f"| **{fmt_ms(sum_ct)}** "
                f"| **{fmt_ms(sum_ot)} ({fmt_x(gm_ot_ct_sp)} gm)** |"
            )

    multi = [
        r
        for r in results
        if r.runs.get(base_mode)
        and r.runs[base_mode].ok
        and len(r.runs[base_mode].sub_workloads) > 1
    ]
    if multi:
        print()
        print("### Sub-Workload Breakdown")
        print()
        if include_o3:
            print(
                "| Sub-Workload | clang -O3 (ms) | clang -flto=thin (ms) "
                "| oxo --lto off (ms, vs O3) | oxo --lto thin (ms, vs O3, vs thin) |"
            )
            print("|---|---:|---:|---:|---:|")
        else:
            print("| Sub-Workload | clang -flto=thin (ms) | oxo --lto thin (ms, vs thin) |")
            print("|---|---:|---:|")
        for r in multi:
            r_base = r.runs[base_mode]
            r_ct = r.runs.get("clang_thin")
            r_oo = r.runs.get("oxo_off")
            r_ot = r.runs.get("oxo_thin")
            for sw_name in r_base.sub_workloads:
                sw_ct = r_ct.sub_workloads.get(sw_name) if (r_ct and r_ct.ok) else None
                sw_ot = r_ot.sub_workloads.get(sw_name) if (r_ot and r_ot.ok) else None
                if include_o3:
                    v_co3 = r_base.sub_workloads[sw_name].median_ms
                    sw_oo = r_oo.sub_workloads.get(sw_name) if (r_oo and r_oo.ok) else None
                    ct_s = f"{sw_ct.median_ms:.1f} ({sw_ct.median_ms / v_co3:.2f}×)" if (sw_ct and v_co3 > 0) else "FAIL"
                    oo_s = f"{sw_oo.median_ms:.1f} ({sw_oo.median_ms / v_co3:.2f}×)" if (sw_oo and v_co3 > 0) else "FAIL"
                    ot_s = (
                        f"{sw_ot.median_ms:.1f} ({sw_ot.median_ms / v_co3:.2f}× vs O3, "
                        f"{sw_ot.median_ms / sw_ct.median_ms:.2f}× vs thin)"
                        if (sw_ot and sw_ct and v_co3 > 0 and sw_ct.median_ms > 0)
                        else "FAIL"
                    )
                    print(f"| {sw_name} | {v_co3:.1f} | {ct_s} | {oo_s} | {ot_s} |")
                else:
                    v_ct = sw_ct.median_ms if sw_ct else 0.0
                    ot_s = (
                        f"{sw_ot.median_ms:.1f} ({sw_ot.median_ms / v_ct:.2f}×)"
                        if (sw_ot and v_ct > 0)
                        else "FAIL"
                    )
                    print(f"| {sw_name} | {v_ct:.1f} | {ot_s} |")

    failures = [r for r in results if not r.parity_ok]
    if failures:
        print("\nFAILURES / PARITY MISMATCHES:", file=sys.stderr)
        for r in failures:
            print(f"  - {r.name} [{r.parity_msg}]:", file=sys.stderr)
            for e in r.parity_errors:
                print(f"      {e}", file=sys.stderr)


def record_results(
    results: list[AppResult],
    *,
    oxozone_bin: str,
    clang_bin: str,
    clang_ver: str,
    jobs: int,
    runs: int,
    label: str,
    skip_clang_build: bool,
    modes: tuple[str, ...] = THIN_MODES,
) -> None:
    include_o3 = "clang_o3" in modes
    sha, dirty = git_info()
    now = datetime.now(timezone.utc)
    ok_apps = [r for r in results if r.parity_ok]
    build_ok = [
        r for r in results if all(r.builds.get(m) and r.builds[m].ok for m in modes)
    ]

    apps_json: dict[str, Any] = {}
    for r in results:
        builds_j: dict[str, Any] = {}
        for m in modes:
            b = r.builds.get(m)
            if not b:
                continue
            builds_j[m] = {
                "ok": b.ok,
                "total_wall_ms": round(b.total_wall_ms, 3),
                "compile_wall_ms": round(b.compile_wall_ms, 3),
                "link_wall_ms": round(b.link_wall_ms, 3),
                "cached": b.cached,
                "codesign_ok": b.codesign_ok,
            }
            if b.error:
                builds_j[m]["error"] = b.error

        runs_j: dict[str, Any] = {}
        for m in modes:
            rm = r.runs.get(m)
            if not rm:
                continue
            entry: dict[str, Any] = {
                "ok": rm.ok,
                "primary_ms": round(rm.primary_ms, 3),
                "samples_ms": [round(s, 3) for s in rm.samples_ms],
            }
            if rm.breakdown_ms:
                entry["breakdown_ms"] = {k: round(v, 4) for k, v in rm.breakdown_ms.items()}
            if rm.sub_workloads:
                entry["sub_workloads"] = {
                    k: {
                        "ok": sw.ok,
                        "median_ms": round(sw.median_ms, 3),
                        "samples_ms": [round(s, 3) for s in sw.samples_ms],
                        "sha256": sw.digest[:16],
                        "exit_code": sw.exit_code,
                    }
                    for k, sw in rm.sub_workloads.items()
                }
            if rm.error:
                entry["error"] = rm.error
            runs_j[m] = entry

        app_entry: dict[str, Any] = {
            "shards": r.shard_count,
            "parity_ok": r.parity_ok,
            "parity_msg": r.parity_msg,
            "parity_errors": r.parity_errors,
        }
        if include_o3:
            app_entry["ratios_vs_clang_o3"] = {
                k: round(v, 4) for k, v in r.ratios_vs_clang_o3.items()
            }
        app_entry["ratio_oxo_thin_vs_clang_thin"] = round(r.ratio_oxo_thin_vs_clang_thin, 4)
        if include_o3:
            app_entry["speedup_oxo_off_vs_clang_o3"] = round(r.speedup_oxo_off_vs_clang_o3, 3)
            app_entry["speedup_oxo_thin_vs_clang_o3"] = round(r.speedup_oxo_thin_vs_clang_o3, 3)
        app_entry["speedup_oxo_thin_vs_clang_thin"] = round(r.speedup_oxo_thin_vs_clang_thin, 3)
        app_entry["builds"] = builds_j
        app_entry["runs"] = runs_j
        apps_json[r.name] = app_entry

    geomean_json: dict[str, Any] = {}
    if include_o3:
        geomean_json["runtime_clang_thin_vs_clang_o3"] = round(
            geomean([r.ratios_vs_clang_o3.get("clang_thin", 0.0) for r in ok_apps]), 4
        )
        geomean_json["runtime_oxo_off_vs_clang_o3"] = round(
            geomean([r.ratios_vs_clang_o3.get("oxo_off", 0.0) for r in ok_apps]), 4
        )
        geomean_json["runtime_oxo_thin_vs_clang_o3"] = round(
            geomean([r.ratios_vs_clang_o3.get("oxo_thin", 0.0) for r in ok_apps]), 4
        )
    geomean_json["runtime_oxo_thin_vs_clang_thin"] = round(
        geomean([r.ratio_oxo_thin_vs_clang_thin for r in ok_apps]), 4
    )
    if include_o3:
        geomean_json["compile_speedup_oxo_off_vs_clang_o3"] = round(
            geomean([r.speedup_oxo_off_vs_clang_o3 for r in build_ok]), 3
        )
        geomean_json["compile_speedup_oxo_thin_vs_clang_o3"] = round(
            geomean([r.speedup_oxo_thin_vs_clang_o3 for r in build_ok]), 3
        )
    geomean_json["compile_speedup_oxo_thin_vs_clang_thin"] = round(
        geomean([r.speedup_oxo_thin_vs_clang_thin for r in build_ok]), 3
    )

    record: dict[str, Any] = {
        "run_id": f"holdout-{now.strftime('%Y%m%d-%H%M%S')}-{sha}",
        "suite": "holdout-v1",
        "corpus_version": HOLDOUT_CORPUS_VERSION,
        "label": label,
        "date": now.strftime("%Y-%m-%d"),
        "timestamp": now.isoformat(),
        "git_sha": f"{sha}{'-dirty' if dirty else ''}",
        "modes": list(modes),
        "oxozone_bin": oxozone_bin,
        "clang_bin": clang_bin,
        "clang_version": clang_ver,
        "jobs": jobs,
        "runs": runs,
        "skip_clang_build": skip_clang_build,
        "all_passed": all(r.parity_ok for r in results),
        "geomean": geomean_json,
        "apps": apps_json,
    }

    RUNS_JSONL.parent.mkdir(parents=True, exist_ok=True)
    with RUNS_JSONL.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, separators=(",", ":")) + "\n")
    print(f"\nRecorded holdout benchmark run to {RUNS_JSONL}")


def refresh_charts_and_readme() -> None:
    render_script = BENCH_DIR / "render_charts.py"
    uv_bin = shutil.which("uv")
    if not uv_bin:
        candidate = Path.home() / ".local" / "bin" / "uv"
        if candidate.is_file():
            uv_bin = str(candidate)

    if uv_bin:
        cmd = [uv_bin, "run", "--with", "matplotlib", "python3", str(render_script), "--update-readme"]
    elif importlib.util.find_spec("matplotlib") is not None:
        cmd = [sys.executable, str(render_script), "--update-readme"]
    else:
        raise RuntimeError(
            "Cannot auto-refresh charts/README: neither `uv` (on PATH or ~/.local/bin/uv) "
            "nor `matplotlib` in the current Python environment was found."
        )

    res = run_cmd_text(cmd, cwd=REPO_ROOT)
    if res.stdout.strip():
        print(res.stdout.strip(), flush=True)
    if res.returncode != 0:
        err = (res.stderr or res.stdout).strip()
        raise RuntimeError(
            f"Chart/README refresh failed (exit {res.returncode}): {err or 'no output'}"
        )


def parse_args(argv: list[str]) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description=(
            "Untouched 4-app Blood holdout benchmark suite (bsort, bdiff, bmd, btoml) "
            "for Oxozone vs clang (ThinLTO-only by default; pass --include-o3 to also run clang -O3 & oxo --lto off)."
        )
    )
    p.add_argument(
        "--oxo",
        "--oxozone",
        dest="oxo",
        default="/tmp/oxo",
        help="Path to oxo binary (default: /tmp/oxo)",
    )
    p.add_argument(
        "--clang",
        default="clang",
        help="Path to clang binary (default: clang)",
    )
    p.add_argument(
        "--jobs",
        type=int,
        default=6,
        help="Parallel build workers for both clang and oxozone (default: 6)",
    )
    p.add_argument(
        "--runs",
        type=int,
        default=5,
        help="Number of timed runs per runtime workload after warmup (default: 5)",
    )
    p.add_argument(
        "--only",
        default=None,
        help="Comma-separated subset of holdout apps (choices: bsort,bdiff,bmd,btoml)",
    )
    p.add_argument(
        "--include-o3",
        action="store_true",
        help="Also build and benchmark non-LTO modes (clang -O3 and oxo --lto off); default is ThinLTO-only (clang_thin vs oxo_thin)",
    )
    p.add_argument(
        "--skip-clang-build",
        action="store_true",
        help="Reuse cached clang binaries (clang_thin, and clang_o3 with --include-o3) if manifest hash matches; always rebuild oxozone",
    )
    p.add_argument(
        "--refresh-ir",
        action="store_true",
        help="Force re-emitting holdout LLVM IR shards from bench/.cache/repos/blood",
    )
    p.add_argument(
        "--refresh-corpus",
        action="store_true",
        help="Force regenerating deterministic holdout corpora",
    )
    p.add_argument(
        "--prep-only",
        action="store_true",
        help="Only emit missing IR shards and generate corpora, then exit (for running under --shared lock)",
    )
    p.add_argument(
        "--record",
        action="store_true",
        help="Append structured JSON record to runs/holdout_index.jsonl and auto-refresh charts & README",
    )
    p.add_argument(
        "--no-render",
        action="store_true",
        help="Skip automatic chart & README refresh after --record",
    )
    p.add_argument(
        "--label",
        default="",
        help="Optional label tag stored in runs/holdout_index.jsonl (e.g. wave-j1-2)",
    )
    return p.parse_args(argv)


def main(argv: list[str]) -> int:
    args = parse_args(argv)

    if args.only:
        wanted = [tok.strip().lower() for tok in args.only.split(",") if tok.strip()]
        unknown = [w for w in wanted if w not in APP_ORDER]
        if unknown:
            print(
                f"ERROR: unknown app(s) in --only: {unknown}; valid: {list(APP_ORDER)}",
                file=sys.stderr,
            )
            return 2
        selected_apps = [a for a in APP_ORDER if a in wanted]
    else:
        selected_apps = list(APP_ORDER)

    if args.prep_only:
        print(f"Preparing holdout IR shards & corpora | apps={','.join(selected_apps)}", flush=True)
        for app in selected_apps:
            ensure_holdout_ir(app, refresh=args.refresh_ir)
        ensure_holdout_corpus(refresh=args.refresh_corpus)
        print("[prep] Complete.", flush=True)
        return 0

    oxozone_path = Path(args.oxo)
    if not oxozone_path.is_file():
        print(f"ERROR: oxo binary not found at {oxozone_path}", file=sys.stderr)
        return 2

    modes = ALL_MODES if args.include_o3 else THIN_MODES
    clang_ver = clang_version_string(args.clang)
    print(
        f"Oxozone UNTOUCHED holdout benchmark | apps={','.join(selected_apps)} "
        f"| modes={','.join(modes)} | jobs={args.jobs} | runs={args.runs}"
    )
    print(f"  oxo    : {args.oxo}")
    print(f"  clang  : {args.clang} ({clang_ver})", flush=True)

    # Warm up oxo binary once to avoid one-time macOS AMFI/dyld cold penalty on the first app build.
    run_cmd_text([str(oxozone_path), "--help"])

    corpus_dir = ensure_holdout_corpus(refresh=args.refresh_corpus)

    results: list[AppResult] = []
    for app in selected_apps:
        res = benchmark_app(
            app,
            clang_bin=args.clang,
            clang_ver=clang_ver,
            oxozone_bin=str(oxozone_path),
            jobs=args.jobs,
            runs=args.runs,
            skip_clang_build=args.skip_clang_build,
            refresh_ir=args.refresh_ir,
            corpus_dir=corpus_dir,
            modes=modes,
        )
        results.append(res)

    print_report(results, jobs=args.jobs, runs=args.runs, modes=modes)

    if args.record:
        record_results(
            results,
            oxozone_bin=str(oxozone_path),
            clang_bin=args.clang,
            clang_ver=clang_ver,
            jobs=args.jobs,
            runs=args.runs,
            label=args.label,
            skip_clang_build=args.skip_clang_build,
            modes=modes,
        )
        if not args.no_render:
            try:
                refresh_charts_and_readme()
            except Exception as exc:
                print(f"ERROR: {exc}", file=sys.stderr, flush=True)
                return 1

    return 0 if all(r.parity_ok for r in results) else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
