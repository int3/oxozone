#!/usr/bin/env python3
"""
Metamorphic Macro-Shard Correctness Test (`fuzz/metamorphic_test.py`)

Takes the real-world Blood `compress` macro app (46 `.ll` shards, exact CRC32 + plain/coded
byte parity across zstd, gzip, and brotli workloads) and runs 3 semantics-preserving
metamorphic transformations on its IR shards + MANIFEST:
  1. `reorder_blocks`       — Reverse/permute non-entry basic blocks in every multi-block function
  2. `permute_manifest`     — Deterministically shuffle `.ll` shard order in `MANIFEST.txt`
  3. `rename_internal_syms` — Rename `internal` functions & globals across shards to intentionally
                              colliding names (`@__meta_collide_fn_0`, `@__meta_collide_glob_0`, ...)

Compiles baseline + all 3 transformed trees with `--batch --lto thin --direct-exe --verify-alloc`
(and optionally `--verify-each`), verifies strict Mach-O codesign, executes each binary, and
asserts 100% identical `(row, plain, coded, crc32)` runtime parity vs baseline!

Usage:
  python3 fuzz/metamorphic_test.py --oxo /tmp/oxo_hb
"""

from __future__ import annotations

import argparse
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Dict, List, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent
COMPRESS_IR_DIR = REPO_ROOT / "bench" / ".cache" / "macro_ir" / "compress" / "ir"
BLOOD_REPO_DIR = REPO_ROOT / "bench" / ".cache" / "repos" / "blood"

COMPRESS_ROWS = (
    "zstd.decode.bvr",
    "zstd.encode.bvr",
    "gzip.decode.text",
    "gzip.encode.text",
    "gzip.encode.binary",
    "gzip.encode.random",
    "brotli.decode.text",
)

LABEL_RE = re.compile(r'^([A-Za-z0-9_$.\-]+|"[^"]+"):\s*(?:;.*)?$')
INTERNAL_FN_RE = re.compile(r'^(define\s+internal\b[^@]*@)([A-Za-z0-9_$.\-]+|"[^"]+")(\s*\()')
INTERNAL_GLOB_RE = re.compile(r'^@([A-Za-z0-9_$.\-]+|"[^"]+")(\s*=\s*internal\b)')


def parse_compress_parity(stdout: str) -> Tuple[Tuple[str, int, int, int], ...]:
    rows: Dict[str, Tuple[int, int, int]] = {}
    for raw in stdout.splitlines():
        line = raw.strip()
        if not line or "\t" not in line:
            continue
        parts = line.split("\t")
        if len(parts) < 6 or parts[0] == "row":
            continue
        name = parts[0]
        if name in COMPRESS_ROWS:
            plain = int(parts[1])
            coded = int(parts[2])
            crc32 = int(parts[5])
            rows[name] = (plain, coded, crc32)
    missing = [r for r in COMPRESS_ROWS if r not in rows]
    if missing:
        raise RuntimeError(f"missing compress output rows: {missing}\nstdout:\n{stdout[:600]}")
    return tuple((r, rows[r][0], rows[r][1], rows[r][2]) for r in COMPRESS_ROWS)


def compile_and_run(oxo: Path, manifest: Path, out_exe: Path, verify_each: bool, jobs: int) -> Tuple[Tuple[str, int, int, int], ...]:
    cmd = [
        str(oxo),
        "--batch",
        "--manifest", str(manifest),
        "--lto", "thin",
        "--direct-exe",
        "--verify-alloc",
        "-O3",
        "--jobs", str(jobs),
        "-o", str(out_exe),
    ]
    if verify_each:
        cmd.append("--verify-each")
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"compile failed (rc={res.returncode}):\n{res.stderr}\n{res.stdout}")

    cs = subprocess.run(["codesign", "--verify", "--strict", str(out_exe)], capture_output=True, text=True)
    if cs.returncode != 0:
        raise RuntimeError(f"codesign --verify --strict failed:\n{cs.stderr}")

    run = subprocess.run([str(out_exe)], cwd=str(BLOOD_REPO_DIR), capture_output=True, text=True)
    if run.returncode != 0:
        raise RuntimeError(f"runtime failed (rc={run.returncode}):\n{run.stderr}\n{run.stdout}")
    return parse_compress_parity(run.stdout)


def copy_ir_tree(src_dir: Path, dst_dir: Path) -> Path:
    dst_dir.mkdir(parents=True, exist_ok=True)
    for p in src_dir.iterdir():
        if p.is_file() and (p.suffix == ".ll" or p.name == "MANIFEST.txt"):
            shutil.copy2(p, dst_dir / p.name)
    return dst_dir / "MANIFEST.txt"


def reorder_non_entry_blocks_in_ll(text: str, rng: random.Random) -> Tuple[str, int]:
    """Reorder non-entry basic blocks in every `define ... { ... }` function with >= 3 blocks."""
    lines = text.splitlines(keepends=True)
    out: List[str] = []
    i = 0
    n = len(lines)
    funcs_reordered = 0

    while i < n:
        line = lines[i]
        if line.startswith("define ") and line.rstrip().endswith("{"):
            out.append(line)
            i += 1
            body: List[str] = []
            while i < n and lines[i].strip() != "}":
                body.append(lines[i])
                i += 1
            closing = lines[i] if i < n else "}\n"
            if i < n:
                i += 1

            # Split `body` into basic blocks (each starts at a label line, or entry block at index 0).
            blocks: List[List[str]] = []
            cur: List[str] = []
            for bl in body:
                if LABEL_RE.match(bl.strip()):
                    if cur:
                        blocks.append(cur)
                    cur = [bl]
                else:
                    cur.append(bl)
            if cur:
                blocks.append(cur)

            if len(blocks) >= 3:
                entry_blk = blocks[0]
                tail = blocks[1:]
                # Ensure all tail blocks begin with an explicit label (guaranteed by split above)
                if all(LABEL_RE.match(b[0].strip()) for b in tail):
                    rng.shuffle(tail)
                    # Guarantee order actually changed when >= 2 tail blocks
                    if tail == blocks[1:]:
                        tail.reverse()
                    blocks = [entry_blk] + tail
                    funcs_reordered += 1
            for b in blocks:
                out.extend(b)
            out.append(closing)
        else:
            out.append(line)
            i += 1

    return "".join(out), funcs_reordered


def transform_reorder_blocks(tree_dir: Path, seed: int) -> str:
    rng = random.Random(seed)
    total_funcs = 0
    for ll in sorted(tree_dir.glob("*.ll")):
        txt = ll.read_text()
        new_txt, cnt = reorder_non_entry_blocks_in_ll(txt, rng)
        if cnt > 0:
            ll.write_text(new_txt)
            total_funcs += cnt
    return f"reordered non-entry blocks in {total_funcs} functions across 46 shards"


def transform_permute_manifest(manifest_path: Path, seed: int) -> str:
    rng = random.Random(seed)
    lines = manifest_path.read_text().splitlines(keepends=True)
    header: List[str] = []
    ll_entries: List[str] = []
    for ln in lines:
        st = ln.strip()
        if st and not st.startswith("#") and (".ll" in st.split()[0]):
            ll_entries.append(ln)
        else:
            header.append(ln)
    orig = list(ll_entries)
    rng.shuffle(ll_entries)
    if ll_entries == orig and len(ll_entries) >= 2:
        ll_entries.reverse()
    manifest_path.write_text("".join(header + ll_entries))
    return f"permuted {len(ll_entries)} .ll shards in MANIFEST.txt"


def transform_rename_colliding_internals(tree_dir: Path) -> str:
    """
    In every shard, collect `define internal ... @sym` and `@sym = internal ...` definitions
    and rename them to identical colliding names across shards (`@__meta_collide_fn_0`, ...).
    """
    total_fn_renames = 0
    total_glob_renames = 0
    shards_touched = 0

    for ll in sorted(tree_dir.glob("*.ll")):
        txt = ll.read_text()
        fn_syms: List[str] = []
        glob_syms: List[str] = []
        for ln in txt.splitlines():
            mf = INTERNAL_FN_RE.match(ln)
            if mf:
                sym = mf.group(2)
                if not sym.startswith("llvm.") and not sym.startswith('"llvm.'):
                    fn_syms.append(sym)
            mg = INTERNAL_GLOB_RE.match(ln)
            if mg:
                sym = mg.group(1)
                if not sym.startswith("llvm.") and not sym.startswith('"llvm.'):
                    glob_syms.append(sym)

        if not fn_syms and not glob_syms:
            continue

        rename_map: Dict[str, str] = {}
        # Cap at 20 per shard to keep regex fast while guaranteeing heavy cross-shard collisions!
        for idx, sym in enumerate(fn_syms[:20]):
            rename_map[sym] = f"__meta_collide_fn_{idx}"
        for idx, sym in enumerate(glob_syms[:20]):
            rename_map[sym] = f"__meta_collide_glob_{idx}"

        if not rename_map:
            continue

        # Replace `@sym` only at exact LLVM identifier boundaries (not inside string literals or prefixes).
        # Sort longest first to avoid prefix clobbering.
        pat_parts = [re.escape("@" + s) for s in sorted(rename_map.keys(), key=len, reverse=True)]
        # Boundary: next char must not be a bare LLVM identifier char `[A-Za-z0-9_$.-]` (for unquoted syms).
        combined = re.compile(r"(?:" + "|".join(pat_parts) + r")(?![A-Za-z0-9_$.\-])")

        def _repl(m: re.Match[str]) -> str:
            key = m.group(0)[1:]  # strip leading '@'
            return "@" + rename_map[key]

        new_txt = combined.sub(_repl, txt)
        if new_txt != txt:
            ll.write_text(new_txt)
            shards_touched += 1
            total_fn_renames += min(len(fn_syms), 20)
            total_glob_renames += min(len(glob_syms), 20)

    return f"renamed {total_fn_renames} internal fns + {total_glob_renames} internal globals to colliding names across {shards_touched} shards"


def main() -> int:
    ap = argparse.ArgumentParser(description="Metamorphic macro-shard test on Blood `compress` app")
    ap.add_argument("--oxo", required=True, help="Path to oxozone binary")
    ap.add_argument("--jobs", type=int, default=6)
    ap.add_argument("--seed", type=int, default=20261230)
    ap.add_argument("--no-verify-each", action="store_true", help="Disable --verify-each on transformed compiles")
    args = ap.parse_args()

    oxo = Path(args.oxo)
    if not oxo.is_file():
        print(f"ERROR: oxo binary not found: {oxo}", file=sys.stderr)
        return 2
    if not COMPRESS_IR_DIR.is_dir():
        print(f"ERROR: compress IR dir not found: {COMPRESS_IR_DIR}", file=sys.stderr)
        return 2
    if not BLOOD_REPO_DIR.is_dir():
        print(f"ERROR: blood repo dir not found: {BLOOD_REPO_DIR}", file=sys.stderr)
        return 2

    verify_each = not args.no_verify_each

    with tempfile.TemporaryDirectory(prefix="oxo-metamorphic-") as td:
        tmp = Path(td)

        # Baseline
        base_manifest = COMPRESS_IR_DIR / "MANIFEST.txt"
        base_exe = tmp / "compress_base"
        base_sig = compile_and_run(oxo, base_manifest, base_exe, verify_each=verify_each, jobs=args.jobs)
        print(f"[PASS] baseline: {len(base_sig)} compress rows verified (exact CRC32 parity)")

        transforms = [
            ("reorder_blocks", lambda d, m: transform_reorder_blocks(d, args.seed + 1)),
            ("permute_manifest", lambda d, m: transform_permute_manifest(m, args.seed + 2)),
            ("rename_internal_syms", lambda d, m: transform_rename_colliding_internals(d)),
        ]

        for name, fn in transforms:
            t_dir = tmp / name
            t_manifest = copy_ir_tree(COMPRESS_IR_DIR, t_dir)
            desc = fn(t_dir, t_manifest)
            t_exe = tmp / f"compress_{name}"
            sig = compile_and_run(oxo, t_manifest, t_exe, verify_each=verify_each, jobs=args.jobs)
            if sig != base_sig:
                print(f"[FAIL] {name} ({desc}): output mismatch!\n  base={base_sig}\n  got ={sig}", file=sys.stderr)
                return 1
            print(f"[PASS] {name}: {desc} -> 100% identical runtime parity!")

    print("PASS: all 3 metamorphic macro-shard transformations match baseline 100%!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
