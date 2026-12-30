#!/usr/bin/env python3
"""
Oxozone Differential Fuzzer (`fuzz/diff_fuzz.py`)

Five targeted adversarial generators designed to hunt compiler, optimizer,
NEON/SIMD lowering, large-frame/memop lowering, ThinLTO, and direct-Mach-O
linker bugs by differential testing against `clang -O3` with dual stack-fill
poisoning (`0x55` vs `0xAA`) to mechanically catch uninitialized stack reads:

  1. `c99` (`c`)       UB-free adversarial C99 generator (with 0x55 vs 0xAA stack poisoning)
                       (clang -O0 -> .ll -> clang -O3 vs oxozone -c + ld vs
                        oxozone --batch --lto off --direct-exe)
  2. `ir`              Structured adversarial LLVM-IR generator (with 0x55 vs 0xAA stack poisoning)
                       (overflow intrinsics, multi-ret fastcc direct/indirect,
                        NEON vectors live across calls, mixed-width SROA,
                        out-of-order basic blocks)
  3. `lto` (`thinlto`) Multi-shard (4-shard) ThinLTO + direct MH_EXECUTE fuzzer
                       (colliding internal/private names + single ptr identity,
                        linkonce_odr/weak_odr, MoveInline chains, 1-caller
                        multi-site, CloneInline, 2/3-shard SCC cycles,
                        available_externally, dead functions, global_ctors,
                        TlvInit/TlvZero align 16 + pthread isolation,
                        --jobs 1 vs --jobs 4 byte-identical determinism)
  4. `vector`          Exhaustive NEON/SIMD differential generator (128-bit & 256-bit,
                       all 10 icmp preds, scalar/vector select, widen/narrow + 512-bit madd,
                       mismatched-width masks, same-source bitcasts, shufflevector,
                       insert/extract, saturating/reduce/pmull64/addp/tbl1/fshr/bswap/sha256,
                       Blood movemask, cyclic vector PHI loops; tested at BOTH -O0 and -O3
                       with 0x55 vs 0xAA stack poisoning)
  5. `memframe`        Large-frame offset boundary sweep across all 8 AArch64 encoding
                       boundaries (240..65552B) + 0..256B memcpy/memmove/memset
                       forward/backward overlap + misaligned + canary-guard sweep
                       (tested at BOTH -O0 and -O3 with 0x55 vs 0xAA 72KB stack poisoning)

Usage:
  python3 fuzz/diff_fuzz.py --oxo /tmp/oxo --modes all --seeds 40 --jobs 8
  python3 fuzz/diff_fuzz.py --oxo /tmp/oxo --modes vector,memframe --seeds 40 --jobs 8
  python3 fuzz/diff_fuzz.py --check-corpus
"""

from __future__ import annotations

import argparse
import collections
import concurrent.futures
import difflib
import glob
import hashlib
import os
import random
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Set, Tuple

TARGET_TRIPLE = "arm64-apple-macosx15.0.0"
CLANG_TARGET = "arm64-apple-macosx15.0"
DATA_LAYOUT = (
    "e-m:o-p270:32:32-p271:32:32-p272:64:64-"
    "i64:64-i128:128-n32:64-S128-Fn32"
)


STRESS_REG_SCHEDULE = [4, 5, 6, 8, 10, 12, 16, 20, 25, 26]


def stress_regs_for_seed(seed: int) -> int:
    """Deterministically rotate --stress-regs across 4..26 per seed."""
    return STRESS_REG_SCHEDULE[seed % len(STRESS_REG_SCHEDULE)]


def make_rng(suite: str, seed: int) -> random.Random:
    digest = hashlib.sha256(f"oxozone-fuzz:{suite}:{seed}".encode("utf-8")).digest()
    return random.Random(int.from_bytes(digest[:8], "little"))


def u64_rand(rng: random.Random) -> int:
    return rng.getrandbits(64)


def s64_hex_or_dec(val: int) -> str:
    """Format signed 64-bit integer as LLVM IR decimal literal."""
    val &= (1 << 64) - 1
    if val >= (1 << 63):
        val -= 1 << 64
    return str(val)


def f64_llvm_hex(val: float) -> str:
    """Format an exact IEEE-754 double as LLVM IR 0x... hex constant."""
    bits = struct.unpack("<Q", struct.pack("<d", val))[0]
    return f"0x{bits:016X}"


def f32_llvm_hex(val: float) -> str:
    """Format an exact float promoted to double as LLVM IR 0x... hex constant."""
    # In LLVM IR, float hex constants are written as double-precision bits
    # whose low 29 bits are 0 (i.e. exact float value cast to double).
    f32 = struct.unpack("<f", struct.pack("<f", val))[0]
    bits = struct.unpack("<Q", struct.pack("<d", float(f32)))[0]
    return f"0x{bits:016X}"


def llvm_cstr(text: str) -> Tuple[int, str]:
    """Return (byte_len, llvm_c_string_literal) for a UTF-8 string + NUL."""
    raw = text.encode("utf-8") + b"\x00"
    parts = []
    for b in raw:
        if 32 <= b <= 126 and b not in (34, 92):
            parts.append(chr(b))
        else:
            parts.append(f"\\{b:02X}")
    return len(raw), 'c"' + "".join(parts) + '"'


# ============================================================================
# Generator 1: UB-Free Adversarial C99 Fuzzer (`--suite c`)
# ============================================================================

def gen_c_program(seed: int) -> str:
    rng = make_rng("c", seed)

    # Random seed constants
    c_init = [u64_rand(rng) for _ in range(8)]
    s_init = [rng.randint(-50000, 50000) for _ in range(8)]

    # ---- Section 1: Mixed widths & 128-bit arithmetic ----
    # Generate a randomized DAG of UB-free mixed-width expressions
    mw_init_lines: List[str] = [
        "    uint8_t  u8v  = (uint8_t)(in0 ^ 0xA5u);",
        "    int8_t   i8v  = (int8_t)((int32_t)(in1 & 0x7Fu) - 64);",
        "    uint16_t u16v = (uint16_t)(in0 >> 7);",
        "    int16_t  i16v = (int16_t)((int32_t)(in1 & 0x3FFFu) - 8192);",
        "    uint32_t u32v = (uint32_t)(in0 ^ (in1 >> 3));",
        "    int32_t  i32v = (int32_t)((int64_t)(in1 & 0xFFFFFu) - 524288);",
        "    uint64_t u64v = in0;",
        "    int64_t  i64v = (int64_t)(in1 >> 2) - ((int64_t)1 << 60);",
        "    u128 u128v = ((u128)in0 << 64) | (u128)in1;",
        "    i128 i128v = (i128)(((u128)(in0 ^ 0x8000000000000000ULL) << 64) | (u128)in1);",
    ]
    mw_lines: List[str] = []

    # Boundary shift amounts specifically requested: 0, 1, 31, 63, 64, 65, 127
    boundary_shifts_128 = [0, 1, 7, 15, 31, 32, 63, 64, 65, 95, 126, 127]
    rng.shuffle(boundary_shifts_128)

    n_mw_ops = rng.randint(18, 28)
    for step in range(n_mw_ops):
        kind = rng.choice([
            "u8_ops", "i8_ops", "u16_ops", "i16_ops",
            "u32_ops", "i32_ops", "u64_ops", "i64_ops",
            "u128_shift_const", "u128_shift_dyn", "u128_arith", "i128_cmp_cast",
            "cross_cast", "div_rem",
        ])
        k = rng.randint(1, 0xFFFF)
        if kind == "u8_ops":
            sh = rng.choice([0, 1, 3, 7])
            mw_lines.append(
                f"    u8v = (uint8_t)((uint8_t)(u8v * {(k | 1) & 0xFF}u + (uint8_t)(u16v >> {sh})) ^ (uint8_t)(u8v >> (i & 7u)));"
            )
        elif kind == "i8_ops":
            # Signed bounded add/sub/mul via explicit narrow range so no signed overflow
            mw_lines.append(
                f"    {{ int32_t _a = (int32_t)i8v; int32_t _b = (int32_t)((int8_t)(u8v & 0x3Fu) - 32); "
                f"int32_t _r = (_a + _b) - ((_a * 3) >> 2); i8v = (int8_t)((_r & 0x7F) - 64); }}"
            )
        elif kind == "u16_ops":
            sh = rng.choice([0, 1, 7, 15])
            mw_lines.append(
                f"    u16v = (uint16_t)(((uint16_t)(u16v << {sh}) | (uint16_t)(u16v >> {16 - sh if sh else 0})) + (uint16_t)u8v + {k}u);"
            )
        elif kind == "i16_ops":
            mw_lines.append(
                f"    {{ int32_t _x = (int32_t)i16v; int32_t _y = (int32_t)i8v; "
                f"int32_t _z = (_x > _y) ? (_x - _y) : (_x + _y); "
                f"i16v = (int16_t)(((_z ^ {k}) & 0x3FFF) - 8192); }}"
            )
        elif kind == "u32_ops":
            sh = rng.choice([0, 1, 15, 31])
            mw_lines.append(
                f"    u32v = (uint32_t)((u32v * {(k * 2 + 1) & 0xFFFFFFFF}u) ^ (u32v >> {sh}) ^ ((uint32_t)u16v << (i & 15u)));"
            )
        elif kind == "i32_ops":
            # Bounded signed i32 arithmetic (cannot overflow 32-bit signed)
            mw_lines.append(
                f"    {{ int32_t _p = (i32v & 0x3FFF) - 8192; int32_t _q = ((int32_t)i16v & 0x1FFF) - 4096; "
                f"int32_t _m = _p * (_q / 17 + 3) + _p - _q; "
                f"i32v = (_m < i32v) ? (_m + 13) : (_m - 7); }}"
            )
        elif kind == "u64_ops":
            sh = rng.choice([0, 1, 31, 63])
            mw_lines.append(
                f"    u64v = (u64v * 0x{u64_rand(rng) | 1:016X}ULL) ^ (u64v >> {sh}) ^ ((uint64_t)u32v << (i & 31u));"
            )
        elif kind == "i64_ops":
            mw_lines.append(
                f"    {{ int64_t _p = (int64_t)i32v; int64_t _q = (int64_t)i16v * 37LL + (int64_t)i8v; "
                f"int64_t _r = (_p >= _q) ? (_p * 11LL - _q) : (_q * 7LL + _p); "
                f"i64v = (int64_t)((uint64_t)i64v ^ (uint64_t)_r); }}"
            )
        elif kind == "u128_shift_const":
            sh = boundary_shifts_128[step % len(boundary_shifts_128)]
            direction = rng.choice(["<<", ">>"])
            mw_lines.append(
                f"    u128v = (u128v ^ (u128v {direction} {sh})) + ((u128)u64v << {rng.choice([0, 1, 31, 63, 64])});"
            )
        elif kind == "u128_shift_dyn":
            sh_choices = "{0, 1, 31, 63, 64, 65, 127}"
            mw_lines.append(
                f"    {{ static const uint32_t _shs[7] = {sh_choices}; "
                f"uint32_t _s = _shs[(i + {step}u) % 7u]; "
                f"u128 _l = u128v << _s; u128 _r = u128v >> (127u - _s); "
                f"u128v = (_l ^ _r) + (u128)u32v; }}"
            )
        elif kind == "u128_arith":
            c_hi = u64_rand(rng)
            c_lo = u64_rand(rng) | 1
            op = rng.choice(["+", "-", "*"])
            mw_lines.append(
                f"    {{ u128 _rhs = ((u128)0x{c_hi:016X}ULL << 64) | (u128)0x{c_lo:016X}ULL; "
                f"u128v = u128v {op} _rhs; }}"
            )
        elif kind == "i128_cmp_cast":
            # Signed i128 comparisons, constant & dynamic arithmetic shifts (0,1,31,63,64,65,127), and casts
            sh128 = rng.choice([0, 1, 31, 63, 64, 65, 127])
            mw_lines.append(
                f"    {{ static const uint32_t _ish[7] = {{0, 1, 31, 63, 64, 65, 127}}; "
                f"uint32_t _ds = _ish[(i + {step}u) % 7u]; "
                f"i128 _a = (i128)i64v * (i128)({rng.randint(-999, 999)}) + (i128)i32v; "
                f"i128 _b = (i128)(((u128)u64v & (((u128)1 << 120) - 1)) >> 1) - ((i128)1 << 118); "
                f"i128 _ashr_c = _a >> {sh128}; "
                f"i128 _ashr_d = _b >> _ds; "
                f"int _lt = (_a < _b); int _ge = (_a >= i128v); int _eq = (_a == _b); "
                f"u64v ^= (uint64_t)((_lt << 2) | (_ge << 1) | _eq) + (uint64_t)(u128)_a "
                f"+ (uint64_t)((u128)_ashr_c >> 64) + (uint64_t)(u128)_ashr_c "
                f"+ (uint64_t)((u128)_ashr_d >> 64) + (uint64_t)(u128)_ashr_d; "
                f"i128v = _lt ? _a : _b; }}"
            )
        elif kind == "cross_cast":
            mw_lines.append(
                f"    u64v += (uint64_t)(int64_t)i8v + (uint64_t)(int64_t)i16v + (uint64_t)(int64_t)i32v "
                f"+ (uint64_t)u8v + (uint64_t)u16v + (uint64_t)u32v + (uint64_t)(u128v >> 64);"
            )
        elif kind == "div_rem":
            mw_lines.append(
                f"    {{ uint32_t _du32 = (u32v & 0xFFFu) | 1u; "
                f"int32_t _di32 = ((i32v & 0xFF) == 0) ? 7 : ((i32v & 0xFF) == -1 ? 3 : (i32v & 0xFF)); "
                f"if (_di32 == 0 || _di32 == -1) _di32 = 5; "
                f"uint64_t _du64 = (u64v & 0xFFFFFULL) | 1ULL; "
                f"int64_t _di64 = ((i64v & 0x3FFLL) == 0) ? 13LL : (i64v & 0x3FFLL); "
                f"if (_di64 == -1LL) _di64 = 11LL; "
                f"u32v ^= (u32v / _du32) + (u32v % _du32); "
                f"int32_t _q32 = (i32v == (-2147483647 - 1)) ? 0 : (i32v / _di32); "
                f"int32_t _r32 = (i32v == (-2147483647 - 1)) ? 0 : (i32v % _di32); "
                f"u64v ^= (uint64_t)(uint32_t)_q32 ^ ((uint64_t)(uint32_t)_r32 << 16) ^ (u64v / _du64) ^ (u64v % _du64); "
                f"int64_t _q64 = (i64v == (-9223372036854775807LL - 1LL)) ? 0 : (i64v / _di64); "
                f"u64v ^= (uint64_t)_q64; }}"
            )

    # ---- Section 2: Range checks + Dense & Sparse Switches ----
    # Dense switch: 3..20 cases around a random base (possibly negative)
    dense_n = rng.randint(4, 19)
    dense_base = rng.randint(-10, 20)
    dense_cases: List[str] = []
    dense_vals = list(range(dense_base, dense_base + dense_n))
    for idx_c, cv in enumerate(dense_vals):
        # Occasional gap or fallthrough
        if rng.random() < 0.12 and idx_c + 1 < len(dense_vals):
            dense_cases.append(f"    case {cv}: acc ^= 0x{rng.randint(1, 0xFFFF):X}ULL; /* fallthrough */")
        else:
            mult = rng.randint(1, 29)
            addv = rng.randint(1, 0xFFFF)
            dense_cases.append(f"    case {cv}: acc = acc * {mult}ULL + 0x{addv:X}ULL; break;")

    # Sparse switch: 3..20 widely spaced cases (negative + positive)
    sparse_n = rng.randint(4, 18)
    sparse_pool = sorted(set(
        [rng.randint(-1000000, -1000) for _ in range(sparse_n // 2)]
        + [rng.randint(-50, 50) for _ in range(max(2, sparse_n // 3))]
        + [rng.randint(1000, 1000000) for _ in range(sparse_n)]
    ))
    rng.shuffle(sparse_pool)
    sparse_vals = sorted(sparse_pool[:sparse_n])
    sparse_cases: List[str] = []
    for cv in sparse_vals:
        mult = rng.randint(3, 61) | 1
        addv = rng.randint(1, 0xFFFFF)
        sparse_cases.append(f"    case {cv}: acc = (acc ^ 0x{addv:X}ULL) * {mult}ULL; break;")

    # Range check bounds
    rc_lo1 = rng.randint(-200, 50)
    rc_hi1 = rc_lo1 + rng.randint(5, 120)
    rc_lo2 = rng.randint(10, 500)
    rc_hi2 = rc_lo2 + rng.randint(1, 300)
    rc_lo3 = rng.randint(-50, 0)
    rc_hi3 = rng.randint(1, 60)

    # Probe list for switches & range checks
    probe_vals = (
        [dense_base - 1, dense_base, dense_base + dense_n // 2, dense_base + dense_n - 1, dense_base + dense_n]
        + dense_vals
        + sparse_vals
        + [v - 1 for v in sparse_vals[:4]]
        + [v + 1 for v in sparse_vals[:4]]
        + [rc_lo1 - 1, rc_lo1, rc_hi1, rc_hi1 + 1, rc_lo2 - 1, rc_lo2, rc_hi2, rc_hi2 + 1, -1, 0, 1, 127, -128]
    )
    probe_init = ", ".join(str(v) for v in probe_vals)

    # ---- Section 4: Byte-fill memset-like loops ----
    const_fill_sizes = rng.sample([0, 1, 2, 3, 7, 8, 15, 16, 23, 24, 31, 32, 33, 47, 48, 63, 64], 5)
    fill_byte_1 = rng.randint(1, 254)
    fill_byte_2 = rng.randint(1, 254)

    const_fill_funcs: List[str] = []
    const_fill_calls: List[str] = []
    for fi, fsz in enumerate(const_fill_sizes):
        val_expr = "0" if (fi == 0) else f"(uint8_t)0x{rng.randint(1, 255):02X}"
        const_fill_funcs.append(f"""
__attribute__((noinline))
static void fill_const_{fi}(uint8_t *dst) {{
    for (uint64_t i = 0; i < {fsz}ULL; i++) {{
        dst[i] = {val_expr};
    }}
}}""")
        const_fill_calls.append(f"""
    for (int k = 0; k < 160; k++) buf[k] = (uint8_t)(0xC3u ^ (uint8_t)(k * 7 + {fi}));
    fill_const_{fi}(buf + 16);
    for (int k = 0; k < 160; k++) h = h * 1315423911ULL ^ (uint64_t)buf[k] ^ ((uint64_t)k << 8);""")

    # ---- Section 5: sret (>16B) direct & indirect calls ----
    # Choose struct size (24B, 32B, 40B, or 48B)
    sret_extra_u64 = rng.randint(1, 4)
    sret_fields_decl = "\n".join(f"    uint64_t f{k};" for k in range(sret_extra_u64))
    sret_fields_init_a = "\n".join(
        f"    r.f{k} = a * {k * 6 + 5}ULL ^ (b + 0x{rng.randint(1, 0xFFFF):X}ULL);"
        for k in range(sret_extra_u64)
    )
    sret_fields_init_b = "\n".join(
        f"    r.f{k} = (a + b * {k + 3}ULL) ^ 0x{u64_rand(rng) & 0xFFFFFFFF:08X}ULL;"
        for k in range(sret_extra_u64)
    )
    sret_fields_hash = " ^ ".join(f"(r.f{k} * {k * 2 + 3}ULL)" for k in range(sret_extra_u64))

    # ---- Section 6: High register pressure (16..22 live locals) + cold helper ----
    n_live = rng.randint(16, 22)
    n_fp_live = rng.randint(4, 7)
    n_int_live = n_live - n_fp_live
    rp_decls: List[str] = []
    rp_updates: List[str] = []
    rp_cold_args: List[str] = []
    rp_combine: List[str] = []

    for j in range(n_int_live):
        rp_decls.append(f"    uint64_t lv{j} = seed ^ 0x{u64_rand(rng):016X}ULL;")
        op = rng.choice(["+", "^"])
        rp_updates.append(
            f"        lv{j} = (lv{j} {op} (lv{(j + 1) % n_int_live} >> {(j % 5) + 1})) + {(j * 13 + 7)}ULL;"
        )
        rp_combine.append(f"    h ^= lv{j} * {j * 2 + 11}ULL;")

    for j in range(n_fp_live):
        init_f = round(rng.uniform(-50.0, 50.0), 3)
        rp_decls.append(f"    double fv{j} = {init_f} + (double)(seed & 0xFFu) * 0.125;")
        # Keep FP bounded via multiplication by small factors and simple add/sub so no Inf/NaN
        rp_updates.append(
            f"        fv{j} = fv{j} * 0.5 + (double)((lv{j % n_int_live} & 0xFFu)) * 0.25 - {round(rng.uniform(0.5, 4.0), 3)};"
        )
        rp_combine.append(f"    h ^= dbl_bits(fv{j}) * {j * 2 + 31}ULL;")

    rp_decls.append(f"    uint64_t hole0 = seed ^ 0x{u64_rand(rng):016X}ULL;")
    rp_decls.append(f"    uint64_t hole1 = (seed * 3ULL) ^ 0x{u64_rand(rng):016X}ULL;")
    rp_decls.append(f"    double fhole0 = {round(rng.uniform(-20.0, 20.0), 3)} + (double)(seed & 0x3Fu) * 0.5;")
    rp_decls.append(f"    double fhole1 = {round(rng.uniform(-20.0, 20.0), 3)} - (double)((seed >> 6) & 0x3Fu) * 0.25;")
    rp_combine.append("    h ^= (hole0 * 73ULL) ^ (hole1 * 79ULL) ^ (dbl_bits(fhole0) * 83ULL) ^ (dbl_bits(fhole1) * 89ULL);")

    rp_cold_trigger = rng.choice([7, 15, 31])
    rp_iters = rng.randint(24, 48)

    # Assemble complete C program
    code = f"""/* Seed {seed} - UB-free adversarial C99 differential test */
#include <stdint.h>

extern int printf(const char *fmt, ...);
extern void *malloc(unsigned long sz);
extern void free(void *p);

typedef unsigned __int128 u128;
typedef __int128 i128;

static inline uint64_t dbl_bits(double d) {{
    union {{ double d; uint64_t u; }} u;
    u.d = d;
    return u.u;
}}

static inline uint32_t flt_bits(float f) {{
    union {{ float f; uint32_t u; }} u;
    u.f = f;
    return u.u;
}}

/* 1. Mixed-width & 128-bit arithmetic stress */
__attribute__((noinline))
static uint64_t test_mixed_widths(uint64_t in0, uint64_t in1) {{
{chr(10).join(mw_init_lines)}
    for (uint32_t i = 0; i < 5u; i++) {{
{chr(10).join("    " + line for line in mw_lines)}
        u8v = (uint8_t)(u8v + (uint8_t)i);
        u16v = (uint16_t)(u16v ^ (uint16_t)(u8v * 17u));
        u32v = (u32v + (uint32_t)u16v) ^ (u32v >> 1);
        u64v = (u64v ^ (uint64_t)u32v) + ((uint64_t)(int64_t)i8v) + ((uint64_t)(int64_t)i16v) + ((uint64_t)(int64_t)i32v);
        u128v = (u128v + ((u128)u64v << (i & 63u))) ^ (u128v >> ((i * 19u) & 127u));
        i128v = (i128v < (i128)0) ? (i128v + (i128)(u64v & 0xFFFFULL)) : (i128v - (i128)(u32v & 0xFFFFu));
    }}
    return u64v ^ (uint64_t)u128v ^ (uint64_t)(u128v >> 64) ^ (uint64_t)(u128)i128v
           ^ (uint64_t)((u128)i128v >> 64) ^ (uint64_t)i64v
           ^ ((uint64_t)u32v << 17) ^ ((uint64_t)u16v << 7) ^ (uint64_t)u8v;
}}

/* 2. Range checks + dense & sparse switches */
__attribute__((noinline))
static uint64_t eval_dense_switch(int32_t x, uint64_t acc) {{
    switch (x) {{
{chr(10).join(dense_cases)}
    default:
        acc = (acc ^ (uint64_t)(uint32_t)x) + 0x9E3779B9ULL;
        break;
    }}
    return acc;
}}

__attribute__((noinline))
static uint64_t eval_sparse_switch(int32_t x, uint64_t acc) {{
    switch (x) {{
{chr(10).join(sparse_cases)}
    default:
        acc = (acc + 0x517CC1B7ULL) ^ ((uint64_t)(uint32_t)x * 13ULL);
        break;
    }}
    return acc;
}}

__attribute__((noinline))
static uint64_t test_ranges_and_switches(uint64_t seed) {{
    static const int32_t probes[] = {{ {probe_init} }};
    uint64_t acc = seed ^ 0x{c_init[0]:016X}ULL;
    unsigned n = (unsigned)(sizeof(probes) / sizeof(probes[0]));
    for (unsigned i = 0; i < n; i++) {{
        int32_t x = probes[i];
        uint32_t ux = (uint32_t)x;
        acc = eval_dense_switch(x, acc);
        acc = eval_sparse_switch(x, acc);

        if (x >= {rc_lo1} && x <= {rc_hi1}) {{
            acc = acc * 31ULL + (uint64_t)(uint32_t)(x - {rc_lo1});
        }} else if (x < {rc_lo3} || x > {rc_hi3}) {{
            acc ^= 0xA5A5A5A5ULL + (uint64_t)i;
        }} else {{
            acc += 0x12345678ULL;
        }}

        if ((ux >= {rc_lo2}u && ux <= {rc_hi2}u) || (x >= {rc_lo3} && x <= {rc_hi3} && (x & 1) == 0)) {{
            acc = (acc << 3) ^ (acc >> 5) ^ (uint64_t)ux;
        }}
        if ((int8_t)x >= -20 && (int8_t)x <= 40) {{
            acc += (uint64_t)(uint8_t)x;
        }}
        if ((uint8_t)x < 10u || (uint8_t)x > 240u) {{
            acc ^= ((uint64_t)(uint8_t)x << 4);
        }}
        int64_t x64 = (int64_t)x * 100000LL;
        if (x64 >= -5000000LL && x64 <= 5000000LL) {{
            acc ^= (uint64_t)(x64 + 5000000LL);
        }}
        uint64_t u64 = (uint64_t)ux * 0x10001ULL;
        if (u64 < 0x50000ULL || u64 > 0xFFFF00000ULL) {{
            acc += (u64 >> 3);
        }}
    }}
    return acc;
}}

/* 3. Struct with multiple fields mutated inside loops (alias_disjoint / LICM / forwarding) */
typedef struct {{
    uint64_t *buf;
    uint64_t len;
    uint64_t pos;
    int32_t a;
    int32_t b;
    uint8_t tag;
    uint8_t flags;
}} LoopState;

__attribute__((noinline))
static uint64_t run_state_loop(LoopState *st, uint64_t salt) {{
    uint64_t acc = salt;
    while (st->pos < st->len) {{
        uint64_t idx = st->pos;
        uint64_t cur = st->buf[idx];
        uint8_t t = st->tag;
        if ((t & 3u) == 0u) {{
            st->a = (int32_t)((uint32_t)st->a + (uint32_t)(cur & 0xFFu) + 3u);
            st->buf[idx] = cur ^ ((uint64_t)(uint32_t)st->a << 4) ^ (uint64_t)st->flags;
            st->tag = (uint8_t)(t + 1u);
        }} else if ((t & 3u) == 1u) {{
            st->b = (int32_t)((uint32_t)st->b - (uint32_t)(cur & 0x7Fu) + 5u);
            st->buf[idx] = cur + (uint64_t)(uint32_t)st->b;
            st->flags ^= (uint8_t)(idx & 0xFFu);
            st->tag = (uint8_t)(t + 2u);
        }} else {{
            st->buf[idx] = cur * 3ULL + (uint64_t)st->pos + (uint64_t)st->tag;
            st->a ^= st->b;
            st->tag = (uint8_t)(t + 1u);
        }}
        /* Re-read fields just stored in same iteration (store-to-load forwarding) */
        acc = (acc * 131ULL) ^ st->buf[idx] ^ (uint64_t)(uint32_t)st->a
              ^ ((uint64_t)(uint32_t)st->b << 16) ^ ((uint64_t)st->tag << 48)
              ^ ((uint64_t)st->flags << 56);
        st->pos = idx + 1ULL;
    }}
    return acc;
}}

__attribute__((noinline))
static uint64_t run_two_states(LoopState *s1, LoopState *s2, uint64_t n) {{
    uint64_t acc = 0;
    for (uint64_t i = 0; i < n; i++) {{
        s1->a = (int32_t)((uint32_t)s1->a + 7u);
        uint32_t snap = (uint32_t)s2->a; /* s1 and s2 MAY alias! */
        s2->tag = (uint8_t)(s2->tag + 1u);
        uint8_t t1 = s1->tag;
        if (i < s1->len) {{
            s1->buf[i] ^= (uint64_t)snap ^ ((uint64_t)t1 << 24);
            acc += s1->buf[i];
        }}
    }}
    return acc ^ (uint64_t)(uint32_t)s1->a ^ ((uint64_t)s2->tag << 32);
}}

__attribute__((noinline))
static uint64_t test_struct_loop_alias(uint64_t seed) {{
    uint64_t arr[40];
    for (uint64_t i = 0; i < 40; i++) arr[i] = seed ^ (i * 0x9E3779B97F4A7C15ULL);
    uint64_t h = 0;
    static const uint64_t lens[6] = {{ 0, 1, 2, 7, 16, 33 }};
    for (int k = 0; k < 6; k++) {{
        LoopState st = {{ arr, lens[k], 0, (int32_t){s_init[0]}, (int32_t){s_init[1]}, (uint8_t)k, (uint8_t)(k * 19) }};
        h ^= run_state_loop(&st, seed + (uint64_t)k);
        h ^= (uint64_t)st.pos ^ ((uint64_t)st.tag << 8) ^ (uint64_t)(uint32_t)st.a;
    }}
    /* Test both non-aliasing and aliasing calls */
    LoopState s1 = {{ arr, 16, 0, 11, 22, 3, 4 }};
    LoopState s2 = {{ arr + 16, 16, 0, 33, 44, 5, 6 }};
    h ^= run_two_states(&s1, &s2, 16);
    h ^= run_two_states(&s1, &s1, 16);
    for (uint64_t i = 0; i < 40; i++) h = h * 33ULL ^ arr[i];
    return h;
}}

/* 4. Byte-fill memset-like loops (constant <= 64B & dynamic including n == 0) */
{"".join(const_fill_funcs)}

__attribute__((noinline))
static void fill_dynamic_idx(uint8_t *dst, uint64_t n, uint8_t val) {{
    for (uint64_t i = 0; i < n; i++) {{
        dst[i] = val;
    }}
}}

__attribute__((noinline))
static void fill_dynamic_ptr(uint8_t *dst, uint64_t n, uint8_t val) {{
    uint8_t *end = dst + n;
    while (dst < end) {{
        *dst++ = val;
    }}
}}

/* Adversarial non-memset traps: aliasing *src inside dst, negative signed n, strided fill */
__attribute__((noinline))
static void fill_aliasing_src(uint8_t *dst, const uint8_t *src, uint64_t n) {{
    for (uint64_t i = 0; i < n; i++) {{
        dst[i] = (uint8_t)(*src + (uint8_t)(i & 1u));
    }}
}}

__attribute__((noinline))
static void fill_signed_n(uint8_t *dst, int64_t n, uint8_t val) {{
    for (int64_t i = 0; i < n; i++) {{
        dst[i] = val;
    }}
}}

__attribute__((noinline))
static void fill_strided(uint8_t *dst, uint64_t n, uint8_t val) {{
    for (uint64_t i = 0; i < n; i++) {{
        dst[i * 2] = val;
    }}
}}

__attribute__((noinline))
static uint64_t test_memset_loops(uint64_t seed) {{
    uint8_t buf[160];
    uint64_t h = seed ^ 0x{c_init[1]:016X}ULL;
{"".join(const_fill_calls)}
    static const uint64_t dyn_lens[] = {{ 0, 1, 2, 7, 8, 15, 16, 17, 31, 32, 33, 63, 64, 65, 113 }};
    static const uint8_t dyn_vals[] = {{ 0u, (uint8_t)0x{fill_byte_1:02X}u, (uint8_t)0x{fill_byte_2:02X}u, 0xFFu }};
    for (unsigned li = 0; li < sizeof(dyn_lens)/sizeof(dyn_lens[0]); li++) {{
        uint8_t fv = dyn_vals[li & 3u];
        for (int k = 0; k < 160; k++) buf[k] = (uint8_t)(0x5Au ^ (uint8_t)(k * 11 + (int)li));
        fill_dynamic_idx(buf + 17, dyn_lens[li], fv);
        for (int k = 0; k < 160; k++) h = h * 131ULL ^ (uint64_t)buf[k];

        for (int k = 0; k < 160; k++) buf[k] = (uint8_t)(0xA5u ^ (uint8_t)(k * 13 + (int)li));
        fill_dynamic_ptr(buf + 15, dyn_lens[li], (uint8_t)(fv ^ 0x33u));
        for (int k = 0; k < 160; k++) h = h * 137ULL ^ (uint64_t)buf[k];
    }}
    /* Aliasing src inside dst (must NOT hoist *src or collapse into memset!) */
    for (int k = 0; k < 160; k++) buf[k] = (uint8_t)(k * 5 + 3);
    fill_aliasing_src(buf + 10, buf + 13, 32);
    for (int k = 0; k < 160; k++) h = h * 139ULL ^ (uint64_t)buf[k];
    /* Signed negative n must be zero-trip */
    fill_signed_n(buf + 10, -5LL, 0xEEu);
    fill_signed_n(buf + 10, 0LL, 0xDDu);
    fill_signed_n(buf + 10, 19LL, (uint8_t)0x{fill_byte_1:02X}u);
    fill_strided(buf + 40, 20ULL, (uint8_t)0x{fill_byte_2:02X}u);
    for (int k = 0; k < 160; k++) h = h * 149ULL ^ (uint64_t)buf[k];
    return h;
}}

/* 5. Structs returned by value (sret > 16B) called directly & via indirect fn ptr */
typedef struct {{
    uint64_t head;
    double d;
    int32_t i32;
    uint8_t tag;
{sret_fields_decl}
}} BigStruct;

__attribute__((noinline))
static BigStruct make_big_a(uint64_t a, uint64_t b, double d) {{
    BigStruct r;
    r.head = a ^ (b * 0x9E3779B9ULL);
    r.d = d * 1.25 + 3.5;
    r.i32 = (int32_t)((uint32_t)a - (uint32_t)b);
    r.tag = (uint8_t)((a ^ b) & 0xFFu);
{sret_fields_init_a}
    return r;
}}

__attribute__((noinline))
static BigStruct make_big_b(uint64_t a, uint64_t b, double d) {{
    BigStruct r;
    r.head = (a + b) * 0x517CC1B7ULL;
    r.d = d * 0.75 - 1.25;
    r.i32 = (int32_t)((uint32_t)a + (uint32_t)(b >> 3));
    r.tag = (uint8_t)((a + b) & 0xFFu);
{sret_fields_init_b}
    return r;
}}

typedef BigStruct (*BigMakerFn)(uint64_t, uint64_t, double);

/* sret (>16B) COMBINED with >8 mixed args (stack + GP + FP) called indirectly! */
__attribute__((noinline))
static BigStruct make_big_many_args(
    uint64_t a0, uint64_t a1, double d0, uint64_t a2, uint64_t a3,
    uint64_t a4, uint64_t a5, uint64_t a6, uint64_t a7, uint64_t a8,
    double d1, int32_t a9, uint64_t a10
) {{
    BigStruct r = make_big_a(a0 ^ a8 ^ a10, a1 + a2 + a3 + a4 + a5 + a6 + a7, d0 + d1);
    r.i32 = (int32_t)((uint32_t)r.i32 ^ (uint32_t)a9);
    return r;
}}

typedef BigStruct (*BigManyFn)(
    uint64_t, uint64_t, double, uint64_t, uint64_t,
    uint64_t, uint64_t, uint64_t, uint64_t, uint64_t,
    double, int32_t, uint64_t
);

/* Nested sret: calls indirect sret callee while itself returning sret! */
__attribute__((noinline))
static BigStruct make_big_nested(BigMakerFn fn, uint64_t a, uint64_t b, double d) {{
    BigStruct inner = fn(a ^ 0x1111ULL, b + 0x2222ULL, d + 0.5);
    inner.head ^= a;
    inner.tag = (uint8_t)(inner.tag + 7u);
    return inner;
}}

static uint64_t hash_big(BigStruct r) {{
    return r.head ^ dbl_bits(r.d) ^ ((uint64_t)(uint32_t)r.i32 << 13)
           ^ ((uint64_t)r.tag << 53) ^ {sret_fields_hash};
}}

__attribute__((noinline))
static uint64_t test_sret_direct_indirect(uint64_t seed) {{
    BigMakerFn table[2] = {{ make_big_a, make_big_b }};
    BigManyFn many_fp = make_big_many_args;
    uint64_t h = seed;
    /* Direct calls */
    h ^= hash_big(make_big_a(seed, seed ^ 0x1234ULL, 2.5));
    h ^= hash_big(make_big_b(seed + 9ULL, seed * 3ULL, -4.25));
    /* Indirect calls + nested indirect sret + indirect sret with >8 args */
    for (int i = 0; i < 6; i++) {{
        BigMakerFn fn = table[(i ^ (int)(seed & 1u)) & 1];
        BigStruct r1 = fn(seed + (uint64_t)i * 17ULL, h, (double)i * 0.5 - 1.0);
        BigStruct r2 = make_big_nested(fn, h, seed ^ (uint64_t)i, (double)i * 0.25);
        BigStruct r3 = many_fp(
            h, seed + 1ULL, (double)i * 0.25, seed + 2ULL, seed + 3ULL,
            seed + 4ULL, seed + 5ULL, seed + 6ULL, seed + 7ULL, seed + 8ULL,
            (double)i * -0.5, i * 19 - 7, h ^ 0xCAFEULL
        );
        h = (h * 65599ULL) ^ hash_big(r1) ^ hash_big(r2) ^ hash_big(r3);
    }}
    return h;
}}

/* 6. High register pressure (16..22 live locals + cold call) + >8 mixed stack args */
static volatile uint64_t g_cold_sink = 0;

__attribute__((noinline))
static uint64_t cold_helper(uint64_t x, double y, uint64_t z) {{
    uint64_t t = (x * 0xBF58476D1CE4E5B9ULL) ^ dbl_bits(y) ^ (z * 0x94D049BB133111EBULL);
    t ^= (t >> 30);
    g_cold_sink = t;
    return t ^ (t >> 27);
}}

__attribute__((noinline))
static uint64_t many_mixed_args(
    int64_t a0, uint32_t a1, double d0, int64_t a2, float f0,
    uint64_t a3, int16_t a4, double d1, uint8_t a5, int64_t a6,
    uint64_t a7, int64_t a8, double d2, uint32_t a9, float f1, int64_t a10
) {{
    uint64_t h = (uint64_t)a0 * 3ULL + (uint64_t)a1 * 5ULL + dbl_bits(d0) * 7ULL;
    h ^= (uint64_t)a2 * 11ULL + (uint64_t)flt_bits(f0) * 13ULL + a3 * 17ULL;
    h ^= (uint64_t)(int64_t)a4 * 19ULL + dbl_bits(d1) * 23ULL + (uint64_t)a5 * 29ULL;
    h ^= (uint64_t)a6 * 31ULL + a7 * 37ULL + (uint64_t)a8 * 41ULL;
    h ^= dbl_bits(d2) * 43ULL + (uint64_t)a9 * 47ULL + (uint64_t)flt_bits(f1) * 53ULL + (uint64_t)a10 * 59ULL;
    return h;
}}

typedef uint64_t (*ManyArgsFn)(
    int64_t, uint32_t, double, int64_t, float,
    uint64_t, int16_t, double, uint8_t, int64_t,
    uint64_t, int64_t, double, uint32_t, float, int64_t
);

__attribute__((noinline))
static uint64_t test_regpressure_and_stackargs(uint64_t seed) {{
{chr(10).join(rp_decls)}
    uint64_t h = seed;
    for (uint32_t i = 0; i < {rp_iters}u; i++) {{
{chr(10).join(rp_updates)}
        if ((i & {rp_cold_trigger}u) == {rp_cold_trigger}u) {{
            uint64_t cr = cold_helper(lv0 ^ lv{n_int_live - 1}, fv0 + fv{n_fp_live - 1}, lv{n_int_live // 2});
            lv0 ^= cr;
            fv0 += (double)(cr & 0x3Fu) * 0.0625;
        }}
    }}
{chr(10).join(rp_combine)}
    /* Direct & indirect calls with 16 mixed args (stack + GP + FP) */
    h ^= many_mixed_args(
        (int64_t)lv0, (uint32_t)lv{1 % n_int_live}, fv0, (int64_t)lv{2 % n_int_live}, (float)fv{1 % n_fp_live},
        lv{3 % n_int_live}, (int16_t)(lv{4 % n_int_live} & 0x7FFFu), fv{2 % n_fp_live}, (uint8_t)lv{5 % n_int_live}, (int64_t)lv{6 % n_int_live},
        lv{7 % n_int_live}, (int64_t)lv{8 % n_int_live}, fv{3 % n_fp_live}, (uint32_t)lv{9 % n_int_live}, (float)fv0, (int64_t)h
    );
    ManyArgsFn fp = many_mixed_args;
    h ^= fp(
        (int64_t)lv{1 % n_int_live}, (uint32_t)lv{2 % n_int_live}, fv{1 % n_fp_live}, (int64_t)lv{3 % n_int_live}, (float)fv{2 % n_fp_live},
        lv{4 % n_int_live}, (int16_t)(lv{5 % n_int_live} & 0x7FFFu), fv{3 % n_fp_live}, (uint8_t)lv{6 % n_int_live}, (int64_t)lv{7 % n_int_live},
        lv{8 % n_int_live}, (int64_t)lv{9 % n_int_live}, fv0, (uint32_t)lv0, (float)fv{1 % n_fp_live}, (int64_t)(h ^ 0x5555ULL)
    );
    return h ^ g_cold_sink;
}}

__attribute__((noinline))
static void poison_stack(uint8_t pat) {{
    volatile uint8_t buf[4096];
    for (int i = 0; i < 4096; i++) {{
        buf[i] = pat;
    }}
}}

typedef struct {{
    uint64_t r1, r2, r3, r4, r5, r6, total;
}} CRunResult;

static CRunResult run_c_pass(uint64_t s0, uint64_t s1, uint8_t pat) {{
    CRunResult out;
    poison_stack(pat);
    out.r1 = test_mixed_widths(s0, s1);
    poison_stack(pat);
    out.r2 = test_ranges_and_switches(out.r1 ^ s0);
    poison_stack(pat);
    out.r3 = test_struct_loop_alias(out.r2 ^ s1);
    poison_stack(pat);
    out.r4 = test_memset_loops(out.r3 ^ s0);
    poison_stack(pat);
    out.r5 = test_sret_direct_indirect(out.r4 ^ s1);
    g_cold_sink = 0;
    poison_stack(pat);
    out.r6 = test_regpressure_and_stackargs(out.r5 ^ out.r1);
    out.total = out.r1 ^ (out.r2 * 3ULL) ^ (out.r3 * 5ULL) ^ (out.r4 * 7ULL)
                ^ (out.r5 * 11ULL) ^ (out.r6 * 13ULL);
    return out;
}}

int main(void) {{
    uint64_t s0 = 0x{c_init[2]:016X}ULL;
    uint64_t s1 = 0x{c_init[3]:016X}ULL;
    CRunResult a = run_c_pass(s0, s1, 0x55u);
    CRunResult b = run_c_pass(s0, s1, 0xAAu);
    if (a.r1 != b.r1 || a.r2 != b.r2 || a.r3 != b.r3 ||
        a.r4 != b.r4 || a.r5 != b.r5 || a.r6 != b.r6 || a.total != b.total) {{
        printf("POISON_MISMATCH c seed={seed} "
               "a=(%016llx,%016llx,%016llx,%016llx,%016llx,%016llx) "
               "b=(%016llx,%016llx,%016llx,%016llx,%016llx,%016llx)\\n",
               (unsigned long long)a.r1, (unsigned long long)a.r2, (unsigned long long)a.r3,
               (unsigned long long)a.r4, (unsigned long long)a.r5, (unsigned long long)a.r6,
               (unsigned long long)b.r1, (unsigned long long)b.r2, (unsigned long long)b.r3,
               (unsigned long long)b.r4, (unsigned long long)b.r5, (unsigned long long)b.r6);
        return 99;
    }}
    printf("c seed={seed} r1=%016llx r2=%016llx r3=%016llx r4=%016llx r5=%016llx r6=%016llx tot=%016llx\\n",
           (unsigned long long)a.r1, (unsigned long long)a.r2, (unsigned long long)a.r3,
           (unsigned long long)a.r4, (unsigned long long)a.r5, (unsigned long long)a.r6,
           (unsigned long long)a.total);
    return (int)(a.total & 0x7FULL);
}}
"""
    return code


# ============================================================================
# Generator 2: Structured Adversarial LLVM-IR Fuzzer (`--suite ir`)
# ============================================================================

def gen_ir_program(seed: int) -> str:
    rng = make_rng("ir", seed)

    # ---- 1. Overflow intrinsics feeding br + cross-block ExtractResults ----
    ovf_ops_i64 = [
        ("uadd", "i64", [
            (0xFFFFFFFFFFFFFFFF, 1), (0xFFFFFFFFFFFFFFF0, 32), (123456, 789012),
            (0x8000000000000000, 0x8000000000000000), (0, 0),
        ]),
        ("sadd", "i64", [
            (0x7FFFFFFFFFFFFFFF, 1), (0x8000000000000000, 0xFFFFFFFFFFFFFFFF),
            (0x7FFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF), (42, -100), (1000, 2000),
        ]),
        ("usub", "i64", [
            (0, 1), (5, 10), (10, 5), (0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF), (100, 0),
        ]),
        ("ssub", "i64", [
            (0x8000000000000000, 1), (0x7FFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF),
            (10, 20), (-50, -25), (0, 0x8000000000000000),
        ]),
        ("umul", "i64", [
            (0x100000000, 0x100000000), (0xFFFFFFFFFFFFFFFF, 2), (12345, 67890),
            (0x8000000000000000, 1), (0x8000000000000000, 2),
        ]),
        ("smul", "i64", [
            (0x4000000000000000, 2), (0x8000000000000000, 0xFFFFFFFFFFFFFFFF),
            (0x100000000, -0x100000000), (-12345, 67890), (0x7FFFFFFF, 0x7FFFFFFF),
        ]),
    ]
    ovf_ops_i32 = [
        ("uadd", "i32", [(0xFFFFFFFF, 1), (0xFFFFFF00, 0x100), (100, 200), (0x80000000, 0x80000000)]),
        ("sadd", "i32", [(0x7FFFFFFF, 1), (0x80000000, 0xFFFFFFFF), (50, -20), (-1000, -2000)]),
        ("usub", "i32", [(0, 1), (7, 9), (9, 7), (0xFFFFFFFF, 0x7FFFFFFF)]),
        ("ssub", "i32", [(0x80000000, 1), (0x7FFFFFFF, 0xFFFFFFFF), (0, 0x80000000), (30, 50)]),
        ("umul", "i32", [(0x10000, 0x10000), (0xFFFF, 0xFFFF), (0x80000000, 2), (300, 400)]),
        ("smul", "i32", [(0x40000000, 2), (0x80000000, 0xFFFFFFFF), (-50000, 50000), (-123, 456)]),
    ]
    ovf_ops_i16 = [
        ("uadd", "i16", [(65535, 1), (40000, 30000), (100, 200), (32768, 32768)]),
        ("sadd", "i16", [(32767, 1), (32768, 65535), (500, -200), (-1000, -2000)]),
        ("usub", "i16", [(0, 1), (50, 100), (100, 50), (65535, 32768)]),
        ("ssub", "i16", [(32768, 1), (32767, 65535), (0, 32768), (100, 200)]),
        ("umul", "i16", [(256, 256), (40000, 2), (100, 200), (255, 255)]),
        ("smul", "i16", [(16384, 2), (32768, 65535), (-300, 100), (70, 90)]),
    ]
    ovf_ops_i8 = [
        ("uadd", "i8", [(255, 1), (200, 100), (10, 20), (128, 128)]),
        ("sadd", "i8", [(127, 1), (128, 255), (50, 240), (10, 20)]),
        ("usub", "i8", [(0, 1), (5, 10), (10, 5), (255, 128)]),
        ("ssub", "i8", [(128, 1), (127, 255), (0, 128), (10, 20)]),
        ("umul", "i8", [(16, 16), (200, 2), (10, 12), (15, 15)]),
        ("smul", "i8", [(64, 2), (128, 255), (246, 10), (7, 9)]),
    ]

    # Build a randomized sequence of overflow checks (i64, i32, i16, i8; both overflowing & non-overflowing)
    ovf_blocks: List[str] = []
    step_id = 0
    selected_ovf = []
    for name, ty, pairs in ovf_ops_i64:
        p1 = rng.choice(pairs[:2])  # tends to overflow
        p2 = rng.choice(pairs[2:])  # mixed / non-overflow
        selected_ovf.append((name, ty, p1))
        selected_ovf.append((name, ty, p2))
    for name, ty, pairs in ovf_ops_i32:
        p1 = rng.choice(pairs[:2])
        p2 = rng.choice(pairs[2:])
        selected_ovf.append((name, ty, p1))
        selected_ovf.append((name, ty, p2))
    for name, ty, pairs in ovf_ops_i16:
        p1 = rng.choice(pairs[:2])
        p2 = rng.choice(pairs[2:])
        selected_ovf.append((name, ty, p1))
        selected_ovf.append((name, ty, p2))
    for name, ty, pairs in ovf_ops_i8:
        p1 = rng.choice(pairs[:2])
        p2 = rng.choice(pairs[2:])
        selected_ovf.append((name, ty, p1))
        selected_ovf.append((name, ty, p2))
    rng.shuffle(selected_ovf)

    ovf_blocks.append("entry:")
    ovf_blocks.append("  br label %step_0")
    for idx, (opname, ty, (va, vb)) in enumerate(selected_ovf):
        nxt = f"step_{idx + 1}"
        if ty == "i64":
            a_lit = s64_hex_or_dec(va)
            b_lit = s64_hex_or_dec(vb)
            ext_a = f"  %a{idx} = call i64 @id_i64(i64 {a_lit})\n  %b{idx} = call i64 @id_i64(i64 {b_lit})"
            res_to_i64 = f"  %rv64_{idx} = add i64 %rv_{idx}, 0"
            ovf_ext = f"add i64 %rv_{idx}, 0"
            ok_ext = f"add i64 %rv_{idx}, 0"
        elif ty == "i32":
            a32 = va & 0xFFFFFFFF
            if a32 >= (1 << 31):
                a32 -= 1 << 32
            b32 = vb & 0xFFFFFFFF
            if b32 >= (1 << 31):
                b32 -= 1 << 32
            ext_a = f"  %a{idx} = call i32 @id_i32(i32 {a32})\n  %b{idx} = call i32 @id_i32(i32 {b32})"
            res_to_i64 = f"  %rv64_{idx} = zext i32 %rv_{idx} to i64"
            ovf_ext = f"zext i32 %rv_{idx} to i64"
            ok_ext = f"sext i32 %rv_{idx} to i64"
        elif ty == "i16":
            a16 = va & 0xFFFF
            if a16 >= 32768:
                a16 -= 65536
            b16 = vb & 0xFFFF
            if b16 >= 32768:
                b16 -= 65536
            ext_a = f"  %a{idx} = call i16 @id_i16(i16 {a16})\n  %b{idx} = call i16 @id_i16(i16 {b16})"
            res_to_i64 = f"  %rv64_{idx} = zext i16 %rv_{idx} to i64"
            ovf_ext = f"zext i16 %rv_{idx} to i64"
            ok_ext = f"sext i16 %rv_{idx} to i64"
        else:
            a8 = va & 0xFF
            if a8 >= 128:
                a8 -= 256
            b8 = vb & 0xFF
            if b8 >= 128:
                b8 -= 256
            ext_a = f"  %a{idx} = call i8 @id_i8(i8 {a8})\n  %b{idx} = call i8 @id_i8(i8 {b8})"
            res_to_i64 = f"  %rv64_{idx} = zext i8 %rv_{idx} to i64"
            ovf_ext = f"zext i8 %rv_{idx} to i64"
            ok_ext = f"sext i8 %rv_{idx} to i64"

        tag_ovf = rng.randint(1, 0xFFFF)
        tag_ok = rng.randint(1, 0xFFFF)
        if idx == 0:
            phi_line = "  %acc_0 = phi i64 [ %seed, %entry ]"
        else:
            phi_line = f"  %acc_{idx} = phi i64 [ %m_{idx - 1}, %join_{idx - 1} ]"

        ovf_blocks.append(f"""step_{idx}:
{phi_line}
{ext_a}
  %pair_{idx} = call {{ {ty}, i1 }} @llvm.{opname}.with.overflow.{ty}({ty} %a{idx}, {ty} %b{idx})
  %rv_{idx} = extractvalue {{ {ty}, i1 }} %pair_{idx}, 0
  %fl_{idx} = extractvalue {{ {ty}, i1 }} %pair_{idx}, 1
  br i1 %fl_{idx}, label %ovf_{idx}, label %ok_{idx}

ovf_{idx}:
  %clob_{idx} = call i64 @id_i64(i64 {tag_ovf})
  %rv_in_ovf_{idx} = {ovf_ext}
  %xo0_{idx} = xor i64 %acc_{idx}, %clob_{idx}
  %xo_{idx} = xor i64 %xo0_{idx}, %rv_in_ovf_{idx}
  br label %join_{idx}

ok_{idx}:
  %rv_in_ok_{idx} = {ok_ext}
  %xk0_{idx} = add i64 %acc_{idx}, {tag_ok}
  %xk_{idx} = xor i64 %xk0_{idx}, %rv_in_ok_{idx}
  br label %join_{idx}

join_{idx}:
  %p_{idx} = phi i64 [ %xo_{idx}, %ovf_{idx} ], [ %xk_{idx}, %ok_{idx} ]
{res_to_i64}
  %fl64_{idx} = zext i1 %fl_{idx} to i64
  %s1_{idx} = mul i64 %p_{idx}, 31
  %s2_{idx} = xor i64 %s1_{idx}, %rv64_{idx}
  %m_{idx} = add i64 %s2_{idx}, %fl64_{idx}
  br label %{nxt}
""")
        step_id = idx + 1

    ovf_blocks.append(f"""step_{step_id}:
  ret i64 %m_{step_id - 1}
""")

    # ---- 2. Multi-return fastcc { i64, i64 } & { i64, double } (direct & indirect) ----
    fc_c1 = rng.randint(1, 99999)
    fc_c2 = rng.randint(1, 99999)
    fc_d1 = f64_llvm_hex(round(rng.uniform(-50.0, 50.0), 3))
    fc_d2 = f64_llvm_hex(round(rng.uniform(-50.0, 50.0), 3))

    # ---- 3. NEON vectors live across returning noinline calls ----
    # Generate 2 <2 x double>, 2 <4 x float>, 2 <4 x i32>, 2 <16 x i8> = 8 Q-regs live simultaneously!
    # Plus random shufflevector masks and insertelement/extractelement
    d_vals = [round(rng.uniform(-100.0, 100.0), 2) for _ in range(4)]
    f_vals = [round(rng.uniform(-100.0, 100.0), 2) for _ in range(8)]
    i32_vals = [rng.randint(-100000, 100000) for _ in range(8)]
    i8_vals_a = [rng.randint(-128, 127) for _ in range(16)]
    i8_vals_b = [rng.randint(-128, 127) for _ in range(16)]

    shuf_d = [rng.randint(0, 3) for _ in range(2)]
    shuf_f = [rng.randint(0, 7) for _ in range(4)]
    shuf_i32 = [rng.randint(0, 7) for _ in range(4)]
    shuf_i8 = [rng.randint(0, 31) for _ in range(16)]

    def vec_const(elem_ty: str, items: Sequence[str]) -> str:
        return "<" + ", ".join(f"{elem_ty} {v}" for v in items) + ">"

    vd0 = vec_const("double", [f64_llvm_hex(d_vals[0]), f64_llvm_hex(d_vals[1])])
    vd1 = vec_const("double", [f64_llvm_hex(d_vals[2]), f64_llvm_hex(d_vals[3])])
    vf0 = vec_const("float", [f32_llvm_hex(x) for x in f_vals[:4]])
    vf1 = vec_const("float", [f32_llvm_hex(x) for x in f_vals[4:]])
    vi0 = vec_const("i32", [str(x) for x in i32_vals[:4]])
    vi1 = vec_const("i32", [str(x) for x in i32_vals[4:]])
    vb0 = vec_const("i8", [str(x) for x in i8_vals_a])
    vb1 = vec_const("i8", [str(x) for x in i8_vals_b])

    mask_d = vec_const("i32", [str(x) for x in shuf_d])
    mask_f = vec_const("i32", [str(x) for x in shuf_f])
    mask_i32 = vec_const("i32", [str(x) for x in shuf_i32])
    mask_i8 = vec_const("i32", [str(x) for x in shuf_i8])

    # ---- 4. Blood enum-style mixed-width SROA ----
    sroa_init = s64_hex_or_dec(u64_rand(rng))
    sroa_tag1 = rng.randint(0, 255)
    sroa_tag2 = rng.randint(0, 255)
    sroa_h16 = rng.randint(0, 65535)
    sroa_w32 = rng.randint(0, 0x7FFFFFFF)

    # ---- 6. Wave H2 Relational Bounds & Descriptor-RO vs Descriptor-RW Call Shapes ----
    h2_k_safe = rng.choice([1, 3, 4, 6, 7])
    h2_k_edge = rng.choice([8, 9, 12])
    h2_bits_pick = rng.choice([0, 1, 10, 63])
    h2_len_pick = rng.choice([0, 1, 7, 8, 9, 64, -1])
    h2_ip_pick = rng.choice([0, 1, 7, 8, 56, -9, -1])
    h2_rw_mut = rng.randint(17, 4095)

    # ---- 5. Out-of-order basic blocks (forward SSA references, strictly dominated) ----
    # Build a diamond + nested diamond + loop where textual block order is shuffled
    ooo_k = [rng.randint(1, 0xFFFF) for _ in range(10)]
    ooo_blocks = [
        # These 7 non-entry blocks have dominance tree:
        # entry -> b_init -> b_loop_hdr -> b_body_l / b_body_r -> b_body_join -> b_loop_hdr | b_exit
        ("b_exit", f"""b_exit:
  ; Forward-ref %v_init from b_init, %v_hdr from b_loop_hdr
  %ex0 = xor i64 %v_hdr, %v_init
  %ex1 = add i64 %ex0, {ooo_k[0]}
  ret i64 %ex1
"""),
        ("b_body_join", f"""b_body_join:
  %jval = phi i64 [ %vl, %b_body_l ], [ %vr, %b_body_r ]
  %jmix = xor i64 %jval, %v_init
  %i_next = add i64 %i_cur, 1
  %done = icmp uge i64 %i_next, 12
  br i1 %done, label %b_exit, label %b_loop_hdr
"""),
        ("b_body_r", f"""b_body_r:
  %vr0 = mul i64 %v_hdr, 7
  %vr = add i64 %vr0, %v_step
  br label %b_body_join
"""),
        ("b_body_l", f"""b_body_l:
  %vl0 = xor i64 %v_hdr, %v_step
  %vl = add i64 %vl0, {ooo_k[1]}
  br label %b_body_join
"""),
        ("b_loop_hdr", f"""b_loop_hdr:
  %i_cur = phi i64 [ 0, %b_init ], [ %i_next, %b_body_join ]
  %v_hdr = phi i64 [ %v_init, %b_init ], [ %jmix, %b_body_join ]
  %v_step = mul i64 %i_cur, {ooo_k[2] | 1}
  %bit = and i64 %v_hdr, 1
  %is_l = icmp eq i64 %bit, 0
  br i1 %is_l, label %b_body_l, label %b_body_r
"""),
        ("b_init", f"""b_init:
  %v_init0 = xor i64 %x, {ooo_k[3]}
  %v_init = mul i64 %v_init0, {ooo_k[4] | 1}
  br label %b_loop_hdr
"""),
    ]
    # Shuffle textual order of non-entry blocks (guarantees out-of-order forward refs!)
    rng.shuffle(ooo_blocks)
    # Ensure at least one block appears before b_init so forward SSA refs are guaranteed
    if ooo_blocks[0][0] == "b_init":
        ooo_blocks[0], ooo_blocks[-1] = ooo_blocks[-1], ooo_blocks[0]

    seed_init = s64_hex_or_dec(u64_rand(rng))
    ir_fmt_len, ir_fmt_lit = llvm_cstr(
        f"ir seed={seed:04d} r1=%016llx r2=%016llx r3=%016llx r4=%016llx r5=%016llx tot=%016llx\n"
    )
    ir_pfmt_len, ir_pfmt_lit = llvm_cstr(
        f"POISON_MISMATCH ir seed={seed:04d} a=%016llx b=%016llx\n"
    )

    ir = f"""; Seed {seed} - Structured Adversarial LLVM-IR Differential Test
target datalayout = "{DATA_LAYOUT}"
target triple = "{TARGET_TRIPLE}"

declare i32 @printf(ptr, ...)
declare {{ i64, i1 }} @llvm.uadd.with.overflow.i64(i64, i64)
declare {{ i64, i1 }} @llvm.sadd.with.overflow.i64(i64, i64)
declare {{ i64, i1 }} @llvm.usub.with.overflow.i64(i64, i64)
declare {{ i64, i1 }} @llvm.ssub.with.overflow.i64(i64, i64)
declare {{ i64, i1 }} @llvm.umul.with.overflow.i64(i64, i64)
declare {{ i64, i1 }} @llvm.smul.with.overflow.i64(i64, i64)
declare {{ i32, i1 }} @llvm.uadd.with.overflow.i32(i32, i32)
declare {{ i32, i1 }} @llvm.sadd.with.overflow.i32(i32, i32)
declare {{ i32, i1 }} @llvm.usub.with.overflow.i32(i32, i32)
declare {{ i32, i1 }} @llvm.ssub.with.overflow.i32(i32, i32)
declare {{ i32, i1 }} @llvm.umul.with.overflow.i32(i32, i32)
declare {{ i32, i1 }} @llvm.smul.with.overflow.i32(i32, i32)
declare {{ i16, i1 }} @llvm.uadd.with.overflow.i16(i16, i16)
declare {{ i16, i1 }} @llvm.sadd.with.overflow.i16(i16, i16)
declare {{ i16, i1 }} @llvm.usub.with.overflow.i16(i16, i16)
declare {{ i16, i1 }} @llvm.ssub.with.overflow.i16(i16, i16)
declare {{ i16, i1 }} @llvm.umul.with.overflow.i16(i16, i16)
declare {{ i16, i1 }} @llvm.smul.with.overflow.i16(i16, i16)
declare {{ i8, i1 }} @llvm.uadd.with.overflow.i8(i8, i8)
declare {{ i8, i1 }} @llvm.sadd.with.overflow.i8(i8, i8)
declare {{ i8, i1 }} @llvm.usub.with.overflow.i8(i8, i8)
declare {{ i8, i1 }} @llvm.ssub.with.overflow.i8(i8, i8)
declare {{ i8, i1 }} @llvm.umul.with.overflow.i8(i8, i8)
declare {{ i8, i1 }} @llvm.smul.with.overflow.i8(i8, i8)
declare ptr @llvm.threadlocal.address.p0(ptr)

@fuzz_tls_a = thread_local global i64 17, align 8
@fuzz_tls_b = thread_local global i64 31, align 8

@.fmt = private unnamed_addr constant [{ir_fmt_len} x i8] {ir_fmt_lit}, align 1
@.pfmt = private unnamed_addr constant [{ir_pfmt_len} x i8] {ir_pfmt_lit}, align 1

define internal void @poison_stack(i8 %pat) noinline {{
entry:
  %buf = alloca [4096 x i8], align 16
  br label %loop
loop:
  %i = phi i64 [ 0, %entry ], [ %inext, %loop ]
  %p = getelementptr inbounds [4096 x i8], ptr %buf, i64 0, i64 %i
  store volatile i8 %pat, ptr %p, align 1
  %inext = add i64 %i, 1
  %done = icmp uge i64 %inext, 4096
  br i1 %done, label %exit, label %loop
exit:
  ret void
}}

define internal i64 @id_i64(i64 %x) noinline {{
entry:
  ret i64 %x
}}

define internal i32 @id_i32(i32 %x) noinline {{
entry:
  ret i32 %x
}}

define internal i16 @id_i16(i16 %x) noinline {{
entry:
  ret i16 %x
}}

define internal i8 @id_i8(i8 %x) noinline {{
entry:
  ret i8 %x
}}

; 1. Overflow intrinsics feeding br + cross-block ExtractResult
define internal i64 @test_overflow(i64 %seed) noinline {{
{chr(10).join(ovf_blocks)}
}}

; 2. Multi-return fastcc {{ i64, i64 }} and {{ i64, double }} direct & indirect
define internal fastcc {{ i64, i64 }} @fast_ii_a(i64 %a, i64 %b) noinline {{
entry:
  %r0 = add i64 %a, {fc_c1}
  %r1 = xor i64 %b, %r0
  %p0 = insertvalue {{ i64, i64 }} undef, i64 %r0, 0
  %p1 = insertvalue {{ i64, i64 }} %p0, i64 %r1, 1
  ret {{ i64, i64 }} %p1
}}

define internal fastcc {{ i64, i64 }} @fast_ii_b(i64 %a, i64 %b) noinline {{
entry:
  %r0 = mul i64 %a, 13
  %r1 = sub i64 %b, {fc_c2}
  %p0 = insertvalue {{ i64, i64 }} undef, i64 %r0, 0
  %p1 = insertvalue {{ i64, i64 }} %p0, i64 %r1, 1
  ret {{ i64, i64 }} %p1
}}

define internal fastcc {{ i64, double }} @fast_id_a(i64 %a, double %d) noinline {{
entry:
  %r0 = xor i64 %a, {fc_c1}
  %d1 = fadd double %d, {fc_d1}
  %d2 = fmul double %d1, 0x3FE0000000000000
  %p0 = insertvalue {{ i64, double }} undef, i64 %r0, 0
  %p1 = insertvalue {{ i64, double }} %p0, double %d2, 1
  ret {{ i64, double }} %p1
}}

define internal fastcc {{ i64, double }} @fast_id_b(i64 %a, double %d) noinline {{
entry:
  %r0 = add i64 %a, {fc_c2}
  %d1 = fsub double %d, {fc_d2}
  %d2 = fmul double %d1, 0x3FD0000000000000
  %p0 = insertvalue {{ i64, double }} undef, i64 %r0, 0
  %p1 = insertvalue {{ i64, double }} %p0, double %d2, 1
  ret {{ i64, double }} %p1
}}

define internal i64 @test_fastcc_multiret(i64 %seed) noinline {{
entry:
  ; Direct calls
  %d_ii = call fastcc {{ i64, i64 }} @fast_ii_a(i64 %seed, i64 {fc_c2})
  %d_ii0 = extractvalue {{ i64, i64 }} %d_ii, 0
  %d_ii1 = extractvalue {{ i64, i64 }} %d_ii, 1
  %d_id = call fastcc {{ i64, double }} @fast_id_a(i64 %d_ii0, double {fc_d1})
  %d_id0 = extractvalue {{ i64, double }} %d_id, 0
  %d_id1 = extractvalue {{ i64, double }} %d_id, 1
  %d_id1_u = bitcast double %d_id1 to i64
  %init0 = xor i64 %d_ii1, %d_id0
  %init1 = xor i64 %init0, %d_id1_u
  br label %loop

loop:
  %i = phi i64 [ 0, %entry ], [ %inext, %loop ]
  %acc = phi i64 [ %init1, %entry ], [ %acc_next, %loop ]
  %curd = phi double [ %d_id1, %entry ], [ %ind_id1, %loop ]
  %parity = and i64 %i, 1
  %c = icmp eq i64 %parity, 0
  %fp_ii = select i1 %c, ptr @fast_ii_a, ptr @fast_ii_b
  %fp_id = select i1 %c, ptr @fast_id_b, ptr @fast_id_a
  %ind_ii = call fastcc {{ i64, i64 }} %fp_ii(i64 %acc, i64 %i)
  %ind_ii0 = extractvalue {{ i64, i64 }} %ind_ii, 0
  %ind_ii1 = extractvalue {{ i64, i64 }} %ind_ii, 1
  %ind_id = call fastcc {{ i64, double }} %fp_id(i64 %ind_ii0, double %curd)
  %ind_id0 = extractvalue {{ i64, double }} %ind_id, 0
  %ind_id1 = extractvalue {{ i64, double }} %ind_id, 1
  %ind_id1_u = bitcast double %ind_id1 to i64
  %t0 = mul i64 %acc, 37
  %t1 = xor i64 %t0, %ind_ii1
  %t2 = xor i64 %t1, %ind_id0
  %acc_next = add i64 %t2, %ind_id1_u
  %inext = add i64 %i, 1
  %done = icmp uge i64 %inext, 8
  br i1 %done, label %exit, label %loop

exit:
  ret i64 %acc_next
}}

; 3. NEON vector ops live across returning noinline calls (V8..V15 vs V16..V31 Q-reg save/restore)
define internal i64 @clobber_neon(i64 %x) noinline {{
entry:
  %s = sitofp i64 %x to double
  %d0 = insertelement <2 x double> {vd0}, double %s, i32 0
  %d1 = fadd <2 x double> %d0, {vd1}
  %d2 = fmul <2 x double> %d1, {vd0}
  %d3 = fsub <2 x double> %d2, {vd1}
  %f0 = fadd <4 x float> {vf0}, {vf1}
  %f1 = fmul <4 x float> %f0, {vf0}
  %i0 = add <4 x i32> {vi0}, {vi1}
  %i1 = xor <4 x i32> %i0, {vi0}
  %i2 = mul <4 x i32> %i1, {vi1}
  %b0 = add <16 x i8> {vb0}, {vb1}
  %b1 = xor <16 x i8> %b0, {vb0}
  %ed = extractelement <2 x double> %d3, i32 1
  %edu = bitcast double %ed to i64
  %ef = extractelement <4 x float> %f1, i32 3
  %efu = bitcast float %ef to i32
  %ef64 = zext i32 %efu to i64
  %ei = extractelement <4 x i32> %i2, i32 2
  %ei64 = sext i32 %ei to i64
  %eb = extractelement <16 x i8> %b1, i32 15
  %eb64 = zext i8 %eb to i64
  %r0 = xor i64 %edu, %ef64
  %r1 = xor i64 %r0, %ei64
  %r2 = add i64 %r1, %eb64
  ret i64 %r2
}}

define internal i64 @test_neon_across_calls(i64 %seed) noinline {{
entry:
  %sd = sitofp i64 %seed to double
  %sf = fptrunc double %sd to float
  %si32 = trunc i64 %seed to i32
  %si8 = trunc i64 %seed to i8

  ; Build 14 distinct 128-bit vectors before the returning calls (forces V8..V15 + 128-bit Q spills!)
  %vd_a0 = insertelement <2 x double> {vd0}, double %sd, i32 1
  %vd_a = fmul <2 x double> %vd_a0, <double 0x3FE0000000000000, double 0x3FC0000000000000>
  %vd_b = fadd <2 x double> {vd1}, %vd_a
  %vd_c = fsub <2 x double> %vd_b, {vd0}
  %vd_d = fadd <2 x double> %vd_c, %vd_a

  %vf_a0 = insertelement <4 x float> {vf0}, float %sf, i32 2
  %vf_a = fmul <4 x float> %vf_a0, <float 0x3FE0000000000000, float 0x3FD0000000000000, float 0x3FC0000000000000, float 0x3FB0000000000000>
  %vf_b = fsub <4 x float> {vf1}, %vf_a
  %vf_c = fadd <4 x float> %vf_b, {vf0}

  %vi_a0 = insertelement <4 x i32> {vi0}, i32 %si32, i32 3
  %vi_a = add <4 x i32> %vi_a0, {vi1}
  %vi_b = xor <4 x i32> %vi_a, {vi0}
  %vi_c = sub <4 x i32> %vi_b, %vi_a
  %vi_d = mul <4 x i32> %vi_c, {vi1}

  %vb_a0 = insertelement <16 x i8> {vb0}, i8 %si8, i32 11
  %vb_a = add <16 x i8> %vb_a0, {vb1}
  %vb_b = xor <16 x i8> %vb_a, {vb0}
  %vb_c = sub <16 x i8> %vb_b, {vb1}

  ; Now invoke returning noinline calls while ALL 8 vectors are live!
  ; Also run a small loop with parallel-copy PHI swap cycles (GP + FP + NEON!) and a rare cold call (Wave E STP Q / LDP Q)!
  %c1 = call i64 @clobber_neon(i64 %seed)
  br label %vloop

vloop:
  %vi = phi i64 [ 0, %entry ], [ %vi_next, %vloop_join ]
  %vacc = phi i64 [ %c1, %entry ], [ %vacc_next, %vloop_join ]
  ; 3-way GP parallel-copy swap cycle: pa <- pb <- pc <- pa
  %pa = phi i64 [ %seed, %entry ], [ %pb, %vloop_join ]
  %pb = phi i64 [ %c1, %entry ], [ %pc, %vloop_join ]
  %pc = phi i64 [ 123456789, %entry ], [ %pa, %vloop_join ]
  ; 2-way NEON parallel-copy swap cycle: vd_loop <-> vd_swap, vb_loop <-> vb_swap
  %vd_loop = phi <2 x double> [ %vd_b, %entry ], [ %vd_swap, %vloop_join ]
  %vd_swap = phi <2 x double> [ %vd_a, %entry ], [ %vd_step, %vloop_join ]
  %vb_loop = phi <16 x i8> [ %vb_b, %entry ], [ %vb_swap, %vloop_join ]
  %vb_swap = phi <16 x i8> [ %vb_a, %entry ], [ %vb_step, %vloop_join ]
  %vd_step = fadd <2 x double> %vd_loop, <double 0x3FD0000000000000, double 0xBFD0000000000000>
  %vb_step = xor <16 x i8> %vb_loop, %vb_a
  %is_cold = icmp eq i64 %vi, 5
  br i1 %is_cold, label %vloop_cold, label %vloop_join

vloop_cold:
  %ccold = call i64 @clobber_neon(i64 %vacc)
  br label %vloop_join

vloop_join:
  %vacc_p = phi i64 [ %vacc, %vloop ], [ %ccold, %vloop_cold ]
  %vacc_next = xor i64 %vacc_p, %pa
  %vi_next = add i64 %vi, 1
  %vdone = icmp uge i64 %vi_next, 9
  br i1 %vdone, label %vexit, label %vloop

vexit:
  %c2_raw = call i64 @clobber_neon(i64 %vacc_next)
  %c2_a = xor i64 %c2_raw, %pb
  %c2 = xor i64 %c2_a, %pc

  ; Shuffle & extract from ALL 14 live vectors (including upper 64 bits of every 128-bit vector!)
  %vd_m = fadd <2 x double> %vd_c, %vd_d
  %vf_m = fadd <4 x float> %vf_b, %vf_c
  %vi_m = xor <4 x i32> %vi_c, %vi_d
  %vb_m = xor <16 x i8> %vb_step, %vb_c
  %sh_d = shufflevector <2 x double> %vd_swap, <2 x double> %vd_m, <2 x i32> {mask_d}
  %sh_f = shufflevector <4 x float> %vf_a, <4 x float> %vf_m, <4 x i32> {mask_f}
  %sh_i = shufflevector <4 x i32> %vi_a, <4 x i32> %vi_m, <4 x i32> {mask_i32}
  %sh_b = shufflevector <16 x i8> %vb_swap, <16 x i8> %vb_m, <16 x i32> {mask_i8}

  ; Extract both lanes of <2 x double> + vd_b upper lane
  %d_l0 = extractelement <2 x double> %sh_d, i32 0
  %d_l1 = extractelement <2 x double> %sh_d, i32 1
  %d_b1 = extractelement <2 x double> %vd_b, i32 1
  %du0 = bitcast double %d_l0 to i64
  %du1 = bitcast double %d_l1 to i64
  %dub1 = bitcast double %d_b1 to i64

  ; Extract all 4 lanes of <4 x float>
  %fl0 = extractelement <4 x float> %sh_f, i32 0
  %fl1 = extractelement <4 x float> %sh_f, i32 1
  %fl2 = extractelement <4 x float> %sh_f, i32 2
  %fl3 = extractelement <4 x float> %sh_f, i32 3
  %fu0 = bitcast float %fl0 to i32
  %fu1 = bitcast float %fl1 to i32
  %fu2 = bitcast float %fl2 to i32
  %fu3 = bitcast float %fl3 to i32
  %fx0 = zext i32 %fu0 to i64
  %fx1 = zext i32 %fu1 to i64
  %fx2 = zext i32 %fu2 to i64
  %fx3 = zext i32 %fu3 to i64

  ; Extract all 4 lanes of <4 x i32> + upper lane of vi_b
  %il0 = extractelement <4 x i32> %sh_i, i32 0
  %il1 = extractelement <4 x i32> %sh_i, i32 1
  %il2 = extractelement <4 x i32> %sh_i, i32 2
  %il3 = extractelement <4 x i32> %sh_i, i32 3
  %ib3 = extractelement <4 x i32> %vi_b, i32 3
  %ix0 = zext i32 %il0 to i64
  %ix1 = zext i32 %il1 to i64
  %ix2 = zext i32 %il2 to i64
  %ix3 = zext i32 %il3 to i64
  %ixb3 = zext i32 %ib3 to i64

  ; Extract low & high lanes of <16 x i8>
  %bl0 = extractelement <16 x i8> %sh_b, i32 0
  %bl7 = extractelement <16 x i8> %sh_b, i32 7
  %bl8 = extractelement <16 x i8> %sh_b, i32 8
  %bl11 = extractelement <16 x i8> %sh_b, i32 11
  %bl15 = extractelement <16 x i8> %sh_b, i32 15
  %bb14 = extractelement <16 x i8> %vb_b, i32 14
  %bx0 = zext i8 %bl0 to i64
  %bx7 = zext i8 %bl7 to i64
  %bx8 = zext i8 %bl8 to i64
  %bx11 = zext i8 %bl11 to i64
  %bx15 = zext i8 %bl15 to i64
  %bxb14 = zext i8 %bb14 to i64

  ; Combine everything
  %h0 = xor i64 %c2, %du0
  %h1 = mul i64 %h0, 131
  %h2 = xor i64 %h1, %du1
  %h3 = xor i64 %h2, %dub1
  %h4 = add i64 %h3, %fx0
  %h5 = xor i64 %h4, %fx1
  %h6 = mul i64 %h5, 31
  %h7 = xor i64 %h6, %fx2
  %h8 = add i64 %h7, %fx3
  %h9 = xor i64 %h8, %ix0
  %h10 = mul i64 %h9, 17
  %h11 = xor i64 %h10, %ix1
  %h12 = add i64 %h11, %ix2
  %h13 = xor i64 %h12, %ix3
  %h14 = add i64 %h13, %ixb3
  %h15 = mul i64 %h14, 257
  %h16 = xor i64 %h15, %bx0
  %h17 = shl i64 %bx7, 8
  %h18 = xor i64 %h16, %h17
  %h19 = shl i64 %bx8, 16
  %h20 = xor i64 %h18, %h19
  %h21 = shl i64 %bx11, 24
  %h22 = xor i64 %h20, %h21
  %h23 = shl i64 %bx15, 32
  %h24 = xor i64 %h22, %h23
  %h25 = shl i64 %bxb14, 40
  %h26 = xor i64 %h24, %h25
  ret i64 %h26
}}

; 4. Blood enum-style mixed-width SROA (alloca i64; store i64; store i8/i16/i32; load i64)
define internal i64 @test_mixed_width_sroa(i64 %seed) noinline {{
entry:
  %slot = alloca i64, align 8
  %slot2 = alloca i64, align 8
  store i64 0, ptr %slot, align 8
  store i8 {sroa_tag1}, ptr %slot, align 1
  %v1 = load i64, ptr %slot, align 8

  store i64 {sroa_init}, ptr %slot2, align 8
  %p_b1 = getelementptr inbounds i8, ptr %slot2, i64 1
  store i8 {sroa_tag2}, ptr %p_b1, align 1
  %p_h2 = getelementptr inbounds i8, ptr %slot2, i64 2
  store i16 {sroa_h16}, ptr %p_h2, align 2
  %p_w4 = getelementptr inbounds i8, ptr %slot2, i64 4
  store i32 {sroa_w32}, ptr %p_w4, align 4
  %v2 = load i64, ptr %slot2, align 8

  ; Conditional partial overwrite in diamond
  %cond = icmp ne i64 %seed, 0
  br i1 %cond, label %then_bb, label %else_bb

then_bb:
  %s_b = trunc i64 %seed to i8
  store i8 %s_b, ptr %slot, align 1
  %p_hi = getelementptr inbounds i8, ptr %slot, i64 4
  %s_w = trunc i64 %seed to i32
  store i32 %s_w, ptr %p_hi, align 4
  br label %merge_bb

else_bb:
  store i64 %seed, ptr %slot, align 8
  br label %merge_bb

merge_bb:
  %v3 = load i64, ptr %slot, align 8
  %lo16 = load i16, ptr %slot2, align 2
  %lo16_64 = zext i16 %lo16 to i64
  %p_b7 = getelementptr inbounds i8, ptr %slot2, i64 7
  %hi8 = load i8, ptr %p_b7, align 1
  %hi8_64 = zext i8 %hi8 to i64
  %a0 = xor i64 %v1, %v2
  %a1 = mul i64 %a0, 131
  %a2 = xor i64 %a1, %v3
  %a3 = add i64 %a2, %lo16_64
  %a4 = xor i64 %a3, %hi8_64
  ret i64 %a4
}}

; 5. Out-of-order basic blocks (forward SSA references across non-entry blocks)
define internal i64 @test_ooo_blocks(i64 %x) noinline {{
entry:
  br label %b_init

{chr(10).join(blk for _, blk in ooo_blocks)}
}}

; 6. Wave H2 Relational Bounds & Descriptor-RO vs Descriptor-RW Call Shapes
define internal void @h2_fuzz_desc_ro(ptr %desc) noinline {{
entry:
  %p = load ptr, ptr %desc, align 8
  %lp = getelementptr inbounds i8, ptr %desc, i64 8
  %len = load i64, ptr %lp, align 8
  %old = load i64, ptr %p, align 8
  %nv = xor i64 %old, %len
  store i64 %nv, ptr %p, align 8
  ret void
}}

define internal void @h2_fuzz_desc_rw(ptr %desc) noinline {{
entry:
  %lp = getelementptr inbounds i8, ptr %desc, i64 8
  store i64 {h2_rw_mut}, ptr %lp, align 8
  ret void
}}

define internal i64 @h2_fuzz_src_bounds(i64 %len, i64 %ip) noinline {{
entry:
  %short = icmp ult i64 %len, 8
  br i1 %short, label %bail, label %ok_len
bail:
  ret i64 101
ok_len:
  %lim = sub i64 %len, 8
  %in_lim = icmp ule i64 %ip, %lim
  br i1 %in_lim, label %chk_safe, label %bail2
bail2:
  ret i64 102
chk_safe:
  %p_safe = add i64 %ip, {h2_k_safe}
  %oob_s = icmp uge i64 %p_safe, %len
  br i1 %oob_s, label %trap_s, label %chk_edge
trap_s:
  ret i64 999111
chk_edge:
  %p_edge = add i64 %ip, {h2_k_edge}
  %oob_e = icmp uge i64 %p_edge, %len
  br i1 %oob_e, label %trap_e, label %done
trap_e:
  ret i64 888222
done:
  %r = xor i64 %p_safe, %p_edge
  ret i64 %r
}}

define internal i64 @h2_fuzz_hash_and_desc(i64 %bits, i64 %h) noinline {{
entry:
  %cell = alloca i64, align 8
  store i64 %h, ptr %cell, align 8
  %sh = and i64 %bits, 63
  %sz = shl i64 1, %sh
  %mask = sub i64 %sz, 1
  %desc_ro = alloca {{ ptr, i64 }}, align 8
  store ptr %cell, ptr %desc_ro, align 8
  %ro_l = getelementptr inbounds i8, ptr %desc_ro, i64 8
  store i64 %sz, ptr %ro_l, align 8
  call void @h2_fuzz_desc_ro(ptr %desc_ro)
  %idx = and i64 %h, %mask
  %tlen = load i64, ptr %ro_l, align 8
  %oob = icmp uge i64 %idx, %tlen
  br i1 %oob, label %trap_h, label %after_ro
trap_h:
  ret i64 777333
after_ro:
  %desc_rw = alloca {{ ptr, i64 }}, align 8
  store ptr %cell, ptr %desc_rw, align 8
  %rw_l = getelementptr inbounds i8, ptr %desc_rw, i64 8
  store i64 %sz, ptr %rw_l, align 8
  call void @h2_fuzz_desc_rw(ptr %desc_rw)
  %mut_len = load i64, ptr %rw_l, align 8
  %cval = load i64, ptr %cell, align 8
  %a0 = xor i64 %idx, %tlen
  %a1 = add i64 %a0, %mut_len
  %a2 = xor i64 %a1, %cval
  ret i64 %a2
}}

define internal void @h2_fuzz_opaque_bump(ptr %p) noinline {{
entry:
  %v = load i64, ptr %p, align 8
  %nv = add i64 %v, 1
  store i64 %nv, ptr %p, align 8
  ret void
}}

define internal i64 @h2_fuzz_slot_alias_shapes(i64 %x) noinline {{
entry:
  ; (a) Dynamic-index store to local array slot + reload of element 0
  %arr = alloca [4 x i64], align 8
  store i64 111, ptr %arr, align 8
  %a1 = getelementptr inbounds i64, ptr %arr, i64 1
  store i64 222, ptr %a1, align 8
  %idx = and i64 %x, 3
  %dp = getelementptr inbounds i64, ptr %arr, i64 %idx
  store i64 333, ptr %dp, align 8
  %r_dyn = load i64, ptr %arr, align 8

  ; (b) Select-selected local slot store + reload
  %sa = alloca i64, align 8
  %sb = alloca i64, align 8
  store i64 444, ptr %sa, align 8
  store i64 555, ptr %sb, align 8
  %c_sel = icmp eq i64 %idx, 0
  %sp = select i1 %c_sel, ptr %sa, ptr %sb
  store i64 666, ptr %sp, align 8
  %r_sel = load i64, ptr %sa, align 8

  ; (c) Phi-selected local slot store + reload
  %pa = alloca i64, align 8
  %pb = alloca i64, align 8
  store i64 777, ptr %pa, align 8
  store i64 888, ptr %pb, align 8
  %c_phi = icmp ule i64 %idx, 1
  br i1 %c_phi, label %phi_l, label %phi_r
phi_l:
  br label %phi_j
phi_r:
  br label %phi_j
phi_j:
  %pp = phi ptr [ %pa, %phi_l ], [ %pb, %phi_r ]
  store i64 999, ptr %pp, align 8
  %r_phi = load i64, ptr %pa, align 8

  ; (d) Loop with opaque call + dynamic-index store to local array slot (LICM alias check!)
  %ext = alloca i64, align 8
  store i64 0, ptr %ext, align 8
  %larr = alloca [4 x i64], align 8
  store i64 10, ptr %larr, align 8
  br label %lhdr
lhdr:
  %li = phi i64 [ 0, %phi_j ], [ %li_next, %lbody ]
  %lacc = phi i64 [ 0, %phi_j ], [ %lacc_next, %lbody ]
  %lmore = icmp ult i64 %li, 4
  br i1 %lmore, label %lbody, label %lexit
lbody:
  %cur0 = load i64, ptr %larr, align 8
  call void @h2_fuzz_opaque_bump(ptr %ext)
  %lidx = and i64 %li, 3
  %lp = getelementptr inbounds i64, ptr %larr, i64 %lidx
  %wval = add i64 %cur0, 7
  store i64 %wval, ptr %lp, align 8
  %lacc_next = add i64 %lacc, %cur0
  %li_next = add i64 %li, 1
  br label %lhdr
lexit:
  %ev = load i64, ptr %ext, align 8
  %t0 = xor i64 %r_dyn, %r_sel
  %t1 = add i64 %t0, %r_phi
  %t2 = xor i64 %t1, %lacc
  %t3 = add i64 %t2, %ev
  ret i64 %t3
}}

define internal i64 @test_rel_bounds_and_desc(i64 %x) noinline {{
entry:
  %s0 = call i64 @h2_fuzz_src_bounds(i64 {h2_len_pick}, i64 {h2_ip_pick})
  %s1 = call i64 @h2_fuzz_src_bounds(i64 8, i64 0)
  %s2 = call i64 @h2_fuzz_src_bounds(i64 9, i64 1)
  %s3 = call i64 @h2_fuzz_src_bounds(i64 -1, i64 -9)
  %s4 = call i64 @h2_fuzz_src_bounds(i64 7, i64 0)
  %h0 = call i64 @h2_fuzz_hash_and_desc(i64 {h2_bits_pick}, i64 %x)
  %h1 = call i64 @h2_fuzz_hash_and_desc(i64 0, i64 %x)
  %h2 = call i64 @h2_fuzz_hash_and_desc(i64 63, i64 %x)
  %al0 = call i64 @h2_fuzz_slot_alias_shapes(i64 0)
  %al1 = call i64 @h2_fuzz_slot_alias_shapes(i64 1)
  %al2 = call i64 @h2_fuzz_slot_alias_shapes(i64 %x)
  %m0 = xor i64 %s0, %s1
  %m1 = add i64 %m0, %s2
  %m2 = xor i64 %m1, %s3
  %m3 = add i64 %m2, %s4
  %m4 = xor i64 %m3, %h0
  %m5 = add i64 %m4, %h1
  %m6 = xor i64 %m5, %h2
  %m7 = add i64 %m6, %al0
  %m8 = xor i64 %m7, %al1
  %m9 = add i64 %m8, %al2
  ret i64 %m9
}}

; ---- Section 7: High-pressure (30+ live scalars) nested loops + cyclic Phi swap + multi-exit switch ----
@ir_h3_gtbl = internal global [8 x i64] [i64 13, i64 29, i64 47, i64 71, i64 97, i64 131, i64 167, i64 199], align 8

define i64 @test_high_pressure_regalloc_loops(i64 %seed) noinline {{
entry:
  %n_outer = add i64 0, {rng.randint(4, 7)}
  %n_inner = add i64 0, {rng.randint(5, 9)}
  %gptr = getelementptr inbounds [8 x i64], ptr @ir_h3_gtbl, i64 0, i64 0
  %k0 = xor i64 %seed, {s64_hex_or_dec(u64_rand(rng))}
  %k1 = add i64 %k0, {s64_hex_or_dec(u64_rand(rng))}
  %k2 = xor i64 %k1, {s64_hex_or_dec(u64_rand(rng))}
  %k3 = add i64 %k2, {s64_hex_or_dec(u64_rand(rng))}
  %k4 = xor i64 %k3, %k0
  %k5 = add i64 %k4, %k1
  %k6 = xor i64 %k5, %k2
  %k7 = add i64 %k6, %k3
  %k8 = xor i64 %k7, %k4
  %k9 = add i64 %k8, %k5
  %k10 = xor i64 %k9, %k6
  %k11 = add i64 %k10, %k7
  %k12 = xor i64 %k11, %k8
  %k13 = add i64 %k12, %k9
  %k14 = xor i64 %k13, %k10
  %k15 = add i64 %k14, %k11
  %k16 = xor i64 %k15, %k12
  %k17 = add i64 %k16, %k13
  %k18 = xor i64 %k17, %k14
  %k19 = add i64 %k18, %k15
  %k20 = xor i64 %k19, %k16
  %k21 = add i64 %k20, %k17
  %k22 = xor i64 %k21, %k18
  %k23 = add i64 %k22, %k19
  %k24 = xor i64 %k23, %k20
  %k25 = add i64 %k24, %k21
  %k26 = xor i64 %k25, %k22
  %k27 = add i64 %k26, %k23
  %k28 = xor i64 %k27, %k24
  %k29 = add i64 %k28, %k25
  br label %outer_hdr

outer_hdr:
  %oi = phi i64 [ 0, %entry ], [ %oi_nxt, %outer_latch ]
  %oa = phi i64 [ %k0, %entry ], [ %ob, %outer_latch ]
  %ob = phi i64 [ %k1, %entry ], [ %oc, %outer_latch ]
  %oc = phi i64 [ %k2, %entry ], [ %oa_nxt, %outer_latch ]
  %oacc = phi i64 [ %seed, %entry ], [ %oacc_nxt, %outer_latch ]
  %odone = icmp sge i64 %oi, %n_outer
  br i1 %odone, label %exit_normal, label %inner_hdr

inner_hdr:
  %ii = phi i64 [ 0, %outer_hdr ], [ %ii_nxt, %inner_latch ]
  %ia = phi i64 [ %oa, %outer_hdr ], [ %ib, %inner_latch ]
  %ib = phi i64 [ %ob, %outer_hdr ], [ %ic, %inner_latch ]
  %ic = phi i64 [ %oc, %outer_hdr ], [ %id, %inner_latch ]
  %id = phi i64 [ %oacc, %outer_hdr ], [ %ia_nxt, %inner_latch ]
  %idone = icmp sge i64 %ii, %n_inner
  br i1 %idone, label %outer_latch, label %inner_body

inner_body:
  %gidx = and i64 %ia, 7
  %gp = getelementptr inbounds i64, ptr %gptr, i64 %gidx
  %gv = load i64, ptr %gp, align 8
  %mul_k = mul i64 %gv, -7046029254386353081
  %mix0 = xor i64 %mul_k, %ib
  %mix1 = add i64 %mix0, %ic
  %sw_raw = add i64 %ii, %oi
  %sw_tag = and i64 %sw_raw, 7
  switch i64 %sw_tag, label %sw_def [
    i64 0, label %sw0
    i64 1, label %sw1
    i64 2, label %sw2
    i64 3, label %sw3
    i64 4, label %sw4
    i64 5, label %sw5
    i64 6, label %sw6
  ]

sw0:
  %v0 = add i64 %mix1, %id
  br label %inner_latch
sw1:
  %v1 = xor i64 %mix1, %k0
  br label %inner_latch
sw2:
  %v2 = sub i64 %mix1, %k1
  br label %inner_latch
sw3:
  %v3 = add i64 %mix1, %k2
  br label %inner_latch
sw4:
  %v4 = xor i64 %mix1, %k3
  br label %inner_latch
sw5:
  %v5 = mul i64 %mix1, 3
  br label %inner_latch
sw6:
  %early_chk = and i64 %mix1, 31
  %go_early = icmp eq i64 %early_chk, {rng.randint(0, 31)}
  br i1 %go_early, label %exit_early, label %inner_latch
sw_def:
  %vd = xor i64 %mix1, %ia
  br label %inner_latch

inner_latch:
  %ia_nxt = phi i64 [ %v0, %sw0 ], [ %v1, %sw1 ], [ %v2, %sw2 ], [ %v3, %sw3 ], [ %v4, %sw4 ], [ %v5, %sw5 ], [ %mix1, %sw6 ], [ %vd, %sw_def ]
  %ii_nxt = add i64 %ii, 1
  br label %inner_hdr

outer_latch:
  %oa_nxt = xor i64 %ia, %ib
  %oacc_nxt = add i64 %ic, %id
  %oi_nxt = add i64 %oi, 1
  br label %outer_hdr

exit_early:
  %e0 = add i64 %mix1, %k10
  %e1 = xor i64 %e0, %k15
  %e2 = add i64 %e1, %k20
  %e3 = xor i64 %e2, %k25
  %e4 = add i64 %e3, %k29
  ret i64 %e4

exit_normal:
  %z0 = add i64 %oacc, %oa
  %z1 = xor i64 %z0, %ob
  %z2 = add i64 %z1, %oc
  %z3 = xor i64 %z2, %k0
  %z4 = add i64 %z3, %k1
  %z5 = xor i64 %z4, %k2
  %z6 = add i64 %z5, %k3
  %z7 = xor i64 %z6, %k4
  %z8 = add i64 %z7, %k5
  %z9 = xor i64 %z8, %k6
  %z10 = add i64 %z9, %k7
  %z11 = xor i64 %z10, %k8
  %z12 = add i64 %z11, %k9
  %z13 = xor i64 %z12, %k10
  %z14 = add i64 %z13, %k11
  %z15 = xor i64 %z14, %k12
  %z16 = add i64 %z15, %k13
  %z17 = xor i64 %z16, %k14
  %z18 = add i64 %z17, %k15
  %z19 = xor i64 %z18, %k16
  %z20 = add i64 %z19, %k17
  %z21 = xor i64 %z20, %k18
  %z22 = add i64 %z21, %k19
  %z23 = xor i64 %z22, %k20
  %z24 = add i64 %z23, %k21
  %z25 = xor i64 %z24, %k22
  %z26 = add i64 %z25, %k23
  %z27 = xor i64 %z26, %k24
  %z28 = add i64 %z27, %k25
  %z29 = xor i64 %z28, %k26
  %z30 = add i64 %z29, %k27
  %z31 = xor i64 %z30, %k28
  %z32 = add i64 %z31, %k29
  ret i64 %z32
}}

; ---------------------------------------------------------------------------
; 8. Wave J2 Opus Bug-Class Adversarial Fuzzers (C1, H1, H4, H2 — active every seed)
; ---------------------------------------------------------------------------

; C1: Spilled `noalias` pointer param stored to local slot, reloaded into %q,
; modified through %p, then loaded through %q (both straight-line and in loop)!
define internal i64 @j2_c1_spilled_noalias(ptr noalias %p, i64 %n, i64 %v0) noinline {{
entry:
  %slot = alloca ptr, align 8
  store ptr %p, ptr %slot, align 8
  %q = load ptr, ptr %slot, align 8
  store i64 %v0, ptr %p, align 8
  %s1 = load i64, ptr %q, align 8
  %v1 = add i64 %s1, {rng.randint(3, 97)}
  store i64 %v1, ptr %p, align 8
  %s2 = load i64, ptr %q, align 8
  br label %hdr
hdr:
  %i = phi i64 [ 0, %entry ], [ %inext, %body ]
  %acc = phi i64 [ %s2, %entry ], [ %acc2, %body ]
  %c = icmp ult i64 %i, %n
  br i1 %c, label %body, label %exit
body:
  %nv = xor i64 %acc, %i
  %nv2 = add i64 %nv, {rng.randint(1, 31)}
  store i64 %nv2, ptr %p, align 8
  %ldq = load i64, ptr %q, align 8
  %acc2 = add i64 %acc, %ldq
  %inext = add i64 %i, 1
  br label %hdr
exit:
  ret i64 %acc
}}

; H1: Fill loops (i8/i16/i64) containing stray unused Add(iv, k) and Shl(iv, 3) alongside PtrAdd(base, iv)!
define internal i64 @j2_h1_stray_fill_ops(i64 %seed, i64 %k) noinline {{
entry:
  %buf = alloca [96 x i8], align 8
  %b0 = trunc i64 %seed to i8
  ; Seed all 96 bytes deterministically (canaries included)
  br label %init_hdr
init_hdr:
  %ii = phi i64 [ 0, %entry ], [ %iin, %init_body ]
  %ic = icmp ult i64 %ii, 96
  br i1 %ic, label %init_body, label %l1_pre
init_body:
  %ip = getelementptr inbounds i8, ptr %buf, i64 %ii
  %it = trunc i64 %ii to i8
  %iv_b = xor i8 %it, %b0
  store i8 %iv_b, ptr %ip, align 1
  %iin = add i64 %ii, 1
  br label %init_hdr
l1_pre:
  br label %l1_hdr
l1_hdr:
  %i1 = phi i64 [ 0, %l1_pre ], [ %i1n, %l1_body ]
  %c1 = icmp ult i64 %i1, 16
  br i1 %c1, label %l1_body, label %l2_pre
l1_body:
  {"%stray_a = add i64 %i1, %k" if seed % 2 == 0 else ""}
  %p1 = getelementptr inbounds i8, ptr %buf, i64 %i1
  store i8 0, ptr %p1, align 1
  {"%stray_a = add i64 %i1, %k" if seed % 2 != 0 else ""}
  %i1n = add i64 %i1, 1
  br label %l1_hdr
l2_pre:
  %buf24 = getelementptr inbounds i8, ptr %buf, i64 24
  br label %l2_hdr
l2_hdr:
  %i2 = phi i64 [ 0, %l2_pre ], [ %i2n, %l2_body ]
  %c2 = icmp ult i64 %i2, 8
  br i1 %c2, label %l2_body, label %l3_pre
l2_body:
  %p2 = getelementptr inbounds i8, ptr %buf24, i64 %i2
  %stray_shl3 = shl i64 %i2, 3
  store i64 0, ptr %p2, align 1
  %i2n = add i64 %i2, 1
  br label %l2_hdr
l3_pre:
  %buf56 = getelementptr inbounds i8, ptr %buf, i64 56
  br label %l3_hdr
l3_hdr:
  %i3 = phi i64 [ 0, %l3_pre ], [ %i3n, %l3_body ]
  %c3 = icmp ult i64 %i3, 8
  br i1 %c3, label %l3_body, label %hash_pre
l3_body:
  %p3 = getelementptr inbounds i8, ptr %buf56, i64 %i3
  %stray_shl1 = shl i64 %i3, 1
  store i16 0, ptr %p3, align 1
  %i3n = add i64 %i3, 1
  br label %l3_hdr
hash_pre:
  br label %hash_hdr
hash_hdr:
  %hi = phi i64 [ 0, %hash_pre ], [ %hin, %hash_body ]
  %hacc = phi i64 [ %seed, %hash_pre ], [ %hacc2, %hash_body ]
  %hc = icmp ult i64 %hi, 96
  br i1 %hc, label %hash_body, label %done
hash_body:
  %hp = getelementptr inbounds i8, ptr %buf, i64 %hi
  %hb = load i8, ptr %hp, align 1
  %hb64 = zext i8 %hb to i64
  %hm = mul i64 %hacc, 131
  %hacc2 = xor i64 %hm, %hb64
  %hin = add i64 %hi, 1
  br label %hash_hdr
done:
  ret i64 %hacc
}}

; H4: Loop over `dereferenceable(16)` struct ptr where one branch has `!nonnull`/`!range` loads
; and the sibling branch checks null/bounds on the exact same fields!
define internal i64 @j2_h4_spec_load_facts(ptr noalias dereferenceable(16) %s, i64 %n, i64 %use_nn) noinline {{
entry:
  br label %hdr
hdr:
  %i = phi i64 [ 0, %entry ], [ %inext, %latch ]
  %acc = phi i64 [ 0, %entry ], [ %acc2, %latch ]
  %c = icmp ult i64 %i, %n
  br i1 %c, label %br_blk, label %exit
br_blk:
  %go_nn = icmp ne i64 %use_nn, 0
  br i1 %go_nn, label %arm_nn, label %arm_chk
arm_nn:
  %p1 = load ptr, ptr %s, align 8, !nonnull !0
  %p1_nz = icmp ne ptr %p1, null
  %p1_add = select i1 %p1_nz, i64 17, i64 3
  %f1p = getelementptr inbounds i8, ptr %s, i64 8
  %x1 = load i64, ptr %f1p, align 8, !range !1
  %v1 = add i64 %p1_add, %x1
  br label %latch
arm_chk:
  %p2 = load ptr, ptr %s, align 8
  %is_null = icmp eq ptr %p2, null
  %n_add = select i1 %is_null, i64 101, i64 7
  %f2p = getelementptr inbounds i8, ptr %s, i64 8
  %x2 = load i64, ptr %f2p, align 8
  %oob = icmp uge i64 %x2, 16
  %r_add = select i1 %oob, i64 1009, i64 13
  %v2 = add i64 %n_add, %r_add
  br label %latch
latch:
  %v = phi i64 [ %v1, %arm_nn ], [ %v2, %arm_chk ]
  %acc2 = add i64 %acc, %v
  %inext = add i64 %i, 1
  br label %hdr
exit:
  ret i64 %acc
}}

; H2: Fill loop whose in-loop constant / offset value is shared by an expression after loop exit!
define internal i64 @j2_h2_const_escape_fill(i64 %seed, i64 %k) noinline {{
entry:
  %buf = alloca [64 x i8], align 8
  br label %hdr
hdr:
  %i = phi i64 [ 0, %entry ], [ %inext, %body ]
  %c_shared = add i64 0, {rng.randint(7, 251)}
  %cond = icmp ult i64 %i, 32
  br i1 %cond, label %body, label %exit
body:
  %p = getelementptr inbounds i8, ptr %buf, i64 %i
  store i8 0, ptr %p, align 1
  %inext = add i64 %i, 1
  br label %hdr
exit:
  %w0 = load i64, ptr %buf, align 8
  %r0 = xor i64 %w0, %c_shared
  %r1 = add i64 %r0, %k
  %r2 = xor i64 %r1, %seed
  ret i64 %r2
}}

define internal i64 @test_wave_j2_adversarial(i64 %seed) noinline {{
entry:
  %cell = alloca i64, align 8
  store i64 %seed, ptr %cell, align 8
  %r_c1 = call i64 @j2_c1_spilled_noalias(ptr %cell, i64 {rng.randint(4, 12)}, i64 %seed)
  %r_h1 = call i64 @j2_h1_stray_fill_ops(i64 %seed, i64 {rng.randint(3, 19)})
  ; H4 case A: null ptr + out-of-range x (100 >= 16), use_nn = 0 (sibling branch only!)
  %st_a = alloca {{ ptr, i64 }}, align 8
  store ptr null, ptr %st_a, align 8
  %st_a1 = getelementptr inbounds i8, ptr %st_a, i64 8
  store i64 {rng.randint(20, 999)}, ptr %st_a1, align 8
  %r_h4a = call i64 @j2_h4_spec_load_facts(ptr %st_a, i64 {rng.randint(3, 9)}, i64 0)
  ; H4 case B: non-null ptr + in-range x (0..15), use_nn = 1
  %st_b = alloca {{ ptr, i64 }}, align 8
  store ptr %cell, ptr %st_b, align 8
  %st_b1 = getelementptr inbounds i8, ptr %st_b, i64 8
  store i64 {rng.randint(0, 15)}, ptr %st_b1, align 8
  %r_h4b = call i64 @j2_h4_spec_load_facts(ptr %st_b, i64 {rng.randint(3, 9)}, i64 1)
  %r_h2 = call i64 @j2_h2_const_escape_fill(i64 %seed, i64 {rng.randint(5, 73)})
  %t0 = xor i64 %r_c1, %r_h1
  %t1 = mul i64 %t0, 131
  %t2 = xor i64 %t1, %r_h4a
  %t3 = add i64 %t2, %r_h4b
  %t4 = xor i64 %t3, %r_h2
  ret i64 %t4
}}

; Wave J3-1: Randomized depth-2/3 nested loop with inner side exit straight to region 0,
; high live-value count (12 competing GPRs + live V128), outer<->inner register swap Phis,
; and Darwin TLS (`Op.GlobalAddr` + `Op.TlsAddr`) inside the loop!
define internal i64 @test_wave_j3_nested_region_tls(i64 %seed) noinline {{
entry:
  %arr = alloca [12 x i64], align 16
  %init_b = xor i64 %seed, {rng.randint(1000, 99999)}
  store i64 %seed, ptr @fuzz_tls_a, align 8
  store i64 %init_b, ptr @fuzz_tls_b, align 8
  %k0 = add i64 %seed, {rng.randint(1, 97)}
  %k1 = xor i64 %k0, {rng.randint(101, 997)}
  %k2 = add i64 %k1, {rng.randint(3, 89)}
  %k3 = xor i64 %k2, {rng.randint(103, 991)}
  %k4 = add i64 %k3, {rng.randint(5, 83)}
  %k5 = xor i64 %k4, {rng.randint(107, 983)}
  %k6 = add i64 %k5, {rng.randint(7, 79)}
  %k7 = xor i64 %k6, {rng.randint(109, 977)}
  %k8 = add i64 %k7, {rng.randint(11, 73)}
  %k9 = xor i64 %k8, {rng.randint(113, 971)}
  %k10 = add i64 %k9, {rng.randint(13, 71)}
  %k11 = xor i64 %k10, {rng.randint(127, 967)}
  %ap0 = getelementptr inbounds [12 x i64], ptr %arr, i64 0, i64 0
  store volatile i64 %k0, ptr %ap0, align 8
  %ap1 = getelementptr inbounds [12 x i64], ptr %arr, i64 0, i64 1
  store volatile i64 %k1, ptr %ap1, align 8
  %ap2 = getelementptr inbounds [12 x i64], ptr %arr, i64 0, i64 2
  store volatile i64 %k2, ptr %ap2, align 8
  %ap3 = getelementptr inbounds [12 x i64], ptr %arr, i64 0, i64 3
  store volatile i64 %k3, ptr %ap3, align 8
  %ap4 = getelementptr inbounds [12 x i64], ptr %arr, i64 0, i64 4
  store volatile i64 %k4, ptr %ap4, align 8
  %ap5 = getelementptr inbounds [12 x i64], ptr %arr, i64 0, i64 5
  store volatile i64 %k5, ptr %ap5, align 8
  %ap6 = getelementptr inbounds [12 x i64], ptr %arr, i64 0, i64 6
  store volatile i64 %k6, ptr %ap6, align 8
  %ap7 = getelementptr inbounds [12 x i64], ptr %arr, i64 0, i64 7
  store volatile i64 %k7, ptr %ap7, align 8
  %ap8 = getelementptr inbounds [12 x i64], ptr %arr, i64 0, i64 8
  store volatile i64 %k8, ptr %ap8, align 8
  %ap9 = getelementptr inbounds [12 x i64], ptr %arr, i64 0, i64 9
  store volatile i64 %k9, ptr %ap9, align 8
  %ap10 = getelementptr inbounds [12 x i64], ptr %arr, i64 0, i64 10
  store volatile i64 %k10, ptr %ap10, align 8
  %ap11 = getelementptr inbounds [12 x i64], ptr %arr, i64 0, i64 11
  store volatile i64 %k11, ptr %ap11, align 8
  %v0 = load volatile i64, ptr %ap0, align 8
  %v1 = load volatile i64, ptr %ap1, align 8
  %v2 = load volatile i64, ptr %ap2, align 8
  %v3 = load volatile i64, ptr %ap3, align 8
  %v4 = load volatile i64, ptr %ap4, align 8
  %v5 = load volatile i64, ptr %ap5, align 8
  %v6 = load volatile i64, ptr %ap6, align 8
  %v7 = load volatile i64, ptr %ap7, align 8
  %v8 = load volatile i64, ptr %ap8, align 8
  %v9 = load volatile i64, ptr %ap9, align 8
  %v10 = load volatile i64, ptr %ap10, align 8
  %v11 = load volatile i64, ptr %ap11, align 8
  %vq0 = insertelement <2 x i64> undef, i64 %v0, i32 0
  %vq = insertelement <2 x i64> %vq0, i64 %v1, i32 1
  br label %outer_hdr

outer_hdr:
  %oi = phi i64 [ 0, %entry ], [ %oi_next, %outer_latch ]
  %oacc = phi i64 [ %seed, %entry ], [ %oacc_next, %outer_latch ]
  %sw_a = phi i64 [ %v8, %entry ], [ %sw_b_next, %outer_latch ]
  %sw_b = phi i64 [ %v9, %entry ], [ %sw_a_next, %outer_latch ]
  %shell_v0 = add i64 %oi, %sw_a
  %shell_v = xor i64 %shell_v0, %v10
  %u0 = add i64 %oacc, %shell_v
  %u1 = xor i64 %u0, %sw_b
  %u2 = add i64 %u1, %v11
  %u3 = xor i64 %u2, %shell_v
  %u4 = add i64 %u3, %v8
  br label %mid_hdr

mid_hdr:
  %mi = phi i64 [ 0, %outer_hdr ], [ %mi_next, %mid_latch ]
  %macc = phi i64 [ %u4, %outer_hdr ], [ %macc_next, %mid_latch ]
  %ma = phi i64 [ %sw_b, %outer_hdr ], [ %mb_in, %mid_latch ]
  %mb = phi i64 [ %sw_a, %outer_hdr ], [ %ma_in, %mid_latch ]
  %m0 = add i64 %macc, %v4
  %m1 = xor i64 %m0, %v5
  %m2 = add i64 %m1, %v6
  %m3 = xor i64 %m2, %v7
  br label %inner_hdr

inner_hdr:
  %ii = phi i64 [ 0, %mid_hdr ], [ %ii_next, %inner_cont ]
  %iacc = phi i64 [ %m3, %mid_hdr ], [ %iacc2, %inner_cont ]
  %ia = phi i64 [ %ma, %mid_hdr ], [ %ib_s, %inner_cont ]
  %ib = phi i64 [ %mb, %mid_hdr ], [ %ia_s, %inner_cont ]
  %x0 = add i64 %iacc, %v0
  %x1 = xor i64 %x0, %v1
  %x2 = add i64 %x1, %v2
  %x3 = xor i64 %x2, %v3
  %x4 = add i64 %x3, %shell_v
  %x5 = xor i64 %x4, %ia
  %x6 = add i64 %x5, %ib
  ; Both Darwin TLS forms inside inner loop with high GPR + V128 liveness!
  %ta = load i64, ptr @fuzz_tls_a, align 8
  %ta2 = add i64 %ta, %x6
  store i64 %ta2, ptr @fuzz_tls_a, align 8
  %ptb = call ptr @llvm.threadlocal.address.p0(ptr @fuzz_tls_b)
  %tb = load i64, ptr %ptb, align 8
  %tb2 = xor i64 %tb, %shell_v
  store i64 %tb2, ptr %ptb, align 8
  %x7 = add i64 %x6, %ta2
  %x8 = xor i64 %x7, %tb2
  %ia_s = add i64 %ia, %v0
  %ib_s = xor i64 %ib, %v1
  ; Randomized inner side exit straight to region 0 (`%exit`)!
  %tag0 = add i64 %oi, %mi
  %tag1 = add i64 %tag0, %ii
  %do_side = icmp eq i64 %tag1, {rng.randint(3, 9)}
  br i1 %do_side, label %exit, label %inner_cont

inner_cont:
  %iacc2 = add i64 %x8, %ii
  %ii_next = add i64 %ii, 1
  %id = icmp eq i64 %ii_next, {rng.randint(3, 6)}
  br i1 %id, label %mid_latch, label %inner_hdr

mid_latch:
  %ma_in = add i64 %ia_s, %v6
  %mb_in = xor i64 %ib_s, %v7
  %macc_next = add i64 %iacc2, %v4
  %mi_next = add i64 %mi, 1
  %md = icmp eq i64 %mi_next, {rng.randint(2, 4) if (seed & 1) else 1}
  br i1 %md, label %outer_latch, label %mid_hdr

outer_latch:
  %sw_a_next = add i64 %ma_in, %shell_v
  %sw_b_next = xor i64 %mb_in, %v10
  %oacc_next = add i64 %macc_next, %v11
  %oi_next = add i64 %oi, 1
  %od = icmp eq i64 %oi_next, {rng.randint(3, 6)}
  br i1 %od, label %exit, label %outer_hdr

exit:
  %fin_acc = phi i64 [ %x8, %inner_hdr ], [ %oacc_next, %outer_latch ]
  %fin_sv = phi i64 [ %shell_v, %inner_hdr ], [ %shell_v, %outer_latch ]
  %fin_sw = phi i64 [ %ia_s, %inner_hdr ], [ %sw_a_next, %outer_latch ]
  %vlo = extractelement <2 x i64> %vq, i32 0
  %vhi = extractelement <2 x i64> %vq, i32 1
  %f0 = add i64 %fin_acc, %fin_sv
  %f1 = xor i64 %f0, %fin_sw
  %f2 = add i64 %f1, %vlo
  %f3 = xor i64 %f2, %vhi
  %f4 = add i64 %f3, %v11
  ret i64 %f4
}}

define i64 @j32_fuzz_callee(i64 %a, i64 %b, i32 %w0, i32 %w1) noinline {{
entry:
  %e0 = zext i32 %w0 to i64
  %e1 = sext i32 %w1 to i64
  %s0 = mul i64 %a, 13
  %s1 = xor i64 %s0, %b
  %s2 = add i64 %s1, %e0
  %s3 = xor i64 %s2, %e1
  ret i64 %s3
}}

define i64 @j32_fuzz_affine_sw(i8 %x) noinline {{
entry:
  switch i8 %x, label %def [
    i8 0, label %c0
    i8 1, label %c1
    i8 2, label %c2
    i8 3, label %c3
  ]
c0:
  ret i64 13
c1:
  ret i64 12
c2:
  ret i64 11
c3:
  ret i64 10
def:
  ret i64 -7
}}

define i64 @j32_fuzz_bitmask_sw(i64 %x) noinline {{
entry:
  switch i64 %x, label %def [
    i64 100, label %hot1
    i64 200, label %hot2
    i64 10, label %cluster
    i64 12, label %cluster
    i64 17, label %cluster
    i64 33, label %cluster
    i64 73, label %cluster
  ]
hot1:
  ret i64 101
hot2:
  ret i64 202
cluster:
  ret i64 55
def:
  ret i64 9
}}

; Wave J3-2 Adversarial (Opus C1/C2/H1/H2/M7 closure):
; 1) Cross-block 2-deep shift-count peeling (And + ZExt in block A, 12 live values, shifts in block B)
; 2) Bitmask + dominant-cluster + affine switches (negative, in-range, out-of-range, >63 inputs)
; 3) TBZ/TBNZ on bits 0, 31, 32, and 63
; 4) Adjacent scalar LDP/STP pairs (I64, I32, F64, F32) immediately followed by call checking reg_copy_of after LDP W!
define i64 @test_wave_j3_2_adversarial(i64 %seed) noinline {{
entry:
  %buf64 = alloca [2 x i64], align 8
  %buf32 = alloca [2 x i32], align 4
  %buff = alloca [2 x float], align 4
  %bufd = alloca [2 x double], align 8
  %n_raw = trunc i64 %seed to i8
  %n_mask = and i8 %n_raw, 63
  %n_ext = zext i8 %n_mask to i64
  %l0 = add i64 %seed, {rng.randint(1, 99)}
  %l1 = xor i64 %seed, {rng.randint(100, 999)}
  %l2 = mul i64 %l0, 3
  %l3 = add i64 %l1, %l2
  %l4 = xor i64 %l3, {rng.randint(1000, 9999)}
  %l5 = add i64 %l4, %l0
  %l6 = sub i64 %l5, %l1
  %l7 = xor i64 %l6, %l2
  %l8 = add i64 %l7, %l3
  %l9 = xor i64 %l8, %l4
  %l10 = add i64 %l9, %l5
  %l11 = xor i64 %l10, %l6
  ; Store adjacent I64, I32, F32, F64 pairs (STP X/W/S/D)
  store i64 %l0, ptr %buf64, align 8
  %p64_1 = getelementptr i8, ptr %buf64, i64 8
  store i64 %l1, ptr %p64_1, align 8
  %w0_in = trunc i64 %l2 to i32
  %w1_in = trunc i64 %l3 to i32
  store i32 %w0_in, ptr %buf32, align 4
  %p32_1 = getelementptr i8, ptr %buf32, i64 4
  store i32 %w1_in, ptr %p32_1, align 4
  %f0_in = sitofp i32 %w0_in to float
  %f1_in = sitofp i32 %w1_in to float
  store float %f0_in, ptr %buff, align 4
  %pf_1 = getelementptr i8, ptr %buff, i64 4
  store float %f1_in, ptr %pf_1, align 4
  %d0_in = sitofp i64 %l4 to double
  %d1_in = sitofp i64 %l5 to double
  store double %d0_in, ptr %bufd, align 8
  %pd_1 = getelementptr i8, ptr %bufd, i64 8
  store double %d1_in, ptr %pd_1, align 8
  ; TBZ/TBNZ bit 0
  %b0m = and i64 %seed, 1
  %b0z = icmp eq i64 %b0m, 0
  br i1 %b0z, label %tb31_a, label %tb31_b

tb31_a:
  %sh_a0 = shl i64 %l0, %n_ext
  %sh_a1 = lshr i64 %l11, %n_ext
  %sh_a2 = ashr i64 %l7, %n_ext
  %mix_a = xor i64 %sh_a0, %sh_a1
  %mix_a2 = add i64 %mix_a, %sh_a2
  %b31m = and i64 %l2, 2147483648
  %b31z = icmp eq i64 %b31m, 0
  br i1 %b31z, label %tb32, label %tb63

tb31_b:
  %sh_b0 = shl i64 %l1, %n_ext
  %sh_b1 = lshr i64 %l10, %n_ext
  %sh_b2 = ashr i64 %l8, %n_ext
  %mix_b = xor i64 %sh_b0, %sh_b1
  %mix_b2 = add i64 %mix_b, %sh_b2
  %b31mb = and i64 %l3, 2147483648
  %b31zb = icmp ne i64 %b31mb, 0
  br i1 %b31zb, label %tb32, label %tb63

tb32:
  %m32 = phi i64 [ %mix_a2, %tb31_a ], [ %mix_b2, %tb31_b ]
  %b32m = and i64 %l4, 4294967296
  %b32z = icmp eq i64 %b32m, 0
  br i1 %b32z, label %join_tb, label %tb63

tb63:
  %m63 = phi i64 [ %mix_a2, %tb31_a ], [ %mix_b2, %tb31_b ], [ %m32, %tb32 ]
  %b63m = and i64 %l5, -9223372036854775808
  %b63z = icmp eq i64 %b63m, 0
  br i1 %b63z, label %join_tb, label %tb63_alt

tb63_alt:
  %m63_alt = xor i64 %m63, 305419896
  br label %join_tb

join_tb:
  %tb_acc = phi i64 [ %m32, %tb32 ], [ %m63, %tb63 ], [ %m63_alt, %tb63_alt ]
  ; Reload adjacent pairs (LDP X/W/S/D) immediately before a call checking reg_copy_of after LDP W!
  %r64_0 = load i64, ptr %buf64, align 8
  %r64_1 = load i64, ptr %p64_1, align 8
  %r32_0 = load i32, ptr %buf32, align 4
  %r32_1 = load i32, ptr %p32_1, align 4
  %rf_0 = load float, ptr %buff, align 4
  %rf_1 = load float, ptr %pf_1, align 4
  %rd_0 = load double, ptr %bufd, align 8
  %rd_1 = load double, ptr %pd_1, align 8
  %c_res = call i64 @j32_fuzz_callee(i64 %seed, i64 %r64_0, i32 %r32_0, i32 %r32_1)
  %rf_sum = fadd float %rf_0, %rf_1
  %rf_i = bitcast float %rf_sum to i32
  %rf_e = zext i32 %rf_i to i64
  %rd_sum = fadd double %rd_0, %rd_1
  %rd_i = bitcast double %rd_sum to i64
  ; Affine + bitmask switches across negative, in-range, out-of-range, and >63 keys
  %sw_a0 = call i64 @j32_fuzz_affine_sw(i8 %n_raw)
  %sw_a1 = call i64 @j32_fuzz_affine_sw(i8 2)
  %sw_a2 = call i64 @j32_fuzz_affine_sw(i8 9)
  %sw_b0 = call i64 @j32_fuzz_bitmask_sw(i64 %seed)
  %sw_b1 = call i64 @j32_fuzz_bitmask_sw(i64 -5)
  %sw_b2 = call i64 @j32_fuzz_bitmask_sw(i64 33)
  %sw_b3 = call i64 @j32_fuzz_bitmask_sw(i64 74)
  %sw_b4 = call i64 @j32_fuzz_bitmask_sw(i64 100)
  %p0 = xor i64 %tb_acc, %c_res
  %p1 = add i64 %p0, %r64_1
  %p2 = xor i64 %p1, %rf_e
  %p3 = add i64 %p2, %rd_i
  %p4 = xor i64 %p3, %sw_a0
  %p5 = add i64 %p4, %sw_a1
  %p6 = xor i64 %p5, %sw_a2
  %p7 = add i64 %p6, %sw_b0
  %p8 = xor i64 %p7, %sw_b1
  %p9 = add i64 %p8, %sw_b2
  %p10 = xor i64 %p9, %sw_b3
  %p11 = add i64 %p10, %sw_b4
  %p12 = xor i64 %p11, %l9
  ret i64 %p12
}}

define i32 @main() {{
entry:
  %s0 = call i64 @id_i64(i64 {seed_init})
  ; Pass A: 0x55 stack poisoning before every test function
  call void @poison_stack(i8 85)
  %r1a = call i64 @test_overflow(i64 %s0)
  call void @poison_stack(i8 85)
  %r2a = call i64 @test_fastcc_multiret(i64 %r1a)
  call void @poison_stack(i8 85)
  %r3a = call i64 @test_neon_across_calls(i64 %r2a)
  call void @poison_stack(i8 85)
  %r4a = call i64 @test_mixed_width_sroa(i64 %r3a)
  call void @poison_stack(i8 85)
  %r5a_raw = call i64 @test_ooo_blocks(i64 %r4a)
  call void @poison_stack(i8 85)
  %r6a = call i64 @test_rel_bounds_and_desc(i64 %r5a_raw)
  call void @poison_stack(i8 85)
  %r7a = call i64 @test_high_pressure_regalloc_loops(i64 %r6a)
  call void @poison_stack(i8 85)
  %r8a = call i64 @test_wave_j2_adversarial(i64 %r7a)
  call void @poison_stack(i8 85)
  %r9a = call i64 @test_wave_j3_nested_region_tls(i64 %r8a)
  call void @poison_stack(i8 85)
  %r10a = call i64 @test_wave_j3_2_adversarial(i64 %r9a)
  %r5a_t = xor i64 %r5a_raw, %r6a
  %r5a_t2 = xor i64 %r5a_t, %r7a
  %r5a_t3 = xor i64 %r5a_t2, %r8a
  %r5a_t4 = xor i64 %r5a_t3, %r9a
  %r5a = xor i64 %r5a_t4, %r10a

  ; Pass B: 0xAA stack poisoning before every test function
  call void @poison_stack(i8 -86)
  %r1b = call i64 @test_overflow(i64 %s0)
  call void @poison_stack(i8 -86)
  %r2b = call i64 @test_fastcc_multiret(i64 %r1b)
  call void @poison_stack(i8 -86)
  %r3b = call i64 @test_neon_across_calls(i64 %r2b)
  call void @poison_stack(i8 -86)
  %r4b = call i64 @test_mixed_width_sroa(i64 %r3b)
  call void @poison_stack(i8 -86)
  %r5b_raw = call i64 @test_ooo_blocks(i64 %r4b)
  call void @poison_stack(i8 -86)
  %r6b = call i64 @test_rel_bounds_and_desc(i64 %r5b_raw)
  call void @poison_stack(i8 -86)
  %r7b = call i64 @test_high_pressure_regalloc_loops(i64 %r6b)
  call void @poison_stack(i8 -86)
  %r8b = call i64 @test_wave_j2_adversarial(i64 %r7b)
  call void @poison_stack(i8 -86)
  %r9b = call i64 @test_wave_j3_nested_region_tls(i64 %r8b)
  call void @poison_stack(i8 -86)
  %r10b = call i64 @test_wave_j3_2_adversarial(i64 %r9b)
  %r5b_t = xor i64 %r5b_raw, %r6b
  %r5b_t2 = xor i64 %r5b_t, %r7b
  %r5b_t3 = xor i64 %r5b_t2, %r8b
  %r5b_t4 = xor i64 %r5b_t3, %r9b
  %r5b = xor i64 %r5b_t4, %r10b

  %d1 = xor i64 %r1a, %r1b
  %d2 = xor i64 %r2a, %r2b
  %d3 = xor i64 %r3a, %r3b
  %d4 = xor i64 %r4a, %r4b
  %d5 = xor i64 %r5a, %r5b
  %do1 = or i64 %d1, %d2
  %do2 = or i64 %do1, %d3
  %do3 = or i64 %do2, %d4
  %diff = or i64 %do3, %d5

  %t0 = mul i64 %r1a, 3
  %t1 = xor i64 %t0, %r2a
  %t2 = mul i64 %t1, 5
  %t3 = xor i64 %t2, %r3a
  %t4 = mul i64 %t3, 7
  %t5 = xor i64 %t4, %r4a
  %t6 = mul i64 %t5, 11
  %tota = xor i64 %t6, %r5a

  %u0 = mul i64 %r1b, 3
  %u1 = xor i64 %u0, %r2b
  %u2 = mul i64 %u1, 5
  %u3 = xor i64 %u2, %r3b
  %u4 = mul i64 %u3, 7
  %u5 = xor i64 %u4, %r4b
  %u6 = mul i64 %u5, 11
  %totb = xor i64 %u6, %r5b

  %bad = icmp ne i64 %diff, 0
  br i1 %bad, label %poison_fail, label %ok

poison_fail:
  %pf = call i32 (ptr, ...) @printf(ptr @.pfmt, i64 %tota, i64 %totb)
  ret i32 99

ok:
  %p = call i32 (ptr, ...) @printf(ptr @.fmt, i64 %r1a, i64 %r2a, i64 %r3a, i64 %r4a, i64 %r5a, i64 %tota)
  %rc64 = and i64 %tota, 127
  %rc = trunc i64 %rc64 to i32
  ret i32 %rc
}}

!0 = !{{}}
!1 = !{{i64 0, i64 16}}
"""
    return ir


# ============================================================================
# Generator 3: Multi-Shard ThinLTO + Direct MH_EXECUTE Fuzzer (`--suite thinlto`)
# ============================================================================

def _make_chain_body(steps: int, rng: random.Random) -> str:
    """Emit a 100..250-inst straight-line computation body for MoveInline testing."""
    lines = ["entry:"]
    prev = "%x"
    for i in range(steps):
        cur = f"%t{i}"
        k = rng.randint(1, 31)
        op = rng.choice(["add", "xor", "sub"])
        lines.append(f"  {cur} = {op} i64 {prev}, {k}")
        prev = cur
    lines.append(f"  ret i64 {prev}")
    return "\n".join(lines)


def gen_thinlto_shards(seed: int) -> Dict[str, str]:
    rng = make_rng("thinlto", seed)

    # Distinct per-shard values for colliding `internal`/`private` globals
    priv_k = [rng.randint(10, 9999) for _ in range(4)]
    int_init = [rng.randint(100, 99999) for _ in range(4)]
    ctor_k = [rng.randint(1, 5000) for _ in range(4)]

    # ODR / weak_odr constants (MUST be identical across shards per ODR!)
    odr_mul = rng.randint(3, 97) | 1
    odr_add = rng.randint(1, 9999)
    weak_xor = rng.randint(1, 0xFFFFF)
    ae_k = rng.randint(1, 9999)

    # MoveInline chain lengths (100..250 insts)
    chain1_len = rng.randint(100, 220)
    chain2_len = rng.randint(100, 220)
    chain1_body = _make_chain_body(chain1_len, rng)
    chain2_body = _make_chain_body(chain2_len, rng)

    # TLS initial values
    tls_init_s1 = rng.randint(1000, 999999)
    tls_init_16_a = rng.randint(10000, 9999999)
    tls_init_16_b = rng.randint(10000, 9999999)
    tls_delta = rng.randint(17, 777)

    # Use pthread worker on half the seeds to stress multi-threaded TLS isolation
    use_pthread = (seed % 2 == 0)

    # SCC recursion depth (bounded 4..10)
    scc3_depth = rng.randint(4, 10)
    scc2_depth = rng.randint(4, 10)

    seed_val = rng.randint(1000, 9999999)

    # Seeded Wave I1 contract stress constants (8 x i64 for 4 x V128 + leaf/cold multipliers)
    i1_v = [rng.randint(-(1 << 60), (1 << 60)) for _ in range(8)]
    i1_k1 = rng.randint(3, 97) | 1
    i1_k2 = rng.randint(11, 999)

    # Wave J1-2 systematic adversarial patterns (C1, H2, M1, mixed ODR linkages):
    # C1: strictly distinct per-shard sentinels for colliding `internal @priv_g` & `internal @priv_helper`
    c1_priv_g = [rng.randint(1000, 99999) + i * 200000 for i in range(4)]
    c1_salt = [rng.randint(11, 999) + i * 1009 for i in range(4)]
    c1_p_bias = rng.randint(13, 997)
    c1_odr_k = rng.randint(17, 999)
    odr_link_pool = ["hidden", "weak_odr hidden"]
    c1_p_link = rng.choice(odr_link_pool)
    c1_r_link = rng.choice(odr_link_pool)
    c1_odr_link = rng.choice(["weak_odr hidden", "linkonce_odr hidden"])
    c1_r_attr = rng.choice(["alwaysinline", ""])
    m1_odr_link = rng.choice(["weak_odr hidden", "linkonce_odr hidden"])

    # H2: non-hint 2-constant-arg specialization template C calling single-use helper K (28..48 ops)
    h2_mode = rng.choice([0, 1])
    h2_bias_w = rng.randint(5, 500)
    h2_bias_d = rng.randint(5, 500)
    h2_k_steps = rng.randint(28, 48)
    h2_k_lines = ["entry:", "  %pg = load i64, ptr @priv_g, align 8", "  %init = xor i64 %x, %pg"]
    h2_prev = "%init"
    for hi in range(h2_k_steps):
        h2_cur = f"%hk{hi}"
        hk_c = rng.randint(1, 31)
        hk_op = rng.choice(["add", "xor", "sub"])
        h2_k_lines.append(f"  {h2_cur} = {hk_op} i64 {h2_prev}, {hk_c}")
        h2_prev = h2_cur
    h2_k_lines.append(f"  ret i64 {h2_prev}")
    h2_k_body = "\n".join(h2_k_lines)

    # M1: chained pass-through batch inline (same-block + non-RPO out-of-order blocks)
    m1_a_link = rng.choice(odr_link_pool)
    m1_b_link = rng.choice(odr_link_pool)
    m1_salt = rng.randint(7, 999)

    # Shared header for all shards
    hdr = f"""target datalayout = "{DATA_LAYOUT}"
target triple = "{TARGET_TRIPLE}"
"""

    pthread_decls = """declare i32 @pthread_create(ptr, ptr, ptr, ptr)
declare i32 @pthread_join(ptr, ptr)
""" if use_pthread else ""

    pthread_call_s0 = """
  ; Spawn a worker thread to verify fresh TlvInit & TlvZero on a new thread!
  %tid_slot = alloca ptr, align 8
  %cret = call i32 @pthread_create(ptr %tid_slot, ptr null, ptr @tls_worker_thread, ptr null)
  %tid = load ptr, ptr %tid_slot, align 8
  %tret_slot = alloca ptr, align 8
  %jret = call i32 @pthread_join(ptr %tid, ptr %tret_slot)
  %tret_p = load ptr, ptr %tret_slot, align 8
  %r_thr = ptrtoint ptr %tret_p to i64
""" if use_pthread else """
  %r_thr = add i64 0, 777
"""

    tlto_fmt_len, tlto_fmt_lit = llvm_cstr(
        f"thinlto seed={seed:04d} r0=%016llx r1=%016llx r2=%016llx r3=%016llx id=%lld tls=%016llx tot=%016llx\n"
    )

    # ---- SHARD 0: main + colliding locals + available_externally + dead fn + callers ----
    shard0 = f"""{hdr}
; Shard 0 (seed {seed})
declare i32 @printf(ptr, ...)
{pthread_decls}
declare hidden i64 @shard1_entry(i64)
declare hidden i64 @shard2_entry(i64)
declare hidden i64 @shard3_entry(i64)
declare hidden i64 @move_chain_2(i64)
declare hidden i64 @multi_site_helper(i64)
declare hidden i64 @tiny_clone_a(i64)
declare hidden i64 @tiny_clone_b(i64)
declare hidden i64 @scc3_a(i64, i64)
declare hidden i64 @scc2_p(i64, i64)
declare hidden ptr @get_ident_addr_direct()
declare hidden ptr @tiny_ident_mutator(i64)
declare hidden i64 @read_ident_val()
declare hidden i64 @check_tls_main(i64)
declare hidden ptr @tls_worker_thread(ptr)
declare hidden i64 @tiny_tls_bump(i64)
declare hidden i64 @read_int_tls()
declare hidden i64 @i1_narrow_leaf(i64, i64)
declare hidden i64 @i1_cold_slow(i64)
declare hidden i64 @i1_cold_site_only(i64)
declare hidden fastcc void @i2_make_row208(ptr sret([26 x i64]) align 8, ptr, i64, i64)
declare hidden fastcc i64 @i2_consume_row208(ptr, i64)
declare hidden fastcc void @i2_selfref_cap_prod(ptr sret([8 x i64]) align 8, i64)
declare hidden void @i2_mutate_cap_glob()
declare hidden fastcc void @i2_moved_callee_prod(ptr sret([8 x i64]) align 8, i64)
declare hidden i64 @i2_second_caller_s3(i64)
declare hidden i64 @c1_p_leaf(i64)
declare hidden i64 @c1_r_top(i64)
declare hidden i64 @h2_tmpl_c(i64, i64, i64)
declare hidden i64 @m1_id_a(i64)
declare hidden i64 @m1_id_b(i64)
declare void @llvm.memset.p0.i64(ptr nocapture writeonly, i8, i64, i1 immarg)
declare void @llvm.memcpy.p0.p0.i64(ptr noalias nocapture writeonly, ptr noalias nocapture readonly, i64, i1 immarg)
declare void @llvm.lifetime.start.p0(i64 immarg, ptr nocapture)
declare void @llvm.lifetime.end.p0(i64 immarg, ptr nocapture)

@i2_row_buf = hidden constant [16 x i8] [
  i8 11, i8 23, i8 37, i8 53, i8 71, i8 89, i8 101, i8 113,
  i8 127, i8 139, i8 149, i8 163, i8 179, i8 191, i8 199, i8 211
], align 8

; Wave I2 caller exercising sret -> memcpy -> partial-read consumer & direct-load projection!
define hidden i64 @i2_rowview_caller(i64 %idx, i64 %scale) noinline {{
entry:
  %tmp = alloca [26 x i64], align 8
  %dst = alloca [26 x i64], align 8
  %idx_m = and i64 %idx, 15
  call void @llvm.lifetime.start.p0(i64 208, ptr %tmp)
  call fastcc void @i2_make_row208(ptr sret([26 x i64]) align 8 %tmp, ptr @i2_row_buf, i64 16, i64 %idx_m)
  call void @llvm.memcpy.p0.p0.i64(ptr nonnull align 8 %dst, ptr nonnull align 8 %tmp, i64 208, i1 false)
  call void @llvm.lifetime.end.p0(i64 208, ptr %tmp)
  %r0 = call fastcc i64 @i2_consume_row208(ptr %dst, i64 %scale)
  %tmp2 = alloca [26 x i64], align 8
  %dst2 = alloca [26 x i64], align 8
  call void @llvm.lifetime.start.p0(i64 208, ptr %tmp2)
  call fastcc void @i2_make_row208(ptr sret([26 x i64]) align 8 %tmp2, ptr @i2_row_buf, i64 16, i64 %idx_m)
  call void @llvm.memcpy.p0.p0.i64(ptr nonnull align 8 %dst2, ptr nonnull align 8 %tmp2, i64 208, i1 false)
  call void @llvm.lifetime.end.p0(i64 208, ptr %tmp2)
  %p16 = getelementptr inbounds i8, ptr %dst2, i64 16
  %v16 = load i64, ptr %p16, align 8
  %p168 = getelementptr inbounds i8, ptr %dst2, i64 168
  %v168 = load i64, ptr %p168, align 8
  %sum = add i64 %r0, %v16
  %out = xor i64 %sum, %v168
  ; Bug #1/#2 fuzzer closure: self-referential + global-capturing sret producer WITHOUT lifetime.end!
  %cap_tmp = alloca [8 x i64], align 8
  %cap_dst = alloca [8 x i64], align 8
  call fastcc void @i2_selfref_cap_prod(ptr sret([8 x i64]) align 8 %cap_tmp, i64 %idx)
  call void @llvm.memcpy.p0.p0.i64(ptr nonnull align 8 %cap_dst, ptr nonnull align 8 %cap_tmp, i64 64, i1 false)
  call void @i2_mutate_cap_glob()
  %cap_ip = load ptr, ptr %cap_dst, align 8
  %cap_v16 = load i64, ptr %cap_ip, align 8
  %cap_p8 = getelementptr inbounds i8, ptr %cap_dst, i64 8
  %cap_v8 = load i64, ptr %cap_p8, align 8
  %cap_mix = xor i64 %cap_v16, %cap_v8
  ; Bug #3 fuzzer closure: 3-shard F(s0) -> P(s1, also called from s3) -> H(s2, 1-callsite move-eligible)!
  %mv_s = alloca [8 x i64], align 8
  call fastcc void @i2_moved_callee_prod(ptr sret([8 x i64]) align 8 %mv_s, i64 %scale)
  %mv_v0 = load i64, ptr %mv_s, align 8
  %mv_s3 = call i64 @i2_second_caller_s3(i64 %scale)
  %out1 = xor i64 %out, %cap_mix
  %out2 = add i64 %out1, %mv_v0
  %out3 = xor i64 %out2, %mv_s3
  ret i64 %out3
}}

@i1_vec_seed = hidden constant [8 x i64] [
  i64 {i1_v[0]}, i64 {i1_v[1]}, i64 {i1_v[2]}, i64 {i1_v[3]},
  i64 {i1_v[4]}, i64 {i1_v[5]}, i64 {i1_v[6]}, i64 {i1_v[7]}
], align 16

; Stack poison helper (0x55 / 0xAA) to catch any uninitialized spill/save slot under Wave I1!
define internal i64 @i1_poison_stack(i8 %pat) noinline {{
entry:
  %buf = alloca [512 x i8], align 16
  call void @llvm.memset.p0.i64(ptr align 16 %buf, i8 %pat, i64 512, i1 false)
  %b0 = load volatile i8, ptr %buf, align 1
  %r = zext i8 %b0 to i64
  ret i64 %r
}}

; High-pressure caller holding 6+ live GPRs (X9..X15) + 4 live V128 vectors (Q16..Q27)
; across cross-shard CC_LEAF_NARROW and CC_PRESERVE_MOST calls!
define hidden i64 @i1_contract_caller(i64 %trig, i64 %a, i64 %b, i64 %c, i64 %d, i64 %e) noinline {{
entry:
  %p0 = getelementptr inbounds <2 x i64>, ptr @i1_vec_seed, i64 0
  %p1 = getelementptr inbounds <2 x i64>, ptr @i1_vec_seed, i64 1
  %p2 = getelementptr inbounds <2 x i64>, ptr @i1_vec_seed, i64 2
  %p3 = getelementptr inbounds <2 x i64>, ptr @i1_vec_seed, i64 3
  %v0 = load <2 x i64>, ptr %p0, align 16
  %v1 = load <2 x i64>, ptr %p1, align 16
  %v2 = load <2 x i64>, ptr %p2, align 16
  %v3 = load <2 x i64>, ptr %p3, align 16
  %g0 = add i64 %a, 13
  %g1 = add i64 %b, 29
  %g2 = add i64 %c, 47
  %g3 = add i64 %d, 61
  %g4 = add i64 %e, 79
  %g5 = xor i64 %a, %e
  %rl = call i64 @i1_narrow_leaf(i64 %a, i64 %b)
  %cond = icmp ne i64 %trig, 0
  br i1 %cond, label %cold_b, label %join
cold_b:
  %rc0 = call i64 @i1_cold_slow(i64 %rl)
  %rc1 = call i64 @i1_cold_site_only(i64 %rc0)
  br label %join
join:
  %acc = phi i64 [ %rl, %entry ], [ %rc1, %cold_b ]
  %w0 = add <2 x i64> %v0, %v1
  %w1 = xor <2 x i64> %v2, %v3
  %w2 = add <2 x i64> %w0, %w1
  %l0 = extractelement <2 x i64> %w2, i32 0
  %l1 = extractelement <2 x i64> %w2, i32 1
  %s0 = add i64 %g0, %g1
  %s1 = add i64 %g2, %g3
  %s2 = add i64 %g4, %g5
  %t0 = add i64 %s0, %s1
  %t1 = add i64 %t0, %s2
  %t2 = xor i64 %t1, %acc
  %t3 = add i64 %t2, %l0
  %out = xor i64 %t3, %l1
  ret i64 %out
}}

@g_ctor_acc = hidden global i64 0, align 8
@g_arr_s0 = hidden constant [4 x i64] [i64 101, i64 202, i64 303, i64 404], align 8
@g_ptr_off = internal constant ptr getelementptr inbounds ([4 x i64], ptr @g_arr_s0, i64 0, i64 2), align 8
@.priv_k = private unnamed_addr constant i64 {priv_k[0]}, align 8
@priv_g = internal constant i64 {c1_priv_g[0]}, align 8
@int_var = internal global i64 {int_init[0]}, align 8
@fn_table = internal constant [3 x ptr] [ptr @shard1_entry, ptr @shard2_entry, ptr @shard3_entry], align 8
@.fmt = private unnamed_addr constant [{tlto_fmt_len} x i8] {tlto_fmt_lit}, align 1

; Wave J1-2 Class C1: shard 0's own colliding internal @priv_helper + ODR leaf calling @c1_p_leaf
define internal i64 @priv_helper(i64 %x) {{
entry:
  %g = load i64, ptr @priv_g, align 8
  %a = add i64 %x, %g
  %b = xor i64 %a, {c1_salt[0]}
  ret i64 %b
}}

define {c1_odr_link} i64 @c1_odr_leaf(i64 %x) alwaysinline {{
entry:
  %p = call i64 @c1_p_leaf(i64 %x)
  %r = xor i64 %p, {c1_odr_k}
  ret i64 %r
}}

; Wave J1-2 Class H2: tiny specialization wrapper calling non-hint 2-const-arg template @h2_tmpl_c
define hidden i64 @h2_wrap_w(i64 %x) noinline {{
entry:
  %r = call i64 @h2_tmpl_c(i64 %x, i64 {h2_mode}, i64 {h2_bias_w})
  ret i64 %r
}}

; Wave J1-2 Class M1: same-shard pass-through + ODR pass-through + same-block & non-RPO out-of-order chained batch inline!
define internal i64 @m1_id_local(i64 %x) alwaysinline {{
entry:
  ret i64 %x
}}

define {m1_odr_link} i64 @m1_id_odr(i64 %x) alwaysinline {{
entry:
  ret i64 %x
}}

define hidden i64 @m1_chained_caller(i64 %x, i64 %y) noinline {{
entry:
  ; Same-block 4-hop pass-through chain (cross-shard + ODR + local)
  %s0 = call i64 @m1_id_a(i64 %x)
  %s1 = call i64 @m1_id_b(i64 %s0)
  %s2 = call i64 @m1_id_odr(i64 %s1)
  %s3 = call i64 @m1_id_local(i64 %s2)
  br label %late_def
early_use:
  ; Non-RPO out-of-order: %c1/%d1 have LOWER InstIds than %c2/%d2 yet consume them!
  %c1 = call i64 @m1_id_a(i64 %c2)
  %c0 = call i64 @m1_id_local(i64 %c1)
  %d1 = call i64 @m1_id_b(i64 %d2)
  %m0 = xor i64 %c0, %s3
  %m1 = add i64 %m0, %d1
  %out = xor i64 %m1, {m1_salt}
  ret i64 %out
late_def:
  %c2 = call i64 @m1_id_b(i64 %y)
  %d2 = call i64 @m1_id_a(i64 %x)
  br label %early_use
}}

; Colliding internal helper (same name in all 4 shards!)
define internal i64 @colliding_helper(i64 %x) noinline {{
entry:
  %pk = load i64, ptr @.priv_k, align 8
  %iv = load i64, ptr @int_var, align 8
  %n = add i64 %iv, 1
  store i64 %n, ptr @int_var, align 8
  %t0 = add i64 %x, %pk
  %t1 = xor i64 %t0, %n
  ret i64 %t1
}}

; ODR & weak_odr duplicates (identical across shards)
define linkonce_odr hidden i64 @odr_calc(i64 %x) noinline {{
entry:
  %m = mul i64 %x, {odr_mul}
  %r = add i64 %m, {odr_add}
  ret i64 %r
}}

define weak_odr hidden i64 @weak_calc(i64 %x) noinline {{
entry:
  %r = xor i64 %x, {weak_xor}
  ret i64 %r
}}

; Canonical definition lives in shard 3; shard 0 has available_externally copy
define available_externally i64 @ae_canonical(i64 %x) {{
entry:
  %t = add i64 %x, {ae_k}
  %r = xor i64 %t, 37
  ret i64 %r
}}

; Unreferenced available_externally calling a dead internal function!
define internal i64 @dead_only_via_ae(i64 %x) {{
entry:
  %r = add i64 %x, 999
  ret i64 %r
}}

define available_externally i64 @unreferenced_ae_wrapper(i64 %x) {{
entry:
  %r = call i64 @dead_only_via_ae(i64 %x)
  ret i64 %r
}}

; Dead unreachable functions in shard 0
define internal i64 @dead_s0_a(i64 %x) {{
entry:
  %r = call i64 @dead_s0_b(i64 %x)
  ret i64 %r
}}

define internal i64 @dead_s0_b(i64 %x) {{
entry:
  %r = mul i64 %x, 12345
  ret i64 %r
}}

define i32 @main() {{
entry:
  %s = add i64 {seed_val}, 0
  %c0 = call i64 @colliding_helper(i64 %s)
  %s1 = call i64 @shard1_entry(i64 %c0)
  %s2 = call i64 @shard2_entry(i64 %s1)
  %s3 = call i64 @shard3_entry(i64 %s2)

  ; Single-use MoveInline chain (shard 0 -> shard 2 -> shard 1)
  %mc = call i64 @move_chain_2(i64 %s3)

  ; 1-caller / multi-site helper (3 call sites in main -> shard 2)
  %ms1 = call i64 @multi_site_helper(i64 %mc)
  %ms2 = call i64 @multi_site_helper(i64 %ms1)
  %ms3 = call i64 @multi_site_helper(i64 %ms2)

  ; Tiny CloneInline helpers (shard 3)
  %tc1 = call i64 @tiny_clone_a(i64 %ms3)
  %tc2 = call i64 @tiny_clone_b(i64 %tc1)

  ; 3-shard & 2-shard recursive SCC cycles
  %r_scc3 = call i64 @scc3_a(i64 %tc2, i64 {scc3_depth})
  %r_scc2 = call i64 @scc2_p(i64 %r_scc3, i64 {scc2_depth})

  ; ODR + weak_odr + available_externally
  %r_odr = call i64 @odr_calc(i64 %r_scc2)
  %r_wk = call i64 @weak_calc(i64 %r_odr)
  %r_ae = call i64 @ae_canonical(i64 %r_wk)

  ; Single pointer identity test for promoted internal global across shards!
  %p_direct = call ptr @get_ident_addr_direct()
  %p_inlined = call ptr @tiny_ident_mutator(i64 %r_ae)
  %same_ptr = icmp eq ptr %p_direct, %p_inlined
  %same_i64 = zext i1 %same_ptr to i64
  %ident_val = call i64 @read_ident_val()

  ; Cross-shard RoPtrs function pointer table indirect call + RoPtrs non-zero addend rebase check
  %fp_slot = getelementptr inbounds [3 x ptr], ptr @fn_table, i64 0, i64 {seed % 3}
  %fp_fn = load ptr, ptr %fp_slot, align 8
  %r_ftab0 = call i64 %fp_fn(i64 %r_ae)
  %poff_p = load ptr, ptr @g_ptr_off, align 8
  %poff_v = load i64, ptr %poff_p, align 8
  %r_ftab = xor i64 %r_ftab0, %poff_v

  ; Cross-shard inlineable helper mutating an internal thread_local global in shard 1!
  %r_itls_1 = call i64 @tiny_tls_bump(i64 13)
  %r_itls_2 = call i64 @read_int_tls()
  %r_itls = xor i64 %r_itls_1, %r_itls_2

  ; TLS check on main thread + optional worker thread
  %r_tls_main = call i64 @check_tls_main(i64 %ident_val)
{pthread_call_s0}
  %r_tls0 = xor i64 %r_tls_main, %r_thr
  %r_tls = xor i64 %r_tls0, %r_itls

  ; Wave I1 + I2 dual-poisoned (0x55 / 0xAA) cross-shard contract & agg-proj stress check!
  %pz55 = call i64 @i1_poison_stack(i8 85)
  %i1_fast = call i64 @i1_contract_caller(i64 0, i64 %s1, i64 %s2, i64 %s3, i64 %r_ae, i64 %pz55)
  %i2_r55 = call i64 @i2_rowview_caller(i64 %s1, i64 {i1_k1})
  %pzAA = call i64 @i1_poison_stack(i8 -86)
  %i1_slow = call i64 @i1_contract_caller(i64 1, i64 %s1, i64 %s2, i64 %s3, i64 %r_ae, i64 %pzAA)
  %i2_rAA = call i64 @i2_rowview_caller(i64 %s2, i64 {i1_k2})
  %i1_m0 = xor i64 %i1_fast, %i1_slow
  %i1_m1 = xor i64 %i2_r55, %i2_rAA
  %i1_mix = xor i64 %i1_m0, %i1_m1

  ; Wave J1-2 systematic checks: C1 (3-hop colliding private chain + ODR), H2 (spec template + single-use K), M1 (chained pass-through)
  %c1_top = call i64 @c1_r_top(i64 %s)
  %c1_odr = call i64 @c1_odr_leaf(i64 %s)
  %c1_loc = call i64 @priv_helper(i64 %s)
  %c1_g0 = load i64, ptr @priv_g, align 8
  %c1_t0 = xor i64 %c1_top, %c1_odr
  %c1_t1 = add i64 %c1_t0, %c1_loc
  %r_c1 = xor i64 %c1_t1, %c1_g0

  %h2_w = call i64 @h2_wrap_w(i64 %s)
  %h2_d = call i64 @h2_tmpl_c(i64 %s, i64 {1 - h2_mode}, i64 {h2_bias_d})
  %r_h2 = xor i64 %h2_w, %h2_d

  %r_m1 = call i64 @m1_chained_caller(i64 %s, i64 %r_c1)
  %j12_t0 = xor i64 %r_c1, %r_h2
  %j12_mix = add i64 %j12_t0, %r_m1

  ; Global ctors accumulator
  %ctors = load i64, ptr @g_ctor_acc, align 8

  %r0 = xor i64 %c0, %ctors
  %a0 = xor i64 %r0, %s1
  %a1 = mul i64 %a0, 31
  %a2 = xor i64 %a1, %s2
  %a3 = mul i64 %a2, 37
  %a4 = xor i64 %a3, %s3
  %a5 = xor i64 %a4, %r_ftab
  %a6 = xor i64 %a5, %ident_val
  %a7 = xor i64 %a6, %r_tls
  %a8 = xor i64 %a7, %i1_mix
  %a9 = xor i64 %a8, %j12_mix
  %tot = add i64 %a9, %same_i64

  %pr = call i32 (ptr, ...) @printf(ptr @.fmt, i64 %r0, i64 %s1, i64 %s2, i64 %s3, i64 %same_i64, i64 %r_tls, i64 %tot)
  %rc64 = and i64 %tot, 127
  %rc = trunc i64 %rc64 to i32
  ret i32 %rc
}}
"""

    # ---- SHARD 1: colliding locals + ident_cell (single ptr identity!) + MoveInline leaf + SCC + TlvInit + ctor ----
    shard1 = f"""{hdr}
; Shard 1 (seed {seed})
@g_ctor_acc = external hidden global i64, align 8
@.priv_k = private unnamed_addr constant i64 {priv_k[1]}, align 8
@priv_g = internal constant i64 {c1_priv_g[1]}, align 8
@int_var = internal global i64 {int_init[1]}, align 8
@ident_cell = internal global i64 42, align 8

; Initialized TLS globals (align 1 interleaved with align 8 & align 16 + internal thread_local!)
@tls_byte_pad1 = hidden thread_local global i8 77, align 1
@tls_init_s1 = hidden thread_local global i64 {tls_init_s1}, align 8
@tls_byte_pad2 = hidden thread_local global i8 33, align 1
@tls_init_16 = hidden thread_local global [2 x i64] [i64 {tls_init_16_a}, i64 {tls_init_16_b}], align 16
@int_tls_s1 = internal thread_local global i64 {tls_init_s1 + 7}, align 8

@llvm.global_ctors = appending global [1 x {{ i32, ptr, ptr }}] [{{ i32, ptr, ptr }} {{ i32 65535, ptr @ctor_s1, ptr null }}]

declare hidden i64 @scc3_b(i64, i64)
declare hidden i64 @scc2_q(i64, i64)
declare hidden i64 @tiny_clone_a(i64)
declare hidden i64 @i1_std_clobber(i64)
declare hidden i64 @i2_sole_move_helper(i64)
declare hidden i64 @c1_q_mid(i64)
declare hidden i64 @h2_helper_k(i64)
@i2_cap_glob = internal global ptr null, align 8

; Wave J1-2 Class C1 (hop 3 in shard 1): colliding internal @priv_helper + @c1_r_top calling @c1_q_mid
define internal i64 @priv_helper(i64 %x) {{
entry:
  %g = load i64, ptr @priv_g, align 8
  %a = add i64 %x, %g
  %b = xor i64 %a, {c1_salt[1]}
  ret i64 %b
}}

define {c1_r_link} i64 @c1_r_top(i64 %x) {c1_r_attr} {{
entry:
  %q = call i64 @c1_q_mid(i64 %x)
  %h = call i64 @priv_helper(i64 %x)
  %g = load i64, ptr @priv_g, align 8
  %t = add i64 %q, %h
  %r = xor i64 %t, %g
  ret i64 %r
}}

; Wave J1-2 Class H2: non-hint 2-const-arg specialization template calling single-use @h2_helper_k
define hidden i64 @h2_tmpl_c(i64 %x, i64 %mode, i64 %bias) {{
entry:
  %k = call i64 @h2_helper_k(i64 %x)
  %is1 = icmp eq i64 %mode, 1
  br i1 %is1, label %t_arm, label %f_arm
t_arm:
  %r1 = add i64 %k, %bias
  %o1 = xor i64 %r1, {c1_salt[1]}
  ret i64 %o1
f_arm:
  %r2 = sub i64 %k, %bias
  %o2 = add i64 %r2, {c1_salt[1]}
  ret i64 %o2
}}

; Bug #1/#2 fuzzer closure: stores interior pointer into aggregate AND captures sret to global!
define hidden fastcc void @i2_selfref_cap_prod(ptr sret([8 x i64]) align 8 %out, i64 %x) noinline {{
entry:
  %p16 = getelementptr inbounds i8, ptr %out, i64 16
  %v16 = add i64 %x, {i1_k2}
  store i64 %v16, ptr %p16, align 8
  %p8 = getelementptr inbounds i8, ptr %out, i64 8
  %v8 = xor i64 %x, {i1_k1}
  store i64 %v8, ptr %p8, align 8
  store ptr %p16, ptr %out, align 8
  store ptr %out, ptr @i2_cap_glob, align 8
  ret void
}}

define hidden void @i2_mutate_cap_glob() noinline {{
entry:
  %p = load ptr, ptr @i2_cap_glob, align 8
  %p8 = getelementptr inbounds i8, ptr %p, i64 8
  store i64 31337, ptr %p8, align 8
  ret void
}}

; Bug #3 fuzzer closure: 64B sret producer calling 1-callsite move-eligible helper @i2_sole_move_helper!
define hidden fastcc void @i2_moved_callee_prod(ptr noalias nonnull sret([8 x i64]) align 8 %out, i64 %x) noinline {{
entry:
  %h = call i64 @i2_sole_move_helper(i64 %x)
  store i64 %h, ptr %out, align 8
  %p56 = getelementptr inbounds i8, ptr %out, i64 56
  store i64 77, ptr %p56, align 8
  ret void
}}

; Wave I1 CC_LEAF_NARROW candidate (small noinline leaf across shards!)
define hidden i64 @i1_narrow_leaf(i64 %a, i64 %b) noinline {{
entry:
  %t0 = add i64 %a, %b
  %t1 = mul i64 %t0, {i1_k1}
  %t2 = xor i64 %t1, {i1_k2}
  %t3 = lshr i64 %t2, 3
  %r = add i64 %t2, %t3
  ret i64 %r
}}

; Wave I1 CC_PRESERVE_MOST candidate (cold helper tail-calling CC_STANDARD callee!)
define hidden i64 @i1_cold_slow(i64 %x) cold noinline {{
entry:
  %y = add i64 %x, {i1_k2}
  %r = tail call i64 @i1_std_clobber(i64 %y)
  ret i64 %r
}}

; Wave I2 208B sret producer across shards (noinline)
define hidden fastcc void @i2_make_row208(ptr noalias nonnull sret([26 x i64]) align 8 %out, ptr noalias nonnull readonly %buf, i64 %len, i64 %idx) noinline {{
entry:
  %p0 = getelementptr inbounds i8, ptr %out, i64 0
  store i64 %idx, ptr %p0, align 8
  %p16 = getelementptr inbounds i8, ptr %out, i64 16
  %v16 = mul i64 %idx, {i1_k1}
  store i64 %v16, ptr %p16, align 8
  %p96 = getelementptr inbounds i8, ptr %out, i64 96
  %ep = getelementptr inbounds i8, ptr %buf, i64 %idx
  store ptr %ep, ptr %p96, align 8
  %p104 = getelementptr inbounds i8, ptr %out, i64 104
  %rem = sub i64 %len, %idx
  store i64 %rem, ptr %p104, align 8
  %p168 = getelementptr inbounds i8, ptr %out, i64 168
  %v168 = add i64 %rem, {i1_k2}
  store i64 %v168, ptr %p168, align 8
  %p200 = getelementptr inbounds i8, ptr %out, i64 200
  store i64 98765, ptr %p200, align 8
  ret void
}}

define internal void @ctor_s1() {{
entry:
  %cur = load i64, ptr @g_ctor_acc, align 8
  %nxt = add i64 %cur, {ctor_k[1]}
  store i64 %nxt, ptr @g_ctor_acc, align 8
  ret void
}}

define internal i64 @colliding_helper(i64 %x) noinline {{
entry:
  %pk = load i64, ptr @.priv_k, align 8
  %iv = load i64, ptr @int_var, align 8
  %n = add i64 %iv, 3
  store i64 %n, ptr @int_var, align 8
  %t0 = mul i64 %x, 3
  %t1 = add i64 %t0, %pk
  %t2 = xor i64 %t1, %n
  ret i64 %t2
}}

define linkonce_odr hidden i64 @odr_calc(i64 %x) noinline {{
entry:
  %m = mul i64 %x, {odr_mul}
  %r = add i64 %m, {odr_add}
  ret i64 %r
}}

define weak_odr hidden i64 @weak_calc(i64 %x) noinline {{
entry:
  %r = xor i64 %x, {weak_xor}
  ret i64 %r
}}

; Single pointer identity test: noinline reader vs tiny inlineable mutator!
define hidden ptr @get_ident_addr_direct() noinline {{
entry:
  ret ptr @ident_cell
}}

define hidden ptr @tiny_ident_mutator(i64 %v) {{
entry:
  store i64 %v, ptr @ident_cell, align 8
  ret ptr @ident_cell
}}

define hidden i64 @read_ident_val() noinline {{
entry:
  %v = load i64, ptr @ident_cell, align 8
  ret i64 %v
}}

; MoveInline chain leaf (100..220 insts, single caller in shard 2!)
define hidden i64 @move_chain_1(i64 %x) {{
{chain1_body}
}}

; 3-shard recursive SCC: scc3_a (s1) -> scc3_b (s2) -> scc3_c (s3) -> scc3_a (s1)
define hidden i64 @scc3_a(i64 %x, i64 %d) {{
entry:
  %done = icmp eq i64 %d, 0
  br i1 %done, label %base, label %rec
base:
  %b = add i64 %x, 11
  ret i64 %b
rec:
  %d1 = sub i64 %d, 1
  %x1 = xor i64 %x, %d
  %r = call i64 @scc3_b(i64 %x1, i64 %d1)
  %out = add i64 %r, 3
  ret i64 %out
}}

; 2-shard recursive SCC: scc2_p (s1) <-> scc2_q (s2)
define hidden i64 @scc2_p(i64 %x, i64 %d) {{
entry:
  %done = icmp eq i64 %d, 0
  br i1 %done, label %base, label %rec
base:
  ret i64 %x
rec:
  %d1 = sub i64 %d, 1
  %x1 = add i64 %x, 5
  %r = call i64 @scc2_q(i64 %x1, i64 %d1)
  ret i64 %r
}}

define hidden i64 @shard1_entry(i64 %x) {{
entry:
  %a = call i64 @colliding_helper(i64 %x)
  %b = call i64 @tiny_clone_a(i64 %a)
  %c = call i64 @odr_calc(i64 %b)
  ret i64 %c
}}

define hidden i64 @tiny_tls_bump(i64 %d) {{
entry:
  %v = load i64, ptr @int_tls_s1, align 8
  %n = add i64 %v, %d
  store i64 %n, ptr @int_tls_s1, align 8
  ret i64 %n
}}

define hidden i64 @read_int_tls() noinline {{
entry:
  %v = load i64, ptr @int_tls_s1, align 8
  ret i64 %v
}}

define hidden i64 @touch_tls_init(i64 %delta) noinline {{
entry:
  %bp1 = load i8, ptr @tls_byte_pad1, align 1
  %bp2 = load i8, ptr @tls_byte_pad2, align 1
  %bp1_64 = zext i8 %bp1 to i64
  %bp2_64 = zext i8 %bp2 to i64
  %v0 = load i64, ptr @tls_init_s1, align 8
  %vn = add i64 %v0, %delta
  store i64 %vn, ptr @tls_init_s1, align 8

  %p0 = getelementptr inbounds [2 x i64], ptr @tls_init_16, i64 0, i64 0
  %p1 = getelementptr inbounds [2 x i64], ptr @tls_init_16, i64 0, i64 1
  %a0 = load i64, ptr %p0, align 16
  %a1 = load i64, ptr %p1, align 8
  ; Check align 16!
  %addr = ptrtoint ptr @tls_init_16 to i64
  %mis = and i64 %addr, 15
  %a0n = add i64 %a0, %delta
  store i64 %a0n, ptr %p0, align 16
  %t0 = xor i64 %vn, %a0n
  %t1 = xor i64 %t0, %a1
  %t2 = add i64 %t1, %mis
  %t3 = xor i64 %t2, %bp1_64
  %t4 = add i64 %t3, %bp2_64
  ret i64 %t4
}}

define internal i64 @dead_s1(i64 %x) {{
entry:
  %pk = load i64, ptr @.priv_k, align 8
  %r = add i64 %x, %pk
  ret i64 %r
}}
"""

    # ---- SHARD 2: colliding locals + MoveInline mid + 1-caller multi-site + SCC + TlvZero (align 16!) + ctor ----
    shard2 = f"""{hdr}
; Shard 2 (seed {seed})
@g_ctor_acc = external hidden global i64, align 8
@.priv_k = private unnamed_addr constant i64 {priv_k[2]}, align 8
@priv_g = internal constant i64 {c1_priv_g[2]}, align 8
@int_var = internal global i64 {int_init[2]}, align 8

; Zero-filled TLS globals (align 1 interleaved with align 8 & align 16!)
@tls_zero_pad = hidden thread_local global i8 0, align 1
@tls_zero_s2 = hidden thread_local global i64 0, align 8
@tls_zero_pad2 = hidden thread_local global i8 0, align 1
@tls_zero_16 = hidden thread_local global [2 x i64] zeroinitializer, align 16

@llvm.global_ctors = appending global [1 x {{ i32, ptr, ptr }}] [{{ i32, ptr, ptr }} {{ i32 65535, ptr @ctor_s2, ptr null }}]

declare hidden i64 @move_chain_1(i64)
declare hidden i64 @scc3_c(i64, i64)
declare hidden i64 @scc2_p(i64, i64)
declare hidden i64 @tiny_clone_b(i64)
declare hidden i64 @touch_tls_init(i64)
declare hidden i64 @i1_std_clobber(i64)
declare hidden i64 @c1_p_leaf(i64)

; Wave J1-2 Class C1 (hop 2 in shard 2): colliding internal @priv_helper + @c1_q_mid calling @c1_p_leaf + ODR leaf
define internal i64 @priv_helper(i64 %x) {{
entry:
  %g = load i64, ptr @priv_g, align 8
  %a = add i64 %x, %g
  %b = xor i64 %a, {c1_salt[2]}
  ret i64 %b
}}

define hidden i64 @c1_q_mid(i64 %x) alwaysinline {{
entry:
  %p = call i64 @c1_p_leaf(i64 %x)
  %h = call i64 @priv_helper(i64 %x)
  %g = load i64, ptr @priv_g, align 8
  %t = xor i64 %p, %h
  %r = add i64 %t, %g
  ret i64 %r
}}

define {c1_odr_link} i64 @c1_odr_leaf(i64 %x) alwaysinline {{
entry:
  %p = call i64 @c1_p_leaf(i64 %x)
  %r = xor i64 %p, {c1_odr_k}
  ret i64 %r
}}

; Wave J1-2 Class H2: single-use helper K (28..48 ops -> not a Phase 1.5b frozen leaf, §6a MoveInline trap!)
define hidden i64 @h2_helper_k(i64 %x) {{
{h2_k_body}
}}

; Wave J1-2 Class M1: cross-shard pass-through alwaysinline callee B
define {m1_b_link} i64 @m1_id_b(i64 %x) alwaysinline {{
entry:
  ret i64 %x
}}

; Wave I1 CC_PRESERVE_MOST candidate via all-cold callsites (not explicitly marked cold!)
define hidden i64 @i1_cold_site_only(i64 %x) noinline {{
entry:
  %y = xor i64 %x, {i1_k1}
  %r = call i64 @i1_std_clobber(i64 %y)
  %out = add i64 %r, 19
  ret i64 %out
}}

; Wave I2 partial-read consumer reading ONLY [96, 112) = (ptr, i64) out of 208B RowView!
define hidden fastcc i64 @i2_consume_row208(ptr noalias nonnull readonly align 8 %row, i64 %scale) noinline {{
entry:
  %pp = getelementptr inbounds i8, ptr %row, i64 96
  %p = load ptr, ptr %pp, align 8
  %pl = getelementptr inbounds i8, ptr %row, i64 104
  %l = load i64, ptr %pl, align 8
  %b0 = load i8, ptr %p, align 1
  %b0z = zext i8 %b0 to i64
  %m = mul i64 %l, %scale
  %res = add i64 %b0z, %m
  ret i64 %res
}}

; Bug #3 fuzzer closure: single-callsite move-eligible helper called ONLY by @i2_moved_callee_prod!
define hidden i64 @i2_sole_move_helper(i64 %x) {{
entry:
  %a = mul i64 %x, {i1_k1}
  %b = add i64 %a, {i1_k2}
  %c = xor i64 %b, 12345
  ret i64 %c
}}

define internal void @ctor_s2() {{
entry:
  %cur = load i64, ptr @g_ctor_acc, align 8
  %nxt = add i64 %cur, {ctor_k[2]}
  store i64 %nxt, ptr @g_ctor_acc, align 8
  ret void
}}

define internal i64 @colliding_helper(i64 %x) noinline {{
entry:
  %pk = load i64, ptr @.priv_k, align 8
  %iv = load i64, ptr @int_var, align 8
  %n = add i64 %iv, 5
  store i64 %n, ptr @int_var, align 8
  %t0 = sub i64 %x, %pk
  %t1 = xor i64 %t0, %n
  ret i64 %t1
}}

; Single-use MoveInline chain middle (calls move_chain_1 in shard 1!)
define hidden i64 @move_chain_2(i64 %x) {{
entry:
  %m1 = call i64 @move_chain_1(i64 %x)
  %m2 = call i64 @move_chain_2_inner(i64 %m1)
  ret i64 %m2
}}

define internal i64 @move_chain_2_inner(i64 %x) {{
{chain2_body}
}}

; 1-caller / multi-site helper (called 3 times from shard 0's main!)
define hidden i64 @multi_site_helper(i64 %x) {{
entry:
  %pk = load i64, ptr @.priv_k, align 8
  %t0 = mul i64 %x, 7
  %t1 = xor i64 %t0, %pk
  %t2 = add i64 %t1, 19
  ret i64 %t2
}}

define hidden i64 @scc3_b(i64 %x, i64 %d) {{
entry:
  %done = icmp eq i64 %d, 0
  br i1 %done, label %base, label %rec
base:
  %b = add i64 %x, 23
  ret i64 %b
rec:
  %d1 = sub i64 %d, 1
  %x1 = add i64 %x, %d
  %r = call i64 @scc3_c(i64 %x1, i64 %d1)
  %out = xor i64 %r, 7
  ret i64 %out
}}

define hidden i64 @scc2_q(i64 %x, i64 %d) {{
entry:
  %done = icmp eq i64 %d, 0
  br i1 %done, label %base, label %rec
base:
  %b = xor i64 %x, 17
  ret i64 %b
rec:
  %d1 = sub i64 %d, 1
  %x1 = mul i64 %x, 3
  %r = call i64 @scc2_p(i64 %x1, i64 %d1)
  ret i64 %r
}}

define hidden i64 @shard2_entry(i64 %x) {{
entry:
  %a = call i64 @colliding_helper(i64 %x)
  %b = call i64 @tiny_clone_b(i64 %a)
  ret i64 %b
}}

define hidden i64 @touch_tls_zero(i64 %delta) noinline {{
entry:
  %v0 = load i64, ptr @tls_zero_s2, align 8
  %vn = add i64 %v0, %delta
  store i64 %vn, ptr @tls_zero_s2, align 8

  %p0 = getelementptr inbounds [2 x i64], ptr @tls_zero_16, i64 0, i64 0
  %p1 = getelementptr inbounds [2 x i64], ptr @tls_zero_16, i64 0, i64 1
  %a0 = load i64, ptr %p0, align 16
  %a1 = load i64, ptr %p1, align 8
  ; Check align 16!
  %addr = ptrtoint ptr @tls_zero_16 to i64
  %mis = and i64 %addr, 15
  %a0n = add i64 %a0, %delta
  %a1n = xor i64 %a1, %delta
  store i64 %a0n, ptr %p0, align 16
  store i64 %a1n, ptr %p1, align 8
  %t0 = xor i64 %vn, %a0n
  %t1 = xor i64 %t0, %a1n
  %t2 = add i64 %t1, %mis
  ret i64 %t2
}}

define hidden i64 @check_tls_main(i64 %salt) noinline {{
entry:
  %a = call i64 @touch_tls_init(i64 {tls_delta})
  %b = call i64 @touch_tls_zero(i64 {tls_delta})
  %c = call i64 @touch_tls_init(i64 5)
  %d = call i64 @touch_tls_zero(i64 9)
  %t0 = xor i64 %a, %b
  %t1 = mul i64 %t0, 13
  %t2 = xor i64 %t1, %c
  %t3 = xor i64 %t2, %d
  %t4 = xor i64 %t3, %salt
  ret i64 %t4
}}

define hidden ptr @tls_worker_thread(ptr %arg) noinline {{
entry:
  ; Worker thread must see pristine TlvInit and zero TlvZero!
  %a = call i64 @touch_tls_init(i64 1)
  %b = call i64 @touch_tls_zero(i64 1)
  %r = xor i64 %a, %b
  %p = inttoptr i64 %r to ptr
  ret ptr %p
}}
"""

    # ---- SHARD 3: colliding locals + tiny CloneInline helpers + SCC c + canonical ae_canonical + ODR + ctor ----
    shard3 = f"""{hdr}
; Shard 3 (seed {seed})
@g_ctor_acc = external hidden global i64, align 8
@.priv_k = private unnamed_addr constant i64 {priv_k[3]}, align 8
@priv_g = internal constant i64 {c1_priv_g[3]}, align 8
@int_var = internal global i64 {int_init[3]}, align 8
@.clone_k = private unnamed_addr constant i64 {rng.randint(100, 9999)}, align 8

; Wave J1-2 Class C1 (hop 1 leaf in shard 3): colliding internal @priv_helper + alwaysinline @c1_p_leaf
define internal i64 @priv_helper(i64 %x) {{
entry:
  %g = load i64, ptr @priv_g, align 8
  %a = add i64 %x, %g
  %b = xor i64 %a, {c1_salt[3]}
  ret i64 %b
}}

define {c1_p_link} i64 @c1_p_leaf(i64 %x) alwaysinline {{
entry:
  %h = call i64 @priv_helper(i64 %x)
  %r = add i64 %h, {c1_p_bias}
  ret i64 %r
}}

; Wave J1-2 Class M1: cross-shard pass-through alwaysinline callee A + ODR pass-through copy
define {m1_a_link} i64 @m1_id_a(i64 %x) alwaysinline {{
entry:
  ret i64 %x
}}

define {m1_odr_link} i64 @m1_id_odr(i64 %x) alwaysinline {{
entry:
  ret i64 %x
}}

@llvm.global_ctors = appending global [1 x {{ i32, ptr, ptr }}] [{{ i32, ptr, ptr }} {{ i32 65535, ptr @ctor_s3, ptr null }}]

declare hidden i64 @scc3_a(i64, i64)
declare hidden fastcc void @i2_moved_callee_prod(ptr sret([8 x i64]) align 8, i64)

; Second cross-shard caller of @i2_moved_callee_prod (reading full/different field)
define hidden i64 @i2_second_caller_s3(i64 %x) noinline {{
entry:
  %s = alloca [8 x i64], align 8
  call fastcc void @i2_moved_callee_prod(ptr sret([8 x i64]) align 8 %s, i64 %x)
  %v0 = load i64, ptr %s, align 8
  %p56 = getelementptr inbounds i8, ptr %s, i64 56
  %v56 = load i64, ptr %p56, align 8
  %r = add i64 %v0, %v56
  ret i64 %r
}}

@i1_std_keep = hidden constant [1 x ptr] [ptr @i1_std_clobber], align 8

; Address-taken CC_STANDARD helper that heavily uses X9..X15 & Q16..Q27!
define hidden i64 @i1_std_clobber(i64 %x) noinline {{
entry:
  %a0 = add i64 %x, 11
  %a1 = mul i64 %a0, 3
  %a2 = xor i64 %a1, 77
  %a3 = add i64 %a2, %x
  %a4 = mul i64 %a3, 5
  %a5 = xor i64 %a4, %a0
  %a6 = add i64 %a5, %a1
  %a7 = xor i64 %a6, %a2
  %a8 = add i64 %a7, %a3
  %a9 = xor i64 %a8, %a4
  %v0 = insertelement <2 x i64> undef, i64 %a0, i32 0
  %v1 = insertelement <2 x i64> %v0, i64 %a1, i32 1
  %v2 = insertelement <2 x i64> undef, i64 %a2, i32 0
  %v3 = insertelement <2 x i64> %v2, i64 %a3, i32 1
  %v4 = add <2 x i64> %v1, %v3
  %v5 = xor <2 x i64> %v4, %v1
  %l0 = extractelement <2 x i64> %v5, i32 0
  %l1 = extractelement <2 x i64> %v5, i32 1
  %t0 = xor i64 %a9, %l0
  %out = add i64 %t0, %l1
  ret i64 %out
}}

define internal void @ctor_s3() {{
entry:
  %cur = load i64, ptr @g_ctor_acc, align 8
  %nxt = add i64 %cur, {ctor_k[3]}
  store i64 %nxt, ptr @g_ctor_acc, align 8
  ret void
}}

define internal i64 @colliding_helper(i64 %x) noinline {{
entry:
  %pk = load i64, ptr @.priv_k, align 8
  %iv = load i64, ptr @int_var, align 8
  %n = add i64 %iv, 7
  store i64 %n, ptr @int_var, align 8
  %t0 = xor i64 %x, %pk
  %t1 = add i64 %t0, %n
  ret i64 %t1
}}

; Tiny cross-shard CloneInline helpers (referencing private global -> stresses promotion!)
define hidden i64 @tiny_clone_a(i64 %x) {{
entry:
  %k = load i64, ptr @.clone_k, align 8
  %r = add i64 %x, %k
  ret i64 %r
}}

define hidden i64 @tiny_clone_b(i64 %x) {{
entry:
  %k = load i64, ptr @.priv_k, align 8
  %r = xor i64 %x, %k
  ret i64 %r
}}

; Canonical definition for shard 0's available_externally
define hidden i64 @ae_canonical(i64 %x) {{
entry:
  %t = add i64 %x, {ae_k}
  %r = xor i64 %t, 37
  ret i64 %r
}}

define linkonce_odr hidden i64 @odr_calc(i64 %x) noinline {{
entry:
  %m = mul i64 %x, {odr_mul}
  %r = add i64 %m, {odr_add}
  ret i64 %r
}}

define hidden i64 @scc3_c(i64 %x, i64 %d) {{
entry:
  %done = icmp eq i64 %d, 0
  br i1 %done, label %base, label %rec
base:
  %b = mul i64 %x, 5
  ret i64 %b
rec:
  %d1 = sub i64 %d, 1
  %x1 = xor i64 %x, 29
  %r = call i64 @scc3_a(i64 %x1, i64 %d1)
  %out = add i64 %r, %d
  ret i64 %out
}}

define hidden i64 @shard3_entry(i64 %x) {{
entry:
  %a = call i64 @colliding_helper(i64 %x)
  %b = call i64 @odr_calc(i64 %a)
  ret i64 %b
}}

define hidden i64 @dead_hidden_s3(i64 %x) {{
entry:
  %r = mul i64 %x, 42
  ret i64 %r
}}
"""

    return {
        "shard0.ll": shard0,
        "shard1.ll": shard1,
        "shard2.ll": shard2,
        "shard3.ll": shard3,
    }


# ============================================================================
# Subprocess & Differential Test Harness
# ============================================================================

@dataclass
class CmdResult:
    ok: bool
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False
    cmd: List[str] = field(default_factory=list)


def run_cmd(cmd: List[str], timeout: float) -> CmdResult:
    try:
        proc = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout,
        )
        return CmdResult(
            ok=(proc.returncode == 0),
            returncode=proc.returncode,
            stdout=proc.stdout,
            stderr=proc.stderr,
            timed_out=False,
            cmd=cmd,
        )
    except subprocess.TimeoutExpired as e:
        out = e.stdout.decode("utf-8", errors="replace") if isinstance(e.stdout, bytes) else (e.stdout or "")
        err = e.stderr.decode("utf-8", errors="replace") if isinstance(e.stderr, bytes) else (e.stderr or "")
        return CmdResult(
            ok=False,
            returncode=-1,
            stdout=out,
            stderr=f"TIMEOUT after {timeout}s\n{err}",
            timed_out=True,
            cmd=cmd,
        )


def run_exe(exe_path: str, timeout: float) -> CmdResult:
    return run_cmd([exe_path], timeout=timeout)


def verify_codesign(exe_path: str, timeout: float) -> CmdResult:
    return run_cmd(["codesign", "--verify", "--strict", exe_path], timeout=timeout)


@dataclass
class SeedOutcome:
    suite: str
    seed: int
    passed: bool
    failure_stage: str = ""
    detail: str = ""
    elapsed_s: float = 0.0
    repro_dir: Optional[str] = None
    fallback_warning: str = ""


def _format_cmd_err(stage: str, res: CmdResult) -> str:
    lines = [
        f"Stage: {stage}",
        f"Command: {' '.join(res.cmd)}",
        f"Exit code: {res.returncode} (timed_out={res.timed_out})",
    ]
    if res.stderr.strip():
        lines.append("--- stderr ---")
        lines.extend(res.stderr.strip().splitlines()[:25])
    if res.stdout.strip():
        lines.append("--- stdout ---")
        lines.extend(res.stdout.strip().splitlines()[:10])
    return "\n".join(lines)


def _format_diff(label: str, oracle: CmdResult, cand: CmdResult) -> str:
    lines = [
        f"Output/exit mismatch vs clang -O3 oracle ({label}):",
        f"  oracle rc={oracle.returncode} timed_out={oracle.timed_out}",
        f"  cand   rc={cand.returncode} timed_out={cand.timed_out}",
    ]
    if oracle.stdout != cand.stdout:
        lines.append("--- stdout diff ---")
        diff = list(difflib.unified_diff(
            oracle.stdout.splitlines(),
            cand.stdout.splitlines(),
            fromfile="oracle (clang -O3)",
            tofile=label,
            lineterm="",
        ))
        lines.extend(diff[:25])
    if cand.stderr.strip():
        lines.append("--- cand stderr ---")
        lines.extend(cand.stderr.strip().splitlines()[:10])
    return "\n".join(lines)


def save_repro(
    repro_root: Path,
    suite: str,
    seed: int,
    files: Dict[str, str],
    failure_stage: str,
    detail: str,
) -> str:
    out_dir = repro_root / f"{suite}_seed_{seed}"
    out_dir.mkdir(parents=True, exist_ok=True)
    for fname, content in files.items():
        (out_dir / fname).write_text(content, encoding="utf-8")
    (out_dir / "failure.txt").write_text(
        f"suite={suite}\nseed={seed}\nstage={failure_stage}\n\n{detail}\n",
        encoding="utf-8",
    )
    return str(out_dir)


def run_c_seed(
    seed: int,
    oxozone: str,
    clang: str,
    timeout: float,
    repro_root: Path,
    keep_temp: bool,
) -> SeedOutcome:
    t0 = time.monotonic()
    td = tempfile.mkdtemp(prefix=f"oxo-fuzz-c-{seed}-")
    c_src = gen_c_program(seed)
    c_path = os.path.join(td, f"seed_{seed}.c")
    ll_path = os.path.join(td, f"seed_{seed}.ll")
    Path(c_path).write_text(c_src, encoding="utf-8")
    saved_files: Dict[str, str] = {f"seed_{seed}.c": c_src}

    def fail(stage: str, detail: str) -> SeedOutcome:
        if os.path.exists(ll_path):
            saved_files[f"seed_{seed}.ll"] = Path(ll_path).read_text(encoding="utf-8")
        rdir = save_repro(repro_root, "c", seed, saved_files, stage, detail)
        if not keep_temp:
            shutil.rmtree(td, ignore_errors=True)
        return SeedOutcome("c", seed, False, stage, detail, time.monotonic() - t0, rdir)

    try:
        # Step 1: Lower C -> LLVM IR once via clang -O0 -disable-O0-optnone
        r_ll = run_cmd([
            clang, "-S", "-emit-llvm", "-O0", "-Xclang", "-disable-O0-optnone",
            f"--target={CLANG_TARGET}", "-Wno-everything", c_path, "-o", ll_path,
        ], timeout)
        if not r_ll.ok:
            return fail("clang_emit_ll", _format_cmd_err("clang -emit-llvm", r_ll))

        # Step 2: Oracle (clang -O3)
        oracle_exe = os.path.join(td, "oracle_exe")
        r_ora_c = run_cmd([
            clang, "-O3", "-mcpu=apple-m1", f"--target={CLANG_TARGET}",
            "-Wno-override-module", ll_path, "-o", oracle_exe,
        ], timeout)
        if not r_ora_c.ok:
            return fail("oracle_compile", _format_cmd_err("clang -O3", r_ora_c))

        # Step 3: Candidate A (oxozone -O3 --verify-alloc -c + oxozone direct ld)
        cand_a_o = os.path.join(td, "cand_a.o")
        cand_a_exe = os.path.join(td, "cand_a_exe")
        r_a_c = run_cmd([oxozone, "-O3", "--verify-alloc", "-c", ll_path, "-o", cand_a_o], timeout)
        if not r_a_c.ok:
            return fail("oxozone_compile_obj", _format_cmd_err("oxozone -O3 --verify-alloc -c", r_a_c))
        r_a_l = run_cmd([oxozone, f"--target={CLANG_TARGET}", cand_a_o, "-o", cand_a_exe], timeout)
        if not r_a_l.ok:
            return fail("oxozone_direct_ld", _format_cmd_err("oxozone direct ld", r_a_l))

        # Step 3b: Candidate Stress (oxozone -O3 --verify-alloc --stress-regs <rot> -c + direct ld)
        sregs = stress_regs_for_seed(seed)
        cand_s6_o = os.path.join(td, f"cand_s{sregs}.o")
        cand_s6_exe = os.path.join(td, f"cand_s{sregs}_exe")
        r_s6_c = run_cmd([oxozone, "-O3", "--verify-alloc", "--stress-regs", str(sregs), "-c", ll_path, "-o", cand_s6_o], timeout)
        if not r_s6_c.ok:
            return fail(f"oxozone_compile_s{sregs}", _format_cmd_err(f"oxozone -O3 --verify-alloc --stress-regs {sregs} -c", r_s6_c))
        r_s6_l = run_cmd([oxozone, f"--target={CLANG_TARGET}", cand_s6_o, "-o", cand_s6_exe], timeout)
        if not r_s6_l.ok:
            return fail(f"oxozone_direct_ld_s{sregs}", _format_cmd_err(f"oxozone direct ld (stress-regs {sregs})", r_s6_l))

        # Step 4: Candidate B (oxozone --batch --verify-alloc --lto off --direct-exe + codesign)
        cand_b_exe = os.path.join(td, "cand_b_exe")
        r_b_c = run_cmd([
            oxozone, "--batch", "-O3", "--verify-alloc", "--lto", "off", "--direct-exe", "--time",
            ll_path, "-o", cand_b_exe,
        ], timeout)
        if not r_b_c.ok:
            return fail("oxozone_direct_exe", _format_cmd_err("oxozone --direct-exe", r_b_c))
        if "direct-exe fallback" in r_b_c.stderr:
            return fail("direct_exe_fallback", _format_cmd_err("unexpected direct-exe fallback", r_b_c))

        r_cs = verify_codesign(cand_b_exe, timeout)
        if not r_cs.ok:
            return fail("codesign_direct_exe", _format_cmd_err("codesign --verify --strict", r_cs))

        # Step 5: Execute all 4 and assert exact stdout + exit code parity
        e_ora = run_exe(oracle_exe, timeout)
        if e_ora.timed_out or "POISON_MISMATCH" in e_ora.stdout:
            return fail("oracle_exec_or_poison", _format_cmd_err("oracle exec", e_ora))

        e_a = run_exe(cand_a_exe, timeout)
        if "POISON_MISMATCH" in e_a.stdout:
            return fail("poison_mismatch_obj_ld", _format_diff("oxozone -O3 -c + ld (0x55 vs 0xAA stack poison)", e_ora, e_a))
        if e_a.timed_out or e_a.returncode != e_ora.returncode or e_a.stdout != e_ora.stdout:
            return fail("parity_obj_ld", _format_diff("oxozone -O3 -c + ld", e_ora, e_a))

        e_s6 = run_exe(cand_s6_exe, timeout)
        if "POISON_MISMATCH" in e_s6.stdout:
            return fail(f"poison_mismatch_s{sregs}", _format_diff(f"oxozone --stress-regs {sregs} (0x55 vs 0xAA stack poison)", e_ora, e_s6))
        if e_s6.timed_out or e_s6.returncode != e_ora.returncode or e_s6.stdout != e_ora.stdout:
            return fail(f"parity_s{sregs}", _format_diff(f"oxozone --verify-alloc --stress-regs {sregs}", e_ora, e_s6))

        e_b = run_exe(cand_b_exe, timeout)
        if "POISON_MISMATCH" in e_b.stdout:
            return fail("poison_mismatch_direct_exe", _format_diff("oxozone --direct-exe (0x55 vs 0xAA stack poison)", e_ora, e_b))
        if e_b.timed_out or e_b.returncode != e_ora.returncode or e_b.stdout != e_ora.stdout:
            return fail("parity_direct_exe", _format_diff("oxozone --direct-exe", e_ora, e_b))

        if not keep_temp:
            shutil.rmtree(td, ignore_errors=True)
        return SeedOutcome("c", seed, True, elapsed_s=time.monotonic() - t0)
    except Exception as ex:
        return fail("harness_exception", f"{type(ex).__name__}: {ex}")


def run_ir_seed(
    seed: int,
    oxozone: str,
    clang: str,
    timeout: float,
    repro_root: Path,
    keep_temp: bool,
) -> SeedOutcome:
    t0 = time.monotonic()
    td = tempfile.mkdtemp(prefix=f"oxo-fuzz-ir-{seed}-")
    ir_src = gen_ir_program(seed)
    ll_path = os.path.join(td, f"seed_{seed}.ll")
    Path(ll_path).write_text(ir_src, encoding="utf-8")
    saved_files = {f"seed_{seed}.ll": ir_src}

    def fail(stage: str, detail: str) -> SeedOutcome:
        rdir = save_repro(repro_root, "ir", seed, saved_files, stage, detail)
        if not keep_temp:
            shutil.rmtree(td, ignore_errors=True)
        return SeedOutcome("ir", seed, False, stage, detail, time.monotonic() - t0, rdir)

    try:
        # Oracle: clang -O3
        oracle_exe = os.path.join(td, "oracle_exe")
        r_ora = run_cmd([
            clang, "-O3", "-mcpu=apple-m1", f"--target={CLANG_TARGET}",
            "-Wno-override-module", ll_path, "-o", oracle_exe,
        ], timeout)
        if not r_ora.ok:
            return fail("oracle_compile", _format_cmd_err("clang -O3", r_ora))

        # Candidate A: oxozone -O3 --verify-alloc -c + oxozone direct ld
        cand_a_o = os.path.join(td, "cand_a.o")
        cand_a_exe = os.path.join(td, "cand_a_exe")
        r_a_c = run_cmd([oxozone, "-O3", "--verify-alloc", "-c", ll_path, "-o", cand_a_o], timeout)
        if not r_a_c.ok:
            return fail("oxozone_compile_obj", _format_cmd_err("oxozone -O3 --verify-alloc -c", r_a_c))
        r_a_l = run_cmd([oxozone, f"--target={CLANG_TARGET}", cand_a_o, "-o", cand_a_exe], timeout)
        if not r_a_l.ok:
            return fail("oxozone_direct_ld", _format_cmd_err("oxozone direct ld", r_a_l))

        # Candidate Stress: oxozone -O3 --verify-alloc --stress-regs <rot> -c + oxozone direct ld
        sregs = stress_regs_for_seed(seed)
        cand_s6_o = os.path.join(td, f"cand_s{sregs}.o")
        cand_s6_exe = os.path.join(td, f"cand_s{sregs}_exe")
        r_s6_c = run_cmd([oxozone, "-O3", "--verify-alloc", "--stress-regs", str(sregs), "-c", ll_path, "-o", cand_s6_o], timeout)
        if not r_s6_c.ok:
            return fail(f"oxozone_compile_s{sregs}", _format_cmd_err(f"oxozone -O3 --verify-alloc --stress-regs {sregs} -c", r_s6_c))
        r_s6_l = run_cmd([oxozone, f"--target={CLANG_TARGET}", cand_s6_o, "-o", cand_s6_exe], timeout)
        if not r_s6_l.ok:
            return fail(f"oxozone_direct_ld_s{sregs}", _format_cmd_err(f"oxozone direct ld (stress-regs {sregs})", r_s6_l))

        # Candidate B: oxozone --batch -O3 --verify-alloc --lto off --direct-exe + codesign
        cand_b_exe = os.path.join(td, "cand_b_exe")
        r_b_c = run_cmd([
            oxozone, "--batch", "-O3", "--verify-alloc", "--lto", "off", "--direct-exe", "--time",
            ll_path, "-o", cand_b_exe,
        ], timeout)
        if not r_b_c.ok:
            return fail("oxozone_direct_exe", _format_cmd_err("oxozone --direct-exe", r_b_c))
        if "direct-exe fallback" in r_b_c.stderr:
            return fail("direct_exe_fallback", _format_cmd_err("unexpected direct-exe fallback", r_b_c))

        r_cs = verify_codesign(cand_b_exe, timeout)
        if not r_cs.ok:
            return fail("codesign_direct_exe", _format_cmd_err("codesign --verify --strict", r_cs))

        e_ora = run_exe(oracle_exe, timeout)
        if e_ora.timed_out or "POISON_MISMATCH" in e_ora.stdout:
            return fail("oracle_exec_or_poison", _format_cmd_err("oracle exec", e_ora))

        e_a = run_exe(cand_a_exe, timeout)
        if "POISON_MISMATCH" in e_a.stdout:
            return fail("poison_mismatch_obj_ld", _format_diff("oxozone -O3 -c + ld (0x55 vs 0xAA stack poison)", e_ora, e_a))
        if e_a.timed_out or e_a.returncode != e_ora.returncode or e_a.stdout != e_ora.stdout:
            return fail("parity_obj_ld", _format_diff("oxozone -O3 -c + ld", e_ora, e_a))

        e_s6 = run_exe(cand_s6_exe, timeout)
        if "POISON_MISMATCH" in e_s6.stdout:
            return fail(f"poison_mismatch_s{sregs}", _format_diff(f"oxozone --stress-regs {sregs} (0x55 vs 0xAA stack poison)", e_ora, e_s6))
        if e_s6.timed_out or e_s6.returncode != e_ora.returncode or e_s6.stdout != e_ora.stdout:
            return fail(f"parity_s{sregs}", _format_diff(f"oxozone --verify-alloc --stress-regs {sregs}", e_ora, e_s6))

        e_b = run_exe(cand_b_exe, timeout)
        if "POISON_MISMATCH" in e_b.stdout:
            return fail("poison_mismatch_direct_exe", _format_diff("oxozone --direct-exe (0x55 vs 0xAA stack poison)", e_ora, e_b))
        if e_b.timed_out or e_b.returncode != e_ora.returncode or e_b.stdout != e_ora.stdout:
            return fail("parity_direct_exe", _format_diff("oxozone --direct-exe", e_ora, e_b))

        if not keep_temp:
            shutil.rmtree(td, ignore_errors=True)
        return SeedOutcome("ir", seed, True, elapsed_s=time.monotonic() - t0)
    except Exception as ex:
        return fail("harness_exception", f"{type(ex).__name__}: {ex}")


def run_thinlto_seed(
    seed: int,
    oxozone: str,
    clang: str,
    timeout: float,
    repro_root: Path,
    keep_temp: bool,
    determinism_every: int,
) -> SeedOutcome:
    t0 = time.monotonic()
    td = tempfile.mkdtemp(prefix=f"oxo-fuzz-thinlto-{seed}-")
    shards = gen_thinlto_shards(seed)
    shard_paths: List[str] = []
    for fname in sorted(shards.keys()):
        p = os.path.join(td, fname)
        Path(p).write_text(shards[fname], encoding="utf-8")
        shard_paths.append(p)

    def fail(stage: str, detail: str) -> SeedOutcome:
        rdir = save_repro(repro_root, "thinlto", seed, shards, stage, detail)
        if not keep_temp:
            shutil.rmtree(td, ignore_errors=True)
        return SeedOutcome("thinlto", seed, False, stage, detail, time.monotonic() - t0, rdir)

    try:
        # Oracle: clang -O3 across all 4 shards
        oracle_exe = os.path.join(td, "oracle_exe")
        r_ora = run_cmd(
            [clang, "-O3", "-mcpu=apple-m1", f"--target={CLANG_TARGET}", "-Wno-override-module"]
            + shard_paths
            + ["-o", oracle_exe],
            timeout,
        )
        if not r_ora.ok:
            return fail("oracle_compile", _format_cmd_err("clang -O3 multi-shard", r_ora))

        # Candidate A: oxozone --batch -O3 --verify-alloc --lto off --direct-exe
        cand_a_exe = os.path.join(td, "cand_a_exe")
        r_a = run_cmd(
            [oxozone, "--batch", "-O3", "--verify-alloc", "--lto", "off", "--direct-exe", "--time"]
            + shard_paths
            + ["-o", cand_a_exe],
            timeout,
        )
        if not r_a.ok:
            return fail("oxozone_lto_off", _format_cmd_err("oxozone --lto off --direct-exe", r_a))
        if "direct-exe fallback" in r_a.stderr:
            return fail("direct_exe_fallback_off", _format_cmd_err("unexpected direct-exe fallback (--lto off)", r_a))

        r_cs_a = verify_codesign(cand_a_exe, timeout)
        if not r_cs_a.ok:
            return fail("codesign_lto_off", _format_cmd_err("codesign --verify --strict (lto off)", r_cs_a))

        # Candidate B: oxozone --batch -O3 --verify-alloc --lto thin --direct-exe --jobs 4 (+ --atom-gc on odd seeds)
        j4_dir = os.path.join(td, "j4")
        os.makedirs(j4_dir, exist_ok=True)
        cand_b_exe = os.path.join(j4_dir, "thin_prog")
        extra_thin_flags = ["--atom-gc"] if (seed % 2 == 1) else []
        r_b = run_cmd(
            [oxozone, "--batch", "-O3", "--verify-alloc", "--lto", "thin", "--direct-exe", "--jobs", "4", "--time"]
            + extra_thin_flags
            + shard_paths
            + ["-o", cand_b_exe],
            timeout,
        )
        if not r_b.ok:
            return fail("oxozone_lto_thin", _format_cmd_err("oxozone --lto thin --direct-exe --jobs 4", r_b))
        if "direct-exe fallback" in r_b.stderr:
            return fail("direct_exe_fallback_thin", _format_cmd_err("unexpected direct-exe fallback (--lto thin)", r_b))

        r_cs_b = verify_codesign(cand_b_exe, timeout)
        if not r_cs_b.ok:
            return fail("codesign_lto_thin", _format_cmd_err("codesign --verify --strict (lto thin)", r_cs_b))

        # Determinism check (--jobs 1 vs --jobs 4 byte-identical binary) on every Nth seed
        # Use identical basename (`thin_prog`) in separate subdirs so ad-hoc LC_CODE_SIGNATURE identifier matches.
        if determinism_every > 0 and (seed % determinism_every == 0):
            j1_dir = os.path.join(td, "j1")
            os.makedirs(j1_dir, exist_ok=True)
            cand_j1_exe = os.path.join(j1_dir, "thin_prog")
            r_j1 = run_cmd(
                [oxozone, "--batch", "-O3", "--lto", "thin", "--direct-exe", "--jobs", "1"]
                + extra_thin_flags
                + shard_paths
                + ["-o", cand_j1_exe],
                timeout,
            )
            if not r_j1.ok:
                return fail("oxozone_lto_thin_j1", _format_cmd_err("oxozone --lto thin --jobs 1", r_j1))
            b_j4 = Path(cand_b_exe).read_bytes()
            b_j1 = Path(cand_j1_exe).read_bytes()
            if b_j4 != b_j1:
                first_diff = next((i for i, (x, y) in enumerate(zip(b_j1, b_j4)) if x != y), min(len(b_j1), len(b_j4)))
                return fail(
                    "determinism_j1_vs_j4",
                    f"Non-deterministic ThinLTO direct-exe output! len(j1)={len(b_j1)} vs len(j4)={len(b_j4)}, first differing byte offset=0x{first_diff:X}",
                )

        # Execute Oracle, Candidate A, Candidate B
        e_ora = run_exe(oracle_exe, timeout)
        if e_ora.timed_out:
            return fail("oracle_timeout", _format_cmd_err("oracle exec", e_ora))

        e_a = run_exe(cand_a_exe, timeout)
        if e_a.timed_out or e_a.returncode != e_ora.returncode or e_a.stdout != e_ora.stdout:
            return fail("parity_lto_off", _format_diff("oxozone --lto off --direct-exe", e_ora, e_a))

        e_b = run_exe(cand_b_exe, timeout)
        if e_b.timed_out or e_b.returncode != e_ora.returncode or e_b.stdout != e_ora.stdout:
            return fail("parity_lto_thin", _format_diff("oxozone --lto thin --direct-exe", e_ora, e_b))

        # Candidate C: oxozone --batch -O3 --verify-alloc --stress-regs <rot> --lto thin --direct-exe
        sregs = stress_regs_for_seed(seed)
        cand_c_exe = os.path.join(td, f"thin_prog_s{sregs}")
        r_c = run_cmd(
            [oxozone, "--batch", "-O3", "--verify-alloc", "--stress-regs", str(sregs), "--lto", "thin", "--direct-exe", "--jobs", "4"]
            + extra_thin_flags
            + shard_paths
            + ["-o", cand_c_exe],
            timeout,
        )
        if not r_c.ok:
            return fail(f"oxozone_lto_thin_s{sregs}", _format_cmd_err(f"oxozone --lto thin --stress-regs {sregs} --direct-exe", r_c))
        r_cs_c = verify_codesign(cand_c_exe, timeout)
        if not r_cs_c.ok:
            return fail(f"codesign_lto_thin_s{sregs}", _format_cmd_err(f"codesign --verify --strict (lto thin s{sregs})", r_cs_c))
        e_c = run_exe(cand_c_exe, timeout)
        if e_c.timed_out or e_c.returncode != e_ora.returncode or e_c.stdout != e_ora.stdout:
            return fail(f"parity_lto_thin_s{sregs}", _format_diff(f"oxozone --lto thin --stress-regs {sregs} --direct-exe", e_ora, e_c))

        if not keep_temp:
            shutil.rmtree(td, ignore_errors=True)
        return SeedOutcome("thinlto", seed, True, elapsed_s=time.monotonic() - t0)
    except Exception as ex:
        return fail("harness_exception", f"{type(ex).__name__}: {ex}")


# ============================================================================
# Generator 4: Exhaustive NEON/SIMD Differential Fuzzer (`--modes vector`)
# ============================================================================

def _vec_byte_array_const(data: Sequence[int]) -> str:
    return "[" + ", ".join(f"i8 {b - 256 if b >= 128 else b}" for b in data) + "]"


def _i32_mask_lit(indices: Sequence[int]) -> str:
    return "<" + ", ".join(f"i32 {i}" for i in indices) + ">"


def gen_vector_program(seed: int) -> str:
    rng = make_rng("vector", seed)

    # Build 128-byte adversarial + seeded input buffers:
    # First 32 bytes: asymmetric halves with high-bit 0x80..0xFF, 0x00, 0x01, 0x7F, 0xFE, 0xFF
    edge_a_lo = [0x00, 0x01, 0x02, 0x7E, 0x7F, 0x80, 0x81, 0xFE,
                 0xFF, 0x55, 0xAA, 0x0F, 0xF0, 0x80, 0x7F, 0x00]
    edge_a_hi = [0xFF, 0xFE, 0x81, 0x80, 0x7F, 0x7E, 0x02, 0x01,
                 0x91, 0xA2, 0xB3, 0xC4, 0xD5, 0xE6, 0xF7, 0x88]
    edge_b_lo = [0x00, 0x01, 0x03, 0x7F, 0x7F, 0x80, 0x7F, 0xFF,
                 0xFF, 0xAA, 0x55, 0xF0, 0x0F, 0x01, 0x80, 0xFF]
    edge_b_hi = [0x80, 0x7F, 0x00, 0xFF, 0x80, 0x01, 0xFE, 0x02,
                 0x19, 0x2A, 0x3B, 0x4C, 0x5D, 0x6E, 0x7F, 0x80]
    # Rotate edge patterns slightly by seed while keeping asymmetric high-bit values
    rot = seed % 16
    in_a = (
        edge_a_lo[rot:] + edge_a_lo[:rot]
        + edge_a_hi[(rot * 3) % 16:] + edge_a_hi[:(rot * 3) % 16]
        + [rng.randint(0, 255) for _ in range(96)]
    )
    in_b = (
        edge_b_lo[(rot * 5) % 16:] + edge_b_lo[:(rot * 5) % 16]
        + edge_b_hi[(rot * 7) % 16:] + edge_b_hi[:(rot * 7) % 16]
        + [rng.randint(0, 255) for _ in range(96)]
    )
    in_c = (
        [0x80 | (i * 7 + seed) & 0xFF for i in range(16)]
        + [(i * 13 + 3 + seed) & 0x7F for i in range(16)]
        + [rng.randint(0, 255) for _ in range(96)]
    )
    # High-bit asymmetric pattern specifically for PHI loops & movemask
    in_phi_a = [0x80 + ((i * 5 + seed) & 0x7F) for i in range(16)] + [0xF0 ^ ((i * 3 + seed) & 0x0F) for i in range(16)]
    in_phi_b = [0x01 + ((i * 11 + seed) & 0x7E) for i in range(16)] + [0x80 + ((i * 9 + seed) & 0x7F) for i in range(16)]

    # 16-byte bit patterns that are clean normal finite IEEE-754 values BOTH as <4 x float> AND <2 x double>
    # (every 32-bit float has magnitude in [0.5 .. 8.0] -> exponent 0x3F0..0x410 -> double exponent 1008..1040)
    def _dual_fp_bytes() -> List[int]:
        vals = [
            rng.choice([-1.0, 1.0]) * round(rng.uniform(0.5, 8.0), 3)
            for _ in range(4)
        ]
        return list(struct.pack("<4f", *vals))

    fp_a_bytes = _dual_fp_bytes()
    fp_b_bytes = _dual_fp_bytes()

    # Helper to build sequential stores into `ptr %out` with exact tracked byte offsets
    class OutWriter:
        def __init__(self) -> None:
            self.off = 0
            self.lines: List[str] = []
            self.idx = 0

        def emit(self, line: str) -> None:
            self.lines.append("  " + line)

        def store(self, ty: str, val: str, nbytes: int) -> None:
            p = f"%op_{self.idx}"
            self.idx += 1
            self.lines.append(f"  {p} = getelementptr inbounds i8, ptr %out, i64 {self.off}")
            self.lines.append(f"  store {ty} {val}, ptr {p}, align 1")
            self.off += nbytes

        def body(self) -> str:
            return "\n".join(self.lines)

    sections: List[Tuple[str, str, int]] = []  # (fn_name, fn_ir, out_bytes)

    # ------------------------------------------------------------------
    # 1. Arithmetic, bitwise & shifts across 128-bit & 256-bit widths
    # ------------------------------------------------------------------
    def build_arith(name: str, widths: Sequence[Tuple[str, int, int, int]]) -> Tuple[str, str, int]:
        # widths: list of (vec_ty, lanes, elem_bits, total_bytes)
        w = OutWriter()
        for wi, (vty, lanes, ebits, nbytes) in enumerate(widths):
            ety = f"i{ebits}"
            sh_mask = ebits - 1
            sh_vec = "<" + ", ".join(f"{ety} {sh_mask}" for _ in range(lanes)) + ">"
            w.emit(f"%pa_{wi} = getelementptr inbounds i8, ptr %in_a, i64 {(wi * 16) % 64}")
            w.emit(f"%pb_{wi} = getelementptr inbounds i8, ptr %in_b, i64 {(wi * 16) % 64}")
            w.emit(f"%a_{wi} = load {vty}, ptr %pa_{wi}, align 1")
            w.emit(f"%b_{wi} = load {vty}, ptr %pb_{wi}, align 1")
            w.emit(f"%add_{wi} = add {vty} %a_{wi}, %b_{wi}")
            w.emit(f"%sub_{wi} = sub {vty} %a_{wi}, %b_{wi}")
            w.emit(f"%mul_{wi} = mul {vty} %a_{wi}, %b_{wi}")
            w.emit(f"%and_{wi} = and {vty} %a_{wi}, %b_{wi}")
            w.emit(f"%or_{wi} = or {vty} %a_{wi}, %b_{wi}")
            w.emit(f"%xor_{wi} = xor {vty} %a_{wi}, %b_{wi}")
            w.emit(f"%shm_{wi} = and {vty} %b_{wi}, {sh_vec}")
            w.emit(f"%shl_{wi} = shl {vty} %a_{wi}, %shm_{wi}")
            w.emit(f"%lshr_{wi} = lshr {vty} %a_{wi}, %shm_{wi}")
            w.emit(f"%ashr_{wi} = ashr {vty} %a_{wi}, %shm_{wi}")
            # Also constant shift amount!
            csh = (seed + wi + 1) % ebits
            if csh == 0:
                csh = 1
            csh_vec = "<" + ", ".join(f"{ety} {csh}" for _ in range(lanes)) + ">"
            w.emit(f"%cshl_{wi} = shl {vty} %a_{wi}, {csh_vec}")
            w.emit(f"%clshr_{wi} = lshr {vty} %a_{wi}, {csh_vec}")
            w.emit(f"%cashr_{wi} = ashr {vty} %a_{wi}, {csh_vec}")
            # Combine into 3 stored results per width to keep buffer compact yet exact
            w.emit(f"%m0_{wi} = xor {vty} %add_{wi}, %sub_{wi}")
            w.emit(f"%m1_{wi} = add {vty} %m0_{wi}, %mul_{wi}")
            w.emit(f"%m2_{wi} = xor {vty} %and_{wi}, %or_{wi}")
            w.emit(f"%m3_{wi} = add {vty} %m2_{wi}, %xor_{wi}")
            w.emit(f"%m4_{wi} = xor {vty} %shl_{wi}, %lshr_{wi}")
            w.emit(f"%m5_{wi} = add {vty} %m4_{wi}, %ashr_{wi}")
            w.emit(f"%m6_{wi} = xor {vty} %cshl_{wi}, %clshr_{wi}")
            w.emit(f"%m7_{wi} = xor {vty} %m6_{wi}, %cashr_{wi}")
            w.store(vty, f"%m1_{wi}", nbytes)
            w.store(vty, f"%m3_{wi}", nbytes)
            w.store(vty, f"%m5_{wi}", nbytes)
            w.store(vty, f"%m7_{wi}", nbytes)
        w.emit("ret void")
        fn = f"""define internal void @{name}(ptr %in_a, ptr %in_b, ptr %out) noinline {{
entry:
{w.body()}
}}"""
        return (name, fn, w.off)

    sections.append(build_arith("vtest_arith_128", [
        ("<16 x i8>", 16, 8, 16),
        ("<8 x i16>", 8, 16, 16),
        ("<4 x i32>", 4, 32, 16),
        ("<2 x i64>", 2, 64, 16),
    ]))
    sections.append(build_arith("vtest_arith_256", [
        ("<32 x i8>", 32, 8, 32),
        ("<16 x i16>", 16, 16, 32),
        ("<8 x i32>", 8, 32, 32),
        ("<4 x i64>", 4, 64, 32),
    ]))

    # ------------------------------------------------------------------
    # 2. All 10 icmp predicates across 128-bit & 256-bit (zext + sext)
    # ------------------------------------------------------------------
    w = OutWriter()
    preds = ["eq", "ne", "ugt", "uge", "ult", "ule", "sgt", "sge", "slt", "sle"]
    icmp_widths = [
        ("<16 x i8>", "<16 x i1>", 16),
        ("<8 x i16>", "<8 x i1>", 16),
        ("<4 x i32>", "<4 x i1>", 16),
        ("<2 x i64>", "<2 x i1>", 16),
        ("<32 x i8>", "<32 x i1>", 32),
        ("<16 x i16>", "<16 x i1>", 32),
        ("<8 x i32>", "<8 x i1>", 32),
        ("<4 x i64>", "<4 x i1>", 32),
    ]
    for wi, (vty, mty, nbytes) in enumerate(icmp_widths):
        w.emit(f"%a_{wi} = load {vty}, ptr %in_a, align 1")
        w.emit(f"%b_{wi} = load {vty}, ptr %in_b, align 1")
        # Accumulate distinct weighted contributions for all 10 predicates (both zext & sext)
        # using unique prime multipliers per predicate so NO two predicates can cancel out!
        primes = [3, 5, 7, 11, 13, 17, 19, 23, 29, 31]
        elem_ty = vty.split("x")[1].strip().rstrip(">")
        lanes = int(vty.split("x")[0].strip().lstrip("<"))
        acc_z = "zeroinitializer"
        acc_s = "zeroinitializer"
        for pi, pred in enumerate(preds):
            w.emit(f"%c_{wi}_{pi} = icmp {pred} {vty} %a_{wi}, %b_{wi}")
            w.emit(f"%z_{wi}_{pi} = zext {mty} %c_{wi}_{pi} to {vty}")
            w.emit(f"%s_{wi}_{pi} = sext {mty} %c_{wi}_{pi} to {vty}")
            pvec = "<" + ", ".join(f"{elem_ty} {primes[pi]}" for _ in range(lanes)) + ">"
            w.emit(f"%zm_{wi}_{pi} = mul {vty} %z_{wi}_{pi}, {pvec}")
            w.emit(f"%sm_{wi}_{pi} = mul {vty} %s_{wi}_{pi}, {pvec}")
            if pi == 0:
                acc_z = f"%zm_{wi}_0"
                acc_s = f"%sm_{wi}_0"
            else:
                w.emit(f"%az_{wi}_{pi} = add {vty} {acc_z}, %zm_{wi}_{pi}")
                w.emit(f"%as_{wi}_{pi} = xor {vty} {acc_s}, %sm_{wi}_{pi}")
                acc_z = f"%az_{wi}_{pi}"
                acc_s = f"%as_{wi}_{pi}"
        w.store(vty, acc_z, nbytes)
        w.store(vty, acc_s, nbytes)
    w.emit("ret void")
    sections.append(("vtest_icmp_all10", f"""define internal void @vtest_icmp_all10(ptr %in_a, ptr %in_b, ptr %out) noinline {{
entry:
{w.body()}
}}""", w.off))

    # ------------------------------------------------------------------
    # 3. Select (scalar i1 + vector <N x i1>) across 128-bit & 256-bit
    # ------------------------------------------------------------------
    w = OutWriter()
    w.emit("%scond = call i1 @hide_i1(i1 " + ("true" if (seed % 2 == 0) else "false") + ")")
    w.emit("%ncond = xor i1 %scond, true")
    for wi, (vty, mty, nbytes) in enumerate(icmp_widths):
        w.emit(f"%a_{wi} = load {vty}, ptr %in_a, align 1")
        w.emit(f"%b_{wi} = load {vty}, ptr %in_b, align 1")
        w.emit(f"%c_{wi} = load {vty}, ptr %in_c, align 1")
        # Scalar select: runtime true/false + Blood live-range barrier select i1 true
        w.emit(f"%bar_{wi} = select i1 true, {vty} %a_{wi}, {vty} %a_{wi}")
        w.emit(f"%ss1_{wi} = select i1 %scond, {vty} %bar_{wi}, {vty} %b_{wi}")
        w.emit(f"%ss2_{wi} = select i1 %ncond, {vty} %c_{wi}, {vty} %ss1_{wi}")
        # Vector select from icmp mask AND from trunc mask (using supported trunc-to-i1 widths)
        pred = preds[(seed + wi) % len(preds)]
        w.emit(f"%mk1_{wi} = icmp {pred} {vty} %a_{wi}, %b_{wi}")
        w.emit(f"%vs1_{wi} = select {mty} %mk1_{wi}, {vty} %a_{wi}, {vty} %c_{wi}")
        trunc_src_map = {
            "<16 x i16>": "<16 x i8>",
            "<8 x i32>": "<8 x i16>",
            "<4 x i64>": "<4 x i32>",
        }
        if vty in trunc_src_map:
            tsrc_ty = trunc_src_map[vty]
            w.emit(f"%tsrc_{wi} = load {tsrc_ty}, ptr %in_c, align 1")
            w.emit(f"%mk2_{wi} = trunc {tsrc_ty} %tsrc_{wi} to {mty}")
        else:
            w.emit(f"%mk2_{wi} = trunc {vty} %c_{wi} to {mty}")
        w.emit(f"%vs2_{wi} = select {mty} %mk2_{wi}, {vty} %vs1_{wi}, {vty} %ss2_{wi}")
        w.store(vty, f"%ss2_{wi}", nbytes)
        w.store(vty, f"%vs2_{wi}", nbytes)
    # Also scalar select i1 on <4 x i8>, <2 x double>, and <64 x i8> (100% corpus coverage)
    w.emit("%s4_a = load <4 x i8>, ptr %in_a, align 1")
    w.emit("%s4_b = load <4 x i8>, ptr %in_b, align 1")
    w.emit("%s4_r = select i1 %scond, <4 x i8> %s4_a, <4 x i8> %s4_b")
    w.store("<4 x i8>", "%s4_r", 4)
    w.emit("%s64_a = load <64 x i8>, ptr %in_a, align 1")
    w.emit("%s64_b = load <64 x i8>, ptr %in_b, align 1")
    w.emit("%s64_r = select i1 %scond, <64 x i8> %s64_a, <64 x i8> %s64_b")
    w.store("<64 x i8>", "%s64_r", 64)
    w.emit("ret void")
    sections.append(("vtest_select", f"""define internal void @vtest_select(ptr %in_a, ptr %in_b, ptr %in_c, ptr %out) noinline {{
entry:
{w.body()}
}}""", w.off))

    # ------------------------------------------------------------------
    # 4. Widen (zext/sext 8->16, 16->32, 32->64 + 512-bit madd) & Narrow (trunc + to <N x i1>)
    # ------------------------------------------------------------------
    w = OutWriter()
    widen_pairs = [
        ("<8 x i8>", "<8 x i16>", 16),
        ("<16 x i8>", "<16 x i16>", 32),
        ("<4 x i16>", "<4 x i32>", 16),
        ("<8 x i16>", "<8 x i32>", 32),
        ("<2 x i32>", "<2 x i64>", 16),
        ("<4 x i32>", "<4 x i64>", 32),
    ]
    for idx, (src_ty, dst_ty, dst_bytes) in enumerate(widen_pairs):
        w.emit(f"%ws_{idx} = load {src_ty}, ptr %in_a, align 1")
        w.emit(f"%wz_{idx} = zext {src_ty} %ws_{idx} to {dst_ty}")
        w.emit(f"%wx_{idx} = sext {src_ty} %ws_{idx} to {dst_ty}")
        w.store(dst_ty, f"%wz_{idx}", dst_bytes)
        w.store(dst_ty, f"%wx_{idx}", dst_bytes)

    # 512-bit madd: sext <16 x i16> -> <16 x i32>, mul <16 x i32>, even/odd shuffle -> <8 x i32>, add!
    w.emit("%madd_a16 = load <16 x i16>, ptr %in_a, align 1")
    w.emit("%madd_b16 = load <16 x i16>, ptr %in_b, align 1")
    w.emit("%madd_a32 = sext <16 x i16> %madd_a16 to <16 x i32>")
    w.emit("%madd_b32 = sext <16 x i16> %madd_b16 to <16 x i32>")
    w.emit("%madd_prod = mul <16 x i32> %madd_a32, %madd_b32")
    w.emit("%madd_even = shufflevector <16 x i32> %madd_prod, <16 x i32> poison, <8 x i32> <i32 0, i32 2, i32 4, i32 6, i32 8, i32 10, i32 12, i32 14>")
    w.emit("%madd_odd = shufflevector <16 x i32> %madd_prod, <16 x i32> poison, <8 x i32> <i32 1, i32 3, i32 5, i32 7, i32 9, i32 11, i32 13, i32 15>")
    w.emit("%madd_sum = add <8 x i32> %madd_even, %madd_odd")
    w.store("<8 x i32>", "%madd_sum", 32)
    # Also zext <16 x i16> -> <16 x i32> low/high extract!
    w.emit("%z512 = zext <16 x i16> %madd_a16 to <16 x i32>")
    w.emit("%z512_lo = shufflevector <16 x i32> %z512, <16 x i32> poison, <8 x i32> <i32 0, i32 1, i32 2, i32 3, i32 4, i32 5, i32 6, i32 7>")
    w.emit("%z512_hi = shufflevector <16 x i32> %z512, <16 x i32> poison, <8 x i32> <i32 8, i32 9, i32 10, i32 11, i32 12, i32 13, i32 14, i32 15>")
    w.emit("%z512_mix = xor <8 x i32> %z512_lo, %z512_hi")
    w.store("<8 x i32>", "%z512_mix", 32)

    # Narrowing trunc: 16->8, 32->16, 64->32
    narrow_pairs = [
        ("<8 x i16>", "<8 x i8>", 8),
        ("<16 x i16>", "<16 x i8>", 16),
        ("<4 x i32>", "<4 x i16>", 8),
        ("<8 x i32>", "<8 x i16>", 16),
        ("<2 x i64>", "<2 x i32>", 8),
        ("<4 x i64>", "<4 x i32>", 16),
    ]
    for idx, (src_ty, dst_ty, dst_bytes) in enumerate(narrow_pairs):
        w.emit(f"%ns_{idx} = load {src_ty}, ptr %in_b, align 1")
        w.emit(f"%nt_{idx} = trunc {src_ty} %ns_{idx} to {dst_ty}")
        w.store(dst_ty, f"%nt_{idx}", dst_bytes)

    # trunc ... to <N x i1> with high-bit non-bool bytes (0x02, 0x80, 0xFE, 0xFF)!
    trunc_i1_cases = [
        ("<4 x i8>", "<4 x i1>", 4),
        ("<8 x i8>", "<8 x i1>", 8),
        ("<16 x i8>", "<16 x i1>", 16),
        ("<32 x i8>", "<32 x i1>", 32),
        ("<8 x i16>", "<8 x i1>", 16),
        ("<4 x i32>", "<4 x i1>", 16),
        ("<2 x i64>", "<2 x i1>", 16),
    ]
    for idx, (src_ty, mty, nbytes) in enumerate(trunc_i1_cases):
        w.emit(f"%ti_s_{idx} = load {src_ty}, ptr %in_a, align 1")
        w.emit(f"%ti_m_{idx} = trunc {src_ty} %ti_s_{idx} to {mty}")
        w.emit(f"%ti_z_{idx} = zext {mty} %ti_m_{idx} to {src_ty}")
        w.emit(f"%ti_x_{idx} = sext {mty} %ti_m_{idx} to {src_ty}")
        w.emit(f"%ti_r_{idx} = xor {src_ty} %ti_z_{idx}, %ti_x_{idx}")
        w.store(src_ty, f"%ti_r_{idx}", nbytes)

    # Corpus pattern: icmp eq <4 x i32> -> zext <4 x i1> -> <4 x i8> -> trunc <4 x i8> -> <4 x i1> -> bitcast to i4!
    w.emit("%b4_a = load <4 x i32>, ptr %in_a, align 1")
    w.emit("%b4_b = load <4 x i32>, ptr %in_b, align 1")
    w.emit("%b4_c = icmp eq <4 x i32> %b4_a, %b4_b")
    w.emit("%b4_z = zext <4 x i1> %b4_c to <4 x i8>")
    w.emit("%b4_t = trunc <4 x i8> %b4_z to <4 x i1>")
    w.emit("%b4_i4 = bitcast <4 x i1> %b4_t to i4")
    w.emit("%b4_i32 = zext i4 %b4_i4 to i32")
    w.store("i32", "%b4_i32", 4)
    w.emit("ret void")
    sections.append(("vtest_widen_narrow", f"""define internal void @vtest_widen_narrow(ptr %in_a, ptr %in_b, ptr %out) noinline {{
entry:
{w.body()}
}}""", w.off))

    # ------------------------------------------------------------------
    # 5. Mismatched-width mask conversions (icmp/trunc width != zext/sext/select width!)
    # ------------------------------------------------------------------
    w = OutWriter()
    # icmp <8 x i8> -> zext/sext <8 x i16> and <8 x i32>
    w.emit("%mm_a8 = load <8 x i8>, ptr %in_a, align 1")
    w.emit("%mm_b8 = load <8 x i8>, ptr %in_b, align 1")
    w.emit("%mm_c8 = icmp ult <8 x i8> %mm_a8, %mm_b8")
    w.emit("%mm_z8_16 = zext <8 x i1> %mm_c8 to <8 x i16>")
    w.emit("%mm_s8_16 = sext <8 x i1> %mm_c8 to <8 x i16>")
    w.emit("%mm_z8_32 = zext <8 x i1> %mm_c8 to <8 x i32>")
    w.emit("%mm_s8_32 = sext <8 x i1> %mm_c8 to <8 x i32>")
    w.store("<8 x i16>", "%mm_z8_16", 16)
    w.store("<8 x i16>", "%mm_s8_16", 16)
    w.store("<8 x i32>", "%mm_z8_32", 32)
    w.store("<8 x i32>", "%mm_s8_32", 32)

    # icmp <4 x i32> -> zext/sext <4 x i8>, <4 x i16>, <4 x i64>
    w.emit("%mm_a4 = load <4 x i32>, ptr %in_a, align 1")
    w.emit("%mm_b4 = load <4 x i32>, ptr %in_b, align 1")
    w.emit("%mm_c4 = icmp sgt <4 x i32> %mm_a4, %mm_b4")
    w.emit("%mm_z4_8 = zext <4 x i1> %mm_c4 to <4 x i8>")
    w.emit("%mm_s4_8 = sext <4 x i1> %mm_c4 to <4 x i8>")
    w.emit("%mm_z4_16 = zext <4 x i1> %mm_c4 to <4 x i16>")
    w.emit("%mm_z4_64 = zext <4 x i1> %mm_c4 to <4 x i64>")
    w.emit("%mm_s4_64 = sext <4 x i1> %mm_c4 to <4 x i64>")
    w.store("<4 x i8>", "%mm_z4_8", 4)
    w.store("<4 x i8>", "%mm_s4_8", 4)
    w.store("<4 x i16>", "%mm_z4_16", 8)
    w.store("<4 x i64>", "%mm_z4_64", 32)
    w.store("<4 x i64>", "%mm_s4_64", 32)

    # trunc <16 x i8> to <16 x i1> -> select <16 x i16> (and icmp <16 x i8> -> zext/sext <16 x i16>)
    w.emit("%mm_a16 = load <16 x i8>, ptr %in_a, align 1")
    w.emit("%mm_b16 = load <16 x i8>, ptr %in_b, align 1")
    w.emit("%mm_x16 = load <16 x i16>, ptr %in_a, align 1")
    w.emit("%mm_y16 = load <16 x i16>, ptr %in_b, align 1")
    w.emit("%mm_t16 = trunc <16 x i8> %mm_a16 to <16 x i1>")
    w.emit("%mm_sel16 = select <16 x i1> %mm_t16, <16 x i16> %mm_x16, <16 x i16> %mm_y16")
    w.emit("%mm_c16 = icmp ne <16 x i8> %mm_a16, %mm_b16")
    w.emit("%mm_z16_16 = zext <16 x i1> %mm_c16 to <16 x i16>")
    w.emit("%mm_s16_16 = sext <16 x i1> %mm_c16 to <16 x i16>")
    w.emit("%mm_c16w = icmp slt <16 x i16> %mm_x16, %mm_y16")
    w.emit("%mm_z16_8 = zext <16 x i1> %mm_c16w to <16 x i8>")
    w.emit("%mm_s16_8 = sext <16 x i1> %mm_c16w to <16 x i8>")
    w.store("<16 x i16>", "%mm_sel16", 32)
    w.store("<16 x i16>", "%mm_z16_16", 32)
    w.store("<16 x i16>", "%mm_s16_16", 32)
    w.store("<16 x i8>", "%mm_z16_8", 16)
    w.store("<16 x i8>", "%mm_s16_8", 16)

    # trunc <8 x i16> to <8 x i1> -> select <8 x i32> (and icmp <8 x i32> -> select <8 x i16>)
    w.emit("%mm_a8w = load <8 x i32>, ptr %in_a, align 1")
    w.emit("%mm_b8w = load <8 x i32>, ptr %in_b, align 1")
    w.emit("%mm_u8_16 = load <8 x i16>, ptr %in_a, align 1")
    w.emit("%mm_v8_16 = load <8 x i16>, ptr %in_b, align 1")
    w.emit("%mm_t8h = trunc <8 x i16> %mm_u8_16 to <8 x i1>")
    w.emit("%mm_sel8w = select <8 x i1> %mm_t8h, <8 x i32> %mm_a8w, <8 x i32> %mm_b8w")
    w.emit("%mm_c8w = icmp ugt <8 x i32> %mm_a8w, %mm_b8w")
    w.emit("%mm_sel8 = select <8 x i1> %mm_c8w, <8 x i16> %mm_u8_16, <8 x i16> %mm_v8_16")
    w.store("<8 x i32>", "%mm_sel8w", 32)
    w.store("<8 x i16>", "%mm_sel8", 16)

    # icmp <4 x i64> -> zext <4 x i8> -> trunc <4 x i1> -> select <4 x i32>
    w.emit("%mm_q4a = load <4 x i64>, ptr %in_a, align 1")
    w.emit("%mm_q4b = load <4 x i64>, ptr %in_b, align 1")
    w.emit("%mm_q4c = icmp uge <4 x i64> %mm_q4a, %mm_q4b")
    w.emit("%mm_q4z = zext <4 x i1> %mm_q4c to <4 x i8>")
    w.emit("%mm_q4t = trunc <4 x i8> %mm_q4z to <4 x i1>")
    w.emit("%mm_q4sel = select <4 x i1> %mm_q4t, <4 x i32> %mm_a4, <4 x i32> %mm_b4")
    w.store("<4 x i32>", "%mm_q4sel", 16)
    w.emit("ret void")
    sections.append(("vtest_mismatched_masks", f"""define internal void @vtest_mismatched_masks(ptr %in_a, ptr %in_b, ptr %out) noinline {{
entry:
{w.body()}
}}""", w.off))

    # ------------------------------------------------------------------
    # 6. Same-source casts through bitcast + <2 x double> / freeze
    # ------------------------------------------------------------------
    w = OutWriter()
    # 128-bit single source cast to 4 distinct types & all used simultaneously!
    w.emit("%src16 = load <16 x i8>, ptr %in_a, align 1")
    w.emit("%bc_8x16 = bitcast <16 x i8> %src16 to <8 x i16>")
    w.emit("%bc_4x32 = bitcast <16 x i8> %src16 to <4 x i32>")
    w.emit("%bc_2x64 = bitcast <16 x i8> %src16 to <2 x i64>")
    w.emit("%bc_i128 = bitcast <2 x i64> %bc_2x64 to i128")
    w.emit("%bc_back = bitcast <2 x i64> %bc_2x64 to <16 x i8>")
    w.emit("%u_16 = add <16 x i8> %src16, %bc_back")
    w.emit("%u_8x16_sh = lshr <8 x i16> %bc_8x16, <i16 4, i16 4, i16 4, i16 4, i16 4, i16 4, i16 4, i16 4>")
    w.emit("%u_8x8 = trunc <8 x i16> %u_8x16_sh to <8 x i8>")
    w.emit("%u_8x8_fr = freeze <8 x i8> %u_8x8")
    w.emit("%u_i64 = bitcast <8 x i8> %u_8x8_fr to i64")
    w.emit("%u_4x32 = add <4 x i32> %bc_4x32, <i32 1, i32 2, i32 3, i32 4>")
    w.emit("%u_i128_sh = lshr i128 %bc_i128, 17")
    w.emit("%u_i128_lo = trunc i128 %u_i128_sh to i64")
    w.store("<16 x i8>", "%u_16", 16)
    w.store("i64", "%u_i64", 8)
    w.store("<4 x i32>", "%u_4x32", 16)
    w.store("i64", "%u_i128_lo", 8)

    # 256-bit single source cast to 3 distinct types & all used simultaneously!
    w.emit("%src32 = load <32 x i8>, ptr %in_b, align 1")
    w.emit("%bc2_16x16 = bitcast <32 x i8> %src32 to <16 x i16>")
    w.emit("%bc2_8x32 = bitcast <32 x i8> %src32 to <8 x i32>")
    w.emit("%bc2_4x64 = bitcast <32 x i8> %src32 to <4 x i64>")
    w.emit("%u2_16 = add <16 x i16> %bc2_16x16, <i16 1, i16 2, i16 3, i16 4, i16 5, i16 6, i16 7, i16 8, i16 9, i16 10, i16 11, i16 12, i16 13, i16 14, i16 15, i16 16>")
    w.emit("%u2_32 = xor <8 x i32> %bc2_8x32, <i32 11, i32 22, i32 33, i32 44, i32 55, i32 66, i32 77, i32 88>")
    w.emit("%u2_64 = sub <4 x i64> %bc2_4x64, <i64 7, i64 13, i64 19, i64 23>")
    w.store("<16 x i16>", "%u2_16", 32)
    w.store("<8 x i32>", "%u2_32", 32)
    w.store("<4 x i64>", "%u2_64", 32)

    # <2 x double> ops + llvm.fma.v2f64 (from macro_ir)
    d0 = f64_llvm_hex(round(rng.uniform(-10.0, 10.0), 2))
    d1 = f64_llvm_hex(round(rng.uniform(-10.0, 10.0), 2))
    d2 = f64_llvm_hex(round(rng.uniform(-5.0, 5.0), 2))
    d3 = f64_llvm_hex(round(rng.uniform(-5.0, 5.0), 2))
    w.emit(f"%dp = alloca <2 x double>, align 16")
    w.emit(f"store <2 x double> <double {d0}, double {d1}>, ptr %dp, align 16")
    w.emit(f"%dv0 = load <2 x double>, ptr %dp, align 16")
    w.emit(f"%dv1 = insertelement <2 x double> %dv0, double {d2}, i32 1")
    w.emit(f"%dv2 = shufflevector <2 x double> %dv0, <2 x double> %dv1, <2 x i32> <i32 1, i32 2>")
    w.emit(f"%dcond = call i1 @hide_i1(i1 true)")
    w.emit(f"%dv2s = select i1 %dcond, <2 x double> %dv2, <2 x double> %dv1")
    w.emit(f"%dv3 = call <2 x double> @llvm.fma.v2f64(<2 x double> %dv0, <2 x double> %dv2s, <2 x double> <double {d2}, double {d3}>)")
    w.emit(f"%de0 = extractelement <2 x double> %dv3, i32 0")
    w.emit(f"%de1 = extractelement <2 x double> %dv3, i32 1")
    w.emit(f"%du0 = bitcast double %de0 to i64")
    w.emit(f"%du1 = bitcast double %de1 to i64")
    w.store("i64", "%du0", 8)
    w.store("i64", "%du1", 8)
    w.emit("%q2_e0 = extractelement <2 x i64> %bc_2x64, i32 0")
    w.emit("%q2_e1 = extractelement <2 x i64> %bc_2x64, i32 1")
    w.store("i64", "%q2_e0", 8)
    w.store("i64", "%q2_e1", 8)

    # Same-source <4 x float> and <2 x double> fadd/fcmp through bitcast in the SAME block
    # (directly tests GVN INST_V128_F32 vs F64 separation!)
    w.emit("%pfa = call ptr @hide_ptr(ptr @g_fp_a)")
    w.emit("%pfb = call ptr @hide_ptr(ptr @g_fp_b)")
    w.emit("%fp_raw_a = load <16 x i8>, ptr %pfa, align 16")
    w.emit("%fp_raw_b = load <16 x i8>, ptr %pfb, align 16")
    w.emit("%fa = bitcast <16 x i8> %fp_raw_a to <4 x float>")
    w.emit("%fb = bitcast <16 x i8> %fp_raw_b to <4 x float>")
    w.emit("%da = bitcast <16 x i8> %fp_raw_a to <2 x double>")
    w.emit("%db = bitcast <16 x i8> %fp_raw_b to <2 x double>")
    w.emit("%fadd_f32 = fadd <4 x float> %fa, %fb")
    w.emit("%fadd_f64 = fadd <2 x double> %da, %db")
    w.emit("%fcmp_f32_lt = fcmp olt <4 x float> %fa, %fb")
    w.emit("%fcmp_f64_lt = fcmp olt <2 x double> %da, %db")
    w.emit("%fcmp_f32_ge = fcmp oge <4 x float> %fa, %fb")
    w.emit("%fcmp_f64_ge = fcmp oge <2 x double> %da, %db")
    w.emit("%fcmp_f32_lt_i = sext <4 x i1> %fcmp_f32_lt to <4 x i32>")
    w.emit("%fcmp_f64_lt_i = sext <2 x i1> %fcmp_f64_lt to <2 x i64>")
    w.emit("%fcmp_f32_ge_i = zext <4 x i1> %fcmp_f32_ge to <4 x i32>")
    w.emit("%fcmp_f64_ge_i = zext <2 x i1> %fcmp_f64_ge to <2 x i64>")
    w.store("<4 x float>", "%fadd_f32", 16)
    w.store("<2 x double>", "%fadd_f64", 16)
    w.store("<4 x i32>", "%fcmp_f32_lt_i", 16)
    w.store("<2 x i64>", "%fcmp_f64_lt_i", 16)
    w.store("<4 x i32>", "%fcmp_f32_ge_i", 16)
    w.store("<2 x i64>", "%fcmp_f64_ge_i", 16)
    w.emit("ret void")
    sections.append(("vtest_bitcast_samesrc", f"""define internal void @vtest_bitcast_samesrc(ptr %in_a, ptr %in_b, ptr %out) noinline {{
entry:
{w.body()}
}}""", w.off))

    # ------------------------------------------------------------------
    # 7. Shufflevector (splat, lo/hi extract, concat, reverse, interleaved, random)
    #    + insertelement/extractelement (const & dynamic) + <64 x i8> corpus ops
    # ------------------------------------------------------------------
    w = OutWriter()
    w.emit(f"%dyn_i = call i32 @hide_i32(i32 {rng.randint(0, 100)})")
    # Splat across 128-bit & 256-bit
    w.emit("%sb = load i8, ptr %in_a, align 1")
    w.emit("%sh = load i16, ptr %in_a, align 1")
    w.emit("%sw = load i32, ptr %in_a, align 1")
    w.emit("%sq = load i64, ptr %in_a, align 1")
    for s_ty, vty, nbytes, sv in [
        ("i8", "<16 x i8>", 16, "%sb"), ("i8", "<32 x i8>", 32, "%sb"),
        ("i16", "<8 x i16>", 16, "%sh"), ("i16", "<16 x i16>", 32, "%sh"),
        ("i32", "<4 x i32>", 16, "%sw"), ("i32", "<8 x i32>", 32, "%sw"),
        ("i64", "<2 x i64>", 16, "%sq"), ("i64", "<4 x i64>", 32, "%sq"),
    ]:
        lanes = int(vty.split("x")[0].lstrip("<").strip())
        tag = f"sp_{lanes}_{s_ty}"
        w.emit(f"%{tag}_i = insertelement {vty} poison, {s_ty} {sv}, i32 0")
        w.emit(f"%{tag}_v = shufflevector {vty} %{tag}_i, {vty} poison, <{lanes} x i32> zeroinitializer")
        w.store(vty, f"%{tag}_v", nbytes)

    # Low/high half extract + concat + reverse + interleaved zip/unzip
    w.emit("%v32_a = load <32 x i8>, ptr %in_a, align 1")
    w.emit("%v32_b = load <32 x i8>, ptr %in_b, align 1")
    w.emit(f"%v32_lo = shufflevector <32 x i8> %v32_a, <32 x i8> poison, <16 x i32> {_i32_mask_lit(range(0, 16))}")
    w.emit(f"%v32_hi = shufflevector <32 x i8> %v32_a, <32 x i8> poison, <16 x i32> {_i32_mask_lit(range(16, 32))}")
    w.emit(f"%v32_cat = shufflevector <16 x i8> %v32_hi, <16 x i8> %v32_lo, <32 x i32> {_i32_mask_lit(range(0, 32))}")
    w.emit(f"%v32_rev = shufflevector <32 x i8> %v32_a, <32 x i8> poison, <32 x i32> {_i32_mask_lit(range(31, -1, -1))}")
    w.emit(f"%v16_rev = shufflevector <16 x i8> %v32_lo, <16 x i8> poison, <16 x i32> {_i32_mask_lit(range(15, -1, -1))}")
    zip16 = [x for i in range(8) for x in (i, 16 + i)]
    unzip16 = list(range(0, 32, 2))
    rand16 = [rng.randint(0, 31) for _ in range(16)]
    rand32 = [rng.randint(0, 63) for _ in range(32)]
    w.emit(f"%v16_zip = shufflevector <16 x i8> %v32_lo, <16 x i8> %v32_hi, <16 x i32> {_i32_mask_lit(zip16)}")
    w.emit(f"%v16_unz = shufflevector <16 x i8> %v32_lo, <16 x i8> %v32_hi, <16 x i32> {_i32_mask_lit(unzip16)}")
    w.emit(f"%v16_rnd = shufflevector <16 x i8> %v32_lo, <16 x i8> %v32_hi, <16 x i32> {_i32_mask_lit(rand16)}")
    w.emit(f"%v32_rnd = shufflevector <32 x i8> %v32_a, <32 x i8> %v32_b, <32 x i32> {_i32_mask_lit(rand32)}")
    # Sub-16B two-input concat shufflevector: <8 x i8> + <8 x i8> -> <16 x i8> (with distinct bytes in %a and %b!)
    w.emit("%s8_pa = getelementptr inbounds i8, ptr %in_a, i64 16")
    w.emit("%s8_pb = getelementptr inbounds i8, ptr %in_b, i64 24")
    w.emit("%s8_a = load <8 x i8>, ptr %s8_pa, align 1")
    w.emit("%s8_b = load <8 x i8>, ptr %s8_pb, align 1")
    w.emit(f"%s8_cat = shufflevector <8 x i8> %s8_a, <8 x i8> %s8_b, <16 x i32> {_i32_mask_lit(range(0, 16))}")
    w.emit(f"%s8_cat_sw = shufflevector <8 x i8> %s8_b, <8 x i8> %s8_a, <16 x i32> {_i32_mask_lit(range(0, 16))}")
    s8_zip = [x for i in range(8) for x in (i, 8 + i)]
    w.emit(f"%s8_zip = shufflevector <8 x i8> %s8_a, <8 x i8> %s8_b, <16 x i32> {_i32_mask_lit(s8_zip)}")
    w.store("<32 x i8>", "%v32_cat", 32)
    w.store("<32 x i8>", "%v32_rev", 32)
    w.store("<16 x i8>", "%v16_rev", 16)
    w.store("<16 x i8>", "%v16_zip", 16)
    w.store("<16 x i8>", "%v16_unz", 16)
    w.store("<16 x i8>", "%v16_rnd", 16)
    w.store("<32 x i8>", "%v32_rnd", 32)
    w.store("<16 x i8>", "%s8_cat", 16)
    w.store("<16 x i8>", "%s8_cat_sw", 16)
    w.store("<16 x i8>", "%s8_zip", 16)

    # 16-bit, 32-bit, 64-bit lo/hi extract, concat, reverse, interleaved
    w.emit("%v8w_a = load <8 x i32>, ptr %in_a, align 1")
    w.emit("%v8w_b = load <8 x i32>, ptr %in_b, align 1")
    w.emit("%v4w_lo = shufflevector <8 x i32> %v8w_a, <8 x i32> poison, <4 x i32> <i32 0, i32 1, i32 2, i32 3>")
    w.emit("%v4w_hi = shufflevector <8 x i32> %v8w_a, <8 x i32> poison, <4 x i32> <i32 4, i32 5, i32 6, i32 7>")
    w.emit("%v8w_cat = shufflevector <4 x i32> %v4w_hi, <4 x i32> %v4w_lo, <8 x i32> <i32 0, i32 1, i32 2, i32 3, i32 4, i32 5, i32 6, i32 7>")
    w.emit("%v8w_int = shufflevector <8 x i32> %v8w_a, <8 x i32> %v8w_b, <8 x i32> <i32 0, i32 8, i32 2, i32 10, i32 5, i32 13, i32 7, i32 15>")
    w.emit("%v4w_rev = shufflevector <4 x i32> %v4w_lo, <4 x i32> poison, <4 x i32> <i32 3, i32 2, i32 1, i32 0>")
    w.store("<8 x i32>", "%v8w_cat", 32)
    w.store("<8 x i32>", "%v8w_int", 32)
    w.store("<4 x i32>", "%v4w_rev", 16)

    w.emit("%v4q_a = load <4 x i64>, ptr %in_a, align 1")
    w.emit("%v2q_lo = shufflevector <4 x i64> %v4q_a, <4 x i64> poison, <2 x i32> <i32 0, i32 1>")
    w.emit("%v2q_hi = shufflevector <4 x i64> %v4q_a, <4 x i64> poison, <2 x i32> <i32 2, i32 3>")
    w.emit("%v2q_rev = shufflevector <2 x i64> %v2q_lo, <2 x i64> poison, <2 x i32> <i32 1, i32 0>")
    w.emit("%v4q_cat = shufflevector <2 x i64> %v2q_hi, <2 x i64> %v2q_rev, <4 x i32> <i32 0, i32 1, i32 2, i32 3>")
    w.store("<4 x i64>", "%v4q_cat", 32)

    # Constant & dynamic insertelement / extractelement across 128-bit & 256-bit
    w.emit("%idx16 = and i32 %dyn_i, 15")
    w.emit("%idx32 = and i32 %dyn_i, 31")
    w.emit("%idx8 = and i32 %dyn_i, 7")
    w.emit("%idx4 = and i32 %dyn_i, 3")
    w.emit("%ie_16c = insertelement <16 x i8> %v32_lo, i8 -55, i32 13")
    w.emit("%ie_16d = insertelement <16 x i8> %ie_16c, i8 %sb, i32 %idx16")
    w.emit("%ee_16d = extractelement <16 x i8> %ie_16d, i32 %idx16")
    w.emit("%ee_16c = extractelement <16 x i8> %ie_16d, i32 15")
    w.emit("%ie_32d = insertelement <32 x i8> %v32_a, i8 %ee_16c, i32 %idx32")
    w.emit("%ee_32d = extractelement <32 x i8> %ie_32d, i32 %idx32")
    w.emit("%ie_8wd = insertelement <8 x i32> %v8w_a, i32 %sw, i32 %idx8")
    w.emit("%ee_8wd = extractelement <8 x i32> %ie_8wd, i32 %idx8")
    w.emit("%ee_8wc = extractelement <8 x i32> %ie_8wd, i32 7")
    w.emit("%ie_4qd = insertelement <4 x i64> %v4q_a, i64 %sq, i32 %idx4")
    w.emit("%ee_4qd = extractelement <4 x i64> %ie_4qd, i32 %idx4")
    w.store("<16 x i8>", "%ie_16d", 16)
    w.store("<32 x i8>", "%ie_32d", 32)
    w.store("i8", "%ee_16d", 1)
    w.store("i8", "%ee_32d", 1)
    w.store("i32", "%ee_8wd", 4)
    w.store("i32", "%ee_8wc", 4)
    w.store("i64", "%ee_4qd", 8)

    # <64 x i8> corpus ops (load, splat, icmp ne, zext, and, trunc, sext, 4x 16B shuffle extract)
    w.emit("%v64_a = load <64 x i8>, ptr %in_a, align 1")
    w.emit("%v64_si = insertelement <64 x i8> poison, i8 %sb, i32 0")
    w.emit("%v64_sp = shufflevector <64 x i8> %v64_si, <64 x i8> poison, <64 x i32> zeroinitializer")
    w.emit("%v64_ne = icmp ne <64 x i8> %v64_a, %v64_sp")
    w.emit("%v64_z = zext <64 x i1> %v64_ne to <64 x i8>")
    w.emit("%v64_t = trunc <64 x i8> %v64_z to <64 x i1>")
    w.emit("%v64_s = sext <64 x i1> %v64_t to <64 x i8>")
    w.emit("%v64_and = and <64 x i8> %v64_a, %v64_s")
    for qi in range(4):
        w.emit(f"%v64_q{qi} = shufflevector <64 x i8> %v64_and, <64 x i8> poison, <16 x i32> {_i32_mask_lit(range(qi * 16, (qi + 1) * 16))}")
        w.store("<16 x i8>", f"%v64_q{qi}", 16)
    w.emit("ret void")
    sections.append(("vtest_shuffle_ins_ext", f"""define internal void @vtest_shuffle_ins_ext(ptr %in_a, ptr %in_b, ptr %out) noinline {{
entry:
{w.body()}
}}""", w.off))

    # ------------------------------------------------------------------
    # 8. Vector Intrinsics: uadd.sat, usub.sat, vector.reduce.{add,or},
    #    pmull64, addp.v16i8, tbl1.v16i8, fshr.v4i32 (0,1,7,16,31,32,48),
    #    bswap.v4i32, sha256{h,h2,su0,su1}
    # ------------------------------------------------------------------
    w = OutWriter()
    w.emit("%i16_a = load <16 x i8>, ptr %in_a, align 1")
    w.emit("%i16_b = load <16 x i8>, ptr %in_b, align 1")
    w.emit("%i32_a = load <32 x i8>, ptr %in_a, align 1")
    w.emit("%i32_b = load <32 x i8>, ptr %in_b, align 1")
    # Saturating arithmetic
    w.emit("%ua16 = call <16 x i8> @llvm.uadd.sat.v16i8(<16 x i8> %i16_a, <16 x i8> %i16_b)")
    w.emit("%us16 = call <16 x i8> @llvm.usub.sat.v16i8(<16 x i8> %i16_a, <16 x i8> %i16_b)")
    w.emit("%ua32 = call <32 x i8> @llvm.uadd.sat.v32i8(<32 x i8> %i32_a, <32 x i8> %i32_b)")
    w.emit("%us32 = call <32 x i8> @llvm.usub.sat.v32i8(<32 x i8> %i32_a, <32 x i8> %i32_b)")
    w.store("<16 x i8>", "%ua16", 16)
    w.store("<16 x i8>", "%us16", 16)
    w.store("<32 x i8>", "%ua32", 32)
    w.store("<32 x i8>", "%us32", 32)

    # vector.reduce.add & vector.reduce.or
    w.emit("%r_h8 = load <8 x i16>, ptr %in_a, align 1")
    w.emit("%r_h16 = load <16 x i16>, ptr %in_a, align 1")
    w.emit("%r_w4 = load <4 x i32>, ptr %in_a, align 1")
    w.emit("%r_w8 = load <8 x i32>, ptr %in_a, align 1")
    w.emit("%r_q2 = load <2 x i64>, ptr %in_a, align 1")
    w.emit("%r_q4 = load <4 x i64>, ptr %in_a, align 1")
    w.emit("%ra_b16 = call i8 @llvm.vector.reduce.add.v16i8(<16 x i8> %i16_a)")
    w.emit("%ra_h8 = call i16 @llvm.vector.reduce.add.v8i16(<8 x i16> %r_h8)")
    w.emit("%ra_h16 = call i16 @llvm.vector.reduce.add.v16i16(<16 x i16> %r_h16)")
    w.emit("%ra_w4 = call i32 @llvm.vector.reduce.add.v4i32(<4 x i32> %r_w4)")
    w.emit("%ra_w8 = call i32 @llvm.vector.reduce.add.v8i32(<8 x i32> %r_w8)")
    w.emit("%ra_q2 = call i64 @llvm.vector.reduce.add.v2i64(<2 x i64> %r_q2)")
    w.emit("%ra_q4 = call i64 @llvm.vector.reduce.add.v4i64(<4 x i64> %r_q4)")
    w.emit("%ro_b16 = call i8 @llvm.vector.reduce.or.v16i8(<16 x i8> %i16_a)")
    w.emit("%ro_b32 = call i8 @llvm.vector.reduce.or.v32i8(<32 x i8> %i32_a)")
    w.emit("%ro_h8 = call i16 @llvm.vector.reduce.or.v8i16(<8 x i16> %r_h8)")
    w.emit("%ro_w4 = call i32 @llvm.vector.reduce.or.v4i32(<4 x i32> %r_w4)")
    w.emit("%ro_w8 = call i32 @llvm.vector.reduce.or.v8i32(<8 x i32> %r_w8)")
    w.emit("%ro_q2 = call i64 @llvm.vector.reduce.or.v2i64(<2 x i64> %r_q2)")
    w.store("i8", "%ra_b16", 1)
    w.store("i16", "%ra_h8", 2)
    w.store("i16", "%ra_h16", 2)
    w.store("i32", "%ra_w4", 4)
    w.store("i32", "%ra_w8", 4)
    w.store("i64", "%ra_q2", 8)
    w.store("i64", "%ra_q4", 8)
    w.store("i8", "%ro_b16", 1)
    w.store("i8", "%ro_b32", 1)
    w.store("i16", "%ro_h8", 2)
    w.store("i32", "%ro_w4", 4)
    w.store("i32", "%ro_w8", 4)
    w.store("i64", "%ro_q2", 8)

    # pmull64 (3 distinct pairs including high-bit & asymmetric)
    pm_pairs = [
        (0x8000000000000001, 0xFFFFFFFFFFFFFFFF),
        (u64_rand(rng), u64_rand(rng)),
        (0x0123456789ABCDEF ^ seed, 0xFEDCBA9876543210),
    ]
    for pi, (pa, pb) in enumerate(pm_pairs):
        w.emit(f"%pma_{pi} = call i64 @hide_i64(i64 {s64_hex_or_dec(pa)})")
        w.emit(f"%pmb_{pi} = call i64 @hide_i64(i64 {s64_hex_or_dec(pb)})")
        w.emit(f"%pmr_{pi} = call <16 x i8> @llvm.aarch64.neon.pmull64(i64 %pma_{pi}, i64 %pmb_{pi})")
        w.store("<16 x i8>", f"%pmr_{pi}", 16)

    # addp.v16i8 & tbl1.v16i8 (with indices covering 0..15, 16..127, and 128..255!)
    w.emit("%addp0 = call <16 x i8> @llvm.aarch64.neon.addp.v16i8(<16 x i8> %i16_a, <16 x i8> %i16_b)")
    w.emit("%tbl_idx_ptr = getelementptr inbounds i8, ptr %in_b, i64 32")
    w.emit("%tbl_idx_raw = load <16 x i8>, ptr %tbl_idx_ptr, align 1")
    w.emit("%tbl0 = call <16 x i8> @llvm.aarch64.neon.tbl1.v16i8(<16 x i8> %i16_a, <16 x i8> <i8 0, i8 15, i8 7, i8 8, i8 16, i8 31, i8 127, i8 -128, i8 -1, i8 3, i8 14, i8 1, i8 12, i8 25, i8 -64, i8 5>)")
    w.emit("%tbl1 = call <16 x i8> @llvm.aarch64.neon.tbl1.v16i8(<16 x i8> %i16_b, <16 x i8> %tbl_idx_raw)")
    w.store("<16 x i8>", "%addp0", 16)
    w.store("<16 x i8>", "%tbl0", 16)
    w.store("<16 x i8>", "%tbl1", 16)

    # fshr.v4i32: shifts 0, 1, 7, 16, 31, 32, 48 (rotate AND funnel AND per-lane!)
    w.emit("%fw_a = load <4 x i32>, ptr %in_a, align 1")
    w.emit("%fw_b = load <4 x i32>, ptr %in_b, align 1")
    for sh in [0, 1, 7, 16, 31, 32, 48]:
        svec = f"<i32 {sh}, i32 {sh}, i32 {sh}, i32 {sh}>"
        w.emit(f"%fshr_rot_{sh} = call <4 x i32> @llvm.fshr.v4i32(<4 x i32> %fw_a, <4 x i32> %fw_a, <4 x i32> {svec})")
        w.emit(f"%fshr_fun_{sh} = call <4 x i32> @llvm.fshr.v4i32(<4 x i32> %fw_a, <4 x i32> %fw_b, <4 x i32> {svec})")
        w.emit(f"%fshr_mix_{sh} = xor <4 x i32> %fshr_rot_{sh}, %fshr_fun_{sh}")
        w.store("<4 x i32>", f"%fshr_mix_{sh}", 16)
    w.emit("%fshr_lane1 = call <4 x i32> @llvm.fshr.v4i32(<4 x i32> %fw_a, <4 x i32> %fw_b, <4 x i32> <i32 0, i32 7, i32 31, i32 48>)")
    w.emit("%fshr_lane2 = call <4 x i32> @llvm.fshr.v4i32(<4 x i32> %fw_b, <4 x i32> %fw_a, <4 x i32> <i32 1, i32 16, i32 32, i32 48>)")
    w.store("<4 x i32>", "%fshr_lane1", 16)
    w.store("<4 x i32>", "%fshr_lane2", 16)

    # bswap.v4i32 + sha256{h,h2,su0,su1}
    w.emit("%bsw = call <4 x i32> @llvm.bswap.v4i32(<4 x i32> %fw_a)")
    w.emit("%sh_h = call <4 x i32> @llvm.aarch64.crypto.sha256h(<4 x i32> %fw_a, <4 x i32> %fw_b, <4 x i32> %bsw)")
    w.emit("%sh_h2 = call <4 x i32> @llvm.aarch64.crypto.sha256h2(<4 x i32> %fw_b, <4 x i32> %fw_a, <4 x i32> %bsw)")
    w.emit("%sh_su0 = call <4 x i32> @llvm.aarch64.crypto.sha256su0(<4 x i32> %sh_h, <4 x i32> %sh_h2)")
    w.emit("%sh_su1 = call <4 x i32> @llvm.aarch64.crypto.sha256su1(<4 x i32> %sh_su0, <4 x i32> %fw_a, <4 x i32> %fw_b)")
    w.store("<4 x i32>", "%bsw", 16)
    w.store("<4 x i32>", "%sh_su1", 16)
    w.emit("ret void")
    sections.append(("vtest_intrinsics", f"""define internal void @vtest_intrinsics(ptr %in_a, ptr %in_b, ptr %out) noinline {{
entry:
{w.body()}
}}""", w.off))

    # ------------------------------------------------------------------
    # 9. Blood's movemask (exact icmp -> zext -> or -> trunc -> sext ->
    #    shufflevector -> and -> 3x addp -> bitcast -> extractelement)
    # ------------------------------------------------------------------
    w = OutWriter()
    bit_weights = "<i8 1, i8 2, i8 4, i8 8, i8 16, i8 32, i8 64, i8 -128, i8 1, i8 2, i8 4, i8 8, i8 16, i8 32, i8 64, i8 -128>"
    lo_mask = _i32_mask_lit(range(0, 16))
    hi_mask = _i32_mask_lit(range(16, 32))
    # Run 4 distinct 32-byte movemask probes (offsets 0, 16, 32, 64 in in_a / in_b)
    for mi, off_in in enumerate([0, 16, 32, 64]):
        w.emit(f"%mp_a_{mi} = getelementptr inbounds i8, ptr %in_a, i64 {off_in}")
        w.emit(f"%mp_b_{mi} = getelementptr inbounds i8, ptr %in_b, i64 {off_in}")
        w.emit(f"%mv_a_{mi} = load <32 x i8>, ptr %mp_a_{mi}, align 1")
        w.emit(f"%mv_b_{mi} = load <32 x i8>, ptr %mp_b_{mi}, align 1")
        w.emit(f"%mc1_{mi} = icmp eq <32 x i8> %mv_a_{mi}, %mv_b_{mi}")
        w.emit(f"%mz1_{mi} = zext <32 x i1> %mc1_{mi} to <32 x i8>")
        w.emit(f"%mc2_{mi} = icmp uge <32 x i8> %mv_a_{mi}, <" + ", ".join("i8 -128" for _ in range(32)) + ">")
        w.emit(f"%mz2_{mi} = zext <32 x i1> %mc2_{mi} to <32 x i8>")
        w.emit(f"%mor_{mi} = or <32 x i8> %mz1_{mi}, %mz2_{mi}")
        w.emit(f"%mtr_{mi} = trunc <32 x i8> %mor_{mi} to <32 x i1>")
        w.emit(f"%msx_{mi} = sext <32 x i1> %mtr_{mi} to <32 x i8>")
        w.emit(f"%mlo_{mi} = shufflevector <32 x i8> %msx_{mi}, <32 x i8> poison, <16 x i32> {lo_mask}")
        w.emit(f"%mhi_{mi} = shufflevector <32 x i8> %msx_{mi}, <32 x i8> poison, <16 x i32> {hi_mask}")
        w.emit(f"%ma0_{mi} = and <16 x i8> %mlo_{mi}, {bit_weights}")
        w.emit(f"%ma1_{mi} = and <16 x i8> %mhi_{mi}, {bit_weights}")
        w.emit(f"%mp0_{mi} = call <16 x i8> @llvm.aarch64.neon.addp.v16i8(<16 x i8> %ma0_{mi}, <16 x i8> %ma1_{mi})")
        w.emit(f"%mp1_{mi} = call <16 x i8> @llvm.aarch64.neon.addp.v16i8(<16 x i8> %mp0_{mi}, <16 x i8> %mp0_{mi})")
        w.emit(f"%mp2_{mi} = call <16 x i8> @llvm.aarch64.neon.addp.v16i8(<16 x i8> %mp1_{mi}, <16 x i8> %mp1_{mi})")
        w.emit(f"%mbc_{mi} = bitcast <16 x i8> %mp2_{mi} to <4 x i32>")
        w.emit(f"%mres_{mi} = extractelement <4 x i32> %mbc_{mi}, i32 0")
        w.store("i32", f"%mres_{mi}", 4)

    # Also 16-byte movemask!
    w.emit("%m16_a = load <16 x i8>, ptr %in_a, align 1")
    w.emit("%m16_b = load <16 x i8>, ptr %in_b, align 1")
    w.emit("%m16_c = icmp ult <16 x i8> %m16_a, %m16_b")
    w.emit("%m16_z = zext <16 x i1> %m16_c to <16 x i8>")
    w.emit("%m16_t = trunc <16 x i8> %m16_z to <16 x i1>")
    w.emit("%m16_s = sext <16 x i1> %m16_t to <16 x i8>")
    w.emit(f"%m16_w = and <16 x i8> %m16_s, {bit_weights}")
    w.emit("%m16_p0 = call <16 x i8> @llvm.aarch64.neon.addp.v16i8(<16 x i8> %m16_w, <16 x i8> %m16_w)")
    w.emit("%m16_p1 = call <16 x i8> @llvm.aarch64.neon.addp.v16i8(<16 x i8> %m16_p0, <16 x i8> %m16_p0)")
    w.emit("%m16_p2 = call <16 x i8> @llvm.aarch64.neon.addp.v16i8(<16 x i8> %m16_p1, <16 x i8> %m16_p1)")
    w.emit("%m16_bc = bitcast <16 x i8> %m16_p2 to <8 x i16>")
    w.emit("%m16_res = extractelement <8 x i16> %m16_bc, i32 0")
    w.store("i16", "%m16_res", 2)
    w.emit("ret void")
    sections.append(("vtest_movemask", f"""define internal void @vtest_movemask(ptr %in_a, ptr %in_b, ptr %out) noinline {{
entry:
{w.body()}
}}""", w.off))

    # ------------------------------------------------------------------
    # 10. Vector PHI loops (cyclic 2-way & 3-way swaps, high-bit 0x80..0xFF,
    #     asymmetric halves, conditional branch + clobber call!)
    # ------------------------------------------------------------------
    phi_iters = rng.randint(7, 13)
    phi_out_bytes = 32 + 32 + 16 + 16 + 16 + 32 + 32 + 16 + 16  # 208 bytes
    phi_fn = f"""define internal void @vec_clobber_helper(i64 %k) noinline {{
entry:
  %tmp = alloca [64 x i8], align 16
  %k8 = trunc i64 %k to i8
  %si = insertelement <16 x i8> poison, i8 %k8, i32 0
  %sv = shufflevector <16 x i8> %si, <16 x i8> poison, <16 x i32> zeroinitializer
  %sv2 = xor <16 x i8> %sv, <i8 -128, i8 -1, i8 85, i8 -86, i8 1, i8 2, i8 3, i8 4, i8 -16, i8 15, i8 -127, i8 127, i8 0, i8 64, i8 -64, i8 33>
  store volatile <16 x i8> %sv2, ptr %tmp, align 16
  ret void
}}

define internal void @vtest_phi_loops(ptr %in_phi_a, ptr %in_phi_b, ptr %out) noinline {{
entry:
  %a32_0 = load <32 x i8>, ptr %in_phi_a, align 1
  %b32_0 = load <32 x i8>, ptr %in_phi_b, align 1
  %p16_0 = load <16 x i8>, ptr %in_phi_a, align 1
  %p16_hi_ptr = getelementptr inbounds i8, ptr %in_phi_a, i64 16
  %p16_1 = load <16 x i8>, ptr %p16_hi_ptr, align 1
  %p16_2 = load <16 x i8>, ptr %in_phi_b, align 1
  %w8_0 = bitcast <32 x i8> %a32_0 to <8 x i32>
  %w8_1 = bitcast <32 x i8> %b32_0 to <8 x i32>
  %q4_0 = bitcast <32 x i8> %a32_0 to <4 x i64>
  %q4_1 = bitcast <32 x i8> %b32_0 to <4 x i64>
  %w4_0 = bitcast <16 x i8> %p16_0 to <4 x i32>
  %w4_1 = bitcast <16 x i8> %p16_1 to <4 x i32>
  %q2_0 = bitcast <16 x i8> %p16_0 to <2 x i64>
  %q2_1 = bitcast <16 x i8> %p16_2 to <2 x i64>
  br label %loop

loop:
  %i = phi i64 [ 0, %entry ], [ %inext, %latch ]
  ; 2-way cyclic swap of 256-bit <32 x i8>
  %va = phi <32 x i8> [ %a32_0, %entry ], [ %vb_upd, %latch ]
  %vb = phi <32 x i8> [ %b32_0, %entry ], [ %va, %latch ]
  ; 3-way cyclic swap of 128-bit <16 x i8>: x0 <- x1 <- x2 <- x0_upd
  %x0 = phi <16 x i8> [ %p16_0, %entry ], [ %x1, %latch ]
  %x1 = phi <16 x i8> [ %p16_1, %entry ], [ %x2, %latch ]
  %x2 = phi <16 x i8> [ %p16_2, %entry ], [ %x0_upd, %latch ]
  ; 2-way cyclic swaps of <8 x i32>, <4 x i64>, <4 x i32>, and <2 x i64>
  %wa = phi <8 x i32> [ %w8_0, %entry ], [ %wb_upd, %latch ]
  %wb = phi <8 x i32> [ %w8_1, %entry ], [ %wa, %latch ]
  %qa = phi <4 x i64> [ %q4_0, %entry ], [ %qb_upd, %latch ]
  %qb = phi <4 x i64> [ %q4_1, %entry ], [ %qa, %latch ]
  %w4a = phi <4 x i32> [ %w4_0, %entry ], [ %w4b_upd, %latch ]
  %w4b = phi <4 x i32> [ %w4_1, %entry ], [ %w4a, %latch ]
  %q2a = phi <2 x i64> [ %q2_0, %entry ], [ %q2b_upd, %latch ]
  %q2b = phi <2 x i64> [ %q2_1, %entry ], [ %q2a, %latch ]

  %bit = and i64 %i, 1
  %is_odd = icmp ne i64 %bit, 0
  br i1 %is_odd, label %odd_bb, label %even_bb

odd_bb:
  call void @vec_clobber_helper(i64 %i)
  %vb_odd = add <32 x i8> %vb, %va
  %x0_odd = xor <16 x i8> %x0, %x2
  %wb_odd = add <8 x i32> %wb, %wa
  %qb_odd = xor <4 x i64> %qb, %qa
  %w4b_odd = add <4 x i32> %w4b, %w4a
  %q2b_odd = xor <2 x i64> %q2b, %q2a
  br label %latch

even_bb:
  %vb_ev = xor <32 x i8> %vb, %va
  %x0_ev = add <16 x i8> %x0, %x1
  %wb_ev = sub <8 x i32> %wb, %wa
  %qb_ev = add <4 x i64> %qb, %qa
  %w4b_ev = xor <4 x i32> %w4b, %w4a
  %q2b_ev = add <2 x i64> %q2b, %q2a
  br label %latch

latch:
  %vb_upd = phi <32 x i8> [ %vb_odd, %odd_bb ], [ %vb_ev, %even_bb ]
  %x0_upd = phi <16 x i8> [ %x0_odd, %odd_bb ], [ %x0_ev, %even_bb ]
  %wb_upd = phi <8 x i32> [ %wb_odd, %odd_bb ], [ %wb_ev, %even_bb ]
  %qb_upd = phi <4 x i64> [ %qb_odd, %odd_bb ], [ %qb_ev, %even_bb ]
  %w4b_upd = phi <4 x i32> [ %w4b_odd, %odd_bb ], [ %w4b_ev, %even_bb ]
  %q2b_upd = phi <2 x i64> [ %q2b_odd, %odd_bb ], [ %q2b_ev, %even_bb ]
  %inext = add i64 %i, 1
  %done = icmp uge i64 %inext, {phi_iters}
  br i1 %done, label %exit, label %loop

exit:
  %op0 = getelementptr inbounds i8, ptr %out, i64 0
  store <32 x i8> %vb_upd, ptr %op0, align 1
  %op1 = getelementptr inbounds i8, ptr %out, i64 32
  store <32 x i8> %va, ptr %op1, align 1
  %op2 = getelementptr inbounds i8, ptr %out, i64 64
  store <16 x i8> %x0_upd, ptr %op2, align 1
  %op3 = getelementptr inbounds i8, ptr %out, i64 80
  store <16 x i8> %x1, ptr %op3, align 1
  %op4 = getelementptr inbounds i8, ptr %out, i64 96
  store <16 x i8> %x2, ptr %op4, align 1
  %op5 = getelementptr inbounds i8, ptr %out, i64 112
  store <8 x i32> %wb_upd, ptr %op5, align 1
  %op6 = getelementptr inbounds i8, ptr %out, i64 144
  store <4 x i64> %qb_upd, ptr %op6, align 1
  %op7 = getelementptr inbounds i8, ptr %out, i64 176
  store <4 x i32> %w4b_upd, ptr %op7, align 1
  %op8 = getelementptr inbounds i8, ptr %out, i64 192
  store <2 x i64> %q2b_upd, ptr %op8, align 1
  ret void
}}"""
    sections.append(("vtest_phi_loops", phi_fn, phi_out_bytes))

    # ------------------------------------------------------------------
    # 11. <4 x i1> & <8 x i1> mask ops from 32-bit compares:
    #     extractelement (const & dynamic), insertelement (i1 1 & dynamic i1),
    #     zero-mask shufflevector splat -> sext & select, mask-valued select OR,
    #     vector NOT (xor true), and mask-typed phi (icmp <4 x i32> vs trunc <4 x i8>)!
    # ------------------------------------------------------------------
    dyn_idx_seed = rng.randint(0, 100)
    dyn_bool_lit = "true" if (seed % 2 == 0) else "false"
    # Byte layout in @vtest_mask_ops_and_phi:
    #   0..4     : 4 extracted i1s (zext to i8)
    #   4..100   : 6 x <4 x i32> (ins sext/sel, splat1 sext/sel, splatd sext/sel) = 96B
    #   100..292 : 6 x <8 x i32> (ins sext/sel, splat1 sext/sel, splatd sext/sel) = 192B
    #   292..356 : 4 x <4 x i32> (or4 sext/sel, not4 sext/sel) = 64B
    #   356..484 : 4 x <8 x i32> (or8 sext/sel, not8 sext/sel) = 128B
    #   484..676 : 2 loop iters * (2 x <4 x i32> + 2 x <8 x i32> = 96B) = 192B
    #   Total = 676 bytes
    mask_phi_out_bytes = 676
    mask_phi_fn = f"""define internal void @vtest_mask_ops_and_phi(ptr %in_a, ptr %in_b, ptr %out) noinline {{
entry:
  %pa32 = getelementptr inbounds i8, ptr %in_a, i64 32
  %a4 = load <4 x i32>, ptr %in_a, align 1
  %b4 = load <4 x i32>, ptr %in_b, align 1
  %c4 = load <4 x i32>, ptr %pa32, align 1
  %a8 = load <8 x i32>, ptr %in_a, align 1
  %b8 = load <8 x i32>, ptr %in_b, align 1
  %c8 = load <8 x i32>, ptr %pa32, align 1
  %b4_raw = load <4 x i8>, ptr %in_a, align 1
  %b8_raw = load <8 x i8>, ptr %in_b, align 1

  %m4a = icmp sgt <4 x i32> %a4, %b4
  %m4b = icmp ult <4 x i32> %a4, %c4
  %m8a = icmp sgt <8 x i32> %a8, %b8
  %m8b = icmp ult <8 x i32> %a8, %c8

  %didx = call i32 @hide_i32(i32 {dyn_idx_seed})
  %idx4 = and i32 %didx, 3
  %idx8 = and i32 %didx, 7
  %dyn_b = call i1 @hide_i1(i1 {dyn_bool_lit})

  ; 1) extractelement (constant & dynamic index) on <4 x i1> and <8 x i1>
  %e4_c = extractelement <4 x i1> %m4a, i32 2
  %e4_d = extractelement <4 x i1> %m4a, i32 %idx4
  %e8_c = extractelement <8 x i1> %m8a, i32 5
  %e8_d = extractelement <8 x i1> %m8a, i32 %idx8
  %e4_c8 = zext i1 %e4_c to i8
  %e4_d8 = zext i1 %e4_d to i8
  %e8_c8 = zext i1 %e8_c to i8
  %e8_d8 = zext i1 %e8_d to i8
  %o0 = getelementptr inbounds i8, ptr %out, i64 0
  store i8 %e4_c8, ptr %o0, align 1
  %o1 = getelementptr inbounds i8, ptr %out, i64 1
  store i8 %e4_d8, ptr %o1, align 1
  %o2 = getelementptr inbounds i8, ptr %out, i64 2
  store i8 %e8_c8, ptr %o2, align 1
  %o3 = getelementptr inbounds i8, ptr %out, i64 3
  store i8 %e8_d8, ptr %o3, align 1

  ; 2) insertelement (i1 1 & dynamic i1) + zero-mask shufflevector splat -> sext & select (<4 x i1>)
  %i4_c = insertelement <4 x i1> %m4a, i1 true, i32 1
  %i4_d = insertelement <4 x i1> %i4_c, i1 %dyn_b, i32 %idx4
  %sp4_1_i = insertelement <4 x i1> poison, i1 true, i32 0
  %sp4_1_v = shufflevector <4 x i1> %sp4_1_i, <4 x i1> poison, <4 x i32> zeroinitializer
  %sp4_d_i = insertelement <4 x i1> poison, i1 %dyn_b, i32 0
  %sp4_d_v = shufflevector <4 x i1> %sp4_d_i, <4 x i1> poison, <4 x i32> zeroinitializer
  %i4_sx = sext <4 x i1> %i4_d to <4 x i32>
  %i4_sl = select <4 x i1> %i4_d, <4 x i32> %a4, <4 x i32> %b4
  %sp4_1_sx = sext <4 x i1> %sp4_1_v to <4 x i32>
  %sp4_1_sl = select <4 x i1> %sp4_1_v, <4 x i32> %a4, <4 x i32> %c4
  %sp4_d_sx = sext <4 x i1> %sp4_d_v to <4 x i32>
  %sp4_d_sl = select <4 x i1> %sp4_d_v, <4 x i32> %b4, <4 x i32> %c4
  %o4 = getelementptr inbounds i8, ptr %out, i64 4
  store <4 x i32> %i4_sx, ptr %o4, align 1
  %o5 = getelementptr inbounds i8, ptr %out, i64 20
  store <4 x i32> %i4_sl, ptr %o5, align 1
  %o6 = getelementptr inbounds i8, ptr %out, i64 36
  store <4 x i32> %sp4_1_sx, ptr %o6, align 1
  %o7 = getelementptr inbounds i8, ptr %out, i64 52
  store <4 x i32> %sp4_1_sl, ptr %o7, align 1
  %o8 = getelementptr inbounds i8, ptr %out, i64 68
  store <4 x i32> %sp4_d_sx, ptr %o8, align 1
  %o9 = getelementptr inbounds i8, ptr %out, i64 84
  store <4 x i32> %sp4_d_sl, ptr %o9, align 1

  ; 2b) insertelement (i1 1 & dynamic i1) + zero-mask shufflevector splat -> sext & select (<8 x i1>)
  %i8_c = insertelement <8 x i1> %m8a, i1 true, i32 5
  %i8_d = insertelement <8 x i1> %i8_c, i1 %dyn_b, i32 %idx8
  %sp8_1_i = insertelement <8 x i1> poison, i1 true, i32 0
  %sp8_1_v = shufflevector <8 x i1> %sp8_1_i, <8 x i1> poison, <8 x i32> zeroinitializer
  %sp8_d_i = insertelement <8 x i1> poison, i1 %dyn_b, i32 0
  %sp8_d_v = shufflevector <8 x i1> %sp8_d_i, <8 x i1> poison, <8 x i32> zeroinitializer
  %i8_sx = sext <8 x i1> %i8_d to <8 x i32>
  %i8_sl = select <8 x i1> %i8_d, <8 x i32> %a8, <8 x i32> %b8
  %sp8_1_sx = sext <8 x i1> %sp8_1_v to <8 x i32>
  %sp8_1_sl = select <8 x i1> %sp8_1_v, <8 x i32> %a8, <8 x i32> %c8
  %sp8_d_sx = sext <8 x i1> %sp8_d_v to <8 x i32>
  %sp8_d_sl = select <8 x i1> %sp8_d_v, <8 x i32> %b8, <8 x i32> %c8
  %o10 = getelementptr inbounds i8, ptr %out, i64 100
  store <8 x i32> %i8_sx, ptr %o10, align 1
  %o11 = getelementptr inbounds i8, ptr %out, i64 132
  store <8 x i32> %i8_sl, ptr %o11, align 1
  %o12 = getelementptr inbounds i8, ptr %out, i64 164
  store <8 x i32> %sp8_1_sx, ptr %o12, align 1
  %o13 = getelementptr inbounds i8, ptr %out, i64 196
  store <8 x i32> %sp8_1_sl, ptr %o13, align 1
  %o14 = getelementptr inbounds i8, ptr %out, i64 228
  store <8 x i32> %sp8_d_sx, ptr %o14, align 1
  %o15 = getelementptr inbounds i8, ptr %out, i64 260
  store <8 x i32> %sp8_d_sl, ptr %o15, align 1

  ; 3) Logical OR via mask-valued select + vector NOT via xor <i1 true, ...>
  %or4 = select <4 x i1> %m4a, <4 x i1> <i1 true, i1 true, i1 true, i1 true>, <4 x i1> %m4b
  %not4 = xor <4 x i1> %m4a, <i1 true, i1 true, i1 true, i1 true>
  %or4_sx = sext <4 x i1> %or4 to <4 x i32>
  %or4_sl = select <4 x i1> %or4, <4 x i32> %a4, <4 x i32> %b4
  %not4_sx = sext <4 x i1> %not4 to <4 x i32>
  %not4_sl = select <4 x i1> %not4, <4 x i32> %a4, <4 x i32> %c4
  %o16 = getelementptr inbounds i8, ptr %out, i64 292
  store <4 x i32> %or4_sx, ptr %o16, align 1
  %o17 = getelementptr inbounds i8, ptr %out, i64 308
  store <4 x i32> %or4_sl, ptr %o17, align 1
  %o18 = getelementptr inbounds i8, ptr %out, i64 324
  store <4 x i32> %not4_sx, ptr %o18, align 1
  %o19 = getelementptr inbounds i8, ptr %out, i64 340
  store <4 x i32> %not4_sl, ptr %o19, align 1

  %or8 = select <8 x i1> %m8a, <8 x i1> <i1 true, i1 true, i1 true, i1 true, i1 true, i1 true, i1 true, i1 true>, <8 x i1> %m8b
  %not8 = xor <8 x i1> %m8a, <i1 true, i1 true, i1 true, i1 true, i1 true, i1 true, i1 true, i1 true>
  %or8_sx = sext <8 x i1> %or8 to <8 x i32>
  %or8_sl = select <8 x i1> %or8, <8 x i32> %a8, <8 x i32> %b8
  %not8_sx = sext <8 x i1> %not8 to <8 x i32>
  %not8_sl = select <8 x i1> %not8, <8 x i32> %a8, <8 x i32> %c8
  %o20 = getelementptr inbounds i8, ptr %out, i64 356
  store <8 x i32> %or8_sx, ptr %o20, align 1
  %o21 = getelementptr inbounds i8, ptr %out, i64 388
  store <8 x i32> %or8_sl, ptr %o21, align 1
  %o22 = getelementptr inbounds i8, ptr %out, i64 420
  store <8 x i32> %not8_sx, ptr %o22, align 1
  %o23 = getelementptr inbounds i8, ptr %out, i64 452
  store <8 x i32> %not8_sl, ptr %o23, align 1

  ; 4) Mask-typed phi branching on runtime bool between icmp <N x i32> and trunc <N x i8> (both paths run!)
  br label %phi_loop

phi_loop:
  %iter = phi i64 [ 0, %entry ], [ %iter_next, %m_join ]
  %iter_bit = trunc i64 %iter to i1
  %rcond = xor i1 %dyn_b, %iter_bit
  br i1 %rcond, label %m_icmp, label %m_trunc

m_icmp:
  %m4_ic = icmp sge <4 x i32> %a4, %b4
  %m8_ic = icmp ule <8 x i32> %a8, %b8
  br label %m_join

m_trunc:
  %m4_tr = trunc <4 x i8> %b4_raw to <4 x i1>
  %m8_tr = trunc <8 x i8> %b8_raw to <8 x i1>
  br label %m_join

m_join:
  %phi4 = phi <4 x i1> [ %m4_ic, %m_icmp ], [ %m4_tr, %m_trunc ]
  %phi8 = phi <8 x i1> [ %m8_ic, %m_icmp ], [ %m8_tr, %m_trunc ]
  %p4_sx = sext <4 x i1> %phi4 to <4 x i32>
  %p4_sl = select <4 x i1> %phi4, <4 x i32> %a4, <4 x i32> %b4
  %p8_sx = sext <8 x i1> %phi8 to <8 x i32>
  %p8_sl = select <8 x i1> %phi8, <8 x i32> %a8, <8 x i32> %b8
  %base_off = mul i64 %iter, 96
  %off0 = add i64 484, %base_off
  %off1 = add i64 500, %base_off
  %off2 = add i64 516, %base_off
  %off3 = add i64 548, %base_off
  %po0 = getelementptr inbounds i8, ptr %out, i64 %off0
  store <4 x i32> %p4_sx, ptr %po0, align 1
  %po1 = getelementptr inbounds i8, ptr %out, i64 %off1
  store <4 x i32> %p4_sl, ptr %po1, align 1
  %po2 = getelementptr inbounds i8, ptr %out, i64 %off2
  store <8 x i32> %p8_sx, ptr %po2, align 1
  %po3 = getelementptr inbounds i8, ptr %out, i64 %off3
  store <8 x i32> %p8_sl, ptr %po3, align 1
  %iter_next = add i64 %iter, 1
  %done = icmp uge i64 %iter_next, 2
  br i1 %done, label %exit, label %phi_loop

exit:
  ret void
}}"""
    sections.append(("vtest_mask_ops_and_phi", mask_phi_fn, mask_phi_out_bytes))

    # ------------------------------------------------------------------
    # 12. Wave K1.0 + K1.1: i128 umax/umin/smax/smin + multi-block rotated
    #     early-exit loop + subword i8/i16 cmp uxtb/sxtb/uxth/sxth!
    # ------------------------------------------------------------------
    k11_nth = rng.randint(1, 4)
    k11_len = rng.randint(0, 32)
    k11_out_bytes = 80
    k11_fn = f"""define internal void @vtest_k10_k11(ptr %in_a, ptr %in_b, ptr %out) noinline {{
entry:
  %a128 = load i128, ptr %in_a, align 1
  %b128 = load i128, ptr %in_b, align 1
  %umx = tail call i128 @llvm.umax.i128(i128 %a128, i128 %b128)
  %umn = call i128 @llvm.umin.i128(i128 %a128, i128 %b128)
  %smx = tail call i128 @llvm.smax.i128(i128 %a128, i128 %b128)
  %smn = call i128 @llvm.smin.i128(i128 %a128, i128 %b128)
  %o0 = getelementptr inbounds i8, ptr %out, i64 0
  store i128 %umx, ptr %o0, align 1
  %o1 = getelementptr inbounds i8, ptr %out, i64 16
  store i128 %umn, ptr %o1, align 1
  %o2 = getelementptr inbounds i8, ptr %out, i64 32
  store i128 %smx, ptr %o2, align 1
  %o3 = getelementptr inbounds i8, ptr %out, i64 48
  store i128 %smn, ptr %o3, align 1
  %delim_raw = load i32, ptr %in_b, align 1
  %delim = trunc i32 %delim_raw to i8
  %h_raw = load i32, ptr %in_a, align 1
  %h_arg = trunc i32 %h_raw to i16
  %h_ld = load i16, ptr %in_b, align 1
  %h_u = icmp ult i16 %h_ld, %h_arg
  %h_s = icmp slt i16 %h_ld, %h_arg
  %h_uz = zext i1 %h_u to i64
  %h_sz = zext i1 %h_s to i64
  %h_mix = add i64 %h_uz, %h_sz
  br label %hdr

hdr:
  %idx = phi i64 [ 0, %entry ], [ %idx_next, %latch ]
  %rem = phi i64 [ {k11_nth}, %entry ], [ %rem_next, %latch ]
  %acc = phi i64 [ %h_mix, %entry ], [ %acc_next, %latch ]
  %in_b_cmp = icmp ult i64 %idx, {k11_len}
  br i1 %in_b_cmp, label %body, label %normal_exit

body:
  %gp = getelementptr inbounds i8, ptr %in_a, i64 %idx
  %ch = load i8, ptr %gp, align 1
  %eq = icmp eq i8 %ch, %delim
  br i1 %eq, label %hit, label %latch

hit:
  %last = icmp eq i64 %rem, 1
  br i1 %last, label %early_ret, label %not_last

not_last:
  %rem_dec = sub i64 %rem, 1
  %acc_hit = add i64 %acc, %idx
  br label %latch

latch:
  %rem_next = phi i64 [ %rem, %body ], [ %rem_dec, %not_last ]
  %acc_next = phi i64 [ %acc, %body ], [ %acc_hit, %not_last ]
  %idx_next = add i64 %idx, 1
  br label %hdr

early_ret:
  %o4e = getelementptr inbounds i8, ptr %out, i64 64
  store i64 %idx, ptr %o4e, align 1
  %o5e = getelementptr inbounds i8, ptr %out, i64 72
  store i64 %acc, ptr %o5e, align 1
  ret void

normal_exit:
  %o4n = getelementptr inbounds i8, ptr %out, i64 64
  store i64 %rem, ptr %o4n, align 1
  %o5n = getelementptr inbounds i8, ptr %out, i64 72
  store i64 %acc, ptr %o5n, align 1
  ret void
}}"""
    sections.append(("vtest_k10_k11", k11_fn, k11_out_bytes))

    # Compute section offsets inside the unified output buffer
    sec_layout: List[Tuple[str, int, int]] = []
    cur_off = 0
    for sname, _, sbytes in sections:
        sec_layout.append((sname, cur_off, sbytes))
        cur_off += sbytes
    total_bytes = cur_off

    # Build pass runner calls for Pass A (0x55) and Pass B (0xAA)
    def emit_pass_calls(buf_reg: str, pat_lit: str, pfx: str) -> str:
        lines: List[str] = []
        lines.append(f"  call void @llvm.memset.p0.i64(ptr align 16 {buf_reg}, i8 {pat_lit}, i64 {total_bytes}, i1 false)")
        for idx, (sname, soff, _) in enumerate(sec_layout):
            lines.append(f"  call void @poison_stack(i8 {pat_lit})")
            lines.append(f"  %{pfx}_o{idx} = getelementptr inbounds i8, ptr {buf_reg}, i64 {soff}")
            if sname == "vtest_select":
                lines.append(f"  call void @{sname}(ptr %pa, ptr %pb, ptr %pc, ptr %{pfx}_o{idx})")
            elif sname == "vtest_phi_loops":
                lines.append(f"  call void @{sname}(ptr %ppha, ptr %pphb, ptr %{pfx}_o{idx})")
            else:
                lines.append(f"  call void @{sname}(ptr %pa, ptr %pb, ptr %{pfx}_o{idx})")
        return "\n".join(lines)

    # Per-section print calls (prints section name, hash, and exact hex dump!)
    sec_name_globals: List[str] = []
    sec_print_lines: List[str] = []
    for idx, (sname, soff, sbytes) in enumerate(sec_layout):
        slen, slit = llvm_cstr(sname)
        sec_name_globals.append(f"@.sn_{idx} = private unnamed_addr constant [{slen} x i8] {slit}, align 1")
        sec_print_lines.append(f"  %pr_p{idx} = getelementptr inbounds i8, ptr %buf_a, i64 {soff}")
        sec_print_lines.append(f"  %pr_h{idx} = call i64 @dump_section(ptr @.sn_{idx}, ptr %pr_p{idx}, i64 {sbytes})")
        if idx == 0:
            sec_print_lines.append("  %tot_0 = add i64 %pr_h0, 0")
        else:
            sec_print_lines.append(f"  %tot_m{idx} = mul i64 %tot_{idx - 1}, 131")
            sec_print_lines.append(f"  %tot_{idx} = xor i64 %tot_m{idx}, %pr_h{idx}")
    final_tot = f"%tot_{len(sec_layout) - 1}"

    hdr_fmt_len, hdr_fmt_lit = llvm_cstr(f"vector seed={seed:04d} bytes={total_bytes} tot=%016llx\n")
    pfail_fmt_len, pfail_fmt_lit = llvm_cstr(
        f"POISON_MISMATCH vector seed={seed:04d} off=%lld a=%02x b=%02x\n"
    )
    sec_hdr_len, sec_hdr_lit = llvm_cstr("%s h=%016llx hex=")
    hex_fmt_len, hex_fmt_lit = llvm_cstr("%02x")
    nl_fmt_len, nl_fmt_lit = llvm_cstr("\n")

    ir = f"""; Seed {seed} - Exhaustive NEON/SIMD Differential Fuzzer
target datalayout = "{DATA_LAYOUT}"
target triple = "{TARGET_TRIPLE}"

declare i32 @printf(ptr, ...)
declare void @llvm.memset.p0.i64(ptr nocapture writeonly, i8, i64, i1 immarg)
declare i128 @llvm.umax.i128(i128, i128)
declare i128 @llvm.umin.i128(i128, i128)
declare i128 @llvm.smax.i128(i128, i128)
declare i128 @llvm.smin.i128(i128, i128)
declare <16 x i8> @llvm.uadd.sat.v16i8(<16 x i8>, <16 x i8>)
declare <32 x i8> @llvm.uadd.sat.v32i8(<32 x i8>, <32 x i8>)
declare <16 x i8> @llvm.usub.sat.v16i8(<16 x i8>, <16 x i8>)
declare <32 x i8> @llvm.usub.sat.v32i8(<32 x i8>, <32 x i8>)
declare i8 @llvm.vector.reduce.add.v16i8(<16 x i8>)
declare i16 @llvm.vector.reduce.add.v8i16(<8 x i16>)
declare i16 @llvm.vector.reduce.add.v16i16(<16 x i16>)
declare i32 @llvm.vector.reduce.add.v4i32(<4 x i32>)
declare i32 @llvm.vector.reduce.add.v8i32(<8 x i32>)
declare i64 @llvm.vector.reduce.add.v2i64(<2 x i64>)
declare i64 @llvm.vector.reduce.add.v4i64(<4 x i64>)
declare i8 @llvm.vector.reduce.or.v16i8(<16 x i8>)
declare i8 @llvm.vector.reduce.or.v32i8(<32 x i8>)
declare i16 @llvm.vector.reduce.or.v8i16(<8 x i16>)
declare i32 @llvm.vector.reduce.or.v4i32(<4 x i32>)
declare i32 @llvm.vector.reduce.or.v8i32(<8 x i32>)
declare i64 @llvm.vector.reduce.or.v2i64(<2 x i64>)
declare <16 x i8> @llvm.aarch64.neon.pmull64(i64, i64)
declare <16 x i8> @llvm.aarch64.neon.addp.v16i8(<16 x i8>, <16 x i8>)
declare <16 x i8> @llvm.aarch64.neon.tbl1.v16i8(<16 x i8>, <16 x i8>)
declare <4 x i32> @llvm.fshr.v4i32(<4 x i32>, <4 x i32>, <4 x i32>)
declare <4 x i32> @llvm.bswap.v4i32(<4 x i32>)
declare <2 x double> @llvm.fma.v2f64(<2 x double>, <2 x double>, <2 x double>)
declare <4 x i32> @llvm.aarch64.crypto.sha256h(<4 x i32>, <4 x i32>, <4 x i32>)
declare <4 x i32> @llvm.aarch64.crypto.sha256h2(<4 x i32>, <4 x i32>, <4 x i32>)
declare <4 x i32> @llvm.aarch64.crypto.sha256su0(<4 x i32>, <4 x i32>)
declare <4 x i32> @llvm.aarch64.crypto.sha256su1(<4 x i32>, <4 x i32>, <4 x i32>)

@g_in_a = private unnamed_addr constant [128 x i8] {_vec_byte_array_const(in_a)}, align 16
@g_in_b = private unnamed_addr constant [128 x i8] {_vec_byte_array_const(in_b)}, align 16
@g_in_c = private unnamed_addr constant [128 x i8] {_vec_byte_array_const(in_c)}, align 16
@g_phi_a = private unnamed_addr constant [32 x i8] {_vec_byte_array_const(in_phi_a)}, align 16
@g_phi_b = private unnamed_addr constant [32 x i8] {_vec_byte_array_const(in_phi_b)}, align 16
@g_fp_a = private unnamed_addr constant [16 x i8] {_vec_byte_array_const(fp_a_bytes)}, align 16
@g_fp_b = private unnamed_addr constant [16 x i8] {_vec_byte_array_const(fp_b_bytes)}, align 16

@.hdr_fmt = private unnamed_addr constant [{hdr_fmt_len} x i8] {hdr_fmt_lit}, align 1
@.pfail_fmt = private unnamed_addr constant [{pfail_fmt_len} x i8] {pfail_fmt_lit}, align 1
@.sec_hdr = private unnamed_addr constant [{sec_hdr_len} x i8] {sec_hdr_lit}, align 1
@.hex_fmt = private unnamed_addr constant [{hex_fmt_len} x i8] {hex_fmt_lit}, align 1
@.nl_fmt = private unnamed_addr constant [{nl_fmt_len} x i8] {nl_fmt_lit}, align 1
{chr(10).join(sec_name_globals)}

define internal ptr @hide_ptr(ptr %p) noinline {{
entry:
  ret ptr %p
}}

define internal i64 @hide_i64(i64 %x) noinline {{
entry:
  ret i64 %x
}}

define internal i32 @hide_i32(i32 %x) noinline {{
entry:
  ret i32 %x
}}

define internal i1 @hide_i1(i1 %x) noinline {{
entry:
  ret i1 %x
}}

define internal void @poison_stack(i8 %pat) noinline {{
entry:
  %buf = alloca [4096 x i8], align 16
  br label %loop
loop:
  %i = phi i64 [ 0, %entry ], [ %inext, %loop ]
  %p = getelementptr inbounds [4096 x i8], ptr %buf, i64 0, i64 %i
  store volatile i8 %pat, ptr %p, align 1
  %inext = add i64 %i, 1
  %done = icmp uge i64 %inext, 4096
  br i1 %done, label %exit, label %loop
exit:
  ret void
}}

define internal i64 @dump_section(ptr %name, ptr %buf, i64 %len) noinline {{
entry:
  br label %hloop
hloop:
  %hi = phi i64 [ 0, %entry ], [ %hinext, %hloop ]
  %h = phi i64 [ -3750763034362895579, %entry ], [ %hnext, %hloop ]
  %hp = getelementptr inbounds i8, ptr %buf, i64 %hi
  %hb = load i8, ptr %hp, align 1
  %hb64 = zext i8 %hb to i64
  %hx = xor i64 %h, %hb64
  %hnext = mul i64 %hx, 1099511628211
  %hinext = add i64 %hi, 1
  %hdone = icmp uge i64 %hinext, %len
  br i1 %hdone, label %print_hdr, label %hloop
print_hdr:
  %p0 = call i32 (ptr, ...) @printf(ptr @.sec_hdr, ptr %name, i64 %hnext)
  br label %ploop
ploop:
  %pi = phi i64 [ 0, %print_hdr ], [ %pinext, %ploop ]
  %pp = getelementptr inbounds i8, ptr %buf, i64 %pi
  %pb = load i8, ptr %pp, align 1
  %pb32 = zext i8 %pb to i32
  %p1 = call i32 (ptr, ...) @printf(ptr @.hex_fmt, i32 %pb32)
  %pinext = add i64 %pi, 1
  %pdone = icmp uge i64 %pinext, %len
  br i1 %pdone, label %pexit, label %ploop
pexit:
  %p2 = call i32 (ptr, ...) @printf(ptr @.nl_fmt)
  ret i64 %hnext
}}

{chr(10).join(fn_ir for _, fn_ir, _ in sections)}

define i32 @main() {{
entry:
  %pa = call ptr @hide_ptr(ptr @g_in_a)
  %pb = call ptr @hide_ptr(ptr @g_in_b)
  %pc = call ptr @hide_ptr(ptr @g_in_c)
  %ppha = call ptr @hide_ptr(ptr @g_phi_a)
  %pphb = call ptr @hide_ptr(ptr @g_phi_b)
  %buf_a = alloca [{total_bytes} x i8], align 16
  %buf_b = alloca [{total_bytes} x i8], align 16

  ; Pass A: 0x55 stack poisoning before EVERY vector test
{emit_pass_calls("%buf_a", "85", "pa")}

  ; Pass B: 0xAA stack poisoning before EVERY vector test
{emit_pass_calls("%buf_b", "-86", "pb")}

  ; Byte-exact comparison of Pass A vs Pass B (catches ANY uninitialized stack/slot read!)
  br label %cmp_loop

cmp_loop:
  %ci = phi i64 [ 0, %entry ], [ %cinext, %cmp_cont ]
  %cpa = getelementptr inbounds i8, ptr %buf_a, i64 %ci
  %cpb = getelementptr inbounds i8, ptr %buf_b, i64 %ci
  %ba = load i8, ptr %cpa, align 1
  %bb = load i8, ptr %cpb, align 1
  %neq = icmp ne i8 %ba, %bb
  br i1 %neq, label %poison_fail, label %cmp_cont

cmp_cont:
  %cinext = add i64 %ci, 1
  %cdone = icmp uge i64 %cinext, {total_bytes}
  br i1 %cdone, label %dump_all, label %cmp_loop

poison_fail:
  %ba32 = zext i8 %ba to i32
  %bb32 = zext i8 %bb to i32
  %pf = call i32 (ptr, ...) @printf(ptr @.pfail_fmt, i64 %ci, i32 %ba32, i32 %bb32)
  ret i32 99

dump_all:
{chr(10).join(sec_print_lines)}
  %ph = call i32 (ptr, ...) @printf(ptr @.hdr_fmt, i64 {final_tot})
  %rc64 = and i64 {final_tot}, 127
  %rc = trunc i64 %rc64 to i32
  ret i32 %rc
}}
"""
    return ir


# ============================================================================
# Generator 5: Large-Frame Offset Boundaries + 0..256B Memop Overlap-Canary
#              Fuzzer (`--modes memframe`)
# ============================================================================

FRAME_BOUNDARY_BANDS: List[Tuple[int, int, int]] = [
    (240, 272, 256),       # signed 9-bit LDUR/STUR boundary (255/256)
    (496, 528, 512),       # 7-bit scaled STP/LDP i64 boundary (504/512)
    (992, 1040, 1024),     # 7-bit scaled STP/LDP Q-reg boundary (1008/1024)
    (4080, 4112, 4096),    # 12-bit ADD/SUB imm12 & LDRB/STRB boundary (4095/4096)
    (8176, 8208, 8192),    # 12-bit scaled LDRH/STRH boundary (8190/8192)
    (16368, 16400, 16384), # 12-bit scaled LDR/STR W-reg boundary (16380/16384)
    (32744, 32784, 32768), # 12-bit scaled LDR/STR X-reg boundary (32760/32768)
    (65504, 65552, 65536), # 12-bit scaled LDR/STR Q-reg boundary (65520/65536)
]

MANDATORY_MEM_LENS: List[int] = (
    list(range(0, 66))
    + [71, 72, 80, 88, 95, 96, 104, 112, 119, 120, 127, 128, 129, 144, 160, 192, 255, 256]
)

MEMMOVE_OVERLAP_DELTAS: List[int] = [0, 1, 3, 7, 8, 15, 16, 31, 32, 63, 64]
MISALIGN_OFFSETS: List[int] = [0, 1, 2, 3, 4, 7]


def gen_memframe_program(seed: int) -> str:
    rng = make_rng("memframe", seed)

    # Pick 2 padding sizes per boundary band (16 large-frame functions total per seed):
    # - First sweeps every single byte in [lo..hi] deterministically across seeds 0..39
    # - Second sweeps from the opposite side / exact boundary so 40 seeds cover 100% of every band!
    frame_funcs: List[Tuple[str, int, str]] = []
    for bidx, (lo, hi, crit) in enumerate(FRAME_BOUNDARY_BANDS):
        span = hi - lo + 1
        p1 = lo + ((seed * 2 + bidx) % span)
        p2 = lo + ((seed * 2 + 1 + bidx * 5) % span)
        if p2 == p1:
            p2 = crit if crit != p1 else lo
        for k, pad_sz in enumerate([p1, p2]):
            fname = f"frame_b{bidx}_{k}"
            cp_len1 = rng.choice([7, 15, 16, 17, 24, 31, 32, 48, 63, 64, 96, 113])
            cp_len2 = rng.choice([1, 8, 16, 23, 33, 47, 64, 72, 95, 120, 128])
            mv_len = rng.choice([15, 16, 31, 32, 48, 64, 80, 96])
            mv_d = rng.choice([1, 3, 7, 8, 15, 16])
            ms_len = rng.choice([16, 31, 32, 48, 64, 96])
            ms_val = rng.randint(1, 254)
            # 14 live GP locals across a cold call inside a loop to force spills at large frame offsets!
            rp_init = []
            rp_phi = []
            rp_step = []
            rp_mix = []
            for ri in range(14):
                c_k = s64_hex_or_dec(u64_rand(rng))
                rp_init.append(f"  %r0_{ri} = xor i64 %s, {c_k}")
                rp_phi.append(f"  %rv_{ri} = phi i64 [ %r0_{ri}, %entry ], [ %rn_{ri}, %lj ]")
                rp_step.append(f"  %rn_{ri} = add i64 %rv_{ri}, %rv_{(ri + 1) % 14}")
                if ri == 0:
                    rp_mix.append("  %rm_0 = add i64 %rn_0, 0")
                else:
                    rp_mix.append(f"  %rm_{ri} = xor i64 %rm_{ri - 1}, %rn_{ri}")

            pad_tail_off = pad_sz - 8
            fn_ir = f"""define internal i64 @{fname}(i64 %s, ptr %err_out) noinline {{
entry:
  %low_slot = alloca [128 x i8], align 16
  %pad = alloca [{pad_sz} x i8], align 16
  %hi_a = alloca [128 x i8], align 16
  %hi_b = alloca [128 x i8], align 16
  %hi_s8 = alloca i8, align 1
  %hi_s16 = alloca i16, align 2
  %hi_s32 = alloca i32, align 4
  %hi_s64 = alloca i64, align 8
  %hi_v16 = alloca <16 x i8>, align 16
  %hi_v32 = alloca <32 x i8>, align 16

  ; Canary markers at head and tail of padding
  store i64 -6148914691236517206, ptr %pad, align 8
  %pad_tail = getelementptr inbounds i8, ptr %pad, i64 {pad_tail_off}
  store i64 6148914691236517205, ptr %pad_tail, align 8

  ; Initialize low_slot, hi_a, hi_b
  call void @fill_pattern(ptr %low_slot, i64 128, i64 %s)
  %s_hi = add i64 %s, 17
  call void @fill_pattern(ptr %hi_a, i64 128, i64 %s_hi)
  %s_hb = add i64 %s, 53
  call void @fill_pattern(ptr %hi_b, i64 128, i64 %s_hb)

  ; Scalar & vector stores to high-offset allocas (> {pad_sz}B!)
  %v8 = trunc i64 %s to i8
  %v16 = trunc i64 %s to i16
  %v32 = trunc i64 %s to i32
  store i8 %v8, ptr %hi_s8, align 1
  store i16 %v16, ptr %hi_s16, align 2
  store i32 %v32, ptr %hi_s32, align 4
  store i64 %s, ptr %hi_s64, align 8
  %ld_v16 = load <16 x i8>, ptr %low_slot, align 16
  %ld_v32 = load <32 x i8>, ptr %low_slot, align 16
  store <16 x i8> %ld_v16, ptr %hi_v16, align 16
  store <32 x i8> %ld_v32, ptr %hi_v32, align 16

  ; Inline memset + low->high memcpy + DUAL-LARGE-OFFSET slot-to-slot memcpy + memmove!
  %ha_ms = getelementptr inbounds i8, ptr %hi_a, i64 8
  call void @llvm.memset.p0.i64(ptr align 1 %ha_ms, i8 {ms_val - 256 if ms_val >= 128 else ms_val}, i64 {ms_len}, i1 false)
  call void @llvm.memcpy.p0.p0.i64(ptr align 1 %hi_a, ptr align 1 %low_slot, i64 {cp_len1}, i1 false)
  ; Dual-large-offset slot-to-slot copy: hi_a -> hi_b (BOTH at offset >= {pad_sz}!)
  call void @llvm.memcpy.p0.p0.i64(ptr align 1 %hi_b, ptr align 1 %hi_a, i64 {cp_len2}, i1 false)
  ; Overlapping forward & backward memmove inside high-offset hi_b
  %hb_fwd = getelementptr inbounds i8, ptr %hi_b, i64 {mv_d}
  call void @llvm.memmove.p0.p0.i64(ptr align 1 %hb_fwd, ptr align 1 %hi_b, i64 {mv_len}, i1 false)
  call void @llvm.memmove.p0.p0.i64(ptr align 1 %hi_b, ptr align 1 %hb_fwd, i64 {mv_len}, i1 false)
  ; Dual-large-offset memmove: hi_b -> hi_a
  call void @llvm.memmove.p0.p0.i64(ptr align 1 %hi_a, ptr align 1 %hi_b, i64 {cp_len1}, i1 false)

  ; High register-pressure loop with cold call (forces callee/caller saves at large frame offsets!)
{chr(10).join(rp_init)}
  br label %lhdr

lhdr:
  %li = phi i64 [ 0, %entry ], [ %linext, %lj ]
{chr(10).join(rp_phi)}
  %cold_c = icmp eq i64 %li, 3
  br i1 %cold_c, label %lcold, label %lj

lcold:
  %cc = call i64 @cold_frame_clobber(i64 %rv_0, i64 %rv_7)
  br label %lj

lj:
  %cm = phi i64 [ 0, %lhdr ], [ %cc, %lcold ]
{chr(10).join(rp_step)}
  %linext = add i64 %li, 1
  %ldone = icmp uge i64 %linext, 6
  br i1 %ldone, label %lexit, label %lhdr

lexit:
{chr(10).join(rp_mix)}
  ; Reload all high-offset scalar & vector slots after cold call + memops
  %r8 = load i8, ptr %hi_s8, align 1
  %r16 = load i16, ptr %hi_s16, align 2
  %r32 = load i32, ptr %hi_s32, align 4
  %r64 = load i64, ptr %hi_s64, align 8
  %rv16 = load <16 x i8>, ptr %hi_v16, align 16
  %rv32 = load <32 x i8>, ptr %hi_v32, align 16
  %r8_64 = zext i8 %r8 to i64
  %r16_64 = zext i16 %r16 to i64
  %r32_64 = zext i32 %r32 to i64
  %rv16_0 = extractelement <16 x i8> %rv16, i32 0
  %rv16_15 = extractelement <16 x i8> %rv16, i32 15
  %rv32_0 = extractelement <32 x i8> %rv32, i32 0
  %rv32_31 = extractelement <32 x i8> %rv32, i32 31
  %e1 = zext i8 %rv16_0 to i64
  %e2 = zext i8 %rv16_15 to i64
  %e3 = zext i8 %rv32_0 to i64
  %e4 = zext i8 %rv32_31 to i64

  ; Check pad canaries weren't clobbered!
  %c_hd = load i64, ptr %pad, align 8
  %c_tl = load i64, ptr %pad_tail, align 8
  %bad_hd = icmp ne i64 %c_hd, -6148914691236517206
  %bad_tl = icmp ne i64 %c_tl, 6148914691236517205
  %bad_c = or i1 %bad_hd, %bad_tl
  br i1 %bad_c, label %canary_bad, label %canary_ok

canary_bad:
  store i64 {pad_sz}, ptr %err_out, align 8
  br label %canary_ok

canary_ok:
  %ha_h = call i64 @fnv_bytes(ptr %hi_a, i64 128)
  %hb_h = call i64 @fnv_bytes(ptr %hi_b, i64 128)
  %m0 = xor i64 %ha_h, %hb_h
  %m1 = mul i64 %m0, 131
  %m2 = xor i64 %m1, %rm_13
  %m3 = xor i64 %m2, %cm
  %m4 = xor i64 %m3, %r64
  %m5 = add i64 %m4, %r32_64
  %m6 = xor i64 %m5, %r16_64
  %m7 = add i64 %m6, %r8_64
  %m8 = xor i64 %m7, %e1
  %m9 = mul i64 %m8, 31
  %m10 = xor i64 %m9, %e2
  %m11 = xor i64 %m10, %e3
  %m12 = add i64 %m11, %e4
  ret i64 %m12
}}"""
            frame_funcs.append((fname, pad_sz, fn_ir))

    # Build constant-length memcpy & memset sweeps (all 83 mandatory lengths + 8 seeded random lengths in 66..254)
    extra_pool = [x for x in range(66, 255) if x not in MANDATORY_MEM_LENS]
    extra_lens = rng.sample(extra_pool, min(8, len(extra_pool)))
    const_lens = sorted(set(MANDATORY_MEM_LENS + extra_lens))

    # 1) Constant-length memcpy sweep with misaligned pointers + prefix/suffix canary guards
    cp_lines: List[str] = [
        "  %src = alloca [512 x i8], align 16",
        "  %dst = alloca [512 x i8], align 16",
        "  call void @fill_pattern(ptr %src, i64 512, i64 %seed)",
    ]
    prev_h = "%seed"
    for idx, clen in enumerate(const_lens):
        d_mis = MISALIGN_OFFSETS[(idx + seed) % len(MISALIGN_OFFSETS)]
        s_mis = MISALIGN_OFFSETS[(idx * 3 + seed + 1) % len(MISALIGN_OFFSETS)]
        d_start = 64 + d_mis
        s_start = 64 + s_mis
        tag = seed * 1009 + idx + 1
        cp_lines.append(f"  call void @fill_pattern(ptr %dst, i64 512, i64 {tag})")
        cp_lines.append(f"  %dp_{idx} = getelementptr inbounds i8, ptr %dst, i64 {d_start}")
        cp_lines.append(f"  %sp_{idx} = getelementptr inbounds i8, ptr %src, i64 {s_start}")
        cp_lines.append(f"  call void @llvm.memcpy.p0.p0.i64(ptr align 1 %dp_{idx}, ptr align 1 %sp_{idx}, i64 {clen}, i1 false)")
        cp_lines.append(f"  %h_{idx} = call i64 @check_canaries_and_hash(ptr %dst, i64 {tag}, i64 {d_start}, i64 {clen}, i64 1, ptr %err_out)")
        cp_lines.append(f"  %acc0_{idx} = mul i64 {prev_h}, 131")
        cp_lines.append(f"  %acc_{idx} = xor i64 %acc0_{idx}, %h_{idx}")
        prev_h = f"%acc_{idx}"
    cp_lines.append(f"  ret i64 {prev_h}")

    # 2) Constant-length memset sweep (zero, non-zero const, and dynamic byte) with misaligned ptrs + canaries
    ms_lines: List[str] = [
        "  %dst = alloca [512 x i8], align 16",
        "  %dyn_b = trunc i64 %seed to i8",
    ]
    prev_h = "%seed"
    for idx, clen in enumerate(const_lens):
        d_mis = MISALIGN_OFFSETS[(idx * 2 + seed) % len(MISALIGN_OFFSETS)]
        d_start = 64 + d_mis
        tag = seed * 2003 + idx + 1
        kind = idx % 3
        if kind == 0:
            val_tok = "0"
        elif kind == 1:
            bv = rng.randint(1, 255)
            val_tok = str(bv - 256 if bv >= 128 else bv)
        else:
            val_tok = "%dyn_b"
        ms_lines.append(f"  call void @fill_pattern(ptr %dst, i64 512, i64 {tag})")
        ms_lines.append(f"  %dp_{idx} = getelementptr inbounds i8, ptr %dst, i64 {d_start}")
        ms_lines.append(f"  call void @llvm.memset.p0.i64(ptr align 1 %dp_{idx}, i8 {val_tok}, i64 {clen}, i1 false)")
        ms_lines.append(f"  %h_{idx} = call i64 @check_canaries_and_hash(ptr %dst, i64 {tag}, i64 {d_start}, i64 {clen}, i64 2, ptr %err_out)")
        ms_lines.append(f"  %acc0_{idx} = mul i64 {prev_h}, 137")
        ms_lines.append(f"  %acc_{idx} = xor i64 %acc0_{idx}, %h_{idx}")
        prev_h = f"%acc_{idx}"
    ms_lines.append(f"  ret i64 {prev_h}")

    # 3) Constant-length memmove overlap sweep (forward dst=src+d AND backward dst=src-d!)
    mv_const_lens = [0, 1, 2, 3, 7, 8, 15, 16, 17, 24, 31, 32, 33, 48, 63, 64, 65, 72, 88, 95, 96, 112, 120, 127, 128, 129, 144, 160, 192, 255, 256]
    mv_lines: List[str] = ["  %buf = alloca [512 x i8], align 16"]
    prev_h = "%seed"
    mv_idx = 0
    for li, clen in enumerate(mv_const_lens):
        # Test 2 overlap deltas per length (rotating through ALL 11 deltas including 0,1,3,7,8,15,16,31,32,63,64)
        for k in range(2):
            d = MEMMOVE_OVERLAP_DELTAS[(li * 2 + k + seed) % len(MEMMOVE_OVERLAP_DELTAS)]
            mis = MISALIGN_OFFSETS[(li + k + seed) % len(MISALIGN_OFFSETS)]
            # Forward overlap: src = 64 + mis, dst = src + d (max end = 64+7+64+256 = 391 <= 448, leaving >= 64B suffix canary!)
            src_f = 64 + mis
            dst_f = src_f + d
            tag_f = seed * 3001 + mv_idx * 2 + 1
            mv_lines.append(f"  call void @fill_pattern(ptr %buf, i64 512, i64 {tag_f})")
            mv_lines.append(f"  %sf_{mv_idx} = getelementptr inbounds i8, ptr %buf, i64 {src_f}")
            mv_lines.append(f"  %df_{mv_idx} = getelementptr inbounds i8, ptr %buf, i64 {dst_f}")
            mv_lines.append(f"  call void @llvm.memmove.p0.p0.i64(ptr align 1 %df_{mv_idx}, ptr align 1 %sf_{mv_idx}, i64 {clen}, i1 false)")
            mv_lines.append(f"  %hf_{mv_idx} = call i64 @check_canaries_and_hash(ptr %buf, i64 {tag_f}, i64 {dst_f}, i64 {clen}, i64 3, ptr %err_out)")
            mv_lines.append(f"  %a0f_{mv_idx} = mul i64 {prev_h}, 139")
            mv_lines.append(f"  %af_{mv_idx} = xor i64 %a0f_{mv_idx}, %hf_{mv_idx}")

            # Backward overlap: dst = 64 + mis, src = dst + d (dst = src - d)
            dst_b = 64 + mis
            src_b = dst_b + d
            tag_b = tag_f + 1
            mv_lines.append(f"  call void @fill_pattern(ptr %buf, i64 512, i64 {tag_b})")
            mv_lines.append(f"  %sb_{mv_idx} = getelementptr inbounds i8, ptr %buf, i64 {src_b}")
            mv_lines.append(f"  %db_{mv_idx} = getelementptr inbounds i8, ptr %buf, i64 {dst_b}")
            mv_lines.append(f"  call void @llvm.memmove.p0.p0.i64(ptr align 1 %db_{mv_idx}, ptr align 1 %sb_{mv_idx}, i64 {clen}, i1 false)")
            mv_lines.append(f"  %hb_{mv_idx} = call i64 @check_canaries_and_hash(ptr %buf, i64 {tag_b}, i64 {dst_b}, i64 {clen}, i64 4, ptr %err_out)")
            mv_lines.append(f"  %a0b_{mv_idx} = mul i64 %af_{mv_idx}, 149")
            mv_lines.append(f"  %ab_{mv_idx} = xor i64 %a0b_{mv_idx}, %hb_{mv_idx}")
            prev_h = f"%ab_{mv_idx}"
            mv_idx += 1
    mv_lines.append(f"  ret i64 {prev_h}")

    # Build pass calls in main() for all 16 frame functions + 4 memop sweep functions
    # Total 21 functions, run under 0x55 and 0xAA 72KB stack poisoning!
    all_tests: List[Tuple[str, str]] = (
        [(fn, f"call i64 @{fn}(i64 %s0, ptr %err)") for fn, _, _ in frame_funcs]
        + [
            ("test_const_memcpy", "call i64 @test_const_memcpy(i64 %s0, ptr %err)"),
            ("test_const_memset", "call i64 @test_const_memset(i64 %s0, ptr %err)"),
            ("test_const_memmove", "call i64 @test_const_memmove(i64 %s0, ptr %err)"),
            ("test_dynamic_memops", "call i64 @test_dynamic_memops(i64 %s0, ptr %err)"),
            ("test_escaped_memmove_and_shuffled_cfg", "call i64 @test_escaped_memmove_and_shuffled_cfg(i64 %s0)"),
        ]
    )

    def emit_mf_pass(pfx: str, pat_lit: str) -> Tuple[str, str]:
        lines: List[str] = []
        acc_reg = "0"
        for idx, (tname, call_expr) in enumerate(all_tests):
            lines.append(f"  call void @poison_stack_72k(i8 {pat_lit})")
            lines.append(f"  %{pfx}_r{idx} = {call_expr}")
            if idx == 0:
                lines.append(f"  %{pfx}_a0 = add i64 %{pfx}_r0, 0")
            else:
                lines.append(f"  %{pfx}_m{idx} = mul i64 %{pfx}_a{idx - 1}, 131")
                lines.append(f"  %{pfx}_a{idx} = xor i64 %{pfx}_m{idx}, %{pfx}_r{idx}")
            acc_reg = f"%{pfx}_a{idx}"
        return "\n".join(lines), acc_reg

    pass_a_ir, tot_a = emit_mf_pass("pa", "85")
    pass_b_ir, tot_b = emit_mf_pass("pb", "-86")

    # Compare every individual test result between Pass A and Pass B
    cmp_lines: List[str] = []
    for idx in range(len(all_tests)):
        cmp_lines.append(f"  %df_{idx} = xor i64 %pa_r{idx}, %pb_r{idx}")
        if idx == 0:
            cmp_lines.append("  %dor_0 = add i64 %df_0, 0")
        else:
            cmp_lines.append(f"  %dor_{idx} = or i64 %dor_{idx - 1}, %df_{idx}")
    final_diff = f"%dor_{len(all_tests) - 1}"

    seed_val = s64_hex_or_dec(u64_rand(rng))
    ok_fmt_len, ok_fmt_lit = llvm_cstr(
        f"memframe seed={seed:04d} frames=%016llx cp=%016llx ms=%016llx mv=%016llx dyn=%016llx tot=%016llx\n"
    )
    pf_fmt_len, pf_fmt_lit = llvm_cstr(
        f"POISON_MISMATCH memframe seed={seed:04d} a=%016llx b=%016llx diff=%016llx\n"
    )
    cn_fmt_len, cn_fmt_lit = llvm_cstr(
        f"CANARY_CLOBBER memframe seed={seed:04d} code=%lld\n"
    )
    n_fr = len(frame_funcs)

    ir = f"""; Seed {seed} - Large-Frame Offset Boundaries + 0..256B Memop Overlap-Canary Sweep
target datalayout = "{DATA_LAYOUT}"
target triple = "{TARGET_TRIPLE}"

declare i32 @printf(ptr, ...)
declare void @llvm.memcpy.p0.p0.i64(ptr noalias nocapture writeonly, ptr noalias nocapture readonly, i64, i1 immarg)
declare void @llvm.memmove.p0.p0.i64(ptr nocapture, ptr nocapture readonly, i64, i1 immarg)
declare void @llvm.memset.p0.i64(ptr nocapture writeonly, i8, i64, i1 immarg)

@.ok_fmt = private unnamed_addr constant [{ok_fmt_len} x i8] {ok_fmt_lit}, align 1
@.pf_fmt = private unnamed_addr constant [{pf_fmt_len} x i8] {pf_fmt_lit}, align 1
@.cn_fmt = private unnamed_addr constant [{cn_fmt_len} x i8] {cn_fmt_lit}, align 1
@g_deltas = private unnamed_addr constant [10 x i64] [i64 1, i64 3, i64 7, i64 8, i64 15, i64 16, i64 31, i64 32, i64 63, i64 64], align 8
@g_mis = private unnamed_addr constant [6 x i64] [i64 0, i64 1, i64 2, i64 3, i64 4, i64 7], align 8

define internal i64 @hide_i64(i64 %x) noinline {{
entry:
  ret i64 %x
}}

; 72KB volatile stack poisoner (covers even 65552-byte frames!)
define internal void @poison_stack_72k(i8 %pat) noinline {{
entry:
  %buf = alloca [73728 x i8], align 16
  %p64 = zext i8 %pat to i64
  %pat64 = mul i64 %p64, 72340172838076673
  br label %loop
loop:
  %i = phi i64 [ 0, %entry ], [ %inext, %loop ]
  %p = getelementptr inbounds i8, ptr %buf, i64 %i
  store volatile i64 %pat64, ptr %p, align 8
  %inext = add i64 %i, 8
  %done = icmp uge i64 %inext, 73728
  br i1 %done, label %exit, label %loop
exit:
  ret void
}}

define internal i64 @cold_frame_clobber(i64 %a, i64 %b) noinline {{
entry:
  %t0 = mul i64 %a, -4658895280553007687
  %t1 = xor i64 %t0, %b
  %t2 = lshr i64 %t1, 29
  %t3 = xor i64 %t1, %t2
  ret i64 %t3
}}

define internal void @fill_pattern(ptr %buf, i64 %len, i64 %tag) noinline {{
entry:
  br label %loop
loop:
  %i = phi i64 [ 0, %entry ], [ %inext, %loop ]
  %t0 = mul i64 %tag, 37
  %t1 = mul i64 %i, 131
  %t2 = add i64 %t0, %t1
  %t3 = add i64 %t2, 17
  %b = trunc i64 %t3 to i8
  %p = getelementptr inbounds i8, ptr %buf, i64 %i
  store i8 %b, ptr %p, align 1
  %inext = add i64 %i, 1
  %done = icmp uge i64 %inext, %len
  br i1 %done, label %exit, label %loop
exit:
  ret void
}}

define internal i64 @fnv_bytes(ptr %buf, i64 %len) noinline {{
entry:
  br label %loop
loop:
  %i = phi i64 [ 0, %entry ], [ %inext, %loop ]
  %h = phi i64 [ -3750763034362895579, %entry ], [ %hnext, %loop ]
  %p = getelementptr inbounds i8, ptr %buf, i64 %i
  %b = load i8, ptr %p, align 1
  %b64 = zext i8 %b to i64
  %hx = xor i64 %h, %b64
  %hnext = mul i64 %hx, 1099511628211
  %inext = add i64 %i, 1
  %done = icmp uge i64 %inext, %len
  br i1 %done, label %exit, label %loop
exit:
  ret i64 %hnext
}}

; Verifies EVERY guard byte outside [mod_start .. mod_start+mod_len) is untouched,
; records error code into *err_out if ANY canary was clobbered, and hashes all 512 bytes!
define internal i64 @check_canaries_and_hash(ptr %buf, i64 %tag, i64 %mod_start, i64 %mod_len, i64 %op_id, ptr %err_out) noinline {{
entry:
  %mod_end = add i64 %mod_start, %mod_len
  br label %loop
loop:
  %i = phi i64 [ 0, %entry ], [ %inext, %loop_next ]
  %h = phi i64 [ -3750763034362895579, %entry ], [ %hnext, %loop_next ]
  %p = getelementptr inbounds i8, ptr %buf, i64 %i
  %b = load i8, ptr %p, align 1
  %b64 = zext i8 %b to i64
  %hx = xor i64 %h, %b64
  %hnext = mul i64 %hx, 1099511628211
  %is_pre = icmp ult i64 %i, %mod_start
  %is_post = icmp uge i64 %i, %mod_end
  %is_guard = or i1 %is_pre, %is_post
  br i1 %is_guard, label %check_guard, label %loop_next

check_guard:
  %t0 = mul i64 %tag, 37
  %t1 = mul i64 %i, 131
  %t2 = add i64 %t0, %t1
  %t3 = add i64 %t2, 17
  %exp = trunc i64 %t3 to i8
  %clob = icmp ne i8 %b, %exp
  br i1 %clob, label %rec_err, label %loop_next

rec_err:
  %e0 = mul i64 %op_id, 1000000
  %e1 = mul i64 %mod_len, 1000
  %e2 = add i64 %e0, %e1
  %code = add i64 %e2, %i
  store i64 %code, ptr %err_out, align 8
  br label %loop_next

loop_next:
  %inext = add i64 %i, 1
  %done = icmp uge i64 %inext, 512
  br i1 %done, label %exit, label %loop

exit:
  ret i64 %hnext
}}

; ---- Part A: 16 Large-Frame Boundary Functions (2 per AArch64 encoding boundary band) ----
{chr(10).join(fn_ir for _, _, fn_ir in frame_funcs)}

; ---- Part B: 0..256B Constant-Length memcpy Sweep (misaligned + canaries) ----
define internal i64 @test_const_memcpy(i64 %seed, ptr %err_out) noinline {{
entry:
{chr(10).join(cp_lines)}
}}

; ---- Part C: 0..256B Constant-Length memset Sweep (zero/const/dynamic + canaries) ----
define internal i64 @test_const_memset(i64 %seed, ptr %err_out) noinline {{
entry:
{chr(10).join(ms_lines)}
}}

; ---- Part D: 0..256B Constant-Length memmove Forward/Backward Overlap Sweep ----
define internal i64 @test_const_memmove(i64 %seed, ptr %err_out) noinline {{
entry:
{chr(10).join(mv_lines)}
}}

; ---- Part E: Dynamic-Length 0..256B memcpy / memset / memmove Overlap Sweep ----
define internal i64 @test_dynamic_memops(i64 %seed, ptr %err_out) noinline {{
entry:
  %src = alloca [512 x i8], align 16
  %dst = alloca [512 x i8], align 16
  call void @fill_pattern(ptr %src, i64 512, i64 %seed)
  br label %loop

loop:
  %len = phi i64 [ 0, %entry ], [ %len_next, %loop ]
  %acc = phi i64 [ %seed, %entry ], [ %acc_next, %loop ]
  %m_idx = urem i64 %len, 6
  %m_ptr = getelementptr inbounds [6 x i64], ptr @g_mis, i64 0, i64 %m_idx
  %mis = load i64, ptr %m_ptr, align 8
  %d_idx = urem i64 %len, 10
  %d_ptr = getelementptr inbounds [10 x i64], ptr @g_deltas, i64 0, i64 %d_idx
  %delta = load i64, ptr %d_ptr, align 8

  ; Dynamic memcpy
  %tag1 = add i64 %len, 1001
  call void @fill_pattern(ptr %dst, i64 512, i64 %tag1)
  %dstart = add i64 64, %mis
  %dp = getelementptr inbounds i8, ptr %dst, i64 %dstart
  %sstart = add i64 64, %m_idx
  %sp = getelementptr inbounds i8, ptr %src, i64 %sstart
  call void @llvm.memcpy.p0.p0.i64(ptr align 1 %dp, ptr align 1 %sp, i64 %len, i1 false)
  %h1 = call i64 @check_canaries_and_hash(ptr %dst, i64 %tag1, i64 %dstart, i64 %len, i64 5, ptr %err_out)

  ; Dynamic memset
  %tag2 = add i64 %len, 2001
  call void @fill_pattern(ptr %dst, i64 512, i64 %tag2)
  %fval = trunc i64 %len to i8
  call void @llvm.memset.p0.i64(ptr align 1 %dp, i8 %fval, i64 %len, i1 false)
  %h2 = call i64 @check_canaries_and_hash(ptr %dst, i64 %tag2, i64 %dstart, i64 %len, i64 6, ptr %err_out)

  ; Dynamic forward-overlap memmove (dst = src + delta)
  %tag3 = add i64 %len, 3001
  call void @fill_pattern(ptr %dst, i64 512, i64 %tag3)
  %f_dst_off = add i64 %dstart, %delta
  %f_dst = getelementptr inbounds i8, ptr %dst, i64 %f_dst_off
  call void @llvm.memmove.p0.p0.i64(ptr align 1 %f_dst, ptr align 1 %dp, i64 %len, i1 false)
  %h3 = call i64 @check_canaries_and_hash(ptr %dst, i64 %tag3, i64 %f_dst_off, i64 %len, i64 7, ptr %err_out)

  ; Dynamic backward-overlap memmove (dst = src - delta)
  %tag4 = add i64 %len, 4001
  call void @fill_pattern(ptr %dst, i64 512, i64 %tag4)
  call void @llvm.memmove.p0.p0.i64(ptr align 1 %dp, ptr align 1 %f_dst, i64 %len, i1 false)
  %h4 = call i64 @check_canaries_and_hash(ptr %dst, i64 %tag4, i64 %dstart, i64 %len, i64 8, ptr %err_out)

  %t0 = mul i64 %acc, 131
  %t1 = xor i64 %t0, %h1
  %t2 = xor i64 %t1, %h2
  %t3 = mul i64 %t2, 31
  %t4 = xor i64 %t3, %h3
  %acc_next = xor i64 %t4, %h4
  %len_next = add i64 %len, 1
  %done = icmp ugt i64 %len_next, 256
  br i1 %done, label %exit, label %loop

exit:
  ret i64 %acc_next
}}

; ---- Part F: Escaped/Dynamically-Indexed Small Memmove + Shuffled Acyclic CFG Blocks ----
define internal i64 @test_escaped_memmove_and_shuffled_cfg(i64 %seed) noinline {{
entry:
  %buf = alloca [64 x i8], align 8
  %k0 = xor i64 %seed, 123456789012345
  %k1 = mul i64 %seed, 6364136223846793005
  %k2 = add i64 %k0, %k1
  %k3 = xor i64 %k1, %k2
  store i64 %k0, ptr %buf, align 8
  %p8 = getelementptr inbounds i8, ptr %buf, i64 8
  store i64 %k1, ptr %p8, align 8
  %p16 = getelementptr inbounds i8, ptr %buf, i64 16
  store i64 %k2, ptr %p16, align 8
  %p24 = getelementptr inbounds i8, ptr %buf, i64 24
  store i64 %k3, ptr %p24, align 8
  %p32 = getelementptr inbounds i8, ptr %buf, i64 32
  store i64 %seed, ptr %p32, align 8
  %p40 = getelementptr inbounds i8, ptr %buf, i64 40
  store i64 %k0, ptr %p40, align 8
  %p48 = getelementptr inbounds i8, ptr %buf, i64 48
  store i64 %k1, ptr %p48, align 8
  %p56 = getelementptr inbounds i8, ptr %buf, i64 56
  store i64 %k2, ptr %p56, align 8
  %bit = and i64 %seed, 1
  %is_z = icmp eq i64 %bit, 0
  ; Jump forward to out-of-order acyclic blocks (entry -> bb_hi -> bb_mid -> bb_lo -> done)
  br i1 %is_z, label %bb_hi, label %bb_mid

done:
  %d0 = phi i64 [ %m_lo, %bb_lo ]
  %r0 = load i64, ptr %buf, align 8
  %r1 = load i64, ptr %p8, align 8
  %r2 = load i64, ptr %p16, align 8
  %r3 = load i64, ptr %p24, align 8
  %r4 = load i64, ptr %p32, align 8
  %r5 = load i64, ptr %p40, align 8
  %x0 = xor i64 %d0, %r0
  %x1 = add i64 %x0, %r1
  %x2 = xor i64 %x1, %r2
  %x3 = add i64 %x2, %r3
  %x4 = xor i64 %x3, %r4
  %x5 = add i64 %x4, %r5
  ret i64 %x5

bb_lo:
  %lo_in = phi i64 [ %m_mid, %bb_mid ]
  %off2 = and i64 %lo_in, 15
  %dp2 = getelementptr inbounds i8, ptr %buf, i64 %off2
  ; Forward overlapping dynamic small memmove (32B) with surrounding stores
  call void @llvm.memmove.p0.p0.i64(ptr align 1 %dp2, ptr align 1 %buf, i64 32, i1 false)
  store i64 %lo_in, ptr %p16, align 8
  %m_lo = call i64 @cold_frame_clobber(i64 %lo_in, i64 %k3)
  br label %done

bb_mid:
  %mid_in = phi i64 [ %k2, %entry ], [ %m_hi, %bb_hi ]
  %off1 = and i64 %mid_in, 31
  %sp1 = getelementptr inbounds i8, ptr %buf, i64 %off1
  ; Backward overlapping dynamic small memmove (32B) with surrounding stores
  call void @llvm.memmove.p0.p0.i64(ptr align 1 %buf, ptr align 1 %sp1, i64 32, i1 false)
  store i64 %k0, ptr %sp1, align 1
  %m_mid = call i64 @cold_frame_clobber(i64 %mid_in, i64 %k1)
  br label %bb_lo

bb_hi:
  %off0 = and i64 %k1, 23
  %sp0 = getelementptr inbounds i8, ptr %buf, i64 %off0
  call void @llvm.memmove.p0.p0.i64(ptr align 1 %sp0, ptr align 1 %p8, i64 24, i1 false)
  %m_hi = call i64 @cold_frame_clobber(i64 %k0, i64 %k2)
  br label %bb_mid
}}

define i32 @main() {{
entry:
  %s0 = call i64 @hide_i64(i64 {seed_val})
  %err = alloca i64, align 8
  store i64 0, ptr %err, align 8

  ; Pass A: 0x55 72KB stack poisoning before EVERY test
{pass_a_ir}

  ; Pass B: 0xAA 72KB stack poisoning before EVERY test
{pass_b_ir}

  ; Check canary clobber first
  %ec = load i64, ptr %err, align 8
  %has_cn = icmp ne i64 %ec, 0
  br i1 %has_cn, label %canary_fail, label %check_poison

canary_fail:
  %pcn = call i32 (ptr, ...) @printf(ptr @.cn_fmt, i64 %ec)
  ret i32 98

check_poison:
{chr(10).join(cmp_lines)}
  %bad_p = icmp ne i64 {final_diff}, 0
  br i1 %bad_p, label %poison_fail, label %ok

poison_fail:
  %ppf = call i32 (ptr, ...) @printf(ptr @.pf_fmt, i64 {tot_a}, i64 {tot_b}, i64 {final_diff})
  ret i32 99

ok:
  %pok = call i32 (ptr, ...) @printf(ptr @.ok_fmt, i64 %pa_a{n_fr - 1}, i64 %pa_r{n_fr}, i64 %pa_r{n_fr + 1}, i64 %pa_r{n_fr + 2}, i64 %pa_r{n_fr + 3}, i64 {tot_a})
  %rc64 = and i64 {tot_a}, 127
  %rc = trunc i64 %rc64 to i32
  ret i32 %rc
}}
"""
    return ir


# ============================================================================
# Corpus Coverage Checker (`--check-corpus`)
# ============================================================================

_VEC_OP_RE = re.compile(
    r"=\s*([a-z]+)\s+"
    r"(?:(?:nsw|nuw|exact|inbounds|nneg|disjoint|fast|nnan|ninf|nsz|arcp|contract|afn|reassoc)\s+)*"
    r"((?:eq|ne|ugt|uge|ult|ule|sgt|sge|slt|sle|oeq|one|ogt|oge|olt|ole|ord|uno|ueq|une)\s+)?"
    r"(<[^>]+>)"
)
_VEC_STORE_RE = re.compile(r"^\s*store\s+(?:volatile\s+)?(<[^>]+>)")
_VEC_SELECT_SCALAR_RE = re.compile(r"=\s*select\s+(?:[a-z]+\s+)*(i1)\s+[^,]+,\s*(<[^>]+>)")
_INTR_CALL_RE = re.compile(r"\bcall\s+[^@\n]*@(llvm\.[a-zA-Z0-9_.]+)\s*\(")
_TO_TY_RE = re.compile(r"\bto\s+(<[^>]+>|[a-z][0-9a-z]*)")


def _is_tracked_intrinsic(name: str) -> bool:
    return (
        ".v" in name
        or ".neon." in name
        or ".vector." in name
        or ".crypto." in name
        or name.startswith(("llvm.memcpy.", "llvm.memmove.", "llvm.memset."))
    )


def extract_ir_signatures(ir_text: str) -> Tuple[collections.Counter, collections.Counter]:
    """Harvest all unique vector (op, type_sig) and vector/memory intrinsic signatures."""
    vec_ops: collections.Counter = collections.Counter()
    intrs: collections.Counter = collections.Counter()

    for m in _INTR_CALL_RE.finditer(ir_text):
        iname = m.group(1)
        if _is_tracked_intrinsic(iname):
            intrs[iname] += 1

    for line in ir_text.splitlines():
        if "<" not in line or " x " not in line or ">" not in line:
            continue
        ms = _VEC_STORE_RE.match(line)
        if ms:
            vec_ops[("store", ms.group(1))] += 1
            continue
        msel = _VEC_SELECT_SCALAR_RE.search(line)
        if msel:
            vec_ops[("select", f"i1 -> {msel.group(2)}")] += 1
            continue
        m = _VEC_OP_RE.search(line)
        if not m:
            continue
        op = m.group(1)
        if op in ("call", "getelementptr"):
            continue
        pred = (m.group(2) or "").strip()
        ty = m.group(3)
        if op in ("zext", "sext", "trunc", "bitcast", "sitofp", "uitofp", "fptosi", "fptoui", "fpext", "fptrunc"):
            tm = _TO_TY_RE.search(line)
            sig = f"{ty} -> {tm.group(1)}" if tm else ty
        elif op == "shufflevector":
            vecs = re.findall(r"<[^>]+>", line)
            if len(vecs) >= 3:
                sig = f"{vecs[0]} | {vecs[2]}"
            else:
                sig = ty
        elif op == "select":
            vecs = re.findall(r"<[^>]+>", line)
            sig = f"{vecs[0]} -> {vecs[1]}" if len(vecs) >= 2 else ty
        elif pred:
            sig = f"{pred} {ty}"
        else:
            sig = ty
        vec_ops[(op, sig)] += 1

    return vec_ops, intrs


def check_corpus_coverage(corpus_dir: Path) -> int:
    if not corpus_dir.is_dir():
        print(f"[check-corpus] FAIL: corpus directory does not exist: {corpus_dir}", file=sys.stderr)
        return 1

    ll_files = sorted(glob.glob(str(corpus_dir / "*" / "ir" / "*.ll")))
    if not ll_files:
        print(f"[check-corpus] FAIL: no macro IR files found under {corpus_dir}/*/ir/*.ll", file=sys.stderr)
        return 1

    corpus_ops: collections.Counter = collections.Counter()
    corpus_intrs: collections.Counter = collections.Counter()
    op_apps: Dict[Tuple[str, str], Set[str]] = collections.defaultdict(set)
    intr_apps: Dict[str, Set[str]] = collections.defaultdict(set)
    apps: Set[str] = set()

    for fpath in ll_files:
        app = Path(fpath).parent.parent.name
        apps.add(app)
        txt = Path(fpath).read_text(encoding="utf-8", errors="replace")
        vops, intrs = extract_ir_signatures(txt)
        corpus_ops.update(vops)
        corpus_intrs.update(intrs)
        for k in vops:
            op_apps[k].add(app)
        for k in intrs:
            intr_apps[k].add(app)

    # Harvest signatures exercised by `vector` + `memframe` modes (across 8 seeds)
    fuzz_ops: collections.Counter = collections.Counter()
    fuzz_intrs: collections.Counter = collections.Counter()
    for sd in range(8):
        for gen_txt in (gen_vector_program(sd), gen_memframe_program(sd)):
            vops, intrs = extract_ir_signatures(gen_txt)
            fuzz_ops.update(vops)
            fuzz_intrs.update(intrs)

    print(f"\n=== Macro-IR Corpus Coverage Check (`vector` + `memframe`) ===")
    print(f"Corpus root : {corpus_dir}")
    print(f"Apps ({len(apps)})    : {', '.join(sorted(apps))}")
    print(f"IR files    : {len(ll_files)}")

    op_covered = sum(1 for k in corpus_ops if k in fuzz_ops)
    intr_covered = sum(1 for k in corpus_intrs if k in fuzz_intrs)
    total_sigs = len(corpus_ops) + len(corpus_intrs)
    total_cov = op_covered + intr_covered

    print(f"\n--- Vector/Memory Intrinsics ({intr_covered}/{len(corpus_intrs)} covered) ---")
    print(f"{'Status':8s} {'CorpusCnt':>9s} {'Intrinsic':40s} {'Apps'}")
    print("-" * 80)
    for k, cnt in corpus_intrs.most_common():
        st = "COVERED" if k in fuzz_intrs else "MISSING"
        alist = ",".join(sorted(intr_apps[k]))
        print(f"{st:8s} {cnt:9d} {k:40s} {alist}")

    print(f"\n--- Vector Operations ({op_covered}/{len(corpus_ops)} covered) ---")
    print(f"{'Status':8s} {'CorpusCnt':>9s} {'Op':16s} {'Type Signature':34s} {'Apps'}")
    print("-" * 92)
    for (op, sig), cnt in corpus_ops.most_common():
        st = "COVERED" if (op, sig) in fuzz_ops else "MISSING"
        alist = ",".join(sorted(op_apps[(op, sig)]))
        print(f"{st:8s} {cnt:9d} {op:16s} {sig:34s} {alist}")

    pct = (100.0 * total_cov / total_sigs) if total_sigs else 0.0
    print(
        f"\nOverall Corpus Signature Coverage: {total_cov}/{total_sigs} ({pct:.1f}%) "
        f"[ops={op_covered}/{len(corpus_ops)}, intrinsics={intr_covered}/{len(corpus_intrs)}]"
    )
    print(
        f"Extra signatures exercised by vector+memframe beyond corpus: "
        f"{len(set(fuzz_ops) - set(corpus_ops))} vector ops, "
        f"{len(set(fuzz_intrs) - set(corpus_intrs))} intrinsics"
    )
    if total_sigs == 0:
        print("[check-corpus] FAIL: corpus yielded 0 tracked IR signatures", file=sys.stderr)
        return 1
    if total_cov < total_sigs:
        missing = total_sigs - total_cov
        print(
            f"[check-corpus] FAIL: {missing} corpus IR signature(s) uncovered "
            f"({total_cov}/{total_sigs})",
            file=sys.stderr,
        )
        return 1
    return 0


def run_vector_seed(
    seed: int,
    oxozone: str,
    clang: str,
    timeout: float,
    repro_root: Path,
    keep_temp: bool,
) -> SeedOutcome:
    t0 = time.monotonic()
    td = tempfile.mkdtemp(prefix=f"oxo-fuzz-vector-{seed}-")
    ir_src = gen_vector_program(seed)
    ll_path = os.path.join(td, f"seed_{seed}.ll")
    Path(ll_path).write_text(ir_src, encoding="utf-8")
    saved_files = {f"seed_{seed}.ll": ir_src}

    def fail(stage: str, detail: str) -> SeedOutcome:
        rdir = save_repro(repro_root, "vector", seed, saved_files, stage, detail)
        if not keep_temp:
            shutil.rmtree(td, ignore_errors=True)
        return SeedOutcome("vector", seed, False, stage, detail, time.monotonic() - t0, rdir)

    try:
        # Oracle: clang -O3
        oracle_exe = os.path.join(td, "oracle_exe")
        r_ora = run_cmd([
            clang, "-O3", "-mcpu=apple-m1", f"--target={CLANG_TARGET}",
            "-Wno-override-module", ll_path, "-o", oracle_exe,
        ], timeout)
        if not r_ora.ok:
            return fail("oracle_compile", _format_cmd_err("clang -O3", r_ora))

        # Candidate O0: oxozone -O0 --verify-alloc -c + oxozone direct ld
        cand_o0_o = os.path.join(td, "cand_o0.o")
        cand_o0_exe = os.path.join(td, "cand_o0_exe")
        r_o0_c = run_cmd([oxozone, "-O0", "--verify-alloc", "-c", ll_path, "-o", cand_o0_o], timeout)
        if not r_o0_c.ok:
            return fail("oxozone_O0_compile", _format_cmd_err("oxozone -O0 --verify-alloc -c", r_o0_c))
        r_o0_l = run_cmd([oxozone, f"--target={CLANG_TARGET}", cand_o0_o, "-o", cand_o0_exe], timeout)
        if not r_o0_l.ok:
            return fail("oxozone_O0_ld", _format_cmd_err("oxozone direct ld (-O0)", r_o0_l))

        # Candidate O3: oxozone -O3 --verify-alloc -c + oxozone direct ld
        cand_o3_o = os.path.join(td, "cand_o3.o")
        cand_o3_exe = os.path.join(td, "cand_o3_exe")
        r_o3_c = run_cmd([oxozone, "-O3", "--verify-alloc", "-c", ll_path, "-o", cand_o3_o], timeout)
        if not r_o3_c.ok:
            return fail("oxozone_O3_compile", _format_cmd_err("oxozone -O3 --verify-alloc -c", r_o3_c))
        r_o3_l = run_cmd([oxozone, f"--target={CLANG_TARGET}", cand_o3_o, "-o", cand_o3_exe], timeout)
        if not r_o3_l.ok:
            return fail("oxozone_O3_ld", _format_cmd_err("oxozone direct ld (-O3)", r_o3_l))

        # Candidate Direct-Exe: oxozone --batch -O3 --verify-alloc --lto off --direct-exe + codesign
        cand_de_exe = os.path.join(td, "cand_de_exe")
        r_de = run_cmd([
            oxozone, "--batch", "-O3", "--verify-alloc", "--lto", "off", "--direct-exe", "--time",
            ll_path, "-o", cand_de_exe,
        ], timeout)
        if not r_de.ok:
            return fail("oxozone_direct_exe", _format_cmd_err("oxozone --direct-exe", r_de))
        if "direct-exe fallback" in r_de.stderr:
            return fail("direct_exe_fallback", _format_cmd_err("unexpected direct-exe fallback", r_de))
        r_cs = verify_codesign(cand_de_exe, timeout)
        if not r_cs.ok:
            return fail("codesign_direct_exe", _format_cmd_err("codesign --verify --strict", r_cs))

        # Execute Oracle, O0, O3, Direct-Exe
        e_ora = run_exe(oracle_exe, timeout)
        if e_ora.timed_out or "POISON_MISMATCH" in e_ora.stdout:
            return fail("oracle_exec_or_poison", _format_cmd_err("oracle exec", e_ora))

        for label, stg_pfx, exe_p in [
            ("oxozone -O0", "O0", cand_o0_exe),
            ("oxozone -O3", "O3", cand_o3_exe),
            ("oxozone -O3 --direct-exe", "direct_exe", cand_de_exe),
        ]:
            ev = run_exe(exe_p, timeout)
            if "POISON_MISMATCH" in ev.stdout:
                return fail(f"poison_mismatch_{stg_pfx}", _format_diff(f"{label} (0x55 vs 0xAA stack poison)", e_ora, ev))
            if ev.timed_out or ev.returncode != e_ora.returncode or ev.stdout != e_ora.stdout:
                return fail(f"parity_{stg_pfx}", _format_diff(label, e_ora, ev))

        if not keep_temp:
            shutil.rmtree(td, ignore_errors=True)
        return SeedOutcome("vector", seed, True, elapsed_s=time.monotonic() - t0)
    except Exception as ex:
        return fail("harness_exception", f"{type(ex).__name__}: {ex}")


def run_memframe_seed(
    seed: int,
    oxozone: str,
    clang: str,
    timeout: float,
    repro_root: Path,
    keep_temp: bool,
) -> SeedOutcome:
    t0 = time.monotonic()
    td = tempfile.mkdtemp(prefix=f"oxo-fuzz-memframe-{seed}-")
    ir_src = gen_memframe_program(seed)
    ll_path = os.path.join(td, f"seed_{seed}.ll")
    Path(ll_path).write_text(ir_src, encoding="utf-8")
    saved_files = {f"seed_{seed}.ll": ir_src}

    def fail(stage: str, detail: str) -> SeedOutcome:
        rdir = save_repro(repro_root, "memframe", seed, saved_files, stage, detail)
        if not keep_temp:
            shutil.rmtree(td, ignore_errors=True)
        return SeedOutcome("memframe", seed, False, stage, detail, time.monotonic() - t0, rdir)

    try:
        # Oracle: clang -O3
        oracle_exe = os.path.join(td, "oracle_exe")
        r_ora = run_cmd([
            clang, "-O3", "-mcpu=apple-m1", f"--target={CLANG_TARGET}",
            "-Wno-override-module", ll_path, "-o", oracle_exe,
        ], timeout)
        if not r_ora.ok:
            return fail("oracle_compile", _format_cmd_err("clang -O3", r_ora))

        # Candidate O0: oxozone -O0 --verify-alloc -c + oxozone direct ld
        cand_o0_o = os.path.join(td, "cand_o0.o")
        cand_o0_exe = os.path.join(td, "cand_o0_exe")
        r_o0_c = run_cmd([oxozone, "-O0", "--verify-alloc", "-c", ll_path, "-o", cand_o0_o], timeout)
        if not r_o0_c.ok:
            return fail("oxozone_O0_compile", _format_cmd_err("oxozone -O0 --verify-alloc -c", r_o0_c))
        r_o0_l = run_cmd([oxozone, f"--target={CLANG_TARGET}", cand_o0_o, "-o", cand_o0_exe], timeout)
        if not r_o0_l.ok:
            return fail("oxozone_O0_ld", _format_cmd_err("oxozone direct ld (-O0)", r_o0_l))

        # Candidate O3: oxozone -O3 --verify-alloc -c + oxozone direct ld
        cand_o3_o = os.path.join(td, "cand_o3.o")
        cand_o3_exe = os.path.join(td, "cand_o3_exe")
        r_o3_c = run_cmd([oxozone, "-O3", "--verify-alloc", "-c", ll_path, "-o", cand_o3_o], timeout)
        if not r_o3_c.ok:
            return fail("oxozone_O3_compile", _format_cmd_err("oxozone -O3 --verify-alloc -c", r_o3_c))
        r_o3_l = run_cmd([oxozone, f"--target={CLANG_TARGET}", cand_o3_o, "-o", cand_o3_exe], timeout)
        if not r_o3_l.ok:
            return fail("oxozone_O3_ld", _format_cmd_err("oxozone direct ld (-O3)", r_o3_l))

        # Candidate Direct-Exe: oxozone --batch -O3 --verify-alloc --lto off --direct-exe + codesign
        cand_de_exe = os.path.join(td, "cand_de_exe")
        r_de = run_cmd([
            oxozone, "--batch", "-O3", "--verify-alloc", "--lto", "off", "--direct-exe", "--time",
            ll_path, "-o", cand_de_exe,
        ], timeout)
        if not r_de.ok:
            return fail("oxozone_direct_exe", _format_cmd_err("oxozone --direct-exe", r_de))
        if "direct-exe fallback" in r_de.stderr:
            return fail("direct_exe_fallback", _format_cmd_err("unexpected direct-exe fallback", r_de))
        r_cs = verify_codesign(cand_de_exe, timeout)
        if not r_cs.ok:
            return fail("codesign_direct_exe", _format_cmd_err("codesign --verify --strict", r_cs))

        # Execute Oracle, O0, O3, Direct-Exe
        e_ora = run_exe(oracle_exe, timeout)
        if e_ora.timed_out or "POISON_MISMATCH" in e_ora.stdout or "CANARY_CLOBBER" in e_ora.stdout:
            return fail("oracle_exec_err", _format_cmd_err("oracle exec", e_ora))

        for label, stg_pfx, exe_p in [
            ("oxozone -O0", "O0", cand_o0_exe),
            ("oxozone -O3", "O3", cand_o3_exe),
            ("oxozone -O3 --direct-exe", "direct_exe", cand_de_exe),
        ]:
            ev = run_exe(exe_p, timeout)
            if "CANARY_CLOBBER" in ev.stdout:
                return fail(f"canary_clobber_{stg_pfx}", _format_diff(f"{label} (out-of-bounds canary write)", e_ora, ev))
            if "POISON_MISMATCH" in ev.stdout:
                return fail(f"poison_mismatch_{stg_pfx}", _format_diff(f"{label} (0x55 vs 0xAA stack poison)", e_ora, ev))
            if ev.timed_out or ev.returncode != e_ora.returncode or ev.stdout != e_ora.stdout:
                return fail(f"parity_{stg_pfx}", _format_diff(label, e_ora, ev))

        if not keep_temp:
            shutil.rmtree(td, ignore_errors=True)
        return SeedOutcome("memframe", seed, True, elapsed_s=time.monotonic() - t0)
    except Exception as ex:
        return fail("harness_exception", f"{type(ex).__name__}: {ex}")


# ============================================================================
# Generator 6: True Structural CFG Fuzzer (`--modes structural`)
# ============================================================================

def _emit_shuffled_blocks(
    rng: random.Random,
    entry_lines: List[str],
    other_blocks: List[Tuple[str, List[str]]],
) -> str:
    """Emit entry block first, followed by all other blocks in a per-seed random order."""
    shuffled = list(other_blocks)
    rng.shuffle(shuffled)
    parts: List[str] = ["entry:"] + entry_lines
    for lbl, lines in shuffled:
        parts.append("")
        parts.append(f"{lbl}:")
        parts.extend(lines)
    return "\n".join(parts)


def _make_cycle_perm(rng: random.Random, n: int) -> List[int]:
    """Build a deterministic derangement/cycle permutation of 0..n-1 with 2- and 3-cycles."""
    idxs = list(range(n))
    rng.shuffle(idxs)
    perm = list(range(n))
    # Split into a 2-cycle and remaining cycle(s) so simultaneous swaps always occur
    if n >= 5:
        c1 = idxs[:2]
        c2 = idxs[2:5]
        c3 = idxs[5:]
        cycles = [c1, c2] + ([c3] if len(c3) >= 2 else [])
    elif n >= 2:
        cycles = [idxs]
    else:
        cycles = []
    for cyc in cycles:
        m = len(cyc)
        for i in range(m):
            perm[cyc[i]] = cyc[(i + 1) % m]
    return perm


def _gen_struct_random_diamonds(rng: random.Random) -> str:
    """Randomized multi-stage diamonds, critical edges, nested diamonds, and switches."""
    n_stages = rng.randint(3, 6)
    k0 = s64_hex_or_dec(u64_rand(rng))
    k1 = s64_hex_or_dec(u64_rand(rng))
    k2 = s64_hex_or_dec(u64_rand(rng))
    k3 = s64_hex_or_dec(u64_rand(rng))

    entry_lines = [
        f"  %e_v0 = xor i64 %s0, {k0}",
        f"  %e_v1 = add i64 %s1, {k1}",
        f"  %e_v2 = mul i64 %s0, {rng.randrange(3, 99, 2)}",
        f"  %e_v3 = xor i64 %e_v1, {k2}",
        "  %e_f0 = fadd double %d0, 1.25",
        "  %e_f1 = fmul double %d0, 0.5",
        "  br label %stg0",
    ]
    blocks: List[Tuple[str, List[str]]] = []
    # incoming[(pred_lbl, v0, v1, v2, v3, f0, f1)]
    incoming: List[Tuple[str, str, str, str, str, str, str]] = [
        ("entry", "%e_v0", "%e_v1", "%e_v2", "%e_v3", "%e_f0", "%e_f1")
    ]

    for k in range(n_stages):
        cur_lbl = f"stg{k}"
        next_lbl = f"stg{k + 1}"
        hdr_lines: List[str] = []
        v0, v1, v2, v3, f0, f1 = (
            f"%s{k}_v0", f"%s{k}_v1", f"%s{k}_v2", f"%s{k}_v3", f"%s{k}_f0", f"%s{k}_f1"
        )
        if len(incoming) == 1:
            _, iv0, iv1, iv2, iv3, if0, if1 = incoming[0]
            hdr_lines.extend([
                f"  {v0} = add i64 {iv0}, 0",
                f"  {v1} = add i64 {iv1}, 0",
                f"  {v2} = add i64 {iv2}, 0",
                f"  {v3} = add i64 {iv3}, 0",
                f"  {f0} = fadd double {if0}, 0.0",
                f"  {f1} = fadd double {if1}, 0.0",
            ])
        else:
            for nm, idx, ty in [
                (v0, 1, "i64"), (v1, 2, "i64"), (v2, 3, "i64"),
                (v3, 4, "i64"), (f0, 5, "double"), (f1, 6, "double"),
            ]:
                arms = ", ".join(f"[ {inc[idx]}, %{inc[0]} ]" for inc in incoming)
                hdr_lines.append(f"  {nm} = phi {ty} {arms}")

        kind = rng.choice(["critical_edge", "diamond", "nested_diamond", "switch3"])
        bit_pos = rng.randint(0, 7)
        c_add = rng.randint(5, 999)
        c_mul = rng.randrange(3, 63, 2)
        next_in: List[Tuple[str, str, str, str, str, str, str]] = []

        if kind == "critical_edge":
            # Critical edge: cur_lbl branches directly to next_lbl (merge) OR side block!
            hdr_lines.extend([
                f"  %s{k}_sh = lshr i64 {v0}, {bit_pos}",
                f"  %s{k}_b = and i64 %s{k}_sh, 1",
                f"  %s{k}_c = icmp eq i64 %s{k}_b, 0",
                f"  br i1 %s{k}_c, label %{next_lbl}, label %s{k}_side",
            ])
            blocks.append((cur_lbl, hdr_lines))
            side_lbl = f"s{k}_side"
            use_cold = rng.random() < 0.5
            side_lines = [
                f"  %s{k}_sv0 = xor i64 {v0}, {v2}",
                f"  %s{k}_sv1 = add i64 {v1}, {c_add}",
            ]
            if use_cold:
                side_lines.append(
                    f"  %s{k}_call = call i64 @cold_clobber(i64 %s{k}_sv0, i64 %s{k}_sv1, i64 {v3}, double {f0}, double {f1})"
                )
            else:
                side_lines.append(
                    f"  %s{k}_call = call i64 @hot_mix(i64 %s{k}_sv0, i64 {v3}, double {f0})"
                )
            side_lines.extend([
                f"  %s{k}_sv2 = xor i64 {v2}, %s{k}_call",
                f"  %s{k}_sv3 = mul i64 {v3}, {c_mul}",
                f"  %s{k}_sf0 = fmul double {f0}, 0.5",
                f"  %s{k}_sf1 = fadd double %s{k}_sf0, 0.75",
                f"  br label %{next_lbl}",
            ])
            blocks.append((side_lbl, side_lines))
            next_in.append((cur_lbl, v0, v1, v2, v3, f0, f1))
            next_in.append((side_lbl, f"%s{k}_sv0", f"%s{k}_sv1", f"%s{k}_sv2", f"%s{k}_sv3", f"%s{k}_sf0", f"%s{k}_sf1"))

        elif kind == "diamond":
            hdr_lines.extend([
                f"  %s{k}_sh = lshr i64 {v1}, {bit_pos}",
                f"  %s{k}_b = and i64 %s{k}_sh, 1",
                f"  %s{k}_c = icmp ne i64 %s{k}_b, 0",
                f"  br i1 %s{k}_c, label %s{k}_t, label %s{k}_f",
            ])
            blocks.append((cur_lbl, hdr_lines))
            t_lbl, f_lbl = f"s{k}_t", f"s{k}_f"
            t_lines = [
                f"  %s{k}_tv0 = add i64 {v0}, {v1}",
                f"  %s{k}_tv1 = xor i64 {v1}, {c_add}",
                f"  %s{k}_tv2 = call i64 @hot_mix(i64 %s{k}_tv0, i64 {v2}, double {f1})",
                f"  %s{k}_tv3 = sub i64 {v3}, %s{k}_tv1",
                f"  %s{k}_tf0 = fmul double {f1}, 0.5",
                f"  %s{k}_tf1 = fadd double {f0}, 0.25",
                f"  br label %{next_lbl}",
            ]
            f_lines = [
                f"  %s{k}_fv0 = mul i64 {v0}, {c_mul}",
                f"  %s{k}_fv1 = sub i64 {v2}, {v1}",
                f"  %s{k}_fv2 = xor i64 {v3}, {c_add}",
                f"  %s{k}_fv3 = add i64 %s{k}_fv0, %s{k}_fv2",
                f"  %s{k}_ff0 = fadd double {f0}, -0.5",
                f"  %s{k}_ff1 = fmul double {f1}, 0.5",
                f"  br label %{next_lbl}",
            ]
            blocks.append((t_lbl, t_lines))
            blocks.append((f_lbl, f_lines))
            next_in.append((t_lbl, f"%s{k}_tv0", f"%s{k}_tv1", f"%s{k}_tv2", f"%s{k}_tv3", f"%s{k}_tf0", f"%s{k}_tf1"))
            next_in.append((f_lbl, f"%s{k}_fv0", f"%s{k}_fv1", f"%s{k}_fv2", f"%s{k}_fv3", f"%s{k}_ff0", f"%s{k}_ff1"))

        elif kind == "nested_diamond":
            hdr_lines.extend([
                f"  %s{k}_b0 = and i64 {v2}, 1",
                f"  %s{k}_c0 = icmp eq i64 %s{k}_b0, 0",
                f"  br i1 %s{k}_c0, label %s{k}_na, label %s{k}_nb",
            ])
            blocks.append((cur_lbl, hdr_lines))
            na_lbl, na1_lbl, nb_lbl = f"s{k}_na", f"s{k}_na1", f"s{k}_nb"
            na_lines = [
                f"  %s{k}_nav0 = xor i64 {v0}, {c_add}",
                f"  %s{k}_b1 = and i64 {v3}, 2",
                f"  %s{k}_c1 = icmp eq i64 %s{k}_b1, 0",
                # Critical edge from nested arm directly to next_lbl!
                f"  br i1 %s{k}_c1, label %{next_lbl}, label %{na1_lbl}",
            ]
            na1_lines = [
                f"  %s{k}_na1c = call i64 @cold_clobber(i64 %s{k}_nav0, i64 {v1}, i64 {v2}, double {f0}, double {f1})",
                f"  %s{k}_na1v1 = xor i64 {v1}, %s{k}_na1c",
                f"  %s{k}_na1f0 = fmul double {f0}, 0.25",
                f"  br label %{next_lbl}",
            ]
            nb_lines = [
                f"  %s{k}_nbv0 = add i64 {v0}, {v3}",
                f"  %s{k}_nbv2 = mul i64 {v2}, {c_mul}",
                f"  %s{k}_nbf1 = fadd double {f1}, 1.5",
                f"  br label %{next_lbl}",
            ]
            blocks.append((na_lbl, na_lines))
            blocks.append((na1_lbl, na1_lines))
            blocks.append((nb_lbl, nb_lines))
            next_in.append((na_lbl, f"%s{k}_nav0", v1, v2, v3, f0, f1))
            next_in.append((na1_lbl, f"%s{k}_nav0", f"%s{k}_na1v1", v2, v3, f"%s{k}_na1f0", f1))
            next_in.append((nb_lbl, f"%s{k}_nbv0", v1, f"%s{k}_nbv2", v3, f0, f"%s{k}_nbf1"))

        else:  # switch3
            hdr_lines.extend([
                f"  %s{k}_sw = and i64 {v3}, 3",
                f"  switch i64 %s{k}_sw, label %s{k}_swd [",
                f"    i64 0, label %s{k}_sw0",
                f"    i64 1, label %s{k}_sw1",
                f"    i64 2, label %{next_lbl}",
                "  ]",
            ])
            blocks.append((cur_lbl, hdr_lines))
            sw0, sw1, swd = f"s{k}_sw0", f"s{k}_sw1", f"s{k}_swd"
            blocks.append((sw0, [
                f"  %s{k}_w0 = add i64 {v0}, {c_add}",
                f"  %s{k}_wf0 = fmul double {f0}, 0.5",
                f"  br label %{next_lbl}",
            ]))
            blocks.append((sw1, [
                f"  %s{k}_w1 = call i64 @hot_mix(i64 {v1}, i64 {v2}, double {f1})",
                f"  %s{k}_wf1 = fadd double {f1}, -0.25",
                f"  br label %{next_lbl}",
            ]))
            blocks.append((swd, [
                f"  %s{k}_wd = xor i64 {v2}, {v3}",
                f"  %s{k}_wd3 = add i64 {v3}, {c_mul}",
                f"  br label %{next_lbl}",
            ]))
            next_in.append((cur_lbl, v0, v1, v2, v3, f0, f1))
            next_in.append((sw0, f"%s{k}_w0", v1, v2, v3, f"%s{k}_wf0", f1))
            next_in.append((sw1, v0, f"%s{k}_w1", v2, v3, f0, f"%s{k}_wf1"))
            next_in.append((swd, v0, v1, f"%s{k}_wd", f"%s{k}_wd3", f0, f1))

        incoming = next_in

    fin_lbl = f"stg{n_stages}"
    fin_lines: List[str] = []
    for nm, idx, ty in [
        ("%fin_v0", 1, "i64"), ("%fin_v1", 2, "i64"), ("%fin_v2", 3, "i64"),
        ("%fin_v3", 4, "i64"), ("%fin_f0", 5, "double"), ("%fin_f1", 6, "double"),
    ]:
        arms = ", ".join(f"[ {inc[idx]}, %{inc[0]} ]" for inc in incoming)
        fin_lines.append(f"  {nm} = phi {ty} {arms}")
    fin_lines.extend([
        "  %fin_fb0 = bitcast double %fin_f0 to i64",
        "  %fin_fb1 = bitcast double %fin_f1 to i64",
        f"  %h0 = xor i64 %fin_v0, {k3}",
        "  %h1 = mul i64 %h0, 1099511628211",
        "  %h2 = xor i64 %h1, %fin_v1",
        "  %h3 = mul i64 %h2, 1099511628211",
        "  %h4 = xor i64 %h3, %fin_v2",
        "  %h5 = mul i64 %h4, 1099511628211",
        "  %h6 = xor i64 %h5, %fin_v3",
        "  %h7 = xor i64 %h6, %fin_fb0",
        "  %h8 = mul i64 %h7, 1099511628211",
        "  %h9 = xor i64 %h8, %fin_fb1",
        "  ret i64 %h9",
    ])
    blocks.append((fin_lbl, fin_lines))
    body = _emit_shuffled_blocks(rng, entry_lines, blocks)
    return f"define internal i64 @test_random_diamond_cfg(i64 %s0, i64 %s1, double %d0) noinline {{\n{body}\n}}"


def _gen_struct_phi_swap_cycles(rng: random.Random) -> str:
    """Simultaneous GPR + FPR + V128 Phi swap cycles across critical & multi-latch backedges."""
    n_int = rng.randint(5, 7)
    trip_cnt = rng.randint(10, 22)
    cold_mod = rng.randint(0, 7)
    perm_fast = _make_cycle_perm(rng, n_int)
    perm_alt = _make_cycle_perm(rng, n_int)
    perm_cold = _make_cycle_perm(rng, n_int)

    entry_lines: List[str] = []
    for j in range(n_int):
        kc = s64_hex_or_dec(u64_rand(rng))
        entry_lines.append(f"  %init_p{j} = xor i64 %s0, {kc}")
    entry_lines.extend([
        "  %init_f0 = fadd double %d0, 1.0",
        "  %init_f1 = fadd double %d1, -2.5",
        "  %init_f2 = fmul double %d0, 0.5",
        "  %q0a = insertelement <2 x i64> zeroinitializer, i64 %s0, i32 0",
        "  %init_q0 = insertelement <2 x i64> %q0a, i64 %s1, i32 1",
        "  %s0x = xor i64 %s0, -1",
        "  %q1a = insertelement <2 x i64> zeroinitializer, i64 %s1, i32 0",
        "  %init_q1 = insertelement <2 x i64> %q1a, i64 %s0x, i32 1",
        "  br label %hdr",
    ])

    hdr_lines: List[str] = [
        "  %i = phi i64 [ 0, %entry ], [ %inext, %latch_fast ], [ %inext, %latch_alt ], [ %inext, %latch_cold ]",
    ]
    for j in range(n_int):
        pf = f"%p{perm_fast[j]}"
        pa = "%alt_p0" if perm_alt[j] == 0 else f"%p{perm_alt[j]}"
        pc = "%cold_p1" if perm_cold[j] == 1 else f"%p{perm_cold[j]}"
        hdr_lines.append(
            f"  %p{j} = phi i64 [ %init_p{j}, %entry ], [ {pf}, %latch_fast ], [ {pa}, %latch_alt ], [ {pc}, %latch_cold ]"
        )
    # 3-cycle FPR swap + 2-cycle V128 swap across all 3 backedges!
    hdr_lines.extend([
        "  %fp0 = phi double [ %init_f0, %entry ], [ %fp1, %latch_fast ], [ %fp2, %latch_alt ], [ %fp1, %latch_cold ]",
        "  %fp1 = phi double [ %init_f1, %entry ], [ %fp2, %latch_fast ], [ %fp0, %latch_alt ], [ %fp2, %latch_cold ]",
        "  %fp2 = phi double [ %init_f2, %entry ], [ %fp0, %latch_fast ], [ %fp1, %latch_alt ], [ %fp0, %latch_cold ]",
        "  %vq0 = phi <2 x i64> [ %init_q0, %entry ], [ %vq1, %latch_fast ], [ %alt_q0, %latch_alt ], [ %vq1, %latch_cold ]",
        "  %vq1 = phi <2 x i64> [ %init_q1, %entry ], [ %vq0, %latch_fast ], [ %vq0, %latch_alt ], [ %vq0, %latch_cold ]",
        f"  %done = icmp uge i64 %i, {trip_cnt}",
        "  br i1 %done, label %exit, label %body",
    ])

    body_lines = [
        "  %inext = add i64 %i, 1",
        "  %im = and i64 %i, 7",
        f"  %go_cold = icmp eq i64 %im, {cold_mod}",
        "  br i1 %go_cold, label %latch_cold, label %latch_fast",
    ]
    latch_fast_lines = [
        "  %pb = and i64 %p0, 3",
        "  %pure_swap = icmp ne i64 %pb, 0",
        # Critical edge back to hdr with PURE simultaneous swap!
        "  br i1 %pure_swap, label %hdr, label %latch_alt",
    ]
    latch_alt_lines = [
        "  %alt_t = xor i64 %p0, %inext",
        f"  %alt_p0 = add i64 %alt_t, {rng.randint(1, 255)}",
        "  %alt_q0 = xor <2 x i64> %vq0, %vq1",
        "  br label %hdr",
    ]
    latch_cold_lines = [
        "  %cc = call i64 @cold_clobber(i64 %p0, i64 %p1, i64 %p2, double %fp0, double %fp1)",
        "  %cold_p1 = xor i64 %p1, %cc",
        "  br label %hdr",
    ]

    exit_lines: List[str] = ["  %acc0 = add i64 %p0, 0"]
    for j in range(1, n_int):
        exit_lines.append(f"  %am{j} = mul i64 %acc{j - 1}, 1099511628211")
        exit_lines.append(f"  %acc{j} = xor i64 %am{j}, %p{j}")
    last_a = f"%acc{n_int - 1}"
    exit_lines.extend([
        "  %fb0 = bitcast double %fp0 to i64",
        "  %fb1 = bitcast double %fp1 to i64",
        "  %fb2 = bitcast double %fp2 to i64",
        "  %q0e0 = extractelement <2 x i64> %vq0, i32 0",
        "  %q0e1 = extractelement <2 x i64> %vq0, i32 1",
        "  %q1e0 = extractelement <2 x i64> %vq1, i32 0",
        "  %q1e1 = extractelement <2 x i64> %vq1, i32 1",
        f"  %t0 = xor i64 {last_a}, %fb0",
        "  %t1 = mul i64 %t0, 1099511628211",
        "  %t2 = xor i64 %t1, %fb1",
        "  %t3 = xor i64 %t2, %fb2",
        "  %t4 = mul i64 %t3, 1099511628211",
        "  %t5 = xor i64 %t4, %q0e0",
        "  %t6 = xor i64 %t5, %q0e1",
        "  %t7 = mul i64 %t6, 1099511628211",
        "  %t8 = xor i64 %t7, %q1e0",
        "  %t9 = xor i64 %t8, %q1e1",
        "  ret i64 %t9",
    ])

    body = _emit_shuffled_blocks(rng, entry_lines, [
        ("hdr", hdr_lines),
        ("body", body_lines),
        ("latch_fast", latch_fast_lines),
        ("latch_alt", latch_alt_lines),
        ("latch_cold", latch_cold_lines),
        ("exit", exit_lines),
    ])
    return f"define internal i64 @test_phi_swap_cycles(i64 %s0, i64 %s1, double %d0, double %d1) noinline {{\n{body}\n}}"


def _gen_struct_multi_exit_loop(rng: random.Random) -> str:
    """Multi-exit loop (4 exits) merging through shared critical-edge Phis with live-through invariants."""
    trip_n = rng.randint(12, 28)
    trig1 = rng.randint(0, 15)
    trig2 = rng.randint(0, 31)
    shared_exit = rng.random() < 0.7

    entry_lines = [
        f"  %inv0 = xor i64 %s0, {s64_hex_or_dec(u64_rand(rng))}",
        f"  %inv1 = add i64 %s1, {s64_hex_or_dec(u64_rand(rng))}",
        f"  %inv2 = mul i64 %s0, {rng.randrange(3, 97, 2)}",
        f"  %inv3 = xor i64 %inv0, %inv1",
        "  %invf0 = fadd double %d0, 3.25",
        "  %invf1 = fmul double %d0, -0.5",
        "  br label %hdr",
    ]
    hdr_lines = [
        "  %i = phi i64 [ 0, %entry ], [ %inext, %latch ]",
        "  %acc = phi i64 [ %s0, %entry ], [ %acc_l, %latch ]",
        "  %x = phi i64 [ %s1, %entry ], [ %nx, %latch ]",
        "  %y = phi i64 [ %inv0, %entry ], [ %ny, %latch ]",
        "  %f = phi double [ %d0, %entry ], [ %nf, %latch ]",
        f"  %done = icmp uge i64 %i, {trip_n}",
        f"  br i1 %done, label %{'exit_merge' if shared_exit else 'exit_hdr'}, label %body1",
    ]
    body1_lines = [
        "  %nx0 = mul i64 %x, 6364136223846793005",
        "  %nx = add i64 %nx0, %inv1",
        "  %ny = xor i64 %y, %nx",
        "  %nf0 = fmul double %f, 0.5",
        "  %nf = fadd double %nf0, 0.125",
        "  %m1 = and i64 %nx, 15",
        f"  %e1 = icmp eq i64 %m1, {trig1}",
        f"  br i1 %e1, label %{'exit_merge' if shared_exit else 'exit_b1'}, label %body2",
    ]
    body2_lines = [
        "  %hm = call i64 @hot_mix(i64 %nx, i64 %ny, double %nf)",
        "  %acc2 = xor i64 %acc, %hm",
        "  %m2 = and i64 %hm, 31",
        f"  %e2 = icmp eq i64 %m2, {trig2}",
        f"  br i1 %e2, label %{'exit_merge' if shared_exit else 'exit_b2'}, label %body3",
    ]
    body3_lines = [
        "  %sw = and i64 %acc2, 7",
        "  switch i64 %sw, label %latch [",
        f"    i64 3, label %{'exit_merge' if shared_exit else 'exit_sw'}",
        "    i64 5, label %body_cold",
        "  ]",
    ]
    body_cold_lines = [
        "  %cc = call i64 @cold_clobber(i64 %acc2, i64 %nx, i64 %ny, double %nf, double %invf0)",
        "  %acc_cold = xor i64 %acc2, %cc",
        "  br label %latch",
    ]
    latch_lines = [
        "  %acc_l = phi i64 [ %acc2, %body3 ], [ %acc_cold, %body_cold ]",
        "  %inext = add i64 %i, 1",
        "  br label %hdr",
    ]

    blocks: List[Tuple[str, List[str]]] = [
        ("hdr", hdr_lines),
        ("body1", body1_lines),
        ("body2", body2_lines),
        ("body3", body3_lines),
        ("body_cold", body_cold_lines),
        ("latch", latch_lines),
    ]

    if shared_exit:
        exit_lines = [
            "  %ex_tag = phi i64 [ 1, %hdr ], [ 2, %body1 ], [ 3, %body2 ], [ 4, %body3 ]",
            "  %ex_val = phi i64 [ %acc, %hdr ], [ %nx, %body1 ], [ %acc2, %body2 ], [ %hm, %body3 ]",
            "  %ex_f   = phi double [ %f, %hdr ], [ %nf, %body1 ], [ %nf, %body2 ], [ %invf1, %body3 ]",
        ]
    else:
        blocks.append(("exit_hdr", ["  %eh = add i64 %acc, 11", "  br label %exit_merge"]))
        blocks.append(("exit_b1", ["  %eb1 = xor i64 %nx, 22", "  br label %exit_merge"]))
        blocks.append(("exit_b2", ["  %eb2 = add i64 %acc2, 33", "  br label %exit_merge"]))
        blocks.append(("exit_sw", ["  %esw = xor i64 %hm, 44", "  br label %exit_merge"]))
        exit_lines = [
            "  %ex_tag = phi i64 [ 1, %exit_hdr ], [ 2, %exit_b1 ], [ 3, %exit_b2 ], [ 4, %exit_sw ]",
            "  %ex_val = phi i64 [ %eh, %exit_hdr ], [ %eb1, %exit_b1 ], [ %eb2, %exit_b2 ], [ %esw, %exit_sw ]",
            "  %ex_f   = phi double [ %f, %exit_hdr ], [ %nf, %exit_b1 ], [ %nf, %exit_b2 ], [ %invf1, %exit_sw ]",
        ]

    exit_lines.extend([
        "  %fb0 = bitcast double %ex_f to i64",
        "  %fb1 = bitcast double %invf0 to i64",
        "  %fb2 = bitcast double %invf1 to i64",
        "  %h0 = xor i64 %ex_val, %ex_tag",
        "  %h1 = mul i64 %h0, 1099511628211",
        "  %h2 = xor i64 %h1, %inv0",
        "  %h3 = xor i64 %h2, %inv1",
        "  %h4 = mul i64 %h3, 1099511628211",
        "  %h5 = xor i64 %h4, %inv2",
        "  %h6 = xor i64 %h5, %inv3",
        "  %h7 = mul i64 %h6, 1099511628211",
        "  %h8 = xor i64 %h7, %fb0",
        "  %h9 = xor i64 %h8, %fb1",
        "  %h10 = xor i64 %h9, %fb2",
        "  ret i64 %h10",
    ])
    blocks.append(("exit_merge", exit_lines))
    body = _emit_shuffled_blocks(rng, entry_lines, blocks)
    return f"define internal i64 @test_multi_exit_loop(i64 %s0, i64 %s1, double %d0) noinline {{\n{body}\n}}"


def _gen_struct_nested_2level_loop(rng: random.Random) -> str:
    """Nested 2-level loop with outer live-throughs, inner Phi cycle, inner early-break, and cold call."""
    outer_n = rng.randint(4, 8)
    inner_n = rng.randint(5, 10)
    brk_val = rng.randint(0, 15)

    entry_lines = [
        f"  %lt0 = xor i64 %s0, {s64_hex_or_dec(u64_rand(rng))}",
        f"  %lt1 = add i64 %s1, {s64_hex_or_dec(u64_rand(rng))}",
        f"  %lt2 = mul i64 %s0, {rng.randrange(3, 89, 2)}",
        f"  %lt3 = xor i64 %lt0, %lt1",
        f"  %lt4 = add i64 %lt1, %lt2",
        f"  %lt5 = xor i64 %lt2, %lt3",
        "  %ltf0 = fadd double %d0, 2.5",
        "  %ltf1 = fadd double %d1, -1.75",
        "  br label %outer_hdr",
    ]
    outer_hdr = [
        "  %oi = phi i64 [ 0, %entry ], [ %oi_next, %outer_latch ]",
        "  %oa = phi i64 [ %s0, %entry ], [ %oa_next, %outer_latch ]",
        "  %ob = phi i64 [ %s1, %entry ], [ %ob_next, %outer_latch ]",
        "  %of = phi double [ %d0, %entry ], [ %of_next, %outer_latch ]",
        f"  %odone = icmp uge i64 %oi, {outer_n}",
        "  br i1 %odone, label %outer_exit, label %inner_pre",
    ]
    inner_pre = [
        "  %ia0 = xor i64 %oa, %oi",
        "  %ib0 = add i64 %ob, %lt0",
        "  %ic0 = xor i64 %ia0, %ib0",
        "  br label %inner_hdr",
    ]
    inner_hdr = [
        "  %ii = phi i64 [ 0, %inner_pre ], [ %ii_next, %inner_latch ]",
        "  %ia = phi i64 [ %ia0, %inner_pre ], [ %ib, %inner_latch ]",
        "  %ib = phi i64 [ %ib0, %inner_pre ], [ %ic, %inner_latch ]",
        "  %ic = phi i64 [ %ic0, %inner_pre ], [ %ia_upd, %inner_latch ]",
        "  %if0 = phi double [ %of, %inner_pre ], [ %if_upd, %inner_latch ]",
        f"  %idone = icmp uge i64 %ii, {inner_n}",
        "  br i1 %idone, label %outer_post, label %inner_body",
    ]
    inner_body = [
        "  %ibit = and i64 %ia, 1",
        "  %icond = icmp eq i64 %ibit, 0",
        "  br i1 %icond, label %inner_t, label %inner_f",
    ]
    inner_t = [
        "  %it_a = add i64 %ia, %ib",
        "  %it_f = fmul double %if0, 0.5",
        "  br label %inner_merge",
    ]
    inner_f = [
        "  %if_a = xor i64 %ia, %ic",
        "  %if_f = fadd double %if0, 0.25",
        "  br label %inner_merge",
    ]
    inner_merge = [
        "  %ia_upd = phi i64 [ %it_a, %inner_t ], [ %if_a, %inner_f ]",
        "  %if_upd = phi double [ %it_f, %inner_t ], [ %if_f, %inner_f ]",
        "  %eb_m = and i64 %ia_upd, 15",
        f"  %eb_c = icmp eq i64 %eb_m, {brk_val}",
        # Early break from inner loop directly into outer_post (critical edge!)
        "  br i1 %eb_c, label %outer_post, label %inner_latch",
    ]
    inner_latch = [
        "  %ii_next = add i64 %ii, 1",
        "  br label %inner_hdr",
    ]
    outer_post = [
        "  %op_a = phi i64 [ %ia, %inner_hdr ], [ %ia_upd, %inner_merge ]",
        "  %op_b = phi i64 [ %ib, %inner_hdr ], [ %ic, %inner_merge ]",
        "  %op_f = phi double [ %if0, %inner_hdr ], [ %if_upd, %inner_merge ]",
        "  %hm = call i64 @hot_mix(i64 %op_a, i64 %op_b, double %op_f)",
        "  %om = and i64 %oi, 3",
        "  %go_ocold = icmp eq i64 %om, 3",
        "  br i1 %go_ocold, label %outer_cold, label %outer_latch",
    ]
    outer_cold = [
        "  %occ = call i64 @cold_clobber(i64 %hm, i64 %lt1, i64 %lt2, double %op_f, double %ltf0)",
        "  %oc_a = xor i64 %hm, %occ",
        "  br label %outer_latch",
    ]
    outer_latch = [
        "  %oa_next = phi i64 [ %hm, %outer_post ], [ %oc_a, %outer_cold ]",
        "  %ob_next = xor i64 %op_b, %oa_next",
        "  %of_next = fmul double %op_f, 0.5",
        "  %oi_next = add i64 %oi, 1",
        "  br label %outer_hdr",
    ]
    outer_exit = [
        "  %fb0 = bitcast double %of to i64",
        "  %fb1 = bitcast double %ltf0 to i64",
        "  %fb2 = bitcast double %ltf1 to i64",
        "  %r0 = xor i64 %oa, %ob",
        "  %r1 = mul i64 %r0, 1099511628211",
        "  %r2 = xor i64 %r1, %lt0",
        "  %r3 = xor i64 %r2, %lt1",
        "  %r4 = mul i64 %r3, 1099511628211",
        "  %r5 = xor i64 %r4, %lt2",
        "  %r6 = xor i64 %r5, %lt3",
        "  %r7 = mul i64 %r6, 1099511628211",
        "  %r8 = xor i64 %r7, %lt4",
        "  %r9 = xor i64 %r8, %lt5",
        "  %r10 = mul i64 %r9, 1099511628211",
        "  %r11 = xor i64 %r10, %fb0",
        "  %r12 = xor i64 %r11, %fb1",
        "  %r13 = xor i64 %r12, %fb2",
        "  ret i64 %r13",
    ]

    body = _emit_shuffled_blocks(rng, entry_lines, [
        ("outer_hdr", outer_hdr),
        ("inner_pre", inner_pre),
        ("inner_hdr", inner_hdr),
        ("inner_body", inner_body),
        ("inner_t", inner_t),
        ("inner_f", inner_f),
        ("inner_merge", inner_merge),
        ("inner_latch", inner_latch),
        ("outer_post", outer_post),
        ("outer_cold", outer_cold),
        ("outer_latch", outer_latch),
        ("outer_exit", outer_exit),
    ])
    return f"define internal i64 @test_nested_2level_loop(i64 %s0, i64 %s1, double %d0, double %d1) noinline {{\n{body}\n}}"


def _gen_struct_call_pressure(rng: random.Random) -> str:
    """High live-value pressure (10..15 GPR + 4..7 FPR) across hot/cold calls & reordered switch."""
    n_gpr = rng.randint(10, 15)
    n_fpr = rng.randint(4, 7)

    entry_lines: List[str] = []
    for i in range(n_gpr):
        kc = s64_hex_or_dec(u64_rand(rng))
        entry_lines.append(f"  %g{i} = xor i64 %s{i & 1}, {kc}")
    for i in range(n_fpr):
        entry_lines.append(f"  %f{i} = fadd double %d0, {round((i + 1) * 0.375, 4)}")
    entry_lines.extend([
        "  %c0 = and i64 %s0, 1",
        "  %b0 = icmp eq i64 %c0, 0",
        # Critical edge into %mid_merge
        "  br i1 %b0, label %mid_merge, label %cold_arm",
    ])

    cold_arm = [
        f"  %cc = call i64 @cold_clobber(i64 %g0, i64 %g{n_gpr - 1}, i64 %g{n_gpr // 2}, double %f0, double %f{n_fpr - 1})",
        "  %g0_c = xor i64 %g0, %cc",
        "  %f0_c = fmul double %f0, 0.5",
        "  br label %mid_merge",
    ]
    mid_merge = [
        "  %mg0 = phi i64 [ %g0, %entry ], [ %g0_c, %cold_arm ]",
        "  %mf0 = phi double [ %f0, %entry ], [ %f0_c, %cold_arm ]",
        f"  %hc = call i64 @hot_mix(i64 %mg0, i64 %g{n_gpr - 2}, double %mf0)",
        "  %swk = and i64 %hc, 3",
        "  switch i64 %swk, label %arm_d [",
        "    i64 0, label %arm_0",
        "    i64 1, label %arm_1",
        "    i64 2, label %arm_2",
        "  ]",
    ]
    arm_0 = ["  %a0 = add i64 %hc, %g1", "  br label %fin"]
    arm_1 = ["  %a1 = xor i64 %hc, %g2", "  br label %fin"]
    arm_2 = ["  %a2 = sub i64 %hc, %g3", "  br label %fin"]
    arm_d = ["  %ad = mul i64 %hc, 37", "  br label %fin"]

    fin_lines = [
        "  %sw_res = phi i64 [ %a0, %arm_0 ], [ %a1, %arm_1 ], [ %a2, %arm_2 ], [ %ad, %arm_d ]",
        "  %acc0 = xor i64 %sw_res, %mg0",
    ]
    step = 0
    for i in range(1, n_gpr):
        fin_lines.append(f"  %m{step} = mul i64 %acc{step}, 1099511628211")
        fin_lines.append(f"  %acc{step + 1} = xor i64 %m{step}, %g{i}")
        step += 1
    fin_lines.append("  %fb_mf0 = bitcast double %mf0 to i64")
    fin_lines.append(f"  %acc{step + 1} = xor i64 %acc{step}, %fb_mf0")
    step += 1
    for i in range(1, n_fpr):
        fin_lines.append(f"  %fb{i} = bitcast double %f{i} to i64")
        fin_lines.append(f"  %m{step} = mul i64 %acc{step}, 1099511628211")
        fin_lines.append(f"  %acc{step + 1} = xor i64 %m{step}, %fb{i}")
        step += 1
    fin_lines.append(f"  ret i64 %acc{step}")

    body = _emit_shuffled_blocks(rng, entry_lines, [
        ("cold_arm", cold_arm),
        ("mid_merge", mid_merge),
        ("arm_0", arm_0),
        ("arm_1", arm_1),
        ("arm_2", arm_2),
        ("arm_d", arm_d),
        ("fin", fin_lines),
    ])
    return f"define internal i64 @test_call_pressure_and_reordered_cfg(i64 %s0, i64 %s1, double %d0) noinline {{\n{body}\n}}"


def gen_structural_program(seed: int) -> str:
    """Generate a complete LLVM IR program with genuine per-seed structural CFG diversity."""
    rng = make_rng("structural", seed)
    s0 = s64_hex_or_dec(u64_rand(rng))
    s1 = s64_hex_or_dec(u64_rand(rng))
    d0 = f64_llvm_hex(round(rng.uniform(-64.0, 64.0), 3))
    d1 = f64_llvm_hex(round(rng.uniform(-64.0, 64.0), 3))

    ok_len, ok_lit = llvm_cstr("STRUCT_OK %016llx %016llx %016llx %016llx %016llx %016llx\n")
    pf_len, pf_lit = llvm_cstr("POISON_MISMATCH %016llx vs %016llx\n")

    fn1 = _gen_struct_random_diamonds(rng)
    fn2 = _gen_struct_phi_swap_cycles(rng)
    fn3 = _gen_struct_multi_exit_loop(rng)
    fn4 = _gen_struct_nested_2level_loop(rng)
    fn5 = _gen_struct_call_pressure(rng)

    return f"""; Seed {seed} - Structural CFG Differential Fuzzer (reordered blocks, critical edges, Phi cycles, nested/multi-exit loops, hot/cold calls)
target datalayout = "{DATA_LAYOUT}"
target triple = "{TARGET_TRIPLE}"

declare i32 @printf(ptr, ...)

@.ok_fmt = private unnamed_addr constant [{ok_len} x i8] {ok_lit}
@.pf_fmt = private unnamed_addr constant [{pf_len} x i8] {pf_lit}

define internal i64 @hide_i64(i64 %x) noinline {{
entry:
  ret i64 %x
}}

define internal double @hide_f64(double %x) noinline {{
entry:
  ret double %x
}}

define internal void @poison_stack(i8 %pat) noinline {{
entry:
  %buf = alloca [4096 x i8], align 16
  %p64 = zext i8 %pat to i64
  %pat64 = mul i64 %p64, 72340172838076673
  br label %loop
loop:
  %i = phi i64 [ 0, %entry ], [ %inext, %loop ]
  %p = getelementptr inbounds i8, ptr %buf, i64 %i
  store volatile i64 %pat64, ptr %p, align 8
  %inext = add i64 %i, 8
  %done = icmp uge i64 %inext, 4096
  br i1 %done, label %exit, label %loop
exit:
  ret void
}}

define internal i64 @hot_mix(i64 %a, i64 %b, double %d) noinline {{
entry:
  %db = bitcast double %d to i64
  %t0 = mul i64 %a, -4658895280553007687
  %t1 = xor i64 %t0, %b
  %t2 = lshr i64 %t1, 29
  %t3 = xor i64 %t1, %t2
  %t4 = xor i64 %t3, %db
  ret i64 %t4
}}

define internal i64 @cold_clobber(i64 %a, i64 %b, i64 %c, double %d0, double %d1) noinline cold {{
entry:
  %f0 = fadd double %d0, %d1
  %f1 = fmul double %f0, 0.5
  %b0 = bitcast double %f1 to i64
  %x0 = mul i64 %a, 6364136223846793005
  %x1 = xor i64 %x0, %b
  %x2 = add i64 %x1, %c
  %x3 = lshr i64 %x2, 17
  %x4 = xor i64 %x2, %x3
  %x5 = xor i64 %x4, %b0
  ret i64 %x5
}}

{fn1}

{fn2}

{fn3}

{fn4}

{fn5}

define internal i64 @run_pass(i64 %s0, i64 %s1, double %d0, double %d1, i8 %pat, ptr %out) noinline {{
entry:
  call void @poison_stack(i8 %pat)
  %r1 = call i64 @test_random_diamond_cfg(i64 %s0, i64 %s1, double %d0)
  call void @poison_stack(i8 %pat)
  %r2 = call i64 @test_phi_swap_cycles(i64 %r1, i64 %s1, double %d0, double %d1)
  call void @poison_stack(i8 %pat)
  %r3 = call i64 @test_multi_exit_loop(i64 %r2, i64 %s0, double %d1)
  call void @poison_stack(i8 %pat)
  %r4 = call i64 @test_nested_2level_loop(i64 %r3, i64 %r1, double %d0, double %d1)
  call void @poison_stack(i8 %pat)
  %r5 = call i64 @test_call_pressure_and_reordered_cfg(i64 %r4, i64 %r2, double %d0)

  %p0 = getelementptr inbounds i64, ptr %out, i64 0
  %p1 = getelementptr inbounds i64, ptr %out, i64 1
  %p2 = getelementptr inbounds i64, ptr %out, i64 2
  %p3 = getelementptr inbounds i64, ptr %out, i64 3
  %p4 = getelementptr inbounds i64, ptr %out, i64 4
  store i64 %r1, ptr %p0, align 8
  store i64 %r2, ptr %p1, align 8
  store i64 %r3, ptr %p2, align 8
  store i64 %r4, ptr %p3, align 8
  store i64 %r5, ptr %p4, align 8

  %h0 = mul i64 %r1, 1099511628211
  %h1 = xor i64 %h0, %r2
  %h2 = mul i64 %h1, 1099511628211
  %h3 = xor i64 %h2, %r3
  %h4 = mul i64 %h3, 1099511628211
  %h5 = xor i64 %h4, %r4
  %h6 = mul i64 %h5, 1099511628211
  %h7 = xor i64 %h6, %r5
  ret i64 %h7
}}

define i32 @main() {{
entry:
  %s0 = call i64 @hide_i64(i64 {s0})
  %s1 = call i64 @hide_i64(i64 {s1})
  %d0 = call double @hide_f64(double {d0})
  %d1 = call double @hide_f64(double {d1})
  %out_a = alloca [5 x i64], align 16
  %out_b = alloca [5 x i64], align 16
  %ta = call i64 @run_pass(i64 %s0, i64 %s1, double %d0, double %d1, i8 85, ptr %out_a)
  %tb = call i64 @run_pass(i64 %s0, i64 %s1, double %d0, double %d1, i8 -86, ptr %out_b)
  %bad = icmp ne i64 %ta, %tb
  br i1 %bad, label %pfail, label %ok
pfail:
  %pf = call i32 (ptr, ...) @printf(ptr @.pf_fmt, i64 %ta, i64 %tb)
  ret i32 99
ok:
  %p0 = getelementptr inbounds i64, ptr %out_a, i64 0
  %p1 = getelementptr inbounds i64, ptr %out_a, i64 1
  %p2 = getelementptr inbounds i64, ptr %out_a, i64 2
  %p3 = getelementptr inbounds i64, ptr %out_a, i64 3
  %p4 = getelementptr inbounds i64, ptr %out_a, i64 4
  %r1 = load i64, ptr %p0, align 8
  %r2 = load i64, ptr %p1, align 8
  %r3 = load i64, ptr %p2, align 8
  %r4 = load i64, ptr %p3, align 8
  %r5 = load i64, ptr %p4, align 8
  %po = call i32 (ptr, ...) @printf(ptr @.ok_fmt, i64 %r1, i64 %r2, i64 %r3, i64 %r4, i64 %r5, i64 %ta)
  %rc64 = and i64 %ta, 127
  %rc = trunc i64 %rc64 to i32
  ret i32 %rc
}}
"""


def run_structural_seed(
    seed: int,
    oxozone: str,
    clang: str,
    timeout: float,
    repro_root: Path,
    keep_temp: bool,
) -> SeedOutcome:
    t0 = time.monotonic()
    td = tempfile.mkdtemp(prefix=f"oxo-fuzz-structural-{seed}-")
    ir_src = gen_structural_program(seed)
    ll_path = os.path.join(td, f"seed_{seed}.ll")
    Path(ll_path).write_text(ir_src, encoding="utf-8")
    saved_files = {f"seed_{seed}.ll": ir_src}
    sregs = stress_regs_for_seed(seed)

    def fail(stage: str, detail: str) -> SeedOutcome:
        rdir = save_repro(repro_root, "structural", seed, saved_files, stage, detail)
        if not keep_temp:
            shutil.rmtree(td, ignore_errors=True)
        return SeedOutcome("structural", seed, False, stage, detail, time.monotonic() - t0, rdir)

    try:
        # Oracle: clang -O3
        oracle_exe = os.path.join(td, "oracle_exe")
        r_ora = run_cmd([
            clang, "-O3", "-mcpu=apple-m1", f"--target={CLANG_TARGET}",
            "-Wno-override-module", ll_path, "-o", oracle_exe,
        ], timeout)
        if not r_ora.ok:
            return fail("oracle_compile", _format_cmd_err("clang -O3", r_ora))

        # Candidate O0: oxozone -O0 --verify-alloc -c + direct ld
        cand_o0_o = os.path.join(td, "cand_o0.o")
        cand_o0_exe = os.path.join(td, "cand_o0_exe")
        r_o0_c = run_cmd([oxozone, "-O0", "--verify-alloc", "-c", ll_path, "-o", cand_o0_o], timeout)
        if not r_o0_c.ok:
            return fail("oxozone_O0_compile", _format_cmd_err("oxozone -O0 --verify-alloc -c", r_o0_c))
        r_o0_l = run_cmd([oxozone, f"--target={CLANG_TARGET}", cand_o0_o, "-o", cand_o0_exe], timeout)
        if not r_o0_l.ok:
            return fail("oxozone_O0_ld", _format_cmd_err("oxozone direct ld (-O0)", r_o0_l))

        # Candidate O3: oxozone -O3 --verify-alloc -c + direct ld
        cand_o3_o = os.path.join(td, "cand_o3.o")
        cand_o3_exe = os.path.join(td, "cand_o3_exe")
        r_o3_c = run_cmd([oxozone, "-O3", "--verify-alloc", "-c", ll_path, "-o", cand_o3_o], timeout)
        if not r_o3_c.ok:
            return fail("oxozone_O3_compile", _format_cmd_err("oxozone -O3 --verify-alloc -c", r_o3_c))
        r_o3_l = run_cmd([oxozone, f"--target={CLANG_TARGET}", cand_o3_o, "-o", cand_o3_exe], timeout)
        if not r_o3_l.ok:
            return fail("oxozone_O3_ld", _format_cmd_err("oxozone direct ld (-O3)", r_o3_l))

        # Candidate Stress: oxozone -O3 --verify-alloc --stress-regs <rot> -c + direct ld
        cand_st_o = os.path.join(td, f"cand_s{sregs}.o")
        cand_st_exe = os.path.join(td, f"cand_s{sregs}_exe")
        r_st_c = run_cmd(
            [oxozone, "-O3", "--verify-alloc", "--stress-regs", str(sregs), "-c", ll_path, "-o", cand_st_o],
            timeout,
        )
        if not r_st_c.ok:
            return fail(
                f"oxozone_compile_s{sregs}",
                _format_cmd_err(f"oxozone -O3 --verify-alloc --stress-regs {sregs} -c", r_st_c),
            )
        r_st_l = run_cmd([oxozone, f"--target={CLANG_TARGET}", cand_st_o, "-o", cand_st_exe], timeout)
        if not r_st_l.ok:
            return fail(f"oxozone_ld_s{sregs}", _format_cmd_err(f"oxozone direct ld (stress-regs {sregs})", r_st_l))

        # Candidate Direct-Exe: oxozone --batch -O3 --verify-alloc --lto off --direct-exe + codesign
        cand_de_exe = os.path.join(td, "cand_de_exe")
        r_de = run_cmd([
            oxozone, "--batch", "-O3", "--verify-alloc", "--lto", "off", "--direct-exe", "--time",
            ll_path, "-o", cand_de_exe,
        ], timeout)
        if not r_de.ok:
            return fail("oxozone_direct_exe", _format_cmd_err("oxozone --direct-exe", r_de))
        if "direct-exe fallback" in r_de.stderr:
            return fail("direct_exe_fallback", _format_cmd_err("unexpected direct-exe fallback", r_de))
        r_cs = verify_codesign(cand_de_exe, timeout)
        if not r_cs.ok:
            return fail("codesign_direct_exe", _format_cmd_err("codesign --verify --strict", r_cs))

        e_ora = run_exe(oracle_exe, timeout)
        if e_ora.timed_out or "POISON_MISMATCH" in e_ora.stdout:
            return fail("oracle_exec_or_poison", _format_cmd_err("oracle exec", e_ora))

        for label, stg_pfx, exe_p in [
            ("oxozone -O0", "O0", cand_o0_exe),
            ("oxozone -O3", "O3", cand_o3_exe),
            (f"oxozone -O3 --stress-regs {sregs}", f"s{sregs}", cand_st_exe),
            ("oxozone -O3 --direct-exe", "direct_exe", cand_de_exe),
        ]:
            ev = run_exe(exe_p, timeout)
            if "POISON_MISMATCH" in ev.stdout:
                return fail(f"poison_mismatch_{stg_pfx}", _format_diff(f"{label} (0x55 vs 0xAA stack poison)", e_ora, ev))
            if ev.timed_out or ev.returncode != e_ora.returncode or ev.stdout != e_ora.stdout:
                return fail(f"parity_{stg_pfx}", _format_diff(label, e_ora, ev))

        if not keep_temp:
            shutil.rmtree(td, ignore_errors=True)
        return SeedOutcome("structural", seed, True, elapsed_s=time.monotonic() - t0)
    except Exception as ex:
        return fail("harness_exception", f"{type(ex).__name__}: {ex}")


ALL_MODES = ["c99", "ir", "lto", "vector", "memframe", "structural"]
MODE_ALIASES = {
    "c": "c99",
    "c99": "c99",
    "ir": "ir",
    "thinlto": "lto",
    "lto": "lto",
    "vector": "vector",
    "memframe": "memframe",
    "structural": "structural",
    "cfg": "structural",
}


def parse_modes(raw: str) -> List[str]:
    out: List[str] = []
    for tok in raw.split(","):
        tok = tok.strip().lower()
        if not tok:
            continue
        if tok == "all":
            for m in ALL_MODES:
                if m not in out:
                    out.append(m)
        elif tok in MODE_ALIASES:
            canon = MODE_ALIASES[tok]
            if canon not in out:
                out.append(canon)
        else:
            raise ValueError(f"unknown mode '{tok}' (valid: all, c99/c, ir, lto/thinlto, vector, memframe, structural/cfg)")
    return out or list(ALL_MODES)


def main() -> int:
    parser = argparse.ArgumentParser(description="Oxozone Differential Fuzzer")
    parser.add_argument("--oxo", "--oxozone", dest="oxo", default="/tmp/oxo", help="Path to oxo binary (default: /tmp/oxo)")
    parser.add_argument("--clang", default=shutil.which("clang") or "clang", help="Path to clang")
    parser.add_argument(
        "--modes", default=None,
        help="Comma-separated modes to run (default: all -> c99,ir,lto,vector,memframe,structural)",
    )
    parser.add_argument(
        "--suite", default=None,
        help="Backward-compatible alias for --modes (all, c/c99, ir, thinlto/lto, vector, memframe, structural)",
    )
    parser.add_argument("--seeds", type=int, default=60, help="Number of seeds per mode (0..seeds-1)")
    parser.add_argument("--seed", type=int, default=None, help="Run a single specific seed")
    parser.add_argument("--jobs", type=int, default=8, help="Parallel worker count")
    parser.add_argument("--timeout", type=float, default=20.0, help="Per-command timeout in seconds")
    parser.add_argument(
        "--determinism-every", type=int, default=5,
        help="Check --jobs 1 vs --jobs 4 byte-exactness every Nth ThinLTO seed (0 to disable)",
    )
    parser.add_argument(
        "--repro-dir",
        default=str(Path(__file__).resolve().parent / "repro"),
        help="Directory to save failing reproducers",
    )
    parser.add_argument(
        "--check-corpus", action="store_true",
        help="Scan bench/.cache/macro_ir/*/ir/*.ll and fail non-zero unless 100%% of signatures are covered",
    )
    parser.add_argument(
        "--corpus-dir",
        default=str(Path(__file__).resolve().parent.parent / "bench" / ".cache" / "macro_ir"),
        help="Path to macro_ir cache directory for --check-corpus",
    )
    parser.add_argument("--keep-temp", action="store_true", help="Keep temporary working directories")
    parser.add_argument("--verbose", action="store_true", help="Print per-seed status")
    args = parser.parse_args()

    if args.check_corpus:
        cc_rc = check_corpus_coverage(Path(args.corpus_dir))
        if cc_rc != 0:
            return cc_rc
        if args.modes is None and args.suite is None:
            return 0

    raw_modes = args.modes if args.modes is not None else (args.suite if args.suite is not None else "all")
    try:
        suites = parse_modes(raw_modes)
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2

    if not os.path.isfile(args.oxo) or not os.access(args.oxo, os.X_OK):
        print(f"error: oxo binary not found or not executable: {args.oxo}", file=sys.stderr)
        return 2

    seed_list = [args.seed] if args.seed is not None else list(range(args.seeds))
    repro_root = Path(args.repro_dir)

    tasks: List[Tuple[str, int]] = [(s, sd) for s in suites for sd in seed_list]
    total = len(tasks)
    print(
        f"Oxozone Differential Fuzzer: oxo={args.oxo} modes={','.join(suites)} "
        f"seeds={len(seed_list)}/mode total={total} jobs={args.jobs}"
    )

    def _run_one(item: Tuple[str, int]) -> SeedOutcome:
        suite, sd = item
        if suite == "c99":
            res = run_c_seed(sd, args.oxo, args.clang, args.timeout, repro_root, args.keep_temp)
            res.suite = "c99"
            return res
        elif suite == "ir":
            return run_ir_seed(sd, args.oxo, args.clang, args.timeout, repro_root, args.keep_temp)
        elif suite == "lto":
            res = run_thinlto_seed(
                sd, args.oxo, args.clang, args.timeout, repro_root, args.keep_temp, args.determinism_every
            )
            res.suite = "lto"
            return res
        elif suite == "vector":
            return run_vector_seed(sd, args.oxo, args.clang, args.timeout, repro_root, args.keep_temp)
        elif suite == "memframe":
            return run_memframe_seed(sd, args.oxo, args.clang, args.timeout, repro_root, args.keep_temp)
        else:
            return run_structural_seed(sd, args.oxo, args.clang, args.timeout, repro_root, args.keep_temp)

    t_start = time.monotonic()
    outcomes: List[SeedOutcome] = []
    done = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.jobs)) as pool:
        futs = {pool.submit(_run_one, t): t for t in tasks}
        for fut in concurrent.futures.as_completed(futs):
            res = fut.result()
            outcomes.append(res)
            done += 1
            if not res.passed:
                print(
                    f"[FAIL] {res.suite:8s} seed={res.seed:4d} stage={res.failure_stage} "
                    f"repro={res.repro_dir} ({res.elapsed_s:.2f}s)"
                )
            elif args.verbose or (done % 20 == 0) or done == total:
                print(f"[{done:3d}/{total:3d}] {res.suite:8s} seed={res.seed:4d} PASS ({res.elapsed_s:.2f}s)")

    elapsed = time.monotonic() - t_start
    print("\n=== Differential Fuzzing Summary ===")
    print(f"{'Mode':10s} {'Passed':>8s} {'Failed':>8s} {'Total':>8s} {'Avg(s)':>8s}")
    print("-" * 46)
    total_fail = 0
    for s in suites:
        so = [o for o in outcomes if o.suite == s]
        p = sum(1 for o in so if o.passed)
        f = len(so) - p
        total_fail += f
        avg = (sum(o.elapsed_s for o in so) / len(so)) if so else 0.0
        print(f"{s:10s} {p:8d} {f:8d} {len(so):8d} {avg:8.2f}")
    print("-" * 46)
    print(f"{'TOTAL':10s} {total - total_fail:8d} {total_fail:8d} {total:8d} {elapsed:7.1f}s wall")

    failures = sorted([o for o in outcomes if not o.passed], key=lambda o: (o.suite, o.seed))
    if failures:
        print(f"\n=== Failure Details ({len(failures)} failing seeds) ===")
        for f in failures[:20]:
            print(f"\n--- {f.suite} seed={f.seed} [{f.failure_stage}] repro={f.repro_dir} ---")
            print("\n".join(f.detail.splitlines()[:30]))
        if len(failures) > 20:
            print(f"\n... and {len(failures) - 20} more failures saved in {repro_root}")
        return 1

    print("\nAll differential fuzz tests PASSED with 100% parity and strict codesign verification!")
    return 0


if __name__ == "__main__":
    sys.exit(main())
