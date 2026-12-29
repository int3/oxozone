#!/usr/bin/env python3
"""
Oxozone Differential Fuzzer (`fuzz/diff_fuzz.py`)

Three targeted adversarial generators designed to hunt compiler, optimizer,
ThinLTO, and direct-Mach-O linker bugs by differential testing against
`clang -O3`:

  1. `--suite c`       UB-free adversarial C99 generator
                       (clang -O0 -> .ll -> clang -O3 vs oxozone -c + ld vs
                        oxozone --batch --lto off --direct-exe)
  2. `--suite ir`      Structured adversarial LLVM-IR generator
                       (overflow intrinsics, multi-ret fastcc direct/indirect,
                        NEON vectors live across calls, mixed-width SROA,
                        out-of-order basic blocks)
  3. `--suite thinlto` Multi-shard (4-shard) ThinLTO + direct MH_EXECUTE fuzzer
                       (colliding internal/private names + single ptr identity,
                        linkonce_odr/weak_odr, MoveInline chains, 1-caller
                        multi-site, CloneInline, 2/3-shard SCC cycles,
                        available_externally, dead functions, global_ctors,
                        TlvInit/TlvZero align 16 + pthread isolation,
                        --jobs 1 vs --jobs 4 byte-identical determinism)

Usage:
  python3 fuzz/diff_fuzz.py --oxozone /tmp/oxozone --seeds 60 --jobs 8
  python3 fuzz/diff_fuzz.py --oxozone /tmp/oxozone --suite ir --seed 7 --verbose
"""

from __future__ import annotations

import argparse
import concurrent.futures
import difflib
import hashlib
import os
import random
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

TARGET_TRIPLE = "arm64-apple-macosx15.0.0"
CLANG_TARGET = "arm64-apple-macosx15.0"
DATA_LAYOUT = (
    "e-m:o-p270:32:32-p271:32:32-p272:64:64-"
    "i64:64-i128:128-n32:64-S128-Fn32"
)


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

int main(void) {{
    uint64_t s0 = 0x{c_init[2]:016X}ULL;
    uint64_t s1 = 0x{c_init[3]:016X}ULL;
    uint64_t r1 = test_mixed_widths(s0, s1);
    uint64_t r2 = test_ranges_and_switches(r1 ^ s0);
    uint64_t r3 = test_struct_loop_alias(r2 ^ s1);
    uint64_t r4 = test_memset_loops(r3 ^ s0);
    uint64_t r5 = test_sret_direct_indirect(r4 ^ s1);
    uint64_t r6 = test_regpressure_and_stackargs(r5 ^ r1);
    uint64_t total = r1 ^ (r2 * 3ULL) ^ (r3 * 5ULL) ^ (r4 * 7ULL) ^ (r5 * 11ULL) ^ (r6 * 13ULL);
    printf("c seed={seed} r1=%016llx r2=%016llx r3=%016llx r4=%016llx r5=%016llx r6=%016llx tot=%016llx\\n",
           (unsigned long long)r1, (unsigned long long)r2, (unsigned long long)r3,
           (unsigned long long)r4, (unsigned long long)r5, (unsigned long long)r6,
           (unsigned long long)total);
    return (int)(total & 0x7FULL);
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

@.fmt = private unnamed_addr constant [{ir_fmt_len} x i8] {ir_fmt_lit}, align 1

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

define i32 @main() {{
entry:
  %s0 = call i64 @id_i64(i64 {seed_init})
  %r1 = call i64 @test_overflow(i64 %s0)
  %r2 = call i64 @test_fastcc_multiret(i64 %r1)
  %r3 = call i64 @test_neon_across_calls(i64 %r2)
  %r4 = call i64 @test_mixed_width_sroa(i64 %r3)
  %r5 = call i64 @test_ooo_blocks(i64 %r4)
  %t0 = mul i64 %r1, 3
  %t1 = xor i64 %t0, %r2
  %t2 = mul i64 %t1, 5
  %t3 = xor i64 %t2, %r3
  %t4 = mul i64 %t3, 7
  %t5 = xor i64 %t4, %r4
  %t6 = mul i64 %t5, 11
  %tot = xor i64 %t6, %r5
  %p = call i32 (ptr, ...) @printf(ptr @.fmt, i64 %r1, i64 %r2, i64 %r3, i64 %r4, i64 %r5, i64 %tot)
  %rc64 = and i64 %tot, 127
  %rc = trunc i64 %rc64 to i32
  ret i32 %rc
}}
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

@g_ctor_acc = hidden global i64 0, align 8
@g_arr_s0 = hidden constant [4 x i64] [i64 101, i64 202, i64 303, i64 404], align 8
@g_ptr_off = internal constant ptr getelementptr inbounds ([4 x i64], ptr @g_arr_s0, i64 0, i64 2), align 8
@.priv_k = private unnamed_addr constant i64 {priv_k[0]}, align 8
@int_var = internal global i64 {int_init[0]}, align 8
@fn_table = internal constant [3 x ptr] [ptr @shard1_entry, ptr @shard2_entry, ptr @shard3_entry], align 8
@.fmt = private unnamed_addr constant [{tlto_fmt_len} x i8] {tlto_fmt_lit}, align 1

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
  %tot = add i64 %a7, %same_i64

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
@int_var = internal global i64 {int_init[3]}, align 8
@.clone_k = private unnamed_addr constant i64 {rng.randint(100, 9999)}, align 8

@llvm.global_ctors = appending global [1 x {{ i32, ptr, ptr }}] [{{ i32, ptr, ptr }} {{ i32 65535, ptr @ctor_s3, ptr null }}]

declare hidden i64 @scc3_a(i64, i64)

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
    td = tempfile.mkdtemp(prefix=f"ozo-fuzz-c-{seed}-")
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

        # Step 3: Candidate A (oxozone -O3 -c + oxozone direct ld)
        cand_a_o = os.path.join(td, "cand_a.o")
        cand_a_exe = os.path.join(td, "cand_a_exe")
        r_a_c = run_cmd([oxozone, "-O3", "-c", ll_path, "-o", cand_a_o], timeout)
        if not r_a_c.ok:
            return fail("oxozone_compile_obj", _format_cmd_err("oxozone -O3 -c", r_a_c))
        r_a_l = run_cmd([oxozone, f"--target={CLANG_TARGET}", cand_a_o, "-o", cand_a_exe], timeout)
        if not r_a_l.ok:
            return fail("oxozone_direct_ld", _format_cmd_err("oxozone direct ld", r_a_l))

        # Step 4: Candidate B (oxozone --batch --lto off --direct-exe + codesign)
        cand_b_exe = os.path.join(td, "cand_b_exe")
        r_b_c = run_cmd([
            oxozone, "--batch", "-O3", "--lto", "off", "--direct-exe", "--time",
            ll_path, "-o", cand_b_exe,
        ], timeout)
        if not r_b_c.ok:
            return fail("oxozone_direct_exe", _format_cmd_err("oxozone --direct-exe", r_b_c))
        if "direct-exe fallback" in r_b_c.stderr:
            return fail("direct_exe_fallback", _format_cmd_err("unexpected direct-exe fallback", r_b_c))

        r_cs = verify_codesign(cand_b_exe, timeout)
        if not r_cs.ok:
            return fail("codesign_direct_exe", _format_cmd_err("codesign --verify --strict", r_cs))

        # Step 5: Execute all 3 and assert exact stdout + exit code parity
        e_ora = run_exe(oracle_exe, timeout)
        if e_ora.timed_out:
            return fail("oracle_timeout", _format_cmd_err("oracle exec", e_ora))

        e_a = run_exe(cand_a_exe, timeout)
        if e_a.timed_out or e_a.returncode != e_ora.returncode or e_a.stdout != e_ora.stdout:
            return fail("parity_obj_ld", _format_diff("oxozone -O3 -c + ld", e_ora, e_a))

        e_b = run_exe(cand_b_exe, timeout)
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
    td = tempfile.mkdtemp(prefix=f"ozo-fuzz-ir-{seed}-")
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

        # Candidate A: oxozone -O3 -c + oxozone direct ld
        cand_a_o = os.path.join(td, "cand_a.o")
        cand_a_exe = os.path.join(td, "cand_a_exe")
        r_a_c = run_cmd([oxozone, "-O3", "-c", ll_path, "-o", cand_a_o], timeout)
        if not r_a_c.ok:
            return fail("oxozone_compile_obj", _format_cmd_err("oxozone -O3 -c", r_a_c))
        r_a_l = run_cmd([oxozone, f"--target={CLANG_TARGET}", cand_a_o, "-o", cand_a_exe], timeout)
        if not r_a_l.ok:
            return fail("oxozone_direct_ld", _format_cmd_err("oxozone direct ld", r_a_l))

        # Candidate B: oxozone --batch -O3 --lto off --direct-exe + codesign
        cand_b_exe = os.path.join(td, "cand_b_exe")
        r_b_c = run_cmd([
            oxozone, "--batch", "-O3", "--lto", "off", "--direct-exe", "--time",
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
        if e_ora.timed_out:
            return fail("oracle_timeout", _format_cmd_err("oracle exec", e_ora))

        e_a = run_exe(cand_a_exe, timeout)
        if e_a.timed_out or e_a.returncode != e_ora.returncode or e_a.stdout != e_ora.stdout:
            return fail("parity_obj_ld", _format_diff("oxozone -O3 -c + ld", e_ora, e_a))

        e_b = run_exe(cand_b_exe, timeout)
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
    td = tempfile.mkdtemp(prefix=f"ozo-fuzz-thinlto-{seed}-")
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

        # Candidate A: oxozone --batch -O3 --lto off --direct-exe
        cand_a_exe = os.path.join(td, "cand_a_exe")
        r_a = run_cmd(
            [oxozone, "--batch", "-O3", "--lto", "off", "--direct-exe", "--time"]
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

        # Candidate B: oxozone --batch -O3 --lto thin --direct-exe --jobs 4 (+ --atom-gc on odd seeds)
        j4_dir = os.path.join(td, "j4")
        os.makedirs(j4_dir, exist_ok=True)
        cand_b_exe = os.path.join(j4_dir, "thin_prog")
        extra_thin_flags = ["--atom-gc"] if (seed % 2 == 1) else []
        r_b = run_cmd(
            [oxozone, "--batch", "-O3", "--lto", "thin", "--direct-exe", "--jobs", "4", "--time"]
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

        if not keep_temp:
            shutil.rmtree(td, ignore_errors=True)
        return SeedOutcome("thinlto", seed, True, elapsed_s=time.monotonic() - t0)
    except Exception as ex:
        return fail("harness_exception", f"{type(ex).__name__}: {ex}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Oxozone Differential Fuzzer")
    parser.add_argument("--oxozone", default="/tmp/oxozone", help="Path to oxozone binary")
    parser.add_argument("--clang", default=shutil.which("clang") or "clang", help="Path to clang")
    parser.add_argument("--suite", choices=["all", "c", "ir", "thinlto"], default="all", help="Generator suite to run")
    parser.add_argument("--seeds", type=int, default=60, help="Number of seeds per suite (0..seeds-1)")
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
    parser.add_argument("--keep-temp", action="store_true", help="Keep temporary working directories")
    parser.add_argument("--verbose", action="store_true", help="Print per-seed status")
    args = parser.parse_args()

    if not os.path.isfile(args.oxozone) or not os.access(args.oxozone, os.X_OK):
        print(f"error: oxozone binary not found or not executable: {args.oxozone}", file=sys.stderr)
        return 2

    suites = ["c", "ir", "thinlto"] if args.suite == "all" else [args.suite]
    seed_list = [args.seed] if args.seed is not None else list(range(args.seeds))
    repro_root = Path(args.repro_dir)

    tasks: List[Tuple[str, int]] = [(s, sd) for s in suites for sd in seed_list]
    total = len(tasks)
    print(
        f"Oxozone Differential Fuzzer: oxozone={args.oxozone} suites={','.join(suites)} "
        f"seeds={len(seed_list)}/suite total={total} jobs={args.jobs}"
    )

    def _run_one(item: Tuple[str, int]) -> SeedOutcome:
        suite, sd = item
        if suite == "c":
            return run_c_seed(sd, args.oxozone, args.clang, args.timeout, repro_root, args.keep_temp)
        elif suite == "ir":
            return run_ir_seed(sd, args.oxozone, args.clang, args.timeout, repro_root, args.keep_temp)
        else:
            return run_thinlto_seed(
                sd, args.oxozone, args.clang, args.timeout, repro_root, args.keep_temp, args.determinism_every
            )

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
                    f"[FAIL] {res.suite:7s} seed={res.seed:4d} stage={res.failure_stage} "
                    f"repro={res.repro_dir} ({res.elapsed_s:.2f}s)"
                )
            elif args.verbose or (done % 20 == 0) or done == total:
                print(f"[{done:3d}/{total:3d}] {res.suite:7s} seed={res.seed:4d} PASS ({res.elapsed_s:.2f}s)")

    elapsed = time.monotonic() - t_start
    print("\n=== Differential Fuzzing Summary ===")
    print(f"{'Suite':10s} {'Passed':>8s} {'Failed':>8s} {'Total':>8s} {'Avg(s)':>8s}")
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
