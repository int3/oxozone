#!/usr/bin/env python3
"""
Exhaustive Op x Type Matrix Differential Harness (`fuzz/op_type_matrix.py`)

Systematically generates small, UB-free LLVM IR programs covering the Cartesian
product of OxoIR/LLVM operations and native scalar, odd-width scalar, and vector
types, testing each case under dual `0x55` vs `0xAA` stack/buffer poisoning.

Policy (fail-closed OR bit-exact):
  - Any case that `/tmp/oxo` compiles (rc == 0) MUST pass `--verify-alloc`,
    link cleanly, pass dual `0x55`/`0xAA` stack/buffer poisoning, and match
    `clang -O3` execution bit-for-bit. Any silent divergence, poison leak,
    crash/signal, or link failure after compile success is a HARD FAIL
    (silent miscompile).
  - Odd-width / unsupported cases may either cleanly fail closed (non-zero
    compile exit, no crash signal -> REJECT) OR compile and match `clang -O3`
    bit-for-bit (PASS).
  - Native cases are expected to compile and match bit-for-bit (PASS), though
    intentional fail-closed rejections on unsupported native combos (e.g.
    `i128` `abs`/`uadd.sat`, `<N x i1>` memory ops) are distinguished from
    silent miscompiles.

Usage:
  python3 fuzz/op_type_matrix.py --oxo /tmp/oxo --jobs 6
  python3 fuzz/op_type_matrix.py --oxo /tmp/oxo --jobs 6 --filter i24
"""

from __future__ import annotations

import argparse
import concurrent.futures
import dataclasses
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Callable, Dict, List, Optional, Sequence, Tuple

TARGET_TRIPLE = "arm64-apple-macosx15.0.0"
CLANG_TARGET = "arm64-apple-macosx15.0"
DATA_LAYOUT = (
    "e-m:o-p270:32:32-p271:32:32-p272:64:64-"
    "i64:64-i128:128-n32:64-S128-Fn32"
)

NATIVE_INT_TYPES = ["i1", "i8", "i16", "i32", "i64", "i128"]
ODD_INT_TYPES = ["i3", "i4", "i7", "i24", "i48", "i56"]
FLOAT_TYPES = ["f32", "f64"]

# (canonical_name, llvm_ty, lanes, elem_ty, is_odd_or_unsupported)
VECTOR_SPECS: List[Tuple[str, str, int, str, bool]] = [
    ("v4i1", "<4 x i1>", 4, "i1", True),
    ("v8i1", "<8 x i1>", 8, "i1", True),
    ("v16i1", "<16 x i1>", 16, "i1", True),
    ("v4i4", "<4 x i4>", 4, "i4", True),
    ("v4i24", "<4 x i24>", 4, "i24", True),
    ("v4i32", "<4 x i32>", 4, "i32", False),
    ("v8i16", "<8 x i16>", 8, "i16", False),
    ("v16i8", "<16 x i8>", 16, "i8", False),
    ("v2i64", "<2 x i64>", 2, "i64", False),
    ("v4f32", "<4 x float>", 4, "float", False),
    ("v2f64", "<2 x double>", 2, "double", False),
    ("v32i8", "<32 x i8>", 32, "i8", False),
]

INT_BINOPS = ["add", "sub", "mul", "udiv", "sdiv", "urem", "srem", "and", "or", "xor", "shl", "lshr", "ashr"]
FLOAT_BINOPS = ["fadd", "fsub", "fmul", "fdiv"]


def int_bits(ty: str) -> int:
    assert ty.startswith("i")
    return int(ty[1:])


def llvm_scalar_ty(ty: str) -> str:
    if ty == "f32":
        return "float"
    if ty == "f64":
        return "double"
    return ty


def is_odd_scalar(ty: str) -> bool:
    return ty in ODD_INT_TYPES


def type_byte_size(llvm_ty: str) -> int:
    if llvm_ty == "float":
        return 4
    if llvm_ty == "double":
        return 8
    if llvm_ty.startswith("i"):
        b = int_bits(llvm_ty)
        return max(1, (b + 7) // 8)
    m = re.match(r"^<(\d+)\s+x\s+([a-z0-9]+)>$", llvm_ty)
    if m:
        n = int(m.group(1))
        et = m.group(2)
        if et == "float":
            return n * 4
        if et == "double":
            return n * 8
        eb = int_bits(et)
        return max(1, (n * eb + 7) // 8)
    raise ValueError(f"unknown type: {llvm_ty}")


def intr_type_suffix(llvm_ty: str) -> str:
    if llvm_ty.startswith("i"):
        return llvm_ty
    m = re.match(r"^<(\d+)\s+x\s+([a-z0-9]+)>$", llvm_ty)
    assert m, f"unexpected intr type: {llvm_ty}"
    return f"v{m.group(1)}{m.group(2)}"


# ============================================================================
# IR Building Helpers (UB-free value synthesis, hashing, & dual 0x55/0xAA driver)
# ============================================================================

IR_HEADER = f"""target datalayout = "{DATA_LAYOUT}"
target triple = "{TARGET_TRIPLE}"

declare i32 @printf(ptr, ...)

@.ok_fmt = private unnamed_addr constant [12 x i8] c"OK %016llx\\0A\\00"
@.pf_fmt = private unnamed_addr constant [36 x i8] c"POISON_MISMATCH %016llx vs %016llx\\0A\\00"

define internal i64 @hide_i64(i64 %x) noinline {{
entry:
  ret i64 %x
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

define internal void @fill_buf(ptr %buf, i64 %len, i8 %pat) noinline {{
entry:
  br label %loop
loop:
  %i = phi i64 [ 0, %entry ], [ %inext, %loop ]
  %p = getelementptr inbounds i8, ptr %buf, i64 %i
  store i8 %pat, ptr %p, align 1
  %inext = add i64 %i, 1
  %done = icmp uge i64 %inext, %len
  br i1 %done, label %exit, label %loop
exit:
  ret void
}}

define internal i64 @hash_buf_guarded(ptr %buf, i64 %len, i64 %start, i64 %width, i8 %pat) noinline {{
entry:
  %end = add i64 %start, %width
  br label %loop
loop:
  %i = phi i64 [ 0, %entry ], [ %inext, %loop ]
  %h = phi i64 [ -3750763034362895579, %entry ], [ %hnext, %loop ]
  %p = getelementptr inbounds i8, ptr %buf, i64 %i
  %b = load i8, ptr %p, align 1
  %lt = icmp ult i64 %i, %start
  %ge = icmp uge i64 %i, %end
  %is_guard = or i1 %lt, %ge
  %bg = xor i8 %b, %pat
  %beff = select i1 %is_guard, i8 %bg, i8 %b
  %b64 = zext i8 %beff to i64
  %hx = xor i64 %h, %b64
  %hnext = mul i64 %hx, 1099511628211
  %inext = add i64 %i, 1
  %done = icmp uge i64 %inext, %len
  br i1 %done, label %exit, label %loop
exit:
  ret i64 %hnext
}}
"""


def make_main_driver(extra_decls: str, target_ir: str, call_harness_ir: str) -> str:
    """Wrap a target function + harness (@run_once(i64 %a, i64 %b, i8 %pat) -> i64) with dual 0x55/0xAA poison."""
    return (
        IR_HEADER
        + "\n"
        + extra_decls
        + "\n"
        + target_ir
        + "\n"
        + call_harness_ir
        + """
define internal i64 @run_suite(i8 %pat) noinline {
entry:
  %a0 = call i64 @hide_i64(i64 0)
  %b0 = call i64 @hide_i64(i64 0)
  call void @poison_stack(i8 %pat)
  %r0 = call i64 @run_once(i64 %a0, i64 %b0, i8 %pat)

  %a1 = call i64 @hide_i64(i64 -1)
  %b1 = call i64 @hide_i64(i64 1)
  call void @poison_stack(i8 %pat)
  %r1 = call i64 @run_once(i64 %a1, i64 %b1, i8 %pat)

  %a2 = call i64 @hide_i64(i64 6148914691236517205)
  %b2 = call i64 @hide_i64(i64 -6148914691236517206)
  call void @poison_stack(i8 %pat)
  %r2 = call i64 @run_once(i64 %a2, i64 %b2, i8 %pat)

  %a3 = call i64 @hide_i64(i64 -9223372036854775808)
  %b3 = call i64 @hide_i64(i64 3735928559)
  call void @poison_stack(i8 %pat)
  %r3 = call i64 @run_once(i64 %a3, i64 %b3, i8 %pat)

  %a4 = call i64 @hide_i64(i64 1311768467294899695)
  %b4 = call i64 @hide_i64(i64 81985529216486895)
  call void @poison_stack(i8 %pat)
  %r4 = call i64 @run_once(i64 %a4, i64 %b4, i8 %pat)

  %h0 = mul i64 %r0, 1099511628211
  %h1 = xor i64 %h0, %r1
  %h2 = mul i64 %h1, 1099511628211
  %h3 = xor i64 %h2, %r2
  %h4 = mul i64 %h3, 1099511628211
  %h5 = xor i64 %h4, %r3
  %h6 = mul i64 %h5, 1099511628211
  %h7 = xor i64 %h6, %r4
  ret i64 %h7
}

define i32 @main() {
entry:
  %ra = call i64 @run_suite(i8 85)
  %rb = call i64 @run_suite(i8 -86)
  %bad = icmp ne i64 %ra, %rb
  br i1 %bad, label %fail, label %ok
fail:
  %pf = call i32 (ptr, ...) @printf(ptr @.pf_fmt, i64 %ra, i64 %rb)
  ret i32 99
ok:
  %po = call i32 (ptr, ...) @printf(ptr @.ok_fmt, i64 %ra)
  ret i32 0
}
"""
    )


def emit_make_scalar(ty: str, src64: str, src64_hi: str, pfx: str) -> Tuple[List[str], str]:
    """Emit IR lines synthesizing a value of scalar type `ty` from `src64` (and `src64_hi` for i128)."""
    lines: List[str] = []
    if ty == "f32":
        # Produce bounded finite float (no NaN/Inf): sitofp((src & 0xFFFF) - 32768) * 0.25 + 1.5
        lines.append(f"  %{pfx}_m = and i64 {src64}, 65535")
        lines.append(f"  %{pfx}_s = sub i64 %{pfx}_m, 32768")
        lines.append(f"  %{pfx}_t = trunc i64 %{pfx}_s to i32")
        lines.append(f"  %{pfx}_f0 = sitofp i32 %{pfx}_t to float")
        lines.append(f"  %{pfx}_f1 = fmul float %{pfx}_f0, 0x3FD0000000000000")
        lines.append(f"  %{pfx}_v = fadd float %{pfx}_f1, 0x3FF8000000000000")
        return lines, f"%{pfx}_v"
    if ty == "f64":
        lines.append(f"  %{pfx}_m = and i64 {src64}, 65535")
        lines.append(f"  %{pfx}_s = sub i64 %{pfx}_m, 32768")
        lines.append(f"  %{pfx}_f0 = sitofp i64 %{pfx}_s to double")
        lines.append(f"  %{pfx}_f1 = fmul double %{pfx}_f0, 0x3FD0000000000000")
        lines.append(f"  %{pfx}_v = fadd double %{pfx}_f1, 0x3FF8000000000000")
        return lines, f"%{pfx}_v"
    bits = int_bits(ty)
    if bits == 64:
        return lines, src64
    if bits < 64:
        lines.append(f"  %{pfx}_v = trunc i64 {src64} to {ty}")
        return lines, f"%{pfx}_v"
    if bits == 128:
        lines.append(f"  %{pfx}_lo = zext i64 {src64} to i128")
        lines.append(f"  %{pfx}_hi0 = zext i64 {src64_hi} to i128")
        lines.append(f"  %{pfx}_hi = shl i128 %{pfx}_hi0, 64")
        lines.append(f"  %{pfx}_v = or i128 %{pfx}_lo, %{pfx}_hi")
        return lines, f"%{pfx}_v"
    raise ValueError(ty)


def emit_hash_scalar(ty: str, val: str, pfx: str) -> Tuple[List[str], str]:
    """Convert any scalar `ty` value into an `i64` hash."""
    lines: List[str] = []
    if ty == "f32":
        lines.append(f"  %{pfx}_bc = bitcast float {val} to i32")
        lines.append(f"  %{pfx}_h = zext i32 %{pfx}_bc to i64")
        return lines, f"%{pfx}_h"
    if ty == "f64":
        lines.append(f"  %{pfx}_h = bitcast double {val} to i64")
        return lines, f"%{pfx}_h"
    bits = int_bits(ty)
    if bits == 64:
        return lines, val
    if bits < 64:
        lines.append(f"  %{pfx}_h = zext {ty} {val} to i64")
        return lines, f"%{pfx}_h"
    if bits == 128:
        lines.append(f"  %{pfx}_lo = trunc i128 {val} to i64")
        lines.append(f"  %{pfx}_sh = lshr i128 {val}, 64")
        lines.append(f"  %{pfx}_hi = trunc i128 %{pfx}_sh to i64")
        lines.append(f"  %{pfx}_m = mul i64 %{pfx}_hi, 1099511628211")
        lines.append(f"  %{pfx}_h = xor i64 %{pfx}_lo, %{pfx}_m")
        return lines, f"%{pfx}_h"
    raise ValueError(ty)


def emit_make_vector(llvm_ty: str, lanes: int, elem_ty: str, src_a: str, src_b: str, pfx: str) -> Tuple[List[str], str]:
    """Synthesize a vector value lane-by-lane from `src_a` and `src_b`."""
    lines: List[str] = []
    cur = "zeroinitializer"
    for i in range(lanes):
        mix_k = (i * 0x9E3779B97F4A7C15 + 0x517CC1B7) & 0xFFFFFFFFFFFFFFFF
        if mix_k >= (1 << 63):
            mix_k -= 1 << 64
        lines.append(f"  %{pfx}_k{i} = xor i64 {src_a}, {mix_k}")
        lines.append(f"  %{pfx}_m{i} = add i64 %{pfx}_k{i}, {src_b}")
        lines.append(f"  %{pfx}_s{i} = lshr i64 %{pfx}_m{i}, {i % 32}")
        if elem_ty == "float":
            el_lines, ev = emit_make_scalar("f32", f"%{pfx}_s{i}", src_b, f"{pfx}_e{i}")
        elif elem_ty == "double":
            el_lines, ev = emit_make_scalar("f64", f"%{pfx}_s{i}", src_b, f"{pfx}_e{i}")
        else:
            el_lines, ev = emit_make_scalar(elem_ty, f"%{pfx}_s{i}", src_b, f"{pfx}_e{i}")
        lines.extend(el_lines)
        nxt = f"%{pfx}_vec{i}"
        lines.append(f"  {nxt} = insertelement {llvm_ty} {cur}, {elem_ty} {ev}, i32 {i}")
        cur = nxt
    return lines, cur


def emit_hash_vector(llvm_ty: str, lanes: int, elem_ty: str, vec_val: str, pfx: str) -> Tuple[List[str], str]:
    """Extract every lane of a vector and fold into a single `i64` hash."""
    lines: List[str] = []
    acc = "-3750763034362895579"
    for i in range(lanes):
        lines.append(f"  %{pfx}_ex{i} = extractelement {llvm_ty} {vec_val}, i32 {i}")
        sty = "f32" if elem_ty == "float" else ("f64" if elem_ty == "double" else elem_ty)
        hl, hv = emit_hash_scalar(sty, f"%{pfx}_ex{i}", f"{pfx}_eh{i}")
        lines.extend(hl)
        lines.append(f"  %{pfx}_x{i} = xor i64 {acc}, {hv}")
        lines.append(f"  %{pfx}_h{i} = mul i64 %{pfx}_x{i}, 1099511628211")
        acc = f"%{pfx}_h{i}"
    return lines, acc


def emit_safe_rhs_int(ty: str, op: str, val_b: str, pfx: str) -> Tuple[List[str], str]:
    """Return a UB-free RHS operand of integer type `ty` for `op`."""
    bits = int_bits(ty)
    lines: List[str] = []
    if op in ("shl", "lshr", "ashr"):
        if bits == 1:
            return lines, "0"
        if (bits & (bits - 1)) == 0:
            lines.append(f"  %{pfx}_sh = and {ty} {val_b}, {bits - 1}")
        else:
            lines.append(f"  %{pfx}_sh = urem {ty} {val_b}, {bits}")
        return lines, f"%{pfx}_sh"
    if op in ("udiv", "urem"):
        if bits == 1:
            return lines, "1"
        lines.append(f"  %{pfx}_d = or {ty} {val_b}, 1")
        return lines, f"%{pfx}_d"
    if op in ("sdiv", "srem"):
        if bits == 1:
            # For i1, 1 is -1; avoid INT_MIN / -1 by forcing LHS or returning safe divisor?
            # We handle i1 sdiv/srem specially in caller (LHS=0, RHS=1)
            return lines, "1"
        if bits == 2:
            return lines, "1"
        # Positive odd number strictly in [1, 2^(bits-1)-1]: clears sign bit and sets LSB
        pos_mask = (1 << (bits - 1)) - 1
        lines.append(f"  %{pfx}_dm = and {ty} {val_b}, {pos_mask}")
        lines.append(f"  %{pfx}_d = or {ty} %{pfx}_dm, 1")
        return lines, f"%{pfx}_d"
    return lines, val_b


def emit_safe_rhs_vec(llvm_ty: str, lanes: int, elem_ty: str, op: str, vec_b: str, pfx: str) -> Tuple[List[str], str]:
    """Return a UB-free RHS vector operand for `op`."""
    if elem_ty in ("float", "double"):
        if op == "fdiv":
            # Ensure divisor is never 0: add constant with large offset or build non-zero lanes
            # Using select on fcmp oeq 0 -> 1.0
            lines = [
                f"  %{pfx}_z = fcmp oeq {llvm_ty} {vec_b}, zeroinitializer",
                f"  %{pfx}_one0 = insertelement {llvm_ty} poison, {elem_ty} 1.0, i32 0",
                f"  %{pfx}_one = shufflevector {llvm_ty} %{pfx}_one0, {llvm_ty} poison, <{lanes} x i32> zeroinitializer",
                f"  %{pfx}_d = select <{lanes} x i1> %{pfx}_z, {llvm_ty} %{pfx}_one, {llvm_ty} {vec_b}",
            ]
            return lines, f"%{pfx}_d"
        return [], vec_b

    bits = int_bits(elem_ty)
    lines: List[str] = []
    if op in ("shl", "lshr", "ashr"):
        if bits == 1:
            return lines, "zeroinitializer"
        if (bits & (bits - 1)) == 0:
            lines.append(f"  %{pfx}_c0 = insertelement {llvm_ty} poison, {elem_ty} {bits - 1}, i32 0")
            lines.append(f"  %{pfx}_cv = shufflevector {llvm_ty} %{pfx}_c0, {llvm_ty} poison, <{lanes} x i32> zeroinitializer")
            lines.append(f"  %{pfx}_d = and {llvm_ty} {vec_b}, %{pfx}_cv")
        else:
            lines.append(f"  %{pfx}_c0 = insertelement {llvm_ty} poison, {elem_ty} {bits}, i32 0")
            lines.append(f"  %{pfx}_cv = shufflevector {llvm_ty} %{pfx}_c0, {llvm_ty} poison, <{lanes} x i32> zeroinitializer")
            lines.append(f"  %{pfx}_d = urem {llvm_ty} {vec_b}, %{pfx}_cv")
        return lines, f"%{pfx}_d"
    if op in ("udiv", "urem"):
        lines.append(f"  %{pfx}_c0 = insertelement {llvm_ty} poison, {elem_ty} 1, i32 0")
        lines.append(f"  %{pfx}_cv = shufflevector {llvm_ty} %{pfx}_c0, {llvm_ty} poison, <{lanes} x i32> zeroinitializer")
        lines.append(f"  %{pfx}_d = or {llvm_ty} {vec_b}, %{pfx}_cv")
        return lines, f"%{pfx}_d"
    if op in ("sdiv", "srem"):
        if bits <= 2:
            lines.append(f"  %{pfx}_c0 = insertelement {llvm_ty} poison, {elem_ty} 1, i32 0")
            lines.append(f"  %{pfx}_d = shufflevector {llvm_ty} %{pfx}_c0, {llvm_ty} poison, <{lanes} x i32> zeroinitializer")
            return lines, f"%{pfx}_d"
        pos_mask = (1 << (bits - 1)) - 1
        lines.append(f"  %{pfx}_m0 = insertelement {llvm_ty} poison, {elem_ty} {pos_mask}, i32 0")
        lines.append(f"  %{pfx}_mv = shufflevector {llvm_ty} %{pfx}_m0, {llvm_ty} poison, <{lanes} x i32> zeroinitializer")
        lines.append(f"  %{pfx}_o0 = insertelement {llvm_ty} poison, {elem_ty} 1, i32 0")
        lines.append(f"  %{pfx}_ov = shufflevector {llvm_ty} %{pfx}_o0, {llvm_ty} poison, <{lanes} x i32> zeroinitializer")
        lines.append(f"  %{pfx}_t = and {llvm_ty} {vec_b}, %{pfx}_mv")
        lines.append(f"  %{pfx}_d = or {llvm_ty} %{pfx}_t, %{pfx}_ov")
        return lines, f"%{pfx}_d"
    return lines, vec_b


# ============================================================================
# Matrix Case Definition & Builders
# ============================================================================

@dataclasses.dataclass
class MatrixCase:
    case_id: str
    op_group: str
    type_name: str
    is_odd_or_unsup: bool
    ir_src: str
    expect_clang_valid: bool = True


def build_all_cases() -> List[MatrixCase]:
    cases: List[MatrixCase] = []

    all_scalars = (
        [(t, llvm_scalar_ty(t), False) for t in NATIVE_INT_TYPES]
        + [(t, llvm_scalar_ty(t), False) for t in FLOAT_TYPES]
        + [(t, llvm_scalar_ty(t), True) for t in ODD_INT_TYPES]
    )

    # ------------------------------------------------------------------------
    # 1. load / store / alloca (with 0x55/0xAA guard buffer around slot!)
    # ------------------------------------------------------------------------
    for name, lty, is_odd in all_scalars:
        mk_l, sv = emit_make_scalar(name, "%a", "%b", "in")
        hs_l, hv = emit_hash_scalar(name, "%loaded", "out")
        bsz = type_byte_size(lty)
        ir = make_main_driver(
            "",
            f"""define internal i64 @target_mem(i64 %a, i64 %b, i8 %pat) noinline {{
entry:
  %buf = alloca [64 x i8], align 16
  call void @fill_buf(ptr %buf, i64 64, i8 %pat)
  %slot = alloca {lty}, align 16
{chr(10).join(mk_l)}
  %p = getelementptr inbounds i8, ptr %buf, i64 16
  store {lty} {sv}, ptr %p, align 1
  store {lty} {sv}, ptr %slot, align 16
  %loaded_buf = load {lty}, ptr %p, align 1
  %loaded_slot = load {lty}, ptr %slot, align 16
  %hbuf = call i64 @hash_buf_guarded(ptr %buf, i64 64, i64 16, i64 {bsz}, i8 %pat)
  %selc = trunc i64 %b to i1
  %loaded = select i1 %selc, {lty} %loaded_buf, {lty} %loaded_slot
{chr(10).join(hs_l)}
  %res = xor i64 %hbuf, {hv}
  ret i64 %res
}}""",
            """define internal i64 @run_once(i64 %a, i64 %b, i8 %pat) noinline {
entry:
  %r = call i64 @target_mem(i64 %a, i64 %b, i8 %pat)
  ret i64 %r
}""",
        )
        cases.append(MatrixCase(f"mem_load_store_alloca:{name}", "mem", name, is_odd, ir))

    for vname, lty, lanes, ety, is_odd in VECTOR_SPECS:
        mk_l, sv = emit_make_vector(lty, lanes, ety, "%a", "%b", "in")
        hs_l, hv = emit_hash_vector(lty, lanes, ety, "%loaded", "out")
        bsz = type_byte_size(lty)
        ir = make_main_driver(
            "",
            f"""define internal i64 @target_mem(i64 %a, i64 %b, i8 %pat) noinline {{
entry:
  %buf = alloca [96 x i8], align 32
  call void @fill_buf(ptr %buf, i64 96, i8 %pat)
  %slot = alloca {lty}, align 32
{chr(10).join(mk_l)}
  %p = getelementptr inbounds i8, ptr %buf, i64 32
  store {lty} {sv}, ptr %p, align 1
  store {lty} {sv}, ptr %slot, align 32
  %loaded_buf = load {lty}, ptr %p, align 1
  %loaded_slot = load {lty}, ptr %slot, align 32
  %hbuf = call i64 @hash_buf_guarded(ptr %buf, i64 96, i64 32, i64 {bsz}, i8 %pat)
  %selc = trunc i64 %b to i1
  %loaded = select i1 %selc, {lty} %loaded_buf, {lty} %loaded_slot
{chr(10).join(hs_l)}
  %res = xor i64 %hbuf, {hv}
  ret i64 %res
}}""",
            """define internal i64 @run_once(i64 %a, i64 %b, i8 %pat) noinline {
entry:
  %r = call i64 @target_mem(i64 %a, i64 %b, i8 %pat)
  ret i64 %r
}""",
        )
        cases.append(MatrixCase(f"mem_load_store_alloca:{vname}", "mem", vname, is_odd, ir))

    # ------------------------------------------------------------------------
    # 2. Arithmetic / Bitwise / Shift Binary Ops (scalar + vector)
    # ------------------------------------------------------------------------
    for name in NATIVE_INT_TYPES + ODD_INT_TYPES:
        is_odd = is_odd_scalar(name)
        for op in INT_BINOPS:
            mk_a, va = emit_make_scalar(name, "%a", "%b", "lhs")
            mk_b, vb = emit_make_scalar(name, "%b", "%a", "rhs")
            safe_l, vrhs = emit_safe_rhs_int(name, op, vb, "safe")
            vlhs = "0" if (name == "i1" and op in ("sdiv", "srem")) else va
            hs_l, hv = emit_hash_scalar(name, "%res", "out")
            # Also mark i128 udiv/sdiv/urem/srem as unsupported-allowed if oxo rejects cleanly
            unsup = is_odd or (name == "i128" and op in ("udiv", "sdiv", "urem", "srem"))
            ir = make_main_driver(
                "",
                f"""define internal i64 @target_binop(i64 %a, i64 %b) noinline {{
entry:
{chr(10).join(mk_a)}
{chr(10).join(mk_b)}
{chr(10).join(safe_l)}
  %res = {op} {name} {vlhs}, {vrhs}
{chr(10).join(hs_l)}
  ret i64 {hv}
}}""",
                """define internal i64 @run_once(i64 %a, i64 %b, i8 %pat) noinline {
entry:
  %r = call i64 @target_binop(i64 %a, i64 %b)
  ret i64 %r
}""",
            )
            cases.append(MatrixCase(f"binop_{op}:{name}", "binop", name, unsup, ir))

    for name in FLOAT_TYPES:
        lty = llvm_scalar_ty(name)
        for op in FLOAT_BINOPS:
            mk_a, va = emit_make_scalar(name, "%a", "%b", "lhs")
            mk_b, vb = emit_make_scalar(name, "%b", "%a", "rhs")
            safe_l = []
            vrhs = vb
            if op == "fdiv":
                safe_l = [
                    f"  %is_z = fcmp oeq {lty} {vb}, 0.0",
                    f"  %safe_rhs = select i1 %is_z, {lty} 1.0, {lty} {vb}",
                ]
                vrhs = "%safe_rhs"
            hs_l, hv = emit_hash_scalar(name, "%res", "out")
            ir = make_main_driver(
                "",
                f"""define internal i64 @target_binop(i64 %a, i64 %b) noinline {{
entry:
{chr(10).join(mk_a)}
{chr(10).join(mk_b)}
{chr(10).join(safe_l)}
  %res = {op} {lty} {va}, {vrhs}
{chr(10).join(hs_l)}
  ret i64 {hv}
}}""",
                """define internal i64 @run_once(i64 %a, i64 %b, i8 %pat) noinline {
entry:
  %r = call i64 @target_binop(i64 %a, i64 %b)
  ret i64 %r
}""",
            )
            cases.append(MatrixCase(f"binop_{op}:{name}", "binop", name, False, ir))

    for vname, lty, lanes, ety, is_odd in VECTOR_SPECS:
        ops = FLOAT_BINOPS if ety in ("float", "double") else INT_BINOPS
        for op in ops:
            mk_a, va = emit_make_vector(lty, lanes, ety, "%a", "%b", "lhs")
            mk_b, vb = emit_make_vector(lty, lanes, ety, "%b", "%a", "rhs")
            safe_l, vrhs = emit_safe_rhs_vec(lty, lanes, ety, op, vb, "safe")
            vlhs = "zeroinitializer" if (ety == "i1" and op in ("sdiv", "srem")) else va
            hs_l, hv = emit_hash_vector(lty, lanes, ety, "%res", "out")
            # Vector udiv/sdiv/urem/srem/i1-arith may be rejected cleanly
            unsup = is_odd or (op in ("udiv", "sdiv", "urem", "srem"))
            ir = make_main_driver(
                "",
                f"""define internal i64 @target_vbinop(i64 %a, i64 %b) noinline {{
entry:
{chr(10).join(mk_a)}
{chr(10).join(mk_b)}
{chr(10).join(safe_l)}
  %res = {op} {lty} {vlhs}, {vrhs}
{chr(10).join(hs_l)}
  ret i64 {hv}
}}""",
                """define internal i64 @run_once(i64 %a, i64 %b, i8 %pat) noinline {
entry:
  %r = call i64 @target_vbinop(i64 %a, i64 %b)
  ret i64 %r
}""",
            )
            cases.append(MatrixCase(f"binop_{op}:{vname}", "binop", vname, unsup, ir))

    # ------------------------------------------------------------------------
    # 3. icmp / fcmp (eq, ult, slt combined in one function per type!)
    # ------------------------------------------------------------------------
    for name in NATIVE_INT_TYPES + ODD_INT_TYPES:
        is_odd = is_odd_scalar(name)
        mk_a, va = emit_make_scalar(name, "%a", "%b", "lhs")
        mk_b, vb = emit_make_scalar(name, "%b", "%a", "rhs")
        ir = make_main_driver(
            "",
            f"""define internal i64 @target_icmp(i64 %a, i64 %b) noinline {{
entry:
{chr(10).join(mk_a)}
{chr(10).join(mk_b)}
  %c_eq  = icmp eq  {name} {va}, {vb}
  %c_ne  = icmp ne  {name} {va}, {vb}
  %c_ult = icmp ult {name} {va}, {vb}
  %c_ugt = icmp ugt {name} {va}, {vb}
  %c_slt = icmp slt {name} {va}, {vb}
  %c_sge = icmp sge {name} {va}, {vb}
  %z0 = zext i1 %c_eq  to i64
  %z1 = zext i1 %c_ne  to i64
  %z2 = zext i1 %c_ult to i64
  %z3 = zext i1 %c_ugt to i64
  %z4 = zext i1 %c_slt to i64
  %z5 = zext i1 %c_sge to i64
  %s1 = shl i64 %z1, 1
  %s2 = shl i64 %z2, 2
  %s3 = shl i64 %z3, 3
  %s4 = shl i64 %z4, 4
  %s5 = shl i64 %z5, 5
  %o0 = or i64 %z0, %s1
  %o1 = or i64 %o0, %s2
  %o2 = or i64 %o1, %s3
  %o3 = or i64 %o2, %s4
  %o4 = or i64 %o3, %s5
  ret i64 %o4
}}""",
            """define internal i64 @run_once(i64 %a, i64 %b, i8 %pat) noinline {
entry:
  %r = call i64 @target_icmp(i64 %a, i64 %b)
  ret i64 %r
}""",
        )
        cases.append(MatrixCase(f"icmp:{name}", "cmp", name, is_odd, ir))

    for name in FLOAT_TYPES:
        lty = llvm_scalar_ty(name)
        mk_a, va = emit_make_scalar(name, "%a", "%b", "lhs")
        mk_b, vb = emit_make_scalar(name, "%b", "%a", "rhs")
        ir = make_main_driver(
            "",
            f"""define internal i64 @target_fcmp(i64 %a, i64 %b) noinline {{
entry:
{chr(10).join(mk_a)}
{chr(10).join(mk_b)}
  %c0 = fcmp oeq {lty} {va}, {vb}
  %c1 = fcmp olt {lty} {va}, {vb}
  %c2 = fcmp oge {lty} {va}, {vb}
  %z0 = zext i1 %c0 to i64
  %z1 = zext i1 %c1 to i64
  %z2 = zext i1 %c2 to i64
  %s1 = shl i64 %z1, 1
  %s2 = shl i64 %z2, 2
  %o0 = or i64 %z0, %s1
  %o1 = or i64 %o0, %s2
  ret i64 %o1
}}""",
            """define internal i64 @run_once(i64 %a, i64 %b, i8 %pat) noinline {
entry:
  %r = call i64 @target_fcmp(i64 %a, i64 %b)
  ret i64 %r
}""",
        )
        cases.append(MatrixCase(f"fcmp:{name}", "cmp", name, False, ir))

    for vname, lty, lanes, ety, is_odd in VECTOR_SPECS:
        mk_a, va = emit_make_vector(lty, lanes, ety, "%a", "%b", "lhs")
        mk_b, vb = emit_make_vector(lty, lanes, ety, "%b", "%a", "rhs")
        mty = f"<{lanes} x i1>"
        if ety in ("float", "double"):
            cmp_lines = [
                f"  %c0 = fcmp oeq {lty} {va}, {vb}",
                f"  %c1 = fcmp olt {lty} {va}, {vb}",
                f"  %c2 = fcmp oge {lty} {va}, {vb}",
                f"  %cx = xor {mty} %c0, %c1",
                f"  %cm = or {mty} %cx, %c2",
            ]
            op_lbl = "fcmp"
        else:
            cmp_lines = [
                f"  %c0 = icmp eq  {lty} {va}, {vb}",
                f"  %c1 = icmp ult {lty} {va}, {vb}",
                f"  %c2 = icmp slt {lty} {va}, {vb}",
                f"  %cx = xor {mty} %c0, %c1",
                f"  %cm = or {mty} %cx, %c2",
            ]
            op_lbl = "icmp"
        hs_l, hv = emit_hash_vector(mty, lanes, "i1", "%cm", "out")
        ir = make_main_driver(
            "",
            f"""define internal i64 @target_vcmp(i64 %a, i64 %b) noinline {{
entry:
{chr(10).join(mk_a)}
{chr(10).join(mk_b)}
{chr(10).join(cmp_lines)}
{chr(10).join(hs_l)}
  ret i64 {hv}
}}""",
            """define internal i64 @run_once(i64 %a, i64 %b, i8 %pat) noinline {
entry:
  %r = call i64 @target_vcmp(i64 %a, i64 %b)
  ret i64 %r
}""",
        )
        cases.append(MatrixCase(f"{op_lbl}:{vname}", "cmp", vname, is_odd, ir))

    # ------------------------------------------------------------------------
    # 4. select & phi (scalar + vector)
    # ------------------------------------------------------------------------
    for name, lty, is_odd in all_scalars:
        mk_a, va = emit_make_scalar(name, "%a", "%b", "lhs")
        mk_b, vb = emit_make_scalar(name, "%b", "%a", "rhs")
        hs_l, hv = emit_hash_scalar(name, "%res", "out")
        ir_sel = make_main_driver(
            "",
            f"""define internal i64 @target_sel(i64 %a, i64 %b) noinline {{
entry:
{chr(10).join(mk_a)}
{chr(10).join(mk_b)}
  %c = trunc i64 %a to i1
  %res = select i1 %c, {lty} {va}, {lty} {vb}
{chr(10).join(hs_l)}
  ret i64 {hv}
}}""",
            """define internal i64 @run_once(i64 %a, i64 %b, i8 %pat) noinline {
entry:
  %r = call i64 @target_sel(i64 %a, i64 %b)
  ret i64 %r
}""",
        )
        cases.append(MatrixCase(f"select:{name}", "select", name, is_odd, ir_sel))

        ir_phi = make_main_driver(
            "",
            f"""define internal i64 @target_phi(i64 %a, i64 %b) noinline {{
entry:
{chr(10).join(mk_a)}
{chr(10).join(mk_b)}
  %c = trunc i64 %a to i1
  br i1 %c, label %left, label %right
left:
  br label %merge
right:
  br label %merge
merge:
  %res = phi {lty} [ {va}, %left ], [ {vb}, %right ]
{chr(10).join(hs_l)}
  ret i64 {hv}
}}""",
            """define internal i64 @run_once(i64 %a, i64 %b, i8 %pat) noinline {
entry:
  %r = call i64 @target_phi(i64 %a, i64 %b)
  ret i64 %r
}""",
        )
        cases.append(MatrixCase(f"phi:{name}", "phi", name, is_odd, ir_phi))

    for vname, lty, lanes, ety, is_odd in VECTOR_SPECS:
        mk_a, va = emit_make_vector(lty, lanes, ety, "%a", "%b", "lhs")
        mk_b, vb = emit_make_vector(lty, lanes, ety, "%b", "%a", "rhs")
        mk_m, vm = emit_make_vector(f"<{lanes} x i1>", lanes, "i1", "%a", "%b", "msk")
        hs_l, hv = emit_hash_vector(lty, lanes, ety, "%res", "out")
        ir_sel = make_main_driver(
            "",
            f"""define internal i64 @target_vsel(i64 %a, i64 %b) noinline {{
entry:
{chr(10).join(mk_a)}
{chr(10).join(mk_b)}
{chr(10).join(mk_m)}
  %c = trunc i64 %a to i1
  %s1 = select i1 %c, {lty} {va}, {lty} {vb}
  %res = select <{lanes} x i1> {vm}, {lty} %s1, {lty} {vb}
{chr(10).join(hs_l)}
  ret i64 {hv}
}}""",
            """define internal i64 @run_once(i64 %a, i64 %b, i8 %pat) noinline {
entry:
  %r = call i64 @target_vsel(i64 %a, i64 %b)
  ret i64 %r
}""",
        )
        cases.append(MatrixCase(f"select:{vname}", "select", vname, is_odd, ir_sel))

        ir_phi = make_main_driver(
            "",
            f"""define internal i64 @target_vphi(i64 %a, i64 %b) noinline {{
entry:
{chr(10).join(mk_a)}
{chr(10).join(mk_b)}
  %c = trunc i64 %a to i1
  br i1 %c, label %left, label %right
left:
  br label %merge
right:
  br label %merge
merge:
  %res = phi {lty} [ {va}, %left ], [ {vb}, %right ]
{chr(10).join(hs_l)}
  ret i64 {hv}
}}""",
            """define internal i64 @run_once(i64 %a, i64 %b, i8 %pat) noinline {
entry:
  %r = call i64 @target_vphi(i64 %a, i64 %b)
  ret i64 %r
}""",
        )
        cases.append(MatrixCase(f"phi:{vname}", "phi", vname, is_odd, ir_phi))

    # ------------------------------------------------------------------------
    # 5. Full Source x Destination Cast Matrix:
    #    zext / sext / trunc / sitofp / uitofp / fptosi / fptoui / fpext /
    #    fptrunc / ptrtoint / inttoptr / bitcast (scalar AND vector!)
    # ------------------------------------------------------------------------
    def emit_make_bounded_float_for_fptoi(
        src_ft: str, dst_int_ty: str, signed: bool, src64: str, pfx: str
    ) -> Tuple[List[str], str]:
        """Synthesize a UB-free finite float/double whose truncated integer fits in `dst_int_ty`."""
        lty = llvm_scalar_ty(src_ft)
        bits = int_bits(dst_int_ty)
        lines: List[str] = []
        if not signed:
            # Unsigned range [0, 2^bits - 1]. Keep within [0, min(2^bits - 1, 16383)] + 0.25
            cap_bits = min(bits, 14)
            mask = (1 << cap_bits) - 1
            lines.append(f"  %{pfx}_m = and i64 {src64}, {mask}")
            lines.append(f"  %{pfx}_f0 = uitofp i64 %{pfx}_m to {lty}")
            lines.append(f"  %{pfx}_v = fadd {lty} %{pfx}_f0, 0x3FD0000000000000")  # +0.25
            return lines, f"%{pfx}_v"
        if bits == 1:
            # Signed i1 range is [-1, 0]. Produce -1.25 (trunc -> -1) or 0.25 (trunc -> 0).
            lines.append(f"  %{pfx}_c = trunc i64 {src64} to i1")
            lines.append(f"  %{pfx}_v = select i1 %{pfx}_c, {lty} -1.25, {lty} 0.25")
            return lines, f"%{pfx}_v"
        # Signed range [-2^(bits-1), 2^(bits-1)-1]. Map masked u in [0, 2^cap-1] -> u - 2^(cap-1),
        # which lies in [-2^(cap-1), 2^(cap-1)-1], then add +0.25 (if < max, or -0.25 for negative).
        cap_bits = min(bits, 14)
        mask = (1 << cap_bits) - 1
        bias = 1 << (cap_bits - 1)
        lines.append(f"  %{pfx}_m = and i64 {src64}, {mask}")
        lines.append(f"  %{pfx}_s = sub i64 %{pfx}_m, {bias}")
        lines.append(f"  %{pfx}_f0 = sitofp i64 %{pfx}_s to {lty}")
        lines.append(f"  %{pfx}_v = fadd {lty} %{pfx}_f0, 0x3FD0000000000000")  # +0.25 keeps within [-bias+0.25, bias-0.75]
        return lines, f"%{pfx}_v"

    def emit_make_bounded_vec_float_for_fptoi(
        src_vty: str, lanes: int, src_ety: str, dst_ety: str, signed: bool, src_a: str, src_b: str, pfx: str
    ) -> Tuple[List[str], str]:
        ft_key = "f32" if src_ety == "float" else "f64"
        lines: List[str] = []
        cur = "zeroinitializer"
        for i in range(lanes):
            mix_k = (i * 0x9E3779B97F4A7C15 + 0x517CC1B7) & 0xFFFFFFFFFFFFFFFF
            if mix_k >= (1 << 63):
                mix_k -= 1 << 64
            lines.append(f"  %{pfx}_k{i} = xor i64 {src_a}, {mix_k}")
            lines.append(f"  %{pfx}_m{i} = add i64 %{pfx}_k{i}, {src_b}")
            lines.append(f"  %{pfx}_s{i} = lshr i64 %{pfx}_m{i}, {i % 32}")
            el_l, ev = emit_make_bounded_float_for_fptoi(ft_key, dst_ety, signed, f"%{pfx}_s{i}", f"{pfx}_e{i}")
            lines.extend(el_l)
            nxt = f"%{pfx}_vec{i}"
            lines.append(f"  {nxt} = insertelement {src_vty} {cur}, {src_ety} {ev}, i32 {i}")
            cur = nxt
        return lines, cur

    # 5a. Scalar zext / sext / trunc (full native Cartesian product + odd-width pairs)
    scalar_int_cast_pairs: List[Tuple[str, str, bool]] = []
    for s in NATIVE_INT_TYPES:
        for d in NATIVE_INT_TYPES:
            if int_bits(s) < int_bits(d):
                scalar_int_cast_pairs.append((s, d, False))
    odd_int_ext_pairs: List[Tuple[str, str]] = [
        ("i3", "i8"), ("i3", "i64"), ("i4", "i8"), ("i4", "i16"), ("i4", "i32"), ("i4", "i64"),
        ("i7", "i16"), ("i7", "i64"), ("i24", "i32"), ("i24", "i64"), ("i24", "i128"),
        ("i48", "i64"), ("i56", "i64"), ("i8", "i24"), ("i16", "i24"), ("i32", "i48"),
    ]
    for s, d in odd_int_ext_pairs:
        scalar_int_cast_pairs.append((s, d, True))

    for src, dst, is_odd in scalar_int_cast_pairs:
        for cast_op in ("zext", "sext"):
            mk_a, va = emit_make_scalar(src, "%a", "%b", "in")
            hs_l, hv = emit_hash_scalar(dst, "%res", "out")
            ir = make_main_driver(
                "",
                f"""define internal i64 @target_cast(i64 %a, i64 %b) noinline {{
entry:
{chr(10).join(mk_a)}
  %res = {cast_op} {src} {va} to {dst}
{chr(10).join(hs_l)}
  ret i64 {hv}
}}""",
                """define internal i64 @run_once(i64 %a, i64 %b, i8 %pat) noinline {
entry:
  %r = call i64 @target_cast(i64 %a, i64 %b)
  ret i64 %r
}""",
            )
            cases.append(MatrixCase(f"{cast_op}:{src}_to_{dst}", "cast", f"{src}->{dst}", is_odd, ir))

        # Reverse trunc: dst -> src
        mk_d, vd = emit_make_scalar(dst, "%a", "%b", "in")
        hs_s, hs = emit_hash_scalar(src, "%res", "out")
        ir_t = make_main_driver(
            "",
            f"""define internal i64 @target_trunc(i64 %a, i64 %b) noinline {{
entry:
{chr(10).join(mk_d)}
  %res = trunc {dst} {vd} to {src}
{chr(10).join(hs_s)}
  ret i64 {hs}
}}""",
            """define internal i64 @run_once(i64 %a, i64 %b, i8 %pat) noinline {
entry:
  %r = call i64 @target_trunc(i64 %a, i64 %b)
  ret i64 %r
}""",
        )
        cases.append(MatrixCase(f"trunc:{dst}_to_{src}", "cast", f"{dst}->{src}", is_odd, ir_t))

    # 5b. Scalar sitofp / uitofp / fptosi / fptoui / fpext / fptrunc
    scalar_fp_int_types = NATIVE_INT_TYPES + ["i4", "i24", "i48"]
    for it in scalar_fp_int_types:
        is_odd = is_odd_scalar(it) or (it == "i128")
        for ft in FLOAT_TYPES:
            flty = llvm_scalar_ty(ft)
            for cast_op in ("sitofp", "uitofp"):
                mk_a, va = emit_make_scalar(it, "%a", "%b", "in")
                hs_l, hv = emit_hash_scalar(ft, "%res", "out")
                ir = make_main_driver(
                    "",
                    f"""define internal i64 @target_itofp(i64 %a, i64 %b) noinline {{
entry:
{chr(10).join(mk_a)}
  %res = {cast_op} {it} {va} to {flty}
{chr(10).join(hs_l)}
  ret i64 {hv}
}}""",
                    """define internal i64 @run_once(i64 %a, i64 %b, i8 %pat) noinline {
entry:
  %r = call i64 @target_itofp(i64 %a, i64 %b)
  ret i64 %r
}""",
                )
                cases.append(MatrixCase(f"{cast_op}:{it}_to_{ft}", "cast", f"{it}->{ft}", is_odd, ir))

            for cast_op, signed in (("fptosi", True), ("fptoui", False)):
                mk_f, vf = emit_make_bounded_float_for_fptoi(ft, it, signed, "%a", "in")
                hs_l, hv = emit_hash_scalar(it, "%res", "out")
                ir = make_main_driver(
                    "",
                    f"""define internal i64 @target_fptoi(i64 %a, i64 %b) noinline {{
entry:
{chr(10).join(mk_f)}
  %res = {cast_op} {flty} {vf} to {it}
{chr(10).join(hs_l)}
  ret i64 {hv}
}}""",
                    """define internal i64 @run_once(i64 %a, i64 %b, i8 %pat) noinline {
entry:
  %r = call i64 @target_fptoi(i64 %a, i64 %b)
  ret i64 %r
}""",
                )
                cases.append(MatrixCase(f"{cast_op}:{ft}_to_{it}", "cast", f"{ft}->{it}", is_odd, ir))

    for cast_op, sft, dft in (("fpext", "f32", "f64"), ("fptrunc", "f64", "f32")):
        slty = llvm_scalar_ty(sft)
        dlty = llvm_scalar_ty(dft)
        mk_f, vf = emit_make_scalar(sft, "%a", "%b", "in")
        hs_l, hv = emit_hash_scalar(dft, "%res", "out")
        ir = make_main_driver(
            "",
            f"""define internal i64 @target_fpcast(i64 %a, i64 %b) noinline {{
entry:
{chr(10).join(mk_f)}
  %res = {cast_op} {slty} {vf} to {dlty}
{chr(10).join(hs_l)}
  ret i64 {hv}
}}""",
            """define internal i64 @run_once(i64 %a, i64 %b, i8 %pat) noinline {
entry:
  %r = call i64 @target_fpcast(i64 %a, i64 %b)
  ret i64 %r
}""",
        )
        cases.append(MatrixCase(f"{cast_op}:{sft}_to_{dft}", "cast", f"{sft}->{dft}", False, ir))

    # 5c. Scalar ptrtoint / inttoptr (ASLR-free via opaque noinline ptr barrier)
    for it in NATIVE_INT_TYPES + ["i24", "i48"]:
        is_odd = is_odd_scalar(it)
        mk_a, va = emit_make_scalar(it, "%a", "%b", "in")
        hs_l, hv = emit_hash_scalar(it, "%res", "out")
        ir_p2i = make_main_driver(
            """define internal ptr @hide_ptr(ptr %p) noinline {
entry:
  ret ptr %p
}""",
            f"""define internal i64 @target_ptrtoint(i64 %a, i64 %b) noinline {{
entry:
  %p0 = inttoptr i64 %a to ptr
  %p1 = call ptr @hide_ptr(ptr %p0)
  %res = ptrtoint ptr %p1 to {it}
{chr(10).join(hs_l)}
  ret i64 {hv}
}}""",
            """define internal i64 @run_once(i64 %a, i64 %b, i8 %pat) noinline {
entry:
  %r = call i64 @target_ptrtoint(i64 %a, i64 %b)
  ret i64 %r
}""",
        )
        cases.append(MatrixCase(f"ptrtoint:ptr_to_{it}", "cast", f"ptr->{it}", is_odd, ir_p2i))

        ir_i2p = make_main_driver(
            """define internal ptr @hide_ptr(ptr %p) noinline {
entry:
  ret ptr %p
}""",
            f"""define internal i64 @target_inttoptr(i64 %a, i64 %b) noinline {{
entry:
{chr(10).join(mk_a)}
  %p0 = inttoptr {it} {va} to ptr
  %p1 = call ptr @hide_ptr(ptr %p0)
  %r = ptrtoint ptr %p1 to i64
  ret i64 %r
}}""",
            """define internal i64 @run_once(i64 %a, i64 %b, i8 %pat) noinline {
entry:
  %r = call i64 @target_inttoptr(i64 %a, i64 %b)
  ret i64 %r
}""",
        )
        cases.append(MatrixCase(f"inttoptr:{it}_to_ptr", "cast", f"{it}->ptr", is_odd, ir_i2p))

    # 5d. Vector zext / sext / trunc pairs (2x, non-2x multi-step, masks, 64/128/256-bit, odd)
    vec_ext_pairs: List[Tuple[str, str, int, str, str, int, str, bool]] = [
        ("v4i1", "<4 x i1>", 4, "i1", "<4 x i32>", 4, "i32", False),
        ("v8i1", "<8 x i1>", 8, "i1", "<8 x i16>", 8, "i16", False),
        ("v16i1", "<16 x i1>", 16, "i1", "<16 x i8>", 16, "i8", False),
        ("v2i1", "<2 x i1>", 2, "i1", "<2 x i64>", 2, "i64", False),
        ("v8i8", "<8 x i8>", 8, "i8", "<8 x i16>", 8, "i16", False),
        ("v16i8", "<16 x i8>", 16, "i8", "<16 x i16>", 16, "i16", False),
        ("v4i16", "<4 x i16>", 4, "i16", "<4 x i32>", 4, "i32", False),
        ("v8i16", "<8 x i16>", 8, "i16", "<8 x i32>", 8, "i32", False),
        ("v2i32", "<2 x i32>", 2, "i32", "<2 x i64>", 2, "i64", False),
        ("v4i32", "<4 x i32>", 4, "i32", "<4 x i64>", 4, "i64", False),
        # Multi-step widening/narrowing (must fail closed cleanly if unsupported!)
        ("v4i8_to_i32", "<4 x i8>", 4, "i8", "<4 x i32>", 4, "i32", True),
        ("v2i8_to_i64", "<2 x i8>", 2, "i8", "<2 x i64>", 2, "i64", True),
        ("v4i16_to_i64", "<4 x i16>", 4, "i16", "<4 x i64>", 4, "i64", True),
        ("v4i4", "<4 x i4>", 4, "i4", "<4 x i32>", 4, "i32", True),
        ("v4i24", "<4 x i24>", 4, "i24", "<4 x i32>", 4, "i32", True),
    ]
    for vname, sty, sl, sety, dty, dl, dety, is_odd in vec_ext_pairs:
        for cast_op in ("zext", "sext"):
            mk_a, va = emit_make_vector(sty, sl, sety, "%a", "%b", "in")
            hs_l, hv = emit_hash_vector(dty, dl, dety, "%res", "out")
            ir = make_main_driver(
                "",
                f"""define internal i64 @target_vcast(i64 %a, i64 %b) noinline {{
entry:
{chr(10).join(mk_a)}
  %res = {cast_op} {sty} {va} to {dty}
{chr(10).join(hs_l)}
  ret i64 {hv}
}}""",
                """define internal i64 @run_once(i64 %a, i64 %b, i8 %pat) noinline {
entry:
  %r = call i64 @target_vcast(i64 %a, i64 %b)
  ret i64 %r
}""",
            )
            cases.append(MatrixCase(f"{cast_op}:{vname}_to_{dty.replace(' ', '')}", "cast", vname, is_odd, ir))

        # Reverse trunc: dty -> sty
        mk_d, vd = emit_make_vector(dty, dl, dety, "%a", "%b", "in")
        hs_s, hs = emit_hash_vector(sty, sl, sety, "%res", "out")
        ir_t = make_main_driver(
            "",
            f"""define internal i64 @target_vtrunc(i64 %a, i64 %b) noinline {{
entry:
{chr(10).join(mk_d)}
  %res = trunc {dty} {vd} to {sty}
{chr(10).join(hs_s)}
  ret i64 {hs}
}}""",
            """define internal i64 @run_once(i64 %a, i64 %b, i8 %pat) noinline {
entry:
  %r = call i64 @target_vtrunc(i64 %a, i64 %b)
  ret i64 %r
}""",
        )
        cases.append(MatrixCase(f"trunc:{dty.replace(' ', '')}_to_{vname}", "cast", vname, is_odd, ir_t))

    # 5e. Vector sitofp / uitofp / fptosi / fptoui / fpext / fptrunc / ptrtoint / inttoptr (AUD-037!)
    vec_itofp_pairs: List[Tuple[str, str, int, str, str, str]] = [
        ("v4i32_v4f32", "<4 x i32>", 4, "i32", "<4 x float>", "float"),
        ("v2i64_v2f64", "<2 x i64>", 2, "i64", "<2 x double>", "double"),
        ("v2i32_v2f32", "<2 x i32>", 2, "i32", "<2 x float>", "float"),
        ("v2i32_v2f64", "<2 x i32>", 2, "i32", "<2 x double>", "double"),
        ("v4i16_v4f32", "<4 x i16>", 4, "i16", "<4 x float>", "float"),
        ("v4i8_v4f32", "<4 x i8>", 4, "i8", "<4 x float>", "float"),
        ("v4i1_v4f32", "<4 x i1>", 4, "i1", "<4 x float>", "float"),
        ("v4i64_v4f64", "<4 x i64>", 4, "i64", "<4 x double>", "double"),
        ("v8i32_v8f32", "<8 x i32>", 8, "i32", "<8 x float>", "float"),
        ("v4i24_v4f32", "<4 x i24>", 4, "i24", "<4 x float>", "float"),
    ]
    for pname, ivty, lanes, iety, fvty, fety in vec_itofp_pairs:
        for cast_op in ("sitofp", "uitofp"):
            mk_a, va = emit_make_vector(ivty, lanes, iety, "%a", "%b", "in")
            hs_l, hv = emit_hash_vector(fvty, lanes, fety, "%res", "out")
            ir = make_main_driver(
                "",
                f"""define internal i64 @target_vitofp(i64 %a, i64 %b) noinline {{
entry:
{chr(10).join(mk_a)}
  %res = {cast_op} {ivty} {va} to {fvty}
{chr(10).join(hs_l)}
  ret i64 {hv}
}}""",
                """define internal i64 @run_once(i64 %a, i64 %b, i8 %pat) noinline {
entry:
  %r = call i64 @target_vitofp(i64 %a, i64 %b)
  ret i64 %r
}""",
            )
            cases.append(MatrixCase(f"{cast_op}:{pname}", "cast", pname, True, ir))

        for cast_op, signed in (("fptosi", True), ("fptoui", False)):
            mk_f, vf = emit_make_bounded_vec_float_for_fptoi(fvty, lanes, fety, iety, signed, "%a", "%b", "in")
            hs_l, hv = emit_hash_vector(ivty, lanes, iety, "%res", "out")
            ir = make_main_driver(
                "",
                f"""define internal i64 @target_vfptoi(i64 %a, i64 %b) noinline {{
entry:
{chr(10).join(mk_f)}
  %res = {cast_op} {fvty} {vf} to {ivty}
{chr(10).join(hs_l)}
  ret i64 {hv}
}}""",
                """define internal i64 @run_once(i64 %a, i64 %b, i8 %pat) noinline {
entry:
  %r = call i64 @target_vfptoi(i64 %a, i64 %b)
  ret i64 %r
}""",
            )
            cases.append(MatrixCase(f"{cast_op}:{pname}", "cast", pname, True, ir))

    vec_fp_pairs: List[Tuple[str, str, str, int, str, str, str]] = [
        ("fpext", "v2f32_to_v2f64", "<2 x float>", 2, "float", "<2 x double>", "double"),
        ("fpext", "v4f32_to_v4f64", "<4 x float>", 4, "float", "<4 x double>", "double"),
        ("fptrunc", "v2f64_to_v2f32", "<2 x double>", 2, "double", "<2 x float>", "float"),
        ("fptrunc", "v4f64_to_v4f32", "<4 x double>", 4, "double", "<4 x float>", "float"),
    ]
    for cast_op, pname, sty, lanes, sety, dty, dety in vec_fp_pairs:
        mk_f, vf = emit_make_vector(sty, lanes, sety, "%a", "%b", "in")
        hs_l, hv = emit_hash_vector(dty, lanes, dety, "%res", "out")
        ir = make_main_driver(
            "",
            f"""define internal i64 @target_vfpcast(i64 %a, i64 %b) noinline {{
entry:
{chr(10).join(mk_f)}
  %res = {cast_op} {sty} {vf} to {dty}
{chr(10).join(hs_l)}
  ret i64 {hv}
}}""",
            """define internal i64 @run_once(i64 %a, i64 %b, i8 %pat) noinline {
entry:
  %r = call i64 @target_vfpcast(i64 %a, i64 %b)
  ret i64 %r
}""",
        )
        cases.append(MatrixCase(f"{cast_op}:{pname}", "cast", pname, True, ir))

    for iety in ("i64", "i32"):
        mk_v, vv = emit_make_vector(f"<2 x {iety}>", 2, iety, "%a", "%b", "in")
        hs_v, hv = emit_hash_vector(f"<2 x {iety}>", 2, iety, "%res", "out")
        ir_vi2p = make_main_driver(
            "",
            f"""define internal i64 @target_vinttoptr(i64 %a, i64 %b) noinline {{
entry:
{chr(10).join(mk_v)}
  %vp = inttoptr <2 x {iety}> {vv} to <2 x ptr>
  %p0 = extractelement <2 x ptr> %vp, i32 0
  %p1 = extractelement <2 x ptr> %vp, i32 1
  %i0 = ptrtoint ptr %p0 to i64
  %i1 = ptrtoint ptr %p1 to i64
  %m = mul i64 %i0, 1099511628211
  %r = xor i64 %m, %i1
  ret i64 %r
}}""",
            """define internal i64 @run_once(i64 %a, i64 %b, i8 %pat) noinline {
entry:
  %r = call i64 @target_vinttoptr(i64 %a, i64 %b)
  ret i64 %r
}""",
        )
        cases.append(MatrixCase(f"inttoptr:v2{iety}_to_v2ptr", "cast", f"v2{iety}->v2ptr", True, ir_vi2p))

        ir_vp2i = make_main_driver(
            "",
            f"""define internal i64 @target_vptrtoint(i64 %a, i64 %b) noinline {{
entry:
  %p0 = inttoptr i64 %a to ptr
  %p1 = inttoptr i64 %b to ptr
  %vp0 = insertelement <2 x ptr> poison, ptr %p0, i32 0
  %vp1 = insertelement <2 x ptr> %vp0, ptr %p1, i32 1
  %res = ptrtoint <2 x ptr> %vp1 to <2 x {iety}>
{chr(10).join(hs_v)}
  ret i64 {hv}
}}""",
            """define internal i64 @run_once(i64 %a, i64 %b, i8 %pat) noinline {
entry:
  %r = call i64 @target_vptrtoint(i64 %a, i64 %b)
  ret i64 %r
}""",
        )
        cases.append(MatrixCase(f"ptrtoint:v2ptr_to_v2{iety}", "cast", f"v2ptr->v2{iety}", True, ir_vp2i))

    # 5f. Bitcast matrix (scalar<->scalar, vec<->vec, vec<->scalar, mask<->int, reverse mask, odd vec)
    bitcast_pairs: List[Tuple[str, str, Optional[Tuple[int, str]], str, Optional[Tuple[int, str]], bool]] = [
        ("f32_to_i32", "float", None, "i32", None, False),
        ("i32_to_f32", "i32", None, "float", None, False),
        ("f64_to_i64", "double", None, "i64", None, False),
        ("i64_to_f64", "i64", None, "double", None, False),
        ("v16i8_to_v4i32", "<16 x i8>", (16, "i8"), "<4 x i32>", (4, "i32"), False),
        ("v8i16_to_v2i64", "<8 x i16>", (8, "i16"), "<2 x i64>", (2, "i64"), False),
        ("v4f32_to_v4i32", "<4 x float>", (4, "float"), "<4 x i32>", (4, "i32"), False),
        ("v4i32_to_v4f32", "<4 x i32>", (4, "i32"), "<4 x float>", (4, "float"), False),
        ("v2f64_to_v2i64", "<2 x double>", (2, "double"), "<2 x i64>", (2, "i64"), False),
        ("v2i64_to_v2f64", "<2 x i64>", (2, "i64"), "<2 x double>", (2, "double"), False),
        ("v4i32_to_v2f64", "<4 x i32>", (4, "i32"), "<2 x double>", (2, "double"), False),
        ("v4f32_to_v16i8", "<4 x float>", (4, "float"), "<16 x i8>", (16, "i8"), False),
        ("v32i8_to_v8i32", "<32 x i8>", (32, "i8"), "<8 x i32>", (8, "i32"), False),
        # 64-bit / 32-bit / 16-bit vector <-> scalar bitcasts
        ("v2i32_to_i64", "<2 x i32>", (2, "i32"), "i64", None, False),
        ("i64_to_v2i32", "i64", None, "<2 x i32>", (2, "i32"), False),
        ("v2f32_to_i64", "<2 x float>", (2, "float"), "i64", None, False),
        ("i64_to_v2f32", "i64", None, "<2 x float>", (2, "float"), False),
        ("v8i8_to_i64", "<8 x i8>", (8, "i8"), "i64", None, False),
        ("i64_to_v8i8", "i64", None, "<8 x i8>", (8, "i8"), False),
        ("v4i16_to_i64", "<4 x i16>", (4, "i16"), "i64", None, False),
        ("v2i32_to_f64", "<2 x i32>", (2, "i32"), "double", None, False),
        ("f64_to_v2i32", "double", None, "<2 x i32>", (2, "i32"), False),
        ("v4i8_to_i32", "<4 x i8>", (4, "i8"), "i32", None, False),
        ("i32_to_v4i8", "i32", None, "<4 x i8>", (4, "i8"), False),
        ("v2i16_to_i32", "<2 x i16>", (2, "i16"), "i32", None, False),
        ("i32_to_v2i16", "i32", None, "<2 x i16>", (2, "i16"), False),
        ("v4i8_to_f32", "<4 x i8>", (4, "i8"), "float", None, False),
        ("v2i8_to_i16", "<2 x i8>", (2, "i8"), "i16", None, True),
        ("i16_to_v2i8", "i16", None, "<2 x i8>", (2, "i8"), True),
        # i128 <-> 128-bit vector bitcasts
        ("i128_to_v2i64", "i128", None, "<2 x i64>", (2, "i64"), True),
        ("v2i64_to_i128", "<2 x i64>", (2, "i64"), "i128", None, True),
        ("i128_to_v4f32", "i128", None, "<4 x float>", (4, "float"), True),
        ("v4f32_to_i128", "<4 x float>", (4, "float"), "i128", None, True),
        # Mask bitcasts
        ("v4i1_to_i4_zext", "<4 x i1>", (4, "i1"), "i4", None, False),
        ("v8i1_to_i8", "<8 x i1>", (8, "i1"), "i8", None, False),
        ("v16i1_to_i16", "<16 x i1>", (16, "i1"), "i16", None, False),
        ("v32i1_to_i32", "<32 x i1>", (32, "i1"), "i32", None, False),
        ("i8_to_v8i1_rev", "i8", None, "<8 x i1>", (8, "i1"), True),
        ("i16_to_v16i1_rev", "i16", None, "<16 x i1>", (16, "i1"), True),
        ("i32_to_v32i1_rev", "i32", None, "<32 x i1>", (32, "i1"), True),
        ("v4i4_to_i16", "<4 x i4>", (4, "i4"), "i16", None, True),
    ]
    for cname, sty, svspec, dty, dvspec, is_odd in bitcast_pairs:
        if svspec is not None:
            mk_l, va = emit_make_vector(sty, svspec[0], svspec[1], "%a", "%b", "in")
        else:
            st_key = "f32" if sty == "float" else ("f64" if sty == "double" else sty)
            mk_l, va = emit_make_scalar(st_key, "%a", "%b", "in")
        if dvspec is not None:
            hs_l, hv = emit_hash_vector(dty, dvspec[0], dvspec[1], "%res", "out")
        else:
            dt_key = "f32" if dty == "float" else ("f64" if dty == "double" else dty)
            hs_l, hv = emit_hash_scalar(dt_key, "%res", "out")
        ir = make_main_driver(
            "",
            f"""define internal i64 @target_bc(i64 %a, i64 %b) noinline {{
entry:
{chr(10).join(mk_l)}
  %res = bitcast {sty} {va} to {dty}
{chr(10).join(hs_l)}
  ret i64 {hv}
}}""",
            """define internal i64 @run_once(i64 %a, i64 %b, i8 %pat) noinline {
entry:
  %r = call i64 @target_bc(i64 %a, i64 %b)
  ret i64 %r
}""",
        )
        cases.append(MatrixCase(f"bitcast:{cname}", "cast", cname, is_odd, ir))

    # 5g. Composed Cast Chains (AUD-040 regression class: direct cast-of-cast with NO barrier
    #     so mid-end peephole/GVN sees the composed pair directly!)
    # 5g-1. ptrtoint -> inttoptr (for i1, i8, i16, i32, i64, i128 + odd i24, i48)
    for it in NATIVE_INT_TYPES + ["i24", "i48"]:
        is_odd = is_odd_scalar(it)
        ir_p2i_i2p = make_main_driver(
            "",
            f"""define internal i64 @target_p2i_i2p(ptr %p) noinline {{
entry:
  %iv = ptrtoint ptr %p to {it}
  %q = inttoptr {it} %iv to ptr
  %r = ptrtoint ptr %q to i64
  ret i64 %r
}}""",
            """define internal i64 @run_once(i64 %a, i64 %b, i8 %pat) noinline {
entry:
  %p = inttoptr i64 %a to ptr
  %r = call i64 @target_p2i_i2p(ptr %p)
  ret i64 %r
}""",
        )
        cases.append(MatrixCase(f"comp_p2i_i2p:ptr_{it}_ptr", "comp_cast", f"ptr->{it}->ptr", is_odd, ir_p2i_i2p))

    # 5g-2. inttoptr -> ptrtoint (same-width + cross-width across i1, i8, i16, i32, i64, i128)
    i2p_p2i_pairs: List[Tuple[str, str]] = [
        ("i1", "i1"), ("i8", "i8"), ("i16", "i16"), ("i32", "i32"), ("i64", "i64"), ("i128", "i128"),
        ("i1", "i64"), ("i8", "i64"), ("i16", "i64"), ("i32", "i64"),
        ("i64", "i1"), ("i64", "i8"), ("i64", "i16"), ("i64", "i32"),
        ("i8", "i32"), ("i32", "i8"), ("i16", "i32"), ("i32", "i16"),
        ("i128", "i32"), ("i32", "i128"),
    ]
    for src_it, dst_it in i2p_p2i_pairs:
        mk_a, va = emit_make_scalar(src_it, "%a", "%b", "in")
        hs_l, hv = emit_hash_scalar(dst_it, "%res", "out")
        ir_i2p_p2i = make_main_driver(
            "",
            f"""define internal {dst_it} @target_i2p_p2i({src_it} %x) noinline {{
entry:
  %p = inttoptr {src_it} %x to ptr
  %r = ptrtoint ptr %p to {dst_it}
  ret {dst_it} %r
}}""",
            f"""define internal i64 @run_once(i64 %a, i64 %b, i8 %pat) noinline {{
entry:
{chr(10).join(mk_a)}
  %res = call {dst_it} @target_i2p_p2i({src_it} {va})
{chr(10).join(hs_l)}
  ret i64 {hv}
}}""",
        )
        cases.append(
            MatrixCase(f"comp_i2p_p2i:{src_it}_ptr_{dst_it}", "comp_cast", f"{src_it}->ptr->{dst_it}", False, ir_i2p_p2i)
        )

    # 5g-3. Bitcast round-trips (scalar & vector)
    bc_roundtrips: List[Tuple[str, str, Optional[Tuple[int, str]], str, Optional[Tuple[int, str]]]] = [
        ("f32_i32_f32", "float", None, "i32", None),
        ("i32_f32_i32", "i32", None, "float", None),
        ("f64_i64_f64", "double", None, "i64", None),
        ("i64_f64_i64", "i64", None, "double", None),
        ("v4f32_v4i32_v4f32", "<4 x float>", (4, "float"), "<4 x i32>", (4, "i32")),
        ("v2f64_v2i64_v2f64", "<2 x double>", (2, "double"), "<2 x i64>", (2, "i64")),
        ("v16i8_v4i32_v16i8", "<16 x i8>", (16, "i8"), "<4 x i32>", (4, "i32")),
        ("v2i32_i64_v2i32", "<2 x i32>", (2, "i32"), "i64", None),
        ("v4i8_i32_v4i8", "<4 x i8>", (4, "i8"), "i32", None),
    ]
    for rname, sty, svspec, mty, _mvspec in bc_roundtrips:
        if svspec is not None:
            mk_l, va = emit_make_vector(sty, svspec[0], svspec[1], "%a", "%b", "in")
            hs_l, hv = emit_hash_vector(sty, svspec[0], svspec[1], "%res", "out")
        else:
            st_key = "f32" if sty == "float" else ("f64" if sty == "double" else sty)
            mk_l, va = emit_make_scalar(st_key, "%a", "%b", "in")
            hs_l, hv = emit_hash_scalar(st_key, "%res", "out")
        ir_bcr = make_main_driver(
            "",
            f"""define internal {sty} @target_bc_rt({sty} %x) noinline {{
entry:
  %mid = bitcast {sty} %x to {mty}
  %out = bitcast {mty} %mid to {sty}
  ret {sty} %out
}}""",
            f"""define internal i64 @run_once(i64 %a, i64 %b, i8 %pat) noinline {{
entry:
{chr(10).join(mk_l)}
  %res = call {sty} @target_bc_rt({sty} {va})
{chr(10).join(hs_l)}
  ret i64 {hv}
}}""",
        )
        cases.append(MatrixCase(f"comp_bitcast_rt:{rname}", "comp_cast", rname, False, ir_bcr))

    # 5g-4. Trunc/Ext composed integer round-trips (trunc->zext, trunc->sext, zext->trunc, sext->trunc)
    int_rt_pairs: List[Tuple[str, str]] = [
        ("i64", "i1"), ("i64", "i8"), ("i64", "i16"), ("i64", "i32"),
        ("i32", "i1"), ("i32", "i8"), ("i32", "i16"), ("i16", "i8"),
    ]
    for wide_t, narrow_t in int_rt_pairs:
        for ext_op in ("zext", "sext"):
            mk_w, vw = emit_make_scalar(wide_t, "%a", "%b", "in")
            hs_w, hw = emit_hash_scalar(wide_t, "%res", "out")
            ir_te = make_main_driver(
                "",
                f"""define internal {wide_t} @target_trunc_{ext_op}({wide_t} %x) noinline {{
entry:
  %t = trunc {wide_t} %x to {narrow_t}
  %e = {ext_op} {narrow_t} %t to {wide_t}
  ret {wide_t} %e
}}""",
                f"""define internal i64 @run_once(i64 %a, i64 %b, i8 %pat) noinline {{
entry:
{chr(10).join(mk_w)}
  %res = call {wide_t} @target_trunc_{ext_op}({wide_t} {vw})
{chr(10).join(hs_w)}
  ret i64 {hw}
}}""",
            )
            cases.append(
                MatrixCase(f"comp_trunc_{ext_op}:{wide_t}_{narrow_t}_{wide_t}", "comp_cast", f"{wide_t}->{narrow_t}->{wide_t}", False, ir_te)
            )

            mk_n, vn = emit_make_scalar(narrow_t, "%a", "%b", "in")
            hs_n, hn = emit_hash_scalar(narrow_t, "%res", "out")
            ir_et = make_main_driver(
                "",
                f"""define internal {narrow_t} @target_{ext_op}_trunc({narrow_t} %x) noinline {{
entry:
  %e = {ext_op} {narrow_t} %x to {wide_t}
  %t = trunc {wide_t} %e to {narrow_t}
  ret {narrow_t} %t
}}""",
                f"""define internal i64 @run_once(i64 %a, i64 %b, i8 %pat) noinline {{
entry:
{chr(10).join(mk_n)}
  %res = call {narrow_t} @target_{ext_op}_trunc({narrow_t} {vn})
{chr(10).join(hs_n)}
  ret i64 {hn}
}}""",
            )
            cases.append(
                MatrixCase(f"comp_{ext_op}_trunc:{narrow_t}_{wide_t}_{narrow_t}", "comp_cast", f"{narrow_t}->{wide_t}->{narrow_t}", False, ir_et)
            )

    # ------------------------------------------------------------------------
    # 6. GEP (base type sweep + dynamic index type sweep)
    # ------------------------------------------------------------------------
    for name, lty, is_odd in all_scalars:
        ir = make_main_driver(
            "",
            f"""define internal i64 @target_gep_base(i64 %a, i64 %b) noinline {{
entry:
  %buf = alloca [256 x i8], align 16
  %idx = and i64 %a, 7
  %p1 = getelementptr {lty}, ptr %buf, i64 %idx
  %p2 = getelementptr {{ i8, {lty} }}, ptr %buf, i64 0, i32 1
  %i0 = ptrtoint ptr %buf to i64
  %i1 = ptrtoint ptr %p1 to i64
  %i2 = ptrtoint ptr %p2 to i64
  %d1 = sub i64 %i1, %i0
  %d2 = sub i64 %i2, %i0
  %s2 = shl i64 %d2, 16
  %r = xor i64 %d1, %s2
  ret i64 %r
}}""",
            """define internal i64 @run_once(i64 %a, i64 %b, i8 %pat) noinline {
entry:
  %r = call i64 @target_gep_base(i64 %a, i64 %b)
  ret i64 %r
}""",
        )
        cases.append(MatrixCase(f"gep_base:{name}", "gep", name, is_odd, ir))

    for vname, lty, lanes, ety, is_odd in VECTOR_SPECS:
        ir = make_main_driver(
            "",
            f"""define internal i64 @target_gep_vbase(i64 %a, i64 %b) noinline {{
entry:
  %buf = alloca [512 x i8], align 32
  %idx = and i64 %a, 3
  %p1 = getelementptr {lty}, ptr %buf, i64 %idx
  %i0 = ptrtoint ptr %buf to i64
  %i1 = ptrtoint ptr %p1 to i64
  %d1 = sub i64 %i1, %i0
  ret i64 %d1
}}""",
            """define internal i64 @run_once(i64 %a, i64 %b, i8 %pat) noinline {
entry:
  %r = call i64 @target_gep_vbase(i64 %a, i64 %b)
  ret i64 %r
}""",
        )
        cases.append(MatrixCase(f"gep_base:{vname}", "gep", vname, is_odd, ir))

    for name in [t for t in NATIVE_INT_TYPES + ODD_INT_TYPES if t != "i128"]:
        is_odd = is_odd_scalar(name)
        bits = int_bits(name)
        # Keep index small so GEP stays inside [0..256) from mid=128
        # Note: LLVM sign-extends GEP indices! So i1 value 1 means -1!
        mk_l, vidx = emit_make_scalar(name, "%a", "%b", "idx")
        clamp_l = []
        idx_use = vidx
        if bits >= 6:
            # Mask to signed range [-16..15] via (v & 31) - 16 so both positive & negative indices tested!
            clamp_l = [
                f"  %idx_m = and {name} {vidx}, 31",
                f"  %idx_s = sub {name} %idx_m, 16",
            ]
            idx_use = "%idx_s"
        ir = make_main_driver(
            "",
            f"""define internal i64 @target_gep_idx(i64 %a, i64 %b) noinline {{
entry:
  %buf = alloca [256 x i8], align 16
  %mid = getelementptr inbounds i8, ptr %buf, i64 128
{chr(10).join(mk_l)}
{chr(10).join(clamp_l)}
  %p = getelementptr i8, ptr %mid, {name} {idx_use}
  %i0 = ptrtoint ptr %buf to i64
  %i1 = ptrtoint ptr %p to i64
  %d = sub i64 %i1, %i0
  ret i64 %d
}}""",
            """define internal i64 @run_once(i64 %a, i64 %b, i8 %pat) noinline {
entry:
  %r = call i64 @target_gep_idx(i64 %a, i64 %b)
  ret i64 %r
}""",
        )
        # Non-i32/i64 GEP indices (like i1/i8/i16) may also be interesting!
        cases.append(MatrixCase(f"gep_dyn_idx:{name}", "gep", name, is_odd, ir))

    # ------------------------------------------------------------------------
    # 7. Vector lane ops: extractelement, insertelement, shufflevector
    # ------------------------------------------------------------------------
    for vname, lty, lanes, ety, is_odd in VECTOR_SPECS:
        mk_a, va = emit_make_vector(lty, lanes, ety, "%a", "%b", "lhs")
        mk_b, vb = emit_make_vector(lty, lanes, ety, "%b", "%a", "rhs")
        sty_k = "f32" if ety == "float" else ("f64" if ety == "double" else ety)
        mk_e, ve = emit_make_scalar(sty_k, "%b", "%a", "el")

        # extractelement (const + dynamic)
        hs_ex0, h0 = emit_hash_scalar(sty_k, "%ex0", "h0")
        hs_ex1, h1 = emit_hash_scalar(sty_k, "%ex1", "h1")
        ir_ex = make_main_driver(
            "",
            f"""define internal i64 @target_vextract(i64 %a, i64 %b) noinline {{
entry:
{chr(10).join(mk_a)}
  %idx32 = trunc i64 %b to i32
  %dyn = urem i32 %idx32, {lanes}
  %ex0 = extractelement {lty} {va}, i32 {lanes - 1}
  %ex1 = extractelement {lty} {va}, i32 %dyn
{chr(10).join(hs_ex0)}
{chr(10).join(hs_ex1)}
  %m = mul i64 {h0}, 1099511628211
  %r = xor i64 %m, {h1}
  ret i64 %r
}}""",
            """define internal i64 @run_once(i64 %a, i64 %b, i8 %pat) noinline {
entry:
  %r = call i64 @target_vextract(i64 %a, i64 %b)
  ret i64 %r
}""",
        )
        cases.append(MatrixCase(f"extractelement:{vname}", "vec_lane", vname, is_odd, ir_ex))

        # insertelement (const + dynamic)
        hs_ins, hi = emit_hash_vector(lty, lanes, ety, "%ins1", "hi")
        ir_ins = make_main_driver(
            "",
            f"""define internal i64 @target_vinsert(i64 %a, i64 %b) noinline {{
entry:
{chr(10).join(mk_a)}
{chr(10).join(mk_e)}
  %idx32 = trunc i64 %a to i32
  %dyn = urem i32 %idx32, {lanes}
  %ins0 = insertelement {lty} {va}, {ety} {ve}, i32 {lanes // 2}
  %ins1 = insertelement {lty} %ins0, {ety} {ve}, i32 %dyn
{chr(10).join(hs_ins)}
  ret i64 {hi}
}}""",
            """define internal i64 @run_once(i64 %a, i64 %b, i8 %pat) noinline {
entry:
  %r = call i64 @target_vinsert(i64 %a, i64 %b)
  ret i64 %r
}""",
        )
        cases.append(MatrixCase(f"insertelement:{vname}", "vec_lane", vname, is_odd, ir_ins))

        # shufflevector (interleave + reverse across va, vb)
        mask_elems = [((lanes - 1 - i) if (i % 2 == 0) else (lanes + i)) for i in range(lanes)]
        mask_str = ", ".join(f"i32 {m}" for m in mask_elems)
        hs_sh, hsh = emit_hash_vector(lty, lanes, ety, "%sh", "hsh")
        ir_sh = make_main_driver(
            "",
            f"""define internal i64 @target_vshuf(i64 %a, i64 %b) noinline {{
entry:
{chr(10).join(mk_a)}
{chr(10).join(mk_b)}
  %sh = shufflevector {lty} {va}, {lty} {vb}, <{lanes} x i32> <{mask_str}>
{chr(10).join(hs_sh)}
  ret i64 {hsh}
}}""",
            """define internal i64 @run_once(i64 %a, i64 %b, i8 %pat) noinline {
entry:
  %r = call i64 @target_vshuf(i64 %a, i64 %b)
  ret i64 %r
}""",
        )
        cases.append(MatrixCase(f"shufflevector:{vname}", "vec_lane", vname, is_odd, ir_sh))

    # ------------------------------------------------------------------------
    # 8. extractvalue / insertvalue on { i64, <T> }
    # ------------------------------------------------------------------------
    for name, lty, is_odd in all_scalars:
        mk_a, va = emit_make_scalar(name, "%a", "%b", "in")
        hs_l, hv = emit_hash_scalar(name, "%f1", "out")
        ir = make_main_driver(
            "",
            f"""define internal i64 @target_agg(i64 %a, i64 %b) noinline {{
entry:
{chr(10).join(mk_a)}
  %s0 = insertvalue {{ i64, {lty} }} poison, i64 %b, 0
  %s1 = insertvalue {{ i64, {lty} }} %s0, {lty} {va}, 1
  %f0 = extractvalue {{ i64, {lty} }} %s1, 0
  %f1 = extractvalue {{ i64, {lty} }} %s1, 1
{chr(10).join(hs_l)}
  %r = xor i64 %f0, {hv}
  ret i64 %r
}}""",
            """define internal i64 @run_once(i64 %a, i64 %b, i8 %pat) noinline {
entry:
  %r = call i64 @target_agg(i64 %a, i64 %b)
  ret i64 %r
}""",
        )
        cases.append(MatrixCase(f"agg_val:{name}", "agg", name, is_odd, ir))

    for vname, lty, lanes, ety, is_odd in VECTOR_SPECS:
        mk_a, va = emit_make_vector(lty, lanes, ety, "%a", "%b", "in")
        hs_l, hv = emit_hash_vector(lty, lanes, ety, "%f1", "out")
        ir = make_main_driver(
            "",
            f"""define internal i64 @target_vagg(i64 %a, i64 %b) noinline {{
entry:
{chr(10).join(mk_a)}
  %s0 = insertvalue {{ i64, {lty} }} poison, i64 %b, 0
  %s1 = insertvalue {{ i64, {lty} }} %s0, {lty} {va}, 1
  %f0 = extractvalue {{ i64, {lty} }} %s1, 0
  %f1 = extractvalue {{ i64, {lty} }} %s1, 1
{chr(10).join(hs_l)}
  %r = xor i64 %f0, {hv}
  ret i64 %r
}}""",
            """define internal i64 @run_once(i64 %a, i64 %b, i8 %pat) noinline {
entry:
  %r = call i64 @target_vagg(i64 %a, i64 %b)
  ret i64 %r
}""",
        )
        cases.append(MatrixCase(f"agg_val:{vname}", "agg", vname, is_odd, ir))

    # ------------------------------------------------------------------------
    # 9. call / ret (ABI passing & returning <T>)
    # ------------------------------------------------------------------------
    for name, lty, is_odd in all_scalars:
        mk_a, va = emit_make_scalar(name, "%a", "%b", "lhs")
        mk_b, vb = emit_make_scalar(name, "%b", "%a", "rhs")
        hs_l, hv = emit_hash_scalar(name, "%retv", "out")
        ir = make_main_driver(
            "",
            f"""define internal {lty} @callee_abi({lty} %x, {lty} %y, i1 %c) noinline {{
entry:
  %r = select i1 %c, {lty} %x, {lty} %y
  ret {lty} %r
}}

define internal i64 @target_call_ret(i64 %a, i64 %b) noinline {{
entry:
{chr(10).join(mk_a)}
{chr(10).join(mk_b)}
  %c = trunc i64 %a to i1
  %retv = call {lty} @callee_abi({lty} {va}, {lty} {vb}, i1 %c)
{chr(10).join(hs_l)}
  ret i64 {hv}
}}""",
            """define internal i64 @run_once(i64 %a, i64 %b, i8 %pat) noinline {
entry:
  %r = call i64 @target_call_ret(i64 %a, i64 %b)
  ret i64 %r
}""",
        )
        cases.append(MatrixCase(f"call_ret:{name}", "call_ret", name, is_odd, ir))

    for vname, lty, lanes, ety, is_odd in VECTOR_SPECS:
        mk_a, va = emit_make_vector(lty, lanes, ety, "%a", "%b", "lhs")
        mk_b, vb = emit_make_vector(lty, lanes, ety, "%b", "%a", "rhs")
        hs_l, hv = emit_hash_vector(lty, lanes, ety, "%retv", "out")
        ir = make_main_driver(
            "",
            f"""define internal {lty} @callee_vabi({lty} %x, {lty} %y, i1 %c) noinline {{
entry:
  %r = select i1 %c, {lty} %x, {lty} %y
  ret {lty} %r
}}

define internal i64 @target_vcall_ret(i64 %a, i64 %b) noinline {{
entry:
{chr(10).join(mk_a)}
{chr(10).join(mk_b)}
  %c = trunc i64 %a to i1
  %retv = call {lty} @callee_vabi({lty} {va}, {lty} {vb}, i1 %c)
{chr(10).join(hs_l)}
  ret i64 {hv}
}}""",
            """define internal i64 @run_once(i64 %a, i64 %b, i8 %pat) noinline {
entry:
  %r = call i64 @target_vcall_ret(i64 %a, i64 %b)
  ret i64 %r
}""",
        )
        cases.append(MatrixCase(f"call_ret:{vname}", "call_ret", vname, is_odd, ir))

    # ------------------------------------------------------------------------
    # 10. Global initializers
    # ------------------------------------------------------------------------
    for name, lty, is_odd in all_scalars:
        if name == "f32":
            init_lit = "0x400A000000000000"  # 3.25
        elif name == "f64":
            init_lit = "0x400921FB54442D18"  # pi
        elif name == "i1":
            init_lit = "true"
        else:
            bits = int_bits(name)
            val = (0xA55A123456789ABCDE01 & ((1 << bits) - 1)) | 1
            init_lit = str(val)
        hs_l, hv = emit_hash_scalar(name, "%gv", "out")
        ir = make_main_driver(
            f"@g_val = internal global {lty} {init_lit}, align 16",
            f"""define internal i64 @target_global(i64 %a, i64 %b) noinline {{
entry:
  %gv = load {lty}, ptr @g_val, align 16
{chr(10).join(hs_l)}
  %r = xor i64 {hv}, %a
  ret i64 %r
}}""",
            """define internal i64 @run_once(i64 %a, i64 %b, i8 %pat) noinline {
entry:
  %r = call i64 @target_global(i64 %a, i64 %b)
  ret i64 %r
}""",
        )
        cases.append(MatrixCase(f"global_init:{name}", "global", name, is_odd, ir))

    for vname, lty, lanes, ety, is_odd in VECTOR_SPECS:
        elems = []
        for i in range(lanes):
            if ety == "float":
                elems.append(f"float {float(i + 1) * 0.5}")
            elif ety == "double":
                elems.append(f"double {float(i + 1) * 0.25}")
            elif ety == "i1":
                elems.append(f"i1 {'true' if (i % 2 == 0) else 'false'}")
            else:
                eb = int_bits(ety)
                v = ((i * 37 + 13) & ((1 << eb) - 1))
                elems.append(f"{ety} {v}")
        vinit = "<" + ", ".join(elems) + ">"
        hs_l, hv = emit_hash_vector(lty, lanes, ety, "%gv", "out")
        ir = make_main_driver(
            f"@g_vval = internal global {lty} {vinit}, align 32",
            f"""define internal i64 @target_vglobal(i64 %a, i64 %b) noinline {{
entry:
  %gv = load {lty}, ptr @g_vval, align 32
{chr(10).join(hs_l)}
  %r = xor i64 {hv}, %a
  ret i64 %r
}}""",
            """define internal i64 @run_once(i64 %a, i64 %b, i8 %pat) noinline {
entry:
  %r = call i64 @target_vglobal(i64 %a, i64 %b)
  ret i64 %r
}""",
        )
        cases.append(MatrixCase(f"global_init:{vname}", "global", vname, is_odd, ir))

    # ------------------------------------------------------------------------
    # 11. Key Intrinsics
    # ------------------------------------------------------------------------
    # 11a. umax / umin / smax / smin
    minmax_scalars = ["i8", "i16", "i32", "i64", "i128", "i4", "i24", "i48"]
    for intr in ("umax", "umin", "smax", "smin"):
        for name in minmax_scalars:
            is_odd = is_odd_scalar(name)
            mk_a, va = emit_make_scalar(name, "%a", "%b", "lhs")
            mk_b, vb = emit_make_scalar(name, "%b", "%a", "rhs")
            hs_l, hv = emit_hash_scalar(name, "%res", "out")
            decl = f"declare {name} @llvm.{intr}.{name}({name}, {name})"
            ir = make_main_driver(
                decl,
                f"""define internal i64 @target_intr(i64 %a, i64 %b) noinline {{
entry:
{chr(10).join(mk_a)}
{chr(10).join(mk_b)}
  %res = call {name} @llvm.{intr}.{name}({name} {va}, {name} {vb})
{chr(10).join(hs_l)}
  ret i64 {hv}
}}""",
                """define internal i64 @run_once(i64 %a, i64 %b, i8 %pat) noinline {
entry:
  %r = call i64 @target_intr(i64 %a, i64 %b)
  ret i64 %r
}""",
            )
            cases.append(MatrixCase(f"intr_{intr}:{name}", "intrinsic", name, is_odd, ir))

        for vname, lty, lanes, ety, is_odd in VECTOR_SPECS:
            if ety in ("float", "double", "i1"):
                continue
            sfx = intr_type_suffix(lty)
            mk_a, va = emit_make_vector(lty, lanes, ety, "%a", "%b", "lhs")
            mk_b, vb = emit_make_vector(lty, lanes, ety, "%b", "%a", "rhs")
            hs_l, hv = emit_hash_vector(lty, lanes, ety, "%res", "out")
            decl = f"declare {lty} @llvm.{intr}.{sfx}({lty}, {lty})"
            ir = make_main_driver(
                decl,
                f"""define internal i64 @target_vintr(i64 %a, i64 %b) noinline {{
entry:
{chr(10).join(mk_a)}
{chr(10).join(mk_b)}
  %res = call {lty} @llvm.{intr}.{sfx}({lty} {va}, {lty} {vb})
{chr(10).join(hs_l)}
  ret i64 {hv}
}}""",
                """define internal i64 @run_once(i64 %a, i64 %b, i8 %pat) noinline {
entry:
  %r = call i64 @target_vintr(i64 %a, i64 %b)
  ret i64 %r
}""",
            )
            cases.append(MatrixCase(f"intr_{intr}:{vname}", "intrinsic", vname, True, ir))

    # 11b. abs
    for name in ["i8", "i16", "i32", "i64", "i128", "i24", "i48"]:
        unsup = is_odd_scalar(name) or (name == "i128")
        mk_a, va = emit_make_scalar(name, "%a", "%b", "in")
        hs_l, hv = emit_hash_scalar(name, "%res", "out")
        decl = f"declare {name} @llvm.abs.{name}({name}, i1)"
        ir = make_main_driver(
            decl,
            f"""define internal i64 @target_abs(i64 %a, i64 %b) noinline {{
entry:
{chr(10).join(mk_a)}
  %res = call {name} @llvm.abs.{name}({name} {va}, i1 false)
{chr(10).join(hs_l)}
  ret i64 {hv}
}}""",
            """define internal i64 @run_once(i64 %a, i64 %b, i8 %pat) noinline {
entry:
  %r = call i64 @target_abs(i64 %a, i64 %b)
  ret i64 %r
}""",
        )
        cases.append(MatrixCase(f"intr_abs:{name}", "intrinsic", name, unsup, ir))

    for vname, lty, lanes, ety, is_odd in VECTOR_SPECS:
        if ety in ("float", "double", "i1"):
            continue
        sfx = intr_type_suffix(lty)
        mk_a, va = emit_make_vector(lty, lanes, ety, "%a", "%b", "in")
        hs_l, hv = emit_hash_vector(lty, lanes, ety, "%res", "out")
        decl = f"declare {lty} @llvm.abs.{sfx}({lty}, i1)"
        ir = make_main_driver(
            decl,
            f"""define internal i64 @target_vabs(i64 %a, i64 %b) noinline {{
entry:
{chr(10).join(mk_a)}
  %res = call {lty} @llvm.abs.{sfx}({lty} {va}, i1 false)
{chr(10).join(hs_l)}
  ret i64 {hv}
}}""",
            """define internal i64 @run_once(i64 %a, i64 %b, i8 %pat) noinline {
entry:
  %r = call i64 @target_vabs(i64 %a, i64 %b)
  ret i64 %r
}""",
        )
        cases.append(MatrixCase(f"intr_abs:{vname}", "intrinsic", vname, True, ir))

    # 11c. bswap (LLVM requires bitwidth % 16 == 0)
    for name in ["i16", "i32", "i48", "i64", "i128"]:
        unsup = is_odd_scalar(name) or (name == "i128")
        mk_a, va = emit_make_scalar(name, "%a", "%b", "in")
        hs_l, hv = emit_hash_scalar(name, "%res", "out")
        decl = f"declare {name} @llvm.bswap.{name}({name})"
        ir = make_main_driver(
            decl,
            f"""define internal i64 @target_bswap(i64 %a, i64 %b) noinline {{
entry:
{chr(10).join(mk_a)}
  %res = call {name} @llvm.bswap.{name}({name} {va})
{chr(10).join(hs_l)}
  ret i64 {hv}
}}""",
            """define internal i64 @run_once(i64 %a, i64 %b, i8 %pat) noinline {
entry:
  %r = call i64 @target_bswap(i64 %a, i64 %b)
  ret i64 %r
}""",
        )
        cases.append(MatrixCase(f"intr_bswap:{name}", "intrinsic", name, unsup, ir))

    for vname, lty, lanes, ety, is_odd in VECTOR_SPECS:
        if ety not in ("i16", "i32", "i64"):
            continue
        sfx = intr_type_suffix(lty)
        mk_a, va = emit_make_vector(lty, lanes, ety, "%a", "%b", "in")
        hs_l, hv = emit_hash_vector(lty, lanes, ety, "%res", "out")
        decl = f"declare {lty} @llvm.bswap.{sfx}({lty})"
        ir = make_main_driver(
            decl,
            f"""define internal i64 @target_vbswap(i64 %a, i64 %b) noinline {{
entry:
{chr(10).join(mk_a)}
  %res = call {lty} @llvm.bswap.{sfx}({lty} {va})
{chr(10).join(hs_l)}
  ret i64 {hv}
}}""",
            """define internal i64 @run_once(i64 %a, i64 %b, i8 %pat) noinline {
entry:
  %r = call i64 @target_vbswap(i64 %a, i64 %b)
  ret i64 %r
}""",
        )
        cases.append(MatrixCase(f"intr_bswap:{vname}", "intrinsic", vname, True, ir))

    # 11d. ctlz / cttz / ctpop
    for intr in ("ctlz", "cttz", "ctpop"):
        for name in ["i8", "i16", "i32", "i64", "i128", "i7", "i24", "i56"]:
            unsup = is_odd_scalar(name) or (name == "i128")
            mk_a, va = emit_make_scalar(name, "%a", "%b", "in")
            hs_l, hv = emit_hash_scalar(name, "%res", "out")
            if intr == "ctpop":
                decl = f"declare {name} @llvm.ctpop.{name}({name})"
                call_s = f"%res = call {name} @llvm.ctpop.{name}({name} {va})"
            else:
                decl = f"declare {name} @llvm.{intr}.{name}({name}, i1)"
                call_s = f"%res = call {name} @llvm.{intr}.{name}({name} {va}, i1 false)"
            ir = make_main_driver(
                decl,
                f"""define internal i64 @target_bitcnt(i64 %a, i64 %b) noinline {{
entry:
{chr(10).join(mk_a)}
  {call_s}
{chr(10).join(hs_l)}
  ret i64 {hv}
}}""",
                """define internal i64 @run_once(i64 %a, i64 %b, i8 %pat) noinline {
entry:
  %r = call i64 @target_bitcnt(i64 %a, i64 %b)
  ret i64 %r
}""",
            )
            cases.append(MatrixCase(f"intr_{intr}:{name}", "intrinsic", name, unsup, ir))

    # 11e. uadd.with.overflow
    for name in ["i8", "i16", "i32", "i64", "i128", "i4", "i24", "i56"]:
        unsup = is_odd_scalar(name) or (name == "i128")
        mk_a, va = emit_make_scalar(name, "%a", "%b", "lhs")
        mk_b, vb = emit_make_scalar(name, "%b", "%a", "rhs")
        hs_l, hv = emit_hash_scalar(name, "%val", "out")
        decl = f"declare {{ {name}, i1 }} @llvm.uadd.with.overflow.{name}({name}, {name})"
        ir = make_main_driver(
            decl,
            f"""define internal i64 @target_uadd_ovf(i64 %a, i64 %b) noinline {{
entry:
{chr(10).join(mk_a)}
{chr(10).join(mk_b)}
  %p = call {{ {name}, i1 }} @llvm.uadd.with.overflow.{name}({name} {va}, {name} {vb})
  %val = extractvalue {{ {name}, i1 }} %p, 0
  %ovf = extractvalue {{ {name}, i1 }} %p, 1
{chr(10).join(hs_l)}
  %oz = zext i1 %ovf to i64
  %os = shl i64 %oz, 63
  %r = xor i64 {hv}, %os
  ret i64 %r
}}""",
            """define internal i64 @run_once(i64 %a, i64 %b, i8 %pat) noinline {
entry:
  %r = call i64 @target_uadd_ovf(i64 %a, i64 %b)
  ret i64 %r
}""",
        )
        cases.append(MatrixCase(f"intr_uadd_ovf:{name}", "intrinsic", name, unsup, ir))

    # 11f. uadd.sat
    for name in ["i8", "i16", "i32", "i64", "i128", "i24"]:
        unsup = is_odd_scalar(name) or (name == "i128")
        mk_a, va = emit_make_scalar(name, "%a", "%b", "lhs")
        mk_b, vb = emit_make_scalar(name, "%b", "%a", "rhs")
        hs_l, hv = emit_hash_scalar(name, "%res", "out")
        decl = f"declare {name} @llvm.uadd.sat.{name}({name}, {name})"
        ir = make_main_driver(
            decl,
            f"""define internal i64 @target_uadd_sat(i64 %a, i64 %b) noinline {{
entry:
{chr(10).join(mk_a)}
{chr(10).join(mk_b)}
  %res = call {name} @llvm.uadd.sat.{name}({name} {va}, {name} {vb})
{chr(10).join(hs_l)}
  ret i64 {hv}
}}""",
            """define internal i64 @run_once(i64 %a, i64 %b, i8 %pat) noinline {
entry:
  %r = call i64 @target_uadd_sat(i64 %a, i64 %b)
  ret i64 %r
}""",
        )
        cases.append(MatrixCase(f"intr_uadd_sat:{name}", "intrinsic", name, unsup, ir))

    for vname, lty, lanes, ety, is_odd in VECTOR_SPECS:
        if ety in ("float", "double", "i1"):
            continue
        sfx = intr_type_suffix(lty)
        mk_a, va = emit_make_vector(lty, lanes, ety, "%a", "%b", "lhs")
        mk_b, vb = emit_make_vector(lty, lanes, ety, "%b", "%a", "rhs")
        hs_l, hv = emit_hash_vector(lty, lanes, ety, "%res", "out")
        decl = f"declare {lty} @llvm.uadd.sat.{sfx}({lty}, {lty})"
        ir = make_main_driver(
            decl,
            f"""define internal i64 @target_vuadd_sat(i64 %a, i64 %b) noinline {{
entry:
{chr(10).join(mk_a)}
{chr(10).join(mk_b)}
  %res = call {lty} @llvm.uadd.sat.{sfx}({lty} {va}, {lty} {vb})
{chr(10).join(hs_l)}
  ret i64 {hv}
}}""",
            """define internal i64 @run_once(i64 %a, i64 %b, i8 %pat) noinline {
entry:
  %r = call i64 @target_vuadd_sat(i64 %a, i64 %b)
  ret i64 %r
}""",
        )
        cases.append(MatrixCase(f"intr_uadd_sat:{vname}", "intrinsic", vname, True, ir))

    # 12. Wave K2.3b: High-bit i8 / i16 / i32 / i64 switch & compare-chain cluster split
    # Exhaustive 256-byte i8 differential test covering BOTH JSON delimiters and high-bit >= 0x80 keys.
    ir_sw_i8 = make_main_driver(
        "",
        """define internal i64 @target_sw_i8_json(i8 %c) noinline {
entry:
  %c0 = icmp eq i8 %c, 44
  br i1 %c0, label %hit, label %b1
b1:
  %c1 = icmp eq i8 %c, 125
  br i1 %c1, label %hit, label %b2
b2:
  %c2 = icmp eq i8 %c, 93
  br i1 %c2, label %hit, label %b3
b3:
  %c3 = icmp eq i8 %c, 32
  br i1 %c3, label %hit, label %b4
b4:
  %c4 = icmp eq i8 %c, 10
  br i1 %c4, label %hit, label %b5
b5:
  %c5 = icmp eq i8 %c, 13
  br i1 %c5, label %hit, label %b6
b6:
  %c6 = icmp eq i8 %c, 9
  br i1 %c6, label %hit, label %miss
hit:
  ret i64 1
miss:
  ret i64 0
}

define internal i64 @target_sw_i8_highbit(i8 %c) noinline {
entry:
  %c0 = icmp eq i8 %c, -128
  br i1 %c0, label %hit, label %b1
b1:
  %c1 = icmp eq i8 %c, -127
  br i1 %c1, label %hit, label %b2
b2:
  %c2 = icmp eq i8 %c, -123
  br i1 %c2, label %hit, label %b3
b3:
  %c3 = icmp eq i8 %c, -119
  br i1 %c3, label %hit, label %b4
b4:
  %c4 = icmp eq i8 %c, -2
  br i1 %c4, label %hit, label %b5
b5:
  %c5 = icmp ne i8 %c, -1
  br i1 %c5, label %miss, label %hit
hit:
  ret i64 1
miss:
  ret i64 0
}""",
        """define internal i64 @run_once(i64 %a, i64 %b, i8 %pat) noinline {
entry:
  br label %loop
loop:
  %i = phi i64 [ 0, %entry ], [ %next, %loop ]
  %acc = phi i64 [ 1469598103934665603, %entry ], [ %acc3, %loop ]
  %c = trunc i64 %i to i8
  %r1 = call i64 @target_sw_i8_json(i8 %c)
  %r2 = call i64 @target_sw_i8_highbit(i8 %c)
  %mix = shl i64 %r2, 1
  %bit = or i64 %r1, %mix
  %v = add i64 %i, %bit
  %acc1 = xor i64 %acc, %v
  %acc2 = mul i64 %acc1, 1099511628211
  %acc3 = xor i64 %acc2, %bit
  %next = add i64 %i, 1
  %done = icmp eq i64 %next, 256
  br i1 %done, label %exit, label %loop
exit:
  ret i64 %acc3
}""",
    )
    cases.append(MatrixCase("switch_cluster_highbit:i8", "switch", "i8", False, ir_sw_i8))

    ir_sw_i16 = make_main_driver(
        "",
        """define internal i64 @target_sw_i16_highbit(i16 %x) noinline {
entry:
  %c0 = icmp eq i16 %x, -32768
  br i1 %c0, label %hit, label %b1
b1:
  %c1 = icmp eq i16 %x, -32767
  br i1 %c1, label %hit, label %b2
b2:
  %c2 = icmp eq i16 %x, -32752
  br i1 %c2, label %hit, label %b3
b3:
  %c3 = icmp eq i16 %x, -16
  br i1 %c3, label %hit, label %b4
b4:
  %c4 = icmp eq i16 %x, -1
  br i1 %c4, label %hit, label %miss
hit:
  ret i64 1
miss:
  ret i64 0
}""",
        """define internal i64 @run_once(i64 %a, i64 %b, i8 %pat) noinline {
entry:
  br label %loop
loop:
  %i = phi i64 [ 0, %entry ], [ %next, %loop ]
  %acc = phi i64 [ 1469598103934665603, %entry ], [ %acc2, %loop ]
  %c0 = trunc i64 %i to i16
  %c1 = add i16 %c0, -32800
  %r0 = call i64 @target_sw_i16_highbit(i16 %c0)
  %r1 = call i64 @target_sw_i16_highbit(i16 %c1)
  %c2 = sub i16 0, %c0
  %r2 = call i64 @target_sw_i16_highbit(i16 %c2)
  %m1 = shl i64 %r1, 1
  %m2 = shl i64 %r2, 2
  %bits = or i64 %r0, %m1
  %bits2 = or i64 %bits, %m2
  %acc1 = xor i64 %acc, %bits2
  %acc2 = mul i64 %acc1, 1099511628211
  %next = add i64 %i, 1
  %done = icmp eq i64 %next, 256
  br i1 %done, label %exit, label %loop
exit:
  ret i64 %acc2
}""",
    )
    cases.append(MatrixCase("switch_cluster_highbit:i16", "switch", "i16", False, ir_sw_i16))

    ir_sw_i32 = make_main_driver(
        "",
        """define internal i64 @target_sw_i32_highbit_sparse(i32 %x, i64 %d) noinline {
entry:
  %c0 = icmp eq i32 %x, -2147483648
  br i1 %c0, label %hit, label %b1
b1:
  %c1 = icmp eq i32 %x, -2147483646
  br i1 %c1, label %hit, label %b2
b2:
  %c2 = icmp eq i32 %x, -2147483633
  br i1 %c2, label %hit, label %b3
b3:
  %c3 = icmp eq i32 %x, -2147483600
  br i1 %c3, label %hit, label %b4
b4:
  %c4 = icmp eq i32 %x, -100
  br i1 %c4, label %hit, label %b5
b5:
  %c5 = icmp ne i32 %x, -1
  br i1 %c5, label %miss, label %hit
hit:
  %q1 = udiv i64 110, %d
  ret i64 %q1
miss:
  %q2 = udiv i64 220, %d
  ret i64 %q2
}

define internal i64 @target_sw_i32_highbit_contig(i32 %x, i64 %d) noinline {
entry:
  %c0 = icmp eq i32 %x, -2147483648
  br i1 %c0, label %hit, label %b1
b1:
  %c1 = icmp eq i32 %x, -2147483647
  br i1 %c1, label %hit, label %b2
b2:
  %c2 = icmp eq i32 %x, -2147483646
  br i1 %c2, label %hit, label %b3
b3:
  %c3 = icmp eq i32 %x, -2147483645
  br i1 %c3, label %hit, label %b4
b4:
  %c4 = icmp eq i32 %x, 7
  br i1 %c4, label %hit, label %b5
b5:
  %c5 = icmp eq i32 %x, -1
  br i1 %c5, label %hit, label %miss
hit:
  %q1 = udiv i64 330, %d
  ret i64 %q1
miss:
  %q2 = udiv i64 440, %d
  ret i64 %q2
}""",
        """define internal i64 @run_once(i64 %a, i64 %b, i8 %pat) noinline {
entry:
  %d0 = and i64 %a, 7
  %d = add i64 %d0, 3
  br label %loop
loop:
  %i = phi i64 [ 0, %entry ], [ %next, %loop ]
  %acc = phi i64 [ 1469598103934665603, %entry ], [ %acc2, %loop ]
  %x0 = trunc i64 %i to i32
  %x1 = add i32 %x0, -2147483660
  %x2 = sub i32 0, %x0
  %r0 = call i64 @target_sw_i32_highbit_sparse(i32 %x0, i64 %d)
  %r1 = call i64 @target_sw_i32_highbit_sparse(i32 %x1, i64 %d)
  %r2 = call i64 @target_sw_i32_highbit_sparse(i32 %x2, i64 %d)
  %r3 = call i64 @target_sw_i32_highbit_contig(i32 %x0, i64 %d)
  %r4 = call i64 @target_sw_i32_highbit_contig(i32 %x1, i64 %d)
  %r5 = call i64 @target_sw_i32_highbit_contig(i32 %x2, i64 %d)
  %m1 = shl i64 %r1, 1
  %m2 = shl i64 %r2, 2
  %m3 = shl i64 %r3, 3
  %m4 = shl i64 %r4, 4
  %m5 = shl i64 %r5, 5
  %b01 = or i64 %r0, %m1
  %b23 = or i64 %m2, %m3
  %b45 = or i64 %m4, %m5
  %b03 = or i64 %b01, %b23
  %bits = or i64 %b03, %b45
  %acc1 = xor i64 %acc, %bits
  %acc2 = mul i64 %acc1, 1099511628211
  %next = add i64 %i, 1
  %done = icmp eq i64 %next, 128
  br i1 %done, label %exit, label %loop
exit:
  ret i64 %acc2
}""",
    )
    cases.append(MatrixCase("switch_cluster_highbit:i32", "switch", "i32", False, ir_sw_i32))

    ir_sw_i64 = make_main_driver(
        "",
        """define internal i64 @target_sw_i64_u64max_sparse(i64 %x, i64 %d) noinline {
entry:
  %c0 = icmp eq i64 %x, -64
  br i1 %c0, label %hit, label %b1
b1:
  %c1 = icmp eq i64 %x, -61
  br i1 %c1, label %hit, label %b2
b2:
  %c2 = icmp eq i64 %x, -32
  br i1 %c2, label %hit, label %b3
b3:
  %c3 = icmp eq i64 %x, -1
  br i1 %c3, label %hit, label %b4
b4:
  %c4 = icmp eq i64 %x, 42
  br i1 %c4, label %hit, label %b5
b5:
  %c5 = icmp eq i64 %x, 100000
  br i1 %c5, label %hit, label %b6
b6:
  %c6 = icmp ne i64 %x, -9223372036854775808
  br i1 %c6, label %miss, label %hit
hit:
  %q1 = udiv i64 110, %d
  ret i64 %q1
miss:
  %q2 = udiv i64 220, %d
  ret i64 %q2
}

define internal i64 @target_sw_i64_u64max_contig(i64 %x, i64 %d) noinline {
entry:
  %c0 = icmp eq i64 %x, -4
  br i1 %c0, label %hit, label %b1
b1:
  %c1 = icmp eq i64 %x, -3
  br i1 %c1, label %hit, label %b2
b2:
  %c2 = icmp eq i64 %x, -2
  br i1 %c2, label %hit, label %b3
b3:
  %c3 = icmp eq i64 %x, -1
  br i1 %c3, label %hit, label %b4
b4:
  %c4 = icmp eq i64 %x, 7
  br i1 %c4, label %hit, label %b5
b5:
  %c5 = icmp eq i64 %x, 42
  br i1 %c5, label %hit, label %b6
b6:
  %c6 = icmp eq i64 %x, -9223372036854775808
  br i1 %c6, label %hit, label %miss
hit:
  %q1 = udiv i64 330, %d
  ret i64 %q1
miss:
  %q2 = udiv i64 440, %d
  ret i64 %q2
}

define internal i64 @target_sw_i64_dom_highbit(i64 %x, i64 %d) noinline {
entry:
  %c0 = icmp eq i64 %x, -10
  br i1 %c0, label %hit, label %b1
b1:
  %c1 = icmp eq i64 %x, -8
  br i1 %c1, label %hit, label %b2
b2:
  %c2 = icmp eq i64 %x, -5
  br i1 %c2, label %hit, label %b3
b3:
  %c3 = icmp eq i64 %x, -1
  br i1 %c3, label %hit, label %b4
b4:
  %c4 = icmp eq i64 %x, -9223372036854775808
  br i1 %c4, label %alt, label %miss
hit:
  %q1 = udiv i64 550, %d
  ret i64 %q1
alt:
  %q2 = udiv i64 660, %d
  ret i64 %q2
miss:
  %q3 = udiv i64 770, %d
  ret i64 %q3
}""",
        """define internal i64 @run_once(i64 %a, i64 %b, i8 %pat) noinline {
entry:
  %d0 = and i64 %a, 7
  %d = add i64 %d0, 3
  br label %loop
loop:
  %i = phi i64 [ 0, %entry ], [ %next, %loop ]
  %acc = phi i64 [ 1469598103934665603, %entry ], [ %acc2, %loop ]
  %x0 = sub i64 %i, 80
  %x1 = add i64 %i, 99990
  %x2 = add i64 %i, -9223372036854775810
  %r0 = call i64 @target_sw_i64_u64max_sparse(i64 %x0, i64 %d)
  %r1 = call i64 @target_sw_i64_u64max_sparse(i64 %x1, i64 %d)
  %r2 = call i64 @target_sw_i64_u64max_sparse(i64 %x2, i64 %d)
  %r3 = call i64 @target_sw_i64_u64max_contig(i64 %x0, i64 %d)
  %r4 = call i64 @target_sw_i64_u64max_contig(i64 %x2, i64 %d)
  %r5 = call i64 @target_sw_i64_dom_highbit(i64 %x0, i64 %d)
  %r6 = call i64 @target_sw_i64_dom_highbit(i64 %x2, i64 %d)
  %m1 = shl i64 %r1, 1
  %m2 = shl i64 %r2, 2
  %m3 = shl i64 %r3, 3
  %m4 = shl i64 %r4, 4
  %m5 = shl i64 %r5, 5
  %m6 = shl i64 %r6, 7
  %b01 = or i64 %r0, %m1
  %b23 = or i64 %m2, %m3
  %b45 = or i64 %m4, %m5
  %b03 = or i64 %b01, %b23
  %b05 = or i64 %b03, %b45
  %bits = or i64 %b05, %m6
  %acc1 = xor i64 %acc, %bits
  %acc2 = mul i64 %acc1, 1099511628211
  %next = add i64 %i, 1
  %done = icmp eq i64 %next, 140
  br i1 %done, label %exit, label %loop
exit:
  ret i64 %acc2
}""",
    )
    cases.append(MatrixCase("switch_cluster_highbit:i64", "switch", "i64", False, ir_sw_i64))

    return cases


# ============================================================================
# Runner
# ============================================================================

@dataclasses.dataclass
class CaseResult:
    case_id: str
    op_group: str
    type_name: str
    is_odd_or_unsup: bool
    status: str  # PASS, REJECT, FAIL, ORACLE_ERR
    detail: str = ""
    elapsed_s: float = 0.0


def run_subproc(cmd: Sequence[str], timeout: float) -> Tuple[int, str, str, bool]:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout, p.stderr, False
    except subprocess.TimeoutExpired as e:
        return -999, (e.stdout or "") if isinstance(e.stdout, str) else "", "TIMEOUT", True


def evaluate_case(
    case: MatrixCase,
    oxo: str,
    clang: str,
    timeout: float,
    opt_level: int,
    verify_reject_ir: bool,
    repro_dir: Optional[Path],
) -> CaseResult:
    t0 = time.monotonic()
    td = tempfile.mkdtemp(prefix="oxo-matrix-")
    ll_path = os.path.join(td, "case.ll")
    Path(ll_path).write_text(case.ir_src, encoding="utf-8")

    def finish(status: str, detail: str = "") -> CaseResult:
        if status in ("FAIL", "ORACLE_ERR") and repro_dir is not None:
            safe_id = re.sub(r"[^a-zA-Z0-9_.-]+", "_", case.case_id)
            out_d = repro_dir / safe_id
            out_d.mkdir(parents=True, exist_ok=True)
            (out_d / "case.ll").write_text(case.ir_src, encoding="utf-8")
            (out_d / "detail.txt").write_text(f"status={status}\n{detail}\n", encoding="utf-8")
        shutil.rmtree(td, ignore_errors=True)
        return CaseResult(
            case.case_id, case.op_group, case.type_name, case.is_odd_or_unsup,
            status, detail, time.monotonic() - t0,
        )

    try:
        # Step 1: Try compiling with oxo (--verify-alloc)
        oxo_o = os.path.join(td, "oxo.o")
        rc, out, err, to = run_subproc([oxo, f"-O{opt_level}", "--verify-alloc", "-c", ll_path, "-o", oxo_o], timeout)
        if to:
            return finish("FAIL", "oxo compile TIMEOUT")
        if rc < 0:
            return finish("FAIL", f"oxo compile CRASHED with signal {-rc}: {err.strip()[:300]}")
        if rc != 0:
            # Clean fail-closed rejection! Optionally verify the IR is valid LLVM IR via clang -c.
            if verify_reject_ir and case.expect_clang_valid:
                chk_o = os.path.join(td, "chk.o")
                crc, _, cerr, cto = run_subproc([
                    clang, "-O0", f"--target={CLANG_TARGET}", "-Wno-override-module",
                    "-c", ll_path, "-o", chk_o,
                ], timeout)
                if cto or crc != 0:
                    return finish("ORACLE_ERR", f"Invalid generated IR (clang -c rc={crc}): {cerr.strip()[:300]}")
            return finish("REJECT", err.strip().splitlines()[0][:200] if err.strip() else f"rc={rc}")

        # Step 2: oxo compiled cleanly -> MUST match clang -O3 bit-for-bit!
        ora_exe = os.path.join(td, "ora_exe")
        crc, _, cerr, cto = run_subproc([
            clang, "-O3", "-mcpu=apple-m1", f"--target={CLANG_TARGET}",
            "-Wno-override-module", ll_path, "-o", ora_exe,
        ], timeout)
        if cto or crc != 0:
            return finish("ORACLE_ERR", f"clang -O3 compile failed (rc={crc}): {cerr.strip()[:300]}")

        oxo_exe = os.path.join(td, "oxo_exe")
        lrc, _, lerr, lto = run_subproc([oxo, f"--target={CLANG_TARGET}", oxo_o, "-o", oxo_exe], timeout)
        if lto or lrc != 0:
            return finish("FAIL", f"oxo compiled .o cleanly but link failed (rc={lrc}): {lerr.strip()[:300]}")

        erc_ora, eout_ora, eerr_ora, eto_ora = run_subproc([ora_exe], timeout)
        if eto_ora or erc_ora != 0 or "POISON_MISMATCH" in eout_ora:
            return finish("ORACLE_ERR", f"oracle exec failed rc={erc_ora} out={eout_ora.strip()} err={eerr_ora.strip()}")

        erc_oxo, eout_oxo, eerr_oxo, eto_oxo = run_subproc([oxo_exe], timeout)
        if eto_oxo:
            return finish("FAIL", "oxo binary execution TIMEOUT (infinite loop / hang)")
        if erc_oxo < 0:
            return finish("FAIL", f"oxo binary CRASHED with signal {-erc_oxo}")
        if "POISON_MISMATCH" in eout_oxo:
            return finish("FAIL", f"SILENT MISCOMPILE (0x55 vs 0xAA poison mismatch): {eout_oxo.strip()} (oracle: {eout_ora.strip()})")
        if erc_oxo != erc_ora or eout_oxo != eout_ora:
            return finish(
                "FAIL",
                f"SILENT MISCOMPILE: oracle=({erc_ora}, {eout_ora.strip()!r}) vs oxo=({erc_oxo}, {eout_oxo.strip()!r})",
            )

        return finish("PASS")
    except Exception as ex:
        return finish("FAIL", f"harness exception: {type(ex).__name__}: {ex}")


def main() -> int:
    ap = argparse.ArgumentParser(description="Oxozone Exhaustive Op x Type Matrix Differential Harness")
    ap.add_argument("--oxo", default="/tmp/oxo", help="Path to oxo binary (default: /tmp/oxo)")
    ap.add_argument("--clang", default=shutil.which("clang") or "clang", help="Path to clang")
    ap.add_argument("--jobs", type=int, default=6, help="Parallel worker count")
    ap.add_argument("--opt-level", type=int, default=3, help="Oxo optimization level (default: 3)")
    ap.add_argument("--timeout", type=float, default=15.0, help="Per-command timeout seconds")
    ap.add_argument("--filter", default="", help="Only run cases whose case_id contains this substring")
    ap.add_argument("--skip-reject-ir-check", action="store_true", help="Skip clang -c validity check on rejected cases")
    ap.add_argument("--repro-dir", default=str(Path(__file__).resolve().parent / "repro" / "op_type_matrix"))
    ap.add_argument("--list-rejects", action="store_true", help="Print all clean REJECT cases")
    ap.add_argument("--verbose", action="store_true", help="Print every case result")
    args = ap.parse_args()

    if not os.path.isfile(args.oxo) or not os.access(args.oxo, os.X_OK):
        print(f"error: oxo binary not found or not executable: {args.oxo}", file=sys.stderr)
        return 2

    cases = build_all_cases()
    if args.filter:
        cases = [c for c in cases if args.filter in c.case_id]
    if not cases:
        print("error: no cases matched filter", file=sys.stderr)
        return 2

    repro_dir = Path(args.repro_dir)
    print(
        f"Oxozone Op x Type Matrix: oxo={args.oxo} -O{args.opt_level} "
        f"cases={len(cases)} jobs={args.jobs}"
    )

    t0 = time.monotonic()
    results: List[CaseResult] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.jobs)) as pool:
        futs = {
            pool.submit(
                evaluate_case, c, args.oxo, args.clang, args.timeout,
                args.opt_level, not args.skip_reject_ir_check, repro_dir,
            ): c
            for c in cases
        }
        done = 0
        for fut in concurrent.futures.as_completed(futs):
            res = fut.result()
            results.append(res)
            done += 1
            if res.status in ("FAIL", "ORACLE_ERR"):
                print(f"[{res.status:10s}] {res.case_id:38s} {res.detail}", flush=True)
            elif args.verbose:
                print(f"[{res.status:10s}] {res.case_id:38s} ({res.elapsed_s:.2f}s) {res.detail}", flush=True)

    elapsed = time.monotonic() - t0
    results.sort(key=lambda r: (r.op_group, r.case_id))

    n_pass = sum(1 for r in results if r.status == "PASS")
    n_rej = sum(1 for r in results if r.status == "REJECT")
    n_fail = sum(1 for r in results if r.status == "FAIL")
    n_oerr = sum(1 for r in results if r.status == "ORACLE_ERR")
    n_rej_native = sum(1 for r in results if r.status == "REJECT" and not r.is_odd_or_unsup)
    n_rej_odd = sum(1 for r in results if r.status == "REJECT" and r.is_odd_or_unsup)

    print("\n=== Op x Type Matrix Summary ===")
    print(f"{'Group':12s} {'PASS':>6s} {'REJECT':>7s} {'FAIL':>6s} {'OERR':>6s} {'Total':>6s}")
    print("-" * 48)
    groups = sorted(set(r.op_group for r in results))
    for g in groups:
        gr = [r for r in results if r.op_group == g]
        gp = sum(1 for r in gr if r.status == "PASS")
        gj = sum(1 for r in gr if r.status == "REJECT")
        gf = sum(1 for r in gr if r.status == "FAIL")
        go = sum(1 for r in gr if r.status == "ORACLE_ERR")
        print(f"{g:12s} {gp:6d} {gj:7d} {gf:6d} {go:6d} {len(gr):6d}")
    print("-" * 48)
    print(f"{'TOTAL':12s} {n_pass:6d} {n_rej:7d} {n_fail:6d} {n_oerr:6d} {len(results):6d} ({elapsed:.1f}s)")
    print(f"  Clean fail-closed rejections: {n_rej} (odd/unsup={n_rej_odd}, native-unsup={n_rej_native})")

    if args.list_rejects and n_rej > 0:
        print("\n--- Clean REJECT cases ---")
        for r in results:
            if r.status == "REJECT":
                tag = "odd/unsup" if r.is_odd_or_unsup else "native"
                print(f"  [{tag:9s}] {r.case_id:38s} {r.detail}")

    if n_fail > 0 or n_oerr > 0:
        print(f"\n=== FAILURES ({n_fail} silent miscompiles / crashes, {n_oerr} oracle errors) ===")
        for r in results:
            if r.status in ("FAIL", "ORACLE_ERR"):
                print(f"  [{r.status:10s}] {r.case_id:38s} {r.detail}")
        return 1

    print("\nOp x Type Matrix PASSED: 0 silent miscompiles (100% bit-exact or clean fail-closed)!")
    return 0


if __name__ == "__main__":
    sys.exit(main())
