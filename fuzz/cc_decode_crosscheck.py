#!/usr/bin/env python3
"""
cc_decode_insn Cross-Check vs `xcrun llvm-objdump -d` (`fuzz/cc_decode_crosscheck.py`)

Extracts EVERY distinct 32-bit AArch64 instruction word emitted across all 6 Oxozone
macro binaries (`bsqlite`, `bgrep`, `bjq`, `bawk2`, `oxozone`, `compress`) PLUS a
curated adversarial assembly corpus exercising every decoder class (atomics, CAS/CASP,
pre/post-index load/store, FP/SIMD, UMOV/SMOV, SHA-256, PMULL, branches, calls, traps),
feeds all distinct words into `oxo --check-decode-hex <file>`, and cross-checks
`cc_decode_insn`'s `(gmask, fmask, kind)` against an independent oracle parsed from
`xcrun llvm-objdump -d`.

Usage:
  python3 fuzz/cc_decode_crosscheck.py --oxo /tmp/oxo_hb
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Dict, List, Optional, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent
MACRO_BIN_DIR = REPO_ROOT / "bench" / ".cache" / "macro_bin"
MACRO_IR_DIR = REPO_ROOT / "bench" / ".cache" / "macro_ir"
MACRO_APPS = ("bsqlite", "bgrep", "bjq", "bawk2", "oxozone", "compress")

# Curated AArch64 assembly corpus exercising all cc_decode_insn arms (incl. rare atomics & writeback).
ADVERSARIAL_ASM = r"""
.text
.globl _cc_decode_corpus
_cc_decode_corpus:
    add x0, x1, #0x10
    adds x2, x3, #0x20
    sub sp, sp, #0x40
    subs xzr, x4, #1
    and x5, x6, #0xff
    orr x7, x8, #0x1
    eor x9, x10, #0xf
    ands xzr, x11, #1
    movz x12, #0x1234, lsl #16
    movn x13, #0x55
    movk x14, #0xabcd, lsl #32
    ubfm x15, x16, #4, #11
    sbfm x17, x18, #0, #7
    bfm x19, x20, #3, #9
    extr x21, x22, x23, #7
    adr x24, _cc_decode_corpus
    adrp x25, _cc_decode_corpus@PAGE

    // Branches / calls / system
    b _cc_decode_corpus
    bl _cc_decode_corpus
    br x9
    blr x10
    ret
    brk #1
    hlt #0
    b.eq _cc_decode_corpus
    cbz x0, _cc_decode_corpus
    cbnz w1, _cc_decode_corpus
    tbz x2, #5, _cc_decode_corpus
    tbnz w3, #3, _cc_decode_corpus
    nop
    isb
    dmb ish
    dsb sy
    clrex
    mrs x26, tpidr_el0
    msr nzcv, x27

    // DP reg
    ccmp x0, x1, #0, eq
    ccmn w2, #3, #4, ne
    and x0, x1, x2, lsl #3
    bic x3, x4, x5
    orr x6, x7, x8
    orn x9, x10, x11
    eor x12, x13, x14
    add x15, x16, x17, lsr #2
    sub x18, x19, w20, uxtw #1
    adc x21, x22, x23
    sbc x24, x25, x26
    csel x0, x1, x2, eq
    csinc x3, x4, x5, ne
    csinv x6, x7, x8, lt
    csneg x9, x10, x11, gt
    udiv x12, x13, x14
    sdiv w15, w16, w17
    lslv x18, x19, x20
    lsrv x21, x22, x23
    asrv x24, x25, x26
    rorv x27, x28, x0
    rbit x1, x2
    rev x3, x4
    rev16 w5, w6
    rev32 x7, x8
    clz x9, x10
    cls w11, w12
    madd x13, x14, x15, x16
    msub w17, w18, w19, w20
    umulh x21, x22, x23
    smulh x24, x25, x26

    // Load/Store pairs (incl. pre/post-index GPR & FP/Q)
    stp x19, x20, [sp, #-16]!
    ldp x21, x22, [sp], #16
    stp x23, x24, [x1, #16]!
    ldp x25, x26, [x2], #16
    stp d8, d9, [sp, #-16]!
    ldp d10, d11, [sp], #16
    stp q16, q17, [x3, #32]!
    ldp q18, q19, [x4], #32
    ldpsw x5, x6, [x7, #8]

    // Load/Store single (incl. pre/post-index, reg-offset, literal)
    ldr x0, [x1, #8]
    str x0, [x1, #8]
    ldr w2, [x3, #4]!
    str w2, [x4], #4
    ldur x5, [x6, #-8]
    stur x5, [x6, #-8]
    ldr x7, [x8, x9, lsl #3]
    str x7, [x8, x9, lsl #3]
    ldr d0, [x10, #16]!
    str q1, [x11], #16
    ldr x12, _cc_decode_lit
    ldr d2, _cc_decode_lit
    prfm pldl1keep, [x13]
    prfm pldl1keep, _cc_decode_lit

    // Atomics / Exclusives / LSE / CAS / CASP
    ldxr x0, [x1]
    ldaxr w2, [x3]
    stxr w4, x5, [x6]
    stlxr w7, w8, [x9]
    ldxp x10, x11, [x12]
    stxp w13, x14, x15, [x16]
    ldar x17, [x18]
    stlr x19, [x20]
    cas x0, x1, [x2]
    casal w3, w4, [x5]
    casp x6, x7, x8, x9, [x10]
    caspal x12, x13, x14, x15, [x16]
    ldadd x0, x1, [x2]
    ldaddal w3, w4, [x5]
    ldclr x6, x7, [x8]
    ldeor x9, x10, [x11]
    ldset x12, x13, [x14]
    ldsmax x15, x16, [x17]
    ldsmin x18, x19, [x20]
    ldumax x21, x22, [x23]
    ldumin x24, x25, [x26]
    swpal x27, x28, [x0]
    stadd x1, [x2]

    // AdvSIMD Load/Store
    ld1 {v0.16b}, [x1]
    ld1 {v2.16b, v3.16b}, [x4], #32
    st1 {v4.16b}, [x5]
    st1 {v6.16b}, [x7], #16

    // Scalar FP & AdvSIMD & Crypto
    fcmp d0, d1
    fcmp s2, #0.0
    fccmp d3, d4, #0, eq
    fadd d5, d6, d7
    fsub s8, s9, s10
    fmul d11, d12, d13
    fdiv s14, s15, s16
    fmadd d17, d18, d19, d20
    fsqrt d21, d22
    fabs s23, s24
    frintm d25, d26
    fcvt s0, d1
    fcvt d2, s3
    fcvtzs x4, d5
    fcvtzu w6, s7
    scvtf d8, x9
    ucvtf s10, w11
    fmov x12, d13
    fmov d14, x15
    fmov w16, s17
    fmov s18, w19
    fmov x20, v21.d[1]
    fmov v22.d[1], x23
    umov w0, v1.b[3]
    umov x2, v3.d[1]
    smov x4, v5.h[2]
    ins v6.s[1], w7
    dup v8.4s, w9
    dup v10.4s, v11.s[2]
    add v12.16b, v13.16b, v14.16b
    mul v15.4s, v16.4s, v17.4s
    ushl v18.2d, v19.2d, v20.2d
    cmeq v21.16b, v22.16b, v23.16b
    tbl v24.16b, {v25.16b}, v26.16b
    addp v27.16b, v28.16b, v29.16b
    addv b30, v31.16b
    smaxv b0, v1.16b
    smaxv h2, v3.8h
    smaxv s4, v5.4s
    sminv b6, v7.16b
    sminv h8, v9.8h
    sminv s10, v11.4s
    umaxv b12, v13.16b
    umaxv h14, v15.8h
    umaxv s16, v17.4s
    uminv b18, v19.16b
    uminv h20, v21.8h
    uminv s22, v23.4s
    cnt v0.16b, v1.16b
    rev32 v2.16b, v3.16b
    rev16 v4.16b, v5.16b
    rev64 v6.16b, v7.16b
    pmull v8.1q, v9.1d, v10.1d
    sha256h q11, q12, v13.4s
    sha256h2 q14, q15, v16.4s
    sha256su0 v17.4s, v18.4s
    sha256su1 v19.4s, v20.4s, v21.4s
    ret
.p2align 3
_cc_decode_lit:
    .quad 0x1122334455667788
"""

OBJDUMP_LINE_RE = re.compile(r"^\s*[0-9a-fA-F]+:\s+([0-9a-fA-F]{8})\s+([a-zA-Z0-9_.]+)(?:\s+(.*))?$")
GPR_RE = re.compile(r"^([xw])(\d+|zr)$")
FPR_RE = re.compile(r"^([bhsdqv])(\d+)(?:\.[0-9a-z]+)?(?:\[\d+\])?$")
BASE_WB_RE = re.compile(r"\[\s*(x\d+|sp)\s*(?:,\s*[^\]]+)?\]\s*!|\[\s*(x\d+|sp)\s*\]\s*,")


def parse_reg(tok: str) -> Tuple[Optional[int], Optional[int]]:
    """Return (gpr_idx_0_30_or_None, fpr_idx_0_31_or_None) for an operand token."""
    t = tok.strip().lower()
    if t in ("sp", "wsp", "xzr", "wzr"):
        return None, None
    if t == "fp":
        return 29, None
    if t == "lr":
        return 30, None
    mg = GPR_RE.match(t)
    if mg:
        if mg.group(2) == "zr":
            return None, None
        idx = int(mg.group(2))
        return (idx if idx < 31 else None), None
    mf = FPR_RE.match(t)
    if mf:
        idx = int(mf.group(2))
        return None, (idx if idx < 32 else None)
    return None, None


def split_top_level_ops(ops: str) -> List[str]:
    """Split AArch64 operand string on top-level commas (respecting [...] and {...})."""
    # Strip comments (`; ...`, `// ...`, `<...>`)
    ops = re.sub(r";.*$", "", ops)
    ops = re.sub(r"//.*$", "", ops)
    ops = re.sub(r"<[^>]*>", "", ops).strip()
    if not ops:
        return []
    parts: List[str] = []
    cur: List[str] = []
    depth = 0
    for ch in ops:
        if ch in "[{":
            depth += 1
            cur.append(ch)
        elif ch in "]}":
            depth = max(0, depth - 1)
            cur.append(ch)
        elif ch == "," and depth == 0:
            parts.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    if cur:
        parts.append("".join(cur).strip())
    return parts


def oracle_decode(mnemonic: str, operands: str) -> Tuple[int, int, int, bool]:
    """
    Independent AArch64 semantic oracle from llvm-objdump disassembly.
    Returns `(gmask, fmask, kind, is_simd_ld_struct)`.
    """
    mn = mnemonic.strip().lower()
    ops_clean = re.sub(r";.*$", "", operands)
    ops_clean = re.sub(r"//.*$", "", ops_clean)
    ops_clean = re.sub(r"<[^>]*>", "", ops_clean).strip()
    parts = split_top_level_ops(operands)

    # 1. Control / branch / call / trap kinds
    if mn == "ret":
        return 0, 0, 1, False
    if mn == "bl":
        return 0, 0, 2, False
    if mn == "blr":
        return 0, 0, 3, False
    if mn == "b":
        return 0, 0, 4, False
    if mn in ("brk", "hlt"):
        return 0, 0, 5, False
    if mn == "br":
        return 0, 0, 6, False

    # 2. Flag-only / conditional branch / barrier / hint / prefetch / system write
    no_write_mn = {
        "cmp", "cmn", "tst", "ccmp", "ccmn",
        "fcmp", "fcmpe", "fccmp", "fccmpe",
        "cbz", "cbnz", "tbz", "tbnz",
        "nop", "isb", "dmb", "dsb", "clrex", "prfm", "prfum", "msr",
        "yield", "wfe", "wfi", "sev", "sevl", "hint", "csdb", "bti",
        "autiasp", "paciasp",
    }
    if mn in no_write_mn or mn.startswith("b."):
        return 0, 0, 0, False

    gmask = 0
    fmask = 0

    # Base writeback check (`[Xn, #imm]!` or `[Xn], #imm` / `[Xn], Xm`)
    wb_m = BASE_WB_RE.search(ops_clean)
    if wb_m:
        base_tok = wb_m.group(1) or wb_m.group(2)
        bg, _ = parse_reg(base_tok)
        if bg is not None:
            gmask |= (1 << bg)

    # 3. AdvSIMD structure load/store (`ld1..ld4`, `ld1r..ld4r`, `st1..st4`, incl. Darwin `.16b` mnemonic suffixes)
    if re.match(r"^st[1-4](?:\.[0-9a-z]+)?$", mn):
        return gmask, 0, 0, False
    if re.match(r"^ld[1-4]r?(?:\.[0-9a-z]+)?$", mn):
        # Extract all vN in `{ v0, ... }` or `{ v0.16b, ... }`
        for m in re.finditer(r"\bv(\d+)\b", parts[0] if parts else ""):
            idx = int(m.group(1))
            if idx < 32:
                fmask |= (1 << idx)
        return gmask, fmask, 0, True

    # 4. Store-exclusive (`stxr`, `stlxr`, `stxrb`, `stxrh`, `stxp`, `stlxp`)
    if mn.startswith(("stxr", "stlxr", "stxp", "stlxp")):
        if parts:
            g, _ = parse_reg(parts[0])
            if g is not None:
                gmask |= (1 << g)
        return gmask, 0, 0, False

    # 5. Plain stores & LSE store aliases (`str*`, `stur*`, `stp`, `stnp`, `stlr*`, `sttr*`, `stadd*`, `stclr*`, `steor*`, `stset*`, `stsmax*`, `stsmin*`, `stumax*`, `stumin*`)
    if mn in ("stp", "stnp") or mn.startswith((
        "str", "stur", "stlr", "sttr",
        "stadd", "stclr", "steor", "stset", "stsmax", "stsmin", "stumax", "stumin",
    )):
        return gmask, 0, 0, False

    # 6. CASP (`casp* Rs, Rs+1, Rt, Rt+1, [Xn]`): writes Rs and Rs+1
    if mn.startswith("casp"):
        for idx_op in (0, 1):
            if idx_op < len(parts):
                g, _ = parse_reg(parts[idx_op])
                if g is not None:
                    gmask |= (1 << g)
        return gmask, 0, 0, False

    # 7. CAS (`cas* Rs, Rt, [Xn]`): writes Rs (operand 0)
    if mn.startswith("cas"):
        if parts:
            g, _ = parse_reg(parts[0])
            if g is not None:
                gmask |= (1 << g)
        return gmask, 0, 0, False

    # 8. LSE atomics (`ldadd*`, `ldclr*`, `ldeor*`, `ldset*`, `ldsmax*`, `ldsmin*`, `ldumax*`, `ldumin*`, `swp*`)
    # Syntax: `ldadd Xs, Xt, [Xn]` -> writes Xt (operand 1)!
    if mn.startswith((
        "ldadd", "ldclr", "ldeor", "ldset", "ldsmax", "ldsmin", "ldumax", "ldumin", "swp",
    )):
        if len(parts) >= 2:
            g, _ = parse_reg(parts[1])
            if g is not None:
                gmask |= (1 << g)
        return gmask, 0, 0, False

    # 9. Load pairs (`ldp`, `ldnp`, `ldpsw`, `ldxp`, `ldaxp`): writes operands 0 and 1
    if mn in ("ldp", "ldnp", "ldpsw", "ldxp", "ldaxp"):
        for idx_op in (0, 1):
            if idx_op < len(parts):
                g, f = parse_reg(parts[idx_op])
                if g is not None:
                    gmask |= (1 << g)
                if f is not None:
                    fmask |= (1 << f)
        return gmask, fmask, 0, False

    # 10. All remaining loads, ALU, FP, SIMD, MRS, UMOV, SMOV, FMOV, etc.: write operand 0!
    if parts:
        g, f = parse_reg(parts[0])
        if g is not None:
            gmask |= (1 << g)
        if f is not None:
            fmask |= (1 << f)
    return gmask, fmask, 0, False


def disassemble_binary(path: Path) -> Dict[int, Tuple[str, str]]:
    """Run `xcrun llvm-objdump -d --section=__TEXT,__text` and return {word: (mnemonic, operands)}."""
    res = subprocess.run(
        ["xcrun", "llvm-objdump", "-d", "--section=__text", str(path)],
        capture_output=True,
        text=True,
        check=True,
    )
    words: Dict[int, Tuple[str, str]] = {}
    for line in res.stdout.splitlines():
        m = OBJDUMP_LINE_RE.match(line)
        if not m:
            continue
        w = int(m.group(1), 16)
        mn = m.group(2)
        ops = (m.group(3) or "").strip()
        # Skip section-alignment zero-padding words (`00000000 udf #0x0`)
        if w == 0 and mn.lower() == "udf":
            continue
        if w not in words:
            words[w] = (mn, ops)
    return words


def build_adversarial_corpus_obj(tmpdir: Path) -> Path:
    s_path = tmpdir / "corpus.s"
    o_path = tmpdir / "corpus.o"
    s_path.write_text(ADVERSARIAL_ASM)
    subprocess.run(
        [
            "xcrun", "clang", "-target", "arm64-apple-macosx15.0",
            "-march=armv8.2-a+crypto+lse", "-c", str(s_path), "-o", str(o_path),
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    return o_path


def main() -> int:
    ap = argparse.ArgumentParser(description="Cross-check cc_decode_insn against xcrun llvm-objdump -d")
    ap.add_argument("--oxo", required=True, help="Path to oxozone binary supporting --check-decode-hex")
    ap.add_argument("--build-missing", action="store_true", help="Build any missing macro binary with --oxo")
    args = ap.parse_args()

    oxo = Path(args.oxo)
    if not oxo.is_file():
        print(f"ERROR: oxo binary not found: {oxo}", file=sys.stderr)
        return 2

    all_words: Dict[int, Tuple[str, str]] = {}
    sources: List[str] = []

    with tempfile.TemporaryDirectory(prefix="oxo-cc-decode-") as td:
        tmpdir = Path(td)
        # 1. Assemble & disassemble synthetic adversarial corpus covering every decoder arm
        corpus_o = build_adversarial_corpus_obj(tmpdir)
        cwords = disassemble_binary(corpus_o)
        all_words.update(cwords)
        sources.append(f"adversarial_asm({len(cwords)})")

        # 2. Disassemble all 6 macro binaries (strictly non-holdout!)
        for app in MACRO_APPS:
            bin_path = MACRO_BIN_DIR / app / f"{app}_oxo_thin"
            if not bin_path.is_file():
                if args.build_missing:
                    manifest = MACRO_IR_DIR / app / "ir" / "MANIFEST.txt"
                    if manifest.is_file():
                        out_exe = tmpdir / f"{app}_exe"
                        subprocess.run(
                            [str(oxo), "--batch", "--manifest", str(manifest), "--lto", "thin", "--direct-exe", "-O3", "-o", str(out_exe)],
                            check=True,
                        )
                        bin_path = out_exe
                else:
                    continue
            if bin_path.is_file():
                bwords = disassemble_binary(bin_path)
                before = len(all_words)
                for k, v in bwords.items():
                    if k not in all_words:
                        all_words[k] = v
                sources.append(f"{app}({len(bwords)}/{len(all_words) - before} new)")

        if len(all_words) < 50:
            print(f"ERROR: too few instructions extracted ({len(all_words)})", file=sys.stderr)
            return 2

        ordered_words = sorted(all_words.keys())
        hex_file = tmpdir / "words.hex"
        hex_file.write_text("\n".join(f"{w:08x}" for w in ordered_words) + "\n")

        dec_res = subprocess.run(
            [str(oxo), "--check-decode-hex", str(hex_file)],
            capture_output=True,
            text=True,
            check=True,
        )
        decoded: Dict[int, Tuple[int, int, int]] = {}
        for line in dec_res.stdout.splitlines():
            parts = line.strip().split()
            if len(parts) != 4:
                continue
            w = int(parts[0], 16)
            gm = int(parts[1], 16)
            fm = int(parts[2], 16)
            kd = int(parts[3])
            decoded[w] = (gm, fm, kd)

        if len(decoded) != len(ordered_words):
            print(f"ERROR: decoded count mismatch ({len(decoded)} vs {len(ordered_words)})", file=sys.stderr)
            return 1

        mnemonics_seen = set()
        unknowns: List[str] = []
        mismatches: List[str] = []

        for w in ordered_words:
            mn, ops = all_words[w]
            mnemonics_seen.add(mn.lower())
            og, of, ok, is_simd_ld = oracle_decode(mn, ops)
            dg, df, dk = decoded[w]

            if dk == 7:
                unknowns.append(f"  {w:08x}  {mn:10s} {ops}  -> CC_KIND_UNKNOWN (oracle: g={og:08x} f={of:08x} k={ok})")
                continue

            f_ok = ((of & ~df) == 0) if is_simd_ld else (df == of)
            if dg != og or not f_ok or dk != ok:
                mismatches.append(
                    f"  {w:08x}  {mn:10s} {ops}\n"
                    f"    oracle: g={og:08x} f={of:08x} k={ok}\n"
                    f"    oxo   : g={dg:08x} f={df:08x} k={dk}"
                )

        print(f"cc_decode_crosscheck: sources=[{', '.join(sources)}]")
        print(f"  distinct_words={len(ordered_words)} distinct_mnemonics={len(mnemonics_seen)} unknowns={len(unknowns)} mismatches={len(mismatches)}")
        if unknowns:
            print("CC_KIND_UNKNOWN hits (first 25):")
            for u in unknowns[:25]:
                print(u)
        if mismatches:
            print("Decoder mismatches (first 25):")
            for mm in mismatches[:25]:
                print(mm)

        if unknowns or mismatches:
            return 1
        print("PASS: 100% of distinct AArch64 instructions match llvm-objdump semantics!")
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
