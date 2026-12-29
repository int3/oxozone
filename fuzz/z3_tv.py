#!/usr/bin/env python3
"""
Lightweight Alive2-Style Z3 SMT-LIB2 Translation Validator for OzoIR.

Invokes `oxozone --dump-opt-ir [-ON] <input.ll>` to extract OzoIR BEFORE and
AFTER middle-end optimization, encodes acyclic (DAG) SSA functions into exact
QF_ABV SMT-LIB2 (bitvectors + little-endian byte arrays), and queries Z3 to
prove semantic equivalence for ALL 2^(64k) inputs or produce a concrete
counterexample model!
"""

from __future__ import annotations

import argparse
import dataclasses
import os
import random
import re
import subprocess
import sys
import tempfile
import time
from typing import Dict, List, Optional, Set, Tuple


# ============================================================================
# 1. OzoIR Data Structures & Exact `func_dump` Parser
# ============================================================================

TY_BITS: Dict[str, int] = {
    "bool": 1,
    "i8": 8,
    "i16": 16,
    "i32": 32,
    "i64": 64,
    "ptr": 64,
}

TY_BYTES: Dict[str, int] = {
    "bool": 1,
    "i8": 1,
    "i16": 2,
    "i32": 4,
    "i64": 8,
    "ptr": 8,
}


@dataclasses.dataclass
class Slot:
    slot_id: int
    size: int
    align: int
    reg: int


@dataclasses.dataclass
class Inst:
    vid: Optional[int]          # None for void instructions
    ty: str                     # "void", "bool", "i8", "i16", "i32", "i64", "ptr", ...
    op: str                     # e.g. "add", "icmp", "intr", "load", "cond_br", ...
    subop: Optional[str] = None # e.g. icmp pred ("slt") or intr name ("uadd_ovf")
    args: List[int] = dataclasses.field(default_factory=list)   # SSA vid operands
    const_val: Optional[int] = None
    param_idx: Optional[int] = None
    slot_id: Optional[int] = None
    extract_idx: Optional[int] = None
    align: Optional[int] = None
    reg: Optional[int] = None
    targets: List[int] = dataclasses.field(default_factory=list)
    phi_in: List[Tuple[int, int]] = dataclasses.field(default_factory=list)  # [(blk, vid)]
    switch_cases: List[Tuple[int, int]] = dataclasses.field(default_factory=list)  # [(val, blk)]
    raw: str = ""


@dataclasses.dataclass
class Block:
    blk_id: int
    insts: List[Inst] = dataclasses.field(default_factory=list)
    is_loop_hdr: bool = False
    is_cold: bool = False


@dataclasses.dataclass
class FuncIR:
    name: str
    param_tys: List[str]
    ret_tys: List[str]          # empty for void
    is_vararg: bool
    has_loops_flag: bool
    slots: Dict[int, Slot]
    blocks: Dict[int, Block]
    inst_by_vid: Dict[int, Inst]
    raw_text: str


FUNC_HDR_RE = re.compile(
    r"^func\s+(?P<attrs>[^@]+)@(?P<name>[^(]+)\((?P<params>[^)]*)\)\s*(?:->\s*(?P<ret>.+?))?\s*\{$"
)
SLOT_RE = re.compile(
    r"^slot\s+s(?P<id>\d+):\s+size=(?P<size>\d+)\s+align=(?P<align>\d+)\s+reg=(?P<reg>\d+)$"
)
BLK_RE = re.compile(r"^bb(?P<id>\d+)(?P<tags>(?:\s+\[(?:loop_hdr|cold)\])*):$")
DEF_RE = re.compile(r"^%v(?P<vid>\d+):\s+(?P<ty>[a-z0-9_]+)\s+=\s+(?P<rhs>.+)$")
VID_RE = re.compile(r"%v(\d+)")


def parse_ret_tys(ret_str: Optional[str]) -> List[str]:
    if not ret_str:
        return []
    s = ret_str.strip()
    if s == "void":
        return []
    if s.startswith("(") and s.endswith(")"):
        inner = s[1:-1].strip()
        if not inner:
            return []
        return [t.strip() for t in inner.split(",")]
    return [s]


def parse_inst_rhs(vid: Optional[int], ty: str, rhs: str) -> Inst:
    rhs = rhs.strip()
    if rhs == "unreachable":
        return Inst(vid=vid, ty=ty, op="unreachable", raw=rhs)
    if rhs == "ret":
        return Inst(vid=vid, ty=ty, op="ret", raw=rhs)
    if rhs.startswith("ret "):
        rest = rhs[4:].strip()
        vids = [int(m) for m in VID_RE.findall(rest)]
        return Inst(vid=vid, ty=ty, op="ret", args=vids, raw=rhs)
    if rhs.startswith("br "):
        m = re.match(r"^br\s+bb(\d+)$", rhs)
        if not m:
            raise ValueError(f"cannot parse br: {rhs}")
        return Inst(vid=vid, ty=ty, op="br", targets=[int(m.group(1))], raw=rhs)
    if rhs.startswith("cond_br "):
        m = re.match(r"^cond_br\s+%v(\d+),\s+bb(\d+),\s+bb(\d+)$", rhs)
        if not m:
            raise ValueError(f"cannot parse cond_br: {rhs}")
        return Inst(
            vid=vid, ty=ty, op="cond_br",
            args=[int(m.group(1))],
            targets=[int(m.group(2)), int(m.group(3))],
            raw=rhs,
        )
    if rhs.startswith("switch "):
        m = re.match(r"^switch\s+%v(\d+),\s+default\s+bb(\d+)\s+\[(.*)\]$", rhs)
        if not m:
            raise ValueError(f"cannot parse switch: {rhs}")
        val_vid = int(m.group(1))
        def_blk = int(m.group(2))
        cases_str = m.group(3).strip()
        cases: List[Tuple[int, int]] = []
        if cases_str:
            for item in cases_str.split(","):
                cm = re.match(r"^\s*(\d+)\s*->\s*bb(\d+)\s*$", item)
                if not cm:
                    raise ValueError(f"cannot parse switch case '{item}' in '{rhs}'")
                cases.append((int(cm.group(1)), int(cm.group(2))))
        return Inst(
            vid=vid, ty=ty, op="switch",
            args=[val_vid],
            targets=[def_blk],
            switch_cases=cases,
            raw=rhs,
        )
    if rhs.startswith("const "):
        return Inst(vid=vid, ty=ty, op="const", const_val=int(rhs[6:].strip()), raw=rhs)
    if rhs.startswith("fconst "):
        return Inst(vid=vid, ty=ty, op="fconst", raw=rhs)
    if rhs.startswith("vconst "):
        return Inst(vid=vid, ty=ty, op="vconst", raw=rhs)
    if rhs.startswith("param "):
        m = re.match(r"^param\s+#(\d+)$", rhs)
        if not m:
            raise ValueError(f"cannot parse param: {rhs}")
        return Inst(vid=vid, ty=ty, op="param", param_idx=int(m.group(1)), raw=rhs)
    if rhs.startswith("slot_addr "):
        m = re.match(r"^slot_addr\s+s(\d+)$", rhs)
        if not m:
            raise ValueError(f"cannot parse slot_addr: {rhs}")
        return Inst(vid=vid, ty=ty, op="slot_addr", slot_id=int(m.group(1)), raw=rhs)
    if rhs.startswith("global_addr "):
        return Inst(vid=vid, ty=ty, op="global_addr", raw=rhs)
    if rhs.startswith("tls_addr "):
        return Inst(vid=vid, ty=ty, op="tls_addr", raw=rhs)
    if rhs.startswith("icmp."):
        m = re.match(r"^icmp\.([a-z]+)\s+%v(\d+),\s+%v(\d+)$", rhs)
        if not m:
            raise ValueError(f"cannot parse icmp: {rhs}")
        return Inst(
            vid=vid, ty=ty, op="icmp", subop=m.group(1),
            args=[int(m.group(2)), int(m.group(3))], raw=rhs,
        )
    if rhs.startswith("fcmp."):
        return Inst(vid=vid, ty=ty, op="fcmp", raw=rhs)
    if rhs.startswith("load "):
        m = re.match(r"^load\s+\[%v(\d+)\]\s+align=(\d+)\s+reg=(\d+)$", rhs)
        if not m:
            raise ValueError(f"cannot parse load: {rhs}")
        return Inst(
            vid=vid, ty=ty, op="load",
            args=[int(m.group(1))], align=int(m.group(2)), reg=int(m.group(3)), raw=rhs,
        )
    if rhs.startswith("store "):
        m = re.match(r"^store\s+\[%v(\d+)\],\s+%v(\d+)\s+align=(\d+)\s+reg=(\d+)$", rhs)
        if not m:
            raise ValueError(f"cannot parse store: {rhs}")
        return Inst(
            vid=vid, ty=ty, op="store",
            args=[int(m.group(1)), int(m.group(2))],
            align=int(m.group(3)), reg=int(m.group(4)), raw=rhs,
        )
    if rhs.startswith("intr."):
        m = re.match(r"^intr\.([a-z0-9_]+)\((.*)\)$", rhs)
        if not m:
            raise ValueError(f"cannot parse intr: {rhs}")
        vids = [int(x) for x in VID_RE.findall(m.group(2))]
        return Inst(vid=vid, ty=ty, op="intr", subop=m.group(1), args=vids, raw=rhs)
    if rhs.startswith("extract_result "):
        m = re.match(r"^extract_result\s+%v(\d+),\s+#(\d+)$", rhs)
        if not m:
            raise ValueError(f"cannot parse extract_result: {rhs}")
        return Inst(
            vid=vid, ty=ty, op="extract_result",
            args=[int(m.group(1))], extract_idx=int(m.group(2)), raw=rhs,
        )
    if rhs == "phi" or rhs.startswith("phi "):
        pairs = [(int(b), int(v)) for b, v in re.findall(r"\[bb(\d+):\s+%v(\d+)\]", rhs)]
        return Inst(vid=vid, ty=ty, op="phi", phi_in=pairs, raw=rhs)
    if rhs.startswith("select "):
        m = re.match(r"^select\s+%v(\d+),\s+%v(\d+),\s+%v(\d+)$", rhs)
        if not m:
            raise ValueError(f"cannot parse select: {rhs}")
        return Inst(
            vid=vid, ty=ty, op="select",
            args=[int(m.group(1)), int(m.group(2)), int(m.group(3))], raw=rhs,
        )
    if rhs.startswith("call ") or rhs.startswith("tail_call ") or rhs.startswith("indirect_call "):
        op = rhs.split()[0]
        return Inst(vid=vid, ty=ty, op=op, raw=rhs)
    if rhs.startswith("atomic_rmw.") or rhs.startswith("cmpxchg ") or rhs.startswith("fence "):
        op = rhs.split(".")[0].split()[0]
        return Inst(vid=vid, ty=ty, op=op, raw=rhs)

    # Generic binary / unary / vector ops
    parts = rhs.split(None, 1)
    op = parts[0]
    rest = parts[1] if len(parts) > 1 else ""
    vids = [int(x) for x in VID_RE.findall(rest)]
    return Inst(vid=vid, ty=ty, op=op, args=vids, raw=rhs)


def parse_func_dumps(text: str) -> Dict[str, FuncIR]:
    funcs: Dict[str, FuncIR] = {}
    lines = text.splitlines()
    i = 0
    n = len(lines)
    while i < n:
        line = lines[i].strip()
        if not line or not line.startswith("func "):
            i += 1
            continue
        m = FUNC_HDR_RE.match(line)
        if not m:
            raise ValueError(f"Malformed func header: {line}")
        attrs = m.group("attrs").split()
        name = m.group("name").strip()
        params_raw = m.group("params").strip()
        param_tys: List[str] = []
        is_vararg = False
        if params_raw:
            for pt in params_raw.split(","):
                pt = pt.strip()
                if pt == "...":
                    is_vararg = True
                elif pt:
                    param_tys.append(pt)
        ret_tys = parse_ret_tys(m.group("ret"))
        has_loops_flag = "loops" in attrs

        slots: Dict[int, Slot] = {}
        blocks: Dict[int, Block] = {}
        inst_by_vid: Dict[int, Inst] = {}
        cur_blk: Optional[Block] = None
        raw_lines = [lines[i]]
        i += 1

        while i < n:
            raw_line = lines[i]
            raw_lines.append(raw_line)
            s = raw_line.strip()
            i += 1
            if s == "}":
                break
            if not s:
                continue
            sm = SLOT_RE.match(s)
            if sm:
                sid = int(sm.group("id"))
                slots[sid] = Slot(
                    slot_id=sid,
                    size=int(sm.group("size")),
                    align=int(sm.group("align")),
                    reg=int(sm.group("reg")),
                )
                continue
            bm = BLK_RE.match(s)
            if bm:
                bid = int(bm.group("id"))
                tags = bm.group("tags") or ""
                cur_blk = Block(
                    blk_id=bid,
                    is_loop_hdr="[loop_hdr]" in tags,
                    is_cold="[cold]" in tags,
                )
                blocks[bid] = cur_blk
                continue
            if cur_blk is None:
                raise ValueError(f"Instruction outside block in @{name}: {s}")
            dm = DEF_RE.match(s)
            if dm:
                vid = int(dm.group("vid"))
                ty = dm.group("ty")
                inst = parse_inst_rhs(vid, ty, dm.group("rhs"))
                inst_by_vid[vid] = inst
            else:
                inst = parse_inst_rhs(None, "void", s)
            cur_blk.insts.append(inst)

        funcs[name] = FuncIR(
            name=name,
            param_tys=param_tys,
            ret_tys=ret_tys,
            is_vararg=is_vararg,
            has_loops_flag=has_loops_flag,
            slots=slots,
            blocks=blocks,
            inst_by_vid=inst_by_vid,
            raw_text="\n".join(raw_lines),
        )
    return funcs


def run_dump_opt_ir(oxozone: str, ll_path: str, opt_level: int = 3) -> Tuple[Dict[str, FuncIR], Dict[str, FuncIR]]:
    cmd = [oxozone, "--dump-opt-ir", f"-O{opt_level}", ll_path]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    if proc.returncode != 0:
        raise RuntimeError(f"oxozone --dump-opt-ir failed (rc={proc.returncode}): {proc.stderr.strip()}")
    out = proc.stdout
    m_before = "=== OZOIR BEFORE ===\n"
    m_after = "=== OZOIR AFTER ===\n"
    if m_before not in out or m_after not in out:
        raise RuntimeError(f"Missing BEFORE/AFTER markers in oxozone output:\n{out[:500]}")
    before_txt = out.split(m_before, 1)[1].split(m_after, 1)[0]
    after_txt = out.split(m_after, 1)[1]
    return parse_func_dumps(before_txt), parse_func_dumps(after_txt)


# ============================================================================
# 2. CFG Reachability, Acyclicity, and Escaped-Slot Analysis
# ============================================================================

def block_succs(blk: Block) -> List[int]:
    if not blk.insts:
        return []
    term = blk.insts[-1]
    if term.op == "br":
        return list(term.targets)
    if term.op == "cond_br":
        t0, t1 = term.targets
        return [t0] if t0 == t1 else [t0, t1]
    if term.op == "switch":
        seen: Set[int] = set()
        out: List[int] = []
        for t in [term.targets[0]] + [blk_t for _, blk_t in term.switch_cases]:
            if t not in seen:
                seen.add(t)
                out.append(t)
        return out
    return []


def compute_dag_topo(func: FuncIR) -> Optional[Tuple[List[int], Dict[int, List[int]]]]:
    """
    Returns (topo_order, preds_map) for all blocks reachable from bb0,
    or None if the reachable CFG contains a cycle (backedge / loop).
    """
    if 0 not in func.blocks:
        return None
    reachable: Set[int] = set()
    stack = [0]
    while stack:
        b = stack.pop()
        if b in reachable or b not in func.blocks:
            continue
        reachable.add(b)
        for s in block_succs(func.blocks[b]):
            if s not in reachable:
                stack.append(s)

    indeg: Dict[int, int] = {b: 0 for b in reachable}
    preds: Dict[int, List[int]] = {b: [] for b in reachable}
    for b in reachable:
        for s in block_succs(func.blocks[b]):
            if s in reachable:
                indeg[s] += 1
                preds[s].append(b)

    ready = [b for b in sorted(reachable) if indeg[b] == 0]
    topo: List[int] = []
    while ready:
        b = ready.pop(0)
        topo.append(b)
        for s in block_succs(func.blocks[b]):
            if s in reachable:
                indeg[s] -= 1
                if indeg[s] == 0:
                    ready.append(s)
        ready.sort()

    if len(topo) != len(reachable):
        return None
    return topo, preds


SUPPORTED_BINARY_OPS = {
    "add", "sub", "mul", "umulhi", "smulhi",
    "udiv", "sdiv", "urem", "srem",
    "and", "or", "xor", "shl", "lshr", "ashr",
    "ptr_add",
}

SUPPORTED_UNARY_OPS = {
    "trunc", "zext", "sext", "bitcast", "ptrtoint", "inttoptr",
}

SUPPORTED_PURE_INTRS = {
    "ctlz", "cttz", "ctpop", "bswap", "fshl", "fshr",
    "uadd_ovf", "sadd_ovf", "usub_ovf", "ssub_ovf", "umul_ovf", "smul_ovf",
}

OVF_INTRS = {
    "uadd_ovf", "sadd_ovf", "usub_ovf", "ssub_ovf", "umul_ovf", "smul_ovf",
}


def analyze_support_and_slots(func: FuncIR, topo: List[int]) -> Tuple[Optional[str], Set[int], Set[int], bool, bool]:
    """
    Checks that all reachable instructions & types are supported.
    Returns (unsupported_reason_or_None, slot_derived_vids, escaped_slots, has_ext_store, uses_mem).
    """
    if func.is_vararg:
        return "vararg", set(), set(), False, False
    for t in func.param_tys:
        if t not in TY_BITS:
            return f"param_ty:{t}", set(), set(), False, False
    for t in func.ret_tys:
        if t not in TY_BITS:
            return f"ret_ty:{t}", set(), set(), False, False

    # Propagate which SSA vids are purely derived from a specific local slot
    vid_slot: Dict[int, int] = {}
    escaped_slots: Set[int] = set()
    has_ext_store = False
    uses_mem = False

    # Pass 1: validate ops & types and identify direct slot derivations
    for bid in topo:
        blk = func.blocks[bid]
        for inst in blk.insts:
            if inst.ty != "void" and inst.ty not in TY_BITS:
                return f"inst_ty:{inst.ty}({inst.op})", set(), set(), False, False
            op = inst.op
            if op in ("const", "param", "slot_addr", "icmp", "select", "phi",
                      "load", "store", "br", "cond_br", "switch", "ret", "unreachable"):
                if op in ("load", "store"):
                    uses_mem = True
            elif op in SUPPORTED_BINARY_OPS or op in SUPPORTED_UNARY_OPS:
                pass
            elif op == "extract_result":
                if inst.extract_idx not in (0, 1):
                    return f"extract_idx:{inst.extract_idx}", set(), set(), False, False
                prod = func.inst_by_vid.get(inst.args[0])
                if prod is None or prod.op != "intr" or prod.subop not in OVF_INTRS:
                    return f"extract_from:{prod.op if prod else 'none'}", set(), set(), False, False
            elif op == "intr":
                sname = inst.subop or ""
                if sname in SUPPORTED_PURE_INTRS or sname in ("assume", "lifetime_start", "lifetime_end"):
                    pass
                elif sname in ("memcpy", "memset"):
                    uses_mem = True
                    if len(inst.args) < 3:
                        return f"intr_arity:{sname}", set(), set(), False, False
                    len_inst = func.inst_by_vid.get(inst.args[2])
                    if len_inst is None or len_inst.op != "const" or len_inst.const_val is None:
                        return f"nonconst_{sname}", set(), set(), False, False
                    if len_inst.const_val > 128:
                        return f"large_{sname}:{len_inst.const_val}", set(), set(), False, False
                else:
                    return f"intr:{sname}", set(), set(), False, False
            else:
                return f"op:{op}", set(), set(), False, False

            if op == "slot_addr" and inst.vid is not None and inst.slot_id is not None:
                vid_slot[inst.vid] = inst.slot_id
            elif op == "ptr_add" and inst.vid is not None:
                if inst.args[0] in vid_slot:
                    vid_slot[inst.vid] = vid_slot[inst.args[0]]
            elif op == "bitcast" and inst.vid is not None and inst.ty == "ptr":
                if inst.args[0] in vid_slot:
                    vid_slot[inst.vid] = vid_slot[inst.args[0]]

    # Pass 2: check how slot-derived pointers are used (escape detection)
    for bid in topo:
        blk = func.blocks[bid]
        for inst in blk.insts:
            op = inst.op
            if op == "store":
                ptr_v, val_v = inst.args
                if val_v in vid_slot:
                    return "slot_addr_stored", set(), set(), False, False
                if ptr_v not in vid_slot:
                    has_ext_store = True
            elif op == "intr" and inst.subop in ("memcpy", "memset"):
                if inst.args[0] not in vid_slot:
                    has_ext_store = True
            elif op == "ret":
                for rv in inst.args:
                    if rv in vid_slot:
                        return "slot_addr_returned", set(), set(), False, False
            elif op == "ptrtoint":
                if inst.args[0] in vid_slot:
                    return "slot_addr_ptrtoint", set(), set(), False, False
            elif op in ("select", "phi"):
                vals = inst.args[1:] if op == "select" else [v for _, v in inst.phi_in]
                for v in vals:
                    if v in vid_slot:
                        escaped_slots.add(vid_slot[v])
            elif op == "icmp":
                a, b = inst.args
                if a in vid_slot or b in vid_slot:
                    # Comparing a slot address with a non-slot address or different slot can depend on layout
                    if a in vid_slot and b in vid_slot and vid_slot[a] == vid_slot[b]:
                        pass
                    else:
                        return "slot_addr_icmp", set(), set(), False, False

    return None, set(vid_slot.keys()), escaped_slots, has_ext_store, uses_mem


# ============================================================================
# 3. Exact Bitvector + Memory-Array SMT-LIB2 Encoder
# ============================================================================

SLOT_REGION_LO = 0x4000_0000_0000_0000
SLOT_REGION_HI = 0x5000_0000_0000_0000


def bv_lit(val: int, bits: int) -> str:
    masked = val & ((1 << bits) - 1)
    return f"(_ bv{masked} {bits})"


def smt_and(terms: List[str]) -> str:
    if not terms:
        return "true"
    if len(terms) == 1:
        return terms[0]
    return "(and " + " ".join(terms) + ")"


def smt_or(terms: List[str]) -> str:
    if not terms:
        return "false"
    if len(terms) == 1:
        return terms[0]
    return "(or " + " ".join(terms) + ")"


def encode_ctlz(x: str, w: int) -> str:
    expr = bv_lit(w, w)
    for bit_idx in range(w):
        res = bv_lit(w - 1 - bit_idx, w)
        expr = f"(ite (= ((_ extract {bit_idx} {bit_idx}) {x}) #b1) {res} {expr})"
    return expr


def encode_cttz(x: str, w: int) -> str:
    expr = bv_lit(w, w)
    for bit_idx in range(w - 1, -1, -1):
        res = bv_lit(bit_idx, w)
        expr = f"(ite (= ((_ extract {bit_idx} {bit_idx}) {x}) #b1) {res} {expr})"
    return expr


def encode_ctpop(x: str, w: int) -> str:
    if w == 1:
        return x
    bits = [f"((_ zero_extend {w - 1}) ((_ extract {i} {i}) {x}))" for i in range(w)]
    acc = bits[0]
    for b in bits[1:]:
        acc = f"(bvadd {acc} {b})"
    return acc


def encode_bswap(x: str, w: int) -> str:
    if w <= 8:
        return x
    nbytes = w // 8
    parts = [f"((_ extract {8 * k + 7} {8 * k}) {x})" for k in range(nbytes)]
    # Reverse byte order: MSB becomes byte 0, LSB becomes byte nbytes-1
    expr = parts[-1]
    for p in reversed(parts[:-1]):
        expr = f"(concat {p} {expr})"
    return expr


def encode_funnel_shift(is_left: bool, a: str, b: str, s: str, w: int) -> str:
    cat = f"(concat {a} {b})"
    sh = f"((_ zero_extend {w}) (bvand {s} {bv_lit(w - 1, w)}))"
    if is_left:
        return f"((_ extract {2 * w - 1} {w}) (bvshl {cat} {sh}))"
    return f"((_ extract {w - 1} 0) (bvlshr {cat} {sh}))"


def encode_shift(op: str, lhs: str, rhs: str, w: int) -> str:
    """
    AArch64-faithful total shift semantics for all bitwidths:
    identical to exact LLVM shift whenever rhs < w, and total (no spurious UB)
    if speculatively hoisted by if_convert and discarded by select!
    """
    if w in (32, 64):
        sh = f"(bvand {rhs} {bv_lit(w - 1, w)})"
        if op == "shl":
            return f"(bvshl {lhs} {sh})"
        if op == "lshr":
            return f"(bvlshr {lhs} {sh})"
        return f"(bvashr {lhs} {sh})"
    # Narrow ints (1, 8, 16) execute in 32-bit W registers on AArch64
    ext = 32 - w
    sh32 = f"(bvand ((_ zero_extend {ext}) {rhs}) {bv_lit(31, 32)})"
    if op == "ashr":
        lhs32 = f"((_ sign_extend {ext}) {lhs})"
        shifted = f"(bvashr {lhs32} {sh32})"
    elif op == "lshr":
        lhs32 = f"((_ zero_extend {ext}) {lhs})"
        shifted = f"(bvlshr {lhs32} {sh32})"
    else:
        lhs32 = f"((_ zero_extend {ext}) {lhs})"
        shifted = f"(bvshl {lhs32} {sh32})"
    return f"((_ extract {w - 1} 0) {shifted})"


def encode_icmp(pred: str, a: str, b: str) -> str:
    cmp_map = {
        "eq": f"(= {a} {b})",
        "ne": f"(distinct {a} {b})",
        "ult": f"(bvult {a} {b})",
        "ule": f"(bvule {a} {b})",
        "ugt": f"(bvugt {a} {b})",
        "uge": f"(bvuge {a} {b})",
        "slt": f"(bvslt {a} {b})",
        "sle": f"(bvsle {a} {b})",
        "sgt": f"(bvsgt {a} {b})",
        "sge": f"(bvsge {a} {b})",
    }
    return f"(ite {cmp_map[pred]} #b1 #b0)"


@dataclasses.dataclass
class EncodedFunc:
    ret_reached: str
    ret_vals: List[str]
    mem_ext_exit: str
    ub_conds: List[str]
    pre_ext_ptr_conds: List[str]
    has_ext_store: bool


class SmtBuilder:
    def __init__(self, logic: str = "QF_ABV") -> None:
        self.lines: List[str] = [
            f"(set-logic {logic})",
            "(set-option :produce-models true)",
        ]
        self._tmp_id = 0

    def emit(self, line: str) -> None:
        self.lines.append(line)

    def fresh(self, prefix: str, sort: str, expr: Optional[str] = None) -> str:
        self._tmp_id += 1
        name = f"{prefix}_{self._tmp_id}"
        self.emit(f"(declare-const {name} {sort})")
        if expr is not None:
            self.emit(f"(assert (= {name} {expr}))")
        return name

    def bind(self, name: str, sort: str, expr: str) -> str:
        self.emit(f"(declare-const {name} {sort})")
        self.emit(f"(assert (= {name} {expr}))")
        return name


def encode_func_smt(
    sb: SmtBuilder,
    prefix: str,
    func: FuncIR,
    topo: List[int],
    preds: Dict[int, List[int]],
    slot_derived: Set[int],
    escaped_slots: Set[int],
    has_ext_store: bool,
    uses_mem: bool,
    param_vars: List[str],
    mem_ext_init: str,
    is_before: bool,
) -> EncodedFunc:
    mem_sort = "(Array (_ BitVec 64) (_ BitVec 8))"
    mem_local_init = (
        sb.fresh(f"{prefix}_mem_loc0", mem_sort, f"((as const {mem_sort}) #x00)")
        if uses_mem
        else ""
    )

    # Assign disjoint base addresses for each local stack slot in [SLOT_REGION_LO, SLOT_REGION_HI)
    slot_bases: Dict[int, int] = {}
    cur_slot_addr = SLOT_REGION_LO + 0x10000
    for sid in sorted(func.slots.keys()):
        slot_bases[sid] = cur_slot_addr
        sz = max(func.slots[sid].size, 1)
        stride = ((sz + 0xFFFF) // 0x10000) * 0x10000 + 0x10000
        cur_slot_addr += stride

    def is_local_addr_expr(addr: str) -> str:
        return f"(and (bvuge {addr} {bv_lit(SLOT_REGION_LO, 64)}) (bvult {addr} {bv_lit(SLOT_REGION_HI, 64)}))"

    def read_byte(mem_loc: str, mem_ext: str, addr: str, ptr_is_slot: bool) -> str:
        if ptr_is_slot:
            return f"(select {mem_loc} {addr})"
        if not escaped_slots:
            return f"(select {mem_ext} {addr})"
        return f"(ite {is_local_addr_expr(addr)} (select {mem_loc} {addr}) (select {mem_ext} {addr}))"

    def write_byte(mem_loc: str, mem_ext: str, addr: str, byte_val: str, ptr_is_slot: bool) -> Tuple[str, str]:
        if ptr_is_slot:
            new_loc = sb.fresh(f"{prefix}_ml", mem_sort, f"(store {mem_loc} {addr} {byte_val})")
            return new_loc, mem_ext
        if not escaped_slots:
            new_ext = sb.fresh(f"{prefix}_me", mem_sort, f"(store {mem_ext} {addr} {byte_val})")
            return mem_loc, new_ext
        cond = is_local_addr_expr(addr)
        new_loc = sb.fresh(f"{prefix}_ml", mem_sort, f"(ite {cond} (store {mem_loc} {addr} {byte_val}) {mem_loc})")
        new_ext = sb.fresh(f"{prefix}_me", mem_sort, f"(ite {cond} {mem_ext} (store {mem_ext} {addr} {byte_val}))")
        return new_loc, new_ext

    reach_var: Dict[int, str] = {}
    edge_var: Dict[Tuple[int, int], str] = {}
    mem_loc_out: Dict[int, str] = {}
    mem_ext_out: Dict[int, str] = {}
    val_var: Dict[int, str] = {}
    ovf_flag_var: Dict[int, str] = {}

    ub_conds: List[str] = []
    pre_ext_ptr_conds: List[str] = []

    ret_entries: List[Tuple[str, List[str], str]] = []  # (reach_blk, [ret_v...], mem_ext_at_ret)

    for bid in topo:
        blk = func.blocks[bid]
        if bid == 0:
            r_b = sb.bind(f"{prefix}_reach_b0", "Bool", "true")
            cur_loc = mem_local_init
            cur_ext = mem_ext_init
        else:
            in_preds = [p for p in preds[bid] if (p, bid) in edge_var]
            r_b = sb.bind(f"{prefix}_reach_b{bid}", "Bool", smt_or([edge_var[(p, bid)] for p in in_preds]))
            if not uses_mem:
                cur_loc = ""
                cur_ext = ""
            elif len(in_preds) == 1:
                cur_loc = mem_loc_out[in_preds[0]]
                cur_ext = mem_ext_out[in_preds[0]]
            else:
                loc_expr = mem_loc_out[in_preds[-1]]
                ext_expr = mem_ext_out[in_preds[-1]]
                for p in reversed(in_preds[:-1]):
                    e = edge_var[(p, bid)]
                    loc_expr = f"(ite {e} {mem_loc_out[p]} {loc_expr})"
                    ext_expr = f"(ite {e} {mem_ext_out[p]} {ext_expr})"
                cur_loc = sb.fresh(f"{prefix}_ml_in_b{bid}", mem_sort, loc_expr)
                cur_ext = sb.fresh(f"{prefix}_me_in_b{bid}", mem_sort, ext_expr)
        reach_var[bid] = r_b

        for inst in blk.insts:
            op = inst.op
            vname = f"{prefix}_v{inst.vid}" if inst.vid is not None else ""
            w = TY_BITS.get(inst.ty, 0)
            sort = f"(_ BitVec {w})" if w > 0 else ""

            if op == "param":
                assert inst.vid is not None and inst.param_idx is not None
                val_var[inst.vid] = param_vars[inst.param_idx]

            elif op == "const":
                assert inst.vid is not None and inst.const_val is not None
                val_var[inst.vid] = bv_lit(inst.const_val, w)

            elif op == "slot_addr":
                assert inst.vid is not None and inst.slot_id is not None
                val_var[inst.vid] = bv_lit(slot_bases[inst.slot_id], 64)

            elif op == "phi":
                assert inst.vid is not None
                # Filter to reachable predecessors present in edge_var, deduplicating by pred block
                live_pairs: List[Tuple[int, int]] = []
                seen_p: Dict[int, int] = {}
                for pb, pv in inst.phi_in:
                    if (pb, bid) in edge_var and pv in val_var:
                        if pb in seen_p:
                            if seen_p[pb] != pv:
                                raise ValueError(f"Conflicting duplicate phi predecessor bb{pb} in bb{bid}")
                            continue
                        seen_p[pb] = pv
                        live_pairs.append((pb, pv))
                if not live_pairs:
                    # Unreachable/degenerate phi
                    expr = bv_lit(0, w)
                elif len(live_pairs) == 1:
                    expr = val_var[live_pairs[0][1]]
                else:
                    expr = val_var[live_pairs[-1][1]]
                    for pb, pv in reversed(live_pairs[:-1]):
                        expr = f"(ite {edge_var[(pb, bid)]} {val_var[pv]} {expr})"
                val_var[inst.vid] = sb.bind(vname, sort, expr)

            elif op == "select":
                assert inst.vid is not None
                c = val_var[inst.args[0]]
                tv = val_var[inst.args[1]]
                fv = val_var[inst.args[2]]
                val_var[inst.vid] = sb.bind(vname, sort, f"(ite (= {c} #b1) {tv} {fv})")

            elif op == "icmp":
                assert inst.vid is not None and inst.subop is not None
                a = val_var[inst.args[0]]
                b = val_var[inst.args[1]]
                val_var[inst.vid] = sb.bind(vname, "(_ BitVec 1)", encode_icmp(inst.subop, a, b))

            elif op in SUPPORTED_BINARY_OPS:
                assert inst.vid is not None
                a = val_var[inst.args[0]]
                b = val_var[inst.args[1]]
                if op == "add" or op == "ptr_add":
                    if op == "ptr_add":
                        off_ty = func.inst_by_vid[inst.args[1]].ty
                        off_w = TY_BITS[off_ty]
                        b_ext = b if off_w == 64 else f"((_ sign_extend {64 - off_w}) {b})"
                        expr = f"(bvadd {a} {b_ext})"
                    else:
                        expr = f"(bvadd {a} {b})"
                elif op == "sub":
                    expr = f"(bvsub {a} {b})"
                elif op == "mul":
                    expr = f"(bvmul {a} {b})"
                elif op == "umulhi":
                    expr = f"((_ extract 127 64) (bvmul ((_ zero_extend 64) {a}) ((_ zero_extend 64) {b})))"
                elif op == "smulhi":
                    expr = f"((_ extract 127 64) (bvmul ((_ sign_extend 64) {a}) ((_ sign_extend 64) {b})))"
                elif op == "and":
                    expr = f"(bvand {a} {b})"
                elif op == "or":
                    expr = f"(bvor {a} {b})"
                elif op == "xor":
                    expr = f"(bvxor {a} {b})"
                elif op in ("udiv", "urem"):
                    ub_conds.append(f"(and {r_b} (= {b} {bv_lit(0, w)}))")
                    expr = f"(bvudiv {a} {b})" if op == "udiv" else f"(bvurem {a} {b})"
                elif op in ("sdiv", "srem"):
                    smin = bv_lit(1 << (w - 1), w)
                    neg1 = bv_lit((1 << w) - 1, w)
                    ub_conds.append(f"(and {r_b} (or (= {b} {bv_lit(0, w)}) (and (= {a} {smin}) (= {b} {neg1}))))")
                    expr = f"(bvsdiv {a} {b})" if op == "sdiv" else f"(bvsrem {a} {b})"
                elif op in ("shl", "lshr", "ashr"):
                    if is_before:
                        ub_conds.append(f"(and {r_b} (bvuge {b} {bv_lit(w, w)}))")
                    expr = encode_shift(op, a, b, w)
                else:
                    raise ValueError(f"Unhandled binary op {op}")
                val_var[inst.vid] = sb.bind(vname, sort, expr)

            elif op in SUPPORTED_UNARY_OPS:
                assert inst.vid is not None
                src_vid = inst.args[0]
                src_v = val_var[src_vid]
                src_w = TY_BITS[func.inst_by_vid[src_vid].ty]
                if op == "trunc":
                    expr = src_v if w == src_w else f"((_ extract {w - 1} 0) {src_v})"
                elif op == "zext":
                    expr = src_v if w == src_w else f"((_ zero_extend {w - src_w}) {src_v})"
                elif op == "sext":
                    expr = src_v if w == src_w else f"((_ sign_extend {w - src_w}) {src_v})"
                else:  # bitcast, ptrtoint, inttoptr
                    if w == src_w:
                        expr = src_v
                    elif w < src_w:
                        expr = f"((_ extract {w - 1} 0) {src_v})"
                    else:
                        expr = f"((_ zero_extend {w - src_w}) {src_v})"
                val_var[inst.vid] = sb.bind(vname, sort, expr)

            elif op == "intr":
                sname = inst.subop or ""
                if sname in ("lifetime_start", "lifetime_end"):
                    pass
                elif sname == "assume":
                    cond_v = val_var[inst.args[0]]
                    ub_conds.append(f"(and {r_b} (= {cond_v} #b0))")
                elif sname == "ctlz":
                    assert inst.vid is not None
                    val_var[inst.vid] = sb.bind(vname, sort, encode_ctlz(val_var[inst.args[0]], w))
                elif sname == "cttz":
                    assert inst.vid is not None
                    val_var[inst.vid] = sb.bind(vname, sort, encode_cttz(val_var[inst.args[0]], w))
                elif sname == "ctpop":
                    assert inst.vid is not None
                    val_var[inst.vid] = sb.bind(vname, sort, encode_ctpop(val_var[inst.args[0]], w))
                elif sname == "bswap":
                    assert inst.vid is not None
                    val_var[inst.vid] = sb.bind(vname, sort, encode_bswap(val_var[inst.args[0]], w))
                elif sname == "fshl":
                    assert inst.vid is not None
                    val_var[inst.vid] = sb.bind(
                        vname, sort,
                        encode_funnel_shift(True, val_var[inst.args[0]], val_var[inst.args[1]], val_var[inst.args[2]], w),
                    )
                elif sname == "fshr":
                    assert inst.vid is not None
                    val_var[inst.vid] = sb.bind(
                        vname, sort,
                        encode_funnel_shift(False, val_var[inst.args[0]], val_var[inst.args[1]], val_var[inst.args[2]], w),
                    )
                elif sname in OVF_INTRS:
                    assert inst.vid is not None
                    a = val_var[inst.args[0]]
                    b = val_var[inst.args[1]]
                    if sname == "uadd_ovf":
                        val_var[inst.vid] = sb.bind(vname, sort, f"(bvadd {a} {b})")
                        ext_sum = f"(bvadd ((_ zero_extend 1) {a}) ((_ zero_extend 1) {b}))"
                        ovf_expr = f"((_ extract {w} {w}) {ext_sum})"
                    elif sname == "sadd_ovf":
                        val_var[inst.vid] = sb.bind(vname, sort, f"(bvadd {a} {b})")
                        ext_sum = sb.fresh(f"{prefix}_sadd_ext", f"(_ BitVec {w + 1})",
                                           f"(bvadd ((_ sign_extend 1) {a}) ((_ sign_extend 1) {b}))")
                        ovf_expr = f"(ite (distinct ((_ extract {w} {w}) {ext_sum}) ((_ extract {w - 1} {w - 1}) {ext_sum})) #b1 #b0)"
                    elif sname == "usub_ovf":
                        val_var[inst.vid] = sb.bind(vname, sort, f"(bvsub {a} {b})")
                        ovf_expr = f"(ite (bvult {a} {b}) #b1 #b0)"
                    elif sname == "ssub_ovf":
                        val_var[inst.vid] = sb.bind(vname, sort, f"(bvsub {a} {b})")
                        ext_diff = sb.fresh(f"{prefix}_ssub_ext", f"(_ BitVec {w + 1})",
                                            f"(bvsub ((_ sign_extend 1) {a}) ((_ sign_extend 1) {b}))")
                        ovf_expr = f"(ite (distinct ((_ extract {w} {w}) {ext_diff}) ((_ extract {w - 1} {w - 1}) {ext_diff})) #b1 #b0)"
                    elif sname == "umul_ovf":
                        val_var[inst.vid] = sb.bind(vname, sort, f"(bvmul {a} {b})")
                        prod = sb.fresh(f"{prefix}_umul_ext", f"(_ BitVec {2 * w})",
                                        f"(bvmul ((_ zero_extend {w}) {a}) ((_ zero_extend {w}) {b}))")
                        ovf_expr = f"(ite (distinct ((_ extract {2 * w - 1} {w}) {prod}) {bv_lit(0, w)}) #b1 #b0)"
                    elif sname == "smul_ovf":
                        val_var[inst.vid] = sb.bind(vname, sort, f"(bvmul {a} {b})")
                        prod = sb.fresh(f"{prefix}_smul_ext", f"(_ BitVec {2 * w})",
                                        f"(bvmul ((_ sign_extend {w}) {a}) ((_ sign_extend {w}) {b}))")
                        ovf_expr = f"(ite (distinct {prod} ((_ sign_extend {w}) ((_ extract {w - 1} 0) {prod}))) #b1 #b0)"
                    else:
                        raise ValueError(sname)
                    ovf_flag_var[inst.vid] = sb.bind(f"{vname}_ovf", "(_ BitVec 1)", ovf_expr)
                elif sname == "memcpy":
                    dst_vid, src_vid, len_vid = inst.args[0], inst.args[1], inst.args[2]
                    nbytes = func.inst_by_vid[len_vid].const_val
                    assert nbytes is not None
                    dst_v = val_var[dst_vid]
                    src_v = val_var[src_vid]
                    dst_slot = dst_vid in slot_derived
                    src_slot = src_vid in slot_derived
                    if is_before and nbytes > 0:
                        if not dst_slot and not escaped_slots:
                            end_a = f"(bvadd {dst_v} {bv_lit(nbytes - 1, 64)})"
                            pre_ext_ptr_conds.append(
                                f"(=> {r_b} (and (bvule {dst_v} {end_a}) (or (bvult {end_a} {bv_lit(SLOT_REGION_LO, 64)}) (bvuge {dst_v} {bv_lit(SLOT_REGION_HI, 64)}))))"
                            )
                        if not src_slot and not escaped_slots:
                            end_a = f"(bvadd {src_v} {bv_lit(nbytes - 1, 64)})"
                            pre_ext_ptr_conds.append(
                                f"(=> {r_b} (and (bvule {src_v} {end_a}) (or (bvult {end_a} {bv_lit(SLOT_REGION_LO, 64)}) (bvuge {src_v} {bv_lit(SLOT_REGION_HI, 64)}))))"
                            )
                    snap_loc, snap_ext = cur_loc, cur_ext
                    for k in range(nbytes):
                        sa = src_v if k == 0 else f"(bvadd {src_v} {bv_lit(k, 64)})"
                        da = dst_v if k == 0 else f"(bvadd {dst_v} {bv_lit(k, 64)})"
                        bval = read_byte(snap_loc, snap_ext, sa, src_slot)
                        cur_loc, cur_ext = write_byte(cur_loc, cur_ext, da, bval, dst_slot)
                elif sname == "memset":
                    dst_vid, byte_vid, len_vid = inst.args[0], inst.args[1], inst.args[2]
                    nbytes = func.inst_by_vid[len_vid].const_val
                    assert nbytes is not None
                    dst_v = val_var[dst_vid]
                    dst_slot = dst_vid in slot_derived
                    bty_w = TY_BITS[func.inst_by_vid[byte_vid].ty]
                    bval = val_var[byte_vid] if bty_w == 8 else (
                        f"((_ extract 7 0) {val_var[byte_vid]})" if bty_w > 8 else f"((_ zero_extend {8 - bty_w}) {val_var[byte_vid]})"
                    )
                    if is_before and nbytes > 0 and not dst_slot and not escaped_slots:
                        end_a = f"(bvadd {dst_v} {bv_lit(nbytes - 1, 64)})"
                        pre_ext_ptr_conds.append(
                            f"(=> {r_b} (and (bvule {dst_v} {end_a}) (or (bvult {end_a} {bv_lit(SLOT_REGION_LO, 64)}) (bvuge {dst_v} {bv_lit(SLOT_REGION_HI, 64)}))))"
                        )
                    for k in range(nbytes):
                        da = dst_v if k == 0 else f"(bvadd {dst_v} {bv_lit(k, 64)})"
                        cur_loc, cur_ext = write_byte(cur_loc, cur_ext, da, bval, dst_slot)
                else:
                    raise ValueError(f"Unhandled intr {sname}")

            elif op == "extract_result":
                assert inst.vid is not None
                prod_vid = inst.args[0]
                if inst.extract_idx == 0:
                    val_var[inst.vid] = sb.bind(vname, sort, val_var[prod_vid])
                else:
                    val_var[inst.vid] = sb.bind(vname, "(_ BitVec 1)", ovf_flag_var[prod_vid])

            elif op == "load":
                assert inst.vid is not None
                ptr_vid = inst.args[0]
                ptr_v = val_var[ptr_vid]
                ptr_slot = ptr_vid in slot_derived
                nbytes = TY_BYTES[inst.ty]
                if is_before and not ptr_slot and not escaped_slots:
                    end_a = ptr_v if nbytes == 1 else f"(bvadd {ptr_v} {bv_lit(nbytes - 1, 64)})"
                    pre_ext_ptr_conds.append(
                        f"(=> {r_b} (and (bvule {ptr_v} {end_a}) (or (bvult {end_a} {bv_lit(SLOT_REGION_LO, 64)}) (bvuge {ptr_v} {bv_lit(SLOT_REGION_HI, 64)}))))"
                    )
                byte_exprs = []
                for k in range(nbytes):
                    addr_k = ptr_v if k == 0 else f"(bvadd {ptr_v} {bv_lit(k, 64)})"
                    byte_exprs.append(read_byte(cur_loc, cur_ext, addr_k, ptr_slot))
                if inst.ty == "bool":
                    expr = f"((_ extract 0 0) {byte_exprs[0]})"
                elif nbytes == 1:
                    expr = byte_exprs[0]
                else:
                    # Little-endian: byte nbytes-1 is MSB, byte 0 is LSB
                    expr = byte_exprs[0]
                    for b_hi in byte_exprs[1:]:
                        expr = f"(concat {b_hi} {expr})"
                val_var[inst.vid] = sb.bind(vname, sort, expr)

            elif op == "store":
                ptr_vid, val_vid = inst.args[0], inst.args[1]
                ptr_v = val_var[ptr_vid]
                v_v = val_var[val_vid]
                v_ty = func.inst_by_vid[val_vid].ty
                ptr_slot = ptr_vid in slot_derived
                nbytes = TY_BYTES[v_ty]
                if is_before and not ptr_slot and not escaped_slots:
                    end_a = ptr_v if nbytes == 1 else f"(bvadd {ptr_v} {bv_lit(nbytes - 1, 64)})"
                    pre_ext_ptr_conds.append(
                        f"(=> {r_b} (and (bvule {ptr_v} {end_a}) (or (bvult {end_a} {bv_lit(SLOT_REGION_LO, 64)}) (bvuge {ptr_v} {bv_lit(SLOT_REGION_HI, 64)}))))"
                    )
                if v_ty == "bool":
                    b0 = f"((_ zero_extend 7) {v_v})"
                    cur_loc, cur_ext = write_byte(cur_loc, cur_ext, ptr_v, b0, ptr_slot)
                else:
                    for k in range(nbytes):
                        addr_k = ptr_v if k == 0 else f"(bvadd {ptr_v} {bv_lit(k, 64)})"
                        bk = v_v if nbytes == 1 else f"((_ extract {8 * k + 7} {8 * k}) {v_v})"
                        cur_loc, cur_ext = write_byte(cur_loc, cur_ext, addr_k, bk, ptr_slot)

            elif op == "br":
                tgt = inst.targets[0]
                edge_var[(bid, tgt)] = sb.bind(f"{prefix}_e_b{bid}_b{tgt}", "Bool", r_b)

            elif op == "cond_br":
                c = val_var[inst.args[0]]
                t_blk, f_blk = inst.targets
                if t_blk == f_blk:
                    edge_var[(bid, t_blk)] = sb.bind(f"{prefix}_e_b{bid}_b{t_blk}", "Bool", r_b)
                else:
                    edge_var[(bid, t_blk)] = sb.bind(
                        f"{prefix}_e_b{bid}_b{t_blk}", "Bool", f"(and {r_b} (= {c} #b1))"
                    )
                    edge_var[(bid, f_blk)] = sb.bind(
                        f"{prefix}_e_b{bid}_b{f_blk}", "Bool", f"(and {r_b} (= {c} #b0))"
                    )

            elif op == "switch":
                sv = val_var[inst.args[0]]
                sw_w = TY_BITS[func.inst_by_vid[inst.args[0]].ty]
                def_blk = inst.targets[0]
                by_tgt: Dict[int, List[str]] = {}
                not_cases: List[str] = []
                for cval, tblk in inst.switch_cases:
                    lit = bv_lit(cval, sw_w)
                    by_tgt.setdefault(tblk, []).append(f"(= {sv} {lit})")
                    not_cases.append(f"(distinct {sv} {lit})")
                by_tgt.setdefault(def_blk, []).append(smt_and(not_cases))
                for tblk, conds in by_tgt.items():
                    edge_var[(bid, tblk)] = sb.bind(
                        f"{prefix}_e_b{bid}_b{tblk}", "Bool", f"(and {r_b} {smt_or(conds)})"
                    )

            elif op == "ret":
                rvals = [val_var[rv] for rv in inst.args]
                ret_entries.append((r_b, rvals, cur_ext))

            elif op == "unreachable":
                ub_conds.append(r_b)

            else:
                raise ValueError(f"Unsupported op during encode: {op}")

        mem_loc_out[bid] = cur_loc
        mem_ext_out[bid] = cur_ext

    # Combine all return sites (mutually exclusive in a DAG!)
    if not ret_entries:
        ret_reached = sb.bind(f"{prefix}_returns", "Bool", "false")
        ret_vals = [bv_lit(0, TY_BITS[t]) for t in func.ret_tys]
        mem_ext_exit = mem_ext_init
    else:
        ret_reached = sb.bind(f"{prefix}_returns", "Bool", smt_or([r for r, _, _ in ret_entries]))
        ret_vals = []
        for ri, rty in enumerate(func.ret_tys):
            rw = TY_BITS[rty]
            expr = ret_entries[-1][1][ri]
            for r_cond, rvs, _ in reversed(ret_entries[:-1]):
                expr = f"(ite {r_cond} {rvs[ri]} {expr})"
            ret_vals.append(sb.bind(f"{prefix}_ret_{ri}", f"(_ BitVec {rw})", expr))
        if uses_mem:
            m_expr = ret_entries[-1][2]
            for r_cond, _, m_ex in reversed(ret_entries[:-1]):
                m_expr = f"(ite {r_cond} {m_ex} {m_expr})"
            mem_ext_exit = sb.fresh(f"{prefix}_mem_ext_exit", mem_sort, m_expr)
        else:
            mem_ext_exit = ""

    return EncodedFunc(
        ret_reached=ret_reached,
        ret_vals=ret_vals,
        mem_ext_exit=mem_ext_exit,
        ub_conds=ub_conds,
        pre_ext_ptr_conds=pre_ext_ptr_conds,
        has_ext_store=has_ext_store,
    )


@dataclasses.dataclass
class TvResult:
    func_name: str
    status: str         # "PROVED", "COUNTEREXAMPLE", "TIMEOUT", "UNSUPPORTED_LOOP", "UNSUPPORTED_OP", "ERROR"
    detail: str = ""
    smt2: str = ""
    model: str = ""
    elapsed_ms: float = 0.0


def verify_function_pair(
    before: FuncIR,
    after: FuncIR,
    z3_path: str = "/opt/homebrew/bin/z3",
    timeout_sec: float = 5.0,
) -> TvResult:
    t0 = time.perf_counter()

    # Check signature match
    if before.param_tys != after.param_tys or before.ret_tys != after.ret_tys:
        return TvResult(
            before.name,
            "COUNTEREXAMPLE",
            detail=f"Signature mismatch: before ({before.param_tys})->{before.ret_tys} vs after ({after.param_tys})->{after.ret_tys}",
            elapsed_ms=(time.perf_counter() - t0) * 1000.0,
        )

    dag_b = compute_dag_topo(before)
    dag_a = compute_dag_topo(after)
    if dag_b is None or dag_a is None:
        return TvResult(
            before.name,
            "UNSUPPORTED_LOOP",
            detail="CFG has backedge/cycle",
            elapsed_ms=(time.perf_counter() - t0) * 1000.0,
        )
    topo_b, preds_b = dag_b
    topo_a, preds_a = dag_a

    unsup_b, sd_b, esc_b, ext_st_b, mem_b = analyze_support_and_slots(before, topo_b)
    if unsup_b is not None:
        return TvResult(before.name, "UNSUPPORTED_OP", detail=f"before:{unsup_b}", elapsed_ms=(time.perf_counter() - t0) * 1000.0)
    unsup_a, sd_a, esc_a, ext_st_a, mem_a = analyze_support_and_slots(after, topo_a)
    if unsup_a is not None:
        return TvResult(before.name, "UNSUPPORTED_OP", detail=f"after:{unsup_a}", elapsed_ms=(time.perf_counter() - t0) * 1000.0)

    uses_mem = mem_b or mem_a
    sb = SmtBuilder(logic="QF_ABV" if uses_mem else "QF_BV")
    param_vars: List[str] = []
    for idx, pty in enumerate(before.param_tys):
        pw = TY_BITS[pty]
        pv = f"p{idx}"
        sb.emit(f"(declare-const {pv} (_ BitVec {pw}))")
        param_vars.append(pv)
        # If any slot escapes, ensure external pointer params don't start inside local slot arena
        if pty == "ptr" and (esc_b or esc_a):
            sb.emit(
                f"(assert (or (bvult {pv} {bv_lit(SLOT_REGION_LO - 0x1000000, 64)}) "
                f"(bvuge {pv} {bv_lit(SLOT_REGION_HI + 0x1000000, 64)})))"
            )

    mem_sort = "(Array (_ BitVec 64) (_ BitVec 8))"
    mem_ext_init = "mem_ext0" if uses_mem else ""
    if uses_mem:
        sb.emit(f"(declare-const {mem_ext_init} {mem_sort})")

    enc_b = encode_func_smt(
        sb, "B", before, topo_b, preds_b, sd_b, esc_b, ext_st_b, uses_mem, param_vars, mem_ext_init, is_before=True
    )
    enc_a = encode_func_smt(
        sb, "A", after, topo_a, preds_a, sd_a, esc_a, ext_st_a, uses_mem, param_vars, mem_ext_init, is_before=False
    )

    # Preconditions: BEFORE has no UB, BEFORE returns, and external memory accesses don't collide with local slot arena
    ub_before = sb.bind("ub_before", "Bool", smt_or(enc_b.ub_conds))
    ub_after = sb.bind("ub_after", "Bool", smt_or(enc_a.ub_conds))
    sb.emit(f"(assert (not {ub_before}))")
    sb.emit(f"(assert {enc_b.ret_reached})")
    for c in enc_b.pre_ext_ptr_conds:
        sb.emit(f"(assert {c})")

    # Bad conditions: AFTER hits UB, AFTER fails to return, return value differs, or external memory differs
    bad_terms: List[str] = [ub_after, f"(not {enc_a.ret_reached})"]
    for rb, ra in zip(enc_b.ret_vals, enc_a.ret_vals):
        bad_terms.append(f"(distinct {rb} {ra})")

    if enc_b.has_ext_store or enc_a.has_ext_store:
        sb.emit("(declare-const probe_addr (_ BitVec 64))")
        sb.emit(
            f"(assert (or (bvult probe_addr {bv_lit(SLOT_REGION_LO, 64)}) "
            f"(bvuge probe_addr {bv_lit(SLOT_REGION_HI, 64)})))"
        )
        bad_terms.append(
            f"(distinct (select {enc_b.mem_ext_exit} probe_addr) (select {enc_a.mem_ext_exit} probe_addr))"
        )

    sb.emit(f"(assert {smt_or(bad_terms)})")
    sb.emit("(check-sat)")
    sb.emit("(get-model)")
    smt2 = "\n".join(sb.lines) + "\n"

    timeout_ms = max(100, int(timeout_sec * 1000))
    try:
        proc = subprocess.run(
            [z3_path, "-smt2", f"-T:{int(max(1, round(timeout_sec)))}", f"-t:{timeout_ms}", "-in"],
            input=smt2,
            capture_output=True,
            text=True,
            timeout=timeout_sec + 2.0,
        )
    except subprocess.TimeoutExpired:
        return TvResult(before.name, "TIMEOUT", detail="subprocess timeout", smt2=smt2, elapsed_ms=(time.perf_counter() - t0) * 1000.0)

    out_lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
    first = out_lines[0] if out_lines else ""
    elapsed = (time.perf_counter() - t0) * 1000.0

    if first == "unsat":
        return TvResult(before.name, "PROVED", smt2=smt2, elapsed_ms=elapsed)
    if first == "sat":
        model_txt = "\n".join(proc.stdout.splitlines()[1:]).strip()
        # Extract key parameter + return values for concise summary
        summary_bits = []
        for pv in param_vars + [f"B_ret_{i}" for i in range(len(before.ret_tys))] + [f"A_ret_{i}" for i in range(len(after.ret_tys))] + ["ub_after", "A_returns", "probe_addr"]:
            mm = re.search(rf"\(define-fun\s+{re.escape(pv)}\s+\(\)\s+[^\n]+\n\s+([^)\n]+)\)", model_txt)
            if mm:
                summary_bits.append(f"{pv}={mm.group(1).strip()}")
        return TvResult(
            before.name,
            "COUNTEREXAMPLE",
            detail=", ".join(summary_bits) if summary_bits else "sat (see model)",
            smt2=smt2,
            model=model_txt,
            elapsed_ms=elapsed,
        )
    if first == "unknown" or "timeout" in proc.stdout.lower():
        return TvResult(before.name, "TIMEOUT", detail=first or "unknown", smt2=smt2, elapsed_ms=elapsed)
    return TvResult(
        before.name,
        "ERROR",
        detail=f"z3 output={proc.stdout[:200]!r} stderr={proc.stderr[:200]!r}",
        smt2=smt2,
        elapsed_ms=elapsed,
    )


# ============================================================================
# 4. Built-in Gnarly Corpus (~28 Functions Targeting Every Optimization Pass)
# ============================================================================

LLVM_HEADER = """\
target datalayout = "e-m:o-i64:64-i128:128-n32:64-S128"
target triple = "arm64-apple-macosx15.0.0"

declare {i64, i1} @llvm.uadd.with.overflow.i64(i64, i64)
declare {i64, i1} @llvm.sadd.with.overflow.i64(i64, i64)
declare {i64, i1} @llvm.usub.with.overflow.i64(i64, i64)
declare {i64, i1} @llvm.ssub.with.overflow.i64(i64, i64)
declare {i64, i1} @llvm.umul.with.overflow.i64(i64, i64)
declare {i64, i1} @llvm.smul.with.overflow.i64(i64, i64)
declare {i32, i1} @llvm.uadd.with.overflow.i32(i32, i32)
declare {i32, i1} @llvm.sadd.with.overflow.i32(i32, i32)
declare {i32, i1} @llvm.usub.with.overflow.i32(i32, i32)
declare {i32, i1} @llvm.ssub.with.overflow.i32(i32, i32)
declare {i32, i1} @llvm.umul.with.overflow.i32(i32, i32)
declare {i32, i1} @llvm.smul.with.overflow.i32(i32, i32)
declare {i8, i1} @llvm.sadd.with.overflow.i8(i8, i8)
declare {i8, i1} @llvm.usub.with.overflow.i8(i8, i8)
declare i64 @llvm.ctlz.i64(i64, i1)
declare i32 @llvm.ctlz.i32(i32, i1)
declare i64 @llvm.cttz.i64(i64, i1)
declare i32 @llvm.cttz.i32(i32, i1)
declare i64 @llvm.ctpop.i64(i64)
declare i32 @llvm.ctpop.i32(i32)
declare i64 @llvm.bswap.i64(i64)
declare i32 @llvm.bswap.i32(i32)
declare i16 @llvm.bswap.i16(i16)
declare i64 @llvm.fshl.i64(i64, i64, i64)
declare i64 @llvm.fshr.i64(i64, i64, i64)
declare i32 @llvm.fshl.i32(i32, i32, i32)
declare i32 @llvm.fshr.i32(i32, i32, i32)
declare void @llvm.memcpy.p0.p0.i64(ptr, ptr, i64, i1)
declare void @llvm.memset.p0.i64(ptr, i8, i64, i1)
declare void @llvm.assume(i1)
declare void @llvm.lifetime.start.p0(i64, ptr)
declare void @llvm.lifetime.end.p0(i64, ptr)
"""

BUILTIN_CORPUS: Dict[str, str] = {
    # 1. Range check And basic + signed/unsigned
    "range_check_and_i64": """
define i64 @range_check_and_i64(i64 %x) {
  %c1 = icmp sge i64 %x, -100
  %c2 = icmp sle i64 %x, 250
  %both = and i1 %c1, %c2
  %r = select i1 %both, i64 11, i64 22
  ret i64 %r
}
""",
    # 2. Range check INT64_MIN / INT64_MAX boundaries (notorious wrap bugs!)
    "range_check_int64_boundaries": """
define i64 @range_check_int64_boundaries(i64 %x, i64 %y) {
  %a1 = icmp sge i64 %x, -9223372036854775808
  %a2 = icmp sle i64 %x, 100
  %ra = and i1 %a1, %a2
  %b1 = icmp sgt i64 %y, -9223372036854775808
  %b2 = icmp slt i64 %y, 9223372036854775807
  %rb = and i1 %b1, %b2
  %c1 = icmp sge i64 %x, -5
  %c2 = icmp sle i64 %x, 9223372036854775807
  %rc = and i1 %c1, %c2
  %za = zext i1 %ra to i64
  %zb = zext i1 %rb to i64
  %zc = zext i1 %rc to i64
  %s1 = shl i64 %zb, 1
  %s2 = shl i64 %zc, 2
  %t0 = or i64 %za, %s1
  %t1 = or i64 %t0, %s2
  ret i64 %t1
}
""",
    # 3. Range check Or (out-of-range) with i32 boundaries
    "range_check_or_i32_boundaries": """
define i32 @range_check_or_i32_boundaries(i32 %x, i32 %y) {
  %a1 = icmp slt i32 %x, -2147483648
  %a2 = icmp sgt i32 %x, 50
  %ra = or i1 %a1, %a2
  %b1 = icmp slt i32 %y, -10
  %b2 = icmp sgt i32 %y, 2147483647
  %rb = or i1 %b1, %b2
  %c1 = icmp ult i32 %x, 10
  %c2 = icmp ugt i32 %x, 4294967295
  %rc = or i1 %c1, %c2
  %d1 = icmp ule i32 %y, 5
  %d2 = icmp uge i32 %y, 100
  %rd = or i1 %d1, %d2
  %za = zext i1 %ra to i32
  %zb = zext i1 %rb to i32
  %zc = zext i1 %rc to i32
  %zd = zext i1 %rd to i32
  %r1 = add i32 %za, %zb
  %r2 = add i32 %zc, %zd
  %r3 = shl i32 %r2, 4
  %res = xor i32 %r1, %r3
  ret i32 %res
}
""",
    # 4. 2-branch CFG signed range check with INT64_MIN/MAX
    "range_check_2branch_cfg_signed": """
define i64 @range_check_2branch_cfg_signed(i64 %x) {
entry:
  %c1 = icmp sge i64 %x, -9223372036854775808
  br i1 %c1, label %check_hi, label %out
check_hi:
  %c2 = icmp sle i64 %x, 9223372036854775807
  br i1 %c2, label %in_range, label %out
in_range:
  %v = add i64 %x, 1
  ret i64 %v
out:
  ret i64 0
}
""",
    # 5. 2-branch CFG strict signed range check (lo = -50, hi = 9223372036854775807)
    "range_check_2branch_cfg_strict": """
define i64 @range_check_2branch_cfg_strict(i64 %x) {
entry:
  %c1 = icmp sgt i64 %x, -50
  br i1 %c1, label %check_hi, label %out
check_hi:
  %c2 = icmp slt i64 %x, 9223372036854775807
  br i1 %c2, label %in_range, label %out
in_range:
  ret i64 7
out:
  ret i64 3
}
""",
    # 6. 2-branch CFG unsigned range check including full-range & empty-range edge cases
    "range_check_2branch_cfg_unsigned": """
define i64 @range_check_2branch_cfg_unsigned(i64 %x, i64 %y) {
entry:
  %c1 = icmp uge i64 %x, 0
  br i1 %c1, label %b1, label %fail
b1:
  %c2 = icmp ule i64 %x, -1
  br i1 %c2, label %b2, label %fail
b2:
  %c3 = icmp ugt i64 %y, 10
  br i1 %c3, label %b3, label %fail
b3:
  %c4 = icmp ult i64 %y, 11
  br i1 %c4, label %ok, label %fail
ok:
  ret i64 99
fail:
  ret i64 42
}
""",
    # 7. Narrow i8 and i16 range checks (signed & unsigned boundaries)
    "range_check_narrow_i8_i16": """
define i32 @range_check_narrow_i8_i16(i8 %a, i16 %b) {
entry:
  %c1 = icmp sge i8 %a, -128
  %c2 = icmp sle i8 %a, 126
  %r1 = and i1 %c1, %c2
  %c3 = icmp sgt i16 %b, -32768
  %c4 = icmp sle i16 %b, 32767
  %r2 = and i1 %c3, %c4
  %c5 = icmp ult i8 %a, 10
  %c6 = icmp ugt i8 %a, 250
  %r3 = or i1 %c5, %c6
  %z1 = zext i1 %r1 to i32
  %z2 = zext i1 %r2 to i32
  %z3 = zext i1 %r3 to i32
  %t1 = shl i32 %z2, 1
  %t2 = shl i32 %z3, 2
  %o1 = or i32 %z1, %t1
  %o2 = or i32 %o1, %t2
  ret i32 %o2
}
""",
    # 8. i128 mul + lshr + trunc (UMulHi / SMulHi)
    "i128_mul_lshr": """
define i64 @i128_mul_lshr(i64 %a, i64 %b) {
  %za = zext i64 %a to i128
  %zb = zext i64 %b to i128
  %p1 = mul i128 %za, %zb
  %hi1 = lshr i128 %p1, 64
  %r1 = trunc i128 %hi1 to i64
  %sa = sext i64 %a to i128
  %sb = sext i64 %b to i128
  %p2 = mul i128 %sa, %sb
  %hi2 = lshr i128 %p2, 64
  %r2 = trunc i128 %hi2 to i64
  %res = xor i64 %r1, %r2
  ret i64 %res
}
""",
    # 9. i128 add/sub/icmp returning i128 (multi-return)
    "i128_arith_icmp": """
define i128 @i128_arith_icmp(i128 %a, i128 %b) {
  %sum = add i128 %a, %b
  %diff = sub i128 %a, %b
  %lt_s = icmp slt i128 %a, %b
  %lt_u = icmp ult i128 %sum, %diff
  %c = xor i1 %lt_s, %lt_u
  %res = select i1 %c, i128 %sum, i128 %diff
  ret i128 %res
}
""",
    # 10. Rotate-right recognition (or(lshr, shl) -> fshr) for i32 and i64
    "ror_fshr_recognition": """
define i64 @ror_fshr_recognition(i64 %x, i32 %y) {
  %r64a = lshr i64 %x, 17
  %l64a = shl i64 %x, 47
  %rot64 = or i64 %r64a, %l64a
  %l32 = shl i32 %y, 25
  %r32 = lshr i32 %y, 7
  %rot32 = or i32 %l32, %r32
  %z32 = zext i32 %rot32 to i64
  %out = xor i64 %rot64, %z32
  ret i64 %out
}
""",
    # 11. Bit manipulation intrinsics (ctlz, cttz, ctpop, bswap, fshl, fshr)
    "bit_intrinsics_all": """
define i64 @bit_intrinsics_all(i64 %x, i64 %y, i32 %z) {
  %lz = call i64 @llvm.ctlz.i64(i64 %x, i1 false)
  %tz = call i64 @llvm.cttz.i64(i64 %y, i1 false)
  %pop = call i64 @llvm.ctpop.i64(i64 %x)
  %bs64 = call i64 @llvm.bswap.i64(i64 %y)
  %bs32 = call i32 @llvm.bswap.i32(i32 %z)
  %z16 = trunc i32 %z to i16
  %bs16 = call i16 @llvm.bswap.i16(i16 %z16)
  %fl = call i64 @llvm.fshl.i64(i64 %x, i64 %y, i64 13)
  %fr = call i64 @llvm.fshr.i64(i64 %x, i64 %y, i64 29)
  %a1 = add i64 %lz, %tz
  %a2 = xor i64 %pop, %bs64
  %a3 = zext i32 %bs32 to i64
  %a4 = zext i16 %bs16 to i64
  %b1 = add i64 %a1, %a2
  %b2 = xor i64 %a3, %a4
  %b3 = add i64 %fl, %fr
  %r1 = xor i64 %b1, %b2
  %r2 = add i64 %r1, %b3
  ret i64 %r2
}
""",
    # 12. UAddOvf / SAddOvf with branches & extractvalue
    "ovf_uadd_sadd_i64": """
define i64 @ovf_uadd_sadd_i64(i64 %a, i64 %b) {
entry:
  %u = call {i64, i1} @llvm.uadd.with.overflow.i64(i64 %a, i64 %b)
  %uv = extractvalue {i64, i1} %u, 0
  %uo = extractvalue {i64, i1} %u, 1
  %s = call {i64, i1} @llvm.sadd.with.overflow.i64(i64 %a, i64 %b)
  %sv = extractvalue {i64, i1} %s, 0
  %so = extractvalue {i64, i1} %s, 1
  %either = or i1 %uo, %so
  br i1 %either, label %ovf, label %ok
ovf:
  %m = xor i64 %uv, 12345
  ret i64 %m
ok:
  %r = add i64 %uv, %sv
  ret i64 %r
}
""",
    # 13. USubOvf / SSubOvf i32 + constant folding boundary cases
    "ovf_usub_ssub_i32": """
define i32 @ovf_usub_ssub_i32(i32 %a, i32 %b) {
  %u = call {i32, i1} @llvm.usub.with.overflow.i32(i32 %a, i32 %b)
  %uv = extractvalue {i32, i1} %u, 0
  %uo = extractvalue {i32, i1} %u, 1
  %s = call {i32, i1} @llvm.ssub.with.overflow.i32(i32 %a, i32 %b)
  %sv = extractvalue {i32, i1} %s, 0
  %so = extractvalue {i32, i1} %s, 1
  %c = call {i32, i1} @llvm.ssub.with.overflow.i32(i32 -2147483648, i32 1)
  %co = extractvalue {i32, i1} %c, 1
  %r1 = select i1 %uo, i32 %uv, i32 %sv
  %r2 = select i1 %so, i32 %r1, i32 %a
  %zc = zext i1 %co to i32
  %res = add i32 %r2, %zc
  ret i32 %res
}
""",
    # 14. UMulOvf / SMulOvf i64 & i32
    "ovf_umul_smul": """
define i64 @ovf_umul_smul(i64 %a, i64 %b, i32 %x, i32 %y) {
  %u = call {i64, i1} @llvm.umul.with.overflow.i64(i64 %a, i64 %b)
  %uv = extractvalue {i64, i1} %u, 0
  %uo = extractvalue {i64, i1} %u, 1
  %s = call {i32, i1} @llvm.smul.with.overflow.i32(i32 %x, i32 %y)
  %sv = extractvalue {i32, i1} %s, 0
  %so = extractvalue {i32, i1} %s, 1
  %s64 = sext i32 %sv to i64
  %r1 = select i1 %uo, i64 0, i64 %uv
  %r2 = select i1 %so, i64 -1, i64 %s64
  %res = xor i64 %r1, %r2
  ret i64 %res
}
""",
    # 15. if_convert diamond Phi with multiple Phis
    "if_convert_diamond_phi": """
define i64 @if_convert_diamond_phi(i64 %x, i64 %y, i1 %cond) {
entry:
  br i1 %cond, label %then, label %else
then:
  %t1 = add i64 %x, %y
  %t2 = xor i64 %t1, 77
  br label %merge
else:
  %e1 = sub i64 %x, %y
  %e2 = or i64 %e1, 33
  br label %merge
merge:
  %p1 = phi i64 [ %t1, %then ], [ %e1, %else ]
  %p2 = phi i64 [ %t2, %then ], [ %e2, %else ]
  %res = add i64 %p1, %p2
  ret i64 %res
}
""",
    # 16. if_convert with guarded shift (tests speculative shift hoisting safety!)
    "if_convert_shift_guard": """
define i64 @if_convert_shift_guard(i64 %x, i64 %s) {
entry:
  %ok = icmp ult i64 %s, 64
  br i1 %ok, label %do_shift, label %fallback
do_shift:
  %sh = shl i64 %x, %s
  br label %merge
fallback:
  br label %merge
merge:
  %r = phi i64 [ %sh, %do_shift ], [ 0, %fallback ]
  ret i64 %r
}
""",
    # 17. if_convert with guarded sdiv (must NOT hoist trapping sdiv!)
    "if_convert_div_guard": """
define i64 @if_convert_div_guard(i64 %x, i64 %y) {
entry:
  %nz = icmp ne i64 %y, 0
  %is_min = icmp eq i64 %x, -9223372036854775808
  %is_m1 = icmp eq i64 %y, -1
  %bad_ovf = and i1 %is_min, %is_m1
  %not_ovf = xor i1 %bad_ovf, true
  %safe = and i1 %nz, %not_ovf
  br i1 %safe, label %do_div, label %fallback
do_div:
  %q = sdiv i64 %x, %y
  br label %merge
fallback:
  br label %merge
merge:
  %r = phi i64 [ %q, %do_div ], [ 0, %fallback ]
  ret i64 %r
}
""",
    # 18. Blood enum SROA: store i64 0; store i8 tag; load i64
    "blood_enum_sroa_basic": """
define i64 @blood_enum_sroa_basic(i8 %tag, i64 %payload) {
entry:
  %slot = alloca [16 x i8], align 8
  store i64 0, ptr %slot, align 8
  store i8 %tag, ptr %slot, align 1
  %p_pay = getelementptr i8, ptr %slot, i64 8
  store i64 %payload, ptr %p_pay, align 8
  %w0 = load i64, ptr %slot, align 8
  %w1 = load i64, ptr %p_pay, align 8
  %res = xor i64 %w0, %w1
  ret i64 %res
}
""",
    # 19. Blood enum SROA across diamond CFG
    "blood_enum_sroa_diamond": """
define i64 @blood_enum_sroa_diamond(i1 %c, i8 %t1, i8 %t2) {
entry:
  %slot = alloca i64, align 8
  br i1 %c, label %b1, label %b2
b1:
  store i64 0, ptr %slot, align 8
  store i8 %t1, ptr %slot, align 1
  br label %merge
b2:
  store i64 0, ptr %slot, align 8
  store i8 %t2, ptr %slot, align 1
  br label %merge
merge:
  %w = load i64, ptr %slot, align 8
  ret i64 %w
}
""",
    # 20. Partial narrow-int overwrite on non-zero word (stresses normalize_enum_slot_accesses!)
    "narrow_int_sroa_partial_overwrite": """
define i64 @narrow_int_sroa_partial_overwrite(i64 %init, i16 %lo, i8 %mid) {
entry:
  %slot = alloca i64, align 8
  store i64 %init, ptr %slot, align 8
  store i16 %lo, ptr %slot, align 2
  %p2 = getelementptr i8, ptr %slot, i64 2
  store i8 %mid, ptr %p2, align 1
  %w = load i64, ptr %slot, align 8
  ret i64 %w
}
""",
    # 21. Small local struct memcpy + SROA
    "struct_memcpy_sroa": """
define i64 @struct_memcpy_sroa(i64 %a, i64 %b) {
entry:
  %src = alloca [16 x i8], align 8
  %dst = alloca [16 x i8], align 8
  store i64 %a, ptr %src, align 8
  %s1 = getelementptr i8, ptr %src, i64 8
  store i64 %b, ptr %s1, align 8
  call void @llvm.memcpy.p0.p0.i64(ptr %dst, ptr %src, i64 16, i1 false)
  %d0 = load i64, ptr %dst, align 8
  %d1p = getelementptr i8, ptr %dst, i64 8
  %d1 = load i64, ptr %d1p, align 8
  %res = sub i64 %d0, %d1
  ret i64 %res
}
""",
    # 22. known_bool branch folding & inverted predicates
    "known_bool_branch_fold": """
define i64 @known_bool_branch_fold(i64 %x, i64 %y) {
entry:
  %eq = icmp eq i64 %x, %y
  br i1 %eq, label %is_eq, label %is_ne
is_eq:
  %ne_again = icmp ne i64 %x, %y
  br i1 %ne_again, label %dead_arm, label %eq_ok
dead_arm:
  ret i64 999
eq_ok:
  %sel = select i1 %eq, i64 %x, i64 123
  ret i64 %sel
is_ne:
  %eq_again = icmp eq i64 %x, %y
  %r = select i1 %eq_again, i64 777, i64 %y
  ret i64 %r
}
""",
    # 23. known_bool And / Or decomposition
    "known_bool_and_or": """
define i64 @known_bool_and_or(i64 %x, i64 %y) {
entry:
  %c1 = icmp sgt i64 %x, 0
  %c2 = icmp slt i64 %y, 100
  %both = and i1 %c1, %c2
  br i1 %both, label %t, label %f
t:
  %r1 = select i1 %c1, i64 %x, i64 999
  %r2 = select i1 %c2, i64 %r1, i64 888
  ret i64 %r2
f:
  %either = or i1 %c1, %c2
  br i1 %either, label %f1, label %f2
f1:
  ret i64 %y
f2:
  %r3 = select i1 %c1, i64 555, i64 %x
  %r4 = select i1 %c2, i64 444, i64 %r3
  ret i64 %r4
}
""",
    # 24. GVN / SCCP / Algebraic identities & strength reduction
    "gvn_sccp_algebraic": """
define i64 @gvn_sccp_algebraic(i64 %x, i64 %y) {
entry:
  %a0 = add i64 %x, 0
  %a1 = sub i64 %a0, %a0
  %a2 = xor i64 %y, %y
  %a3 = and i64 %x, -1
  %a4 = or i64 %a3, 0
  %a5 = mul i64 %a4, 8
  %a6 = udiv i64 %x, 16
  %a7 = urem i64 %x, 16
  %a8 = add i64 %x, %y
  %a9 = sub i64 %a8, %y
  %a10 = xor i64 %x, %y
  %a11 = xor i64 %a10, %y
  %dup1 = add i64 %a5, %a6
  %dup2 = add i64 %a5, %a6
  %s1 = add i64 %a1, %a2
  %s2 = add i64 %a7, %a9
  %s3 = xor i64 %a11, %dup1
  %s4 = add i64 %s1, %s2
  %s5 = add i64 %s3, %dup2
  %res = xor i64 %s4, %s5
  ret i64 %res
}
""",
    # 25. Same-base constant-offset alias_disjoint load forwarding + overlapping store test
    "alias_disjoint_const_off": """
define i64 @alias_disjoint_const_off(ptr %p, i64 %a, i64 %b, i8 %c) {
entry:
  store i64 %a, ptr %p, align 8
  %p8 = getelementptr i8, ptr %p, i64 8
  store i64 %b, ptr %p8, align 8
  %v0 = load i64, ptr %p, align 8
  %p10 = getelementptr i8, ptr %p, i64 10
  store i8 %c, ptr %p10, align 1
  %v1 = load i64, ptr %p8, align 8
  %res = xor i64 %v0, %v1
  ret i64 %res
}
""",
    # 26. Switch CFG + shared target + Phi
    "switch_cfg_phi": """
define i64 @switch_cfg_phi(i32 %k, i64 %x) {
entry:
  switch i32 %k, label %def [
    i32 0, label %c0
    i32 1, label %c12
    i32 2, label %c12
    i32 7, label %c7
  ]
c0:
  %r0 = add i64 %x, 10
  br label %done
c12:
  %r1 = mul i64 %x, 3
  br label %done
c7:
  %r7 = xor i64 %x, -1
  br label %done
def:
  %rd = sub i64 0, %x
  br label %done
done:
  %res = phi i64 [ %r0, %c0 ], [ %r1, %c12 ], [ %r7, %c7 ], [ %rd, %def ]
  ret i64 %res
}
""",
    # 27. Assume + unreachable pruning
    "assume_and_unreachable": """
define i64 @assume_and_unreachable(i64 %x) {
entry:
  %pos = icmp sge i64 %x, 0
  call void @llvm.assume(i1 %pos)
  %neg = icmp slt i64 %x, 0
  br i1 %neg, label %impossible, label %ok
impossible:
  unreachable
ok:
  %d = sdiv i64 %x, 4
  ret i64 %d
}
""",
    # 28. Signed div/rem by power-of-2 & negative power-of-2
    "sdiv_srem_pow2": """
define i64 @sdiv_srem_pow2(i64 %x, i32 %y) {
  %q1 = sdiv i64 %x, 8
  %r1 = srem i64 %x, 8
  %q2 = sdiv i32 %y, 4
  %r2 = srem i32 %y, 4
  %q3 = sdiv i32 %y, -2
  %s1 = add i64 %q1, %r1
  %s2 = add i32 %q2, %r2
  %s3 = xor i32 %s2, %q3
  %z3 = sext i32 %s3 to i64
  %res = xor i64 %s1, %z3
  ret i64 %res
}
""",
}


# ============================================================================
# 5. Randomized DAG / Branchy / SROA / Overflow / Shift / Range-Check Generator
# ============================================================================

INTERESTING_CONSTS = {
    8: [0, 1, 2, 3, 7, 8, 15, 16, 63, 64, 126, 127, -128, -127, -2, -1],
    16: [0, 1, 2, 7, 8, 15, 255, 256, 32766, 32767, -32768, -32767, -2, -1],
    32: [0, 1, 2, 3, 4, 7, 8, 15, 16, 31, 32, 255, 65535, 2147483646, 2147483647, -2147483648, -2147483647, -2, -1],
    64: [0, 1, 2, 3, 4, 7, 8, 15, 16, 31, 32, 63, 64, 255, 65535,
         2147483647, -2147483648,
         9223372036854775806, 9223372036854775807, -9223372036854775808, -9223372036854775807, -2, -1],
}

ICMP_PREDS = ["eq", "ne", "ult", "ule", "ugt", "uge", "slt", "sle", "sgt", "sge"]


def rand_const(rng: random.Random, bits: int) -> int:
    if rng.random() < 0.7:
        return rng.choice(INTERESTING_CONSTS[bits])
    v = rng.getrandbits(bits)
    if v >= (1 << (bits - 1)):
        v -= (1 << bits)
    return v


def gen_random_range_check(rng: random.Random, fname: str) -> str:
    bits = rng.choice([8, 16, 32, 64])
    ty = f"i{bits}"
    signed_preds = ["slt", "sle", "sgt", "sge", "eq", "ne"]
    unsigned_preds = ["ult", "ule", "ugt", "uge", "eq", "ne"]
    use_signed = rng.random() < 0.6
    preds = signed_preds if use_signed else unsigned_preds
    p1 = rng.choice(preds)
    p2 = rng.choice(preds)
    c1 = rand_const(rng, bits)
    c2 = rand_const(rng, bits)
    style = rng.choice(["and_or", "cfg_2br", "cfg_nested"])

    if style == "and_or":
        comb = rng.choice(["and", "or"])
        c3 = rand_const(rng, bits)
        p3 = rng.choice(preds)
        return f"""
define i64 @{fname}({ty} %x, {ty} %y) {{
entry:
  %a1 = icmp {p1} {ty} %x, {c1}
  %a2 = icmp {p2} {ty} %x, {c2}
  %r1 = {comb} i1 %a1, %a2
  %b1 = icmp {p3} {ty} %y, {c3}
  %b2 = icmp {p2} {ty} %y, {c1}
  %r2 = {rng.choice(['and', 'or'])} i1 %b1, %b2
  %z1 = zext i1 %r1 to i64
  %z2 = zext i1 %r2 to i64
  %s2 = shl i64 %z2, 1
  %x64 = {"sext" if bits < 64 else "add"} {ty} %x{"" if bits < 64 else ", 0"}{" to i64" if bits < 64 else ""}
  %sel = select i1 %r1, i64 %x64, i64 %s2
  %res = xor i64 %sel, %z1
  ret i64 %res
}}
"""
    if style == "cfg_2br":
        # Swap target labels randomly to test both true/false sense inversion
        swap1 = rng.random() < 0.5
        swap2 = rng.random() < 0.5
        b1_t, b1_f = ("%out", "%chk2") if swap1 else ("%chk2", "%out")
        b2_t, b2_f = ("%out", "%in_r") if swap2 else ("%in_r", "%out")
        return f"""
define i64 @{fname}({ty} %x, i64 %a, i64 %b) {{
entry:
  %k1 = icmp {p1} {ty} %x, {c1}
  br i1 %k1, label {b1_t}, label {b1_f}
chk2:
  %k2 = icmp {p2} {ty} %x, {c2}
  br i1 %k2, label {b2_t}, label {b2_f}
in_r:
  %v1 = add i64 %a, %b
  br label %done
out:
  %v2 = xor i64 %a, %b
  br label %done
done:
  %res = phi i64 [ %v1, %in_r ], [ %v2, %out ]
  ret i64 %res
}}
"""
    # cfg_nested with known_bool re-checks
    return f"""
define i64 @{fname}({ty} %x, i64 %a) {{
entry:
  %k1 = icmp {p1} {ty} %x, {c1}
  %k2 = icmp {p2} {ty} %x, {c2}
  %both = {rng.choice(['and', 'or'])} i1 %k1, %k2
  br i1 %both, label %t, label %f
t:
  %s1 = select i1 %k1, i64 %a, i64 17
  %s2 = select i1 %k2, i64 %s1, i64 31
  br label %m
f:
  %s3 = select i1 %k1, i64 43, i64 %a
  %s4 = select i1 %k2, i64 59, i64 %s3
  br label %m
m:
  %res = phi i64 [ %s2, %t ], [ %s4, %f ]
  ret i64 %res
}}
"""


def gen_random_alu_shift_ovf(rng: random.Random, fname: str) -> str:
    bits = rng.choice([32, 64])
    ty = f"i{bits}"
    lines = [f"define {ty} @{fname}({ty} %p0, {ty} %p1, {ty} %p2) {{", "entry:"]
    vals = ["%p0", "%p1", "%p2"]
    vid = 0

    def nv() -> str:
        nonlocal vid
        vid += 1
        return f"%t{vid}"

    n_ops = rng.randint(8, 16)
    for _ in range(n_ops):
        kind = rng.choice([
            "bin", "bin_const", "shift_const", "ror", "icmp_sel",
            "ovf", "bit_intr", "div_guarded", "cast_roundtrip",
        ])
        a = rng.choice(vals)
        b = rng.choice(vals)
        if kind == "bin":
            op = rng.choice(["add", "sub", "mul", "and", "or", "xor"])
            r = nv()
            lines.append(f"  {r} = {op} {ty} {a}, {b}")
            vals.append(r)
        elif kind == "bin_const":
            op = rng.choice(["add", "sub", "mul", "and", "or", "xor"])
            c = rand_const(rng, bits)
            r = nv()
            lines.append(f"  {r} = {op} {ty} {a}, {c}")
            vals.append(r)
        elif kind == "shift_const":
            op = rng.choice(["shl", "lshr", "ashr"])
            sh = rng.randint(0, bits - 1)
            r = nv()
            lines.append(f"  {r} = {op} {ty} {a}, {sh}")
            vals.append(r)
        elif kind == "ror":
            sh = rng.randint(1, bits - 1)
            t1, t2, r = nv(), nv(), nv()
            if rng.random() < 0.5:
                lines.append(f"  {t1} = lshr {ty} {a}, {sh}")
                lines.append(f"  {t2} = shl {ty} {a}, {bits - sh}")
            else:
                lines.append(f"  {t1} = shl {ty} {a}, {bits - sh}")
                lines.append(f"  {t2} = lshr {ty} {a}, {sh}")
            lines.append(f"  {r} = or {ty} {t1}, {t2}")
            vals.append(r)
        elif kind == "icmp_sel":
            pred = rng.choice(ICMP_PREDS)
            c = nv()
            r = nv()
            rhs = str(rand_const(rng, bits)) if rng.random() < 0.4 else b
            lines.append(f"  {c} = icmp {pred} {ty} {a}, {rhs}")
            lines.append(f"  {r} = select i1 {c}, {ty} {rng.choice(vals)}, {ty} {rng.choice(vals)}")
            vals.append(r)
        elif kind == "ovf":
            intr = rng.choice(["uadd", "sadd", "usub", "ssub", "umul", "smul"])
            tup, v0, v1, r = nv(), nv(), nv(), nv()
            lines.append(f"  {tup} = call {{{ty}, i1}} @llvm.{intr}.with.overflow.{ty}({ty} {a}, {ty} {b})")
            lines.append(f"  {v0} = extractvalue {{{ty}, i1}} {tup}, 0")
            lines.append(f"  {v1} = extractvalue {{{ty}, i1}} {tup}, 1")
            lines.append(f"  {r} = select i1 {v1}, {ty} {rng.choice(vals)}, {ty} {v0}")
            vals.append(r)
        elif kind == "bit_intr":
            which = rng.choice(["ctlz", "cttz", "ctpop", "bswap", "fshl", "fshr"])
            r = nv()
            if which in ("ctlz", "cttz"):
                lines.append(f"  {r} = call {ty} @llvm.{which}.{ty}({ty} {a}, i1 false)")
            elif which in ("ctpop", "bswap"):
                lines.append(f"  {r} = call {ty} @llvm.{which}.{ty}({ty} {a})")
            else:
                c = rng.choice(vals)
                lines.append(f"  {r} = call {ty} @llvm.{which}.{ty}({ty} {a}, {ty} {b}, {ty} {c})")
            vals.append(r)
        elif kind == "div_guarded":
            op = rng.choice(["udiv", "urem", "sdiv", "srem"])
            d = rng.choice([1, 2, 3, 4, 7, 8, 16, 32, -2, -4, -8])
            if op in ("udiv", "urem") and d < 0:
                d = -d
            r = nv()
            lines.append(f"  {r} = {op} {ty} {a}, {d}")
            vals.append(r)
        elif kind == "cast_roundtrip":
            nw = rng.choice([8, 16])
            t1, r = nv(), nv()
            extop = rng.choice(["zext", "sext"])
            lines.append(f"  {t1} = trunc {ty} {a} to i{nw}")
            lines.append(f"  {r} = {extop} i{nw} {t1} to {ty}")
            vals.append(r)

    # Combine last few values so DCE doesn't erase everything
    acc = vals[-1]
    for v in vals[-4:-1]:
        r = nv()
        lines.append(f"  {r} = xor {ty} {acc}, {v}")
        acc = r
    lines.append(f"  ret {ty} {acc}")
    lines.append("}")
    return "\n".join(lines)


def gen_random_sroa_and_memory(rng: random.Random, fname: str) -> str:
    mode = rng.choice(["enum_sroa", "struct_memcpy", "ext_ptr_alias", "diamond_mem2reg"])
    if mode == "enum_sroa":
        tag_ty = rng.choice(["i8", "i16", "i32"])
        tag_align = {"i8": 1, "i16": 2, "i32": 4}[tag_ty]
        tag_off = rng.choice([0, 0, 0, 2 if tag_ty == "i16" else (4 if tag_ty == "i32" else 1)])
        init_val = rng.choice(["0", "%p0"])
        return f"""
define i64 @{fname}(i64 %p0, {tag_ty} %tag, i64 %pay, i1 %c) {{
entry:
  %s = alloca [16 x i8], align 8
  store i64 {init_val}, ptr %s, align 8
  %p_tag = getelementptr i8, ptr %s, i64 {tag_off}
  store {tag_ty} %tag, ptr %p_tag, align {tag_align}
  %p_pay = getelementptr i8, ptr %s, i64 8
  store i64 %pay, ptr %p_pay, align 8
  br i1 %c, label %b1, label %b2
b1:
  %v1 = load i64, ptr %s, align 8
  br label %done
b2:
  store {tag_ty} 5, ptr %p_tag, align {tag_align}
  %v2 = load i64, ptr %s, align 8
  br label %done
done:
  %w0 = phi i64 [ %v1, %b1 ], [ %v2, %b2 ]
  %w1 = load i64, ptr %p_pay, align 8
  %res = add i64 %w0, %w1
  ret i64 %res
}}
"""
    if mode == "struct_memcpy":
        sz = rng.choice([8, 16, 24])
        use_memset = rng.random() < 0.4
        memset_line = f"  call void @llvm.memset.p0.i64(ptr %a, i8 %b0, i64 {sz}, i1 false)" if use_memset else ""
        extra_s = ""
        extra_l = ""
        if sz >= 24:
            extra_s = "  %a16 = getelementptr i8, ptr %a, i64 16\n  store i64 %x2, ptr %a16, align 8"
            extra_l = "  %b16 = getelementptr i8, ptr %b, i64 16\n  %r2 = load i64, ptr %b16, align 8\n  %r3 = xor i64 %r1, %r2"
            ret_v = "%r3"
        else:
            ret_v = "%r1"
        return f"""
define i64 @{fname}(i64 %x0, i64 %x1, i64 %x2, i8 %b0) {{
entry:
  %a = alloca [{sz} x i8], align 8
  %b = alloca [{sz} x i8], align 8
{memset_line}
  store i64 %x0, ptr %a, align 8
  {"%a8 = getelementptr i8, ptr %a, i64 8" if sz >= 16 else ""}
  {"store i64 %x1, ptr %a8, align 8" if sz >= 16 else ""}
{extra_s}
  call void @llvm.memcpy.p0.p0.i64(ptr %b, ptr %a, i64 {sz}, i1 false)
  %r0 = load i64, ptr %b, align 8
  {"%b8 = getelementptr i8, ptr %b, i64 8" if sz >= 16 else ""}
  {"%rv1 = load i64, ptr %b8, align 8" if sz >= 16 else "%rv1 = add i64 %x1, 0"}
  %r1 = add i64 %r0, %rv1
{extra_l}
  ret i64 {ret_v}
}}
"""
    if mode == "ext_ptr_alias":
        off1 = rng.choice([0, 8, 16])
        off2 = rng.choice([0, 4, 8, 10, 16])
        sub_ty = rng.choice(["i8", "i16", "i32", "i64"])
        sub_al = {"i8": 1, "i16": 2, "i32": 4, "i64": 8}[sub_ty]
        return f"""
define i64 @{fname}(ptr %p, i64 %a, i64 %b, {sub_ty} %c) {{
entry:
  %p0 = getelementptr i8, ptr %p, i64 {off1}
  store i64 %a, ptr %p0, align 8
  %p1 = getelementptr i8, ptr %p, i64 {off2}
  store {sub_ty} %c, ptr %p1, align {sub_al}
  %l0 = load i64, ptr %p0, align 8
  %p2 = getelementptr i8, ptr %p, i64 24
  store i64 %b, ptr %p2, align 8
  %l1 = load i64, ptr %p0, align 8
  %l2 = load i64, ptr %p2, align 8
  %t = xor i64 %l0, %l1
  %res = add i64 %t, %l2
  ret i64 %res
}}
"""
    # diamond_mem2reg with 2 slots & 3-way diamond
    return f"""
define i64 @{fname}(i64 %a, i64 %b, i32 %k) {{
entry:
  %s0 = alloca i64, align 8
  %s1 = alloca i64, align 8
  store i64 %a, ptr %s0, align 8
  store i64 %b, ptr %s1, align 8
  %c0 = icmp eq i32 %k, 0
  br i1 %c0, label %b0, label %b1
b0:
  %x0 = add i64 %a, 7
  store i64 %x0, ptr %s0, align 8
  br label %join
b1:
  %c1 = icmp slt i32 %k, 0
  br i1 %c1, label %b2, label %b3
b2:
  %x2 = sub i64 %b, %a
  store i64 %x2, ptr %s1, align 8
  br label %join
b3:
  %x3 = xor i64 %a, %b
  store i64 %x3, ptr %s0, align 8
  store i64 %a, ptr %s1, align 8
  br label %join
join:
  %v0 = load i64, ptr %s0, align 8
  %v1 = load i64, ptr %s1, align 8
  %res = add i64 %v0, %v1
  ret i64 %res
}}
"""


def gen_random_branchy_dag_i128(rng: random.Random, fname: str) -> str:
    if rng.random() < 0.45:
        op1 = rng.choice(["add", "sub", "xor", "and", "or"])
        pred = rng.choice(["eq", "ne", "slt", "sle", "sgt", "sge", "ult", "ule", "ugt", "uge"])
        sh = rng.choice([0, 1, 7, 32, 63, 64, 65, 96, 127])
        sh_op = rng.choice(["shl", "lshr"])
        return f"""
define i128 @{fname}(i128 %a, i128 %b) {{
entry:
  %t0 = {op1} i128 %a, %b
  %t1 = {sh_op} i128 %t0, {sh}
  %c = icmp {pred} i128 %a, %b
  br i1 %c, label %t, label %f
t:
  %v1 = add i128 %t1, %a
  br label %m
f:
  %v2 = sub i128 %t1, %b
  br label %m
m:
  %res = phi i128 [ %v1, %t ], [ %v2, %f ]
  ret i128 %res
}}
"""
    # Branchy switch + diamond if_convert
    c0, c1, c2 = rng.sample([0, 1, 2, 3, 4, 5, 7, 15, -1], 3)
    return f"""
define i64 @{fname}(i32 %k, i64 %x, i64 %y) {{
entry:
  switch i32 %k, label %def [
    i32 {c0}, label %b0
    i32 {c1}, label %b1
    i32 {c2}, label %b2
  ]
b0:
  %v0 = add i64 %x, %y
  br label %m1
b1:
  %v1 = sub i64 %x, %y
  br label %m1
b2:
  %v2 = xor i64 %x, %y
  br label %m2
def:
  %vd = or i64 %x, %y
  br label %m2
m1:
  %p1 = phi i64 [ %v0, %b0 ], [ %v1, %b1 ]
  %c = icmp slt i64 %p1, 0
  br i1 %c, label %m1t, label %m1f
m1t:
  %q1 = add i64 %p1, 13
  br label %exit
m1f:
  %q2 = xor i64 %p1, 29
  br label %exit
m2:
  %p2 = phi i64 [ %v2, %b2 ], [ %vd, %def ]
  br label %exit
exit:
  %out = phi i64 [ %q1, %m1t ], [ %q2, %m1f ], [ %p2, %m2 ]
  ret i64 %out
}}
"""


def generate_random_func(seed: int) -> Tuple[str, str]:
    rng = random.Random(seed * 2654435761 + 17)
    fname = f"rand_dag_{seed:03d}"
    family = seed % 4
    if family == 0:
        body = gen_random_range_check(rng, fname)
    elif family == 1:
        body = gen_random_alu_shift_ovf(rng, fname)
    elif family == 2:
        body = gen_random_sroa_and_memory(rng, fname)
    else:
        body = gen_random_branchy_dag_i128(rng, fname)
    return fname, body


# ============================================================================
# 6. Runner & Reproducer Saving
# ============================================================================

def save_repro(repro_dir: str, name: str, ll_src: str, res: TvResult, before: FuncIR, after: FuncIR) -> str:
    os.makedirs(repro_dir, exist_ok=True)
    safe = re.sub(r"[^a-zA-Z0-9_.-]+", "_", name)
    ll_path = os.path.join(repro_dir, f"{safe}.ll")
    smt_path = os.path.join(repro_dir, f"{safe}.smt2")
    info_path = os.path.join(repro_dir, f"{safe}.txt")
    with open(ll_path, "w") as f:
        f.write(ll_src)
    with open(smt_path, "w") as f:
        f.write(res.smt2)
    with open(info_path, "w") as f:
        f.write(f"Function: {name}\nStatus: {res.status}\nDetail: {res.detail}\n\n")
        f.write("=== OZOIR BEFORE ===\n")
        f.write(before.raw_text + "\n\n")
        f.write("=== OZOIR AFTER ===\n")
        f.write(after.raw_text + "\n\n")
        f.write("=== Z3 MODEL ===\n")
        f.write(res.model + "\n")
    return ll_path


def validate_ll_file(
    ll_path: str,
    oxozone: str,
    opt_level: int,
    z3_path: str,
    timeout_sec: float,
    repro_dir: str,
    ll_src_override: Optional[str] = None,
    verbose: bool = False,
) -> List[TvResult]:
    before_map, after_map = run_dump_opt_ir(oxozone, ll_path, opt_level=opt_level)
    results: List[TvResult] = []
    ll_src = ll_src_override if ll_src_override is not None else open(ll_path).read()

    for fname, bf in before_map.items():
        if fname not in after_map:
            results.append(TvResult(fname, "UNSUPPORTED_OP", detail="removed by optimizer"))
            continue
        af = after_map[fname]
        res = verify_function_pair(bf, af, z3_path=z3_path, timeout_sec=timeout_sec)
        results.append(res)
        if res.status == "COUNTEREXAMPLE":
            saved = save_repro(repro_dir, fname, ll_src, res, bf, af)
            print(f"  [COUNTEREXAMPLE] @{fname}: {res.detail} (saved -> {saved})", flush=True)
        elif verbose or res.status in ("ERROR", "TIMEOUT"):
            print(f"  [{res.status}] @{fname} ({res.elapsed_ms:.1f}ms) {res.detail}", flush=True)
    return results


def run_self_tests(z3_path: str, timeout_sec: float) -> bool:
    """
    Negative / mutation self-tests: verify that our Z3 encoder IMMEDIATELY
    catches subtle 1-bit soundness bugs as COUNTEREXAMPLE!
    """
    cases = [
        (
            "range_off_by_one",
            """func global @t(i64) -> bool {
bb0:
  %v0: i64 = param #0
  %v1: i64 = const 10
  %v2: i64 = const 20
  %v3: bool = icmp.sge %v0, %v1
  %v4: bool = icmp.sle %v0, %v2
  %v5: bool = and %v3, %v4
  ret %v5
}
""",
            """func global @t(i64) -> bool {
bb0:
  %v0: i64 = param #0
  %v1: i64 = const 10
  %v2: i64 = const 11
  %v3: i64 = sub %v0, %v1
  %v4: bool = icmp.ule %v3, %v2
  ret %v4
}
""",
        ),
        (
            "dropped_ext_store",
            """func global @t(ptr, i64) -> void {
bb0:
  %v0: ptr = param #0
  %v1: i64 = param #1
  store [%v0], %v1 align=8 reg=0
  ret
}
""",
            """func global @t(ptr, i64) -> void {
bb0:
  %v0: ptr = param #0
  %v1: i64 = param #1
  ret
}
""",
        ),
        (
            "hoisted_sdiv_ub",
            """func global @t(i64, i64) -> i64 {
bb0:
  %v0: i64 = param #0
  %v1: i64 = param #1
  %v2: i64 = const 0
  %v3: bool = icmp.ne %v1, %v2
  cond_br %v3, bb1, bb2
bb1:
  %v4: i64 = udiv %v0, %v1
  ret %v4
bb2:
  %v5: i64 = const 0
  ret %v5
}
""",
            """func global @t(i64, i64) -> i64 {
bb0:
  %v0: i64 = param #0
  %v1: i64 = param #1
  %v2: i64 = const 0
  %v3: bool = icmp.ne %v1, %v2
  %v4: i64 = udiv %v0, %v1
  %v5: i64 = select %v3, %v4, %v2
  ret %v5
}
""",
        ),
        (
            "wrong_ovf_flag",
            """func global @t(i8, i8) -> bool {
bb0:
  %v0: i8 = param #0
  %v1: i8 = param #1
  %v2: i8 = intr.sadd_ovf(%v0, %v1)
  %v3: bool = extract_result %v2, #1
  ret %v3
}
""",
            """func global @t(i8, i8) -> bool {
bb0:
  %v0: i8 = param #0
  %v1: i8 = param #1
  %v2: i8 = intr.uadd_ovf(%v0, %v1)
  %v3: bool = extract_result %v2, #1
  ret %v3
}
""",
        ),
        (
            "partial_store_forwarding_bug",
            """func global @t(i64, i8) -> i64 {
  slot s0: size=8 align=8 reg=1
bb0:
  %v0: i64 = param #0
  %v1: i8 = param #1
  %v2: ptr = slot_addr s0
  store [%v2], %v0 align=8 reg=1
  %v3: i64 = const 1
  %v4: ptr = ptr_add %v2, %v3
  store [%v4], %v1 align=1 reg=1
  %v5: i64 = load [%v2] align=8 reg=1
  ret %v5
}
""",
            """func global @t(i64, i8) -> i64 {
bb0:
  %v0: i64 = param #0
  %v1: i8 = param #1
  ret %v0
}
""",
        ),
    ]
    all_ok = True
    print("=== Running negative mutation self-tests (expect COUNTEREXAMPLE on all 5) ===", flush=True)
    for name, b_txt, a_txt in cases:
        bf = parse_func_dumps(b_txt)["t"]
        af = parse_func_dumps(a_txt)["t"]
        res = verify_function_pair(bf, af, z3_path=z3_path, timeout_sec=timeout_sec)
        ok = res.status == "COUNTEREXAMPLE"
        all_ok = all_ok and ok
        tag = "PASS (caught)" if ok else f"FAIL (got {res.status})"
        print(f"  [{tag}] {name} ({res.elapsed_ms:.1f}ms): {res.detail}", flush=True)
    return all_ok


def main() -> int:
    ap = argparse.ArgumentParser(description="Alive2-style Z3 SMT Translation Validator for OzoIR")
    ap.add_argument("--oxozone", default="/tmp/oxozone_z3", help="Path to oxozone binary with --dump-opt-ir")
    ap.add_argument("--z3", default="/opt/homebrew/bin/z3", help="Path to z3 binary")
    ap.add_argument("--opt-level", type=int, default=3, help="Optimization level (0..3)")
    ap.add_argument("--seeds", type=int, default=80, help="Number of randomized DAG functions to generate and verify")
    ap.add_argument("--timeout", type=float, default=5.0, help="Per-function Z3 timeout in seconds")
    ap.add_argument("--repro-dir", default="/Users/jezng/src/oxozone/fuzz/z3_repro", help="Directory for counterexample repros")
    ap.add_argument("--ll", nargs="*", default=[], help="Additional .ll files to validate")
    ap.add_argument("--corpus-only", action="store_true", help="Run only the built-in corpus")
    ap.add_argument("--self-test", action="store_true", help="Run negative mutation self-tests and exit")
    ap.add_argument("--verbose", action="store_true", help="Print every function result")
    args = ap.parse_args()

    if args.self_test:
        return 0 if run_self_tests(args.z3, args.timeout) else 1

    all_results: List[TvResult] = []
    t_start = time.perf_counter()

    with tempfile.TemporaryDirectory(prefix="ozo_z3_tv_") as tmpdir:
        # 1. Built-in corpus (each function in its own .ll so repros are minimal & isolated)
        print(f"=== Running built-in corpus ({len(BUILTIN_CORPUS)} functions) at -O{args.opt_level} ===", flush=True)
        for name, body in BUILTIN_CORPUS.items():
            ll_src = LLVM_HEADER + body
            ll_path = os.path.join(tmpdir, f"corpus_{name}.ll")
            with open(ll_path, "w") as f:
                f.write(ll_src)
            try:
                res_list = validate_ll_file(
                    ll_path, args.oxozone, args.opt_level, args.z3, args.timeout,
                    args.repro_dir, ll_src_override=ll_src, verbose=args.verbose,
                )
                all_results.extend(res_list)
            except Exception as e:
                print(f"  [ERROR] corpus @{name}: {e}", flush=True)
                all_results.append(TvResult(name, "ERROR", detail=str(e)))

        # 2. Randomized DAG IR generator
        if not args.corpus_only and args.seeds > 0:
            print(f"=== Running randomized DAG generator ({args.seeds} seeds) at -O{args.opt_level} ===", flush=True)
            for seed in range(args.seeds):
                fname, body = generate_random_func(seed)
                ll_src = LLVM_HEADER + body
                ll_path = os.path.join(tmpdir, f"{fname}.ll")
                with open(ll_path, "w") as f:
                    f.write(ll_src)
                try:
                    res_list = validate_ll_file(
                        ll_path, args.oxozone, args.opt_level, args.z3, args.timeout,
                        args.repro_dir, ll_src_override=ll_src, verbose=args.verbose,
                    )
                    all_results.extend(res_list)
                except Exception as e:
                    print(f"  [ERROR] seed {seed} (@{fname}): {e}", flush=True)
                    all_results.append(TvResult(fname, "ERROR", detail=str(e)))

        # 3. Any extra .ll files specified on CLI
        for extra_ll in args.ll:
            print(f"=== Validating external file: {extra_ll} ===", flush=True)
            try:
                res_list = validate_ll_file(
                    extra_ll, args.oxozone, args.opt_level, args.z3, args.timeout,
                    args.repro_dir, verbose=args.verbose,
                )
                all_results.extend(res_list)
            except Exception as e:
                print(f"  [ERROR] {extra_ll}: {e}", flush=True)
                all_results.append(TvResult(extra_ll, "ERROR", detail=str(e)))

    counts: Dict[str, int] = {
        "PROVED": 0,
        "COUNTEREXAMPLE": 0,
        "TIMEOUT": 0,
        "UNSUPPORTED_LOOP": 0,
        "UNSUPPORTED_OP": 0,
        "ERROR": 0,
    }
    for r in all_results:
        counts[r.status] = counts.get(r.status, 0) + 1

    total_sec = time.perf_counter() - t_start
    print("\n=== Z3 OzoIR Translation Validation Summary ===", flush=True)
    print(f"Total functions checked: {len(all_results)} in {total_sec:.2f}s", flush=True)
    print(f"  PROVED:           {counts['PROVED']}", flush=True)
    print(f"  COUNTEREXAMPLE:   {counts['COUNTEREXAMPLE']}", flush=True)
    print(f"  TIMEOUT:          {counts['TIMEOUT']}", flush=True)
    print(f"  UNSUPPORTED_LOOP: {counts['UNSUPPORTED_LOOP']}", flush=True)
    print(f"  UNSUPPORTED_OP:   {counts['UNSUPPORTED_OP']}", flush=True)
    print(f"  ERROR:            {counts['ERROR']}", flush=True)

    return 1 if counts["COUNTEREXAMPLE"] > 0 or counts["ERROR"] > 0 else 0


if __name__ == "__main__":
    sys.exit(main())
