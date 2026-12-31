#!/usr/bin/env python3
"""
Lightweight Alive2-Style Z3 SMT-LIB2 Translation Validator for OxoIR.

Invokes `oxo --dump-opt-ir [-ON] <input.ll>` to extract OxoIR BEFORE and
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
# 1. OxoIR Data Structures & Exact `func_dump` Parser
# ============================================================================

TY_BITS: Dict[str, int] = {
    "bool": 1,
    "i8": 8,
    "i16": 16,
    "i32": 32,
    "i64": 64,
    "ptr": 64,
    "v128": 128,
}

TY_BYTES: Dict[str, int] = {
    "bool": 1,
    "i8": 1,
    "i16": 2,
    "i32": 4,
    "i64": 8,
    "ptr": 8,
    "v128": 16,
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
    ty: str                     # "void", "bool", "i8", "i16", "i32", "i64", "ptr", "v128", ...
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
    vconst_words: Optional[List[int]] = None
    vconst_lanes: Optional[int] = None
    aux: Optional[int] = None
    elem_bits: Optional[int] = None
    shuf_mask: Optional[List[Optional[int]]] = None
    is_v128_f32: bool = False
    call_target: Optional[str] = None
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
    loop_last_defs: Dict[int, Tuple[str, List[Tuple[int, int]]]] = dataclasses.field(default_factory=dict)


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
    orig_rhs = rhs.strip()
    rhs = orig_rhs
    is_v128_f32 = False
    if rhs.endswith(" f32"):
        is_v128_f32 = True
        rhs = rhs[:-4].strip()
    if rhs == "unreachable":
        return Inst(vid=vid, ty=ty, op="unreachable", raw=orig_rhs)
    if rhs == "ret":
        return Inst(vid=vid, ty=ty, op="ret", raw=orig_rhs)
    if rhs.startswith("ret "):
        rest = rhs[4:].strip()
        vids = [int(m) for m in VID_RE.findall(rest)]
        return Inst(vid=vid, ty=ty, op="ret", args=vids, raw=orig_rhs)
    if rhs.startswith("br "):
        m = re.match(r"^br\s+bb(\d+)$", rhs)
        if not m:
            raise ValueError(f"cannot parse br: {rhs}")
        return Inst(vid=vid, ty=ty, op="br", targets=[int(m.group(1))], raw=orig_rhs)
    if rhs.startswith("cond_br "):
        m = re.match(r"^cond_br\s+%v(\d+),\s+bb(\d+),\s+bb(\d+)$", rhs)
        if not m:
            raise ValueError(f"cannot parse cond_br: {rhs}")
        return Inst(
            vid=vid, ty=ty, op="cond_br",
            args=[int(m.group(1))],
            targets=[int(m.group(2)), int(m.group(3))],
            raw=orig_rhs,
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
            raw=orig_rhs,
        )
    if rhs.startswith("const "):
        return Inst(vid=vid, ty=ty, op="const", const_val=int(rhs[6:].strip()), raw=orig_rhs)
    if rhs.startswith("fconst "):
        return Inst(vid=vid, ty=ty, op="fconst", raw=orig_rhs)
    if rhs.startswith("vconst "):
        words = [int(h, 16) for h in re.findall(r"0x([0-9a-fA-F]+)", rhs)]
        lm = re.search(r"\blanes=(\d+)\b", rhs)
        lanes = int(lm.group(1)) if lm else None
        return Inst(
            vid=vid, ty=ty, op="vconst",
            vconst_words=words if words else None,
            vconst_lanes=lanes,
            is_v128_f32=is_v128_f32,
            raw=orig_rhs,
        )
    if rhs.startswith("param "):
        m = re.match(r"^param\s+#(\d+)$", rhs)
        if not m:
            raise ValueError(f"cannot parse param: {rhs}")
        return Inst(vid=vid, ty=ty, op="param", param_idx=int(m.group(1)), raw=orig_rhs)
    if rhs.startswith("slot_addr "):
        m = re.match(r"^slot_addr\s+s(\d+)$", rhs)
        if not m:
            raise ValueError(f"cannot parse slot_addr: {rhs}")
        return Inst(vid=vid, ty=ty, op="slot_addr", slot_id=int(m.group(1)), raw=orig_rhs)
    if rhs.startswith("global_addr "):
        return Inst(vid=vid, ty=ty, op="global_addr", raw=orig_rhs)
    if rhs.startswith("tls_addr "):
        return Inst(vid=vid, ty=ty, op="tls_addr", raw=orig_rhs)
    if rhs.startswith("icmp."):
        m = re.match(r"^icmp\.([a-z]+)\s+%v(\d+),\s+%v(\d+)(?:\s+ax=(\d+))?$", rhs)
        if not m:
            raise ValueError(f"cannot parse icmp: {rhs}")
        ax = int(m.group(4)) if m.group(4) is not None else None
        eb = ((ax >> 8) & 0xFF) if ax is not None else None
        return Inst(
            vid=vid, ty=ty, op="icmp", subop=m.group(1),
            args=[int(m.group(2)), int(m.group(3))],
            aux=ax, elem_bits=eb, is_v128_f32=is_v128_f32, raw=orig_rhs,
        )
    if rhs.startswith("fcmp."):
        return Inst(vid=vid, ty=ty, op="fcmp", is_v128_f32=is_v128_f32, raw=orig_rhs)
    if rhs.startswith("load "):
        m = re.match(r"^load\s+\[%v(\d+)\]\s+align=(\d+)\s+reg=(\d+)$", rhs)
        if not m:
            raise ValueError(f"cannot parse load: {rhs}")
        return Inst(
            vid=vid, ty=ty, op="load",
            args=[int(m.group(1))], align=int(m.group(2)), reg=int(m.group(3)), raw=orig_rhs,
        )
    if rhs.startswith("store "):
        m = re.match(r"^store\s+\[%v(\d+)\],\s+%v(\d+)\s+align=(\d+)\s+reg=(\d+)$", rhs)
        if not m:
            raise ValueError(f"cannot parse store: {rhs}")
        return Inst(
            vid=vid, ty=ty, op="store",
            args=[int(m.group(1)), int(m.group(2))],
            align=int(m.group(3)), reg=int(m.group(4)), raw=orig_rhs,
        )
    if rhs.startswith("intr."):
        m = re.match(r"^intr\.([a-z0-9_]+)\((.*)\)$", rhs)
        if not m:
            raise ValueError(f"cannot parse intr: {rhs}")
        vids = [int(x) for x in VID_RE.findall(m.group(2))]
        return Inst(vid=vid, ty=ty, op="intr", subop=m.group(1), args=vids, is_v128_f32=is_v128_f32, raw=orig_rhs)
    if rhs.startswith("extract_result "):
        m = re.match(r"^extract_result\s+%v(\d+),\s+#(\d+)$", rhs)
        if not m:
            raise ValueError(f"cannot parse extract_result: {rhs}")
        return Inst(
            vid=vid, ty=ty, op="extract_result",
            args=[int(m.group(1))], extract_idx=int(m.group(2)), raw=orig_rhs,
        )
    if rhs == "phi" or rhs.startswith("phi "):
        pairs = [(int(b), int(v)) for b, v in re.findall(r"\[bb(\d+):\s+%v(\d+)\]", rhs)]
        return Inst(vid=vid, ty=ty, op="phi", phi_in=pairs, raw=orig_rhs)
    if rhs.startswith("select "):
        m = re.match(r"^select\s+%v(\d+),\s+%v(\d+),\s+%v(\d+)$", rhs)
        if not m:
            raise ValueError(f"cannot parse select: {rhs}")
        return Inst(
            vid=vid, ty=ty, op="select",
            args=[int(m.group(1)), int(m.group(2)), int(m.group(3))], raw=orig_rhs,
        )
    if rhs.startswith("vshuffle "):
        m = re.match(r"^vshuffle\s+%v(\d+),\s+%v(\d+)(?:\s+eb=(\d+)\s+mask=\[(.*)\])?$", rhs)
        if not m:
            raise ValueError(f"cannot parse vshuffle: {rhs}")
        eb = int(m.group(3)) if m.group(3) is not None else None
        mask: Optional[List[Optional[int]]] = None
        if m.group(4) is not None:
            mask = []
            inner = m.group(4).strip()
            if inner:
                for tok in inner.split(","):
                    tok = tok.strip()
                    if tok in ("undef", "poison"):
                        mask.append(None)
                    else:
                        mask.append(int(tok))
        return Inst(
            vid=vid, ty=ty, op="vshuffle",
            args=[int(m.group(1)), int(m.group(2))],
            elem_bits=eb, shuf_mask=mask, is_v128_f32=is_v128_f32, raw=orig_rhs,
        )
    if rhs.startswith("call ") or rhs.startswith("tail_call ") or rhs.startswith("indirect_call "):
        op = rhs.split()[0]
        cm = re.match(r"^call\s+@([^\s(]+)\((.*)\)$", rhs)
        if cm:
            cname = cm.group(1)
            cargs = [int(x) for x in VID_RE.findall(cm.group(2))]
            return Inst(vid=vid, ty=ty, op=op, args=cargs, call_target=cname, raw=orig_rhs)
        return Inst(vid=vid, ty=ty, op=op, raw=orig_rhs)
    if rhs.startswith("atomic_rmw.") or rhs.startswith("cmpxchg ") or rhs.startswith("fence "):
        op = rhs.split(".")[0].split()[0]
        return Inst(vid=vid, ty=ty, op=op, raw=orig_rhs)

    # Generic binary / unary / vector ops
    parts = rhs.split(None, 1)
    op = parts[0]
    rest = parts[1] if len(parts) > 1 else ""
    vids = [int(x) for x in VID_RE.findall(rest)]
    ax_m = re.search(r"\bax=(\d+)\b", rest)
    eb_m = re.search(r"\beb=(\d+)\b", rest)
    return Inst(
        vid=vid, ty=ty, op=op, args=vids,
        aux=int(ax_m.group(1)) if ax_m else None,
        elem_bits=int(eb_m.group(1)) if eb_m else None,
        is_v128_f32=is_v128_f32,
        raw=orig_rhs,
    )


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
    m_before = "=== OXOIR BEFORE ===\n"
    m_after = "=== OXOIR AFTER ===\n"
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


def compute_dominators(reachable: Set[int], preds: Dict[int, List[int]]) -> Dict[int, Set[int]]:
    dom: Dict[int, Set[int]] = {b: set(reachable) for b in reachable}
    dom[0] = {0}
    changed = True
    ordered = sorted(reachable)
    while changed:
        changed = False
        for b in ordered:
            if b == 0:
                continue
            ps = [p for p in preds[b] if p in reachable]
            if not ps:
                continue
            new_d = set(dom[ps[0]])
            for p in ps[1:]:
                new_d &= dom[p]
            new_d.add(b)
            if new_d != dom[b]:
                dom[b] = new_d
                changed = True
    return dom


def unroll_simple_loops(func: FuncIR, unroll_k: int) -> Optional[Tuple[FuncIR, bool]]:
    """
    Detects disjoint, single-entry, single-latch natural loops in `func` and
    unrolls each loop for `unroll_k` iterations (copies 0..unroll_k) with a
    synthetic `bound_exceeded` sentinel block on backedge overflow.
    Returns (unrolled_func, did_unroll), or None if the CFG has nested/irreducible
    or multi-latch loops.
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
            if s not in reachable and s in func.blocks:
                stack.append(s)

    preds: Dict[int, List[int]] = {b: [] for b in reachable}
    for b in reachable:
        for s in block_succs(func.blocks[b]):
            if s in reachable:
                preds[s].append(b)

    dom = compute_dominators(reachable, preds)
    backedges_by_hdr: Dict[int, List[int]] = {}
    for u in reachable:
        for s in block_succs(func.blocks[u]):
            if s in reachable and s in dom[u]:
                backedges_by_hdr.setdefault(s, []).append(u)

    if not backedges_by_hdr:
        # Check if truly acyclic (no irreducible cycles!)
        if compute_dag_topo(func) is None:
            return None
        return func, False

    # Each loop header must have a single latch and not be bb0
    loops: List[Tuple[int, int, Set[int]]] = []  # (header, latch, body_blocks)
    blk_to_loop: Dict[int, int] = {}
    hdr_to_loop: Dict[int, int] = {}
    for h in sorted(backedges_by_hdr.keys()):
        latches = backedges_by_hdr[h]
        if h == 0 or len(latches) != 1:
            return None
        latch = latches[0]
        # Reverse DFS from latch stopping at h to collect natural loop body
        body: Set[int] = {h, latch}
        work = [latch] if latch != h else []
        while work:
            cur = work.pop()
            for p in preds[cur]:
                if p in reachable and p not in body:
                    body.add(p)
                    work.append(p)
        # Single-entry check: no non-header block in body may have predecessor outside body
        for b in body:
            if b == h:
                continue
            for p in preds[b]:
                if p not in body:
                    return None
        # Non-nested (disjoint) check
        lidx = len(loops)
        for b in body:
            if b in blk_to_loop:
                return None
            blk_to_loop[b] = lidx
        hdr_to_loop[h] = lidx
        loops.append((h, latch, body))

    # Verify CFG with all backedges removed is acyclic
    backedge_set = {(latch, h) for h, latch, _ in loops}
    indeg: Dict[int, int] = {b: 0 for b in reachable}
    for b in reachable:
        for s in block_succs(func.blocks[b]):
            if s in reachable and (b, s) not in backedge_set:
                indeg[s] += 1
    ready = [b for b in sorted(reachable) if indeg[b] == 0]
    visited_cnt = 0
    while ready:
        b = ready.pop(0)
        visited_cnt += 1
        for s in block_succs(func.blocks[b]):
            if s in reachable and (b, s) not in backedge_set:
                indeg[s] -= 1
                if indeg[s] == 0:
                    ready.append(s)
    if visited_cnt != len(reachable):
        return None

    # Build unrolled DAG FuncIR
    next_bid = (max(func.blocks.keys()) + 1) if func.blocks else 1
    next_vid = (max(func.inst_by_vid.keys()) + 1) if func.inst_by_vid else 0

    bound_blk_id = next_bid
    next_bid += 1

    blk_map: Dict[Tuple[int, int], int] = {}
    vid_map: Dict[Tuple[int, int], int] = {}
    def_blk_of_vid: Dict[int, int] = {}
    def_loop_of_vid: Dict[int, int] = {}

    for b in sorted(reachable):
        for inst in func.blocks[b].insts:
            if inst.vid is not None:
                def_blk_of_vid[inst.vid] = b
                if b in blk_to_loop:
                    def_loop_of_vid[inst.vid] = blk_to_loop[b]

    for lidx, (h, latch, body) in enumerate(loops):
        for t in range(unroll_k + 1):
            for b in sorted(body):
                blk_map[(b, t)] = next_bid
                next_bid += 1
                for inst in func.blocks[b].insts:
                    if inst.vid is not None:
                        vid_map[(inst.vid, t)] = next_vid
                        next_vid += 1

    # Lazy allocation of loop_last_defs for non-Phi uses of loop-defined vids outside their defining loop
    exit_vid_map: Dict[int, int] = {}
    loop_last_defs: Dict[int, Tuple[str, List[Tuple[int, int]]]] = {}
    new_inst_by_vid: Dict[int, Inst] = {}

    def get_outside_vid(orig_v: int) -> int:
        if orig_v not in def_loop_of_vid:
            return orig_v
        if orig_v not in exit_vid_map:
            nonlocal next_vid
            ev = next_vid
            next_vid += 1
            exit_vid_map[orig_v] = ev
            orig_inst = func.inst_by_vid[orig_v]
            u_blk = def_blk_of_vid[orig_v]
            pairs = [(blk_map[(u_blk, t)], vid_map[(orig_v, t)]) for t in range(unroll_k + 1)]
            loop_last_defs[ev] = (orig_inst.ty, pairs)
            new_inst_by_vid[ev] = Inst(vid=ev, ty=orig_inst.ty, op="loop_last_def", raw=f"loop_last_def %v{orig_v}")
        return exit_vid_map[orig_v]

    def remap_val_in_loop(orig_v: int, cur_lidx: int, t: int) -> int:
        if def_loop_of_vid.get(orig_v) == cur_lidx:
            return vid_map[(orig_v, t)]
        return get_outside_vid(orig_v)

    def remap_target_outside(tgt: int) -> int:
        if tgt in hdr_to_loop:
            return blk_map[(tgt, 0)]
        return tgt

    def expand_incoming_phi_pair(pb: int, pv: int, cur_lidx: Optional[int]) -> List[Tuple[int, int]]:
        if pb not in reachable:
            return []
        if pb in blk_to_loop:
            plidx = blk_to_loop[pb]
            assert plidx != cur_lidx
            return [(blk_map[(pb, t)], remap_val_in_loop(pv, plidx, t)) for t in range(unroll_k + 1)]
        return [(pb, get_outside_vid(pv))]

    def clone_inst_with(inst: Inst, new_vid: Optional[int], new_args: List[int], new_targets: List[int],
                        new_phi: List[Tuple[int, int]], new_sw: List[Tuple[int, int]]) -> Inst:
        return Inst(
            vid=new_vid,
            ty=inst.ty,
            op=inst.op,
            subop=inst.subop,
            args=new_args,
            const_val=inst.const_val,
            param_idx=inst.param_idx,
            slot_id=inst.slot_id,
            extract_idx=inst.extract_idx,
            align=inst.align,
            reg=inst.reg,
            targets=new_targets,
            phi_in=new_phi,
            switch_cases=new_sw,
            vconst_words=list(inst.vconst_words) if inst.vconst_words is not None else None,
            vconst_lanes=inst.vconst_lanes,
            aux=inst.aux,
            elem_bits=inst.elem_bits,
            shuf_mask=list(inst.shuf_mask) if inst.shuf_mask is not None else None,
            is_v128_f32=inst.is_v128_f32,
            raw=inst.raw,
        )

    new_blocks: Dict[int, Block] = {}

    # 1. Emit non-loop reachable blocks
    for b in sorted(reachable):
        if b in blk_to_loop:
            continue
        orig_blk = func.blocks[b]
        ninsts: List[Inst] = []
        for inst in orig_blk.insts:
            if inst.op == "phi":
                nphi: List[Tuple[int, int]] = []
                for pb, pv in inst.phi_in:
                    nphi.extend(expand_incoming_phi_pair(pb, pv, None))
                ni = clone_inst_with(inst, inst.vid, [], [], nphi, [])
            else:
                nargs = [get_outside_vid(v) for v in inst.args]
                ntgts = [remap_target_outside(t) for t in inst.targets]
                nsw = [(cv, remap_target_outside(tb)) for cv, tb in inst.switch_cases]
                ni = clone_inst_with(inst, inst.vid, nargs, ntgts, [], nsw)
            if ni.vid is not None:
                new_inst_by_vid[ni.vid] = ni
            ninsts.append(ni)
        new_blocks[b] = Block(blk_id=b, insts=ninsts, is_loop_hdr=False, is_cold=orig_blk.is_cold)

    # 2. Emit unrolled loop copies
    for lidx, (h, latch, body) in enumerate(loops):
        for t in range(unroll_k + 1):
            for b in sorted(body):
                orig_blk = func.blocks[b]
                nbid = blk_map[(b, t)]
                ninsts = []
                for inst in orig_blk.insts:
                    nvid = vid_map[(inst.vid, t)] if inst.vid is not None else None
                    if inst.op == "phi":
                        nphi = []
                        if b == h:
                            if t == 0:
                                for pb, pv in inst.phi_in:
                                    if pb not in body:
                                        nphi.extend(expand_incoming_phi_pair(pb, pv, lidx))
                            else:
                                for pb, pv in inst.phi_in:
                                    if pb == latch:
                                        nphi.append((blk_map[(latch, t - 1)], remap_val_in_loop(pv, lidx, t - 1)))
                        else:
                            for pb, pv in inst.phi_in:
                                if pb in body:
                                    nphi.append((blk_map[(pb, t)], remap_val_in_loop(pv, lidx, t)))
                        ni = clone_inst_with(inst, nvid, [], [], nphi, [])
                    else:
                        nargs = [remap_val_in_loop(v, lidx, t) for v in inst.args]

                        def map_loop_tgt(tgt: int) -> int:
                            if b == latch and tgt == h:
                                return blk_map[(h, t + 1)] if t < unroll_k else bound_blk_id
                            if tgt in body:
                                return blk_map[(tgt, t)]
                            return remap_target_outside(tgt)

                        ntgts = [map_loop_tgt(tgt) for tgt in inst.targets]
                        nsw = [(cv, map_loop_tgt(tb)) for cv, tb in inst.switch_cases]
                        ni = clone_inst_with(inst, nvid, nargs, ntgts, [], nsw)
                    if ni.vid is not None:
                        new_inst_by_vid[ni.vid] = ni
                    ninsts.append(ni)
                new_blocks[nbid] = Block(blk_id=nbid, insts=ninsts, is_loop_hdr=False, is_cold=orig_blk.is_cold)

    # 3. Emit synthetic bound_exceeded sentinel block
    new_blocks[bound_blk_id] = Block(
        blk_id=bound_blk_id,
        insts=[Inst(vid=None, ty="void", op="bound_exceeded", raw="bound_exceeded")],
    )

    unrolled = FuncIR(
        name=func.name,
        param_tys=list(func.param_tys),
        ret_tys=list(func.ret_tys),
        is_vararg=func.is_vararg,
        has_loops_flag=func.has_loops_flag,
        slots=dict(func.slots),
        blocks=new_blocks,
        inst_by_vid=new_inst_by_vid,
        raw_text=func.raw_text,
        loop_last_defs=loop_last_defs,
    )
    return unrolled, True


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

SUPPORTED_VEC_INTRS = {
    "vpack_trunc8", "vpack_trunc16", "vpack_trunc32",
    "usub_sat_v16", "uadd_sat_v16",
    "vreduce_add", "vreduce_or",
    "vreduce_smax", "vreduce_smin", "vreduce_umax", "vreduce_umin",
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
            if op in ("const", "param", "slot_addr", "phi",
                      "load", "store", "br", "cond_br", "switch", "ret",
                      "unreachable", "bound_exceeded"):
                if op in ("load", "store"):
                    uses_mem = True
            elif op == "vconst":
                if inst.ty != "v128" or not inst.vconst_words or len(inst.vconst_words) < 2:
                    return f"vconst_missing_words:{inst.ty}", set(), set(), False, False
            elif op == "vextract":
                if len(inst.args) != 2 or func.inst_by_vid[inst.args[0]].ty != "v128":
                    return "vextract_non_v128", set(), set(), False, False
                eb = inst.elem_bits if inst.elem_bits is not None else TY_BITS[inst.ty]
                if eb not in (1, 8, 16, 32, 64):
                    return f"vextract_eb:{eb}", set(), set(), False, False
            elif op == "vinsert":
                if inst.ty != "v128" or len(inst.args) != 3 or func.inst_by_vid[inst.args[0]].ty != "v128":
                    return "vinsert_non_v128", set(), set(), False, False
                val_ty = func.inst_by_vid[inst.args[1]].ty
                if val_ty not in TY_BITS or val_ty == "v128":
                    return f"vinsert_val_ty:{val_ty}", set(), set(), False, False
                eb = inst.elem_bits if inst.elem_bits is not None else TY_BITS[val_ty]
                if eb not in (1, 8, 16, 32, 64):
                    return f"vinsert_eb:{eb}", set(), set(), False, False
            elif op == "vshuffle":
                if (inst.ty != "v128" or len(inst.args) != 2
                        or func.inst_by_vid[inst.args[0]].ty != "v128"
                        or func.inst_by_vid[inst.args[1]].ty != "v128"):
                    return "vshuffle_non_v128", set(), set(), False, False
                if inst.elem_bits not in (1, 8, 16, 32, 64) or inst.shuf_mask is None:
                    return f"vshuffle_meta:{inst.elem_bits}", set(), set(), False, False
            elif op == "icmp":
                if inst.ty == "v128":
                    if inst.aux is None:
                        return "vec_icmp_no_aux", set(), set(), False, False
                    eb = (inst.aux >> 8) & 0xFF
                    if eb not in (8, 16, 32, 64):
                        return f"vec_icmp_eb:{eb}", set(), set(), False, False
                    if func.inst_by_vid[inst.args[0]].ty != "v128" or func.inst_by_vid[inst.args[1]].ty != "v128":
                        return "vec_icmp_arg_ty", set(), set(), False, False
                elif inst.ty != "bool":
                    return f"icmp_ty:{inst.ty}", set(), set(), False, False
            elif op == "select":
                cty = func.inst_by_vid[inst.args[0]].ty
                if inst.ty == "v128":
                    if cty not in ("bool", "v128"):
                        return f"vec_select_cty:{cty}", set(), set(), False, False
                elif cty != "bool":
                    return f"select_cty:{cty}", set(), set(), False, False
            elif op in SUPPORTED_BINARY_OPS:
                if inst.ty == "v128":
                    if op not in ("add", "sub", "mul", "and", "or", "xor", "shl", "lshr", "ashr"):
                        return f"vec_binop:{op}", set(), set(), False, False
                    if op not in ("and", "or", "xor"):
                        if inst.elem_bits not in (8, 16, 32, 64):
                            return f"vec_binop_eb:{op}:{inst.elem_bits}", set(), set(), False, False
            elif op in SUPPORTED_UNARY_OPS:
                src_ty = func.inst_by_vid[inst.args[0]].ty
                if inst.ty == "v128" or src_ty == "v128":
                    if op == "bitcast":
                        ok_bc = (
                            (inst.ty == "v128" and src_ty in ("v128", "i32", "i64"))
                            or (src_ty == "v128" and inst.ty in ("i32", "i64"))
                        )
                        if not ok_bc:
                            return f"vec_bitcast:{src_ty}->{inst.ty}", set(), set(), False, False
                        if inst.aux is not None and ((inst.aux & 255) == 1 or ((inst.aux >> 8) & 255) == 1):
                            return f"vec_bitcast_i1:{inst.aux}", set(), set(), False, False
                    elif op in ("trunc", "zext", "sext"):
                        if inst.ty != "v128" or src_ty != "v128" or inst.aux is None:
                            return f"vec_cast:{op}:{src_ty}->{inst.ty}", set(), set(), False, False
                        seb = inst.aux & 255
                        deb = (inst.aux >> 8) & 255
                        hi_flag = (inst.aux >> 16) & 1
                        extra = inst.aux >> 17
                        if extra != 0:
                            return f"vec_cast_extra:{inst.aux}", set(), set(), False, False
                        if op == "trunc":
                            ok = (hi_flag == 0 and (
                                (seb, deb) in ((16, 8), (32, 16), (64, 32))
                                or (deb == 1 and seb in (8, 16, 32, 64))
                            ))
                        else:
                            ok = (
                                (hi_flag == 0 and seb == 1 and deb in (8, 16, 32, 64))
                                or ((seb, deb) in ((8, 16), (16, 32), (32, 64)))
                            )
                        if not ok:
                            return f"vec_cast_lanes:{op}:{seb}->{deb}:hi={hi_flag}", set(), set(), False, False
                    else:
                        return f"vec_unary:{op}", set(), set(), False, False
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
                elif sname in SUPPORTED_VEC_INTRS:
                    if sname in ("vpack_trunc8", "vpack_trunc16", "vpack_trunc32", "usub_sat_v16", "uadd_sat_v16"):
                        if (inst.ty != "v128" or len(inst.args) != 2
                                or func.inst_by_vid[inst.args[0]].ty != "v128"
                                or func.inst_by_vid[inst.args[1]].ty != "v128"):
                            return f"vec_intr_ty:{sname}", set(), set(), False, False
                    else:  # vreduce_add / vreduce_or / vreduce_{s,u}{max,min}
                        if len(inst.args) != 1 or func.inst_by_vid[inst.args[0]].ty != "v128":
                            return f"vreduce_ty:{sname}", set(), set(), False, False
                        if sname in ("vreduce_add", "vreduce_smax", "vreduce_smin", "vreduce_umax", "vreduce_umin") and inst.ty not in ("i8", "i16", "i32", "i64"):
                            return f"{sname}_ret:{inst.ty}", set(), set(), False, False
                        if sname == "vreduce_or" and inst.ty not in ("bool", "i8", "i16", "i32", "i64"):
                            return f"vreduce_or_ret:{inst.ty}", set(), set(), False, False
                elif sname in ("memcpy", "memmove", "memset"):
                    uses_mem = True
                    if len(inst.args) < 3:
                        return f"intr_arity:{sname}", set(), set(), False, False
                    len_inst = func.inst_by_vid.get(inst.args[2])
                    if sname in ("memcpy", "memmove"):
                        if len_inst is None or len_inst.op != "const" or len_inst.const_val is None:
                            return f"nonconst_{sname}", set(), set(), False, False
                        if len_inst.const_val > 128:
                            return f"large_{sname}:{len_inst.const_val}", set(), set(), False, False
                    else:
                        if len_inst is not None and len_inst.op == "const" and len_inst.const_val is not None:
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

    # Propagate slot derivation across loop_last_defs if all iterations agree on the same slot
    for ev, (_, pairs) in func.loop_last_defs.items():
        slots_seen = {vid_slot[v] for _, v in pairs if v in vid_slot}
        if len(slots_seen) == 1 and all(v in vid_slot for _, v in pairs):
            vid_slot[ev] = next(iter(slots_seen))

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
            elif op == "intr" and inst.subop in ("memcpy", "memmove", "memset"):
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


def vec_lane_extract(v: str, lane_idx: int, eb: int) -> str:
    lo = lane_idx * eb
    hi = lo + eb - 1
    return f"((_ extract {hi} {lo}) {v})"


def vec_pack_lanes(lanes: List[str]) -> str:
    assert lanes
    expr = lanes[0]
    for lane in lanes[1:]:
        expr = f"(concat {lane} {expr})"
    return expr


def encode_icmp_bool(pred: str, a: str, b: str) -> str:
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
    return cmp_map[pred]


def encode_icmp(pred: str, a: str, b: str) -> str:
    return f"(ite {encode_icmp_bool(pred, a, b)} #b1 #b0)"


def encode_vec_icmp(pred: str, a: str, b: str, eb: int) -> str:
    nlanes = 128 // eb
    ones = bv_lit((1 << eb) - 1, eb)
    zeros = bv_lit(0, eb)
    lanes = []
    for i in range(nlanes):
        ai = vec_lane_extract(a, i, eb)
        bi = vec_lane_extract(b, i, eb)
        lanes.append(f"(ite {encode_icmp_bool(pred, ai, bi)} {ones} {zeros})")
    return vec_pack_lanes(lanes)


def encode_vec_binop(op: str, a: str, b: str, eb: int, r_b: str, is_before: bool, ub_conds: List[str]) -> str:
    if op == "and":
        return f"(bvand {a} {b})"
    if op == "or":
        return f"(bvor {a} {b})"
    if op == "xor":
        return f"(bvxor {a} {b})"
    nlanes = 128 // eb
    lanes: List[str] = []
    for i in range(nlanes):
        ai = vec_lane_extract(a, i, eb)
        bi = vec_lane_extract(b, i, eb)
        if op == "add":
            lanes.append(f"(bvadd {ai} {bi})")
        elif op == "sub":
            lanes.append(f"(bvsub {ai} {bi})")
        elif op == "mul":
            lanes.append(f"(bvmul {ai} {bi})")
        elif op in ("shl", "lshr", "ashr"):
            if is_before:
                ub_conds.append(f"(and {r_b} (bvuge {bi} {bv_lit(eb, eb)}))")
            sh = f"(bvand {bi} {bv_lit(eb - 1, eb)})"
            if op == "shl":
                lanes.append(f"(bvshl {ai} {sh})")
            elif op == "lshr":
                lanes.append(f"(bvlshr {ai} {sh})")
            else:
                lanes.append(f"(bvashr {ai} {sh})")
        else:
            raise ValueError(f"Unhandled vector binary op {op}")
    return vec_pack_lanes(lanes)


def encode_vec_cast(op: str, src: str, aux: int) -> str:
    seb = aux & 255
    deb = (aux >> 8) & 255
    hi_flag = (aux >> 16) & 1
    if op == "trunc":
        if deb == 1:
            nlanes = 128 // seb
            ones = bv_lit((1 << seb) - 1, seb)
            zeros = bv_lit(0, seb)
            lanes = []
            for i in range(nlanes):
                bit0 = f"((_ extract {i * seb} {i * seb}) {src})"
                lanes.append(f"(ite (= {bit0} #b1) {ones} {zeros})")
            return vec_pack_lanes(lanes)
        # XTN narrowing: (16->8, 32->16, 64->32) into low 64 bits, zero-filled high 64 bits
        nlanes = 128 // seb
        lo_lanes = [f"((_ extract {i * seb + deb - 1} {i * seb}) {src})" for i in range(nlanes)]
        return f"(concat {bv_lit(0, 64)} {vec_pack_lanes(lo_lanes)})"
    # zext / sext
    is_sext = (op == "sext")
    if seb == 1:
        nlanes = 128 // deb
        ones = bv_lit((1 << deb) - 1, deb)
        zeros = bv_lit(0, deb)
        lanes = []
        for i in range(nlanes):
            bit0 = f"((_ extract {i * deb} {i * deb}) {src})"
            if is_sext:
                lanes.append(f"(ite (= {bit0} #b1) {ones} {zeros})")
            else:
                lanes.append(f"((_ zero_extend {deb - 1}) {bit0})")
        return vec_pack_lanes(lanes)
    # Widening UXTL/UXTL2/SXTL/SXTL2: (8->16, 16->32, 32->64)
    nlanes = 128 // deb
    base_lane = nlanes if hi_flag else 0
    ext_op = "sign_extend" if is_sext else "zero_extend"
    ext_bits = deb - seb
    lanes = [
        f"((_ {ext_op} {ext_bits}) {vec_lane_extract(src, base_lane + i, seb)})"
        for i in range(nlanes)
    ]
    return vec_pack_lanes(lanes)


def encode_vec_intr(sname: str, args: List[str], ret_ty: str) -> str:
    if sname in ("vpack_trunc8", "vpack_trunc16", "vpack_trunc32"):
        deb = 8 if sname == "vpack_trunc8" else (16 if sname == "vpack_trunc16" else 32)
        seb = deb * 2
        half = 128 // seb
        va, vb = args[0], args[1]
        lanes_a = [f"((_ extract {i * seb + deb - 1} {i * seb}) {va})" for i in range(half)]
        lanes_b = [f"((_ extract {i * seb + deb - 1} {i * seb}) {vb})" for i in range(half)]
        return vec_pack_lanes(lanes_a + lanes_b)
    if sname == "usub_sat_v16":
        va, vb = args[0], args[1]
        lanes = []
        for i in range(16):
            ai = vec_lane_extract(va, i, 8)
            bi = vec_lane_extract(vb, i, 8)
            lanes.append(f"(ite (bvugt {ai} {bi}) (bvsub {ai} {bi}) {bv_lit(0, 8)})")
        return vec_pack_lanes(lanes)
    if sname == "uadd_sat_v16":
        va, vb = args[0], args[1]
        lanes = []
        for i in range(16):
            ai = vec_lane_extract(va, i, 8)
            bi = vec_lane_extract(vb, i, 8)
            s9 = f"(bvadd ((_ zero_extend 1) {ai}) ((_ zero_extend 1) {bi}))"
            lanes.append(f"(ite (= ((_ extract 8 8) {s9}) #b1) {bv_lit(255, 8)} ((_ extract 7 0) {s9}))")
        return vec_pack_lanes(lanes)
    if sname == "vreduce_add":
        va = args[0]
        w = TY_BITS[ret_ty]
        nlanes = 128 // w
        acc = vec_lane_extract(va, 0, w)
        for i in range(1, nlanes):
            acc = f"(bvadd {acc} {vec_lane_extract(va, i, w)})"
        return acc
    if sname == "vreduce_or":
        va = args[0]
        if ret_ty == "bool":
            acc = vec_lane_extract(va, 0, 8)
            for i in range(1, 16):
                acc = f"(bvor {acc} {vec_lane_extract(va, i, 8)})"
            return f"((_ extract 0 0) {acc})"
        w = TY_BITS[ret_ty]
        nlanes = 128 // w
        acc = vec_lane_extract(va, 0, w)
        for i in range(1, nlanes):
            acc = f"(bvor {acc} {vec_lane_extract(va, i, w)})"
        return acc
    if sname in ("vreduce_smax", "vreduce_smin", "vreduce_umax", "vreduce_umin"):
        va = args[0]
        w = TY_BITS[ret_ty]
        nlanes = 128 // w
        cmp_op = {
            "vreduce_smax": "bvsgt",
            "vreduce_smin": "bvslt",
            "vreduce_umax": "bvugt",
            "vreduce_umin": "bvult",
        }[sname]
        acc = vec_lane_extract(va, 0, w)
        for i in range(1, nlanes):
            lane = vec_lane_extract(va, i, w)
            acc = f"(ite ({cmp_op} {lane} {acc}) {lane} {acc})"
        return acc
    raise ValueError(f"Unhandled vector intr {sname}")


@dataclasses.dataclass
class EncodedFunc:
    ret_reached: str
    ret_vals: List[str]
    mem_ext_exit: Dict[int, str]
    ub_conds: List[str]
    bound_conds: List[str]
    pre_ext_ptr_conds: List[str]
    written_ext_regs: Set[int]


def collect_partitionable_ext_regs(func: FuncIR, topo: List[int], slot_derived: Set[int]) -> Optional[Set[int]]:
    """
    Returns the set of non-zero external region IDs if EVERY external memory
    access in `func` has a non-zero `reg` (and no external memcpy/memset),
    meaning distinct `reg` IDs are guaranteed disjoint by `alias_disjoint`.
    """
    regs: Set[int] = set()
    for bid in topo:
        for inst in func.blocks[bid].insts:
            if inst.op in ("load", "store"):
                if inst.args[0] not in slot_derived:
                    if inst.reg is None or inst.reg == 0:
                        return None
                    regs.add(inst.reg)
            elif inst.op == "intr" and inst.subop in ("memcpy", "memmove", "memset"):
                if inst.args[0] not in slot_derived:
                    return None
                if inst.subop in ("memcpy", "memmove") and inst.args[1] not in slot_derived:
                    return None
    return regs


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
    mem_ext_init_map: Dict[int, str],
    is_before: bool,
    dyn_memset_bound: int = 16,
    partitioned_ext: bool = False,
    noalias_params: Optional[Set[int]] = None,
) -> EncodedFunc:
    mem_sort = "(Array (_ BitVec 64) (_ BitVec 8))"
    mem_local_init = (
        sb.fresh(f"{prefix}_mem_loc0", mem_sort, f"((as const {mem_sort}) #x00)")
        if uses_mem
        else ""
    )
    ext_reg_keys = sorted(mem_ext_init_map.keys())

    # Assign disjoint base addresses for each local stack slot in [SLOT_REGION_LO, SLOT_REGION_HI)
    slot_bases: Dict[int, int] = {}
    cur_slot_addr = SLOT_REGION_LO + 0x10000
    for sid in sorted(func.slots.keys()):
        slot_bases[sid] = cur_slot_addr
        sz = max(func.slots[sid].size, 1)
        stride = ((sz + 0xFFFF) // 0x10000) * 0x10000 + 0x10000
        cur_slot_addr += stride

    def ext_key(reg: Optional[int]) -> int:
        return reg if (partitioned_ext and reg is not None and reg in mem_ext_init_map) else 0

    def is_local_addr_expr(addr: str) -> str:
        return f"(and (bvuge {addr} {bv_lit(SLOT_REGION_LO, 64)}) (bvult {addr} {bv_lit(SLOT_REGION_HI, 64)}))"

    def read_byte(mem_loc: str, mem_ext_map: Dict[int, str], addr: str, ptr_is_slot: bool, reg: Optional[int] = None) -> str:
        if ptr_is_slot:
            return f"(select {mem_loc} {addr})"
        ek = ext_key(reg)
        if not escaped_slots:
            return f"(select {mem_ext_map[ek]} {addr})"
        return f"(ite {is_local_addr_expr(addr)} (select {mem_loc} {addr}) (select {mem_ext_map[ek]} {addr}))"

    def write_byte(
        mem_loc: str, mem_ext_map: Dict[int, str], addr: str, byte_val: str, ptr_is_slot: bool, reg: Optional[int] = None
    ) -> Tuple[str, Dict[int, str]]:
        if ptr_is_slot:
            new_loc = sb.fresh(f"{prefix}_ml", mem_sort, f"(store {mem_loc} {addr} {byte_val})")
            return new_loc, mem_ext_map
        ek = ext_key(reg)
        new_map = dict(mem_ext_map)
        if not escaped_slots:
            new_map[ek] = sb.fresh(f"{prefix}_me", mem_sort, f"(store {mem_ext_map[ek]} {addr} {byte_val})")
            return mem_loc, new_map
        cond = is_local_addr_expr(addr)
        new_loc = sb.fresh(f"{prefix}_ml", mem_sort, f"(ite {cond} (store {mem_loc} {addr} {byte_val}) {mem_loc})")
        new_map[ek] = sb.fresh(f"{prefix}_me", mem_sort, f"(ite {cond} {mem_ext_map[ek]} (store {mem_ext_map[ek]} {addr} {byte_val}))")
        return new_loc, new_map

    def write_byte_cond(
        mem_loc: str, mem_ext_map: Dict[int, str], addr: str, byte_val: str, guard: str, ptr_is_slot: bool, reg: Optional[int] = None
    ) -> Tuple[str, Dict[int, str]]:
        if ptr_is_slot:
            new_loc = sb.fresh(f"{prefix}_ml", mem_sort, f"(ite {guard} (store {mem_loc} {addr} {byte_val}) {mem_loc})")
            return new_loc, mem_ext_map
        ek = ext_key(reg)
        new_map = dict(mem_ext_map)
        if not escaped_slots:
            new_map[ek] = sb.fresh(f"{prefix}_me", mem_sort, f"(ite {guard} (store {mem_ext_map[ek]} {addr} {byte_val}) {mem_ext_map[ek]})")
            return mem_loc, new_map
        is_loc = is_local_addr_expr(addr)
        new_loc = sb.fresh(
            f"{prefix}_ml", mem_sort, f"(ite (and {guard} {is_loc}) (store {mem_loc} {addr} {byte_val}) {mem_loc})"
        )
        new_map[ek] = sb.fresh(
            f"{prefix}_me", mem_sort, f"(ite (and {guard} (not {is_loc})) (store {mem_ext_map[ek]} {addr} {byte_val}) {mem_ext_map[ek]})"
        )
        return new_loc, new_map

    reach_var: Dict[int, str] = {}
    edge_var: Dict[Tuple[int, int], str] = {}
    mem_loc_out: Dict[int, str] = {}
    mem_ext_out: Dict[int, Dict[int, str]] = {}
    val_var: Dict[int, str] = {}
    ovf_flag_var: Dict[int, str] = {}

    ub_conds: List[str] = []
    bound_conds: List[str] = []
    pre_ext_ptr_conds: List[str] = []
    written_ext_regs: Set[int] = set()
    # (reach, addr_expr, nbytes, reg, is_store) for non-zero alias region disjointness when unpartitioned
    ext_reg_accesses: List[Tuple[str, str, int, int, bool]] = []

    def get_val(vid: int) -> str:
        if vid in val_var:
            return val_var[vid]
        if vid in func.loop_last_defs:
            lty, pairs = func.loop_last_defs[vid]
            lw = TY_BITS[lty]
            live = [(ub, vv) for ub, vv in pairs if ub in reach_var and vv in val_var]
            if not live:
                expr = bv_lit(0, lw)
            else:
                expr = val_var[live[0][1]]
                for ub, vv in live[1:]:
                    expr = f"(ite {reach_var[ub]} {val_var[vv]} {expr})"
            val_var[vid] = sb.bind(f"{prefix}_v{vid}", f"(_ BitVec {lw})", expr)
            return val_var[vid]
        raise KeyError(f"SSA value %v{vid} not yet defined in {prefix}")

    ret_entries: List[Tuple[str, List[str], Dict[int, str]]] = []

    for bid in topo:
        blk = func.blocks[bid]
        if bid == 0:
            r_b = sb.bind(f"{prefix}_reach_b0", "Bool", "true")
            cur_loc = mem_local_init
            cur_ext = dict(mem_ext_init_map)
        else:
            in_preds = [p for p in preds[bid] if (p, bid) in edge_var]
            r_b = sb.bind(f"{prefix}_reach_b{bid}", "Bool", smt_or([edge_var[(p, bid)] for p in in_preds]))
            if not uses_mem:
                cur_loc = ""
                cur_ext = {}
            elif len(in_preds) == 1:
                cur_loc = mem_loc_out[in_preds[0]]
                cur_ext = dict(mem_ext_out[in_preds[0]])
            else:
                # Skip redundant ite when all preds share the identical array symbol!
                if len({mem_loc_out[p] for p in in_preds}) == 1:
                    cur_loc = mem_loc_out[in_preds[0]]
                else:
                    loc_expr = mem_loc_out[in_preds[-1]]
                    for p in reversed(in_preds[:-1]):
                        loc_expr = f"(ite {edge_var[(p, bid)]} {mem_loc_out[p]} {loc_expr})"
                    cur_loc = sb.fresh(f"{prefix}_ml_in_b{bid}", mem_sort, loc_expr)
                cur_ext = {}
                for ek in ext_reg_keys:
                    if len({mem_ext_out[p][ek] for p in in_preds}) == 1:
                        cur_ext[ek] = mem_ext_out[in_preds[0]][ek]
                    else:
                        ext_expr = mem_ext_out[in_preds[-1]][ek]
                        for p in reversed(in_preds[:-1]):
                            ext_expr = f"(ite {edge_var[(p, bid)]} {mem_ext_out[p][ek]} {ext_expr})"
                        cur_ext[ek] = sb.fresh(f"{prefix}_me_r{ek}_in_b{bid}", mem_sort, ext_expr)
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

            elif op == "vconst":
                assert inst.vid is not None and inst.vconst_words is not None
                w0 = inst.vconst_words[0] & ((1 << 64) - 1)
                w1 = inst.vconst_words[1] & ((1 << 64) - 1)
                val_var[inst.vid] = bv_lit((w1 << 64) | w0, 128)

            elif op == "slot_addr":
                assert inst.vid is not None and inst.slot_id is not None
                val_var[inst.vid] = bv_lit(slot_bases[inst.slot_id], 64)

            elif op == "phi":
                assert inst.vid is not None
                live_pairs: List[Tuple[int, int]] = []
                seen_p: Dict[int, int] = {}
                for pb, pv in inst.phi_in:
                    if (pb, bid) in edge_var and (pv in val_var or pv in func.loop_last_defs):
                        if pb in seen_p:
                            if seen_p[pb] != pv:
                                raise ValueError(f"Conflicting duplicate phi predecessor bb{pb} in bb{bid}")
                            continue
                        seen_p[pb] = pv
                        live_pairs.append((pb, pv))
                if not live_pairs:
                    expr = bv_lit(0, w)
                elif len(live_pairs) == 1:
                    expr = get_val(live_pairs[0][1])
                else:
                    expr = get_val(live_pairs[-1][1])
                    for pb, pv in reversed(live_pairs[:-1]):
                        expr = f"(ite {edge_var[(pb, bid)]} {get_val(pv)} {expr})"
                val_var[inst.vid] = sb.bind(vname, sort, expr)

            elif op == "select":
                assert inst.vid is not None
                c = get_val(inst.args[0])
                tv = get_val(inst.args[1])
                fv = get_val(inst.args[2])
                cty = func.inst_by_vid[inst.args[0]].ty
                if inst.ty == "v128" and cty == "v128":
                    # NEON BSL: (m & t) | (~m & f)
                    expr = f"(bvor (bvand {c} {tv}) (bvand (bvnot {c}) {fv}))"
                else:
                    expr = f"(ite (= {c} #b1) {tv} {fv})"
                val_var[inst.vid] = sb.bind(vname, sort, expr)

            elif op == "icmp":
                assert inst.vid is not None and inst.subop is not None
                a = get_val(inst.args[0])
                b = get_val(inst.args[1])
                if inst.ty == "v128":
                    assert inst.aux is not None
                    eb = (inst.aux >> 8) & 0xFF
                    val_var[inst.vid] = sb.bind(vname, "(_ BitVec 128)", encode_vec_icmp(inst.subop, a, b, eb))
                else:
                    val_var[inst.vid] = sb.bind(vname, "(_ BitVec 1)", encode_icmp(inst.subop, a, b))

            elif op == "vextract":
                assert inst.vid is not None
                vec_v = get_val(inst.args[0])
                idx_vid = inst.args[1]
                eb = inst.elem_bits if inst.elem_bits is not None else TY_BITS[inst.ty]
                eff_eb = 8 if eb <= 8 else (16 if eb <= 16 else (32 if eb <= 32 else 64))
                nlanes = 128 // eff_eb
                idx_inst = func.inst_by_vid[idx_vid]
                if idx_inst.op == "const" and idx_inst.const_val is not None:
                    lk = idx_inst.const_val & (nlanes - 1)
                    raw = vec_lane_extract(vec_v, lk, eff_eb)
                else:
                    idx_v = get_val(idx_vid)
                    idx_w = TY_BITS[idx_inst.ty]
                    masked_idx = sb.fresh(f"{prefix}_vext_idx", f"(_ BitVec {idx_w})", f"(bvand {idx_v} {bv_lit(nlanes - 1, idx_w)})")
                    raw = vec_lane_extract(vec_v, nlanes - 1, eff_eb)
                    for k in range(nlanes - 2, -1, -1):
                        raw = f"(ite (= {masked_idx} {bv_lit(k, idx_w)}) {vec_lane_extract(vec_v, k, eff_eb)} {raw})"
                if w == eff_eb:
                    expr = raw
                elif w < eff_eb:
                    expr = f"((_ extract {w - 1} 0) {raw})"
                else:
                    expr = f"((_ zero_extend {w - eff_eb}) {raw})"
                val_var[inst.vid] = sb.bind(vname, sort, expr)

            elif op == "vinsert":
                assert inst.vid is not None
                vec_v = get_val(inst.args[0])
                val_vid = inst.args[1]
                idx_vid = inst.args[2]
                val_ty = func.inst_by_vid[val_vid].ty
                val_w = TY_BITS[val_ty]
                eb = inst.elem_bits if inst.elem_bits is not None else val_w
                eff_eb = 8 if eb <= 8 else (16 if eb <= 16 else (32 if eb <= 32 else 64))
                nlanes = 128 // eff_eb
                ev_raw = get_val(val_vid)
                if val_w == eff_eb:
                    ev = ev_raw
                elif val_w < eff_eb:
                    ev = f"((_ zero_extend {eff_eb - val_w}) {ev_raw})"
                else:
                    ev = f"((_ extract {eff_eb - 1} 0) {ev_raw})"
                idx_inst = func.inst_by_vid[idx_vid]
                if idx_inst.op == "const" and idx_inst.const_val is not None:
                    lk = idx_inst.const_val & (nlanes - 1)
                    lanes = [ev if k == lk else vec_lane_extract(vec_v, k, eff_eb) for k in range(nlanes)]
                else:
                    idx_v = get_val(idx_vid)
                    idx_w = TY_BITS[idx_inst.ty]
                    masked_idx = sb.fresh(f"{prefix}_vins_idx", f"(_ BitVec {idx_w})", f"(bvand {idx_v} {bv_lit(nlanes - 1, idx_w)})")
                    lanes = [
                        f"(ite (= {masked_idx} {bv_lit(k, idx_w)}) {ev} {vec_lane_extract(vec_v, k, eff_eb)})"
                        for k in range(nlanes)
                    ]
                val_var[inst.vid] = sb.bind(vname, "(_ BitVec 128)", vec_pack_lanes(lanes))

            elif op == "vshuffle":
                assert inst.vid is not None and inst.shuf_mask is not None and inst.elem_bits is not None
                v0 = get_val(inst.args[0])
                v1 = get_val(inst.args[1])
                eb = inst.elem_bits
                eff_eb = 8 if eb <= 8 else (16 if eb <= 16 else (32 if eb <= 32 else 64))
                nlanes = 128 // eff_eb
                mask = inst.shuf_mask
                all_zero = len(mask) > 0 and all(m in (0, None) for m in mask)
                if all_zero:
                    l0 = vec_lane_extract(v0, 0, eff_eb)
                    lanes = [l0 for _ in range(nlanes)]
                else:
                    lanes = []
                    for k in range(nlanes):
                        if k < len(mask) and mask[k] is not None:
                            mv = mask[k]
                            assert mv is not None
                            if mv < nlanes:
                                lanes.append(vec_lane_extract(v0, mv, eff_eb))
                            else:
                                lanes.append(vec_lane_extract(v1, (mv - nlanes) & (nlanes - 1), eff_eb))
                        else:
                            lanes.append(bv_lit(0, eff_eb))
                val_var[inst.vid] = sb.bind(vname, "(_ BitVec 128)", vec_pack_lanes(lanes))

            elif op in SUPPORTED_BINARY_OPS:
                assert inst.vid is not None
                a = get_val(inst.args[0])
                b = get_val(inst.args[1])
                if inst.ty == "v128":
                    eb = inst.elem_bits if inst.elem_bits is not None else 0
                    expr = encode_vec_binop(op, a, b, eb, r_b, is_before, ub_conds)
                elif op == "add" or op == "ptr_add":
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
                src_v = get_val(src_vid)
                src_ty = func.inst_by_vid[src_vid].ty
                src_w = TY_BITS[src_ty]
                if inst.ty == "v128" and src_ty == "v128":
                    if op == "bitcast":
                        expr = src_v
                    else:
                        assert inst.aux is not None
                        expr = encode_vec_cast(op, src_v, inst.aux)
                elif op == "trunc":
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
                    cond_v = get_val(inst.args[0])
                    ub_conds.append(f"(and {r_b} (= {cond_v} #b0))")
                elif sname in SUPPORTED_VEC_INTRS:
                    assert inst.vid is not None
                    vargs = [get_val(a_vid) for a_vid in inst.args]
                    val_var[inst.vid] = sb.bind(vname, sort, encode_vec_intr(sname, vargs, inst.ty))
                elif sname == "ctlz":
                    assert inst.vid is not None
                    val_var[inst.vid] = sb.bind(vname, sort, encode_ctlz(get_val(inst.args[0]), w))
                elif sname == "cttz":
                    assert inst.vid is not None
                    val_var[inst.vid] = sb.bind(vname, sort, encode_cttz(get_val(inst.args[0]), w))
                elif sname == "ctpop":
                    assert inst.vid is not None
                    val_var[inst.vid] = sb.bind(vname, sort, encode_ctpop(get_val(inst.args[0]), w))
                elif sname == "bswap":
                    assert inst.vid is not None
                    val_var[inst.vid] = sb.bind(vname, sort, encode_bswap(get_val(inst.args[0]), w))
                elif sname == "fshl":
                    assert inst.vid is not None
                    val_var[inst.vid] = sb.bind(
                        vname, sort,
                        encode_funnel_shift(True, get_val(inst.args[0]), get_val(inst.args[1]), get_val(inst.args[2]), w),
                    )
                elif sname == "fshr":
                    assert inst.vid is not None
                    val_var[inst.vid] = sb.bind(
                        vname, sort,
                        encode_funnel_shift(False, get_val(inst.args[0]), get_val(inst.args[1]), get_val(inst.args[2]), w),
                    )
                elif sname in OVF_INTRS:
                    assert inst.vid is not None
                    a = get_val(inst.args[0])
                    b = get_val(inst.args[1])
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
                elif sname in ("memcpy", "memmove"):
                    dst_vid, src_vid, len_vid = inst.args[0], inst.args[1], inst.args[2]
                    nbytes = func.inst_by_vid[len_vid].const_val
                    assert nbytes is not None
                    dst_v = get_val(dst_vid)
                    src_v = get_val(src_vid)
                    dst_slot = dst_vid in slot_derived
                    src_slot = src_vid in slot_derived
                    if nbytes > 0:
                        ov_cond = (
                            f"(or (bvult (bvsub {dst_v} {src_v}) {bv_lit(nbytes, 64)}) "
                            f"(bvult (bvsub {src_v} {dst_v}) {bv_lit(nbytes, 64)}))"
                        )
                        if sname == "memcpy":
                            # LLVM memcpy allows dst == src (exact self-copy) but partial overlap is UB!
                            # Modeling this on both BEFORE (precondition) and AFTER (target UB) ensures any
                            # unsound memmove -> memcpy downgrade produces an immediate Z3 COUNTEREXAMPLE.
                            partial_ov = f"(and (distinct {dst_v} {src_v}) {ov_cond})"
                            ub_conds.append(f"(and {r_b} {partial_ov})")
                        if is_before and noalias_params:
                            # LLVM noalias write-disjointness precondition for distinct param/slot roots
                            def _root_obj(v: int) -> Tuple[str, int]:
                                cur = v
                                for _ in range(32):
                                    ci = func.inst_by_vid.get(cur)
                                    if ci is None:
                                        return ("other", cur)
                                    if ci.op == "ptr_add" or (ci.op == "bitcast" and ci.ty == "ptr"):
                                        cur = ci.args[0]
                                        continue
                                    if ci.op == "param" and ci.param_idx is not None:
                                        return ("param", ci.param_idx)
                                    if ci.op == "slot_addr" and ci.slot_id is not None:
                                        return ("slot", ci.slot_id)
                                    return ("other", cur)
                                return ("other", cur)
                            rd = _root_obj(dst_vid)
                            rs = _root_obj(src_vid)
                            na_disj = False
                            if rd[0] == "param" and rd[1] in noalias_params:
                                if (rs[0] == "param" and rs[1] != rd[1]) or rs[0] == "slot":
                                    na_disj = True
                            if rs[0] == "param" and rs[1] in noalias_params:
                                if (rd[0] == "param" and rd[1] != rs[1]) or rd[0] == "slot":
                                    na_disj = True
                            if na_disj:
                                pre_ext_ptr_conds.append(f"(=> {r_b} (not {ov_cond}))")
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
                    snap_loc, snap_ext = cur_loc, dict(cur_ext)
                    if not dst_slot:
                        written_ext_regs.add(0)
                    for k in range(nbytes):
                        sa = src_v if k == 0 else f"(bvadd {src_v} {bv_lit(k, 64)})"
                        da = dst_v if k == 0 else f"(bvadd {dst_v} {bv_lit(k, 64)})"
                        bval = read_byte(snap_loc, snap_ext, sa, src_slot)
                        cur_loc, cur_ext = write_byte(cur_loc, cur_ext, da, bval, dst_slot)
                elif sname == "memset":
                    dst_vid, byte_vid, len_vid = inst.args[0], inst.args[1], inst.args[2]
                    len_inst = func.inst_by_vid[len_vid]
                    dst_v = get_val(dst_vid)
                    dst_slot = dst_vid in slot_derived
                    if not dst_slot:
                        written_ext_regs.add(0)
                    bty_w = TY_BITS[func.inst_by_vid[byte_vid].ty]
                    bv_raw = get_val(byte_vid)
                    bval = bv_raw if bty_w == 8 else (
                        f"((_ extract 7 0) {bv_raw})" if bty_w > 8 else f"((_ zero_extend {8 - bty_w}) {bv_raw})"
                    )
                    if len_inst.op == "const" and len_inst.const_val is not None:
                        nbytes = len_inst.const_val
                        if is_before and nbytes > 0 and not dst_slot and not escaped_slots:
                            end_a = f"(bvadd {dst_v} {bv_lit(nbytes - 1, 64)})"
                            pre_ext_ptr_conds.append(
                                f"(=> {r_b} (and (bvule {dst_v} {end_a}) (or (bvult {end_a} {bv_lit(SLOT_REGION_LO, 64)}) (bvuge {dst_v} {bv_lit(SLOT_REGION_HI, 64)}))))"
                            )
                        for k in range(nbytes):
                            da = dst_v if k == 0 else f"(bvadd {dst_v} {bv_lit(k, 64)})"
                            cur_loc, cur_ext = write_byte(cur_loc, cur_ext, da, bval, dst_slot)
                    else:
                        # Bounded symbolic memset: exact for len <= dyn_memset_bound, flags bound_conds if len > dyn_memset_bound
                        len_v = get_val(len_vid)
                        len_w = TY_BITS[len_inst.ty]
                        len64 = len_v if len_w == 64 else f"((_ zero_extend {64 - len_w}) {len_v})"
                        bound_conds.append(f"(and {r_b} (bvugt {len64} {bv_lit(dyn_memset_bound, 64)}))")
                        for k in range(dyn_memset_bound):
                            da = dst_v if k == 0 else f"(bvadd {dst_v} {bv_lit(k, 64)})"
                            in_range = f"(bvult {bv_lit(k, 64)} {len64})"
                            if is_before and not dst_slot and not escaped_slots:
                                pre_ext_ptr_conds.append(
                                    f"(=> (and {r_b} {in_range}) (or (bvult {da} {bv_lit(SLOT_REGION_LO, 64)}) (bvuge {da} {bv_lit(SLOT_REGION_HI, 64)})))"
                                )
                            cur_loc, cur_ext = write_byte_cond(cur_loc, cur_ext, da, bval, f"(and {r_b} {in_range})", dst_slot)
                else:
                    raise ValueError(f"Unhandled intr {sname}")

            elif op == "extract_result":
                assert inst.vid is not None
                prod_vid = inst.args[0]
                if inst.extract_idx == 0:
                    val_var[inst.vid] = sb.bind(vname, sort, get_val(prod_vid))
                else:
                    val_var[inst.vid] = sb.bind(vname, "(_ BitVec 1)", ovf_flag_var[prod_vid])

            elif op == "load":
                assert inst.vid is not None
                ptr_vid = inst.args[0]
                ptr_v = get_val(ptr_vid)
                ptr_slot = ptr_vid in slot_derived
                nbytes = TY_BYTES[inst.ty]
                if is_before and not ptr_slot:
                    if not escaped_slots:
                        end_a = ptr_v if nbytes == 1 else f"(bvadd {ptr_v} {bv_lit(nbytes - 1, 64)})"
                        pre_ext_ptr_conds.append(
                            f"(=> {r_b} (and (bvule {ptr_v} {end_a}) (or (bvult {end_a} {bv_lit(SLOT_REGION_LO, 64)}) (bvuge {ptr_v} {bv_lit(SLOT_REGION_HI, 64)}))))"
                        )
                    if not partitioned_ext and inst.reg is not None and inst.reg != 0:
                        ext_reg_accesses.append((r_b, ptr_v, nbytes, inst.reg, False))
                byte_exprs = []
                for k in range(nbytes):
                    addr_k = ptr_v if k == 0 else f"(bvadd {ptr_v} {bv_lit(k, 64)})"
                    byte_exprs.append(read_byte(cur_loc, cur_ext, addr_k, ptr_slot, inst.reg))
                if inst.ty == "bool":
                    expr = f"((_ extract 0 0) {byte_exprs[0]})"
                elif nbytes == 1:
                    expr = byte_exprs[0]
                else:
                    expr = byte_exprs[0]
                    for b_hi in byte_exprs[1:]:
                        expr = f"(concat {b_hi} {expr})"
                val_var[inst.vid] = sb.bind(vname, sort, expr)

            elif op == "store":
                ptr_vid, val_vid = inst.args[0], inst.args[1]
                ptr_v = get_val(ptr_vid)
                v_v = get_val(val_vid)
                v_ty = func.inst_by_vid[val_vid].ty
                ptr_slot = ptr_vid in slot_derived
                nbytes = TY_BYTES[v_ty]
                if not ptr_slot:
                    written_ext_regs.add(ext_key(inst.reg))
                if is_before and not ptr_slot:
                    if not escaped_slots:
                        end_a = ptr_v if nbytes == 1 else f"(bvadd {ptr_v} {bv_lit(nbytes - 1, 64)})"
                        pre_ext_ptr_conds.append(
                            f"(=> {r_b} (and (bvule {ptr_v} {end_a}) (or (bvult {end_a} {bv_lit(SLOT_REGION_LO, 64)}) (bvuge {ptr_v} {bv_lit(SLOT_REGION_HI, 64)}))))"
                        )
                    if not partitioned_ext and inst.reg is not None and inst.reg != 0:
                        ext_reg_accesses.append((r_b, ptr_v, nbytes, inst.reg, True))
                if v_ty == "bool":
                    b0 = f"((_ zero_extend 7) {v_v})"
                    cur_loc, cur_ext = write_byte(cur_loc, cur_ext, ptr_v, b0, ptr_slot, inst.reg)
                else:
                    for k in range(nbytes):
                        addr_k = ptr_v if k == 0 else f"(bvadd {ptr_v} {bv_lit(k, 64)})"
                        bk = v_v if nbytes == 1 else f"((_ extract {8 * k + 7} {8 * k}) {v_v})"
                        cur_loc, cur_ext = write_byte(cur_loc, cur_ext, addr_k, bk, ptr_slot, inst.reg)

            elif op == "br":
                tgt = inst.targets[0]
                edge_var[(bid, tgt)] = sb.bind(f"{prefix}_e_b{bid}_b{tgt}", "Bool", r_b)

            elif op == "cond_br":
                c = get_val(inst.args[0])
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
                sv = get_val(inst.args[0])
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
                rvals = [get_val(rv) for rv in inst.args]
                ret_entries.append((r_b, rvals, dict(cur_ext)))

            elif op == "unreachable":
                ub_conds.append(r_b)

            elif op == "bound_exceeded":
                bound_conds.append(r_b)

            else:
                raise ValueError(f"Unsupported op during encode: {op}")

        mem_loc_out[bid] = cur_loc
        mem_ext_out[bid] = cur_ext

    # Enforce OxoIR non-zero alias region disjointness when unpartitioned
    if is_before and not partitioned_ext and len(ext_reg_accesses) >= 2:
        for i in range(len(ext_reg_accesses)):
            r1, a1, s1, reg1, st1 = ext_reg_accesses[i]
            e1 = a1 if s1 == 1 else f"(bvadd {a1} {bv_lit(s1 - 1, 64)})"
            for j in range(i + 1, len(ext_reg_accesses)):
                r2, a2, s2, reg2, st2 = ext_reg_accesses[j]
                if reg1 != reg2 and (st1 or st2):
                    e2 = a2 if s2 == 1 else f"(bvadd {a2} {bv_lit(s2 - 1, 64)})"
                    pre_ext_ptr_conds.append(
                        f"(=> (and {r1} {r2}) (or (bvult {e1} {a2}) (bvult {e2} {a1})))"
                    )

    # Combine all return sites (mutually exclusive in a DAG!)
    if not ret_entries:
        ret_reached = sb.bind(f"{prefix}_returns", "Bool", "false")
        ret_vals = [bv_lit(0, TY_BITS[t]) for t in func.ret_tys]
        mem_ext_exit = dict(mem_ext_init_map)
    else:
        ret_reached = sb.bind(f"{prefix}_returns", "Bool", smt_or([r for r, _, _ in ret_entries]))
        ret_vals = []
        for ri, rty in enumerate(func.ret_tys):
            rw = TY_BITS[rty]
            expr = ret_entries[-1][1][ri]
            for r_cond, rvs, _ in reversed(ret_entries[:-1]):
                expr = f"(ite {r_cond} {rvs[ri]} {expr})"
            ret_vals.append(sb.bind(f"{prefix}_ret_{ri}", f"(_ BitVec {rw})", expr))
        mem_ext_exit = {}
        if uses_mem:
            for ek in ext_reg_keys:
                if len({m_ex[ek] for _, _, m_ex in ret_entries}) == 1:
                    mem_ext_exit[ek] = ret_entries[0][2][ek]
                else:
                    m_expr = ret_entries[-1][2][ek]
                    for r_cond, _, m_ex in reversed(ret_entries[:-1]):
                        m_expr = f"(ite {r_cond} {m_ex[ek]} {m_expr})"
                    mem_ext_exit[ek] = sb.fresh(f"{prefix}_mem_ext_r{ek}_exit", mem_sort, m_expr)

    return EncodedFunc(
        ret_reached=ret_reached,
        ret_vals=ret_vals,
        mem_ext_exit=mem_ext_exit,
        ub_conds=ub_conds,
        bound_conds=bound_conds,
        pre_ext_ptr_conds=pre_ext_ptr_conds,
        written_ext_regs=written_ext_regs,
    )


@dataclasses.dataclass
class TvResult:
    func_name: str
    status: str         # "PROVED", "COUNTEREXAMPLE", "TIMEOUT", "UNSUPPORTED_LOOP", "UNSUPPORTED_OP", "ERROR"
    detail: str = ""
    smt2: str = ""
    model: str = ""
    elapsed_ms: float = 0.0
    is_bounded_loop: bool = False


def verify_function_pair(
    before: FuncIR,
    after: FuncIR,
    z3_path: str = "/opt/homebrew/bin/z3",
    timeout_sec: float = 5.0,
    unroll_k: int = 5,
    noalias_params: Optional[Set[int]] = None,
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

    is_bounded = False
    dag_b = compute_dag_topo(before)
    if dag_b is None:
        if unroll_k <= 0:
            return TvResult(before.name, "UNSUPPORTED_LOOP", detail="CFG has backedge/cycle", elapsed_ms=(time.perf_counter() - t0) * 1000.0)
        unr_b = unroll_simple_loops(before, unroll_k)
        if unr_b is None:
            return TvResult(before.name, "UNSUPPORTED_LOOP", detail="before:complex/nested/multi-latch loop", elapsed_ms=(time.perf_counter() - t0) * 1000.0)
        before, _ = unr_b
        dag_b = compute_dag_topo(before)
        if dag_b is None:
            return TvResult(before.name, "UNSUPPORTED_LOOP", detail="before:unroll_not_acyclic", elapsed_ms=(time.perf_counter() - t0) * 1000.0)
        is_bounded = True

    dag_a = compute_dag_topo(after)
    if dag_a is None:
        if unroll_k <= 0:
            return TvResult(before.name, "UNSUPPORTED_LOOP", detail="after:CFG has backedge/cycle", elapsed_ms=(time.perf_counter() - t0) * 1000.0)
        unr_a = unroll_simple_loops(after, unroll_k)
        if unr_a is None:
            return TvResult(before.name, "UNSUPPORTED_LOOP", detail="after:complex/nested/multi-latch loop", elapsed_ms=(time.perf_counter() - t0) * 1000.0)
        after, _ = unr_a
        dag_a = compute_dag_topo(after)
        if dag_a is None:
            return TvResult(before.name, "UNSUPPORTED_LOOP", detail="after:unroll_not_acyclic", elapsed_ms=(time.perf_counter() - t0) * 1000.0)
        is_bounded = True

    topo_b, preds_b = dag_b
    topo_a, preds_a = dag_a

    unsup_b, sd_b, esc_b, ext_st_b, mem_b = analyze_support_and_slots(before, topo_b)
    if unsup_b is not None:
        return TvResult(before.name, "UNSUPPORTED_OP", detail=f"before:{unsup_b}", elapsed_ms=(time.perf_counter() - t0) * 1000.0, is_bounded_loop=is_bounded)
    unsup_a, sd_a, esc_a, ext_st_a, mem_a = analyze_support_and_slots(after, topo_a)
    if unsup_a is not None:
        return TvResult(before.name, "UNSUPPORTED_OP", detail=f"after:{unsup_a}", elapsed_ms=(time.perf_counter() - t0) * 1000.0, is_bounded_loop=is_bounded)

    uses_mem = mem_b or mem_a
    dyn_memset_bound = max(unroll_k * 8, 16)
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
    mem_ext_init_map: Dict[int, str] = {}
    partitioned_ext = False
    if uses_mem:
        regs_b = collect_partitionable_ext_regs(before, topo_b, sd_b) if (not esc_b and not esc_a) else None
        regs_a = collect_partitionable_ext_regs(after, topo_a, sd_a) if (not esc_b and not esc_a) else None
        if regs_b is not None and regs_a is not None and len(regs_b | regs_a) >= 2:
            partitioned_ext = True
            for r in sorted(regs_b | regs_a):
                mname = f"mem_ext_r{r}"
                sb.emit(f"(declare-const {mname} {mem_sort})")
                mem_ext_init_map[r] = mname
        else:
            sb.emit(f"(declare-const mem_ext0 {mem_sort})")
            mem_ext_init_map[0] = "mem_ext0"

    enc_b = encode_func_smt(
        sb, "B", before, topo_b, preds_b, sd_b, esc_b, ext_st_b, uses_mem, param_vars, mem_ext_init_map,
        is_before=True, dyn_memset_bound=dyn_memset_bound, partitioned_ext=partitioned_ext,
        noalias_params=noalias_params,
    )
    enc_a = encode_func_smt(
        sb, "A", after, topo_a, preds_a, sd_a, esc_a, ext_st_a, uses_mem, param_vars, mem_ext_init_map,
        is_before=False, dyn_memset_bound=dyn_memset_bound, partitioned_ext=partitioned_ext,
        noalias_params=noalias_params,
    )

    # Preconditions: BEFORE has no UB, stays within loop unroll bound, returns, and external memory accesses don't collide with local slot arena
    ub_before = sb.bind("ub_before", "Bool", smt_or(enc_b.ub_conds))
    ub_after = sb.bind("ub_after", "Bool", smt_or(enc_a.ub_conds))
    bound_before = sb.bind("bound_before", "Bool", smt_or(enc_b.bound_conds))
    bound_after = sb.bind("bound_after", "Bool", smt_or(enc_a.bound_conds))
    sb.emit(f"(assert (not {ub_before}))")
    sb.emit(f"(assert (not {bound_before}))")
    sb.emit(f"(assert {enc_b.ret_reached})")
    for c in enc_b.pre_ext_ptr_conds:
        sb.emit(f"(assert {c})")

    # Snapshot precondition-only prefix for sound finite-domain case-split guard if needed
    pre_smt_lines = list(sb.lines)

    # Bad conditions: AFTER hits UB, AFTER exceeds bound when BEFORE didn't, AFTER fails to return, return value differs, or external memory differs
    bad_terms: List[str] = [ub_after, bound_after, f"(not {enc_a.ret_reached})"]
    for rb, ra in zip(enc_b.ret_vals, enc_a.ret_vals):
        bad_terms.append(f"(distinct {rb} {ra})")

    written_regs = sorted(enc_b.written_ext_regs | enc_a.written_ext_regs)
    if written_regs:
        sb.emit("(declare-const probe_addr (_ BitVec 64))")
        sb.emit(
            f"(assert (or (bvult probe_addr {bv_lit(SLOT_REGION_LO, 64)}) "
            f"(bvuge probe_addr {bv_lit(SLOT_REGION_HI, 64)})))"
        )
        for ek in written_regs:
            bad_terms.append(
                f"(distinct (select {enc_b.mem_ext_exit[ek]} probe_addr) (select {enc_a.mem_ext_exit[ek]} probe_addr))"
            )

    sb.emit(f"(assert {smt_or(bad_terms)})")
    base_smt_no_check = "\n".join(sb.lines) + "\n"
    smt2 = base_smt_no_check + "(check-sat)\n(get-model)\n"

    def run_z3_query(query_smt: str, t_sec: float) -> Tuple[str, str, str]:
        t_ms = max(100, int(t_sec * 1000))
        try:
            proc = subprocess.run(
                [z3_path, "-smt2", f"-T:{int(max(1, round(t_sec)))}", f"-t:{t_ms}", "-in"],
                input=query_smt,
                capture_output=True,
                text=True,
                timeout=t_sec + 2.0,
            )
        except subprocess.TimeoutExpired:
            return "timeout", "", ""
        ol = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
        f_tok = ol[0] if ol else ""
        return f_tok, proc.stdout, proc.stderr

    def format_sat_result(stdout: str, used_smt: str) -> TvResult:
        model_txt = "\n".join(stdout.splitlines()[1:]).strip()
        summary_bits = []
        for pv in param_vars + [f"B_ret_{i}" for i in range(len(before.ret_tys))] + [f"A_ret_{i}" for i in range(len(after.ret_tys))] + ["ub_after", "bound_after", "A_returns", "probe_addr"]:
            mm = re.search(rf"\(define-fun\s+{re.escape(pv)}\s+\(\)\s+[^\n]+\n\s+([^)\n]+)\)", model_txt)
            if mm:
                summary_bits.append(f"{pv}={mm.group(1).strip()}")
        return TvResult(
            before.name,
            "COUNTEREXAMPLE",
            detail=", ".join(summary_bits) if summary_bits else "sat (see model)",
            smt2=used_smt,
            model=model_txt,
            elapsed_ms=(time.perf_counter() - t0) * 1000.0,
            is_bounded_loop=is_bounded,
        )

    # For bounded loops with memory, try fast direct query first (1.5s), then sound Z3-verified trip-count case split!
    direct_timeout = min(timeout_sec, 1.5) if (is_bounded and uses_mem) else timeout_sec
    first, stdout, stderr = run_z3_query(smt2, direct_timeout)

    if first == "unsat":
        return TvResult(before.name, "PROVED", detail=f"bounded(K={unroll_k})" if is_bounded else "", smt2=smt2, elapsed_ms=(time.perf_counter() - t0) * 1000.0, is_bounded_loop=is_bounded)
    if first == "sat":
        return format_sat_result(stdout, smt2)

    # Sound Z3-verified finite-domain case split for bounded counted loops:
    # First PROVE with Z3 that Preconditions => p_idx in {0..K} (or <0 U {0..K}), then prove every case!
    if is_bounded and (first in ("timeout", "unknown") or "timeout" in stdout.lower()):
        pre_prefix = "\n".join(pre_smt_lines) + "\n"
        for idx, pty in enumerate(before.param_tys):
            if pty not in ("i8", "i16", "i32", "i64"):
                continue
            pw = TY_BITS[pty]
            pv = param_vars[idx]
            # Try unsigned bound: Pre => p_idx <= K
            g_u, _, _ = run_z3_query(pre_prefix + f"(assert (bvugt {pv} {bv_lit(unroll_k, pw)}))\n(check-sat)\n", 1.5)
            case_preds: Optional[List[str]] = None
            if g_u == "unsat":
                case_preds = [f"(= {pv} {bv_lit(v, pw)})" for v in range(unroll_k + 1)]
            else:
                g_s, _, _ = run_z3_query(pre_prefix + f"(assert (bvsgt {pv} {bv_lit(unroll_k, pw)}))\n(check-sat)\n", 1.5)
                if g_s == "unsat":
                    case_preds = [f"(bvslt {pv} {bv_lit(0, pw)})"] + [f"(= {pv} {bv_lit(v, pw)})" for v in range(unroll_k + 1)]
            if case_preds is not None:
                all_unsat = True
                for cp in case_preds:
                    c_smt = base_smt_no_check + f"(assert {cp})\n(check-sat)\n(get-model)\n"
                    cf, cout, _ = run_z3_query(c_smt, timeout_sec)
                    if cf == "sat":
                        return format_sat_result(cout, c_smt)
                    if cf != "unsat":
                        all_unsat = False
                        break
                if all_unsat:
                    return TvResult(
                        before.name,
                        "PROVED",
                        detail=f"bounded(K={unroll_k}, split={pv})",
                        smt2=smt2,
                        elapsed_ms=(time.perf_counter() - t0) * 1000.0,
                        is_bounded_loop=True,
                    )

    elapsed = (time.perf_counter() - t0) * 1000.0
    if first in ("unknown", "timeout") or "timeout" in stdout.lower():
        return TvResult(before.name, "TIMEOUT", detail=first or "timeout", smt2=smt2, elapsed_ms=elapsed, is_bounded_loop=is_bounded)
    return TvResult(
        before.name,
        "ERROR",
        detail=f"z3 output={stdout[:200]!r} stderr={stderr[:200]!r}",
        smt2=smt2,
        elapsed_ms=elapsed,
        is_bounded_loop=is_bounded,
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
declare void @llvm.memmove.p0.p0.i64(ptr, ptr, i64, i1)
declare void @llvm.memset.p0.i64(ptr, i8, i64, i1)
declare void @llvm.assume(i1)
declare void @llvm.lifetime.start.p0(i64, ptr)
declare void @llvm.lifetime.end.p0(i64, ptr)
declare <16 x i8> @llvm.usub.sat.v16i8(<16 x i8>, <16 x i8>)
declare <16 x i8> @llvm.uadd.sat.v16i8(<16 x i8>, <16 x i8>)
declare i8 @llvm.vector.reduce.add.v16i8(<16 x i8>)
declare i16 @llvm.vector.reduce.add.v8i16(<8 x i16>)
declare i32 @llvm.vector.reduce.add.v4i32(<4 x i32>)
declare i64 @llvm.vector.reduce.add.v2i64(<2 x i64>)
declare i8 @llvm.vector.reduce.or.v16i8(<16 x i8>)
declare i16 @llvm.vector.reduce.or.v8i16(<8 x i16>)
declare i32 @llvm.vector.reduce.or.v4i32(<4 x i32>)
declare i64 @llvm.vector.reduce.or.v2i64(<2 x i64>)
declare i8 @llvm.vector.reduce.smax.v16i8(<16 x i8>)
declare i16 @llvm.vector.reduce.smax.v8i16(<8 x i16>)
declare i32 @llvm.vector.reduce.smax.v4i32(<4 x i32>)
declare i64 @llvm.vector.reduce.smax.v2i64(<2 x i64>)
declare i8 @llvm.vector.reduce.smin.v16i8(<16 x i8>)
declare i16 @llvm.vector.reduce.smin.v8i16(<8 x i16>)
declare i32 @llvm.vector.reduce.smin.v4i32(<4 x i32>)
declare i64 @llvm.vector.reduce.smin.v2i64(<2 x i64>)
declare i8 @llvm.vector.reduce.umax.v16i8(<16 x i8>)
declare i16 @llvm.vector.reduce.umax.v8i16(<8 x i16>)
declare i32 @llvm.vector.reduce.umax.v4i32(<4 x i32>)
declare i64 @llvm.vector.reduce.umax.v2i64(<2 x i64>)
declare i8 @llvm.vector.reduce.umin.v16i8(<16 x i8>)
declare i16 @llvm.vector.reduce.umin.v8i16(<8 x i16>)
declare i32 @llvm.vector.reduce.umin.v4i32(<4 x i32>)
declare i64 @llvm.vector.reduce.umin.v2i64(<2 x i64>)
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
    # 21b. Adversarial small local memmove with forward overlap (dst > src)
    "memmove_fwd_overlap": """
define i64 @memmove_fwd_overlap(i64 %a, i64 %b, i64 %c) {
entry:
  %buf = alloca [32 x i8], align 8
  store i64 %a, ptr %buf, align 8
  %p8 = getelementptr i8, ptr %buf, i64 8
  store i64 %b, ptr %p8, align 8
  %p16 = getelementptr i8, ptr %buf, i64 16
  store i64 %c, ptr %p16, align 8
  %p24 = getelementptr i8, ptr %buf, i64 24
  store i64 0, ptr %p24, align 8
  %p4 = getelementptr i8, ptr %buf, i64 4
  call void @llvm.memmove.p0.p0.i64(ptr %p4, ptr %buf, i64 20, i1 false)
  %r0 = load i64, ptr %buf, align 8
  %r1 = load i64, ptr %p8, align 8
  %r2 = load i64, ptr %p16, align 8
  %r3 = load i64, ptr %p24, align 8
  %t1 = xor i64 %r0, %r1
  %t2 = add i64 %t1, %r2
  %t3 = xor i64 %t2, %r3
  ret i64 %t3
}
""",
    # 21c. Adversarial small local memmove with backward overlap (dst < src)
    "memmove_bwd_overlap": """
define i64 @memmove_bwd_overlap(i64 %a, i64 %b, i64 %c, i64 %d) {
entry:
  %buf = alloca [32 x i8], align 8
  store i64 %a, ptr %buf, align 8
  %p8 = getelementptr i8, ptr %buf, i64 8
  store i64 %b, ptr %p8, align 8
  %p16 = getelementptr i8, ptr %buf, i64 16
  store i64 %c, ptr %p16, align 8
  %p24 = getelementptr i8, ptr %buf, i64 24
  store i64 %d, ptr %p24, align 8
  %p5 = getelementptr i8, ptr %buf, i64 5
  call void @llvm.memmove.p0.p0.i64(ptr %buf, ptr %p5, i64 23, i1 false)
  %r0 = load i64, ptr %buf, align 8
  %r1 = load i64, ptr %p8, align 8
  %r2 = load i64, ptr %p16, align 8
  %r3 = load i64, ptr %p24, align 8
  %t1 = add i64 %r0, %r1
  %t2 = xor i64 %t1, %r2
  %t3 = add i64 %t2, %r3
  ret i64 %t3
}
""",
    # 21d. Wave K2.1: Multi-hop chained memcpy with mismatched widths (40->40->32->4->4->2 + 32->2->2->1)
    "k21_chained_memcpy_mismatched_widths": """
define i64 @k21_chained_memcpy_mismatched_widths(i1 %cond, i64 %a, i64 %b, i64 %c, i64 %d, i8 %t0, i8 %t1, i16 %w2, i8 %b4, i8 %b5) {
entry:
  %s0 = alloca [40 x i8], align 8
  %s1 = alloca [40 x i8], align 8
  %s2 = alloca [40 x i8], align 8
  %s3 = alloca [32 x i8], align 8
  %s4 = alloca [4 x i8], align 2
  %s5 = alloca [4 x i8], align 2
  %s6 = alloca [2 x i8], align 2
  %s7 = alloca [2 x i8], align 1
  %s8 = alloca [2 x i8], align 1
  %s9 = alloca [1 x i8], align 1
  store i64 0, ptr %s0, align 8
  store i8 %t0, ptr %s0, align 1
  %p0_8 = getelementptr i8, ptr %s0, i64 8
  store i64 %a, ptr %p0_8, align 8
  %p0_16 = getelementptr i8, ptr %s0, i64 16
  store i64 %b, ptr %p0_16, align 8
  %p0_24 = getelementptr i8, ptr %s0, i64 24
  store i64 %c, ptr %p0_24, align 8
  %p0_32 = getelementptr i8, ptr %s0, i64 32
  store i64 0, ptr %p0_32, align 8
  store i8 %t1, ptr %p0_32, align 1
  %p0_34 = getelementptr i8, ptr %s0, i64 34
  store i16 %w2, ptr %p0_34, align 2
  %p0_36 = getelementptr i8, ptr %s0, i64 36
  store i8 %b4, ptr %p0_36, align 1
  %p0_37 = getelementptr i8, ptr %s0, i64 37
  store i8 %b5, ptr %p0_37, align 1
  br i1 %cond, label %left, label %right
left:
  call void @llvm.memcpy.p0.p0.i64(ptr %s1, ptr %s0, i64 40, i1 false)
  br label %join
right:
  store i64 %d, ptr %p0_24, align 8
  call void @llvm.memcpy.p0.p0.i64(ptr %s1, ptr %s0, i64 40, i1 false)
  br label %join
join:
  call void @llvm.memcpy.p0.p0.i64(ptr %s2, ptr %s1, i64 40, i1 false)
  %tag = load i8, ptr %s2, align 1
  %s2_8 = getelementptr i8, ptr %s2, i64 8
  call void @llvm.memcpy.p0.p0.i64(ptr %s3, ptr %s2_8, i64 32, i1 false)
  %s3_16 = getelementptr i8, ptr %s3, i64 16
  %v24 = load i64, ptr %s3_16, align 8
  %s3_24 = getelementptr i8, ptr %s3, i64 24
  call void @llvm.memcpy.p0.p0.i64(ptr %s4, ptr %s3_24, i64 4, i1 false)
  call void @llvm.memcpy.p0.p0.i64(ptr %s5, ptr %s4, i64 4, i1 false)
  %f32 = load i8, ptr %s5, align 1
  %s5_2 = getelementptr i8, ptr %s5, i64 2
  call void @llvm.memcpy.p0.p0.i64(ptr %s6, ptr %s5_2, i64 2, i1 false)
  %f34 = load i16, ptr %s6, align 2
  %s3_28 = getelementptr i8, ptr %s3, i64 28
  call void @llvm.memcpy.p0.p0.i64(ptr %s7, ptr %s3_28, i64 2, i1 false)
  call void @llvm.memcpy.p0.p0.i64(ptr %s8, ptr %s7, i64 2, i1 false)
  %f36 = load i8, ptr %s8, align 1
  %s8_1 = getelementptr i8, ptr %s8, i64 1
  call void @llvm.memcpy.p0.p0.i64(ptr %s9, ptr %s8_1, i64 1, i1 false)
  %f37 = load i8, ptr %s9, align 1
  %z0 = zext i8 %tag to i64
  %z1 = zext i8 %f32 to i64
  %z2 = zext i16 %f34 to i64
  %z3 = zext i8 %f36 to i64
  %z4 = zext i8 %f37 to i64
  %r0 = xor i64 %v24, %z0
  %r1 = add i64 %r0, %z1
  %r2 = xor i64 %r1, %z2
  %r3 = add i64 %r2, %z3
  %r4 = xor i64 %r3, %z4
  ret i64 %r4
}
""",
    # 21e. Wave K2.1: Multi-hop enum copy with mixed bool/i8 tag and padding bytes (never copy through Ty.Bool!)
    "k21_enum_bool_tag_padding_chain": """
define i64 @k21_enum_bool_tag_padding_chain(i1 %as_bool, i8 %raw_tag, i16 %pad_hi, i64 %payload) {
entry:
  %a = alloca [16 x i8], align 8
  %b = alloca [16 x i8], align 8
  %c = alloca [16 x i8], align 8
  store i64 0, ptr %a, align 8
  store i8 %raw_tag, ptr %a, align 1
  %a2 = getelementptr i8, ptr %a, i64 2
  store i16 %pad_hi, ptr %a2, align 2
  %a8 = getelementptr i8, ptr %a, i64 8
  store i64 %payload, ptr %a8, align 8
  call void @llvm.memcpy.p0.p0.i64(ptr %b, ptr %a, i64 16, i1 false)
  call void @llvm.memcpy.p0.p0.i64(ptr %c, ptr %b, i64 16, i1 false)
  br i1 %as_bool, label %tb, label %tr
tb:
  %bv = load i1, ptr %c, align 1
  %bz = zext i1 %bv to i64
  %c8 = getelementptr i8, ptr %c, i64 8
  %pv = load i64, ptr %c8, align 8
  %r0 = add i64 %pv, %bz
  ret i64 %r0
tr:
  %rv = load i8, ptr %c, align 1
  %rz = zext i8 %rv to i64
  %c2 = getelementptr i8, ptr %c, i64 2
  %pw = load i16, ptr %c2, align 2
  %pz = zext i16 %pw to i64
  %sh = shl i64 %pz, 8
  %r1 = or i64 %rz, %sh
  ret i64 %r1
}
""",
    # 21f. Wave K2.1: Promotability-gated 80B typed struct memcpy + partial overwrite + SROA
    "k21_promotable_80b_memcpy_sroa": """
define i64 @k21_promotable_80b_memcpy_sroa(i64 %x0, i64 %x1, i64 %x2, i64 %x3, i1 %ov) {
entry:
  %a = alloca [80 x i8], align 8
  %b = alloca [80 x i8], align 8
  store i64 %x0, ptr %a, align 8
  %a8 = getelementptr i8, ptr %a, i64 8
  store i64 %x1, ptr %a8, align 8
  %a16 = getelementptr i8, ptr %a, i64 16
  store i64 %x2, ptr %a16, align 8
  %a24 = getelementptr i8, ptr %a, i64 24
  store i64 %x3, ptr %a24, align 8
  %a32 = getelementptr i8, ptr %a, i64 32
  store i64 %x0, ptr %a32, align 8
  %a40 = getelementptr i8, ptr %a, i64 40
  store i64 %x1, ptr %a40, align 8
  %a48 = getelementptr i8, ptr %a, i64 48
  store i64 %x2, ptr %a48, align 8
  %a56 = getelementptr i8, ptr %a, i64 56
  store i64 %x3, ptr %a56, align 8
  %a64 = getelementptr i8, ptr %a, i64 64
  store i64 %x0, ptr %a64, align 8
  %a72 = getelementptr i8, ptr %a, i64 72
  store i64 %x1, ptr %a72, align 8
  br i1 %ov, label %do_ov, label %skip_ov
do_ov:
  store i64 %x3, ptr %a40, align 8
  call void @llvm.memcpy.p0.p0.i64(ptr %b, ptr %a, i64 80, i1 false)
  br label %done
skip_ov:
  call void @llvm.memcpy.p0.p0.i64(ptr %b, ptr %a, i64 80, i1 false)
  br label %done
done:
  %r0 = load i64, ptr %b, align 8
  %b40 = getelementptr i8, ptr %b, i64 40
  %r5 = load i64, ptr %b40, align 8
  %b72 = getelementptr i8, ptr %b, i64 72
  %r9 = load i64, ptr %b72, align 8
  %s0 = add i64 %r0, %r5
  %s1 = xor i64 %s0, %r9
  ret i64 %s1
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
    # 29. Wave J3-2: flip_ord switch-to-arithmetic (unreachable default + reachable default)
    "j32_flip_ord_unreach": """
define i8 @j32_flip_ord_unreach(i8 %x) {
entry:
  switch i8 %x, label %bad [
    i8 0, label %c0
    i8 1, label %c1
    i8 2, label %c2
  ]
c0:
  ret i8 2
c1:
  ret i8 1
c2:
  ret i8 0
bad:
  unreachable
}
""",
    "j32_dense_switch_default": """
define i32 @j32_dense_switch_default(i32 %x) {
entry:
  switch i32 %x, label %def [
    i32 5, label %c5
    i32 6, label %c6
    i32 7, label %c7
  ]
c5:
  ret i32 15
c6:
  ret i32 16
c7:
  ret i32 17
def:
  ret i32 99
}
""",
    # 30. Wave J3-2: Xor(ICmp, 1) + double negation + Select/CondBr swap
    "j32_xor_icmp_bool_folds": """
define i64 @j32_xor_icmp_bool_folds(i64 %a, i64 %b, i1 %flag) {
entry:
  %n1 = xor i1 %flag, true
  %n2 = xor i1 %n1, true
  %c = icmp slt i64 %a, %b
  %nc = xor i1 %c, true
  %sel = select i1 %n1, i64 111, i64 222
  br i1 %nc, label %t_blk, label %f_blk
t_blk:
  %z = zext i1 %n2 to i64
  %r1 = add i64 %sel, %z
  ret i64 %r1
f_blk:
  %r2 = sub i64 %sel, %a
  ret i64 %r2
}
""",
    # 31. Wave K2.3c-S1: sub-word overlapping integer pack/unpack across {i16, i32, i64}, Bool, non-zero offsets & straddling
    "k23c_s1_i16_pack_unpack_copy": """
define i16 @k23c_s1_i16_pack_unpack_copy(i8 %a, i8 %b, i1 %sel) {
entry:
  %s0 = alloca i16, align 1
  %s1 = alloca i16, align 1
  store i16 0, ptr %s0, align 1
  store i8 %a, ptr %s0, align 1
  %p0_1 = getelementptr inbounds i8, ptr %s0, i64 1
  store i8 %b, ptr %p0_1, align 1
  %w = load i16, ptr %s0, align 1
  store i16 %w, ptr %s1, align 1
  %x0 = load i8, ptr %s1, align 1
  %p1_1 = getelementptr inbounds i8, ptr %s1, i64 1
  %x1 = load i8, ptr %p1_1, align 1
  %z0 = zext i8 %x0 to i16
  %z1 = zext i8 %x1 to i16
  %sh = shl i16 %z1, 8
  %re = or i16 %z0, %sh
  %res = select i1 %sel, i16 %w, i16 %re
  ret i16 %res
}
""",
    "k23c_s1_i32_subfields": """
define i32 @k23c_s1_i32_subfields(i32 %init, i8 %b0, i8 %b1, i16 %h2, i1 %cond) {
entry:
  %s = alloca i32, align 4
  store i32 %init, ptr %s, align 4
  %p1 = getelementptr inbounds i8, ptr %s, i64 1
  %p2 = getelementptr inbounds i8, ptr %s, i64 2
  br i1 %cond, label %t, label %f
t:
  store i8 %b0, ptr %s, align 1
  store i16 %h2, ptr %p2, align 2
  br label %join
f:
  store i8 %b1, ptr %p1, align 1
  br label %join
join:
  %w = load i32, ptr %s, align 4
  %l1 = load i8, ptr %p1, align 1
  %z1 = zext i8 %l1 to i32
  %res = xor i32 %w, %z1
  ret i32 %res
}
""",
    "k23c_s1_i64_two_i32_off8": """
define i64 @k23c_s1_i64_two_i32_off8(i64 %tag, i32 %lo, i32 %hi) {
entry:
  %s = alloca [16 x i8], align 8
  store i64 %tag, ptr %s, align 8
  %p8 = getelementptr inbounds i8, ptr %s, i64 8
  store i64 0, ptr %p8, align 8
  store i32 %lo, ptr %p8, align 4
  %p12 = getelementptr inbounds i8, ptr %s, i64 12
  store i32 %hi, ptr %p12, align 4
  %t = load i64, ptr %s, align 8
  %w = load i64, ptr %p8, align 1
  %res = add i64 %t, %w
  ret i64 %res
}
""",
    "k23c_s1_bool_clear_upper7": """
define i16 @k23c_s1_bool_clear_upper7(i16 %init, i1 %b0, i1 %b1, i1 %which) {
entry:
  %s = alloca i16, align 2
  store i16 %init, ptr %s, align 2
  %p1 = getelementptr inbounds i8, ptr %s, i64 1
  br i1 %which, label %w0, label %w1
w0:
  store i1 %b0, ptr %s, align 1
  br label %join
w1:
  store i1 %b1, ptr %p1, align 1
  br label %join
join:
  %w = load i16, ptr %s, align 2
  %rb0 = load i1, ptr %s, align 1
  %rb1 = load i1, ptr %p1, align 1
  %z0 = zext i1 %rb0 to i16
  %z1 = zext i1 %rb1 to i16
  %t0 = add i16 %w, %z0
  %t1 = xor i16 %t0, %z1
  ret i16 %t1
}
""",
    "k23c_s1_i64_4field_vm_shape": """
define i64 @k23c_s1_i64_4field_vm_shape(i8 %op, i8 %fl, i16 %imm, i32 %arg) {
entry:
  %s = alloca i64, align 8
  store i64 0, ptr %s, align 8
  store i8 %op, ptr %s, align 1
  %p1 = getelementptr inbounds i8, ptr %s, i64 1
  store i8 %fl, ptr %p1, align 1
  %p2 = getelementptr inbounds i8, ptr %s, i64 2
  store i16 %imm, ptr %p2, align 2
  %p4 = getelementptr inbounds i8, ptr %s, i64 4
  store i32 %arg, ptr %p4, align 4
  %w = load i64, ptr %s, align 8
  %e2 = load i16, ptr %p2, align 2
  %e4 = load i32, ptr %p4, align 4
  %z2 = zext i16 %e2 to i64
  %z4 = zext i32 %e4 to i64
  %r0 = xor i64 %w, %z2
  %r1 = add i64 %r0, %z4
  ret i64 %r1
}
""",
    "k23c_s1_straddling_neg": """
define i32 @k23c_s1_straddling_neg(i32 %a, i32 %b, i16 %c) {
entry:
  %s = alloca [8 x i8], align 4
  store i32 %a, ptr %s, align 4
  %p4 = getelementptr inbounds i8, ptr %s, i64 4
  store i32 %b, ptr %p4, align 4
  %p3 = getelementptr inbounds i8, ptr %s, i64 3
  store i16 %c, ptr %p3, align 1
  %r0 = load i32, ptr %s, align 4
  %r1 = load i32, ptr %p4, align 4
  %res = xor i32 %r0, %r1
  ret i32 %res
}
""",
    "k23c_s1_pure_copy_i16": """
define i8 @k23c_s1_pure_copy_i16(i8 %a, i8 %b) {
entry:
  %s0 = alloca i16, align 1
  %s1 = alloca i16, align 1
  store i16 0, ptr %s0, align 1
  store i8 %a, ptr %s0, align 1
  %p0_1 = getelementptr inbounds i8, ptr %s0, i64 1
  store i8 %b, ptr %p0_1, align 1
  %w = load i16, ptr %s0, align 1
  store i16 %w, ptr %s1, align 1
  %x0 = load i8, ptr %s1, align 1
  %p1_1 = getelementptr inbounds i8, ptr %s1, i64 1
  %x1 = load i8, ptr %p1_1, align 1
  %res = xor i8 %x0, %x1
  ret i8 %res
}
""",
    "k23c_s1_copy_cross_block_intervening": """
define i16 @k23c_s1_copy_cross_block_intervening(i8 %a, i8 %b, i8 %c, i1 %cond) {
entry:
  %s0 = alloca i16, align 1
  %s1 = alloca i16, align 1
  store i16 0, ptr %s0, align 1
  store i8 %a, ptr %s0, align 1
  %p0_1 = getelementptr inbounds i8, ptr %s0, i64 1
  store i8 %b, ptr %p0_1, align 1
  %w = load i16, ptr %s0, align 1
  store i8 %c, ptr %s0, align 1
  br i1 %cond, label %bb1, label %bb2
bb1:
  store i16 %w, ptr %s1, align 1
  br label %join
bb2:
  store i16 4660, ptr %s1, align 1
  br label %join
join:
  %x0 = load i8, ptr %s1, align 1
  %p1_1 = getelementptr inbounds i8, ptr %s1, i64 1
  %x1 = load i8, ptr %p1_1, align 1
  %y0 = load i8, ptr %s0, align 1
  %z0 = zext i8 %x0 to i16
  %z1 = zext i8 %x1 to i16
  %zy = zext i8 %y0 to i16
  %sh = shl i16 %z1, 8
  %pk = or i16 %z0, %sh
  %res = xor i16 %pk, %zy
  ret i16 %res
}
""",
    "k23c_s1_self_copy_i32": """
define i32 @k23c_s1_self_copy_i32(i8 %a, i8 %b, i16 %h, i8 %clobber) {
entry:
  %s = alloca i32, align 4
  store i32 0, ptr %s, align 4
  store i8 %a, ptr %s, align 1
  %p1 = getelementptr inbounds i8, ptr %s, i64 1
  store i8 %b, ptr %p1, align 1
  %p2 = getelementptr inbounds i8, ptr %s, i64 2
  store i16 %h, ptr %p2, align 2
  %w = load i32, ptr %s, align 4
  store i8 %clobber, ptr %s, align 1
  store i32 %w, ptr %s, align 4
  %r0 = load i8, ptr %s, align 1
  %r1 = load i8, ptr %p1, align 1
  %r2 = load i16, ptr %p2, align 2
  %z0 = zext i8 %r0 to i32
  %z1 = zext i8 %r1 to i32
  %z2 = zext i16 %r2 to i32
  %t0 = shl i32 %z1, 8
  %t1 = shl i32 %z2, 16
  %t2 = or i32 %z0, %t0
  %res = or i32 %t2, %t1
  ret i32 %res
}
""",
    "k23c_s1_i64_split_with_gaps": """
define i8 @k23c_s1_i64_split_with_gaps(i8 %v3) {
entry:
  %s0 = alloca i64, align 8
  %s1 = alloca i64, align 8
  store i64 81985529216486895, ptr %s0, align 8
  %p0_3 = getelementptr inbounds i8, ptr %s0, i64 3
  store i8 %v3, ptr %p0_3, align 1
  %w = load i64, ptr %s0, align 8
  store i64 %w, ptr %s1, align 8
  %p1_3 = getelementptr inbounds i8, ptr %s1, i64 3
  %r3 = load i8, ptr %p1_3, align 1
  %r0 = load i8, ptr %s1, align 1
  %res = xor i8 %r3, %r0
  ret i8 %res
}
""",
    # 32. Wave K2.3b: Cascaded icmp.eq/ne chain -> Op.Switch + cluster split + soundness guards
    "k23b_json_delim_chain_phi": """
define i64 @k23b_json_delim_chain_phi(i8 %c, i64 %a, i64 %b) {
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
  %c6 = icmp ne i8 %c, 9
  br i1 %c6, label %dot_chk, label %hit
dot_chk:
  %c7 = icmp eq i8 %c, 46
  br i1 %c7, label %dot_hit, label %miss
dot_hit:
  %dval = add i64 %a, 77
  br label %hit
hit:
  %p1 = phi i64 [ %a, %entry ], [ %a, %b1 ], [ %a, %b2 ], [ %a, %b3 ], [ %a, %b4 ], [ %a, %b5 ], [ %a, %b6 ], [ %dval, %dot_hit ]
  %p2 = phi i64 [ %b, %entry ], [ %b, %b1 ], [ %b, %b2 ], [ %b, %b3 ], [ %b, %b4 ], [ %b, %b5 ], [ %b, %b6 ], [ %a, %dot_hit ]
  %s = add i64 %p1, %p2
  ret i64 %s
miss:
  %m = xor i64 %a, %b
  ret i64 %m
}
""",
    "k23b_i8_highbit_cluster": """
define i64 @k23b_i8_highbit_cluster(i8 %x) {
entry:
  %c0 = icmp eq i8 %x, -128
  br i1 %c0, label %hit, label %b1
b1:
  %c1 = icmp eq i8 %x, -127
  br i1 %c1, label %hit, label %b2
b2:
  %c2 = icmp eq i8 %x, -123
  br i1 %c2, label %hit, label %b3
b3:
  %c3 = icmp eq i8 %x, -119
  br i1 %c3, label %hit, label %b4
b4:
  %c4 = icmp eq i8 %x, -2
  br i1 %c4, label %hit, label %b5
b5:
  %c5 = icmp ne i8 %x, -1
  br i1 %c5, label %miss, label %hit
hit:
  ret i64 111
miss:
  ret i64 222
}
""",
    "k23b_i16_highbit_cluster": """
define i64 @k23b_i16_highbit_cluster(i16 %x) {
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
  ret i64 333
miss:
  ret i64 444
}
""",
    "k23b_dup_key_chain": """
define i64 @k23b_dup_key_chain(i8 %x) {
entry:
  %c0 = icmp eq i8 %x, 10
  br i1 %c0, label %first, label %b1
b1:
  %c1 = icmp eq i8 %x, 11
  br i1 %c1, label %hit, label %b2
b2:
  %c2 = icmp eq i8 %x, 12
  br i1 %c2, label %hit, label %b3
b3:
  %c3 = icmp eq i8 %x, 13
  br i1 %c3, label %hit, label %b4
b4:
  %c4 = icmp eq i8 %x, 14
  br i1 %c4, label %hit, label %b5
b5:
  %c5 = icmp eq i8 %x, 10
  br i1 %c5, label %late_dead, label %miss
first:
  ret i64 1000
hit:
  ret i64 2000
late_dead:
  ret i64 9999
miss:
  ret i64 3000
}
""",
    "k23b_conflicting_phi_nofold": """
define i64 @k23b_conflicting_phi_nofold(i8 %x, i64 %a, i64 %b) {
entry:
  %c0 = icmp eq i8 %x, 10
  br i1 %c0, label %hit, label %b1
b1:
  %c1 = icmp eq i8 %x, 11
  br i1 %c1, label %hit, label %b2
b2:
  %c2 = icmp eq i8 %x, 12
  br i1 %c2, label %hit, label %miss
hit:
  %p = phi i64 [ %a, %entry ], [ %b, %b1 ], [ %a, %b2 ]
  ret i64 %p
miss:
  ret i64 0
}
""",
    "k23b_i32_highbit_cluster": """
define i64 @k23b_i32_highbit_cluster(i32 %x) {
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
  ret i64 555
miss:
  ret i64 666
}
""",
    "k23b_i64_u64max_cluster": """
define i64 @k23b_i64_u64max_cluster(i64 %x, i64 %d) {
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
  %q1 = udiv i64 770, %d
  ret i64 %q1
miss:
  %q2 = udiv i64 880, %d
  ret i64 %q2
}
""",
    "k23b_dup_key_reachable_phi": """
define i64 @k23b_dup_key_reachable_phi(i8 %x, i1 %alt, i64 %a, i64 %b) {
entry:
  br i1 %alt, label %t_dup, label %c0_blk
c0_blk:
  %c0 = icmp eq i8 %x, 10
  br i1 %c0, label %hit, label %b1
b1:
  %c1 = icmp eq i8 %x, 11
  br i1 %c1, label %hit, label %b2
b2:
  %c2 = icmp eq i8 %x, 10
  br i1 %c2, label %t_dup, label %b3
b3:
  %c3 = icmp eq i8 %x, 12
  br i1 %c3, label %hit, label %miss
t_dup:
  %p = phi i64 [ %a, %entry ], [ %b, %b2 ]
  ret i64 %p
hit:
  ret i64 1111
miss:
  ret i64 2222
}
""",
    "k23d_zero_coalesce_mixed_and_disjoint_nz": """
define void @k23d_zero_coalesce_mixed_and_disjoint_nz(ptr %p, i64 %v) {
entry:
  %p8 = getelementptr inbounds i8, ptr %p, i64 8
  %p12 = getelementptr inbounds i8, ptr %p, i64 12
  %p14 = getelementptr inbounds i8, ptr %p, i64 14
  %p15 = getelementptr inbounds i8, ptr %p, i64 15
  %p16 = getelementptr inbounds i8, ptr %p, i64 16
  %p24 = getelementptr inbounds i8, ptr %p, i64 24
  store i64 0, ptr %p, align 8
  store i64 %v, ptr %p24, align 8
  store i32 0, ptr %p8, align 4
  store i8 0, ptr %p15, align 1
  store i16 0, ptr %p12, align 2
  store i8 0, ptr %p14, align 1
  store i64 0, ptr %p16, align 8
  ret void
}
""",
    "k23d_zero_coalesce_neg_1b_gap_and_alias": """
define void @k23d_zero_coalesce_neg_1b_gap_and_alias(ptr %p, ptr %q, i64 %v) {
entry:
  store i64 0, ptr %p, align 8
  %p9 = getelementptr inbounds i8, ptr %p, i64 9
  store i64 0, ptr %p9, align 1
  store i64 %v, ptr %q, align 8
  %p17 = getelementptr inbounds i8, ptr %p, i64 17
  store i64 0, ptr %p17, align 1
  ret void
}
""",
    "k23d_disjoint_memmove_and_overlap": """
define i64 @k23d_disjoint_memmove_and_overlap(ptr noalias %dst, ptr noalias %src, i64 %x) {
entry:
  %s0 = alloca [32 x i8], align 8
  %s1 = alloca [32 x i8], align 8
  store i64 %x, ptr %s0, align 8
  %s0_8 = getelementptr inbounds i8, ptr %s0, i64 8
  store i64 42, ptr %s0_8, align 8
  call void @llvm.memmove.p0.p0.i64(ptr %s1, ptr %s0, i64 16, i1 false)
  call void @llvm.memmove.p0.p0.i64(ptr %dst, ptr %src, i64 16, i1 false)
  %s1_4 = getelementptr inbounds i8, ptr %s1, i64 4
  call void @llvm.memmove.p0.p0.i64(ptr %s1_4, ptr %s1, i64 12, i1 false)
  %r = load i64, ptr %s1_4, align 4
  ret i64 %r
}
""",
    "k23d_partial_zero_memset_sroa": """
define i64 @k23d_partial_zero_memset_sroa(i64 %a, i64 %b, i64 %c, i1 %z) {
entry:
  %s = alloca [24 x i8], align 8
  %p8 = getelementptr inbounds i8, ptr %s, i64 8
  %p16 = getelementptr inbounds i8, ptr %s, i64 16
  store i64 %a, ptr %s, align 8
  store i64 %b, ptr %p8, align 8
  store i64 %c, ptr %p16, align 8
  br i1 %z, label %do_z, label %join
do_z:
  call void @llvm.memset.p0.i64(ptr %p8, i8 0, i64 16, i1 false)
  br label %join
join:
  %r0 = load i64, ptr %s, align 8
  %r1 = load i64, ptr %p8, align 8
  %r2 = load i64, ptr %p16, align 8
  %t0 = xor i64 %r0, %r1
  %t1 = add i64 %t0, %r2
  ret i64 %t1
}
""",
    "k23d_partial_zero_memset_overlap_neg": """
define i64 @k23d_partial_zero_memset_overlap_neg(i64 %a) {
entry:
  %s = alloca [16 x i8], align 8
  store i64 %a, ptr %s, align 8
  %p4 = getelementptr inbounds i8, ptr %s, i64 4
  call void @llvm.memset.p0.i64(ptr %p4, i8 0, i64 8, i1 false)
  %r = load i64, ptr %s, align 8
  ret i64 %r
}
""",
    # Rung 9: Signed-range unsigned-sub-compare peephole (scalar i8/i16/i32/i64 + boundary C=0 + Add)
    "r9_scalar_sub_cmp_all_widths": """
define i64 @r9_scalar_sub_cmp_all_widths(i8 %a, i16 %b, i32 %c, i64 %d) {
  %s0 = sub i8 %a, 32
  %p0 = icmp uge i8 %s0, 96
  %s1 = add i8 %a, -1
  %p1 = icmp ugt i8 %s1, 126
  %p2 = icmp uge i8 %a, 128
  %s3 = sub i16 %b, 100
  %p3 = icmp ult i16 %s3, 32668
  %s4 = add i32 -32, %c
  %p4 = icmp ule i32 %s4, 2147483615
  %s5 = sub i64 %d, 32
  %p5 = icmp ule i64 9223372036854775776, %s5
  %z0 = zext i1 %p0 to i64
  %z1 = zext i1 %p1 to i64
  %z2 = zext i1 %p2 to i64
  %z3 = zext i1 %p3 to i64
  %z4 = zext i1 %p4 to i64
  %z5 = zext i1 %p5 to i64
  %t0 = shl i64 %z1, 1
  %t1 = shl i64 %z2, 2
  %t2 = shl i64 %z3, 3
  %t3 = shl i64 %z4, 4
  %t4 = shl i64 %z5, 5
  %r0 = or i64 %z0, %t0
  %r1 = or i64 %r0, %t1
  %r2 = or i64 %r1, %t2
  %r3 = or i64 %r2, %t3
  %r4 = or i64 %r3, %t4
  ret i64 %r4
}
""",
    "r9_scalar_sub_cmp_negatives": """
define i64 @r9_scalar_sub_cmp_negatives(i8 %a, i32 %c, i64 %d) {
  %s0 = sub i8 %a, 32
  %p0 = icmp uge i8 %s0, 95
  %s1 = sub i8 %a, 160
  %p1 = icmp uge i8 %s1, 96
  %s2 = sub i8 32, %a
  %p2 = icmp uge i8 %s2, 96
  %s3 = sub i32 %c, 2147483648
  %p3 = icmp ult i32 %s3, 1
  %p4 = icmp uge i8 %s0, 0
  %p5 = icmp ult i8 %s0, 0
  %p6 = icmp ugt i8 %s0, 255
  %p7 = icmp ule i64 %d, -1
  %z0 = zext i1 %p0 to i64
  %z1 = zext i1 %p1 to i64
  %z2 = zext i1 %p2 to i64
  %z3 = zext i1 %p3 to i64
  %z4 = zext i1 %p4 to i64
  %z5 = zext i1 %p5 to i64
  %z6 = zext i1 %p6 to i64
  %z7 = zext i1 %p7 to i64
  %t1 = shl i64 %z1, 1
  %t2 = shl i64 %z2, 2
  %t3 = shl i64 %z3, 3
  %t4 = shl i64 %z4, 4
  %t5 = shl i64 %z5, 5
  %t6 = shl i64 %z6, 6
  %t7 = shl i64 %z7, 7
  %r0 = or i64 %z0, %t1
  %r1 = or i64 %r0, %t2
  %r2 = or i64 %r1, %t3
  %r3 = or i64 %r2, %t4
  %r4 = or i64 %r3, %t5
  %r5 = or i64 %r4, %t6
  %r6 = or i64 %r5, %t7
  ret i64 %r6
}
""",
    # Rung 9 Commit 3: Same-block identical Op.Phi GVN deduplication (reordered preds + negative swapped-preds control)
    "r9_phi_gvn_reordered_and_neg": """
define i64 @r9_phi_gvn_reordered_and_neg(i1 %c, i64 %a, i64 %b) {
entry:
  br i1 %c, label %t, label %f
t:
  %ta = add i64 %a, 3
  br label %m
f:
  %fb = add i64 %b, 5
  br label %m
m:
  %p1 = phi i64 [ %ta, %t ], [ %fb, %f ]
  %p2 = phi i64 [ %fb, %f ], [ %ta, %t ]
  %p_neg = phi i64 [ %fb, %t ], [ %ta, %f ]
  %s1 = add i64 %p1, %p2
  %s2 = xor i64 %s1, %p_neg
  ret i64 %s2
}
""",
    "r9_phi_gvn_sroa_dup_vec_hdr": """
define i64 @r9_phi_gvn_sroa_dup_vec_hdr(i1 %c, i64 %a, i64 %b) {
entry:
  %slot = alloca i64, align 8
  br i1 %c, label %t, label %f
t:
  store i64 %a, ptr %slot, align 8
  br label %m
f:
  store i64 %b, ptr %slot, align 8
  br label %m
m:
  %ir_phi = phi i64 [ %a, %t ], [ %b, %f ]
  %sroa_v = load i64, ptr %slot, align 8
  %res = add i64 %ir_phi, %sroa_v
  ret i64 %res
}
""",
    # Rung 9 Bet 1 (Part C): `phi i8 -> phi i1` narrowing positive + negative soundness cases
    "r9_bet1_phi_i8_narrow_diamond_and_icmp": """
define i64 @r9_bet1_phi_i8_narrow_diamond_and_icmp(i1 %c1, i1 %c2, i1 %b) {
entry:
  br i1 %c1, label %t, label %f
t:
  %zb = zext i1 %b to i8
  br label %m1
f:
  br label %m1
m1:
  %p1 = phi i8 [ %zb, %t ], [ 1, %f ]
  br i1 %c2, label %m2, label %f2
f2:
  br label %m2
m2:
  %p2 = phi i8 [ %p1, %m1 ], [ 0, %f2 ]
  %tr = trunc i8 %p2 to i1
  %ne0 = icmp ne i8 %p2, 0
  %eq0 = icmp eq i8 0, %p2
  %eq1 = icmp eq i8 %p2, 1
  %ne1 = icmp ne i8 1, %p2
  %a0 = select i1 %tr, i64 1, i64 0
  %a1 = select i1 %ne0, i64 2, i64 0
  %a2 = select i1 %eq0, i64 4, i64 0
  %a3 = select i1 %eq1, i64 8, i64 0
  %a4 = select i1 %ne1, i64 16, i64 0
  %s1 = add i64 %a0, %a1
  %s2 = add i64 %a2, %a3
  %s3 = add i64 %s1, %s2
  %s4 = add i64 %s3, %a4
  ret i64 %s4
}
""",
    "r9_bet1_phi_i8_narrow_negatives": """
define i64 @r9_bet1_phi_i8_narrow_negatives(i1 %c, i8 %x, i1 %b) {
entry:
  br i1 %c, label %t, label %f
t:
  %zb = zext i1 %b to i8
  br label %m
f:
  br label %m
m:
  %p_param = phi i8 [ %x, %t ], [ 0, %f ]
  %p_const2 = phi i8 [ 2, %t ], [ 0, %f ]
  %p_add = phi i8 [ %zb, %t ], [ 0, %f ]
  %tr_param = trunc i8 %p_param to i1
  %ne_param = icmp ne i8 %p_param, 0
  %ne_c2 = icmp ne i8 %p_const2, 0
  %inc = add i8 %p_add, 1
  %incz = zext i8 %inc to i64
  %a = select i1 %tr_param, i64 100, i64 0
  %b2 = select i1 %ne_param, i64 10, i64 0
  %c2 = select i1 %ne_c2, i64 1, i64 0
  %s1 = add i64 %a, %b2
  %s2 = add i64 %s1, %c2
  %s3 = add i64 %s2, %incz
  ret i64 %s3
}
""",
    # Rung 10 Bet 4: Diamond-join GVN non-clobbered load survival + known-bits Switch fold
    "r10_bet4_diamond_gvn_switch_fold": """
define i64 @r10_bet4_diamond_gvn_switch_fold(i8 %tag, i64 %x, i64 %y) {
entry:
  %slot = alloca [16 x i8], align 8
  store i8 %tag, ptr %slot, align 1
  %p8 = getelementptr inbounds i8, ptr %slot, i64 8
  store i64 %x, ptr %p8, align 8
  %c = icmp eq i8 %tag, 3
  br i1 %c, label %arm_a, label %arm_b
arm_a:
  br label %join
arm_b:
  br label %join
join:
  %v = phi i64 [ %x, %arm_a ], [ %y, %arm_b ]
  %t2 = load i8, ptr %slot, align 1
  switch i8 %t2, label %other [
    i8 0, label %tag0
    i8 1, label %tag1
  ]
tag0:
  %td0 = load i8, ptr %slot, align 1
  switch i8 %td0, label %ret0 [
    i8 3, label %bad
    i8 4, label %bad
  ]
ret0:
  %r0 = add i64 %v, 10
  ret i64 %r0
tag1:
  %td1 = load i8, ptr %slot, align 1
  switch i8 %td1, label %ret1 [
    i8 3, label %bad
    i8 4, label %bad
  ]
ret1:
  %r1 = add i64 %v, 20
  ret i64 %r1
other:
  %p8_2 = load i64, ptr %p8, align 8
  %ro = add i64 %v, %p8_2
  ret i64 %ro
bad:
  ret i64 999
}
""",
    # Rung 10 Bet 4: Diamond-join side store clobber negative case (must NOT forward across clobber!)
    "r10_bet4_diamond_gvn_side_clobber": """
define i64 @r10_bet4_diamond_gvn_side_clobber(i1 %c, i64 %a, i64 %b) {
entry:
  %slot = alloca i64, align 8
  store i64 %a, ptr %slot, align 8
  br i1 %c, label %arm_a, label %arm_b
arm_a:
  store i64 %b, ptr %slot, align 8
  br label %join
arm_b:
  br label %join
join:
  %r = load i64, ptr %slot, align 8
  ret i64 %r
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
        f.write("=== OXOIR BEFORE ===\n")
        f.write(before.raw_text + "\n\n")
        f.write("=== OXOIR AFTER ===\n")
        f.write(after.raw_text + "\n\n")
        f.write("=== Z3 MODEL ===\n")
        f.write(res.model + "\n")
    return ll_path


def inline_simple_calls_for_tv(func: FuncIR, mod_funcs: Dict[str, FuncIR], depth: int = 0) -> FuncIR:
    """
    Expand direct calls to single-block, slot-free intra-module helpers (e.g. `noinline`
    descriptor-reading / descriptor-writing helpers) into exact flat OxoIR loads/stores
    so Z3 can formally verify inter-procedural descriptor forwarding & catch hidden writes!
    """
    if depth >= 2:
        return func
    has_inlinable = False
    for blk in func.blocks.values():
        for inst in blk.insts:
            if inst.op == "call" and inst.call_target and inst.call_target != func.name and inst.call_target in mod_funcs:
                callee = mod_funcs[inst.call_target]
                if len(callee.blocks) == 1 and len(callee.slots) == 0 and len(callee.ret_tys) <= 1:
                    has_inlinable = True
                    break
        if has_inlinable:
            break
    if not has_inlinable:
        return func

    next_vid = (max(func.inst_by_vid.keys()) + 1) if func.inst_by_vid else 0
    val_remap: Dict[int, int] = {}
    new_blocks: Dict[int, Block] = {}
    new_inst_by_vid: Dict[int, Inst] = {}

    def remap_inst(src: Inst, vmap: Dict[int, int], force_reg0: bool = False) -> Inst:
        ni = dataclasses.replace(
            src,
            args=[vmap.get(a, a) for a in src.args],
            phi_in=[(pb, vmap.get(pv, pv)) for (pb, pv) in src.phi_in],
            targets=list(src.targets),
            switch_cases=list(src.switch_cases),
            vconst_words=list(src.vconst_words) if src.vconst_words is not None else None,
            shuf_mask=list(src.shuf_mask) if src.shuf_mask is not None else None,
            reg=0 if (force_reg0 and src.reg is not None) else src.reg,
        )
        return ni

    for bid, blk in func.blocks.items():
        nb_insts: List[Inst] = []
        for inst in blk.insts:
            if (
                inst.op == "call"
                and inst.call_target
                and inst.call_target != func.name
                and inst.call_target in mod_funcs
            ):
                callee = mod_funcs[inst.call_target]
                if len(callee.blocks) == 1 and len(callee.slots) == 0 and len(callee.ret_tys) <= 1:
                    cblk = next(iter(callee.blocks.values()))
                    cmap: Dict[int, int] = {}
                    call_args = [val_remap.get(a, a) for a in inst.args]
                    ret_vid: Optional[int] = None
                    for cinst in cblk.insts:
                        if cinst.op == "param":
                            pi = cinst.param_idx if cinst.param_idx is not None else 0
                            if pi < len(call_args) and cinst.vid is not None:
                                cmap[cinst.vid] = call_args[pi]
                            continue
                        if cinst.op == "ret":
                            if cinst.args:
                                ret_vid = cmap.get(cinst.args[0], cinst.args[0])
                            break
                        cloned = remap_inst(cinst, cmap, force_reg0=True)
                        if cinst.vid is not None:
                            nv = next_vid
                            next_vid += 1
                            cloned.vid = nv
                            cmap[cinst.vid] = nv
                            new_inst_by_vid[nv] = cloned
                        nb_insts.append(cloned)
                    if inst.vid is not None and ret_vid is not None:
                        val_remap[inst.vid] = ret_vid
                    continue
            ri = remap_inst(inst, val_remap)
            if ri.vid is not None:
                new_inst_by_vid[ri.vid] = ri
            nb_insts.append(ri)
        new_blocks[bid] = Block(
            blk_id=blk.blk_id, insts=nb_insts, is_loop_hdr=blk.is_loop_hdr, is_cold=blk.is_cold
        )

    # Second pass in case a forward reference (e.g. loop Phi) referenced a remapped call result
    if val_remap:
        for blk in new_blocks.values():
            for inst in blk.insts:
                inst.args = [val_remap.get(a, a) for a in inst.args]
                inst.phi_in = [(pb, val_remap.get(pv, pv)) for (pb, pv) in inst.phi_in]

    out = FuncIR(
        name=func.name,
        param_tys=list(func.param_tys),
        ret_tys=list(func.ret_tys),
        is_vararg=func.is_vararg,
        has_loops_flag=func.has_loops_flag,
        slots=dict(func.slots),
        blocks=new_blocks,
        inst_by_vid=new_inst_by_vid,
        raw_text=func.raw_text,
    )
    return inline_simple_calls_for_tv(out, mod_funcs, depth + 1)


def parse_ll_noalias_params(ll_src: str) -> Dict[str, Set[int]]:
    """Extract per-function 0-based `noalias` parameter indices from LLVM IR `define` headers."""
    res: Dict[str, Set[int]] = {}
    for m in re.finditer(r"^\s*define\b[^\n@]*@([A-Za-z0-9_.$-]+)\(", ll_src, re.MULTILINE):
        fname = m.group(1)
        pos = m.end()
        n = len(ll_src)
        depth_p = 1
        depth_b = 0
        depth_k = 0
        depth_a = 0
        cur_start = pos
        params: List[str] = []
        while pos < n and depth_p > 0:
            ch = ll_src[pos]
            if ch == "(":
                depth_p += 1
            elif ch == ")":
                depth_p -= 1
                if depth_p == 0:
                    params.append(ll_src[cur_start:pos])
                    break
            elif ch == "{":
                depth_b += 1
            elif ch == "}":
                depth_b = max(0, depth_b - 1)
            elif ch == "[":
                depth_k += 1
            elif ch == "]":
                depth_k = max(0, depth_k - 1)
            elif ch == "<":
                depth_a += 1
            elif ch == ">":
                depth_a = max(0, depth_a - 1)
            elif ch == "," and depth_p == 1 and depth_b == 0 and depth_k == 0 and depth_a == 0:
                params.append(ll_src[cur_start:pos])
                cur_start = pos + 1
            pos += 1
        na: Set[int] = set()
        for idx, ptok in enumerate(params):
            if re.search(r"\bnoalias\b", ptok):
                na.add(idx)
        if na:
            res[fname] = na
    return res


def validate_ll_file(
    ll_path: str,
    oxozone: str,
    opt_level: int,
    z3_path: str,
    timeout_sec: float,
    repro_dir: str,
    ll_src_override: Optional[str] = None,
    verbose: bool = False,
    unroll_k: int = 5,
) -> List[TvResult]:
    before_map, after_map = run_dump_opt_ir(oxozone, ll_path, opt_level=opt_level)
    results: List[TvResult] = []
    ll_src = ll_src_override if ll_src_override is not None else open(ll_path).read()
    noalias_map = parse_ll_noalias_params(ll_src)

    for fname, bf in before_map.items():
        if fname not in after_map:
            results.append(TvResult(fname, "UNSUPPORTED_OP", detail="removed by optimizer"))
            continue
        af = after_map[fname]
        bf_in = inline_simple_calls_for_tv(bf, before_map)
        af_in = inline_simple_calls_for_tv(af, after_map)
        if fname.startswith("r10_bet5_vec_"):
            has_v128 = any(
                inst.ty == "v128"
                for blk in af_in.blocks.values()
                for inst in blk.insts
            )
            if not has_v128:
                res = TvResult(fname, "ERROR", detail="expected V128 vectorization in optimized IR")
                results.append(res)
                print(f"  [ERROR] @{fname}: {res.detail}", flush=True)
                continue
        res = verify_function_pair(
            bf_in, af_in, z3_path=z3_path, timeout_sec=timeout_sec, unroll_k=unroll_k,
            noalias_params=noalias_map.get(fname),
        )
        results.append(res)
        if res.status == "COUNTEREXAMPLE":
            saved = save_repro(repro_dir, fname, ll_src, res, bf_in, af_in)
            print(f"  [COUNTEREXAMPLE] @{fname}: {res.detail} (saved -> {saved})", flush=True)
        elif verbose or res.status in ("ERROR", "TIMEOUT"):
            print(f"  [{res.status}] @{fname} ({res.elapsed_ms:.1f}ms) {res.detail}", flush=True)
    return results


# ============================================================================
# 5b. Adversarial Vector Proof Corpus (12 Functions) & Bounded Loop Corpus (6 Functions)
# ============================================================================

# ============================================================================
# 5c. Wave H2 Observable-Trap Relational Bounds & Descriptor-RO Proof Corpus
# ============================================================================
# Every trap path returns a distinct observable sentinel (instead of UB unreachable)
# so any unsound bounds-check elimination produces a real Z3 SAT counterexample!

BOUNDS_CORPUS: Dict[str, str] = {
    # 1. zstd hash-table pattern: bits in [10,20], size = 1 << (bits & 63), mask = size - 1, (h & mask) < size
    "bounds_zstd_hash_mask": """
define i64 @bounds_zstd_hash_mask(i64 %bits, i64 %h) {
entry:
  %lo = icmp ult i64 %bits, 10
  %hi = icmp ugt i64 %bits, 20
  %bad = or i1 %lo, %hi
  br i1 %bad, label %bail, label %ok
bail:
  ret i64 1
ok:
  %sh = and i64 %bits, 63
  %sz = shl i64 1, %sh
  %mask = sub i64 %sz, 1
  %idx = and i64 %h, %mask
  %oob = icmp uge i64 %idx, %sz
  br i1 %oob, label %trap, label %done
trap:
  ret i64 999001
done:
  %r = add i64 %idx, %sz
  ret i64 %r
}
""",
    # 2. zstd source-limit pattern: len >= 8, limit = len - 8, ip <= limit => ip, ip+4, ip+7 < len; ip+8 retained!
    "bounds_zstd_src_limit_obs": """
define i64 @bounds_zstd_src_limit_obs(i64 %len, i64 %ip) {
entry:
  %short = icmp ult i64 %len, 8
  br i1 %short, label %bail, label %ok_len
bail:
  ret i64 0
ok_len:
  %lim = sub i64 %len, 8
  %in_l = icmp ule i64 %ip, %lim
  br i1 %in_l, label %c0, label %bail
c0:
  %oob0 = icmp uge i64 %ip, %len
  br i1 %oob0, label %t0, label %c4
t0:
  ret i64 999010
c4:
  %ov4 = call { i64, i1 } @llvm.uadd.with.overflow.i64(i64 %ip, i64 4)
  %ip4 = extractvalue { i64, i1 } %ov4, 0
  %of4 = extractvalue { i64, i1 } %ov4, 1
  br i1 %of4, label %t4a, label %c4b
t4a:
  ret i64 999011
c4b:
  %oob4 = icmp uge i64 %ip4, %len
  br i1 %oob4, label %t4b, label %c7
t4b:
  ret i64 999012
c7:
  %ip7 = add i64 %ip, 7
  %oob7 = icmp uge i64 %ip7, %len
  br i1 %oob7, label %t7, label %c8
t7:
  ret i64 999013
c8:
  %ip8 = add i64 %ip, 8
  %oob8 = icmp uge i64 %ip8, %len
  br i1 %oob8, label %t8, label %done
t8:
  ret i64 999014
done:
  %s = add i64 %ip4, %ip7
  %s2 = add i64 %s, %ip8
  ret i64 %s2
}
""",
    # 3. Transitive relational chain: x < y && y <= z => x < z (plus x != z)
    "bounds_transitive_chain": """
define i64 @bounds_transitive_chain(i64 %x, i64 %y, i64 %z) {
entry:
  %c1 = icmp ult i64 %x, %y
  br i1 %c1, label %b1, label %bail
b1:
  %c2 = icmp ule i64 %y, %z
  br i1 %c2, label %b2, label %bail
b2:
  %oob = icmp uge i64 %x, %z
  br i1 %oob, label %trap1, label %b3
trap1:
  ret i64 999020
b3:
  %eq = icmp eq i64 %x, %z
  br i1 %eq, label %trap2, label %ok
trap2:
  ret i64 999021
ok:
  %d = sub i64 %z, %x
  ret i64 %d
bail:
  ret i64 0
}
""",
    # 4. Bitwise And & LShr upper bounds: (a & m) <= m and (a >> s) <= a
    "bounds_and_lshr_le": """
define i64 @bounds_and_lshr_le(i64 %a, i64 %m, i64 %s) {
entry:
  %x = and i64 %a, %m
  %bad1 = icmp ugt i64 %x, %m
  br i1 %bad1, label %t1, label %b1
t1:
  ret i64 999030
b1:
  %sh = and i64 %s, 63
  %y = lshr i64 %a, %sh
  %bad2 = icmp ugt i64 %y, %a
  br i1 %bad2, label %t2, label %ok
t2:
  ret i64 999031
ok:
  %r = add i64 %x, %y
  ret i64 %r
}
""",
    # 5. Bounded loop-IV monotonicity: i = phi(start, i+1) guarded by i < len => i >= start & i < len
    "bounds_loop_iv_mono": """
define i64 @bounds_loop_iv_mono(i64 %start, i64 %len) {
entry:
  br label %hdr
hdr:
  %i = phi i64 [ %start, %entry ], [ %inext, %ok ]
  %acc = phi i64 [ 0, %entry ], [ %acc2, %ok ]
  %more = icmp ult i64 %i, %len
  br i1 %more, label %body, label %exit
body:
  %bad1 = icmp ult i64 %i, %start
  br i1 %bad1, label %trap1, label %chk2
trap1:
  ret i64 999040
chk2:
  %bad2 = icmp uge i64 %i, %len
  br i1 %bad2, label %trap2, label %ok
trap2:
  ret i64 999041
ok:
  %acc2 = add i64 %acc, %i
  %inext = add i64 %i, 1
  br label %hdr
exit:
  ret i64 %acc
}
""",
    # 6. Descriptor-RO forwarding across noinline helper (callee loads ptr/len and writes *ptr = 42!)
    "bounds_desc_ro_forwarding": """
define internal void @tv_desc_ro_leaf(ptr %desc) noinline {
entry:
  %p = load ptr, ptr %desc, align 8
  %lp = getelementptr inbounds i8, ptr %desc, i64 8
  %len = load i64, ptr %lp, align 8
  %v = add i64 %len, 42
  store i64 %v, ptr %p, align 8
  ret void
}

define i64 @bounds_desc_ro_forwarding(ptr %buf, i64 %bits, i64 %h) {
entry:
  %sh = and i64 %bits, 63
  %sz = shl i64 1, %sh
  %mask = sub i64 %sz, 1
  %slot = alloca { ptr, i64 }, align 8
  store ptr %buf, ptr %slot, align 8
  %sl = getelementptr inbounds i8, ptr %slot, i64 8
  store i64 %sz, ptr %sl, align 8
  call void @tv_desc_ro_leaf(ptr %slot)
  %idx = and i64 %h, %mask
  %tlen = load i64, ptr %sl, align 8
  %oob = icmp uge i64 %idx, %tlen
  br i1 %oob, label %trap, label %ok
trap:
  ret i64 999050
ok:
  %r = add i64 %idx, %tlen
  ret i64 %r
}
""",
    # 7. Unsafe patterns that MUST keep their checks intact (Z3 proves exact preservation!)
    "bounds_unsafe_must_retain": """
define i64 @bounds_unsafe_must_retain(i64 %a, i64 %b, i64 %len, i64 %ip) {
entry:
  %lim = sub i64 %len, 8
  %c1 = icmp ule i64 %ip, %lim
  br i1 %c1, label %k1, label %s1
k1:
  %oob1 = icmp uge i64 %ip, %len
  br i1 %oob1, label %trap1, label %s1
trap1:
  ret i64 999060
s1:
  %s2 = icmp slt i64 %a, %b
  br i1 %s2, label %k2, label %s3
k2:
  %u2 = icmp uge i64 %a, %b
  br i1 %u2, label %trap2, label %s3
trap2:
  ret i64 999061
s3:
  %t_a = trunc i64 %a to i32
  %t_b = trunc i64 %b to i32
  %u3 = icmp ult i64 %a, %b
  br i1 %u3, label %k3, label %done
k3:
  %oob3 = icmp uge i32 %t_a, %t_b
  br i1 %oob3, label %trap3, label %done
trap3:
  ret i64 999062
done:
  %r = xor i64 %a, %b
  ret i64 %r
}
""",
    # Wave J2a: `(a - b) >= 64` with `b <= a` proves `a - (b + 32) >= 32` (valid fold)
    "j2a_sub_uge_valid": """
define i64 @j2a_sub_uge_valid(i64 %a, i64 %b) {
entry:
  %le = icmp ule i64 %b, %a
  br i1 %le, label %chk64, label %out
chk64:
  %rem = sub i64 %a, %b
  %ge64 = icmp uge i64 %rem, 64
  br i1 %ge64, label %body, label %out
body:
  %b32 = add i64 %b, 32
  %rem2 = sub i64 %a, %b32
  %oob = icmp ult i64 %rem2, 32
  br i1 %oob, label %trap, label %ok
trap:
  ret i64 999123
ok:
  ret i64 %rem2
out:
  ret i64 %a
}
""",
    # Wave J2a negative: `(a - b) >= 64` WITHOUT `b <= a` can wrap (a=0, b=1 -> b+32 > a! Must NOT fold trap!)
    "j2a_sub_uge_no_le_guard": """
define i64 @j2a_sub_uge_no_le_guard(i64 %a, i64 %b) {
entry:
  %rem = sub i64 %a, %b
  %ge64 = icmp uge i64 %rem, 64
  br i1 %ge64, label %body, label %out
body:
  %b32 = add i64 %b, 32
  %oob = icmp ugt i64 %b32, %a
  br i1 %oob, label %trap, label %ok
trap:
  ret i64 999124
ok:
  ret i64 %b32
out:
  ret i64 %a
}
""",
    # Wave K2.3e-1 G3: find_nth_field_byte_opt-shape Select(i<=len, len-i>=64, false) BCE
    "k23e1_select_and_find_nth_bce": """
define i64 @k23e1_select_and_find_nth_bce(i64 %len, i64 %i) {
entry:
  %le = icmp ule i64 %i, %len
  %rem = sub i64 %len, %i
  %ge64 = icmp uge i64 %rem, 64
  %guard = select i1 %le, i1 %ge64, i1 false
  br i1 %guard, label %body, label %out
body:
  %oob1a = icmp ugt i64 %i, %len
  %oob1b = icmp ult i64 %rem, 32
  %oob1 = or i1 %oob1a, %oob1b
  br i1 %oob1, label %trap1, label %chunk2
trap1:
  ret i64 999130
chunk2:
  %i32 = add i64 %i, 32
  %rem2 = sub i64 %len, %i32
  %oob2 = icmp ult i64 %rem2, 32
  br i1 %oob2, label %trap2, label %ok
trap2:
  ret i64 999131
ok:
  ret i64 %rem2
out:
  ret i64 0
}
""",
    # Wave K2.3e-1 G3 negative: false branch of Select(a, b, false) MUST NOT imply a==false or b==false
    "k23e1_select_and_false_neg": """
define i64 @k23e1_select_and_false_neg(i64 %x, i64 %y) {
entry:
  %a = icmp ult i64 %x, 10
  %b = icmp ugt i64 %y, 20
  %s = select i1 %a, i1 %b, i1 false
  br i1 %s, label %then, label %else
then:
  ret i64 1
else:
  %ra = select i1 %a, i64 10, i64 20
  %rb = select i1 %b, i64 3, i64 5
  %sum = add i64 %ra, %rb
  ret i64 %sum
}
""",
    # Wave K2.3e-1 G3 negative: true branch of Select(a, true, b) MUST NOT imply a==true or b==true
    "k23e1_select_or_true_neg": """
define i64 @k23e1_select_or_true_neg(i64 %x, i64 %y) {
entry:
  %a = icmp ult i64 %x, 10
  %b = icmp ugt i64 %y, 20
  %s = select i1 %a, i1 true, i1 %b
  br i1 %s, label %then, label %else
then:
  %ra = select i1 %a, i64 10, i64 20
  %rb = select i1 %b, i64 3, i64 5
  %sum = add i64 %ra, %rb
  ret i64 %sum
else:
  ret i64 0
}
""",
    # Wave K2.3e-1 G3 positive: false branch of Select(a, true, b) => !a && !b (non-vacuous)
    "k23e1_select_or_false": """
define i64 @k23e1_select_or_false(i64 %x, i64 %y) {
entry:
  %a = icmp uge i64 %x, 10
  %b = icmp ule i64 %y, 20
  %s = select i1 %a, i1 true, i1 %b
  br i1 %s, label %then, label %else
then:
  ret i64 0
else:
  %c1 = icmp ult i64 %x, 100
  %c2 = icmp ugt i64 %y, 5
  %ok = and i1 %c1, %c2
  %r = select i1 %ok, i64 55, i64 999
  ret i64 %r
}
""",
    # Wave K2.3e-1 G3 positive: true branch of Select(a, false, b) => !a && b (non-vacuous)
    "k23e1_select_not_a_and_b_true": """
define i64 @k23e1_select_not_a_and_b_true(i64 %x, i64 %y) {
entry:
  %a = icmp uge i64 %x, 10
  %b = icmp ugt i64 %y, 40
  %s = select i1 %a, i1 false, i1 %b
  br i1 %s, label %then, label %else
then:
  %c1 = icmp ult i64 %x, 50
  %c2 = icmp ugt i64 %y, 30
  %ok = and i1 %c1, %c2
  %r = select i1 %ok, i64 77, i64 999
  ret i64 %r
else:
  ret i64 2
}
""",
    # Wave K2.3e-1 G3 positive: false branch of Select(a, b, true) => a && !b (non-vacuous)
    "k23e1_select_a_and_not_b_false": """
define i64 @k23e1_select_a_and_not_b_false(i64 %x, i64 %y) {
entry:
  %a = icmp ult i64 %x, 10
  %b = icmp ule i64 %y, 20
  %s = select i1 %a, i1 %b, i1 true
  br i1 %s, label %then, label %else
then:
  ret i64 3
else:
  %c1 = icmp ult i64 %x, 100
  %c2 = icmp ugt i64 %y, 5
  %ok = and i1 %c1, %c2
  %r = select i1 %ok, i64 88, i64 999
  ret i64 %r
}
""",
}

VECTOR_CORPUS: Dict[str, str] = {
    # 1. Blood full-mask fold: icmp -> zext -> or -> trunc -> sext -> select (<16 x i8>)
    "vec_blood_mask_fold_i8": """
define <16 x i8> @vec_blood_mask_fold_i8(<16 x i8> %a, <16 x i8> %b, <16 x i8> %c) {
  %m1 = icmp eq <16 x i8> %a, %b
  %m2 = icmp ugt <16 x i8> %b, %c
  %z1 = zext <16 x i1> %m1 to <16 x i8>
  %z2 = zext <16 x i1> %m2 to <16 x i8>
  %o = or <16 x i8> %z1, %z2
  %t = trunc <16 x i8> %o to <16 x i1>
  %s = sext <16 x i1> %t to <16 x i8>
  %sel = select <16 x i1> %t, <16 x i8> %a, <16 x i8> %s
  ret <16 x i8> %sel
}
""",
    # 2. Blood full-mask fold for <4 x i32> and <2 x i64> with signed predicates + and/xor
    "vec_blood_mask_fold_i32_i64": """
define <4 x i32> @vec_blood_mask_fold_i32_i64(<4 x i32> %a, <4 x i32> %b, <2 x i64> %x, <2 x i64> %y) {
  %m1 = icmp slt <4 x i32> %a, %b
  %m2 = icmp sge <4 x i32> %a, <i32 -10, i32 0, i32 7, i32 2147483647>
  %z1 = zext <4 x i1> %m1 to <4 x i32>
  %z2 = zext <4 x i1> %m2 to <4 x i32>
  %an = and <4 x i32> %z1, %z2
  %t = trunc <4 x i32> %an to <4 x i1>
  %s = sext <4 x i1> %t to <4 x i32>
  %m64 = icmp ne <2 x i64> %x, %y
  %s64 = sext <2 x i1> %m64 to <2 x i64>
  %bc = bitcast <2 x i64> %s64 to <4 x i32>
  %sel = select <4 x i1> %t, <4 x i32> %a, <4 x i32> %bc
  %out = xor <4 x i32> %sel, %s
  ret <4 x i32> %out
}
""",
    # 3. VConst CSE across branches and identical lane constants
    "vec_vconst_cse": """
define <16 x i8> @vec_vconst_cse(<16 x i8> %a, <16 x i8> %b, i1 %cond) {
entry:
  %c0 = add <16 x i8> %a, <i8 1, i8 2, i8 3, i8 4, i8 5, i8 6, i8 7, i8 8, i8 9, i8 10, i8 11, i8 12, i8 13, i8 14, i8 15, i8 16>
  br i1 %cond, label %then, label %else
then:
  %t0 = xor <16 x i8> %c0, <i8 1, i8 2, i8 3, i8 4, i8 5, i8 6, i8 7, i8 8, i8 9, i8 10, i8 11, i8 12, i8 13, i8 14, i8 15, i8 16>
  br label %merge
else:
  %e0 = sub <16 x i8> %b, <i8 1, i8 2, i8 3, i8 4, i8 5, i8 6, i8 7, i8 8, i8 9, i8 10, i8 11, i8 12, i8 13, i8 14, i8 15, i8 16>
  br label %merge
merge:
  %p = phi <16 x i8> [ %t0, %then ], [ %e0, %else ]
  %res = add <16 x i8> %p, <i8 1, i8 2, i8 3, i8 4, i8 5, i8 6, i8 7, i8 8, i8 9, i8 10, i8 11, i8 12, i8 13, i8 14, i8 15, i8 16>
  ret <16 x i8> %res
}
""",
    # 4. Select(all-true, v1, v2), Select(all-false, v1, v2), Select(m, v, v)
    "vec_select_identities": """
define <4 x i32> @vec_select_identities(<4 x i32> %a, <4 x i32> %b, <4 x i32> %c) {
  %m = icmp ult <4 x i32> %a, %b
  %s_same = select <4 x i1> %m, <4 x i32> %a, <4 x i32> %a
  %s_true = select <4 x i1> <i1 true, i1 true, i1 true, i1 true>, <4 x i32> %s_same, <4 x i32> %b
  %s_false = select <4 x i1> <i1 false, i1 false, i1 false, i1 false>, <4 x i32> %b, <4 x i32> %c
  %s_mix = select <4 x i1> <i1 true, i1 false, i1 true, i1 false>, <4 x i32> %s_true, <4 x i32> %s_false
  %res = add <4 x i32> %s_mix, %s_same
  ret <4 x i32> %res
}
""",
    # 5. Constant-insert splat fold for i8, i16, i32, i64
    "vec_const_insert_splat_fold": """
define <16 x i8> @vec_const_insert_splat_fold(<16 x i8> %a) {
  %i8 = insertelement <16 x i8> poison, i8 99, i32 0
  %sp8 = shufflevector <16 x i8> %i8, <16 x i8> poison, <16 x i32> zeroinitializer
  %i16 = insertelement <8 x i16> poison, i16 1234, i32 0
  %sp16 = shufflevector <8 x i16> %i16, <8 x i16> poison, <8 x i32> zeroinitializer
  %i32 = insertelement <4 x i32> poison, i32 -55, i32 0
  %sp32 = shufflevector <4 x i32> %i32, <4 x i32> poison, <4 x i32> zeroinitializer
  %i64 = insertelement <2 x i64> poison, i64 81985529216486895, i32 0
  %sp64 = shufflevector <2 x i64> %i64, <2 x i64> poison, <2 x i32> zeroinitializer
  %b16 = bitcast <8 x i16> %sp16 to <16 x i8>
  %b32 = bitcast <4 x i32> %sp32 to <16 x i8>
  %b64 = bitcast <2 x i64> %sp64 to <16 x i8>
  %t1 = add <16 x i8> %a, %sp8
  %t2 = xor <16 x i8> %t1, %b16
  %t3 = sub <16 x i8> %t2, %b32
  %res = xor <16 x i8> %t3, %b64
  ret <16 x i8> %res
}
""",
    # 6. Vector widening (zext & sext) exercising UXTL/UXTL2/SXTL/SXTL2 (hi_flag!)
    "vec_widen_zext_sext_hi": """
define <8 x i16> @vec_widen_zext_sext_hi(<16 x i8> %a, <8 x i16> %b) {
  %w_z = zext <16 x i8> %a to <16 x i16>
  %w_s = sext <16 x i8> %a to <16 x i16>
  %z_lo = shufflevector <16 x i16> %w_z, <16 x i16> poison, <8 x i32> <i32 0, i32 1, i32 2, i32 3, i32 4, i32 5, i32 6, i32 7>
  %z_hi = shufflevector <16 x i16> %w_z, <16 x i16> poison, <8 x i32> <i32 8, i32 9, i32 10, i32 11, i32 12, i32 13, i32 14, i32 15>
  %s_lo = shufflevector <16 x i16> %w_s, <16 x i16> poison, <8 x i32> <i32 0, i32 1, i32 2, i32 3, i32 4, i32 5, i32 6, i32 7>
  %s_hi = shufflevector <16 x i16> %w_s, <16 x i16> poison, <8 x i32> <i32 8, i32 9, i32 10, i32 11, i32 12, i32 13, i32 14, i32 15>
  %t1 = add <8 x i16> %z_lo, %z_hi
  %t2 = sub <8 x i16> %s_lo, %s_hi
  %t3 = xor <8 x i16> %t1, %t2
  %res = add <8 x i16> %t3, %b
  ret <8 x i16> %res
}
""",
    # 7. Vector narrowing via VPackTrunc8 / VPackTrunc16 / VPackTrunc32
    "vec_narrow_vpack_all": """
define <16 x i8> @vec_narrow_vpack_all(<8 x i16> %a0, <8 x i16> %a1, <4 x i32> %b0, <4 x i32> %b1, <2 x i64> %c0, <2 x i64> %c1) {
  %cat16 = shufflevector <8 x i16> %a0, <8 x i16> %a1, <16 x i32> <i32 0, i32 1, i32 2, i32 3, i32 4, i32 5, i32 6, i32 7, i32 8, i32 9, i32 10, i32 11, i32 12, i32 13, i32 14, i32 15>
  %n8 = trunc <16 x i16> %cat16 to <16 x i8>
  %cat32 = shufflevector <4 x i32> %b0, <4 x i32> %b1, <8 x i32> <i32 0, i32 1, i32 2, i32 3, i32 4, i32 5, i32 6, i32 7>
  %n16 = trunc <8 x i32> %cat32 to <8 x i16>
  %cat64 = shufflevector <2 x i64> %c0, <2 x i64> %c1, <4 x i32> <i32 0, i32 1, i32 2, i32 3>
  %n32 = trunc <4 x i64> %cat64 to <4 x i32>
  %k16 = bitcast <8 x i16> %n16 to <16 x i8>
  %k32 = bitcast <4 x i32> %n32 to <16 x i8>
  %t = xor <16 x i8> %n8, %k16
  %res = add <16 x i8> %t, %k32
  ret <16 x i8> %res
}
""",
    # 8. Vector SROA: stack slot with V128 store, partial scalar overwrite, diamond load
    "vec_sroa_alloca_diamond": """
define <4 x i32> @vec_sroa_alloca_diamond(<4 x i32> %v, i32 %lane_val, i1 %c) {
entry:
  %slot = alloca [16 x i8], align 16
  store <4 x i32> %v, ptr %slot, align 16
  br i1 %c, label %b1, label %b2
b1:
  %p4 = getelementptr i8, ptr %slot, i64 4
  store i32 %lane_val, ptr %p4, align 4
  br label %merge
b2:
  %p12 = getelementptr i8, ptr %slot, i64 12
  store i32 %lane_val, ptr %p12, align 4
  br label %merge
merge:
  %out = load <4 x i32>, ptr %slot, align 16
  ret <4 x i32> %out
}
""",
    # 9. Lane carry isolation across all 4 lane widths (8, 16, 32, 64)
    "vec_lane_carry_isolation": """
define <16 x i8> @vec_lane_carry_isolation(<16 x i8> %a, <16 x i8> %b) {
  %s8 = add <16 x i8> %a, <i8 -1, i8 1, i8 -1, i8 1, i8 -1, i8 1, i8 -1, i8 1, i8 -1, i8 1, i8 -1, i8 1, i8 -1, i8 1, i8 -1, i8 1>
  %d8 = sub <16 x i8> %s8, %b
  %a16 = bitcast <16 x i8> %d8 to <8 x i16>
  %b16 = bitcast <16 x i8> %b to <8 x i16>
  %m16 = mul <8 x i16> %a16, %b16
  %a32 = bitcast <8 x i16> %m16 to <4 x i32>
  %s32 = add <4 x i32> %a32, <i32 -1, i32 1, i32 65535, i32 -65536>
  %a64 = bitcast <4 x i32> %s32 to <2 x i64>
  %s64 = sub <2 x i64> %a64, <i64 -1, i64 1>
  %res = bitcast <2 x i64> %s64 to <16 x i8>
  ret <16 x i8> %res
}
""",
    # 10. Saturating byte arithmetic (USubSatV16 / UAddSatV16) + VReduceAdd / VReduceOr
    "vec_sat_and_reduce": """
define i32 @vec_sat_and_reduce(<16 x i8> %a, <16 x i8> %b) {
  %sub = call <16 x i8> @llvm.usub.sat.v16i8(<16 x i8> %a, <16 x i8> %b)
  %add = call <16 x i8> @llvm.uadd.sat.v16i8(<16 x i8> %a, <16 x i8> %b)
  %m = icmp ugt <16 x i8> %a, %b
  %sel = select <16 x i1> %m, <16 x i8> %sub, <16 x i8> %add
  %r_add8 = call i8 @llvm.vector.reduce.add.v16i8(<16 x i8> %sel)
  %r_or8 = call i8 @llvm.vector.reduce.or.v16i8(<16 x i8> %sel)
  %v32 = bitcast <16 x i8> %sel to <4 x i32>
  %r_add32 = call i32 @llvm.vector.reduce.add.v4i32(<4 x i32> %v32)
  %z1 = zext i8 %r_add8 to i32
  %z2 = zext i8 %r_or8 to i32
  %t1 = add i32 %r_add32, %z1
  %res = xor i32 %t1, %z2
  ret i32 %res
}
""",
    # 11. Shuffles (UZP1/UZP2, reverse, cross-vector) + constant & dynamic insert/extract
    "vec_shuffle_insert_extract": """
define <4 x i32> @vec_shuffle_insert_extract(<4 x i32> %a, <4 x i32> %b, i32 %idx, i32 %val) {
  %uzp1 = shufflevector <4 x i32> %a, <4 x i32> %b, <4 x i32> <i32 0, i32 2, i32 4, i32 6>
  %uzp2 = shufflevector <4 x i32> %a, <4 x i32> %b, <4 x i32> <i32 1, i32 3, i32 5, i32 7>
  %rev = shufflevector <4 x i32> %uzp1, <4 x i32> %uzp2, <4 x i32> <i32 7, i32 2, i32 5, i32 0>
  %e_const = extractelement <4 x i32> %rev, i32 2
  %mi = and i32 %idx, 3
  %e_dyn = extractelement <4 x i32> %uzp2, i32 %mi
  %sum = add i32 %e_const, %e_dyn
  %ins1 = insertelement <4 x i32> %rev, i32 %sum, i32 1
  %ins2 = insertelement <4 x i32> %ins1, i32 %val, i32 %mi
  ret <4 x i32> %ins2
}
""",
    # 12. Vector shifts (shl/lshr/ashr) + 64-bit reductions + widened 32->64
    "vec_shifts_and_widen64": """
define i64 @vec_shifts_and_widen64(<4 x i32> %a, <4 x i32> %b) {
  %sh1 = shl <4 x i32> %a, <i32 1, i32 3, i32 5, i32 7>
  %sh2 = lshr <4 x i32> %b, <i32 2, i32 4, i32 6, i32 8>
  %sh3 = ashr <4 x i32> %a, <i32 1, i32 2, i32 3, i32 4>
  %x1 = xor <4 x i32> %sh1, %sh2
  %x2 = add <4 x i32> %x1, %sh3
  %w = sext <4 x i32> %x2 to <4 x i64>
  %lo = shufflevector <4 x i64> %w, <4 x i64> poison, <2 x i32> <i32 0, i32 1>
  %hi = shufflevector <4 x i64> %w, <4 x i64> poison, <2 x i32> <i32 2, i32 3>
  %comb = add <2 x i64> %lo, %hi
  %ra = call i64 @llvm.vector.reduce.add.v2i64(<2 x i64> %comb)
  %ro = call i64 @llvm.vector.reduce.or.v2i64(<2 x i64> %comb)
  %res = xor i64 %ra, %ro
  ret i64 %res
}
""",
    # 13. Wave K2.3e-1 G1: Duplicate VInsert/VShuffle splat CSE + idempotent vector Or (find_byte2_far pattern)
    "k23e1_vec_gvn_splat_cse": """
define <16 x i8> @k23e1_vec_gvn_splat_cse(<16 x i8> %d, i8 %b0, i8 %b1) {
  %i0 = insertelement <16 x i8> zeroinitializer, i8 %b0, i32 0
  %s0 = shufflevector <16 x i8> %i0, <16 x i8> %i0, <16 x i32> zeroinitializer
  %c0 = icmp eq <16 x i8> %d, %s0
  %z0 = zext <16 x i1> %c0 to <16 x i8>
  %i1 = insertelement <16 x i8> zeroinitializer, i8 %b1, i32 0
  %s1 = shufflevector <16 x i8> %i1, <16 x i8> %i1, <16 x i32> zeroinitializer
  %c1 = icmp eq <16 x i8> %d, %s1
  %z1 = zext <16 x i1> %c1 to <16 x i8>
  %o1 = or <16 x i8> %z0, %z1
  %i2 = insertelement <16 x i8> zeroinitializer, i8 %b1, i32 0
  %s2 = shufflevector <16 x i8> %i2, <16 x i8> %i2, <16 x i32> zeroinitializer
  %c2 = icmp eq <16 x i8> %d, %s2
  %z2 = zext <16 x i1> %c2 to <16 x i8>
  %o2 = or <16 x i8> %o1, %z2
  ret <16 x i8> %o2
}
""",
    # 14. Wave K2.3e-1 G1 negative: Non-identity VShuffle differing ONLY in last lane + VInsert differing in lane
    "k23e1_vec_vshuffle_last_lane_neg": """
define <16 x i8> @k23e1_vec_vshuffle_last_lane_neg(<16 x i8> %a, <16 x i8> %b, i8 %x) {
  %s1 = shufflevector <16 x i8> %a, <16 x i8> %b, <16 x i32> <i32 15, i32 14, i32 13, i32 12, i32 11, i32 10, i32 9, i32 8, i32 7, i32 6, i32 5, i32 4, i32 3, i32 2, i32 1, i32 0>
  %s2 = shufflevector <16 x i8> %a, <16 x i8> %b, <16 x i32> <i32 15, i32 14, i32 13, i32 12, i32 11, i32 10, i32 9, i32 8, i32 7, i32 6, i32 5, i32 4, i32 3, i32 2, i32 1, i32 16>
  %i1 = insertelement <16 x i8> %s1, i8 %x, i32 0
  %i2 = insertelement <16 x i8> %s1, i8 %x, i32 15
  %t = xor <16 x i8> %i1, %i2
  %res = add <16 x i8> %t, %s2
  ret <16 x i8> %res
}
""",
    # 15. Rung 9: exact bjq stop_at_32 V128 <16 x i8> (v - 32) >=u 96 -> v <s 32 + duals
    "r9_vec_stop_at_32_v16i8": """
define <16 x i8> @r9_vec_stop_at_32_v16i8(<16 x i8> %v) {
  %s = sub <16 x i8> %v, <i8 32, i8 32, i8 32, i8 32, i8 32, i8 32, i8 32, i8 32, i8 32, i8 32, i8 32, i8 32, i8 32, i8 32, i8 32, i8 32>
  %c0 = icmp uge <16 x i8> %s, <i8 96, i8 96, i8 96, i8 96, i8 96, i8 96, i8 96, i8 96, i8 96, i8 96, i8 96, i8 96, i8 96, i8 96, i8 96, i8 96>
  %c1 = icmp eq <16 x i8> %v, <i8 34, i8 34, i8 34, i8 34, i8 34, i8 34, i8 34, i8 34, i8 34, i8 34, i8 34, i8 34, i8 34, i8 34, i8 34, i8 34>
  %c2 = icmp eq <16 x i8> %v, <i8 92, i8 92, i8 92, i8 92, i8 92, i8 92, i8 92, i8 92, i8 92, i8 92, i8 92, i8 92, i8 92, i8 92, i8 92, i8 92>
  %z0 = zext <16 x i1> %c0 to <16 x i8>
  %z1 = zext <16 x i1> %c1 to <16 x i8>
  %z2 = zext <16 x i1> %c2 to <16 x i8>
  %o0 = or <16 x i8> %z0, %z1
  %o1 = or <16 x i8> %o0, %z2
  %tr = trunc <16 x i8> %o1 to <16 x i1>
  %se = sext <16 x i1> %tr to <16 x i8>
  ret <16 x i8> %se
}
""",
    # 16. Rung 9: V128 <8 x i16> Add(v, -100) + Add(-100, v) + C=0 + right-const Ule + strict Ugt
    "r9_vec_sub_cmp_v8i16": """
define <8 x i16> @r9_vec_sub_cmp_v8i16(<8 x i16> %v) {
  %a0 = add <8 x i16> %v, <i16 -100, i16 -100, i16 -100, i16 -100, i16 -100, i16 -100, i16 -100, i16 -100>
  %c0 = icmp ult <8 x i16> %a0, <i16 32668, i16 32668, i16 32668, i16 32668, i16 32668, i16 32668, i16 32668, i16 32668>
  %a1 = add <8 x i16> <i16 -100, i16 -100, i16 -100, i16 -100, i16 -100, i16 -100, i16 -100, i16 -100>, %v
  %c1 = icmp ule <8 x i16> %a1, <i16 32667, i16 32667, i16 32667, i16 32667, i16 32667, i16 32667, i16 32667, i16 32667>
  %c2 = icmp uge <8 x i16> %v, <i16 32768, i16 32768, i16 32768, i16 32768, i16 32768, i16 32768, i16 32768, i16 32768>
  %s0 = sext <8 x i1> %c0 to <8 x i16>
  %s1 = sext <8 x i1> %c1 to <8 x i16>
  %s2 = sext <8 x i1> %c2 to <8 x i16>
  %r0 = xor <8 x i16> %s0, %s1
  %r = xor <8 x i16> %r0, %s2
  ret <8 x i16> %r
}
""",
    # 17. Rung 9: V128 <4 x i32> + <2 x i64> signed-range folds
    "r9_vec_sub_cmp_v4i32_v2i64": """
define <4 x i32> @r9_vec_sub_cmp_v4i32_v2i64(<4 x i32> %a, <2 x i64> %b) {
  %sa = sub <4 x i32> %a, <i32 32, i32 32, i32 32, i32 32>
  %ca = icmp ule <4 x i32> <i32 2147483616, i32 2147483616, i32 2147483616, i32 2147483616>, %sa
  %ma = sext <4 x i1> %ca to <4 x i32>
  %sb = sub <2 x i64> %b, <i64 1, i64 1>
  %cb = icmp ugt <2 x i64> %sb, <i64 9223372036854775806, i64 9223372036854775806>
  %mb = sext <2 x i1> %cb to <2 x i64>
  %bc = bitcast <2 x i64> %mb to <4 x i32>
  %r = xor <4 x i32> %ma, %bc
  ret <4 x i32> %r
}
""",
    # 18. Rung 9 negative: non-uniform VConst (low & high 64b, C & K) + C+K != H + C >= H + lane-width mismatch
    "r9_vec_sub_cmp_negatives": """
define <16 x i8> @r9_vec_sub_cmp_negatives(<16 x i8> %v) {
  %s0 = sub <16 x i8> %v, <i8 32, i8 33, i8 32, i8 32, i8 32, i8 32, i8 32, i8 32, i8 32, i8 32, i8 32, i8 32, i8 32, i8 32, i8 32, i8 32>
  %c0 = icmp uge <16 x i8> %s0, <i8 96, i8 96, i8 96, i8 96, i8 96, i8 96, i8 96, i8 96, i8 96, i8 96, i8 96, i8 96, i8 96, i8 96, i8 96, i8 96>
  %s1 = sub <16 x i8> %v, <i8 32, i8 32, i8 32, i8 32, i8 32, i8 32, i8 32, i8 32, i8 32, i8 32, i8 32, i8 32, i8 32, i8 32, i8 32, i8 32>
  %c1 = icmp uge <16 x i8> %s1, <i8 95, i8 95, i8 95, i8 95, i8 95, i8 95, i8 95, i8 95, i8 95, i8 95, i8 95, i8 95, i8 95, i8 95, i8 95, i8 95>
  %s2 = sub <16 x i8> %v, <i8 160, i8 160, i8 160, i8 160, i8 160, i8 160, i8 160, i8 160, i8 160, i8 160, i8 160, i8 160, i8 160, i8 160, i8 160, i8 160>
  %c2 = icmp uge <16 x i8> %s2, <i8 96, i8 96, i8 96, i8 96, i8 96, i8 96, i8 96, i8 96, i8 96, i8 96, i8 96, i8 96, i8 96, i8 96, i8 96, i8 96>
  %s3 = sub <16 x i8> %v, <i8 32, i8 32, i8 32, i8 32, i8 32, i8 32, i8 32, i8 32, i8 32, i8 32, i8 32, i8 32, i8 32, i8 32, i8 32, i8 33>
  %c3 = icmp uge <16 x i8> %s3, <i8 96, i8 96, i8 96, i8 96, i8 96, i8 96, i8 96, i8 96, i8 96, i8 96, i8 96, i8 96, i8 96, i8 96, i8 96, i8 96>
  %c4 = icmp uge <16 x i8> %s1, <i8 96, i8 96, i8 96, i8 96, i8 96, i8 96, i8 96, i8 96, i8 96, i8 96, i8 96, i8 96, i8 96, i8 96, i8 96, i8 95>
  %v32 = bitcast <16 x i8> %v to <4 x i32>
  %s5 = sub <4 x i32> %v32, <i32 538976288, i32 538976288, i32 538976288, i32 538976288>
  %b5 = bitcast <4 x i32> %s5 to <16 x i8>
  %c5 = icmp uge <16 x i8> %b5, <i8 96, i8 96, i8 96, i8 96, i8 96, i8 96, i8 96, i8 96, i8 96, i8 96, i8 96, i8 96, i8 96, i8 96, i8 96, i8 96>
  %m0 = sext <16 x i1> %c0 to <16 x i8>
  %m1 = sext <16 x i1> %c1 to <16 x i8>
  %m2 = sext <16 x i1> %c2 to <16 x i8>
  %m3 = sext <16 x i1> %c3 to <16 x i8>
  %m4 = sext <16 x i1> %c4 to <16 x i8>
  %m5 = sext <16 x i1> %c5 to <16 x i8>
  %t0 = xor <16 x i8> %m0, %m1
  %t1 = xor <16 x i8> %t0, %m2
  %t2 = xor <16 x i8> %t1, %m3
  %t3 = xor <16 x i8> %t2, %m4
  %t4 = xor <16 x i8> %t3, %m5
  ret <16 x i8> %t4
}
""",
    # 19. Rung 11 Bet 4: VReduce{SMax,SMin,UMax,UMin} across i8/i16/i32/i64
    "r11_bet4_vec_reduce_minmax_all": """
define i64 @r11_bet4_vec_reduce_minmax_all(<16 x i8> %v8, <8 x i16> %v16, <4 x i32> %v32, <2 x i64> %v64) {
  %a8 = call i8 @llvm.vector.reduce.smax.v16i8(<16 x i8> %v8)
  %b8 = call i8 @llvm.vector.reduce.umin.v16i8(<16 x i8> %v8)
  %a16 = call i16 @llvm.vector.reduce.smin.v8i16(<8 x i16> %v16)
  %b16 = call i16 @llvm.vector.reduce.umax.v8i16(<8 x i16> %v16)
  %a32 = call i32 @llvm.vector.reduce.smax.v4i32(<4 x i32> %v32)
  %b32 = call i32 @llvm.vector.reduce.smin.v4i32(<4 x i32> %v32)
  %c32 = call i32 @llvm.vector.reduce.umax.v4i32(<4 x i32> %v32)
  %d32 = call i32 @llvm.vector.reduce.umin.v4i32(<4 x i32> %v32)
  %a64 = call i64 @llvm.vector.reduce.smax.v2i64(<2 x i64> %v64)
  %b64 = call i64 @llvm.vector.reduce.umin.v2i64(<2 x i64> %v64)
  %z0 = zext i8 %a8 to i64
  %z1 = zext i8 %b8 to i64
  %z2 = zext i16 %a16 to i64
  %z3 = zext i16 %b16 to i64
  %z4 = zext i32 %a32 to i64
  %z5 = zext i32 %b32 to i64
  %z6 = zext i32 %c32 to i64
  %z7 = zext i32 %d32 to i64
  %r0 = xor i64 %z0, %z1
  %r1 = add i64 %r0, %z2
  %r2 = xor i64 %r1, %z3
  %r3 = add i64 %r2, %z4
  %r4 = xor i64 %r3, %z5
  %r5 = add i64 %r4, %z6
  %r6 = xor i64 %r5, %z7
  %r7 = add i64 %r6, %a64
  %r8 = xor i64 %r7, %b64
  ret i64 %r8
}
""",
}

LOOP_CORPUS: Dict[str, str] = {
    # 1. Simple counted sum loop (exercises 4x unrolling + epilogue)
    "loop_sum": """
define i64 @loop_sum(i64 %n) {
entry:
  br label %hdr
hdr:
  %i = phi i64 [ 0, %entry ], [ %next, %body ]
  %acc = phi i64 [ 0, %entry ], [ %acc2, %body ]
  %c = icmp ult i64 %i, %n
  br i1 %c, label %body, label %exit
body:
  %acc2 = add i64 %acc, %i
  %next = add i64 %i, 1
  br label %hdr
exit:
  ret i64 %acc
}
""",
    # 2. Loop-invariant load hoisting (LICM + rotation + 4x unrolling)
    "loop_licm_load": """
define i64 @loop_licm_load(ptr noalias %inv, ptr noalias %arr, i64 %n) {
entry:
  br label %hdr
hdr:
  %i = phi i64 [ 0, %entry ], [ %next, %body ]
  %acc = phi i64 [ 0, %entry ], [ %acc2, %body ]
  %c = icmp ult i64 %i, %n
  br i1 %c, label %body, label %exit
body:
  %k = load i64, ptr %inv, align 8
  %p = getelementptr i64, ptr %arr, i64 %i
  %v = load i64, ptr %p, align 8
  %t = add i64 %v, %k
  %acc2 = add i64 %acc, %t
  %next = add i64 %i, 1
  br label %hdr
exit:
  ret i64 %acc
}
""",
    # 3. Byte-fill memset idiom recognition
    "loop_byte_fill_memset": """
define void @loop_byte_fill_memset(ptr %dst, i8 %val, i64 %n) {
entry:
  br label %hdr
hdr:
  %i = phi i64 [ 0, %entry ], [ %next, %body ]
  %c = icmp ult i64 %i, %n
  br i1 %c, label %body, label %exit
body:
  %p = getelementptr i8, ptr %dst, i64 %i
  store i8 %val, ptr %p, align 1
  %next = add i64 %i, 1
  br label %hdr
exit:
  ret void
}
""",
    # 4. Guarded loop rotation + diamond if-convert inside loop body
    "loop_guarded_rotate": """
define i64 @loop_guarded_rotate(i64 %n, i64 %seed) {
entry:
  br label %hdr
hdr:
  %i = phi i64 [ 0, %entry ], [ %next, %latch ]
  %acc = phi i64 [ %seed, %entry ], [ %acc2, %latch ]
  %c = icmp ult i64 %i, %n
  br i1 %c, label %body, label %exit
body:
  %odd = and i64 %i, 1
  %is_odd = icmp ne i64 %odd, 0
  br i1 %is_odd, label %then, label %else
then:
  %t1 = xor i64 %acc, %i
  br label %latch
else:
  %t2 = add i64 %acc, %i
  br label %latch
latch:
  %acc2 = phi i64 [ %t1, %then ], [ %t2, %else ]
  %next = add i64 %i, 1
  br label %hdr
exit:
  ret i64 %acc
}
""",
    # 5. Field LICM & stack-slot store-to-load forwarding in loop
    "loop_field_licm": """
define i64 @loop_field_licm(ptr %obj, i64 %n) {
entry:
  %s = alloca [16 x i8], align 8
  %f0 = load i64, ptr %obj, align 8
  store i64 %f0, ptr %s, align 8
  %p8 = getelementptr i8, ptr %s, i64 8
  store i64 0, ptr %p8, align 8
  br label %hdr
hdr:
  %i = phi i64 [ 0, %entry ], [ %next, %body ]
  %c = icmp ult i64 %i, %n
  br i1 %c, label %body, label %exit
body:
  %cur = load i64, ptr %s, align 8
  %acc = load i64, ptr %p8, align 8
  %acc2 = add i64 %acc, %cur
  store i64 %acc2, ptr %p8, align 8
  %next = add i64 %i, 1
  br label %hdr
exit:
  %res = load i64, ptr %p8, align 8
  ret i64 %res
}
""",
    # 6. LICM invariant load hoisted across noalias array store (tests region disjointness!)
    "loop_licm_noalias_store": """
define void @loop_licm_noalias_store(ptr noalias %inv, ptr noalias %out, i64 %n) {
entry:
  br label %hdr
hdr:
  %i = phi i64 [ 0, %entry ], [ %next, %body ]
  %c = icmp ult i64 %i, %n
  br i1 %c, label %body, label %exit
body:
  %k = load i64, ptr %inv, align 8
  %v = add i64 %k, %i
  %p = getelementptr i64, ptr %out, i64 %i
  store i64 %v, ptr %p, align 8
  %next = add i64 %i, 1
  br label %hdr
exit:
  ret void
}
""",
    # 7. Wave J2c: I16 repeated-byte (0x5a5a) static memset idiom
    "loop_j2c_memset_i16": """
define void @loop_j2c_memset_i16(ptr %dst) {
entry:
  br label %hdr
hdr:
  %i = phi i64 [ 0, %entry ], [ %next, %body ]
  %c = icmp ult i64 %i, 4
  br i1 %c, label %body, label %exit
body:
  %p = getelementptr i16, ptr %dst, i64 %i
  store i16 23130, ptr %p, align 2
  %next = add i64 %i, 1
  br label %hdr
exit:
  ret void
}
""",
    # 8. Wave J2c: I64 zero loop with invariant offset + dynamic bounds (including u64 overflow guard!)
    "loop_j2c_memset_i64_dyn_ovf": """
define void @loop_j2c_memset_i64_dyn_ovf(ptr %dst, i64 %inv_off, i64 %start, i64 %lim) {
entry:
  br label %hdr
hdr:
  %i = phi i64 [ %start, %entry ], [ %next, %body ]
  %c = icmp ult i64 %i, %lim
  br i1 %c, label %body, label %exit
body:
  %idx = add i64 %i, %inv_off
  %p = getelementptr i64, ptr %dst, i64 %idx
  store i64 0, ptr %p, align 8
  %next = add i64 %i, 1
  br label %hdr
exit:
  ret void
}
""",
    # Rung 9 Commit 3: Identical self-referential loop Phis + mutual-swap cycle negative control
    "loop_r9_self_cycle_phi_gvn": """
define i64 @loop_r9_self_cycle_phi_gvn(i1 %c, i64 %a, i64 %b, i64 %n) {
entry:
  br i1 %c, label %t, label %f
t:
  br label %hdr
f:
  br label %hdr
hdr:
  %i = phi i64 [ 0, %t ], [ 0, %f ], [ %inext, %hdr ]
  %p1 = phi i64 [ %a, %t ], [ %b, %f ], [ %p1, %hdr ]
  %p2 = phi i64 [ %p2, %hdr ], [ %b, %f ], [ %a, %t ]
  %inext = add i64 %i, 1
  %cond = icmp slt i64 %inext, %n
  br i1 %cond, label %hdr, label %exit
exit:
  %res = add i64 %p1, %p2
  ret i64 %res
}
""",
    "loop_r9_mutual_swap_phi_preserved": """
define i64 @loop_r9_mutual_swap_phi_preserved(i64 %a, i64 %b, i64 %n) {
entry:
  br label %hdr
hdr:
  %i = phi i64 [ 0, %entry ], [ %inext, %hdr ]
  %p1 = phi i64 [ %a, %entry ], [ %p2, %hdr ]
  %p2 = phi i64 [ %b, %entry ], [ %p1, %hdr ]
  %inext = add i64 %i, 1
  %cond = icmp slt i64 %inext, %n
  br i1 %cond, label %hdr, label %exit
exit:
  %diff = sub i64 %p1, %p2
  ret i64 %diff
}
""",
    # Rung 9 Bet 1 (Part C): loop-carried `phi i8 -> phi i1` narrowing
    "loop_r9_bet1_phi_i8_narrow_loop": """
define i64 @loop_r9_bet1_phi_i8_narrow_loop(i64 %n, i64 %k) {
entry:
  br label %hdr
hdr:
  %i = phi i64 [ 0, %entry ], [ %inext, %body ]
  %seen = phi i8 [ 0, %entry ], [ %seen_next, %body ]
  %cond = icmp ult i64 %i, %n
  br i1 %cond, label %body, label %exit
body:
  %hit = icmp eq i64 %i, %k
  %prev_b = trunc i8 %seen to i1
  %any_b = or i1 %prev_b, %hit
  %seen_next = zext i1 %any_b to i8
  %inext = add i64 %i, 1
  br label %hdr
exit:
  %eq0 = icmp eq i8 %seen, 0
  %res = select i1 %eq0, i64 11, i64 22
  ret i64 %res
}
""",
    # Rung 9 Bet 1 (Part B): 2-block guarded SIMD loop rotation + LICM
    "loop_r9_bet1_guarded_simd_rotate_licm": """
define i64 @loop_r9_bet1_guarded_simd_rotate_licm(i64 %len, i8 %delim) {
entry:
  %z = icmp eq i64 %len, 0
  br i1 %z, label %ret0, label %hdr
ret0:
  ret i64 0
hdr:
  %pos = phi i64 [ 0, %entry ], [ %pos_next, %latch ]
  %acc = phi i64 [ 0, %entry ], [ %acc_next, %latch ]
  %le = icmp ule i64 %pos, %len
  br i1 %le, label %g64, label %done
g64:
  %rem = sub nuw i64 %len, %pos
  %ok = icmp uge i64 %rem, 64
  br i1 %ok, label %body, label %done
body:
  %v0 = insertelement <16 x i8> zeroinitializer, i8 %delim, i32 0
  %vs = shufflevector <16 x i8> %v0, <16 x i8> zeroinitializer, <16 x i32> zeroinitializer
  %m = and <16 x i8> %vs, <i8 15, i8 15, i8 15, i8 15, i8 15, i8 15, i8 15, i8 15, i8 15, i8 15, i8 15, i8 15, i8 15, i8 15, i8 15, i8 15>
  %e0 = extractelement <16 x i8> %m, i32 0
  %ez = zext i8 %e0 to i64
  %acc_next = add i64 %acc, %ez
  br label %latch
latch:
  %pos_next = add nuw i64 %pos, 64
  br label %hdr
done:
  ret i64 %acc
}
""",
    # Rung 10 Bet 4 Part B: Loop-scoped SlotAddr read-write promotion with post-loop load
    "r10_bet4_loop_slot_rw_promo": """
define i64 @r10_bet4_loop_slot_rw_promo(i64 %n, i64 %init) {
entry:
  %slot = alloca [16 x i8], align 8
  %p8 = getelementptr inbounds i8, ptr %slot, i64 8
  store i64 %init, ptr %slot, align 8
  store i64 0, ptr %p8, align 8
  br label %hdr
hdr:
  %i = phi i64 [ 0, %entry ], [ %next, %body ]
  %c = icmp ult i64 %i, %n
  br i1 %c, label %body, label %exit
body:
  %a = load i64, ptr %slot, align 8
  %b = load i64, ptr %p8, align 8
  %b2 = add i64 %b, %a
  %a2 = add i64 %a, 1
  store i64 %a2, ptr %slot, align 8
  store i64 %b2, ptr %p8, align 8
  %next = add i64 %i, 1
  br label %hdr
exit:
  %fa = load i64, ptr %slot, align 8
  %fb = load i64, ptr %p8, align 8
  %res = add i64 %fa, %fb
  ret i64 %res
}
""",
    # Rung 10 Bet 4 Part A: Guarded noalias dereferenceable(24) param LICM across multi-pred idom merge
    "r10_bet4_param_licm_idom_merge": """
define i64 @r10_bet4_param_licm_idom_merge(ptr noalias nonnull align 8 dereferenceable(24) %p, i1 %c, i64 %n) {
entry:
  %p8 = getelementptr inbounds i8, ptr %p, i64 8
  %init = load i64, ptr %p8, align 8
  br i1 %c, label %m1, label %m2
m1:
  br label %hdr
m2:
  br label %hdr
hdr:
  %i = phi i64 [ 0, %m1 ], [ 1, %m2 ], [ %next, %body ]
  %acc = phi i64 [ %init, %m1 ], [ 0, %m2 ], [ %acc2, %body ]
  %cond = icmp ult i64 %i, %n
  br i1 %cond, label %body, label %exit
body:
  %v0 = load i64, ptr %p, align 8
  %v8 = load i64, ptr %p8, align 8
  %s = xor i64 %v0, %v8
  %t = xor i64 %acc, %s
  %acc2 = add i64 %t, %i
  %next = add i64 %i, 1
  br label %hdr
exit:
  ret i64 %acc
}
""",
    # Rung 10 Bet 5: Counted Mixed-Width NEON Vectorizer (VF=4 so K=5 exercises 1x vector + 1x scalar epilogue!)
    "r10_bet5_vec_u32_to_u64_mixed": """
define void @r10_bet5_vec_u32_to_u64_mixed(ptr noalias %src, ptr noalias %dst, i64 %n) {
entry:
  br label %hdr
hdr:
  %i = phi i64 [ 0, %entry ], [ %inext, %body ]
  %c = icmp ult i64 %i, %n
  br i1 %c, label %body, label %exit
body:
  %sp = getelementptr inbounds i32, ptr %src, i64 %i
  %v32 = load i32, ptr %sp, align 4
  %lt = icmp ult i32 %v32, 32768
  %cl = select i1 %lt, i32 %v32, i32 0
  %z = zext i32 %cl to i64
  %s1 = shl i64 %z, 2
  %o1 = or i64 %s1, 3
  %tr = trunc i64 %o1 to i8
  %dp = getelementptr inbounds i8, ptr %dst, i64 %i
  store i8 %tr, ptr %dp, align 1
  %inext = add i64 %i, 1
  br label %hdr
exit:
  ret void
}
""",
    "r10_bet5_vec_bounds_checked": """
define i64 @r10_bet5_vec_bounds_checked(ptr noalias %src, ptr noalias %dst, i64 %n, i64 %buf_len) {
entry:
  br label %hdr
hdr:
  %i = phi i64 [ 0, %entry ], [ %inext, %ok ]
  %c = icmp ult i64 %i, %n
  br i1 %c, label %body, label %exit
body:
  %oob = icmp uge i64 %i, %buf_len
  br i1 %oob, label %trap, label %ok
trap:
  unreachable
ok:
  %sp = getelementptr inbounds i64, ptr %src, i64 %i
  %v = load i64, ptr %sp, align 8
  %v2 = add i64 %v, 11
  %tr = trunc i64 %v2 to i16
  %dp = getelementptr inbounds i16, ptr %dst, i64 %i
  store i16 %tr, ptr %dp, align 2
  %inext = add i64 %i, 1
  br label %hdr
exit:
  ret i64 0
}
""",
    "r10_bet5_vec_i64_sum_reduce": """
define i64 @r10_bet5_vec_i64_sum_reduce(ptr %a, i64 %n) {
entry:
  br label %hdr
hdr:
  %i = phi i64 [ 0, %entry ], [ %inext, %body ]
  %acc = phi i64 [ 0, %entry ], [ %acc2, %body ]
  %c = icmp ult i64 %i, %n
  br i1 %c, label %body, label %exit
body:
  %p = getelementptr inbounds i64, ptr %a, i64 %i
  %v = load i64, ptr %p, align 8
  %acc2 = add i64 %acc, %v
  %inext = add i64 %i, 1
  br label %hdr
exit:
  ret i64 %acc
}
""",
    # Rung 11 Bet 2: Lockstep / congruent loop-Phi unification (Add, Select, and negative diff-step/init)
    "loop_r11_bet2_lockstep_add_phis": """
define i64 @loop_r11_bet2_lockstep_add_phis(i64 %n, i64 %init) {
entry:
  br label %hdr
hdr:
  %i = phi i64 [ 0, %entry ], [ %i1, %body ]
  %l1 = phi i64 [ %init, %entry ], [ %l1_n, %body ]
  %l2 = phi i64 [ %init, %entry ], [ %l2_n, %body ]
  %c = icmp ult i64 %i, %n
  br i1 %c, label %body, label %exit
body:
  %i1 = add i64 %i, 1
  %l1_n = add i64 %l1, 1
  %l2_n = add i64 %l2, 1
  br label %hdr
exit:
  %res = add i64 %l1, %l2
  ret i64 %res
}
""",
    "loop_r11_bet2_lockstep_select_phis": """
define i64 @loop_r11_bet2_lockstep_select_phis(i64 %n, i64 %mask) {
entry:
  br label %hdr
hdr:
  %i = phi i64 [ 0, %entry ], [ %i1, %body ]
  %p1 = phi i64 [ 0, %entry ], [ %p1_n, %body ]
  %p2 = phi i64 [ 0, %entry ], [ %p2_n, %body ]
  %c = icmp ult i64 %i, %n
  br i1 %c, label %body, label %exit
body:
  %bit = and i64 %i, %mask
  %take = icmp ne i64 %bit, 0
  %p1_a = add i64 %p1, 1
  %p2_a = add i64 %p2, 1
  %p1_n = select i1 %take, i64 %p1_a, i64 %p1
  %p2_n = select i1 %take, i64 %p2_a, i64 %p2
  %i1 = add i64 %i, 1
  br label %hdr
exit:
  %res = xor i64 %p1, %p2
  %out = add i64 %res, %p1
  ret i64 %out
}
""",
    "loop_r11_bet2_lockstep_neg_diff_step": """
define i64 @loop_r11_bet2_lockstep_neg_diff_step(i64 %n) {
entry:
  br label %hdr
hdr:
  %i = phi i64 [ 0, %entry ], [ %i1, %body ]
  %p1 = phi i64 [ 0, %entry ], [ %p1_n, %body ]
  %p2 = phi i64 [ 0, %entry ], [ %p2_n, %body ]
  %c = icmp ult i64 %i, %n
  br i1 %c, label %body, label %exit
body:
  %i1 = add i64 %i, 1
  %p1_n = add i64 %p1, 1
  %p2_n = add i64 %p2, 2
  br label %hdr
exit:
  %res = sub i64 %p2, %p1
  ret i64 %res
}
""",
    # Rung 11 Bet 4: Predicated nested diamond + predicated add reduction (cut_weigh shape)
    "r11_bet4_vec_diamond_pred_add": """
define i32 @r11_bet4_vec_diamond_pred_add(ptr %a, i64 %n) {
entry:
  br label %hdr
hdr:
  %i = phi i64 [ 0, %entry ], [ %inext, %merge ]
  %padd = phi i32 [ 0, %entry ], [ %padd2, %merge ]
  %c = icmp ult i64 %i, %n
  br i1 %c, label %body, label %exit
body:
  %p = getelementptr inbounds i32, ptr %a, i64 %i
  %v = load i32, ptr %p, align 4
  %nz = icmp ugt i32 %v, 0
  br i1 %nz, label %then_nz, label %merge
then_nz:
  %gt1 = icmp ugt i32 %v, 1
  br i1 %gt1, label %then_hi, label %join_nz
then_hi:
  %hi_val = add i32 %v, 3
  br label %join_nz
join_nz:
  %w = phi i32 [ %hi_val, %then_hi ], [ 1, %then_nz ]
  %padd_inc = add i32 %padd, %w
  br label %merge
merge:
  %padd2 = phi i32 [ %padd_inc, %join_nz ], [ %padd, %body ]
  %inext = add i64 %i, 1
  br label %hdr
exit:
  ret i32 %padd
}
""",
    # Rung 11 Bet 4: Unsigned UMax + UMin reductions with predicated diamond
    "r11_bet4_vec_umax_umin_diamond": """
define i32 @r11_bet4_vec_umax_umin_diamond(ptr %a, i64 %n, i32 %init_mx, i32 %init_mn) {
entry:
  br label %hdr
hdr:
  %i = phi i64 [ 0, %entry ], [ %inext, %merge ]
  %mx = phi i32 [ %init_mx, %entry ], [ %mx2, %merge ]
  %mn = phi i32 [ %init_mn, %entry ], [ %mn2, %merge ]
  %c = icmp ult i64 %i, %n
  br i1 %c, label %body, label %exit
body:
  %p = getelementptr inbounds i32, ptr %a, i64 %i
  %v = load i32, ptr %p, align 4
  %nz = icmp ugt i32 %v, 0
  br i1 %nz, label %then_nz, label %else_z
then_nz:
  %v1 = add i32 %v, 1
  br label %merge
else_z:
  br label %merge
merge:
  %val = phi i32 [ %v1, %then_nz ], [ 42, %else_z ]
  %gt = icmp ugt i32 %val, %mx
  %mx2 = select i1 %gt, i32 %val, i32 %mx
  %lt = icmp ult i32 %val, %mn
  %mn2 = select i1 %lt, i32 %val, i32 %mn
  %inext = add i64 %i, 1
  br label %hdr
exit:
  %out = xor i32 %mx, %mn
  ret i32 %out
}
""",
    # Rung 11 Bet 4: Signed SMin + SMax reduction with predicated triangle
    "r11_bet4_vec_smin_smax_triangle": """
define i32 @r11_bet4_vec_smin_smax_triangle(ptr %a, i64 %n, i32 %init_lo, i32 %init_hi) {
entry:
  br label %hdr
hdr:
  %i = phi i64 [ 0, %entry ], [ %inext, %merge ]
  %mn = phi i32 [ %init_lo, %entry ], [ %mn2, %merge ]
  %mx = phi i32 [ %init_hi, %entry ], [ %mx2, %merge ]
  %c = icmp ult i64 %i, %n
  br i1 %c, label %body, label %exit
body:
  %p = getelementptr inbounds i32, ptr %a, i64 %i
  %v = load i32, ptr %p, align 4
  %neg = icmp slt i32 %v, 0
  br i1 %neg, label %fix, label %merge
fix:
  %adj = add i32 %v, 5
  br label %merge
merge:
  %val = phi i32 [ %adj, %fix ], [ %v, %body ]
  %lt = icmp slt i32 %val, %mn
  %mn2 = select i1 %lt, i32 %val, i32 %mn
  %gt = icmp sgt i32 %val, %mx
  %mx2 = select i1 %gt, i32 %val, i32 %mx
  %inext = add i64 %i, 1
  br label %hdr
exit:
  %out = xor i32 %mn, %mx
  ret i32 %out
}
""",
    # Rung 11 Bet 4 Negative: conditional store inside diamond MUST NOT speculatively execute
    "r11_bet4_vec_neg_cond_store": """
define i32 @r11_bet4_vec_neg_cond_store(ptr %a, i64 %n) {
entry:
  br label %hdr
hdr:
  %i = phi i64 [ 0, %entry ], [ %inext, %merge ]
  %sum = phi i32 [ 0, %entry ], [ %sum2, %merge ]
  %c = icmp ult i64 %i, %n
  br i1 %c, label %body, label %exit
body:
  %pa = getelementptr inbounds i32, ptr %a, i64 %i
  %v = load i32, ptr %pa, align 4
  %nz = icmp ne i32 %v, 0
  br i1 %nz, label %do_store, label %merge
do_store:
  %v1 = add i32 %v, 1
  store i32 %v1, ptr %pa, align 4
  br label %merge
merge:
  %sum2 = add i32 %sum, %v
  %inext = add i64 %i, 1
  br label %hdr
exit:
  ret i32 %sum
}
""",
}


# ============================================================================
# 5c. Randomized Vector DAG Generator (--vec-seeds)
# ============================================================================

def rand_vec_const(rng: random.Random, nlanes: int, eb: int) -> str:
    elems = [f"i{eb} {rand_const(rng, eb)}" for _ in range(nlanes)]
    return "<" + ", ".join(elems) + ">"


def generate_random_vec_func(seed: int) -> Tuple[str, str]:
    rng = random.Random(seed * 11400714819323198485 + 911)
    fname = f"rand_vec_{seed:03d}"
    family = seed % 4
    eb = rng.choice([8, 16, 32, 64])
    nlanes = 128 // eb
    vty = f"<{nlanes} x i{eb}>"
    mty = f"<{nlanes} x i1>"
    ety = f"i{eb}"

    if family == 0:
        # Lane-local ALU + shifts + icmp/select + bitcast
        lines = [f"define {vty} @{fname}({vty} %p0, {vty} %p1, {vty} %p2) {{", "entry:"]
        vals = ["%p0", "%p1", "%p2"]
        vid = 0

        def nv() -> str:
            nonlocal vid
            vid += 1
            return f"%t{vid}"

        for _ in range(rng.randint(6, 12)):
            kind = rng.choice(["alu", "alu_const", "shift", "icmp_sel", "splat"])
            a = rng.choice(vals)
            b = rng.choice(vals)
            if kind == "alu":
                op = rng.choice(["add", "sub", "and", "or", "xor"] + (["mul"] if eb in (8, 16, 32) else []))
                r = nv()
                lines.append(f"  {r} = {op} {vty} {a}, {b}")
                vals.append(r)
            elif kind == "alu_const":
                op = rng.choice(["add", "sub", "and", "or", "xor"])
                vc = rand_vec_const(rng, nlanes, eb)
                r = nv()
                lines.append(f"  {r} = {op} {vty} {a}, {vc}")
                vals.append(r)
            elif kind == "shift":
                op = rng.choice(["shl", "lshr", "ashr"])
                shs = ", ".join(f"{ety} {rng.randint(0, eb - 1)}" for _ in range(nlanes))
                r = nv()
                lines.append(f"  {r} = {op} {vty} {a}, <{shs}>")
                vals.append(r)
            elif kind == "icmp_sel":
                pred = rng.choice(ICMP_PREDS)
                m = nv()
                r = nv()
                lines.append(f"  {m} = icmp {pred} {vty} {a}, {b}")
                lines.append(f"  {r} = select {mty} {m}, {vty} {rng.choice(vals)}, {vty} {rng.choice(vals)}")
                vals.append(r)
            else:
                c = rand_const(rng, eb)
                t0, r = nv(), nv()
                lines.append(f"  {t0} = insertelement {vty} poison, {ety} {c}, i32 0")
                lines.append(f"  {r} = shufflevector {vty} {t0}, {vty} poison, <{nlanes} x i32> zeroinitializer")
                vals.append(r)
        acc = vals[-1]
        for v in vals[-3:-1]:
            r = nv()
            lines.append(f"  {r} = xor {vty} {acc}, {v}")
            acc = r
        lines.append(f"  ret {vty} {acc}")
        lines.append("}")
        return fname, "\n".join(lines)

    if family == 1:
        # Full-mask fold chains (icmp -> zext/sext -> and/or/xor -> trunc -> select) + VConst CSE
        p1 = rng.choice(ICMP_PREDS)
        p2 = rng.choice(ICMP_PREDS)
        comb = rng.choice(["and", "or", "xor"])
        vc = rand_vec_const(rng, nlanes, eb)
        return fname, f"""
define {vty} @{fname}({vty} %a, {vty} %b, {vty} %c) {{
entry:
  %m1 = icmp {p1} {vty} %a, %b
  %m2 = icmp {p2} {vty} %b, {vc}
  %z1 = zext {mty} %m1 to {vty}
  %z2 = zext {mty} %m2 to {vty}
  %comb = {comb} {vty} %z1, %z2
  %tr = trunc {vty} %comb to {mty}
  %sx = sext {mty} %tr to {vty}
  %s1 = select {mty} %tr, {vty} %a, {vty} %c
  %s2 = add {vty} %s1, {vc}
  %res = xor {vty} %s2, %sx
  ret {vty} %res
}}
"""

    if family == 2:
        # Shuffles + insert/extract + saturating/reduce intrinsics
        mask_elems = [f"i32 {rng.randint(0, 2 * nlanes - 1)}" for _ in range(nlanes)]
        mask_str = "<" + ", ".join(mask_elems) + ">"
        ins_lane = rng.randint(0, nlanes - 1)
        ext_lane = rng.randint(0, nlanes - 1)
        sat_part = ""
        if eb == 8:
            sat_op = rng.choice(["usub.sat.v16i8", "uadd.sat.v16i8"])
            sat_part = f"  %sat = call <16 x i8> @llvm.{sat_op}(<16 x i8> %sh, <16 x i8> %b)\n  %use = xor <16 x i8> %sh, %sat"
        else:
            sat_part = f"  %use = add {vty} %sh, %b"
        red_op = rng.choice(["add", "or", "smax", "smin", "umax", "umin"])
        return fname, f"""
define {ety} @{fname}({vty} %a, {vty} %b, {ety} %x) {{
entry:
  %sh = shufflevector {vty} %a, {vty} %b, <{nlanes} x i32> {mask_str}
{sat_part}
  %ins = insertelement {vty} %use, {ety} %x, i32 {ins_lane}
  %e = extractelement {vty} %ins, i32 {ext_lane}
  %red = call {ety} @llvm.vector.reduce.{red_op}.v{nlanes}i{eb}({vty} %ins)
  %res = xor {ety} %e, %red
  ret {ety} %res
}}
"""

    # family == 3: Widening (zext/sext lo+hi) + Narrowing (VPackTrunc) + Vector SROA
    w_eb = rng.choice([8, 16, 32])
    w_lanes = 128 // w_eb
    w_vty = f"<{w_lanes} x i{w_eb}>"
    wide_eb = w_eb * 2
    wide_vty = f"<{w_lanes} x i{wide_eb}>"
    half_lanes = w_lanes // 2
    half_vty = f"<{half_lanes} x i{wide_eb}>"
    lo_mask = "<" + ", ".join(f"i32 {k}" for k in range(half_lanes)) + ">"
    hi_mask = "<" + ", ".join(f"i32 {k}" for k in range(half_lanes, w_lanes)) + ">"
    cat_mask = "<" + ", ".join(f"i32 {k}" for k in range(w_lanes)) + ">"
    ext_op = rng.choice(["zext", "sext"])
    return fname, f"""
define {w_vty} @{fname}({w_vty} %a, {w_vty} %b, i1 %c) {{
entry:
  %slot = alloca [16 x i8], align 16
  %w = {ext_op} {w_vty} %a to {wide_vty}
  %lo = shufflevector {wide_vty} %w, {wide_vty} poison, <{half_lanes} x i32> {lo_mask}
  %hi = shufflevector {wide_vty} %w, {wide_vty} poison, <{half_lanes} x i32> {hi_mask}
  %sum_lo = add {half_vty} %lo, %hi
  %cat = shufflevector {half_vty} %sum_lo, {half_vty} %hi, <{w_lanes} x i32> {cat_mask}
  %nar = trunc {wide_vty} %cat to {w_vty}
  br i1 %c, label %t, label %f
t:
  store {w_vty} %nar, ptr %slot, align 16
  br label %m
f:
  %x = xor {w_vty} %nar, %b
  store {w_vty} %x, ptr %slot, align 16
  br label %m
m:
  %out = load {w_vty}, ptr %slot, align 16
  ret {w_vty} %out
}}
"""


def run_self_tests(z3_path: str, timeout_sec: float, unroll_k: int = 5) -> Tuple[int, int]:
    """
    Negative / mutation self-tests: verify that our Z3 encoder IMMEDIATELY
    catches subtle 1-bit scalar, vector, and loop soundness bugs as COUNTEREXAMPLE!
    Returns (caught_count, total_count).
    """
    cases = [
        # --- Scalar mutation tests (5) ---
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
        # --- Vector & Loop mutation tests (5) ---
        (
            "vec_swapped_v128_halves",
            """func global @t(v128) -> v128 {
bb0:
  %v0: v128 = param #0
  %v1: v128 = vconst 0x0000000000000001 0x0000000000000002 lanes=2
  %v2: v128 = xor %v0, %v1
  ret %v2
}
""",
            """func global @t(v128) -> v128 {
bb0:
  %v0: v128 = param #0
  %v1: v128 = vconst 0x0000000000000002 0x0000000000000001 lanes=2
  %v2: v128 = xor %v0, %v1
  ret %v2
}
""",
        ),
        (
            "vec_zext_vs_sext_widen",
            """func global @t(v128) -> v128 {
bb0:
  %v0: v128 = param #0
  %v1: v128 = zext %v0 ax=4104
  ret %v1
}
""",
            """func global @t(v128) -> v128 {
bb0:
  %v0: v128 = param #0
  %v1: v128 = sext %v0 ax=4104
  ret %v1
}
""",
        ),
        (
            "vec_cross_lane_carry_bvadd",
            """func global @t(v128, v128) -> v128 {
bb0:
  %v0: v128 = param #0
  %v1: v128 = param #1
  %v2: v128 = add %v0, %v1 eb=8
  ret %v2
}
""",
            """func global @t(v128, v128) -> v128 {
bb0:
  %v0: v128 = param #0
  %v1: v128 = param #1
  %v2: v128 = add %v0, %v1 eb=64
  ret %v2
}
""",
        ),
        (
            "vec_reversed_bsl_select_arms",
            """func global @t(v128, v128, v128) -> v128 {
bb0:
  %v0: v128 = param #0
  %v1: v128 = param #1
  %v2: v128 = param #2
  %v3: v128 = icmp.eq %v0, %v1 ax=2048
  %v4: v128 = select %v3, %v1, %v2
  ret %v4
}
""",
            """func global @t(v128, v128, v128) -> v128 {
bb0:
  %v0: v128 = param #0
  %v1: v128 = param #1
  %v2: v128 = param #2
  %v3: v128 = icmp.eq %v0, %v1 ax=2048
  %v4: v128 = select %v3, %v2, %v1
  ret %v4
}
""",
        ),
        (
            "loop_bad_licm_hoist_over_store",
            """func global loops @t(ptr, ptr, i64, i64) -> i64 {
bb0:
  %v0: ptr = param #0
  %v1: ptr = param #1
  %v2: i64 = param #2
  %v3: i64 = param #3
  %v4: i64 = const 0
  %v5: i64 = const 1
  br bb1
bb1 [loop_hdr]:
  %v6: i64 = phi [bb0: %v4], [bb2: %v11]
  %v7: i64 = phi [bb0: %v4], [bb2: %v10]
  %v8: bool = icmp.ult %v6, %v2
  cond_br %v8, bb2, bb3
bb2:
  store [%v1], %v3 align=8 reg=0
  %v9: i64 = load [%v0] align=8 reg=0
  %v10: i64 = add %v7, %v9
  %v11: i64 = add %v6, %v5
  br bb1
bb3:
  ret %v7
}
""",
            """func global loops @t(ptr, ptr, i64, i64) -> i64 {
bb0:
  %v0: ptr = param #0
  %v1: ptr = param #1
  %v2: i64 = param #2
  %v3: i64 = param #3
  %v4: i64 = const 0
  %v5: i64 = const 1
  %v9: i64 = load [%v0] align=8 reg=0
  br bb1
bb1 [loop_hdr]:
  %v6: i64 = phi [bb0: %v4], [bb2: %v11]
  %v7: i64 = phi [bb0: %v4], [bb2: %v10]
  %v8: bool = icmp.ult %v6, %v2
  cond_br %v8, bb2, bb3
bb2:
  store [%v1], %v3 align=8 reg=0
  %v10: i64 = add %v7, %v9
  %v11: i64 = add %v6, %v5
  br bb1
bb3:
  ret %v7
}
""",
        ),
        # --- Wave H2 Bounds & Descriptor negative mutation tests (8) ---
        # 1. Missing len >= k guard before sub(len, 8)
        (
            "bounds_missing_len_ge_k",
            """func global @t(i64, i64) -> i64 {
bb0:
  %v0: i64 = param #0
  %v1: i64 = param #1
  %v2: i64 = const 8
  %v3: i64 = sub %v0, %v2
  %v4: bool = icmp.ule %v1, %v3
  cond_br %v4, bb1, bb3
bb1:
  %v5: bool = icmp.uge %v1, %v0
  cond_br %v5, bb2, bb3
bb2:
  %v6: i64 = const 999
  ret %v6
bb3:
  ret %v1
}
""",
            """func global @t(i64, i64) -> i64 {
bb0:
  %v0: i64 = param #0
  %v1: i64 = param #1
  ret %v1
}
""",
        ),
        # 2. Off-by-one < vs <= (ip <= len - 8 does NOT prove ip + 8 < len!)
        (
            "bounds_lt_vs_le",
            """func global @t(i64, i64) -> i64 {
bb0:
  %v0: i64 = param #0
  %v1: i64 = param #1
  %v2: i64 = const 8
  %v3: bool = icmp.ult %v0, %v2
  cond_br %v3, bb4, bb1
bb1:
  %v4: i64 = sub %v0, %v2
  %v5: bool = icmp.ule %v1, %v4
  cond_br %v5, bb2, bb4
bb2:
  %v6: i64 = add %v1, %v2
  %v7: bool = icmp.uge %v6, %v0
  cond_br %v7, bb3, bb4
bb3:
  %v8: i64 = const 999
  ret %v8
bb4:
  ret %v1
}
""",
            """func global @t(i64, i64) -> i64 {
bb0:
  %v0: i64 = param #0
  %v1: i64 = param #1
  ret %v1
}
""",
        ),
        # 3. Signed vs unsigned confusion (x <s y does NOT imply x <u y!)
        (
            "bounds_signed_unsigned_confusion",
            """func global @t(i64, i64) -> i64 {
bb0:
  %v0: i64 = param #0
  %v1: i64 = param #1
  %v2: bool = icmp.slt %v0, %v1
  cond_br %v2, bb1, bb3
bb1:
  %v3: bool = icmp.uge %v0, %v1
  cond_br %v3, bb2, bb3
bb2:
  %v4: i64 = const 999
  ret %v4
bb3:
  ret %v0
}
""",
            """func global @t(i64, i64) -> i64 {
bb0:
  %v0: i64 = param #0
  %v1: i64 = param #1
  ret %v0
}
""",
        ),
        # 4. Wrapped affine add (ip < len does NOT prove ip + 2 <= len when ip = UMAX - 1!)
        (
            "bounds_wrapped_affine_add",
            """func global @t(i64, i64) -> i64 {
bb0:
  %v0: i64 = param #0
  %v1: i64 = param #1
  %v2: bool = icmp.ult %v0, %v1
  cond_br %v2, bb1, bb3
bb1:
  %v3: i64 = const 2
  %v4: i64 = add %v0, %v3
  %v5: bool = icmp.ugt %v4, %v1
  cond_br %v5, bb2, bb3
bb2:
  %v6: i64 = const 999
  ret %v6
bb3:
  ret %v0
}
""",
            """func global @t(i64, i64) -> i64 {
bb0:
  %v0: i64 = param #0
  %v1: i64 = param #1
  ret %v0
}
""",
        ),
        # 5. Sibling-subtree fact leak (x < y in true branch leaked into false branch!)
        (
            "bounds_sibling_subtree_leak",
            """func global @t(i64, i64) -> i64 {
bb0:
  %v0: i64 = param #0
  %v1: i64 = param #1
  %v2: bool = icmp.ult %v0, %v1
  cond_br %v2, bb1, bb2
bb1:
  %v3: i64 = const 1
  ret %v3
bb2:
  %v4: bool = icmp.ult %v0, %v1
  cond_br %v4, bb3, bb4
bb3:
  %v5: i64 = const 2
  ret %v5
bb4:
  %v6: i64 = const 999
  ret %v6
}
""",
            """func global @t(i64, i64) -> i64 {
bb0:
  %v0: i64 = param #0
  %v1: i64 = param #1
  %v2: bool = icmp.ult %v0, %v1
  cond_br %v2, bb1, bb2
bb1:
  %v3: i64 = const 1
  ret %v3
bb2:
  %v5: i64 = const 2
  ret %v5
}
""",
        ),
        # 6. Bad loop Phi propagation (step +2 under i < len can wrap to 0 < start!)
        (
            "bounds_bad_loop_phi_prop",
            """func global loops @t(i64, i64) -> i64 {
bb0:
  %v0: i64 = param #0
  %v1: i64 = param #1
  %v2: i64 = const 2
  br bb1
bb1 [loop_hdr]:
  %v3: i64 = phi [bb0: %v0], [bb3: %v7]
  %v4: bool = icmp.ult %v3, %v1
  cond_br %v4, bb2, bb4
bb2:
  %v5: bool = icmp.ult %v3, %v0
  cond_br %v5, bb5, bb3
bb3:
  %v7: i64 = add %v3, %v2
  br bb1
bb4:
  ret %v3
bb5:
  %v8: i64 = const 999
  ret %v8
}
""",
            """func global loops @t(i64, i64) -> i64 {
bb0:
  %v0: i64 = param #0
  %v1: i64 = param #1
  %v2: i64 = const 2
  br bb1
bb1 [loop_hdr]:
  %v3: i64 = phi [bb0: %v0], [bb3: %v7]
  %v4: bool = icmp.ult %v3, %v1
  cond_br %v4, bb2, bb4
bb2:
  br bb3
bb3:
  %v7: i64 = add %v3, %v2
  br bb1
bb4:
  ret %v3
}
""",
        ),
        # 7. Hidden descriptor write in callee (unsound forwarding across mutating call!)
        (
            "bounds_hidden_desc_write_in_callee",
            """func internal @dirty_helper(ptr) -> void {
bb0:
  %v0: ptr = param #0
  %v1: i64 = const 8
  %v2: ptr = ptr_add %v0, %v1
  %v3: i64 = const 999
  store [%v2], %v3 align=8 reg=0
  ret
}
func global @t(ptr, i64) -> i64 {
  slot s0: size=16 align=8 reg=1
bb0:
  %v0: ptr = param #0
  %v1: i64 = param #1
  %v2: ptr = slot_addr s0
  store [%v2], %v0 align=8 reg=1
  %v3: i64 = const 8
  %v4: ptr = ptr_add %v2, %v3
  store [%v4], %v1 align=8 reg=1
  call @dirty_helper(%v2)
  %v5: i64 = load [%v4] align=8 reg=1
  ret %v5
}
""",
            """func internal @dirty_helper(ptr) -> void {
bb0:
  %v0: ptr = param #0
  %v1: i64 = const 8
  %v2: ptr = ptr_add %v0, %v1
  %v3: i64 = const 999
  store [%v2], %v3 align=8 reg=0
  ret
}
func global @t(ptr, i64) -> i64 {
  slot s0: size=16 align=8 reg=1
bb0:
  %v0: ptr = param #0
  %v1: i64 = param #1
  %v2: ptr = slot_addr s0
  store [%v2], %v0 align=8 reg=1
  %v3: i64 = const 8
  %v4: ptr = ptr_add %v2, %v3
  store [%v4], %v1 align=8 reg=1
  call @dirty_helper(%v2)
  ret %v1
}
""",
        ),
        # 8. High-bit trunc unsoundness (x <u y in i64 does NOT prove trunc(x) <u trunc(y) in i32!)
        (
            "bounds_high_bit_trunc",
            """func global @t(i64, i64) -> i64 {
bb0:
  %v0: i64 = param #0
  %v1: i64 = param #1
  %v2: bool = icmp.ult %v0, %v1
  cond_br %v2, bb1, bb3
bb1:
  %v3: i32 = trunc %v0
  %v4: i32 = trunc %v1
  %v5: bool = icmp.uge %v3, %v4
  cond_br %v5, bb2, bb3
bb2:
  %v6: i64 = const 999
  ret %v6
bb3:
  ret %v0
}
""",
            """func global @t(i64, i64) -> i64 {
bb0:
  %v0: i64 = param #0
  %v1: i64 = param #1
  ret %v0
}
""",
        ),
        # --- Wave I2 Call-Slot Forwarding negative mutation test ---
        # Unsound forwarding of `%dst` into `sret` callee when `%dst` is ALSO passed as `arg1`!
        (
            "call_slot_aliased_arg1_bug",
            """func internal @transform_row(ptr, ptr) -> void {
bb0:
  %v0: ptr = param #0
  %v1: ptr = param #1
  %v2: i64 = const 0
  store [%v0], %v2 align=8 reg=0
  %v3: i64 = load [%v1] align=8 reg=0
  %v4: i64 = const 8
  %v5: ptr = ptr_add %v0, %v4
  store [%v5], %v3 align=8 reg=0
  ret
}
func global @t(i64) -> i64 {
  slot s0: size=16 align=8 reg=1
  slot s1: size=16 align=8 reg=2
bb0:
  %v0: i64 = param #0
  %v1: ptr = slot_addr s0
  %v2: ptr = slot_addr s1
  store [%v2], %v0 align=8 reg=2
  call @transform_row(%v1, %v2)
  %v3: i64 = const 16
  %v4: bool = const 0
  intr.memcpy(%v2, %v1, %v3, %v4)
  %v5: i64 = const 8
  %v6: ptr = ptr_add %v2, %v5
  %v7: i64 = load [%v6] align=8 reg=2
  ret %v7
}
""",
            """func internal @transform_row(ptr, ptr) -> void {
bb0:
  %v0: ptr = param #0
  %v1: ptr = param #1
  %v2: i64 = const 0
  store [%v0], %v2 align=8 reg=0
  %v3: i64 = load [%v1] align=8 reg=0
  %v4: i64 = const 8
  %v5: ptr = ptr_add %v0, %v4
  store [%v5], %v3 align=8 reg=0
  ret
}
func global @t(i64) -> i64 {
  slot s1: size=16 align=8 reg=2
bb0:
  %v0: i64 = param #0
  %v2: ptr = slot_addr s1
  store [%v2], %v0 align=8 reg=2
  call @transform_row(%v2, %v2)
  %v5: i64 = const 8
  %v6: ptr = ptr_add %v2, %v5
  %v7: i64 = load [%v6] align=8 reg=2
  ret %v7
}
""",
        ),
        # --- Wave J2a negative mutation test: `(a - b) >= 64` WITHOUT `b <= a` cannot prove `b + 32 <= a` (a=0, b=1 wraps!) ---
        (
            "j2a_sub_uge_without_le_bug",
            """func global @t(i64, i64) -> i64 {
bb0:
  %v0: i64 = param #0
  %v1: i64 = param #1
  %v2: i64 = sub %v0, %v1
  %v3: i64 = const 64
  %v4: bool = icmp.uge %v2, %v3
  cond_br %v4, bb1, bb4
bb1:
  %v5: i64 = const 32
  %v6: i64 = add %v1, %v5
  %v7: bool = icmp.ugt %v6, %v0
  cond_br %v7, bb2, bb3
bb2:
  %v8: i64 = const 999
  ret %v8
bb3:
  ret %v6
bb4:
  ret %v0
}
""",
            """func global @t(i64, i64) -> i64 {
bb0:
  %v0: i64 = param #0
  %v1: i64 = param #1
  %v2: i64 = sub %v0, %v1
  %v3: i64 = const 64
  %v4: bool = icmp.uge %v2, %v3
  cond_br %v4, bb1, bb4
bb1:
  %v5: i64 = const 32
  %v6: i64 = add %v1, %v5
  ret %v6
bb4:
  ret %v0
}
""",
        ),
        # --- Wave K2.3e-1 negative mutation test: false branch of Select(a, b, false) falsely implies a == false ---
        (
            "k23e1_select_and_false_polarity_bug",
            """func global @t(bool, bool) -> i64 {
bb0:
  %v0: bool = param #0
  %v1: bool = param #1
  %v2: bool = const 0
  %v3: bool = select %v0, %v1, %v2
  cond_br %v3, bb1, bb2
bb1:
  %v4: i64 = const 1
  ret %v4
bb2:
  %v5: i64 = const 10
  %v6: i64 = const 20
  %v7: i64 = select %v0, %v5, %v6
  ret %v7
}
""",
            """func global @t(bool, bool) -> i64 {
bb0:
  %v0: bool = param #0
  %v1: bool = param #1
  %v2: bool = const 0
  %v3: bool = select %v0, %v1, %v2
  cond_br %v3, bb1, bb2
bb1:
  %v4: i64 = const 1
  ret %v4
bb2:
  %v6: i64 = const 20
  ret %v6
}
""",
        ),
        # --- Wave K2.3e-1 negative mutation test: true branch of Select(a, true, b) falsely implies a == true ---
        (
            "k23e1_select_or_true_polarity_bug",
            """func global @t(bool, bool) -> i64 {
bb0:
  %v0: bool = param #0
  %v1: bool = param #1
  %v2: bool = const 1
  %v3: bool = select %v0, %v2, %v1
  cond_br %v3, bb1, bb2
bb1:
  %v4: i64 = const 10
  %v5: i64 = const 20
  %v6: i64 = select %v0, %v4, %v5
  ret %v6
bb2:
  %v7: i64 = const 0
  ret %v7
}
""",
            """func global @t(bool, bool) -> i64 {
bb0:
  %v0: bool = param #0
  %v1: bool = param #1
  %v2: bool = const 1
  %v3: bool = select %v0, %v2, %v1
  cond_br %v3, bb1, bb2
bb1:
  %v4: i64 = const 10
  ret %v4
bb2:
  %v7: i64 = const 0
  ret %v7
}
""",
        ),
        # --- Wave K2.3e-1 negative mutation test: CSEing two VShuffles differing ONLY in their last lane ---
        (
            "k23e1_vshuffle_last_lane_cse_bug",
            """func global @t(v128, v128) -> v128 {
bb0:
  %v0: v128 = param #0
  %v1: v128 = param #1
  %v2: v128 = vshuffle %v0, %v1 eb=8 mask=[0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15]
  %v3: v128 = vshuffle %v0, %v1 eb=8 mask=[0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,16]
  %v4: v128 = xor %v2, %v3 eb=8
  ret %v4
}
""",
            """func global @t(v128, v128) -> v128 {
bb0:
  %v0: v128 = param #0
  %v1: v128 = param #1
  %v2: v128 = vshuffle %v0, %v1 eb=8 mask=[0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15]
  %v4: v128 = xor %v2, %v2 eb=8
  ret %v4
}
""",
        ),
        # --- M3b negative mutation test 1: unsound downgrade of overlapping memmove to memcpy ---
        (
            "k23d_overlapping_memmove_to_memcpy_bug",
            """func global @t(ptr) -> void {
bb0:
  %v0: ptr = param #0
  %v1: i64 = const 4
  %v2: ptr = ptr_add %v0, %v1
  %v3: i64 = const 12
  %v4: bool = const 0
  intr.memmove(%v2, %v0, %v3, %v4)
  ret
}
""",
            """func global @t(ptr) -> void {
bb0:
  %v0: ptr = param #0
  %v1: i64 = const 4
  %v2: ptr = ptr_add %v0, %v1
  %v3: i64 = const 12
  %v4: bool = const 0
  intr.memcpy(%v2, %v0, %v3, %v4)
  ret
}
""",
        ),
        # --- M3b negative mutation test 2: unsound downgrade of possibly-aliasing params memmove to memcpy ---
        (
            "k23d_unknown_alias_memmove_to_memcpy_bug",
            """func global @t(ptr, ptr) -> void {
bb0:
  %v0: ptr = param #0
  %v1: ptr = param #1
  %v2: i64 = const 16
  %v3: bool = const 0
  intr.memmove(%v0, %v1, %v2, %v3)
  ret
}
""",
            """func global @t(ptr, ptr) -> void {
bb0:
  %v0: ptr = param #0
  %v1: ptr = param #1
  %v2: i64 = const 16
  %v3: bool = const 0
  intr.memcpy(%v0, %v1, %v2, %v3)
  ret
}
""",
        ),
        # --- Rung 9 Commit 3 negative mutation test: unsound merging of mutual-swap loop Phis ---
        (
            "r9_unsound_mutual_swap_phi_merge_bug",
            """func global @t(i64, i64, i64) -> i64 {
bb0:
  %v0: i64 = param #0
  %v1: i64 = param #1
  %v2: i64 = param #2
  %v3: i64 = const 0
  %v4: i64 = const 1
  br bb1
bb1:
  %v5: i64 = phi [bb0: %v3], [bb1: %v8]
  %v6: i64 = phi [bb0: %v0], [bb1: %v7]
  %v7: i64 = phi [bb0: %v1], [bb1: %v6]
  %v8: i64 = add %v5, %v4
  %v9: bool = icmp.slt %v8, %v2
  cond_br %v9, bb1, bb2
bb2:
  %v10: i64 = sub %v6, %v7
  ret %v10
}
""",
            """func global @t(i64, i64, i64) -> i64 {
bb0:
  %v0: i64 = param #0
  %v1: i64 = param #1
  %v2: i64 = param #2
  %v3: i64 = const 0
  %v4: i64 = const 1
  br bb1
bb1:
  %v5: i64 = phi [bb0: %v3], [bb1: %v8]
  %v6: i64 = phi [bb0: %v0], [bb1: %v6]
  %v8: i64 = add %v5, %v4
  %v9: bool = icmp.slt %v8, %v2
  cond_br %v9, bb1, bb2
bb2:
  %v10: i64 = sub %v6, %v6
  ret %v10
}
""",
        ),
        # --- Rung 9 Bet 1 negative mutation test: unsound narrowing of arbitrary i8 param Phi ---
        # Incoming `i8` param `%v1 = 2` makes `icmp.ne %p, 0` true (1) while narrowed `trunc %v1` is false (0)!
        (
            "r9_bet1_unsound_phi_i8_narrow_param2_bug",
            """func global @t(bool, i8) -> i64 {
bb0:
  %v0: bool = param #0
  %v1: i8 = param #1
  %v2: i8 = const 0
  %v3: i64 = const 10
  %v4: i64 = const 20
  cond_br %v0, bb1, bb2
bb1:
  br bb3
bb2:
  br bb3
bb3:
  %v5: i8 = phi [bb1: %v1], [bb2: %v2]
  %v6: bool = icmp.ne %v5, %v2
  %v7: i64 = select %v6, %v3, %v4
  ret %v7
}
""",
            """func global @t(bool, i8) -> i64 {
bb0:
  %v0: bool = param #0
  %v1: i8 = param #1
  %v2: bool = const 0
  %v3: i64 = const 10
  %v4: i64 = const 20
  cond_br %v0, bb1, bb2
bb1:
  %v8: bool = trunc %v1
  br bb3
bb2:
  br bb3
bb3:
  %v5: bool = phi [bb1: %v8], [bb2: %v2]
  %v7: i64 = select %v5, %v3, %v4
  ret %v7
}
""",
        ),
        # --- Rung 10 Bet 4 negative mutation #1: unsound diamond-join forwarding across side store ---
        (
            "r10_bet4_unsound_diamond_clobber_fwd_bug",
            """func global @t(bool, i64, i64) -> i64 {
  slot s0: size=8 align=8 reg=1
bb0:
  %v0: bool = param #0
  %v1: i64 = param #1
  %v2: i64 = param #2
  %v3: ptr = slot_addr s0
  store [%v3], %v1 align=8 reg=1
  cond_br %v0, bb1, bb2
bb1:
  store [%v3], %v2 align=8 reg=1
  br bb3
bb2:
  br bb3
bb3:
  %v4: i64 = load [%v3] align=8 reg=1
  ret %v4
}
""",
            """func global @t(bool, i64, i64) -> i64 {
  slot s0: size=8 align=8 reg=1
bb0:
  %v0: bool = param #0
  %v1: i64 = param #1
  %v2: i64 = param #2
  %v3: ptr = slot_addr s0
  store [%v3], %v1 align=8 reg=1
  cond_br %v0, bb1, bb2
bb1:
  store [%v3], %v2 align=8 reg=1
  br bb3
bb2:
  br bb3
bb3:
  ret %v1
}
""",
        ),
        # --- Rung 10 Bet 4 negative mutation #2: loop slot promotion missing exit writeback ---
        (
            "r10_bet4_unsound_slot_promo_missing_exit_wb_bug",
            """func global loops @t(i64, i64) -> i64 {
  slot s0: size=8 align=8 reg=1
bb0:
  %v0: i64 = param #0
  %v1: i64 = param #1
  %v2: ptr = slot_addr s0
  %v3: i64 = const 0
  %v4: i64 = const 1
  store [%v2], %v1 align=8 reg=1
  br bb1
bb1 [loop_hdr]:
  %v5: i64 = phi [bb0: %v3], [bb2: %v9]
  %v6: bool = icmp.ult %v5, %v0
  cond_br %v6, bb2, bb3
bb2:
  %v7: i64 = load [%v2] align=8 reg=1
  %v8: i64 = add %v7, %v4
  store [%v2], %v8 align=8 reg=1
  %v9: i64 = add %v5, %v4
  br bb1
bb3:
  %v10: i64 = load [%v2] align=8 reg=1
  ret %v10
}
""",
            """func global loops @t(i64, i64) -> i64 {
  slot s0: size=8 align=8 reg=1
bb0:
  %v0: i64 = param #0
  %v1: i64 = param #1
  %v2: ptr = slot_addr s0
  %v3: i64 = const 0
  %v4: i64 = const 1
  store [%v2], %v1 align=8 reg=1
  br bb1
bb1 [loop_hdr]:
  %v5: i64 = phi [bb0: %v3], [bb2: %v9]
  %v11: i64 = phi [bb0: %v1], [bb2: %v8]
  %v6: bool = icmp.ult %v5, %v0
  cond_br %v6, bb2, bb3
bb2:
  %v8: i64 = add %v11, %v4
  %v9: i64 = add %v5, %v4
  br bb1
bb3:
  %v10: i64 = load [%v2] align=8 reg=1
  ret %v10
}
""",
        ),
        # --- Rung 10 Bet 4 negative mutation #3: unsound param LICM over possibly-aliasing store ---
        (
            "r10_bet4_unsound_param_licm_aliased_store_bug",
            """func global loops @t(ptr, ptr, i64) -> i64 {
bb0:
  %v0: ptr = param #0
  %v1: ptr = param #1
  %v2: i64 = param #2
  %v3: i64 = const 0
  %v4: i64 = const 1
  %v5: i64 = const 99
  br bb1
bb1 [loop_hdr]:
  %v6: i64 = phi [bb0: %v3], [bb2: %v10]
  %v7: i64 = phi [bb0: %v3], [bb2: %v9]
  %v8: bool = icmp.ult %v6, %v2
  cond_br %v8, bb2, bb3
bb2:
  store [%v1], %v5 align=8 reg=0
  %v11: i64 = load [%v0] align=8 reg=0
  %v9: i64 = add %v7, %v11
  %v10: i64 = add %v6, %v4
  br bb1
bb3:
  ret %v7
}
""",
            """func global loops @t(ptr, ptr, i64) -> i64 {
bb0:
  %v0: ptr = param #0
  %v1: ptr = param #1
  %v2: i64 = param #2
  %v3: i64 = const 0
  %v4: i64 = const 1
  %v5: i64 = const 99
  %v11: i64 = load [%v0] align=8 reg=0
  br bb1
bb1 [loop_hdr]:
  %v6: i64 = phi [bb0: %v3], [bb2: %v10]
  %v7: i64 = phi [bb0: %v3], [bb2: %v9]
  %v8: bool = icmp.ult %v6, %v2
  cond_br %v8, bb2, bb3
bb2:
  store [%v1], %v5 align=8 reg=0
  %v9: i64 = add %v7, %v11
  %v10: i64 = add %v6, %v4
  br bb1
bb3:
  ret %v7
}
""",
        ),
        # --- Rung 11 Bet 2 negative mutation test: unsound merging of Phis with differing step constants (+1 vs +2) ---
        (
            "r11_bet2_unsound_diff_step_phi_merge_bug",
            """func global loops @t(i64) -> i64 {
bb0:
  %v0: i64 = param #0
  %v1: i64 = const 0
  %v2: i64 = const 1
  %v3: i64 = const 2
  br bb1
bb1 [loop_hdr]:
  %v4: i64 = phi [bb0: %v1], [bb2: %v7]
  %v5: i64 = phi [bb0: %v1], [bb2: %v8]
  %v6: bool = icmp.ult %v4, %v0
  cond_br %v6, bb2, bb3
bb2:
  %v7: i64 = add %v4, %v2
  %v8: i64 = add %v5, %v3
  br bb1
bb3:
  %v9: i64 = sub %v5, %v4
  ret %v9
}
""",
            """func global loops @t(i64) -> i64 {
bb0:
  %v0: i64 = param #0
  %v1: i64 = const 0
  %v2: i64 = const 1
  %v3: i64 = const 2
  br bb1
bb1 [loop_hdr]:
  %v4: i64 = phi [bb0: %v1], [bb2: %v7]
  %v6: bool = icmp.ult %v4, %v0
  cond_br %v6, bb2, bb3
bb2:
  %v7: i64 = add %v4, %v2
  br bb1
bb3:
  %v9: i64 = sub %v4, %v4
  ret %v9
}
""",
        ),
    ]
    caught = 0
    total = len(cases)
    print(f"=== Running negative mutation self-tests (expect COUNTEREXAMPLE on all {total}) ===", flush=True)
    for name, b_txt, a_txt in cases:
        b_map = parse_func_dumps(b_txt)
        a_map = parse_func_dumps(a_txt)
        bf = inline_simple_calls_for_tv(b_map["t"], b_map)
        af = inline_simple_calls_for_tv(a_map["t"], a_map)
        res = verify_function_pair(bf, af, z3_path=z3_path, timeout_sec=timeout_sec, unroll_k=unroll_k)
        ok = res.status == "COUNTEREXAMPLE"
        if ok:
            caught += 1
        tag = "PASS (caught)" if ok else f"FAIL (got {res.status})"
        print(f"  [{tag}] {name} ({res.elapsed_ms:.1f}ms): {res.detail}", flush=True)
    pct = (100.0 * caught / total) if total else 100.0
    print(f"Mutation self-test catch rate: {caught}/{total} ({pct:.1f}%)", flush=True)
    return caught, total


# Recorded expected proof inventory floors (verified on baseline 173d8f3, timeout=5.0s, K=5).
# Any drop below these floors or unexpected UNSUPPORTED_OP/UNSUPPORTED_LOOP/ERROR fails the
# inventory gate (exit code 2), separated cleanly from genuine COUNTEREXAMPLEs (exit code 1).
CORPUS_PROOF_FLOORS: Dict[str, int] = {
    "scalar_adversarial": 51,   # +2 Rung 10 Bet 4 diamond GVN + switch fold cases; only i128_mul_lshr is a known 5s Z3 BV mul timeout
    "bounds_relational": 16,    # 16/16 (100%, +6 Wave K2.3e-1 Select bool-fact cases across all 4 positive + 2 negative polarities)
    "vector_adversarial": 16,   # 16/18 (+4 Rung 9 V128 signed-range sub-cmp cases; 2 known 5s Z3 lane/sat timeouts)
    "bounded_loops": 18,        # 19/20 provable (+3 Rung 11 Bet 2 lockstep-IV Phi cases; 1 known Z3 unknown on dyn_ovf)
}
RANDOM_MIN_PROOF_RATE: Dict[str, float] = {
    "random_scalar_dags": 0.90,
    "random_vector_dags": 0.95,
}
INTERNAL_CATEGORIES = (
    "scalar_adversarial",
    "bounds_relational",
    "vector_adversarial",
    "bounded_loops",
    "random_scalar_dags",
    "random_vector_dags",
)


def evaluate_inventory_gate(
    cat_results: Dict[str, List[TvResult]],
    min_proved_override: Optional[int] = None,
) -> List[str]:
    """Check proof counts and unsupported/error ceilings against recorded baseline floors."""
    regressions: List[str] = []
    internal_proved = 0

    for cat in INTERNAL_CATEGORIES:
        rlist = cat_results.get(cat, [])
        if not rlist:
            continue
        p = sum(1 for r in rlist if r.status == "PROVED")
        un_op = sum(1 for r in rlist if r.status == "UNSUPPORTED_OP")
        un_loop = sum(1 for r in rlist if r.status == "UNSUPPORTED_LOOP")
        er = sum(1 for r in rlist if r.status == "ERROR")
        internal_proved += p

        if un_op > 0:
            bad = [r.func_name for r in rlist if r.status == "UNSUPPORTED_OP"][:5]
            regressions.append(f"{cat}: unexpected UNSUPPORTED_OP={un_op} ({', '.join(bad)})")
        if un_loop > 0:
            bad = [r.func_name for r in rlist if r.status == "UNSUPPORTED_LOOP"][:5]
            regressions.append(f"{cat}: unexpected UNSUPPORTED_LOOP={un_loop} ({', '.join(bad)})")
        if er > 0:
            bad = [r.func_name for r in rlist if r.status == "ERROR"][:5]
            regressions.append(f"{cat}: ERROR={er} ({', '.join(bad)})")

        if cat in CORPUS_PROOF_FLOORS:
            floor = CORPUS_PROOF_FLOORS[cat]
            if p < floor:
                regressions.append(
                    f"{cat}: PROVED dropped to {p}/{len(rlist)} (expected >= {floor})"
                )
        elif cat in RANDOM_MIN_PROOF_RATE:
            rate = RANDOM_MIN_PROOF_RATE[cat]
            floor = int(len(rlist) * rate)
            if p < floor:
                regressions.append(
                    f"{cat}: PROVED dropped to {p}/{len(rlist)} (expected >= {floor}, {rate*100:.0f}%)"
                )

    if min_proved_override is not None and internal_proved < min_proved_override:
        regressions.append(
            f"total internal PROVED={internal_proved} < --min-proved {min_proved_override}"
        )

    ext_err = sum(1 for r in cat_results.get("external_ll", []) if r.status == "ERROR")
    if ext_err > 0:
        regressions.append(f"external_ll: ERROR={ext_err}")

    return regressions


def main() -> int:
    ap = argparse.ArgumentParser(description="Alive2-style Z3 SMT Translation Validator for OxoIR")
    ap.add_argument("--oxo", "--oxozone", dest="oxo", default="/tmp/oxo", help="Path to oxo binary with --dump-opt-ir (default: /tmp/oxo)")
    ap.add_argument("--z3", default="/opt/homebrew/bin/z3", help="Path to z3 binary")
    ap.add_argument("--opt-level", type=int, default=3, help="Optimization level (0..3)")
    ap.add_argument("--seeds", type=int, default=80, help="Number of randomized scalar DAG functions to generate and verify")
    ap.add_argument("--vec-seeds", type=int, default=0, help="Number of randomized vector DAG functions to generate and verify")
    ap.add_argument("--unroll-k", type=int, default=5, help="Bounded loop unroll depth K for simple single-latch loops")
    ap.add_argument("--timeout", type=float, default=5.0, help="Per-function Z3 timeout in seconds")
    ap.add_argument("--repro-dir", default="/Users/jezng/src/oxozone/fuzz/z3_repro", help="Directory for counterexample repros")
    ap.add_argument("--ll", nargs="*", default=[], help="Additional .ll files to validate")
    ap.add_argument("--corpus-only", action="store_true", help="Run only the built-in corpora")
    ap.add_argument("--self-test", action="store_true", help="Run negative mutation self-tests (and corpora/seeds if --oxo exists)")
    ap.add_argument("--self-test-only", action="store_true", help="Run only negative mutation self-tests and exit")
    ap.add_argument(
        "--strict-inventory", dest="strict_inventory", action="store_true", default=True,
        help="Enforce expected proof floors and zero unexpected UNSUPPORTED_OP/UNSUPPORTED_LOOP/ERROR (default: on)",
    )
    ap.add_argument(
        "--no-strict-inventory", dest="strict_inventory", action="store_false",
        help="Disable proof inventory regression gate (only fail on COUNTEREXAMPLE/ERROR)",
    )
    ap.add_argument(
        "--min-proved", type=int, default=None,
        help="Optional minimum total PROVED count across built-in/generated categories",
    )
    ap.add_argument("--verbose", action="store_true", help="Print every function result")
    args = ap.parse_args()

    self_test_failed = False
    self_test_summary = ""
    if args.self_test or args.self_test_only:
        caught, total = run_self_tests(args.z3, args.timeout, unroll_k=args.unroll_k)
        self_test_summary = f"{caught}/{total} ({100.0 * caught / total:.1f}%)"
        self_test_failed = (caught != total)
        if args.self_test_only or not os.path.exists(args.oxo):
            return 1 if self_test_failed else 0

    cat_results: Dict[str, List[TvResult]] = {
        "scalar_adversarial": [],
        "bounds_relational": [],
        "vector_adversarial": [],
        "bounded_loops": [],
        "random_scalar_dags": [],
        "random_vector_dags": [],
        "external_ll": [],
    }
    t_start = time.perf_counter()

    with tempfile.TemporaryDirectory(prefix="oxo_z3_tv_") as tmpdir:
        def run_dict_corpus(cat: str, label: str, corpus: Dict[str, str]) -> None:
            print(f"=== Running {label} ({len(corpus)} functions) at -O{args.opt_level} ===", flush=True)
            for name, body in corpus.items():
                ll_src = LLVM_HEADER + body
                ll_path = os.path.join(tmpdir, f"{cat}_{name}.ll")
                with open(ll_path, "w") as f:
                    f.write(ll_src)
                try:
                    res_list = validate_ll_file(
                        ll_path, args.oxo, args.opt_level, args.z3, args.timeout,
                        args.repro_dir, ll_src_override=ll_src, verbose=args.verbose, unroll_k=args.unroll_k,
                    )
                    cat_results[cat].extend(res_list)
                except Exception as e:
                    print(f"  [ERROR] {cat} @{name}: {e}", flush=True)
                    cat_results[cat].append(TvResult(name, "ERROR", detail=str(e)))

        # 1. Built-in scalar, relational bounds, vector, and bounded-loop corpora
        run_dict_corpus("scalar_adversarial", "scalar adversarial corpus", BUILTIN_CORPUS)
        run_dict_corpus("bounds_relational", "observable-trap bounds & descriptor corpus", BOUNDS_CORPUS)
        run_dict_corpus("vector_adversarial", "vector adversarial corpus", VECTOR_CORPUS)
        run_dict_corpus("bounded_loops", f"bounded loop corpus (K={args.unroll_k})", LOOP_CORPUS)

        # 2. Randomized scalar DAG IR generator
        if not args.corpus_only and args.seeds > 0:
            print(f"=== Running randomized scalar DAG generator ({args.seeds} seeds) at -O{args.opt_level} ===", flush=True)
            for seed in range(args.seeds):
                fname, body = generate_random_func(seed)
                ll_src = LLVM_HEADER + body
                ll_path = os.path.join(tmpdir, f"{fname}.ll")
                with open(ll_path, "w") as f:
                    f.write(ll_src)
                try:
                    res_list = validate_ll_file(
                        ll_path, args.oxo, args.opt_level, args.z3, args.timeout,
                        args.repro_dir, ll_src_override=ll_src, verbose=args.verbose, unroll_k=args.unroll_k,
                    )
                    cat_results["random_scalar_dags"].extend(res_list)
                except Exception as e:
                    print(f"  [ERROR] seed {seed} (@{fname}): {e}", flush=True)
                    cat_results["random_scalar_dags"].append(TvResult(fname, "ERROR", detail=str(e)))

        # 3. Randomized vector DAG IR generator
        if not args.corpus_only and args.vec_seeds > 0:
            print(f"=== Running randomized vector DAG generator ({args.vec_seeds} seeds) at -O{args.opt_level} ===", flush=True)
            for seed in range(args.vec_seeds):
                fname, body = generate_random_vec_func(seed)
                ll_src = LLVM_HEADER + body
                ll_path = os.path.join(tmpdir, f"{fname}.ll")
                with open(ll_path, "w") as f:
                    f.write(ll_src)
                try:
                    res_list = validate_ll_file(
                        ll_path, args.oxo, args.opt_level, args.z3, args.timeout,
                        args.repro_dir, ll_src_override=ll_src, verbose=args.verbose, unroll_k=args.unroll_k,
                    )
                    cat_results["random_vector_dags"].extend(res_list)
                except Exception as e:
                    print(f"  [ERROR] vec-seed {seed} (@{fname}): {e}", flush=True)
                    cat_results["random_vector_dags"].append(TvResult(fname, "ERROR", detail=str(e)))

        # 4. Any extra .ll files specified on CLI
        for extra_ll in args.ll:
            print(f"=== Validating external file: {extra_ll} ===", flush=True)
            try:
                res_list = validate_ll_file(
                    extra_ll, args.oxo, args.opt_level, args.z3, args.timeout,
                    args.repro_dir, verbose=args.verbose, unroll_k=args.unroll_k,
                )
                cat_results["external_ll"].extend(res_list)
            except Exception as e:
                print(f"  [ERROR] {extra_ll}: {e}", flush=True)
                cat_results["external_ll"].append(TvResult(extra_ll, "ERROR", detail=str(e)))

    all_results: List[TvResult] = []
    for rlist in cat_results.values():
        all_results.extend(rlist)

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
    print("\n=== Z3 OxoIR Translation Validation Summary ===", flush=True)
    print(f"Total functions checked: {len(all_results)} in {total_sec:.2f}s", flush=True)
    for cat, rlist in cat_results.items():
        if not rlist:
            continue
        p = sum(1 for r in rlist if r.status == "PROVED")
        cx = sum(1 for r in rlist if r.status == "COUNTEREXAMPLE")
        to = sum(1 for r in rlist if r.status == "TIMEOUT")
        un = sum(1 for r in rlist if r.status in ("UNSUPPORTED_LOOP", "UNSUPPORTED_OP"))
        er = sum(1 for r in rlist if r.status == "ERROR")
        print(f"  {cat:20s}: {p}/{len(rlist)} PROVED (cx={cx}, to={to}, unsup={un}, err={er})", flush=True)
    print(f"  --- TOTAL ---", flush=True)
    print(f"  PROVED:           {counts['PROVED']}", flush=True)
    print(f"  COUNTEREXAMPLE:   {counts['COUNTEREXAMPLE']}", flush=True)
    print(f"  TIMEOUT:          {counts['TIMEOUT']}", flush=True)
    print(f"  UNSUPPORTED_LOOP: {counts['UNSUPPORTED_LOOP']}", flush=True)
    print(f"  UNSUPPORTED_OP:   {counts['UNSUPPORTED_OP']}", flush=True)
    print(f"  ERROR:            {counts['ERROR']}", flush=True)
    if self_test_summary:
        print(f"  MUTATION_CATCH:   {self_test_summary}", flush=True)

    inventory_regressions: List[str] = []
    if args.strict_inventory:
        inventory_regressions = evaluate_inventory_gate(cat_results, min_proved_override=args.min_proved)
        if inventory_regressions:
            print("  INVENTORY_GATE:   FAIL (regression detected)", flush=True)
            for reg in inventory_regressions:
                print(f"    - {reg}", flush=True)
        else:
            print("  INVENTORY_GATE:   PASS (all proof floors met, 0 unexpected unsup/err)", flush=True)

    # Exit code separation:
    #   1 = genuine soundness failure (COUNTEREXAMPLE or mutation self-test miss)
    #   2 = tooling / proof-inventory regression (ERROR, unexpected UNSUPPORTED_*, or PROVED floor drop)
    if self_test_failed or counts["COUNTEREXAMPLE"] > 0:
        return 1
    if counts["ERROR"] > 0 or inventory_regressions:
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
