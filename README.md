# Oxozone

An ultra-fast `-O3`-class optimizing compiler backend designed as a drop-in LLVM replacement for **Blood's** emitted LLVM IR subset.

**North Star #1:** Replace LLVM (`opt -O3` + `llc -O3` / `clang -O3`) behind [Blood's](https://github.com/anomalyco/blood) emitted LLVM IR subset — targeting **20–50× faster optimizing compilation** than LLVM `-O3` while staying within **~5–8% of LLVM `-O3` runtime performance** and preserving exact semantic equivalence.

## Why Oxozone?

Modern optimizing compilers spend most of their wall-clock time on **human-modularity abstractions** rather than irreducible algorithmic work:
- Multiple stacked IRs (`LLVM IR → SelectionDAG/MachineIR → MCInst`)
- 80–120 sequential passes over pointer-chasing object graphs
- Re-running expensive global analyses (aliasing, interprocedural summaries) that modern frontends like Blood have *already proved*

Oxozone targets the **algorithmic floor** of `-O3` compilation:
1. **One flat, index-based Structure-of-Arrays (SoA) SSA IR** (`OzoIR`) with total semantics (no `poison`/`undef`) and first-class memory regions / effects.
2. **Thin input adapters** — LLVM IR (starting with Blood's clean ~51-opcode, EH-free subset) is purely an ingestion layer, never the internal IR. Direct `BIR` or custom frontends plug into the same IR later.
3. **~5 macro-passes instead of 100:**
   - Adapter ingest + entry-`alloca` SROA / Braun-style SSA construction
   - Optional module call-graph / inlining pass (leveraging Blood's pre-proved `declare` summaries)
   - One fused sparse middle-end super-pass (Click-Cooper worklist: SCCP + GVN + simplify + range/assume + CFG + DCE)
   - One O(1)-gated loop pass + lightweight straight-line SLP check (loop pass skipped on loop-free functions; both skipped on `cold` functions)
   - One TPDE-style fused backend (1 backward liveness scan + 1 forward isel/regalloc/encoding pass → in-memory `CodeBuffer`)
4. **Library-first, zero-global-state architecture** — emits into an in-memory `CodeBuffer` + relocation list, enabling both AOT object/executable emission and future in-process sandboxed JIT workflows without rewriting the backend.

## Docs

- [Architecture & IR Specification](docs/spec.md) — complete data model, semantics, Blood LLVM-IR adapter mapping, 5-stage pipeline, verification plan, and open Day-1 decisions.

## Progressive Ladder

| Rung | Milestone | Verification Gate |
|---|---|---|
| **0** | `OzoIR` arena + LLVM-IR subset parser + TPDE-style baseline backend (AArch64 / x86-64) + object emitter | Differential execution vs. `opt -O0 \| llc -O0` on scalar/control-flow/memory/aggregate test suite |
| **1** | Fused Click-Cooper middle-end super-pass + SROA + `assume`/range folding | Alive2 / Z3 translation validation + differential execution vs. `opt -O2 \| llc -O2` |
| **2** | Gated loop pass (LICM, unroll, loop vectorize) + straight-line SLP + `cold` tier routing | Compile-time & runtime benchmarks vs. `opt -O3 \| llc -O3`, `clang -O3`, `tpde`, Cranelift |
| **3** | Drop-in Blood `.ll` shard backend (`UnitShardBatch`, atomics, TLS, SIMD/crypto intrinsics) | Compile & run real Blood programs and self-hosted Blood compiler tests vs. Blood+LLVM |
