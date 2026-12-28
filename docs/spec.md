# Oxozone Architecture & IR Specification (v0.1 Draft)

> **Status:** Initial Day-1 architecture & IR sketch. Language-agnostic spec; open implementation decisions (Rust vs. C++23, AArch64-first vs. x86-64-first) are listed in §9.

---

## 1. Design Principles & Non-Goals

### Core Principles
1. **Minimize IR layers to one.** External formats (LLVM IR, Blood `BIR`, future frontends) lower directly into a single flat, hardware-flavored SSA IR (`OzoIR`). There is no separate `SelectionDAG` or `MachineIR`; instruction selection, register allocation, and machine encoding run directly from `OzoIR` into a byte `CodeBuffer`.
2. **Cache locality over pointer polymorphism.** Every IR entity (`InstId`, `BlockId`, `ValueId`, `RegionId`) is a dense `u32` index into bump-allocated flat arrays (Structure-of-Arrays). No heap-allocated per-instruction objects, no `SmallVec<Inst*, 2>` pointer chasing, no virtual dispatch.
3. **Total semantics in the IR.** `OzoIR` has **no `undef` and no `poison`**. Wrapping arithmetic, trapping arithmetic, and value assumptions (`assume`) are explicit, distinct operations. This keeps SMT translation validation clean and directly supports zero-UB frontends. *(Trade-off: dropping `poison` forfeits some automatic `nsw`-based transforms like `i32 → i64` induction-variable widening unless recovered via explicit `assume` or proven loop-bound ranges.)*
4. **Consume frontend proofs; never rediscover them.** When a frontend (like Blood) already proved `noalias`, `memory(...)`, `!range`, `!nonnull`, `willreturn`, or `cold`, capture those facts as first-class fields on `OzoIR` ops and functions.
5. **Library-first, re-entrant, zero global state.** Every compile takes an explicit `CompileCtx` + scratch arena and returns an in-memory `CodeBuffer` + relocation table. ELF/Mach-O emission is a thin sink wrapper; an in-process hot-patching JIT is another thin sink wrapper.

### Explicit Non-Goals (v0)
- **No C++ zero-cost DWARF exception handling (`invoke`/`landingpad`/`resume`).** Blood and modern systems languages use errors-as-values.
- **No arbitrary-bitwidth integers (`i13`, `i256`).** Only concrete machine widths (`i1`, `i8`, `i16`, `i32`, `i64`, `i128` via pairs, `f32`, `f64`, `v128`, `v256`). Non-standard LLVM widths are legalized in the adapter.
- **No dynamic mid-function `alloca` in the fast path.** Fixed stack slots live in the function's entry frame table (matching Blood's `entry_alloca:`). Dynamic stack growth is handled via a rare fallback intrinsic if ever needed.

---

## 2. Top-Level System Interface

```text
Input Module (.ll shard / BIR / API calls)
  │
  ▼  [Stage 0: Adapter Ingest]   (parallel per function)
OzoModule { funcs: [OzoFunc], globals: [OzoGlobal], sigs: [OzoSig] }
  │
  ▼  [Stage 1: Module Pass]      (optional for multi-fn shards: dead fn drop + selective inline)
  │
  ├──(func.cold || opt_level == O0)───────────────────────────┐
  │                                                           │
  ▼  [Stage 2: Fused Middle-End Super-Pass] (per-fn parallel) │
  │  (Click-Cooper worklist: SCCP + GVN + Simplify +          │
  │   Assume/Range + CFG + DCE + Entry-Alloca SROA)           │
  │                                                           │
  ▼  [Stage 3: Loop & Vector Pass]                            │
  │  (O(1)-gated loop LICM/unroll/vectorize if has_loop;      │
  │   separate lightweight straight-line SLP check)           │
  │                                                           ▼
  └──────────────────────────► [Stage 4: TPDE-Style Fused Backend]
                               (1 backward liveness/interval pass +
                                1 forward isel + regalloc + byte encode)
                                              │
                                              ▼
                               CompiledUnit {
                                 code:   CodeBuffer,       // raw machine bytes
                                 rodata: DataBuffer,       // const pools / jump tables
                                 relocs: [Reloc],          // symbolic Call/Data fixups
                                 syms:   [SymDef],         // function offsets & sizes
                               }
                                  │                 │
                         [Sink A: AOT .o/ELF/Mach-O] [Sink B: In-Process JIT (future)]
```

---

## 3. `OzoIR` Data Model

All IDs are dense 32-bit indices (`u32::MAX` = `INVALID`). A `Function` owns contiguous slices inside a per-thread bump arena that is reset immediately after Stage 4 emits bytes into `CodeBuffer`.

### 3.1 Concrete Types (`Ty : u8`)

| Enum | Width | Register Class | Notes |
|---|---:|---|---|
| `Void` | 0 | none | Terminators, stores, `trap_if`, `assume` |
| `Bool` | 1b (1B mem) | GPR / Flags | Normalized `0`/`1`; LLVM `i1` |
| `I8`, `I16`, `I32`, `I64` | 1, 2, 4, 8 B | GPR | Pointers are `Ptr` (distinct from `I64` for alias/SFI tracking, same GPR class) |
| `Ptr` | 8 B | GPR | Native 64-bit pointer; carries optional `RegionId` fact |
| `F32`, `F64` | 4, 8 B | FPR/SIMD | IEEE-754 scalar floats |
| `V128`, `V256` | 16, 32 B | SIMD | Typed lane interpretation encoded in opcode/aux (`v16i8`, `v4i32`, `v4f32`, `v2f64`, etc.) |

*Aggregates (`struct`/`enum`/`array`) do not exist as SSA values in `OzoIR`.* The adapter flattens small aggregates (≤ 2–4 registers, e.g. slices and Blood result enums) into multi-value SSA tuples/registers and lowers larger aggregates to entry-frame `SlotId`s with explicit loads/stores.

### 3.2 Memory Regions, Pairwise Alias Scopes & Effects (First-Class, Day-1)

Every memory operation carries a `RegionId` (`u16`) **plus** an optional compact `AliasScope` pair (`scope_mask: u32`, `noalias_mask: u32` in `aux_pool`), and every call/function carries an `EffectMask` (`u32`):

```text
RegionId (u16):        // Fast disjoint partition (O(1) single-integer check)
  0         = GLOBAL_UNKNOWN (may alias any escaping memory unless ruled out by AliasScope)
  1..N      = Disjoint local stack slots / proven mutually disjoint noalias params
  0xFFFF    = IMMUTABLE_RODATA (constant memory; loads are pure & hoistable)

AliasScope (optional): // Handles non-partitionable pairwise LLVM !alias.scope / !noalias
  scope_mask:   u32    // scopes this op belongs to
  noalias_mask: u32    // scopes this op is guaranteed NOT to alias
  // Two ops A, B do not alias if:
  //   (A.region != 0 && B.region != 0 && A.region != B.region)
  //   || (A.noalias_mask & B.scope_mask) != 0
  //   || (B.noalias_mask & A.scope_mask) != 0

EffectMask (u32):
  bit 0     = READS_MEM
  bit 1     = WRITES_MEM
  bit 2     = MAY_TRAP      (division by zero, explicit trap_if, OOB)
  bit 3     = MAY_DIVERGE   (not proved willreturn/mustprogress)
  bit 4     = HAS_IO_SYNC   (atomics, fences, volatile, external FFI / effects)
  bit 5     = ALLOCATES     (heap allocation)
  bits 8..31 = optional compact read/write region bloom filter (24-bit hash mask)
```

**Why both `RegionId` and `AliasScope`:**
- Disjoint stack slots and language-enforced unique borrows partition cleanly into single `RegionId`s (zero `aux_pool` overhead).
- LLVM's `!alias.scope` / `!noalias` metadata encodes **pairwise** non-aliasing facts (a store can be disjoint from scope A while aliasing scope B), which don't always collapse into one scalar `RegionId`. Storing compact 32-bit bitmasks handles pairwise LLVM scopes accurately in two bitwise ANDs.
- An instruction with `EffectMask == 0` is **pure** (freely CSE'd, hoisted, and dead-code eliminated).
- Blood's `memory(none)`, `memory(argmem: read)`, `noalias`, `willreturn`, `nofree`, `nosync` map directly into `EffectMask` + `RegionId`/`AliasScope` during ingest.

### 3.3 Core Function & Instruction Layout (SoA)

```text
struct OzoFunc {
    id:           FuncId,
    sig:          SigId,
    flags:        FuncFlags,         // COLD | MINSIZE | HAS_LOOPS | REDUCIBLE | FASTCC | EXPORTED
    effects:      EffectMask,        // proved/inferred summary
    // Entry-block fixed stack slots (hoisted allocas)
    slots:        [StackSlot],       // { size: u32, align: u16, region: RegionId, escaped: bool }
    // Control-flow graph (flat arrays)
    blocks:       [Block],           // { inst_start: u32, inst_len: u32, preds: Span<BlockId>,
                                     //   succs: [BlockId; 2] or SwitchSpan, loop_depth: u16,
                                     //   flags: BlockFlags (LOOP_HDR | COLD) }
    // Instructions (Structure-of-Arrays, indexed by InstId = u32)
    op:           [Op],              // 1 byte
    ty:           [Ty],              // 1 byte
    flags:        [InstFlags],       // 2 bytes (DEAD | PINNED | ATOMIC | VOLATILE | COMMUTATIVE ...)
    block:        [BlockId],         // 4 bytes (owning block)
    arg0:         [u32],             // 4 bytes (InstId / ConstIdx / SlotId / BlockId)
    arg1:         [u32],             // 4 bytes (InstId / imm / AuxIdx)
    aux:          [u32],             // 4 bytes (index into aux_pool for >=3 operands, calls, region, imm64)
    // Sparse def-use & value facts (side tables)
    use_head:     [u32],             // intrusive linked list or compact CSR of uses per InstId
    facts:        [ValueFact],       // optional range [min, max], known_bits (zeros, ones), nonnull
    aux_pool:     [u32],             // variable-length extra args (call args, phi pairs, switch cases)
    consts:       [u64],             // 64-bit / 128-bit constant pool
}
```

**Memory footprint check:** Each instruction's hot core is **16 bytes** (`op` 1 + `ty` 1 + `flags` 2 + `block` 4 + `arg0` 4 + `arg1` 4, with `aux` in a parallel array). A 1,000-instruction function occupies **~20 KB** total — fitting completely inside L1 data cache during the entire middle-end + backend!

### 3.4 Opcode Set (~65 Opcodes)

| Category | Opcodes | Semantics Notes |
|---|---|---|
| **Constants & Params** | `Const`, `FConst`, `VConst`, `Param`, `SlotAddr`, `GlobalAddr`, `TlsAddr`, `FrameAddr` | `SlotAddr(SlotId)` gets address of entry stack slot |
| **Int ALU (total)** | `Add`, `Sub`, `Mul`, `UDiv`, `SDiv`, `URem`, `SRem`, `And`, `Or`, `Xor`, `Shl`, `LShr`, `AShr`, `Neg`, `Not`, `Rotl`, `Rotr`, `Bswap`, `Clz`, `Ctz`, `Popcnt`, `MulHiU`, `MulHiS` | All wrapping by default (no `nsw`/`nuw` UB); division trapping is explicit via `MAY_TRAP` or guarded by `TrapIf` |
| **Overflow / Sat** | `UAddOvf`, `SAddOvf`, `USubOvf`, `SSubOvf`, `UMulOvf`, `SMulOvf`, `UAddSat`, `USubSat` | Multi-value `(result, overflow_bool)` — eliminates separate flag recomputation |
| **Comparisons** | `ICmp(pred)`, `FCmp(pred)` | Produces `Bool` |
| **Float ALU** | `FAdd`, `FSub`, `FMul`, `FDiv`, `FRem`, `FNeg`, `FAbs`, `FSqrt`, `FFma`, `FMin`, `FMax` | Exact IEEE-754 |
| **Casts** | `Trunc`, `ZExt`, `SExt`, `FPTrunc`, `FPExt`, `FPToSI`, `FPToUI`, `SIToFP`, `UIToFP`, `Bitcast`, `PtrToInt`, `IntToPtr` | Explicit; zero implicit conversions |
| **Memory** | `Load`, `Store`, `PtrAdd`, `MemCopy`, `MemSet`, `AtomicLoad`, `AtomicStore`, `AtomicRmw`, `CmpXchg`, `Fence` | `PtrAdd(base, byte_offset)` keeps base separate from offset (aids alias checks + future SFI!) |
| **SIMD** | `VLoad`, `VStore`, `VSplat`, `VExtract`, `VInsert`, `VShuffle`, `VArith(subop)`, `VReduceAdd`, `VReduceOr`, `VBitmask`, `ArchIntrinsic(id)` | `ArchIntrinsic` cleanly encapsulates Blood's `crc32`, `pclmulqdq`, `bmi`, `neon.sdot`, `neon.tbl1` |
| **SSA, Facts & Control** | `Phi`, `Select`, `Assume`, `Trap`, `TrapIf`, `Call`, `TailCall`, `IndirectCall`, `Br`, `CondBr`, `Switch`, `Ret`, `Unreachable` | `Call(FuncId)` stays symbolic until final emission; `Ret` supports multi-value returns (2–4 regs) |

---

## 4. Adapter #1: Blood LLVM-IR Subset → `OzoIR`

Based on our direct audit of `anomalyco/blood/compiler/llvm/`:

| Blood LLVM IR Construct | `OzoIR` Lowering | Notes |
|---|---|---|
| `define hidden fastcc ...` | `OzoFunc` with `FASTCC` | Internal multi-reg register-rich calling convention; C ABI only on non-`fastcc` calls |
| `cold` / `cold noinline` / `cold minsize` | `FuncFlags::COLD` | Routes function straight to Stage 4 baseline path (skips `-O3` middle-end!) |
| `align 64` / `!llvm.loop` | `FuncFlags::HAS_LOOPS` + `BlockFlags::LOOP_HDR` | Enables Stage 3 gated loop/vector pass |
| `entry_alloca:` allocas | `OzoFunc.slots` (each gets unique `RegionId`) | Non-escaping scalar slots promoted immediately to SSA via Braun et al. (2013) |
| `declare ... memory(...) noalias nocapture willreturn` | `OzoSig.effects` + parameter `RegionId`s | Zero interprocedural rediscovery needed |
| `!alias.scope` / `!noalias` | `AliasScope` (`scope_mask` / `noalias_mask`) on `Load`/`Store` | Preserves pairwise Blood borrow/buffer proofs accurately |
| `!range`, `!nonnull`, `!align`, `!dereferenceable` | `ValueFact` entries + `Assume` ops | Feeds range folding and bounds-check elimination |
| `add nsw` / `nuw` / `getelementptr inbounds` | Wrapping `Add` + optional `Assume(no_overflow)` (or drop `nsw` for total semantics) | Never introduces `poison`; `GEP` lowers to `PtrAdd(base, const_or_scaled_off)` |
| `extractvalue` / `insertvalue` | Flattened scalar SSA values (≤ 4 words) or entry `StackSlot` | Eliminates aggregate SSA before middle-end |
| `sret` / `byval` | Explicit hidden pointer param / stack copy in C ABI boundary | Handled cleanly in ABI descriptor (`CallAbi`) |
| `freeze` | No-op (identity) | Because `OzoIR` has no `undef`/`poison`! |
| `@llvm.uadd.with.overflow.*` | `UAddOvf` multi-value op | Directly maps to hardware carry flag |
| `@llvm.memcpy` / `memset` / `trap` / `ctlz` / `cttz` / `ctpop` / `bswap` / `fshl` / `fshr` / `fma` | First-class `OzoIR` opcodes | 1:1 mapping |
| `@llvm.lifetime.start` / `end` | Optional slot liveness hint (safe to ignore in v0) | Can share stack slot space later |
| `!DI*` / `@llvm.dbg.*` | Ignored in v0 (side-table line map in v1) | Zero impact on optimizer |

---

## 5. The 5-Stage Macro-Pipeline

### Stage 0: Parallel Ingest & On-the-Fly SSA (Per-Function)
- Lex/parse `.ll` function shards in parallel (zero global mutexes; per-thread bump arena).
- Flatten small aggregates, hoist/index entry `alloca`s, run single-pass **Braun et al. (CC 2013)** SSA promotion for non-address-taken scalar slots (no dominator tree required!).
- Compute `HAS_LOOPS` and `REDUCIBLE` flags during initial RPO numbering.

### Stage 1: Lightweight Module Pass (Multi-Function Shards Only)
- Drop unreachable `internal` / `hidden` functions.
- **Selective bottom-up inlining** using a tiny O(1) cost heuristic (always inline `@alwaysinline` / tiny single-block accessors; never inline `cold`/`noinline`).
- Deduplicate identical functions by structural hash (high payoff for generic glue / Blood `IrGlueDef` thunks).

### Stage 2: Fused Middle-End Super-Pass (Click & Cooper Worklist)
*Skipped entirely for `cold` functions and `-O0`!*

Instead of running 25–60 separate passes (`simplify` → `dce` → `gvn` → `sccp` → `cfg` → repeat), run **one sparse monotonic worklist fixpoint** over the L1-resident `OzoFunc` arrays:
1. **SCCP (Sparse Conditional Constant Propagation):** Track CFG edge reachability + lattice values (`Top → Const(c) → Range[lo, hi] / KnownBits → Bottom`).
2. **GVN / CSE (Scoped Hash Table in RPO):** Deduplicate pure expressions and redundant loads sharing the same `(base, offset, region_version)` (MemorySSA-lite: track a simple `region_epoch` per `RegionId`!).
3. **Algebraic Peephole Simplification:** Canonicalize commutative ops, strength-reduce power-of-2 mul/div/rem, fold `Select`/`Phi` of identical values, eliminate redundant `TrapIf` proved false by `ValueFact`/`Assume`.
4. **Incremental DCE & CFG Cleanup:** Maintain `use_count` on every `InstId`; when `use_count` hits 0 on a pure op, mark `DEAD` immediately and decrement its operands' use counts. Collapse constant `CondBr`s and empty trampoline blocks.

### Stage 3: Loop & Vector Pass
*Loop transforms skipped in O(1) if `!func.flags.HAS_LOOPS` (skips ~80–90% of functions!); SLP runs as a lightweight straight-line check gated on adjacent isomorphic loads/stores.*

1. **Loop Discovery & Region Summary (if `HAS_LOOPS`):** For each natural loop, compute the union of written `RegionId`s / `AliasScope`s across loop instructions in one linear scan.
2. **LICM:** Hoist any pure op or load proven disjoint from the loop's write summary to the loop preheader.
3. **Counted-Loop Unrolling & Jam:** Unroll tiny constant-trip or inner hot loops (with strict instruction-count cap to prevent code bloat).
4. **Loop Vectorization & Straight-Line SLP:** Vectorize simple inner loops (using `RegionId`/`AliasScope` disjointness instead of expensive runtime pointer-overlap guards), and pack adjacent isomorphic straight-line loads/ops/stores into `V128`/`V256` ops (SLP) even in loop-free hot functions.
5. **Targeted Incremental Cleanup:** Re-push *only* modified instructions into the Stage 2 worklist (not a full re-scan).

### Stage 4: TPDE-Style Fused Backend (1 Backward + 1 Forward Pass)
*Runs for BOTH `-O0`/`cold` functions and `-O3` functions — zero separate MachineIR!*

1. **Pass 4a — Fast Backward Liveness & Register Hint Scan (1 reverse-RPO linear sweep):**
   - Compute last-use `InstId` for every SSA value (live intervals + loop-carried live-through sets).
   - Compute per-value register hints (tied 2-address operands on x86-64, call-argument / return register preferences, callee-saved preference for values live across calls).
2. **Pass 4b — Single Forward Fused Isel + Regalloc + Machine Encoding (1 RPO sweep):**
   - Walk blocks in RPO, maintaining an active physical-register map + free-list + spill-slot allocator.
   - At each `OzoIR` instruction:
     - **Fuse addressing modes / compare+branch / load-op** via a tiny lookahead on single-use operands (`use_count == 1`).
     - Allocate output register (evicting furthest-next-use value if full; honoring call clobbers).
     - Emit raw **AArch64** or **x86-64** machine bytes directly into `CodeBuffer` via hand-written inline encoders (no TableGen, no external assembler!).
     - Record branch fixups (patched locally at end of function) and external `Call(FuncId)` / `GlobalAddr` entries in `relocs`.
3. **Immediate Arena Reset:** Free the function's `OzoIR` arena before moving to the next function.

---

## 6. Day-1 Hooks Preserved for Future Directions (#2 & #3)

These cost ~0% in AOT `-O3` mode and prevent a rewrite later:

| Hook | AOT `-O3` Behavior (North Star #1) | Future Use (#2 Blood `BIR` / #3 Batch JIT) |
|---|---|---|
| `RegionId` + `EffectMask` | Populated from LLVM `noalias`/`memory(...)` | Populated directly from `BIR` ownership/effects |
| Total semantics (no `poison`/`undef`) | Simplifies SMT translation validation | Native zero-UB contract semantics |
| `Call(FuncId)` symbolic relocs | Patched to direct `bl` / `call rel32` | Optional indirect `call [r_dispatch + id*8]` hot-patch mode |
| `PtrAdd(base, off)` | Fused into `[base + off]` addressing mode | Optional `--sfi` base+mask bounds guard for in-process sandbox |
| Explicit `LOOP_HDR` back-edges | Guides LICM & code alignment | Optional `--fuel` back-edge counter (`sub r_fuel, 1; cbz trap`) |
| `CompileCtx` → `CodeBuffer` | Wrapped by ELF/Mach-O `.o` writer | Wrapped by `mmap(RX)` in-process batch evaluator |

---

## 7. Verification & Benchmarking Strategy

Never trust a fast optimizing compiler by inspection alone:

1. **IR Verifier (always-on in debug/test):** Validates SSA dominance, types, CFG symmetry, `use_count` exactness, and `RegionId` invariants after every macro-stage.
2. **Differential Execution Fuzzing (Rung 0+):** Compile random & real programs (C inputs generated with `clang -emit-llvm -O0 -Xclang -disable-O0-optnone`, plus Blood `.ll` shards) through both `opt -O3 | llc -O3` and `oxozone`, comparing exact return values + memory hashes.
3. **SMT Translation Validation (Rung 1+):** Because `OzoIR` has total semantics and ~65 opcodes, encode Stage 2 & Stage 3 function transforms into Z3 (Alive2-style) to prove `Before(inputs) == After(inputs)` on small/medium functions automatically in CI.
4. **Hard Performance Targets:**
   - **Compile time:** ≥ 20× faster than `opt -O3 | llc -O3` (and competitive with `tpde` / `FTLC`) on identical `.ll` inputs, measured single-core and multi-core.
   - **Runtime speed:** Within 5–8% geomean of `opt -O3 | llc -O3` on compute/systems benchmarks (CoreMark, zlib/deflate, JSON parser, Blood compiler benchmarks).

---

## 8. Concrete Implementation Milestones

- **Rung 0 (Weeks 1–2): Skeleton + Baseline End-to-End**
  - `OzoIR` SoA data structures + text printer/verifier.
  - Minimal `.ll` parser for scalar int/float, `br`/`condbr`/`switch`/`phi`, `alloca`/`load`/`store`/`gep`, `call`/`ret`.
  - Stage 4 baseline emitter (first target ISA) → Mach-O / ELF `.o` writer.
  - Differential test runner executing compiled `.o` functions vs. `opt -O0 | llc -O0` and `opt -O3 | llc -O3`.
- **Rung 1 (Weeks 3–4): Fused Middle-End Super-Pass + Z3 Validator**
  - Braun SSA promotion for entry `alloca`s + aggregate flattening.
  - Click-Cooper worklist (SCCP + GVN + simplify + `assume`/range + DCE + CFG).
  - Z3 translation validator checking Stage 2 rewrites.
- **Rung 2 (Weeks 5–6): Gated Loops, SLP/SIMD & Benchmarks**
  - Stage 3 LICM + unroll + basic `V128` loop/SLP vectorization + `cold` tier bypass.
  - Benchmark compile time & runtime vs. `opt -O3 | llc -O3` and `tpde`.
- **Rung 3 (Weeks 7–8): Blood `.ll` Drop-In**
  - Add Blood's remaining intrinsics (`uadd.with.overflow`, bitops, `memcpy`/`memset`, atomics, TLS, `sret`/`byval`, `fastcc`).
  - Plug Oxozone into `blood build` as a drop-in replacement for Blood's LLVM invocation and measure full-project build + runtime benchmarks.

---

## 9. Day-1 Decisions

1. **First target ISA (Decided):** **AArch64 (macOS Apple Silicon)** first for Rung 0–1 velocity (native execution, cycle-accurate benchmarking on host hardware, clean fixed-width 32-bit instruction encoding). Add **x86-64 (Linux ELF)** in Rung 2.
2. **Implementation language (Open — Blood vs. Rust):**
   - **Blood** (Tier-1 `macos-arm64` support, built-in `blood build --emit ir`, sub-second incremental `blood check`/`blood test`): Enables **self-hosting** (`oxozone` compiling its own Blood-emitted `.ll`), gives immediate real-world Blood IR stress tests, and allows eventual in-process integration directly into Blood's compiler (`BIR`) with zero FFI. Trade-offs: pre-alpha host compiler risk (mitigated by version pinning), writing a small Mach-O `.o` emitter (~300 LOC) instead of using Rust's `object` crate, and loading Blood's agent skill to offset OOD syntax.
   - **Rust** (`rustc 1.90` installed locally): Rock-solid host compiler, flat `Vec<T>` arenas, instant access to `object` / `z3` crates, and deep LLM pretraining familiarity — at the cost of no native self-hosting or direct in-process integration into Blood's compiler.
