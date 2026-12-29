# Oxozone

An ultra-fast `-O3`-class AArch64 optimizing compiler backend written in [**Blood (`0.0.26`)**](https://github.com/anomalyco/blood), with **zero-bitcode ThinLTO**, **contract-first closed-world calling conventions**, **consumer-driven aggregate specialization**, a **deterministic Blood-embedded Q10 neural branch-hotness policy**, a **zero-`ld` direct ARM64 Mach-O executable linker**, and **3-stage bit-for-bit signed self-hosting** on Apple Silicon (`arm64-apple-darwin`).

## Motivation

Oxozone sets out to answer a simple question:

> **How fast can we compile an optimized program that matches or beats LLVM `-O3` if we drop most of the abstractions, rethink the compilation model, and only focus on targeting 1–2 machine architectures?**

Traditional optimizing toolchains like LLVM pay an enormous wall-clock tax for generality and human modularity: multiple stacked IRs (`LLVM IR → SelectionDAG / GlobalISel → MachineIR → MCInst`), 80–120 sequential passes over pointer-heavy object graphs, bitcode serialization for LTO, fixed C-ABI walls across separate `.o` files, and an external system linker (`ld`) + code signer (`codesign`). As LLM inference gets faster and software development shifts toward tight edit-compile-verify loops, compilation latency increasingly becomes the bottleneck.

At the same time, compiler theory draws a sharp boundary between **abstractions you can collapse** and **information-flow constraints you cannot**:
- Global optimizations (LICM, liveness and register allocation, dead-store elimination, loop fixpoints) depend on future tokens, backward dataflow, or cyclic equations — so pure zero-IR streaming cannot reach `-O3`, and strict single-pass compilation cannot merge opposing forward/backward phases.
- **Oxozone's bet** is to collapse everything *except* those hard dependencies — and exploit vertical integration from parse to signed executable: **one flat Structure-of-Arrays SSA IR (`OzoIR`)**, **zero MachineIR**, **~5 fused macro-stages**, **in-memory zero-bitcode ThinLTO**, **whole-program calling-convention & aggregate-representation synthesis**, and an **in-process closed-world executable linker** that emits signed ARM64 binaries straight from compiled atoms.

Its first north star is acting as a drop-in LLVM replacement for [Blood's](https://github.com/anomalyco/blood) emitted LLVM IR subset (clean, EH-free, ~51 opcodes, hoisted `entry_alloca`, pre-proved `memory(...)`/`noalias`/`!range`/`cold` attributes) while keeping a frozen 5-interface pre-`BIR` seam (`OzoModule → ResolvedProgram → OptimizationPlan → CompiledUnit → LinkPlan`) for direct non-LLVM frontends.

---

## Headline Results (Apple Silicon `arm64-apple-darwin`)

### 1. Real-World Large Blood Applications (6 Apps, 785 Shards — [`bench/macro_bench.py`](bench/macro_bench.py))

#### 1A. Compiled-Program Runtime Quality (median of 5 runs after 1 warmup; `1.00×` = tie, lower is better)

| App (Shards) | `clang -O3` | `clang -flto=thin` | `oxozone --lto off` (vs O3) | `oxozone --lto thin` (vs O3 / vs thin) | Parity |
|---|---:|---:|---:|---:|:---:|
| `bgrep` (160) — literal + regex search | `23.7 ms` | `23.1 ms` | `25.1 ms` (`1.06×`) | **`25.3 ms`** (**`1.07×`** / `1.10×`; `regex 1.06×`) | EXACT |
| `bjq` (150) — JSON / NDJSON processor | `35.9 ms` | `35.2 ms` | `40.3 ms` (`1.12×`) | **`41.0 ms`** (**`1.14×`** / `1.16×`; `array 1.12×`) | EXACT |
| `bawk2` (118) — TSV + CSV processor | `33.9 ms` | `32.6 ms` | `42.8 ms` (`1.27×`) | **`42.6 ms`** (**`1.27×`** / `1.30×`; `csv 1.25×`) | EXACT |
| `oxozone` (101) — compiler self-compile | `111.0 ms` | `108.5 ms` | `151.1 ms` (`1.36×`) | **`145.0 ms`** (**`1.31×`** / `1.34×`) | EXACT |
| `compress` (46) — zstd, gzip, brotli codecs | `21.3 ms` | `21.7 ms` | `28.1 ms` (`1.32×`) | **`28.6 ms`** (`1.34×` / **`1.32×`**; `zstd.dec 1.10×`) | EXACT |
| `bsqlite` (210) — SQLite-class SQL engine | `41.5 ms` | `39.0 ms` | `59.5 ms` (`1.43×`) | **`58.1 ms`** (**`1.40×`** / `1.49×`; `win_count 1.38×`) | EXACT |
| **6-App Geomean** | **`1.00×`** | **`0.98×`** | **`1.25×`** | **`1.25×` vs O3** / **`1.28×` vs thin** | **6/6** |

_Down from `2.62×` vs `clang -O3` (`2.67×` vs `clang -flto=thin`) at the Rung 5 clean baseline, and down from `1.37×` vs `clang -flto=thin` at the end of Rung 5 (`bsqlite` `62.5 → 58.1 ms`, `oxozone` `164.4 → 145.0 ms`, `bgrep` `28.1 → 25.3 ms`, `compress` `30.0 → 28.6 ms`). See [notes/rung5-report.md](notes/rung5-report.md) and [notes/rung6-report.md](notes/rung6-report.md)._

#### 1B. Compile + Link Wall Time (8 workers, `--batch --direct-exe`, zero `ld`; higher speedup is better)

| App (Shards) | `clang -O3` + `ld` | `clang -flto=thin` + `ld` | `oxozone --lto off` | `oxozone --lto thin` | Speedup (vs O3 / vs thin) |
|---|---:|---:|---:|---:|---:|
| `bsqlite` (210) | `10,101.7 ms` | `13,548.6 ms` | `1,058.9 ms` (`9.54×`) | `1,208.9 ms` | **`8.36×`** / **`11.21×`** |
| `bgrep` (160) | `7,531.8 ms` | `10,263.4 ms` | `640.5 ms` (`11.76×`) | `776.5 ms` | **`9.70×`** / **`13.22×`** |
| `bjq` (150) | `6,089.1 ms` | `8,519.7 ms` | `592.1 ms` (`10.28×`) | `657.7 ms` | **`9.26×`** / **`12.95×`** |
| `bawk2` (118) | `4,704.0 ms` | `5,538.6 ms` | `463.6 ms` (`10.15×`) | `507.4 ms` | **`9.27×`** / **`10.92×`** |
| `oxozone` (101) | `4,060.8 ms` | `4,995.7 ms` | `451.7 ms` (`8.99×`) | `546.0 ms` | **`7.44×`** / **`9.15×`** |
| `compress` (46) | `1,859.1 ms` | `2,153.4 ms` | `169.7 ms` (`10.96×`) | `206.1 ms` | **`9.02×`** / **`10.45×`** |
| **Total / 6-App Geomean (785 shards)** | **`34.35 s`** | **`45.02 s`** | **`3.38 s` (`10.24×` gm)** | **`3.90 s`** | **`8.81×` vs O3** / **`11.23×` vs thin** |

---

### 2. Canonical Compute & Self-Host Suite ([`bench/bench.py`](bench/bench.py))

#### 2A. Compiled-Program Runtime Quality (median of 5 runs on identical `.ll` inputs; `1.00×` = tie, lower is better)

| Benchmark | `clang -O3` Runtime | `oxozone -O3` Runtime | Runtime Ratio (`ozo/clang`) | Check |
|---|---:|---:|---:|:---:|
| `nbody` (`f64` physics) | `81.0 ms` | `63.5 ms` | **`0.78×`** *(faster)* | PASS |
| `matmul` (`256×256 f64`, NEON `FMLA.2D`) | `51.7 ms` | `50.9 ms` | **`0.99×`** *(faster)* | PASS |
| `crc32` (16 MB byte table) | `150.7 ms` | `149.8 ms` | **`0.99×`** *(faster)* | PASS |
| `qsort` (200k `i64` quicksort) | `41.0 ms` | `43.7 ms` | **`1.07×`** | PASS |
| `blood_bench` (**33 real Blood shards**) | `97.5 ms` | `108.6 ms` | **`1.11×`** | PASS |
| `sha256` (8 MB software SHA-256) | `43.6 ms` | `49.4 ms` | **`1.13×`** | PASS |
| `sieve` (2M prime sieve, `_memset` + branchless) | `39.9 ms` | `47.3 ms` | **`1.18×`** | PASS |
| `json_scan` (8 MB JSON state machine) | `31.9 ms` | `38.3 ms` | **`1.20×`** | PASS |
| **Compute Geomean (8 benchmarks)** | — | — | **`1.050×`** *(within 5.0% of `-O3`)* | **8/8** |
| `selfhost` *(Oxozone itself compiled by `ozo` vs `clang`)* | `55.2 ms` | `68.8 ms` | **`1.25×`** | PASS |
| **All-9 Geomean (8 compute + `selfhost`)** | — | — | **`1.070×`** *(within 7.0% of `-O3`)* | **9/9** |

#### 2B. Per-Shard & Batch Self-Host Compile Speed (higher is better)

| Workload & Mode | `clang` | `oxozone` | Speedup (`clang/ozo`) | Verification |
|---|---:|---:|---:|:---:|
| `blood_bench` (33 shards, per-shard `-c`) | `2,570 ms` CPU / `436 ms` wall | `205 ms` CPU / `205 ms` wall | **`12.5×` CPU** / `2.1×` wall | Exact checksum |
| `blood_bench` (33 shards, `--batch --lto thin --direct-exe`) | `612.3 ms` wall (`-flto=thin`) | **`36.4 ms` wall** (`1.6 ms` link) | **`16.8×` wall** | `codesign --verify`, exact checksum |
| Oxozone self-host (70 shards, per-shard `-c`) | `13.29 s` CPU / `1.67 s` wall | `1.66 s` CPU / `0.48 s` wall | **`8.0×` CPU** / `3.5×` wall | Bit-exact `.o` |
| Oxozone self-host (**140 shards**, `--batch --lto thin --direct-exe`) | — | **`722 ms`** Stage 1 / **`926 ms`** Stage 3 (`12.9–17.2 ms` link, 0 `ld`) | **`1.28×` self-host wall** | **Stage 1 == 2 == 3** (`dab7cddb...`, `codesign --verify`) |

---

## Ideas Implemented & Architecture

Oxozone is structured around **one flat SoA SSA IR (`OzoIR`)**, a frozen 5-stage pipeline, and **zero intermediate object files**:

1. **Flat Structure-of-Arrays SSA IR & Zero-Alloc Parser (`ir.blood`, `llvm_parse.blood`)**
   - Every instruction, type, operand, and block lives in dense parallel arrays indexed by `u32` (cache-friendly, zero per-node heap allocations).
   - **Total, zero-UB semantics:** No `poison` or `undef` values; preconditions are explicit `Assume` / trap instructions, dramatically simplifying both optimization soundness and SMT validation.
   - **Early parse-time legalization:** `i128` is legalized into `(lo, hi)` SSA tuples + `Op.UMulHi`/`SMulHi` (`UMULH`/`SMULH`); wide SIMD (`V256`/`V512`) is legalized into native AArch64 `N × V128` tuples with canonical full-lane `<N x i1>` masks so NEON pipelines stay in `Q` registers.
   - **Hot/cold tier routing:** Cold functions skip the `-O3` pipeline and drop straight to baseline codegen.

2. **Fused Middle-End Super-Pass & Gated Loop Pass (`opt_mid.blood`)**
   - **Blood-aware SROA, Call-Slot Forwarding & `mem2reg`:** Pre-SROA `sret %tmp → memcpy` call-slot forwarding (`951` elided across 6 apps), little-endian Blood enum tag normalization, alignment-aware `128B` copy expansion + safe dead copy-load DCE, RPO non-escaping struct-copy forwarding, and vector-aware Cooper-Harvey-Kennedy SSA promotion.
   - **Click-Cooper-style fused super-pass:** SCCP + terminal constant cleanup, fail-closed non-migrating `Op.TlsAddr` CSE (`-17%..-29%` TLS calls), dominator-scoped GVN + same-base constant-offset alias analysis + `desc_ro_nocap` slice-descriptor forwarding across calls, `KnownBits` + **bounded unsigned relational difference-constraint BCE in $\mathbb{Z}$** (`zstd` traps `41 → 13`, `0` in hot loop), range-check folding, boolean/select-diamond jump threading, multi-Phi branchless `if_convert`, and post-fact `Assume` DCE.
   - **O(1)-gated loop pass:** Skipped completely on loop-free functions; runs `memset` idiom recognition, guarded loop rotation, field LICM / loop-carried store-to-load forwarding, runtime-guarded `2×f64` NEON `FMLA.2D` vectorization, and 4× counted-loop unrolling.

3. **Zero-Bitcode ThinLTO, Whole-Program ABI/Aggregate Synthesis, & Direct Mach-O Linker (`lto_thin.blood`, `compiled_unit.blood`, `macho_exe.blood`, `batch.blood`)**
   - **Binding Zero-Bitcode ThinLTO:** Parallel `fork` workers parse shards into in-memory `OzoIR`, extract live-`alloca_bytes` machine-cost summaries, plan binding `(caller, callee)` edges (`CloneInline`, `MoveInline`, bounded tiny-wrapper `Specialization`), and validate plans with a fail-closed Pre-Phase-2 Plan Gate.
   - **Consumer-Driven Aggregate Specialization:** Propagates per-parameter byte-demand summaries backward across shards and synthesizes private register-returning producer/consumer clones without inlining (e.g., `bsqlite::win_row_view` `208B → 16B` zero-frame `(X0, X1)`).
   - **Contract-First Closed-World Calling Conventions:** Assigns pre-codegen `CC_LEAF_NARROW` and `CC_PRESERVE_MOST` contracts preserving `X9..X15` + full 128-bit `Q16..Q27` across **6,407 functions** while keeping all 785 shards 100% parallel and deterministic.
   - **Zero-`ld` Direct `MH_EXECUTE` Linker:** Post-codegen Atom GC, parallel reloc patching, macOS TLV synthesis, `LC_DYLD_CHAINED_FIXUPS`, `__init_offsets`, and ARMv8 hardware-SHA256 ad-hoc `LC_CODE_SIGNATURE` (`~1.6–17 ms` link, zero `.o`, zero `ld`, zero `codesign`).

4. **TPDE-Style 2-Sweep AArch64 Backend & Deterministic Q10 Neural Policy (`codegen_a64.blood`, `aarch64_enc.blood`, `ml_policy.blood`)**
   - **Zero MachineIR:** Directly lowers `OzoIR` to AArch64 machine code in 2 sweeps.
   - **Wimmer-Mössenböck lifetime-hole linear scan + loop-boundary region splitting:** Exact non-trap `crosses_call`, contract-aware Wave E cold-call splitting (`STP`/`LDP` & `Q`-regs), cost-aware `Const`/`GlobalAddr`/`SlotAddr`/`PtrAdd`/`VConst` remat, fail-closed `ScratchCache` reload reuse, and dominance-validated innermost-loop region splitting via sparse overrides + unified parallel-move `collect_edge_moves`.
   - **Deterministic Q10 Neural Branch-Hotness Policy (`ml_policy.blood`):** A `2.9 KB` pure-integer Q10 fixed-point `28 → 32 → 16 → 1` MLP trained offline on **1.27B real dynamic branch executions** across all 6 apps (beating Wu-Larus on **6/6 completely unseen apps** by +11.0pp accuracy / -20% Brier in 6-fold Leave-One-App-Out CV), guiding cold-block sinking, fallthrough layout, Wave E cold-call weighting, and ThinLTO callsite scoring with 100% bit-exact determinism.
   - **Target-specific AArch64 fusion:** Positive SP-relative spill slots, `UBFM` (`UBFX`), masked variable-shift fusion, `adds; b.hs` overflow-branch fusion, `CCMP`, `CINC`/`BIC`/`TST`/`EXTR`/`BSL`/`UXTL`/`XTN`/`MOVI`/`UZP`/`LDP Q`, dense O(1) jump tables, and multi-value sibling tail calls.

5. **Correctness & Verification Stack (`fuzz/`, `*_tests.blood`)**
   - **196 / 196 native unit, `FileCheck`-style codegen, and clang-differential tests.**
   - **Symbolic Allocator & Emitted-Machine-Code Contract Verifiers (`--verify-alloc`, `--stress-regs 4..26`):** Independent liveness, frame-area disjointness, edge-move simulation, and full AArch64 opcode-decoding clobber verification passing across **785/785 macro shards**.
   - **5-Mode Dual-Poisoned Differential Fuzzer ([`fuzz/diff_fuzz.py`](fuzz/diff_fuzz.py)):** **200 / 200 PASS** across `c99`, `ir`, `lto`, `vector`, and `memframe` with dual `0x55`/`0xAA` poisoning, `--verify-alloc`, `--stress-regs 6`, and **153 / 153 (100.0%)** 785-shard corpus coverage.
   - **Alive2-Style Z3 SMT Translation Validator ([`fuzz/z3_tv.py`](fuzz/z3_tv.py)):** **157 / 159 PROVED (`UNSAT`)**, 0 counterexamples, across scalar, observable-trap relational bounds (`8/8`), lane-aware `V128` vector, and bounded-unrolled loop (`K=5`) functions, with **19 / 19 (100.0%)** negative mutation self-tests caught.
   - **140-Shard 3-Stage Bit-Exact Signed Self-Hosting:** `Stage 1 == Stage 2 == Stage 3` identical ARM64 executable (`codesign --verify --strict` OK) with all waves including `ml_policy.blood` enabled.

---

## What's Distinctive Here

Beyond implementing classic compiler techniques with fewer abstractions, Oxozone explores four genuinely distinctive vertical-integration bets that separate-compilation toolchains like LLVM struggle to do cleanly:

- **Zero-Bitcode ThinLTO fused with a closed-world direct `MH_EXECUTE` linker:** Flat in-memory atoms from parse to signed executable — turning 33-shard ThinLTO builds from `612 ms` into **`36.4 ms` (`16.8×`)** and 785-shard macro builds from `45.0 s` into **`3.90 s` (`11.2×`)**.
- **Contract-first closed-world calling conventions ("ABI as a link-time output"):** Assigning `CC_LEAF_NARROW` and `CC_PRESERVE_MOST` register contracts (`X9..X15` + `Q16..Q27`) *before* parallel codegen across **6,407 functions** — avoiding bottom-up IPRA serialization — verified mechanically by decoding the emitted AArch64 instructions.
- **Consumer-driven whole-program aggregate specialization:** Propagating byte-demand summaries backward across shards to eliminate 208B `sret` structs into 2-register returns (`bsqlite::win_row_view → RowView.buf`) *without* inlining either function.
- **Deterministic pure-integer neural heuristics embedded directly in a self-hosting compiler:** Training a 2.9 KB Q10 fixed-point MLP on 1.27B real dynamic branch executions via Oxozone's own fast instrumentation builds, verified with 6-fold leave-one-app-out cross-validation (+11.0pp over Wu-Larus on unseen apps) while maintaining 100% 3-stage bit-exact self-hosting.

---

## Pivotal Papers & Prior Art

Oxozone stands directly on the shoulders of these papers and systems:

- **Pass Fusion & Combined Sparse Optimization**
  - Cliff Click & Keith D. Cooper, *"Combining Analyses, Combining Optimizations"*, ACM TOPLAS 1995 — [doi:10.1145/201059.201061](https://doi.org/10.1145/201059.201061) · [Rice PhD thesis](https://hdl.handle.net/1911/16879)
  - Sorin Lerner, David Grove, & Craig Chambers, *"Composing Dataflow Analyses and Transformations"*, POPL 2002 — [doi:10.1145/503272.503298](https://doi.org/10.1145/503272.503298)
- **Fast Dominance & SSA Construction**
  - Keith D. Cooper, Timothy J. Harvey, & Ken Kennedy, *"A Simple, Fast Dominance Algorithm"*, Rice TR-06-33870 — [hdl:1911/96345](https://hdl.handle.net/1911/96345)
  - Matthias Braun et al., *"Simple and Efficient Construction of Static Single Assignment Form"*, CC 2013 — [doi:10.1007/978-3-642-37051-9_6](https://doi.org/10.1007/978-3-642-37051-9_6)
- **Fast Linear-Scan Register Allocation & Interval Splitting**
  - Christian Wimmer & Hanspeter Mössenböck, *"Optimized Interval Splitting in a Linear Scan Register Allocator"*, VEE 2005 — [doi:10.1145/1064979.1064998](https://doi.org/10.1145/1064979.1064998)
  - Christian Wimmer & Michael Franz, *"Linear Scan Register Allocation on SSA Form"*, CGO 2010 — [doi:10.1145/1772954.1772979](https://doi.org/10.1145/1772954.1772979)
- **Fast Fused Backends & Code Generation**
  - Tobias Schwarz, Tobias Kamm, & Alexis Engelke, *"TPDE: A Fast Adaptable Compiler Back-End Framework"*, 2025 — [arXiv:2505.22610](https://arxiv.org/abs/2505.22610) · [github.com/tpde2/tpde](https://github.com/tpde2/tpde)
  - Haoran Xu & Fredrik Kjolstad, *"Copy-and-Patch Compilation: A Fast Compilation Algorithm for High-Level Languages and Bytecode"*, OOPSLA 2021 — [doi:10.1145/3485513](https://doi.org/10.1145/3485513)
- **Scalable Whole-Program LTO & ML-Guided Compilation**
  - Teresa Johnson, Mehdi Amini, & Xinliang David Li, *"ThinLTO: Scalable and Incremental LTO"*, CGO 2017 — [doi:10.1109/CGO.2017.7863733](https://doi.org/10.1109/CGO.2017.7863733)
  - Mircea Trofin et al., *"MLGO: a Machine Learning Guided Compiler Optimizations Framework"*, 2021 — [arXiv:2101.04808](https://arxiv.org/abs/2101.04808)
- **SMT Translation Validation**
  - Nuno P. Lopes, Juneyoung Lee, Chung-Kil Hur, Zhengyang Liu, & John Regehr, *"Alive2: Bounded Translation Validation for LLVM"*, PLDI 2021 — [doi:10.1145/3453483.3454030](https://doi.org/10.1145/3453483.3454030)
- **Ecosystem Context**
  - [Blood (`anomalyco/blood`)](https://github.com/anomalyco/blood) — North Star #1 frontend & implementation language
  - [FTLC (`rysana-os/ftlc`)](https://github.com/rysana-os/ftlc) — Whole-program fast C/C++ compiler that helped spark the initial exploration

---

## Quickstart

Requires [Blood `0.0.26`](https://github.com/anomalyco/blood) (`macos-arm64`) and Xcode Command Line Tools (`clang`/`ld`):

```sh
# Test & build release compiler
blood check && blood test --release --engine native
blood build --release -o ./oxozone

# Drop-in compile & directly link any Blood project's emitted IR shards (zero ld / zero codesign)
blood build --emit ir -o /tmp/my-blood-ir
./oxozone --batch --lto thin --direct-exe --manifest /tmp/my-blood-ir/MANIFEST.txt -o /tmp/my-app --time

# Run canonical compute/selfhost suite & 6-app real-world macro suite
python3 bench/bench.py --oxozone ./oxozone --include-selfhost --runs 5
python3 bench/macro_bench.py --oxozone ./oxozone --runs 5

# Run 5-mode differential fuzzer (w/ corpus coverage & --verify-alloc) & Z3 SMT translation validator
python3 fuzz/diff_fuzz.py --oxozone ./oxozone --modes all --seeds 40 --jobs 8 --check-corpus
python3 fuzz/z3_tv.py --oxozone ./oxozone --seeds 80 --vec-seeds 25 --self-test

# Re-train & evaluate the 6-fold LOAO-CV Q10 branch-hotness MLP
uv run --with numpy python3 ml/train_branch_mlp.py
```

## Docs & Records

- [Architecture & IR Specification](docs/spec.md) · [Linking, ThinLTO & Pre-BIR Spec](docs/linking-lto-spec.md)
- [Chronological Rung Record & Lessons](notes/README.md) · [Wave A–C Report](notes/rung3-report.md) · [Wave D Report](notes/rung4-report.md) · [Rung 5 Macro Report (Waves G0–G4)](notes/rung5-report.md) · [Rung 6 Report (Waves H1–H3 & I1–I3)](notes/rung6-report.md)
- [Neural Branch-Hotness LOAO-CV Report](ml/loao_cv_report.txt) · [Compute Ledger](runs/index.jsonl) · [Macro-App Ledger](runs/macro_index.jsonl)
