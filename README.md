# Oxozone

An ultra-fast `-O3`-class AArch64 optimizing compiler backend written in [**Blood (`0.0.26`)**](https://github.com/anomalyco/blood), with **zero-bitcode ThinLTO**, a **zero-`ld` direct ARM64 Mach-O executable linker**, and **3-stage bit-for-bit signed self-hosting** on Apple Silicon (`arm64-apple-darwin`).

## Motivation

Oxozone sets out to answer a simple question:

> **How fast can we compile an optimized program that matches or beats LLVM `-O3` if we drop most of the abstractions, rethink the compilation model, and only focus on targeting 1–2 machine architectures?**

Traditional optimizing toolchains like LLVM pay an enormous wall-clock tax for generality and human modularity: multiple stacked IRs (`LLVM IR → SelectionDAG / GlobalISel → MachineIR → MCInst`), 80–120 sequential passes over pointer-heavy object graphs, bitcode serialization for LTO, separate `.o` object files per translation unit, and an external system linker (`ld`) + code signer (`codesign`). As LLM inference gets faster and software development shifts toward tight edit-compile-verify loops, compilation latency increasingly becomes the bottleneck.

At the same time, compiler theory draws a sharp boundary between **abstractions you can collapse** and **information-flow constraints you cannot**:
- Global optimizations (LICM, liveness and register allocation, dead-store elimination, loop fixpoints) depend on future tokens, backward dataflow, or cyclic equations — so pure zero-IR streaming cannot reach `-O3`, and strict single-pass compilation cannot merge opposing forward/backward phases.
- **Oxozone's bet** is to collapse everything *except* those hard dependencies: **one flat Structure-of-Arrays SSA IR (`OzoIR`)**, **zero MachineIR**, **~5 fused macro-stages**, **in-memory zero-bitcode ThinLTO**, and an **in-process closed-world executable linker** that emits signed ARM64 binaries straight from compiled atoms.

Its first north star is acting as a drop-in LLVM replacement for [Blood's](https://github.com/anomalyco/blood) emitted LLVM IR subset (clean, EH-free, ~51 opcodes, hoisted `entry_alloca`, pre-proved `memory(...)`/`noalias`/`!range`/`cold` attributes) while keeping a frozen 5-interface pre-`BIR` seam (`OzoModule → ResolvedProgram → OptimizationPlan → CompiledUnit → LinkPlan`) for direct non-LLVM frontends.

---

## Headline Results (Apple Silicon `arm64-apple-darwin`)

### 1. Real-World Large Blood Applications (6 Apps, 785 Shards — [`bench/macro_bench.py`](bench/macro_bench.py))

#### 1A. Compiled-Program Runtime Quality (median of 5 runs after 1 warmup; `1.00×` = tie, lower is better)

| App (Shards) | `clang -O3` | `clang -flto=thin` | `oxozone --lto off` (vs O3) | `oxozone --lto thin` (vs O3 / vs thin) | Parity |
|---|---:|---:|---:|---:|:---:|
| `bjq` (150) — JSON / NDJSON processor | `48.0 ms` | `56.6 ms` | `45.2 ms` (`0.94×`) | **`42.8 ms`** (**`0.89×`** / **`0.76×`**) | EXACT |
| `bgrep` (160) — literal + regex search | `23.7 ms` | `23.3 ms` | `25.7 ms` (`1.07×`) | **`28.1 ms`** (`1.13×` / `1.14×`) | EXACT |
| `bawk2` (118) — TSV + CSV processor | `35.4 ms` | `33.5 ms` | `46.8 ms` (`1.32×`) | **`42.4 ms`** (`1.15×` / `1.21×`) | EXACT |
| `compress` (46) — zstd, gzip, brotli codecs | `22.0 ms` | `22.3 ms` | `29.4 ms` (`1.34×`) | **`30.0 ms`** (`1.36×` / `1.35×`) | EXACT |
| `oxozone` (101) — compiler self-compile | `114.9 ms` | `113.2 ms` | `164.3 ms` (`1.43×`) | **`164.4 ms`** (`1.43×` / `1.45×`) | EXACT |
| `bsqlite` (210) — SQLite-class SQL engine | `41.0 ms` | `38.8 ms` | `62.8 ms` (`1.53×`) | **`62.5 ms`** (`1.52×` / `1.61×`) | EXACT |
| **6-App Geomean** | **`1.00×`** | **`1.01×`** | **`1.25×`** | **`1.23×` vs O3** / **`1.22×` vs thin** | **6/6** |

_Repeatability band across back-to-back 5-run sweeps on `fe8b62e`: **`1.23×–1.30×` vs `clang 21.1.3 -O3`** (down from `2.62×` at the Rung 5 clean baseline). See [notes/rung5-report.md](notes/rung5-report.md)._

#### 1B. Compile + Link Wall Time (8 workers, `--batch --direct-exe`, zero `ld`; higher speedup is better)

| App (Shards) | `clang -O3` + `ld` | `clang -flto=thin` + `ld` | `oxozone --lto off` | `oxozone --lto thin` | Speedup (vs O3 / vs thin) |
|---|---:|---:|---:|---:|---:|
| `bsqlite` (210) | `10,101.7 ms` | `13,548.6 ms` | `978.3 ms` (`10.33×`) | `1,010.3 ms` | **`10.00×`** / **`13.41×`** |
| `bgrep` (160) | `7,531.8 ms` | `10,263.4 ms` | `592.3 ms` (`12.72×`) | `606.2 ms` | **`12.42×`** / **`16.93×`** |
| `bjq` (150) | `6,089.1 ms` | `8,519.7 ms` | `595.0 ms` (`10.23×`) | `595.4 ms` | **`10.23×`** / **`14.31×`** |
| `bawk2` (118) | `4,704.0 ms` | `5,538.6 ms` | `502.8 ms` (`9.36×`) | `457.2 ms` | **`10.29×`** / **`12.11×`** |
| `oxozone` (101) | `4,060.8 ms` | `4,995.7 ms` | `413.2 ms` (`9.83×`) | `508.0 ms` | **`7.99×`** / **`9.83×`** |
| `compress` (46) | `1,859.1 ms` | `2,153.4 ms` | `172.7 ms` (`10.77×`) | `226.0 ms` | **`8.23×`** / **`9.53×`** |
| **Total / 6-App Geomean (785 shards)** | **`34.35 s`** | **`45.02 s`** | **`3.25 s` (`10.49×` gm)** | **`3.40 s`** | **`9.75×` vs O3** / **`12.43×` vs thin** |

---

### 2. Canonical Compute & Self-Host Suite ([`bench/bench.py`](bench/bench.py))

#### 2A. Compiled-Program Runtime Quality (median of 5 runs on identical `.ll` inputs; `1.00×` = tie, lower is better)

| Benchmark | `clang -O3` Runtime | `oxozone -O3` Runtime | Runtime Ratio (`ozo/clang`) | Check |
|---|---:|---:|---:|:---:|
| `nbody` (`f64` physics) | `83.0 ms` | `63.5 ms` | **`0.77×`** *(faster)* | PASS |
| `matmul` (`256×256 f64`, NEON `FMLA.2D`) | `51.8 ms` | `51.1 ms` | **`0.99×`** *(faster)* | PASS |
| `crc32` (16 MB byte table) | `152.4 ms` | `151.0 ms` | **`0.99×`** *(faster)* | PASS |
| `qsort` (200k `i64` quicksort) | `41.4 ms` | `43.4 ms` | **`1.05×`** | PASS |
| `sieve` (2M prime sieve, `_memset` + branchless) | `44.9 ms` | `48.0 ms` | **`1.07×`** | PASS |
| `blood_bench` (**33 real Blood shards**) | `100.1 ms` | `110.1 ms` | **`1.10×`** | PASS |
| `sha256` (8 MB software SHA-256) | `45.4 ms` | `51.5 ms` | **`1.13×`** | PASS |
| `json_scan` (8 MB JSON state machine) | `32.2 ms` | `38.4 ms` | **`1.19×`** | PASS |
| **Compute Geomean (8 benchmarks)** | — | — | **`1.028×`** *(within 2.8% of `-O3`)* | **8/8** |
| `selfhost` *(Oxozone itself compiled by `ozo` vs `clang`)* | `54.4 ms` | `70.9 ms` | **`1.30×`** | PASS |
| **All-9 Geomean (8 compute + `selfhost`)** | — | — | **`1.056×`** *(within 5.6% of `-O3`)* | **9/9** |

#### 2B. Per-Shard & Batch Self-Host Compile Speed (higher is better)

| Workload & Mode | `clang` | `oxozone` | Speedup (`clang/ozo`) | Verification |
|---|---:|---:|---:|:---:|
| `blood_bench` (33 shards, per-shard `-c`) | `2,562 ms` CPU / `433 ms` wall | `197 ms` CPU / `200 ms` wall | **`13.0×` CPU** / `2.2×` wall | Exact checksum |
| `blood_bench` (33 shards, `--batch --lto thin --direct-exe`) | `612.3 ms` wall (`-flto=thin`) | **`36.4 ms` wall** (`1.6 ms` link) | **`16.8×` wall** | `codesign --verify`, exact checksum |
| Oxozone self-host (70 shards, per-shard `-c`) | `12.89 s` CPU / `1.63 s` wall | `1.51 s` CPU / `0.48 s` wall | **`8.5×` CPU** / `3.4×` wall | Bit-exact `.o` |
| Oxozone self-host (**104 shards**, `--batch --lto thin --direct-exe`) | `~4.99 s` wall (`-flto=thin`) | **`~508 ms` wall** (`~8 ms` link, 0 `ld`) | **`~9.8×` wall** *(w/ full ThinLTO)* | **Stage 1 == 2 == 3** (`ce33dc02...`, `codesign --verify`) |

---

## Ideas Implemented & Architecture

Oxozone is structured around **one flat SoA SSA IR (`OzoIR`)**, a frozen 5-stage pipeline, and **zero intermediate object files**:

1. **Flat Structure-of-Arrays SSA IR & Zero-Alloc Parser (`ir.blood`, `llvm_parse.blood`)**
   - Every instruction, type, operand, and block lives in dense parallel arrays indexed by `u32` (cache-friendly, zero per-node heap allocations).
   - **Total, zero-UB semantics:** No `poison` or `undef` values; preconditions are explicit `Assume` / trap instructions, dramatically simplifying both optimization soundness and SMT validation.
   - **Early parse-time legalization:** `i128` is legalized into `(lo, hi)` SSA tuples + `Op.UMulHi`/`SMulHi` (`UMULH`/`SMULH`); wide SIMD (`V256`/`V512`) is legalized into native AArch64 `N × V128` tuples with canonical full-lane `<N x i1>` masks so NEON pipelines stay in `Q` registers instead of spilling to stack temporaries.
   - **Hot/cold tier routing:** Cold functions skip the `-O3` pipeline and drop straight to baseline codegen.

2. **Fused Middle-End Super-Pass & Gated Loop Pass (`opt_mid.blood`)**
   - **Blood-aware SROA & `mem2reg`:** Pre-SROA little-endian Blood enum tag normalization (`store i64 0; store i8 tag; load i64` → full `I64`), `128B` local copy expansion + RPO non-escaping struct-copy forwarding, and vector-aware Cooper-Harvey-Kennedy SSA promotion.
   - **Click-Cooper-style fused super-pass:** Sparse Conditional Constant Propagation (SCCP), dominator-scoped GVN + same-base constant-offset alias analysis (`PtrDecomp` + modular interval disjointness), `KnownBits` + unsigned interval bounds-check elimination, range-check folding (`c < '0' || c > '9'` → `(c - '0') u> 9`), short-circuit boolean-diamond jump threading, multi-Phi branchless `if_convert`, and post-fact `Assume` DCE.
   - **O(1)-gated loop pass:** Skipped completely on loop-free functions; runs `memset` idiom recognition, guarded loop rotation, field LICM / loop-carried store-to-load forwarding, runtime-guarded `2×f64` NEON `FMLA.2D` vectorization, and 4× counted-loop unrolling.

3. **Zero-Bitcode ThinLTO + Closed-World Direct Mach-O Linker (`lto_thin.blood`, `compiled_unit.blood`, `macho_exe.blood`, `batch.blood`)**
   - Parallel `fork` workers parse shards into in-memory `OzoIR`, extract compact machine-cost summaries (counting live `alloca_bytes`, cold callsites, and `inlinehint`), compute binding `(caller, callee)` edge plans (`CloneInline`, `MoveInline` for single-caller functions, and bounded tiny-wrapper `Specialization` with Tarjan SCC + immediate per-caller cost refresh), and compile directly into in-memory `CompiledUnit` atoms.
   - Post-codegen **Atom GC** drops dead functions/globals, and `macho_exe.blood` resolves relocations, synthesizes macOS TLV thread-locals, `LC_DYLD_CHAINED_FIXUPS`, and `__init_offsets`, and computes an ARMv8 hardware-SHA256 ad-hoc `LC_CODE_SIGNATURE` — emitting a runnable, `codesign --verify --strict`-clean ARM64 `MH_EXECUTE` binary in `~1.6–8.4 ms` with **zero `.o` files, zero `ld`, and zero external `codesign`**.
   - Relocatable `.o` emission (`macho.blood`) is also supported for drop-in `CC=oxozone -c` compatibility.

4. **TPDE-Style 2-Sweep AArch64 Backend (`codegen_a64.blood`, `aarch64_enc.blood`)**
   - **Zero MachineIR:** Directly lowers `OzoIR` to AArch64 machine code in 2 sweeps (analysis/allocation + fused instruction selection & binary encoding).
   - **Exact backward-liveness & lifetime-hole linear scan:** Computes `crosses_call` ignoring `noreturn` Blood trap calls (freeing `X0..X15` inside hot loops), builds disjoint per-value live segments (Wimmer-Mössenböck lifetime holes), applies cost-based cold-call live-range splitting with paired `STP`/`LDP` & `V128` `Q`-reg save/restore, and rematerializes `Const`/`SlotAddr`/`PtrAdd`/`VConst` rather than allocating spill slots.
   - **Target-specific AArch64 fusion:** Positive SP-relative spill addressing (`[sp, #0..32760]`), Blood overflow-branch fusion (`adds; b.hs`), `CCMP` chains, `CINC`/`BIC`/`TST`/`EXTR`/`BSL`/`UXTL`/`XTN`/`MOVI`/`UZP`/`LDP Q`, decoupled bottom-tested loop layout, dense O(1) jump tables, and multi-value sibling tail calls (`B sym`).

5. **Correctness & Verification Stack (`fuzz/`, `*_tests.blood`)**
   - **176 / 176 native unit, `FileCheck`-style codegen, and clang-differential tests.**
   - **5-Mode Dual-Poisoned Differential Fuzzer ([`fuzz/diff_fuzz.py`](fuzz/diff_fuzz.py)):** Generates adversarial `c99`, `ir`, 4-shard `lto`, `vector` (128/256/512-bit + masks + dynamic lanes), and `memframe` (all AArch64 offset boundaries + overlapping `0..256B` copies) programs, executes every case twice with `0x55` vs. `0xAA` stack/buffer poisoning against `clang -O3`, and achieves **153 / 153 (100.0%)** 785-shard corpus signature coverage.
   - **Alive2-Style Z3 SMT Translation Validator ([`fuzz/z3_tv.py`](fuzz/z3_tv.py)):** Formally proves `OzoIR` optimization equivalence via Z3 `QF_BV`/`QF_ABV` across scalar, lane-aware `V128` vector, and bounded-unrolled loop (`K=5`) functions (**149 / 151 PROVED**, 0 counterexamples, **10 / 10** mutation self-tests caught).
   - **3-Stage Bit-Exact Signed Self-Hosting:** `Stage 1 == Stage 2 == Stage 3` identical ARM64 executable across all 104 shards (`codesign --verify --strict` OK).

---

## What's Distinctive Here

Most of Oxozone's individual building blocks come from classic compiler literature — the interesting part is how far a few deliberate architectural combinations go once you shed multi-target, multi-IR legacy:

- **Zero-Bitcode ThinLTO fused with a closed-world direct `MH_EXECUTE` linker:** Instead of serializing LLVM bitcode, writing hundreds of Mach-O `.o` files, spawning `ld64`, and shelling out to `codesign`, Oxozone keeps shards as flat in-memory atoms from parse to signed executable — turning 33-shard ThinLTO builds from `612 ms` into **`36.4 ms` (`16.8×`)** and 785-shard macro builds from `45.0 s` into **`3.40 s` (`12.4×`)**.
- **Pushing a TPDE-style 2-sweep, zero-MachineIR backend into `-O3` territory:** TPDE proved that a 2-sweep fused backend crushes LLVM `-O0` compile time; Oxozone tests how close that same zero-MachineIR backend architecture can get to `-O3` when paired with Wimmer-Mössenböck lifetime holes, exact non-trap `crosses_call`, cold-call `Q`-reg splitting, and parse-time `V256/V512 → N×V128` legalization — reaching **`1.028×`** on compute benchmarks and **`1.23×–1.30×`** on 785-shard real-world apps while staying `~10×` faster to compile.
- **Total, zero-UB SSA IR designed for fast SMT translation validation:** Dropping `poison`/`undef` trades away a few `nsw`-driven rewrites in exchange for a clean total IR where Alive2-style Z3 translation validation (including `V128` lanes and bounded loops) runs in seconds as a routine engineering gate alongside dual-poisoned differential fuzzing.
- **Self-hosting `-O3` backend written in Blood:** A full optimizing compiler, ThinLTO planner, and signed Mach-O executable linker written in Blood `0.0.26` that 3-stage bootstraps itself bit-for-bit identically without invoking `clang`, `ld`, or `codesign`.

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
- **Scalable Whole-Program LTO**
  - Teresa Johnson, Mehdi Amini, & Xinliang David Li, *"ThinLTO: Scalable and Incremental LTO"*, CGO 2017 — [doi:10.1109/CGO.2017.7863733](https://doi.org/10.1109/CGO.2017.7863733)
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

# Run 5-mode differential fuzzer (w/ corpus coverage) & Z3 SMT translation validator
python3 fuzz/diff_fuzz.py --oxozone ./oxozone --modes all --seeds 40 --jobs 8 --check-corpus
python3 fuzz/z3_tv.py --oxozone ./oxozone --seeds 80 --vec-seeds 25 --self-test
```

## Docs & Records

- [Architecture & IR Specification](docs/spec.md) · [Linking, ThinLTO & Pre-BIR Spec](docs/linking-lto-spec.md)
- [Chronological Rung Record & Lessons](notes/README.md) · [Wave A–C Report](notes/rung3-report.md) · [Wave D Report](notes/rung4-report.md) · [Rung 5 Macro Report (Waves G0–G4)](notes/rung5-report.md)
- [Compute Ledger](runs/index.jsonl) · [Macro-App Ledger](runs/macro_index.jsonl)
