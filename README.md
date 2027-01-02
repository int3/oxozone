<p align="center">
  <img src="docs/assets/logo.png" alt="Oxozone logo" width="140" />
</p>

<h1 align="center">Oxozone</h1>

<p align="center">
  An ultra-fast <code>-O3</code>-class AArch64 optimizing compiler backend written in <a href="https://github.com/anomalyco/blood"><strong>Blood (<code>0.0.26</code>)</strong></a> — with zero-bitcode ThinLTO, contract-first closed-world calling conventions, consumer-driven aggregate specialization, a deterministic Blood-embedded Q10 neural branch-hotness policy, a zero-<code>ld</code> direct ARM64 Mach-O linker, and 3-stage bit-exact signed self-hosting on Apple Silicon.
</p>

---

**[Current work · Rung 18](notes/rung18-report.md)** · [Research roadmap](notes/idea-bank.md) · [Benchmark corpus](notes/benchmark-corpus.md) · [Contribute an idea](CONTRIBUTING.md) · [Credits](CREDITS.md)

## Motivation

Oxozone sets out to answer this question:

> **How fast can we compile an optimized program that matches or beats LLVM `-O3` if we drop most of the abstractions, rethink the compilation model, and only focus on targeting 1–2 machine architectures?**

Every edit moves through the optimizer, register allocator, linker and code signer before we can run the result. By focusing on macOS arm64, we can design those components together. Oxozone explores which intermediate representations and file transfers we can eliminate while keeping the information needed for whole-program optimization.

Today, Oxozone acts as a drop-in replacement for the subset of LLVM IR that [Blood](https://github.com/anomalyco/blood) emits. This makes it easy for us to benchmark our performance against `clang -flto=thin`. Longer term, `OxoIR` is designed to be targeted directly from higher-level frontend IRs like Blood's `BIR`—bypassing LLVM IR serialization and letting language-specific facts (ownership, borrowing, effects, enum layout) flow straight into the optimizer.

---

## Headline Results (Apple M4, `arm64-apple-darwin`)

### 1. Real-World Blood Applications (`bench/macro_bench.py`)

<!-- BENCH:MACRO:START -->
![Real-World Blood Applications Benchmark](docs/assets/macro_bench.png)

*6 real-world Blood apps (`bsqlite`, `bgrep`, `bjq`, `bawk2`, `oxozone`, `compress` — 887 LLVM IR shards) on Apple M4 (`6` workers, median of `5` runs, `6/6` exact stdout/checksum parity, 3-stage bit-exact signed self-hosting; recorded `rung18-final` @ `669d5e5`).*
*`oxo --batch --lto thin --direct-exe` compiles and directly links all 887 shards in **`4.79 s`** vs **`40.47 s`** (`clang -flto=thin` + `ld`, **`8.91×`** geomean speedup), at **`1.02×`** runtime geomean vs `clang -flto=thin` (beating it on **`bgrep 0.95×`**, **`bjq 1.00×`**).*
<!-- BENCH:MACRO:END -->

### 2. Untouched Holdout Blood Applications (`bench/holdout_bench.py`)

<!-- BENCH:HOLDOUT:START -->
![Untouched Holdout Blood Applications Benchmark](docs/assets/holdout_bench.png)

*4 untouched holdout Blood apps (`bsort`, `bdiff`, `bmd`, `btoml` — 234 LLVM IR shards, never used during tuning) on Apple M4 (`6` workers, median of `5` runs, `4/4` exact stdout/checksum parity; recorded `rung18-final` @ `669d5e5`).*
*`oxo --batch --lto thin --direct-exe` compiles and directly links all 234 shards in **`0.89 s`** vs **`8.70 s`** (`clang -flto=thin` + `ld`, **`9.77×`** geomean speedup), at **`1.13×`** runtime geomean vs `clang -flto=thin`.*
<!-- BENCH:HOLDOUT:END -->

---

## Architecture & Ideas Implemented

The headline benchmarks use `oxo --batch --lto thin --direct-exe`. A shard is one LLVM IR module. Here's how a batch of shards becomes a signed executable.

1. **Parse into [OxoIR](src/ir.blood).** The [LLVM IR reader](src/llvm_parse.blood) stores opcodes, types and operands in parallel arrays indexed by integer IDs. It splits `i128` arithmetic into pairs of 64-bit values and wide SIMD vectors into 128-bit NEON pieces. Later passes can work directly on those pieces.
2. **Plan across shards.** The [ThinLTO planner](src/lto_thin.blood) resolves symbols, finds live definitions and chooses which calls can inline a copy, move a single-use body or specialize a helper. It also chooses private calling conventions. Before parallel code generation, it checks that caller and callee signatures agree and that moving a body leaves no other caller stranded.
3. **Optimize each shard.** The [middle end](src/opt_mid.blood) promotes stack fields to SSA values and runs bounded rounds of simplification. Value numbering, peephole rewrites and memory forwarding share a dominator-tree walk. Passes reuse control-flow, dominator and loop information while it remains valid. Functions with loops get additional work such as invariant code motion, bounds-check elimination and counted-loop NEON vectorization.
4. **Allocate registers and emit AArch64.** The [backend](src/codegen_a64.blood) computes liveness from SSA uses. Linear scan assigns locations, taking gaps in live ranges into account. A value that lives on the stack for most of a function can stay in a register inside a hot loop. The emitter reconciles those locations on control-flow edges and writes [instruction bytes](src/aarch64_enc.blood) directly.
5. **Link in memory.** Each [compiled unit](src/compiled_unit.blood) contains code and data fragments, symbols and fixups. The [Mach-O linker](src/macho_exe.blood) discards unreachable fragments, resolves local references, builds thread-local storage and dynamic loader metadata, and writes an ad-hoc signed executable. This path skips intermediate `.o` files and external linker and signing processes. Object output is also available separately.

**How we check it.** `--verify-each` checks IR between transformations. `--verify-alloc` checks allocation and emitted code. [Differential fuzzing](fuzz/diff_fuzz.py), [metamorphic tests](fuzz/metamorphic_test.py) and [bounded Z3 translation validation](fuzz/z3_tv.py) exercise different failure modes. Our self-host check requires three successive builds to produce byte-identical signed executables.

---

## What's Distinctive Here

### Decide what crosses a call before allocating either side

LLVM's [interprocedural register allocation](https://llvm.org/doxygen/RegUsageInfoPropagate_8cpp_source.html) can use a callee's actual register allocation to refine the caller's clobber mask. Oxozone makes a binding promise **before either side generates code**. For eligible calls in a closed executable, the planner chooses among the standard ABI and three private contracts. Callers and callees in separate shards can then allocate registers in parallel. The tradeoff is that callers can rely only on the promised set, even when a particular callee leaves more registers untouched.

| Private contract | Extra registers the caller can keep live | How the callee delivers |
|---|---|---|
| `CC_LEAF_NARROW` | `X9–X15` and full-width `Q16–Q27` | A small leaf keeps these registers out of its allocation pool. |
| `CC_PRESERVE_MOST` | `X9–X15` and full-width `Q16–Q27` | Saves and restores the promised registers it may clobber. |
| `CC_PRESERVE_GPRS` | `X9–X15` | Keeps the integer guarantee while avoiding the cost of saving twelve vector registers around a nested call. |

### Let the consumer determine the return type

LLVM's [argument promotion](https://llvm.org/doxygen/ArgumentPromotion_8cpp_source.html) can turn pointer arguments into values. Oxozone follows the consumer's byte reads back across shards to specialize both the producer and the consumer. In a [measured `bsqlite` example](notes/rung6-report.md), `win_row_view` normally wrote a 208-byte result into caller-provided memory (`sret`). Its consumer needed only bytes 96–111. The specialized producer returned those 16 bytes in `X0` and `X1`, retained all five bounds checks and needed no stack frame. Both calls stayed out of line.

### Keep the link plan and program in memory

[Clang ThinLTO](https://clang.llvm.org/docs/ThinLTO.html) writes bitcode with summaries for a combined index. Oxozone keeps the parsed bodies in memory and uses the plan to authorize specific caller–callee edges. That saves a serialization round trip at the cost of holding many modules in memory. The [Rung 17 report](notes/rung17-report.md) tracks peak memory alongside build time.

The backend can also leave decisions to the linker. For example, it can emit a load through the global offset table. Once the linker proves the symbol binds locally, it can rewrite eligible `ADRP + LDR` pairs to `ADRP + ADD`, removing a memory access.

### Allocate directly on SSA and check the emitted bytes

LLVM's [machine code generator](https://llvm.org/docs/CodeGenerator.html) represents selected instructions as `MachineInstr` objects. Oxozone attaches fusion decisions, register locations and sparse loop overrides to OxoIR instruction IDs. Once it emits bytes, it can check decisions against the actual instructions. For example, when the emitter skips a reload because a scratch register still holds the value, `--verify-alloc` decodes the intervening instructions to check that reuse. It also checks private register contracts and frame setup on slow paths. We [cross-check the decoder](fuzz/cc_decode_crosscheck.py) against `llvm-objdump`.

### Use the same learned branch estimates in the planner and backend

A [2.9 KB neural network](src/ml_policy.blood) estimates branch probabilities from static program features. Those estimates inform both cross-shard inlining and block layout. We train offline on branch counts from the six development apps and [evaluate by leaving one app out at a time](ml/loao_cv_report.txt). The compiler embeds the weights and uses Q10 fixed-point integer arithmetic, so inference needs no external model or profile of the program being compiled.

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

---

## Quickstart

Requires [Blood `0.0.26`](https://github.com/anomalyco/blood) (`macos-arm64`) and Xcode Command Line Tools (`clang`/`ld`):

```sh
# Test & build release compiler
blood check && blood test --release --engine native
blood build --release -o /tmp/oxo

# Drop-in compile & directly link any Blood project's emitted IR shards (zero ld / zero codesign)
blood build --emit ir -o /tmp/my-blood-ir
/tmp/oxo --batch --lto thin --direct-exe --manifest /tmp/my-blood-ir/MANIFEST.txt -o /tmp/my-app --time

# Run 6-app real-world macro suite & 4-app untouched holdout suite (--record auto-refreshes charts & README)
python3 bench/macro_bench.py --oxo /tmp/oxo --runs 5 --jobs 6 --record
python3 bench/holdout_bench.py --oxo /tmp/oxo --runs 5 --jobs 6 --record
uv run --with matplotlib python3 bench/render_charts.py --check

# Run 6-mode differential fuzzer, op×type matrix & Z3 SMT translation validator
python3 fuzz/diff_fuzz.py --oxo /tmp/oxo --modes all --seeds 40 --jobs 8 --check-corpus
python3 fuzz/op_type_matrix.py --oxo /tmp/oxo --jobs 6
python3 fuzz/z3_tv.py --oxo /tmp/oxo --seeds 80 --vec-seeds 25 --self-test

# Re-train & evaluate the 6-fold LOAO-CV Q10 branch-hotness MLP
uv run --with numpy python3 ml/train_branch_mlp.py
```

## Documentation

- [Architecture & IR Specification](docs/spec.md)
- [Linking, ThinLTO & Pre-BIR Spec](docs/linking-lto-spec.md)
