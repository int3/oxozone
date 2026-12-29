# Rung 3 Report — Closing the `-O3` Runtime Gap (Waves A–C)

**Date:** 2026-12-28  
**Hardware:** Apple Silicon (`arm64-apple-darwin`, macOS 15+, `clang 21.1.3`, `blood 0.0.26`)  
**Suite:** `bench/bench.py` — 8 compute benchmarks (7 C via identical `.ll` + 1 real 33-shard Blood benchmark) + 70/72-shard self-hosting benchmark (`25–30 MB` IR), median of 3 runs, 100% exact checksum & bit-exact `.o` verification.

---

## 1. Progression Summary

| Benchmark | Rung 2 Baseline | Wave A | Wave B | **Wave C (Final)** | Wave C vs. Baseline | Compile CPU Speedup |
|---|---:|---:|---:|---:|---:|---:|
| `nbody` | `0.74×` | `0.78×` | `0.78×` | **`0.77×`** | — | `3.23×` |
| `matmul` | `4.12×` | `1.67×` | `1.18×` | **`1.00×`** | **4.1× faster** | `2.87×` |
| `crc32` | `1.39×` | `0.98×` | `1.00×` | **`1.00×`** | **1.4× faster** | `2.65×` |
| `sha256` | `1.56×` | `1.32×` | `1.22×` | **`1.06×`** | **1.5× faster** | `3.13×` |
| `blood_bench` (33 shards) | `1.54×` | `1.31×` | `1.28×` | **`1.13×`** | **1.4× faster** | **`12.82×`** (`202 ms` vs `2,588 ms`) |
| `qsort` | `1.30×` | `1.05×` | `1.13×` | **`1.13×`** | **1.15× faster** | `3.04×` |
| `sieve` | `2.68×` | `1.99×` | `1.34×` | **`1.27×`** | **2.1× faster** | `2.71×` |
| `json_scan` *(w/ `-O0` `noinline`)* | `1.76×` | `1.63×` | `1.59×` | **`1.67×`** | **1.05× faster** | `3.26×` |
| `selfhost` (70 shards) | `3.27×` | `2.28×` | `1.87×` | **`1.77×`** | **1.85× faster** | **`9.46×`** (`3.45×` wall) |
| **Compute Geomean (8)** | `1.674×` | `1.285×` | `1.166×` | **`1.105×`** | **-34.0%** | — |
| **All-9 Geomean** | `1.803×` | `1.370×` | `1.229×` | **`1.164×`** | **-35.4%** | — |

### 3-Stage Bit-for-Bit Self-Hosting (Final Wave C, 72 shards, 30 MB IR)
- `Stage 1 == Stage 2 == Stage 3` SHA-256: `ea089e660e5965d9b17d2f4b56df467d8b8b22520e317e5788a254b07539cf5c` (`2.9 MB` binary vs `2.2 MB` `clang -O3`).
- `clang -O3`: `14.45s` user CPU / `2.04s` wall.
- `oxozone` (LLVM-built): **`1.62s` user CPU / `0.56s` wall** (**8.9× faster CPU / 3.6× faster wall**).
- `oxozone` (**100% self-hosted Stage 2**): **`3.64s` user CPU / `0.86s` wall** (**4.0× faster CPU / 2.4× faster wall than `clang -O3`**).

---

## 2. Mechanism Breakdown (What Actually Moved the Needle)

1. **Eliminating Spill-Traffic Explosion (Wave A — `-43.7%` instructions on `0048-shard_50.ll`):**
   - Disassembly showed `39,055` insts vs `clang`'s `19,030`, with `9,723 SUB` and `8,822 LDR` (~95% of all bloat = negative-FP spill traffic and constants burning `X19..X28`).
   - Switching to SP-relative positive scaled slots (`[sp, #0..32760]`), rematerializing `Op.Const`/`Op.SlotAddr`, loop-depth weighted linear scan + spill-slot coloring, fallthrough branch inversion, and inline `<=64B` `memcpy`/`memmove`/`memset` cut `0048-shard_50.ll` to `21,971` insts and took `crc32` to `0.98×` and compute geomean to `1.285×`.
2. **Exact Bitset `crosses_call`, Branchless `if_convert`, Jump Tables & `FMLA.2D` (Wave B — `1.285× → 1.166×`):**
   - Sinking `[cold]`/`unreachable` blocks and replacing linear-range `crosses_call` with exact backward-liveness `crosses_call` (ignoring `noreturn` Blood trap calls) eliminated ~2,000 more spills in `0048-shard_50.ll` (`selfhost 2.28× → 1.87×`).
   - Multi-Phi side-effect-free `if_convert` eliminated unpredictable branches in `sieve_once` (`1.99× → 1.34×`).
   - Runtime-guarded `2×f64` NEON `FMLA.2D` vectorization + multi-use `PtrAdd` remat pushed `matmul` from `1.67× → 1.18×`.
3. **Blood Enum `i64`/`i8` SROA, `CINC`, `ROR`, & Loop-Body RPO (Wave C — `1.166× → 1.105×`):**
   - Blood lowers every `Option<T>`/`Result`/`enum` via `store i64 0; store i8 tag; load i64`, which previously failed SROA as mixed-width. Little-endian `normalize_enum_slot_accesses` took `eval_int_binop` from `22 → 0` stack slots (`0` loads/stores) and dropped `blood_bench` to **`1.13×`**.
   - Loop-body-first RPO + latch Phi coalescing eliminated loop-latch `mov`s (`matmul 1.18× → 1.00×`, `sieve` down to `0` stack frame & `cinc` → `1.27×`).
   - `Or/Add(LShr, Shl) → Fshr` (`EXTR`/`ROR`) dropped `sha256` to **`1.06×`**.

---

## 3. Opus Soundness Audit Wins (Bugs Caught Before Production)

Every major wave underwent an independent Opus audit (`claude -p --model opus --effort high`), which caught and fixed:
- `macho.blood`: define-then-`undef` duplicate symbol, empty sections with symbols (`n_sect=0`), 24-bit addend bounds, `__DATA,__const`.
- `aarch64_enc.blood`: `mov_reg(SP vs XZR)` ambiguity, extended-register `ADD/SUB` for `SP`, strict immediate range/alignment assertions.
- `ir.blood`/`llvm_parse.blood`: `inst_flag_with_ordering` mask (`0xc7ff`), sound subset `alias_disjoint`, pessimistic `EFF_ALL` defaults, Block-0 `Param` ordering.
- `opt_mid.blood`: single-block loop load-before-store `mem2reg`, SCCP folding first `Phi` to `Const` in place, LICM header barrier before traps, `Bool` truncation in `expand_small_local_memcpy`, per-iteration `AliasScope` in loop vectorization.
- `codegen_a64.blood`: separate GPR/FPR 8B spill free lists, nested NOT/shift `BICS` guard, explicit `INST_V128_F32` lane width (no silent `.2D` fallback on `<4 x float>`).

---

## 4. Next Frontiers (Wave D+)

1. **Closing `selfhost` (`1.77× → ~1.2×`):** Live-range splitting around rare/cold returning calls (`Vec.grow`) and shrink-wrapping callee-saved saves out of early-exit fast paths; trimming Rule B non-loop inline growth (`75 → 55` insts) to recover the `12×` compile CPU speedup.
2. **Direct `BIR` Adapter:** Plug Oxozone directly into Blood's binary `compiler/bir/` wire format (skipping textual `.ll` emission + parsing altogether for an additional ~2× build speedup!).
3. **x86-64 Linux ELF Backend:** Add `x64_enc.blood` + `codegen_x64.blood` + `elf.blood` sharing the exact same `OxoIR` and `opt_mid.blood`.
4. **Z3 Translation Validation Harness:** Automatically check `opt_mid.blood` rewrites against `OxoIR`'s total semantics in CI.
