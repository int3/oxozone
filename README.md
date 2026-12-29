# Oxozone

An ultra-fast `-O3`-class AArch64 optimizing compiler backend written in **Blood (`0.0.26`)**, designed as a drop-in LLVM replacement for [Blood's](https://github.com/anomalyco/blood) emitted LLVM IR subset — and **3-stage bit-for-bit self-hosting** on Apple Silicon (`arm64-apple-darwin`).

## Headline Results (Apple Silicon `arm64-apple-darwin`)

Measured via [`bench/bench.py`](bench/bench.py) on identical `.ll` inputs (median of 3 runs, 100% exact checksum / bit-for-bit `.o` verification):

| Benchmark | `clang -O3` Runtime | `oxozone -O3` Runtime | Runtime Ratio (`ozo/clang`) | Compile CPU Speedup | Check |
|---|---:|---:|---:|---:|:---:|
| `nbody` (`f64` physics) | `78.8 ms` | `60.6 ms` | **`0.77×`** *(faster)* | `3.23×` | PASS |
| `matmul` (`256×256 f64`, NEON `FMLA.2D`) | `50.1 ms` | `49.9 ms` | **`1.00×`** *(parity)* | `2.87×` | PASS |
| `crc32` (16 MB byte table) | `150.1 ms` | `150.6 ms` | **`1.00×`** *(parity)* | `2.65×` | PASS |
| `sha256` (8 MB software SHA-256) | `43.3 ms` | `46.0 ms` | **`1.06×`** | `3.13×` | PASS |
| `blood_bench` (**33 real Blood shards**) | `98.0 ms` | `110.4 ms` | **`1.13×`** | **`12.82×` CPU** (`202 ms` vs `2,588 ms`) | PASS |
| `qsort` (200k `i64` quicksort) | `41.1 ms` | `46.6 ms` | **`1.13×`** | `3.04×` | PASS |
| `sieve` (2M prime sieve, branchless) | `38.8 ms` | `49.4 ms` | **`1.27×`** | `2.71×` | PASS |
| `json_scan` (8 MB JSON state machine) | `30.1 ms` | `50.2 ms` | `1.67×` | `3.26×` | PASS |
| **Compute Geomean (8 benchmarks)** | — | — | **`1.105×`** *(within 10.5% of `-O3`)* | — | **8/8** |
| **Self-Host (72 Blood shards, 30 MB IR)** | `2.04 s` wall (`14.45 s` CPU) | `0.56 s` wall (`1.62 s` CPU) | `1.77×` *(self-hosted)* | **`8.9×–12.0×` CPU** (`3.6×` wall) | **Stage 1 == 2 == 3** |

## Architecture

Oxozone replaces LLVM's multi-IR, ~100-pass pipeline with **one flat Structure-of-Arrays SSA IR (`OzoIR`)** and **5 macro-stages**:

1. **`llvm_parse.blood`** — Zero-alloc LLVM IR subset parser & lowerer (~108 MB/s single-threaded), preserving Blood's `fastcc`, `cold`, `entry_alloca:`, `memory(...)`, `!alias.scope`/`!noalias`, and `!range` proofs while flattening aggregates.
2. **`opt_mid.blood`** — Pre-SROA local `memcpy` expansion + little-endian Blood enum (`i64`/`i8`) tag normalization → Cooper-Harvey-Kennedy SROA/`mem2reg` → tiered single-caller/`alwaysinline` inlining → fused Click-Cooper super-pass (SCCP + dominator-scoped GVN/load-forwarding + `known_bool` bounds-check folding + multi-Phi branchless `if_convert` + DCE) → gated loop pass (smart LICM + runtime-guarded `2×f64` NEON `FMLA.2D` vectorization + 4× counted-loop unrolling).
3. **`codegen_a64.blood`** — TPDE-style 2-sweep AArch64 backend (2-RPO cold block sinking, exact bitset `crosses_call` ignoring `noreturn` traps, loop-weighted linear scan with `Const`/`SlotAddr`/`PtrAdd` rematerialization and separate GPR/FPR spill coloring, SP-relative positive scaled slots, dense O(1) `Switch` jump tables, `CINC`/`BIC`/`TST`/`EXTR` fusion, inline `<=64B` `memcpy`/`memmove`/`memset`).
4. **`aarch64_enc.blood`** — Pure Armv8.2/LSE/NEON AArch64 machine-code encoder (verified bit-exact against `clang`/`llvm-objdump`).
5. **`macho.blood`** — 64-bit ARM64 Mach-O relocatable `.o` emitter (supports `__TEXT,__blood_blame` `SUBTRACTOR`, macOS `TLV` thread-locals, `__DATA,__mod_init_func`, `__DATA,__const`, and zero-warning Apple `ld` linking).

## Quickstart

Requires [Blood `0.0.26`](https://github.com/anomalyco/blood) (`macos-arm64`) and Xcode Command Line Tools (`clang`/`ld`):

```sh
# Test & build release compiler
blood test && blood check
blood build --release -o ./oxozone

# Drop-in compile any Blood project's emitted IR shards
blood build --emit ir -o /tmp/my-blood-ir
CC=$PWD/oxozone sh /tmp/my-blood-ir/bootstrap.sh

# Run canonical 9-benchmark suite vs clang -O3
python3 bench/bench.py --oxozone ./oxozone --include-selfhost --runs 3
```

## Docs & Records

- [Architecture & IR Specification](docs/spec.md)
- [Chronological Rung Record & Lessons](notes/README.md) · [Wave A–C Optimization Report](notes/rung3-report.md)
- [Append-Only Benchmark Ledger](runs/index.jsonl)
