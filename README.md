# Oxozone

An ultra-fast `-O3`-class AArch64 optimizing compiler backend written in **Blood (`0.0.26`)**, designed as a drop-in LLVM replacement for [Blood's](https://github.com/anomalyco/blood) emitted LLVM IR subset — and **3-stage bit-for-bit self-hosting** on Apple Silicon (`arm64-apple-darwin`).

## Headline Results (Apple Silicon `arm64-apple-darwin`)

### 1. Compiled-Program Performance (Code Quality vs. `clang 21.1.3 -O3`)
Measured via [`bench/bench.py`](bench/bench.py) on identical `.ll` inputs (median of 5 runs, 100% exact checksum / bit-for-bit `.o` verification; **`1.00×` = tie with `clang -O3`, lower is better**):

| Benchmark | `clang -O3` Runtime | `oxozone -O3` Runtime | Runtime Ratio (`ozo/clang`) | Check |
|---|---:|---:|---:|:---:|
| `nbody` (`f64` physics) | `79.6 ms` | `62.8 ms` | **`0.79×`** *(faster)* | PASS |
| `matmul` (`256×256 f64`, NEON `FMLA.2D`) | `51.6 ms` | `50.8 ms` | **`0.98×`** *(faster)* | PASS |
| `crc32` (16 MB byte table) | `151.0 ms` | `155.7 ms` | **`1.03×`** | PASS |
| `qsort` (200k `i64` quicksort) | `40.9 ms` | `43.1 ms` | **`1.05×`** | PASS |
| `blood_bench` (**33 real Blood shards**) | `99.5 ms` | `108.6 ms` | **`1.09×`** | PASS |
| `sieve` (2M prime sieve, `_memset` + branchless) | `44.2 ms` | `49.0 ms` | **`1.11×`** | PASS |
| `sha256` (8 MB software SHA-256) | `44.3 ms` | `50.1 ms` | **`1.13×`** | PASS |
| `json_scan` (8 MB JSON state machine) | `30.7 ms` | `36.2 ms` | **`1.18×`** | PASS |
| **Compute Geomean (8 benchmarks)** | — | — | **`1.040×`** *(within 4.0% of `-O3`)* | **8/8** |
| `selfhost` *(Oxozone itself compiled by `ozo` vs `clang`)* | `56.6 ms` | `71.9 ms` | **`1.27×`** | PASS |
| **All-9 Geomean (8 compute + `selfhost`)** | — | — | **`1.063×`** *(within 6.3% of `-O3`)* | **9/9** |

### 2. Compile + Link Speed (vs. `clang 21.1.3 -O3` & `-flto=thin`, higher is better)

| Workload & Mode | `clang` | `oxozone` | Speedup (`clang/ozo`) | Verification |
|---|---:|---:|---:|:---:|
| `blood_bench` (33 shards, per-shard `-c`) | `2,527 ms` CPU / `424 ms` wall | `238 ms` CPU / `181 ms` wall | **`10.6×` CPU** / `2.3×` wall | Exact checksum |
| `blood_bench` (33 shards, `--batch --lto thin --direct-exe`) | `612.3 ms` wall (`-flto=thin`) | **`36.4 ms` wall** (`1.6 ms` link) | **`16.8×` wall** | `codesign --verify`, exact checksum |
| Oxozone self-host (70 shards, per-shard `-c`) | `13.29 s` CPU / `1.69 s` wall | `1.58 s` CPU / `0.46 s` wall | **`8.4×` CPU** / `3.7×` wall | Bit-exact `.o` |
| Oxozone self-host (100 shards, `--batch --lto thin --direct-exe`) | `~2.4 s` wall (`-O3`, no LTO) | **`455 ms` wall** Stage 1 / **`544 ms`** Stage 3 (`8.4 ms` link, 0 `ld`) | **`~5.3×` wall** *(w/ full ThinLTO)* | **Stage 1 == 2 == 3** (`codesign --verify`) |

## Architecture

Oxozone replaces LLVM's multi-IR, ~100-pass pipeline with **one flat Structure-of-Arrays SSA IR (`OzoIR`)** and **5 macro-stages**:

1. **`llvm_parse.blood`** — Zero-alloc LLVM IR subset parser & lowerer (~108 MB/s single-threaded), preserving Blood's `fastcc`, `cold`, `entry_alloca:`, `memory(...)`, `!alias.scope`/`!noalias`, and `!range` proofs while flattening aggregates and legalizing `i128` via `(lo, hi)` + `UMULH`/`SMULH`.
2. **`opt_mid.blood`** — Pre-SROA local `memcpy` expansion + little-endian Blood enum (`i64`/`i8`) tag normalization → Cooper-Harvey-Kennedy SROA/`mem2reg` → tiered `hidden`/`Internal`/single-caller inlining → fused Click-Cooper super-pass (SCCP + cached constant-offset alias analysis + GVN/load-forwarding + range-check folding + `known_bool` bounds-check folding + multi-Phi branchless `if_convert` + DCE) → gated loop pass (`memset` idiom recognition + guarded loop rotation + field LICM/store-to-load forwarding + runtime-guarded `2×f64` NEON `FMLA.2D` vectorization + 4× counted-loop unrolling).
3. **`codegen_a64.blood`** — TPDE-style 2-sweep AArch64 backend (2-RPO cold block sinking, decoupled bottom-tested `layout_rpo`, exact bitset `crosses_call` ignoring `noreturn` traps, Wimmer-Mössenböck lifetime-hole linear scan with weighted eviction, copy/Phi/ABI affinities, `Const`/`SlotAddr`/`PtrAdd` rematerialization, Blood overflow-branch fusion `adds; b.hs`, dense O(1) `Switch` jump tables, `CINC`/`BIC`/`TST`/`EXTR`/`stp xzr` emission).
4. **`aarch64_enc.blood`** — Pure Armv8.2/LSE/NEON AArch64 machine-code encoder (verified bit-exact against `clang`/`llvm-objdump`).
5. **`macho.blood`** — 64-bit ARM64 Mach-O relocatable `.o` emitter (supports `__TEXT,__blood_blame` `SUBTRACTOR`, macOS `TLV` thread-locals, `__DATA,__mod_init_func`, `__DATA,__const`, and zero-warning Apple `ld` linking).

## Quickstart

Requires [Blood `0.0.26`](https://github.com/anomalyco/blood) (`macos-arm64`) and Xcode Command Line Tools (`clang`/`ld`):

```sh
# Test & build release compiler
blood test && blood check
blood build --release -o ./oxozone

# Drop-in compile any Blood project's emitted IR shards (77-process or in-process ThinLTO + zero-ld direct exe!)
blood build --emit ir -o /tmp/my-blood-ir
./oxozone --batch --lto thin --direct-exe --manifest /tmp/my-blood-ir/MANIFEST.txt -o /tmp/my-app --time

# Run canonical 9-benchmark suite vs clang -O3
python3 bench/bench.py --oxozone ./oxozone --include-selfhost --runs 3

# Run differential fuzzer (C99 + LLVM-IR + 4-shard ThinLTO/direct-exe) & Z3 SMT translation validator
python3 fuzz/diff_fuzz.py --oxozone ./oxozone --seeds 60 --jobs 8
python3 fuzz/z3_tv.py --oxozone ./oxozone --seeds 80 --self-test
```

## Docs & Records

- [Architecture & IR Specification](docs/spec.md) · [Linking, ThinLTO & Pre-BIR Spec](docs/linking-lto-spec.md)
- [Chronological Rung Record & Lessons](notes/README.md) · [Wave A–C Report](notes/rung3-report.md) · [Wave D Report](notes/rung4-report.md)
- [Append-Only Benchmark Ledger](runs/index.jsonl)
