# Oxozone

An ultra-fast `-O3`-class AArch64 optimizing compiler backend written in **Blood (`0.0.26`)**, designed as a drop-in LLVM replacement for [Blood's](https://github.com/anomalyco/blood) emitted LLVM IR subset — with **zero-`ld` direct Mach-O executable linking**, **zero-bitcode ThinLTO**, and **3-stage bit-for-bit self-hosting** on Apple Silicon (`arm64-apple-darwin`).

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

_Repeatability band across back-to-back 5-run sweeps on `fe8b62e`: **`1.23×–1.30×` vs `clang -O3`** (down from `2.62×` at the Rung 5 clean baseline). See [notes/rung5-report.md](notes/rung5-report.md)._

#### 1B. Compile + Link Wall Time (8 workers, `--batch --direct-exe`; higher speedup is better)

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

## Verification & Correctness Gates

- **Unit, Codegen (`FileCheck`-style) & Clang-Diff Tests:** **176 / 176 PASS** (`blood test --release --engine native`).
- **5-Mode Dual-Poisoned Differential Fuzzer ([`fuzz/diff_fuzz.py`](fuzz/diff_fuzz.py)):** **200 / 200 PASS** across `c99`, `ir`, `lto`, `vector` (128/256/512-bit + masks + dynamic lanes), and `memframe` (all AArch64 offset boundaries + overlapping `0..256B` copies) with dual `0x55`/`0xAA` stack/buffer poisoning and **153 / 153 (100.0%)** 785-shard corpus signature coverage.
- **Alive2-Style Z3 SMT Translation Validator ([`fuzz/z3_tv.py`](fuzz/z3_tv.py)):** **149 / 151 PROVED (`UNSAT`)** across scalar, lane-aware `V128` vector, and bounded-unrolled loop (`K=5`) functions (**0 counterexamples**, **10 / 10** mutation self-tests caught).
- **3-Stage Bit-for-Bit Signed Self-Hosting:** `Stage 1 == Stage 2 == Stage 3` identical ARM64 `MH_EXECUTE` binary across all 104 shards with zero `clang`, zero `ld`, and zero external `codesign`.

## Architecture

Oxozone replaces LLVM's multi-IR, ~100-pass pipeline with **one flat Structure-of-Arrays SSA IR (`OzoIR`)**, a frozen 5-interface pre-`BIR` seam (`OzoModule → ResolvedProgram → OptimizationPlan → CompiledUnit → LinkPlan`), and **5 macro-stages**:

1. **`llvm_parse.blood`** — Zero-alloc LLVM IR subset parser & lowerer (~108 MB/s single-threaded), preserving Blood's `fastcc`, `cold`, `inlinehint`, `entry_alloca:`, `memory(...)`, `!alias.scope`/`!noalias`, and `!range` proofs while legalizing `i128` (`(lo, hi)` + `UMULH`/`SMULH`) and `V256`/`V512` (`N × V128` tuples with canonical full-lane masks).
2. **`opt_mid.blood` & `lto_thin.blood`** — Binding `(caller, callee)` Zero-Bitcode ThinLTO (`CloneInline`/`MoveInline`/wrapper specialization with live-`alloca_bytes` machine cost) → pre-SROA `128B` copy & Blood enum normalization → vector-aware Cooper-Harvey-Kennedy SROA/`mem2reg` + RPO struct-copy forwarding → fused Click-Cooper super-pass (SCCP + cached constant-offset alias analysis + GVN/load-forwarding + `KnownBits`/unsigned-interval & range-check folding + jump threading + multi-Phi branchless `if_convert` + post-fact `Assume` DCE) → gated loop pass (`memset` idiom + guarded loop rotation + field LICM/forwarding + `2×f64` NEON `FMLA.2D` vectorization + 4× unrolling).
3. **`codegen_a64.blood`** — TPDE-style 2-sweep AArch64 backend (2-RPO cold block sinking, decoupled bottom-tested `layout_rpo`, exact bitset `crosses_call` ignoring `noreturn` traps, Wimmer-Mössenböck lifetime-hole linear scan with cold-call `STP`/`LDP` & `Q`-reg splitting, `Const`/`SlotAddr`/`PtrAdd`/`VConst` remat, NEON `MOVI`/`DUP`/`UZP`/`LDP Q`/`BSL`/`UXTL`/`XTN`, `CCMP`, `adds; b.hs` overflow-branch fusion, dense O(1) jump tables, and multi-value sibling tail calls).
4. **`aarch64_enc.blood`** — Pure Armv8.2/LSE/NEON/SHA-256 AArch64 machine-code encoder (verified bit-exact against `clang`/`llvm-objdump`).
5. **`macho.blood` & `macho_exe.blood`** — Relocatable `.o` emitter AND zero-`ld` closed-world `arm64-apple-darwin` `MH_EXECUTE` linker (`LC_DYLD_CHAINED_FIXUPS`, TLV synthesis, `__init_offsets`, hardware-SHA256 ad-hoc `LC_CODE_SIGNATURE`, post-codegen Atom GC).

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
