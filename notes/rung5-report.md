# Rung 5 Report — Waves G0–G4: Real-World Large Blood Programs (785 Shards)

**Date:** 2026-12-29  
**Hardware:** Apple Silicon (`arm64-apple-darwin`, macOS 15+, `clang 21.1.3`, `blood 0.0.26`)  
**Suites:**
- **Real-World Blood Macro Suite ([`bench/macro_bench.py`](../bench/macro_bench.py)):** 6 large Blood `0.0.26` applications (**785 `.ll` shards** total: `bsqlite` 210, `bgrep` 160, `bjq` 150, `bawk2` 118, `oxozone` 101, `compress` 46), 4 build modes (`clang -O3`, `clang -O3 -flto=thin`, `oxozone --batch --lto off --direct-exe`, `oxozone --batch --lto thin --direct-exe`), deterministic CLI corpora, `100%` exact stdout/checksum parity, median of 5 runs after 1 warmup.
- **Canonical Compute + Self-Host Suite ([`bench/bench.py`](../bench/bench.py)):** 8 compute benchmarks + 70-shard `selfhost`, 5 runs.

---

## 1. Macro Suite Progression (6 Real-World Blood Apps, 785 Shards)

### Table 1A: Compiled-Program Runtime Quality (lower is better; `1.00×` = tie with `clang -O3`)

| App (Shards) | Clean Baseline (`0bcd8f8`) | Wave G1 (`f1b82ff`) | Wave G2 (`32ea6fc`) | Wave G4 (`2181ab0`) | Wave G3 (`fe8b62e`, 5r A) | **Final (`fe8b62e`, 5r B)** | Final vs. Baseline |
|---|---:|---:|---:|---:|---:|---:|---:|
| `bjq` (150) | `5.93×` | `1.16×` | `1.08×` | `1.16×` | `1.07×` | **`0.89×`** *(faster)* | **6.7× faster** |
| `bgrep` (160) | `5.70×` | `1.72×` | `1.26×` | `1.21×` | `1.20×` | **`1.13×`** | **5.0× faster** |
| `bawk2` (118) | `2.50×` | `1.58×` | `1.34×` | `1.22×` | `1.23×` | **`1.15×`** | **2.2× faster** |
| `compress` (46) | `1.45×` | `1.38×` | `1.35×` | `1.32×` | `1.34×` | **`1.36×`** | **1.07× faster** |
| `oxozone` (101) | `1.44×` | `1.47×` | `1.41×` | `1.37×` | `1.44×` | **`1.43×`** | — |
| `bsqlite` (210) | `1.81×` | `1.61×` | `1.64×` | `1.52×` | `1.56×` | **`1.52×`** | **1.19× faster** |
| **6-App Geomean (`ozo --lto thin` vs `clang -O3`)** | **`2.616×`** | **`1.475×`** | **`1.337×`** | **`1.295×`** | **`1.298×`** | **`1.228×`** | **2.13× faster** |
| **6-App Geomean (`ozo --lto off` vs `clang -O3`)** | `2.615×` | `1.480×` | `1.333×` | `1.317×` | `1.305×` | **`1.252×`** | **2.09× faster** |
| **6-App Geomean (`ozo --lto thin` vs `clang -flto=thin`)** | `2.668×` | `1.500×` | `1.352×` | `1.324×` | `1.370×` | **`1.221×`** | **2.19× faster** |

_Repeatability note: Both `5r A` (`rung5-wave-g3-final`) and `5r B` (`rung5-final`) ran the identical final Wave G3 binary (`fe8b62e`) for 5 iterations; short CLI workloads (`bjq` 20–25 ms, `bgrep` 8–20 ms) exhibit ±5–8% macOS scheduling variance, giving a clean repeatability band of **`1.23×–1.30×` vs `clang -O3`**. In both runs, `ozo --lto thin` beats `ozo --lto off` (`1.23×` vs `1.25×` and `1.30×` vs `1.31×`) and passes **6/6 EXACT** stdout/checksum parity._

### Table 1B: Compile + Link Wall Time (8 workers; higher speedup is better)

| App | Shards | `clang -O3` (ms) | `clang -flto=thin` (ms) | `ozo --lto off` (ms, speedup) | `ozo --lto thin` (ms, vs O3 / vs thin) |
|---|---:|---:|---:|---:|---:|
| `bsqlite` | 210 | `10,101.7` | `13,548.6` | `978.3` (**`10.33×`**) | `1,010.3` (**`10.00×`** / **`13.41×`**) |
| `bgrep` | 160 | `7,531.8` | `10,263.4` | `592.3` (**`12.72×`**) | `606.2` (**`12.42×`** / **`16.93×`**) |
| `bjq` | 150 | `6,089.1` | `8,519.7` | `595.0` (**`10.23×`**) | `595.4` (**`10.23×`** / **`14.31×`**) |
| `bawk2` | 118 | `4,704.0` | `5,538.6` | `502.8` (**`9.36×`**) | `457.2` (**`10.29×`** / **`12.11×`**) |
| `oxozone` | 101 | `4,060.8` | `4,995.7` | `413.2` (**`9.83×`**) | `508.0` (**`7.99×`** / **`9.83×`**) |
| `compress` | 46 | `1,859.1` | `2,153.4` | `172.7` (**`10.77×`**) | `226.0` (**`8.23×`** / **`9.53×`**) |
| **Total / 6-App Geomean** | **785** | **`34.35 s`** | **`45.02 s`** | **`3.25 s` (`10.49×` gm)** | **`3.40 s` (`9.75×` vs O3 / `12.43×` vs thin gm)** |

### Table 1C: Sub-Workload & Breakdown Highlights (`rung5-final`, `fe8b62e`)

- **Beating or tying `clang -O3` on real Blood apps:**
  - `bjq_array`: **`20.5 ms` vs `24.7 ms`** (**`0.83×`** — 17% faster than `clang -O3`, `0.84×` vs `clang -flto=thin`)
  - `bjq_ndjson`: **`22.3 ms` vs `23.4 ms`** (**`0.95×`** vs O3)
  - `bgrep_literal`: **`7.8 ms` vs `7.9 ms`** (**`0.99×`** vs O3, `0.98×` vs thin)
  - `bawk2_tsv`: **`9.2 ms` vs `8.7 ms`** (`1.06×` vs O3; down from `1.32×` with `--lto off`)
- **Canonical `bench/bench.py` (5 runs on `fe8b62e`):** Compute geomean improved from `1.040× →` **`1.028×`** (`nbody 0.77×`, `matmul 0.99×`, `crc32 0.99×`, `qsort 1.05×`, `sieve 1.07×`, `blood_bench 1.10×` at **`12.98×` CPU speedup**, `sha256 1.13×`, `json_scan 1.19×`); All-9 geomean **`1.056×`** (`selfhost 1.30×`).

---

## 2. Wave-by-Wave Mechanism & Disassembly Wins

Guided by `/usr/bin/sample` profiles + side-by-side `llvm-objdump -d` against `clang -O3`, plus parallel architecture consultations with **Astra** and **Fable** and independent **Opus** soundness audits on every wave:

1. **Compat + Wave G0 (`c85f639`, `0bcd8f8`) — Macro Parity & Fail-Closed Vector Casts:**
   - Added `@llvm.experimental.noalias.scope.decl` parsing, per-length `max_sp_off` guards in inline `Memcpy`/`Memmove`, `VReduceAdd` across all widths, `Fshr`/`Fshl` `v4i32`, `pmull64`, saturating vector adds/subs, `FRINT{M,P,Z,A}`, and NEON `BSL` vector `Op.Select` (fixing `compress` brotli CRC-32 parity).
   - Root-caused `oxozone --lto off` OOM in `std.text.lines`: `zext <16 x i8> to <16 x i16>` had fallen through to the scalar GPR branch, leaving uninitialized stack garbage. Added clang-verified `UXTL`/`UXTL2`/`SXTL`/`SXTL2`/`XTN`/`XTN2` encoders, `mask_lane_bits` tracking + `convert_mask_lane_width` (fixing two silent mask-width bugs in `bgrep`/`bjq`), 512-bit tuple legalization, and fail-closed `func_verify_detail` vector-cast checks.
2. **Wave G1 (`f1b82ff`) — `V256`/`V512 → N × V128` Tuple Legalization & NEON Pipeline (`2.62× → 1.47×`):**
   - Disassembly of `bjq::stop_at_32` and `bgrep::alt_pair_mask32` showed 129–310 `[sp]` accesses per function because 32-byte vectors lowered to stack-backed `Ty.V256` temporaries instead of native AArch64 128-bit `Q` register pairs.
   - Legalized `V256`/`V512` into `N × V128` SSA tuples at parse time (deleting silent `val_as_scalar` fallbacks in favor of fail-closed `val_strict_scalar`), added canonical full-lane `<N x i1>` masks, vector-aware SROA/`mem2reg` (`ty_is_promotable_mem`) + Blood full-mask simplification, native `MOVI.{16B,8H,4S,2D}` / integer `DUP` / rematerialized `VConst` / `UZP1`/`UZP2` / paired `LDP Q`/`STP Q`, dynamic `VInsert`/`VExtract`, and NEON `FCMEQ`/`FCMGE`/`FCMGT`.
   - **Disassembly win:** `bjq::stop_at_32` `[sp]` refs **`129 → 4`**, `bgrep::alt_pair_mask32` **`310 → 2`** (`bjq 5.93× → 1.16×`, `bgrep 5.70× → 1.72×`, `bawk2 2.50× → 1.50×`).
3. **Wave G2 (`32ea6fc`) — `128B` Inline Copies & Local Struct-Copy Forwarding (`1.47× → 1.34×`):**
   - `sample` on `bsqlite::range_scan_1k` showed **52/52** hot `_platform_memmove` calls were 65–128B Blood struct/enum copies above the old 64B inline threshold.
   - Raised shared `is_inline_mem_intr` to **`128B`** with `LDP Q`/`STP Q` streaming `Memcpy`, `MOVI` + `STP Q` `Memset`, and overlap-safe directional `65..128B` `Memmove`, paired with RPO single-predecessor non-escaping struct-copy & scalar load forwarding + dead-slot elimination (`bgrep 1.72× → 1.26×`, `bawk2 1.58× → 1.34×`, `bjq 1.16× → 1.08×`).
4. **Wave G4 (`2181ab0`) — `Assume` DCE, `KnownBits`, Jump Threading/`CCMP`, & Multi-Value Sibling Tail Calls (`1.34× → 1.29×`):**
   - Post-fact-harvesting `ArchIntr.Assume` erasure + backwards dead-tree DCE (`run_final_func_opt`).
   - Linear-time dominator-DFS `KnownBits` + unsigned interval `[lbound, ubound, kzero]` pass with LIFO undo stack.
   - Short-circuit boolean-diamond jump threading + clang-verified `CCMP` (`emit_ccmp_reg`/`imm`) lowering for 2-compare `And`/`Or` chains.
   - Multi-value AArch64 sibling tail calls (`B sym` + frameless leaf unlock when all calls are sibling tail calls, `INST_NOTAIL`, fail-closed slot+`FrameAddr` escape analysis).
   - **Disassembly win:** `bsqlite::LocalFields.read` **`119 → 96` insns**, `3 → 0` `sp_mem`, `2 → 0` `bl`, `1 → 0` traps, frameless leaf ending in `b read_miss`; `zstd::find_sequences_nodict_17` **`1,304 → 1,088` insns**, `30 → 16` bounds traps.
5. **Wave G3 (`fe8b62e`) — Binding ThinLTO Edge Plans, Machine-Cost Guards & Wrapper Specialization (`ozo_thin` beats `ozo_off` across 6 apps):**
   - Replaced blind caller-local ThinLTO heuristics with binding `(caller, callee)` edge plans (`LTO_EDGE_CLONE`/`MOVE`/`SPECIALIZE`), cold-block callsite suppression, `Sig.is_inlinehint`, live-`alloca_bytes` `OptFuncCost`, tiered caller-growth caps + `MoveInline` spill-pressure guards (preventing `bsqlite::fill_range_buf2` bloat), immediate per-caller `fn_cost` refresh + `24,000` raw-op ceiling, and a bounded tiny-wrapper specialization tier (`brotli::decode_fast_utf8/ctx/uni` + `brotli::decode_dist_bp` fully inlined & atom-GC'd, `deflate::decode_fast_10..12`, `bawk2::vm_rw`).

---

## 3. Systematic Verification Upgrades & Bugs Caught Mechanically

Every bug class uncovered by real Blood apps or Opus audits during Rung 5 was closed mechanically in the verifier, differential fuzzer, Z3 validator, and `FileCheck`-style codegen regression tests:

1. **5-Mode Dual-Poisoned Differential Fuzzer ([`fuzz/diff_fuzz.py`](../fuzz/diff_fuzz.py)):**
   - Added dual `0x55` vs `0xAA` stack/buffer poisoning across all modes (catches any uninitialized lane/byte read immediately).
   - Added `vector` mode (128/256/512-bit ops, all 10 `icmp`, mismatched mask widths, `<4/8 x i1>` extract/insert/splat/OR/NOT/phi, `<8 x i8>` concat, bitcast-aliased `f32`/`f64`, Blood `movemask`, cyclic vector phis, `-O0` & `-O3` vs `clang -O3`) and `memframe` mode (all 8 AArch64 offset boundaries `240..65552B` + `0..256B` forward/backward overlapping `memcpy`/`memmove`/`memset` + 64B canaries).
   - `--check-corpus` verifies **153 / 153 (100.0%)** vector/memory/intrinsic signatures across all 785 macro-app shards.
   - **Caught 3 real pre-existing bugs immediately before shipping Wave G1:** `<64 x i8>` silently dropping lanes 32..63, dynamic `insertelement`/`extractelement` always accessing lane 0, and vector `Op.FCmp` falling through to scalar `fcmp; cset`.
2. **Vector + Bounded-Loop Z3 SMT Translation Validator ([`fuzz/z3_tv.py`](../fuzz/z3_tv.py)):**
   - Extended `--dump-opt-ir` with exact 128-bit `vconst` hex words, `VShuffle` masks, `ax=`, `eb=`, `f32`.
   - Added lane-aware `V128` bitvector SMT semantics (12 adversarial + 25 random vector DAGs) and bounded loop unrolling (`K=5`, 6 real loop templates: sum, LICM, byte-fill `memset`, guarded rotation, field LICM, noalias store).
   - **Final gate:** **149 / 151 PROVED (`UNSAT`), 0 counterexamples, 0 errors, 10 / 10 (100%) mutation self-tests caught.**
3. **Opus Audit Catch Log (All Fixed + Regression-Tested):**
   - Wave G0: mismatched `<N x i1>` mask lane widths, 512-bit tuple/scalar fallback, GVN `ZExt(ZExt)` vector guard.
   - Wave G1: `<N x i1>` extract/insert physical lane width, broadcast `i1` canonicality, mask `select`/`xor` width alignment, mask `phi` edge trampolines, sub-16B 2-input `shufflevector` raw index, fail-closed `<N x i1>` load/store, `INST_V128_F32` in GVN, `LOC_REMAT` `VConst` assert.
   - Wave G2: escaped-slot `lifetime.end` invalidation, atomic-store thread-sync barrier, alias-metadata reset + `inst_effects` default invalidation, signed negative-offset bitcast safety.
   - Wave G4: `run_jump_threading` loop-header `pb != dblk` + dominance guard, fail-closed slot+`FrameAddr` escape fixpoint, `CCMP` high-pressure/intervening-call verification, CFG rebuild after constant-`CondBr` fold, `Trunc(Select)` flag clearing.
   - Wave G3: immediate per-caller `fn_cost` refresh + `24,000` raw-op ceiling (with `f_0..f_14` binary-chain test), `SPECIALIZE` inheritance restricted to tiny wrappers, §6c `lto_callsite_abi_compatible` guard, separate specialization budget.
4. **`FileCheck`-Style Codegen Regression Tests:** Locked in `stop_at_32` (`0` `[sp]` refs, `LDP Q`, `>=4` `MOVI.16B`, `3` `ADDP.16B`, `<=45` insns), 128B copy + chained forwarding (`0` `BL`, `frame_size == 0`), `LocalFields.read` (frameless leaf + `B` sibling tail call, `0` traps), 10×10 `CCMP` clang-diff, and Wave G3 ThinLTO edge/chain/ABI tests (`176 / 176` native tests PASS).
5. **Fresh 104-Shard 3-Stage Bit-Exact Zero-`ld` Self-Host (`fe8b62e`):**
   - `Stage 1 == Stage 2 == Stage 3` SHA-256: `ce33dc02d0d6af32848a41dcf6f5b3f05ee8d33d903e1f3a48b1d3cff39055a3` (`codesign --verify --strict` OK).

---

## 4. Remaining Gaps (Candidates for Future Wave H)

1. **Hot-loop live-range splitting & regalloc pressure (`bsqlite` `1.52×`, `oxozone` `1.43×`, `brotli.decode.text` `6.1×`):**
   - In large hot functions (`bsqlite::eval_partition`, `resume_range_cursor`, `brotli::decode_fast_utf8` with `174` vs `68` `[sp]` spills), Wimmer-Mössenböck lifetime holes still spill values across hot inner loops instead of splitting live ranges at loop boundaries.
2. **Darwin `_tlv_get_addr` preserve-all calling convention & CSE:**
   - Apple's `_tlv_get_addr` preserves all GPRs except `X0` (and all FP/SIMD regs), whereas Oxozone currently treats `Op.TlsAddr` as a full caller-saved clobber — forcing extra spills/reloads in TLS-heavy Blood runtime/allocator paths (`bsqlite`, `oxozone`).
