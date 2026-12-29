# Rung 6 Report — Waves H1–H3 & I1–I3: Regalloc, Relational BCE, Closed-World Contracts, Consumer-Driven Projection, & Neural Branch Hotness

**Date:** 2026-12-29  
**Hardware:** Apple Silicon (`arm64-apple-darwin`, macOS 15+, `clang 21.1.3`, `blood 0.0.26`)  
**Suites:**
- **Real-World Blood Macro Suite ([`bench/macro_bench.py`](../bench/macro_bench.py)):** 6 large Blood `0.0.26` applications (**785 `.ll` shards** total), 4 build modes, `100%` exact stdout/checksum parity, median of 5 runs after 1 warmup.
- **Canonical Compute + Self-Host Suite ([`bench/bench.py`](../bench/bench.py)):** 8 compute benchmarks + 70-shard `selfhost`, 5 runs.
- **3-Stage Bit-Exact Self-Host:** Freshly emitted **140-shard** Oxozone IR (including `ml_policy.blood`), `--batch -O3 --lto thin --direct-exe`.

---

## 1. Wave-by-Wave Progression (6 Real-World Blood Apps, 785 Shards)

### Table 1A: Compiled-Program Runtime Quality (`oxo --lto thin` vs. `clang -O3` / `clang -flto=thin`; lower is better, `1.00×` = tie)

| App (Shards) | Rung 5 End (`fe8b62e`, 5r A) | Wave H1 (`e751175`) | Wave H2 (`f79587e`) | Wave H3 (`6bb5e75`) | Wave I1 (`a0b9dc0`) | Wave I2 (`7dc6b08`) | **Rung 6 Final (`8915443`, 5r)** |
|---|---:|---:|---:|---:|---:|---:|---:|
| `bgrep` (160) | `1.20×` (`28.1 ms`) | `1.07×` (`25.7 ms`) | `1.14×` (`25.5 ms`) | `1.34×`* | `1.03×` (`23.3 ms`) | `1.10×` (`24.2 ms`) | **`1.07×`** (`25.3 ms`; `regex 1.06×`) |
| `bjq` (150) | `1.07×` (`42.8 ms`) | `1.14×` (`41.3 ms`) | `1.13×` (`39.7 ms`) | `1.13×` (`39.5 ms`) | `1.12×` (`37.2 ms`) | `1.12×` (`37.4 ms`) | **`1.14×`** (`41.0 ms`; `array 1.12×`) |
| `bawk2` (118) | `1.23×` (`42.4 ms`) | `1.26×` (`43.2 ms`) | `1.33×` (`42.9 ms`) | `1.32×` (`43.0 ms`) | `1.27×` (`40.8 ms`) | `1.19×` (`41.1 ms`) | **`1.27×`** (`42.6 ms`; `csv 1.25×`) |
| `oxozone` (101) | `1.44×` (`164.4 ms`) | `1.29×` (`149.5 ms`) | `1.33×` (`148.1 ms`) | `1.33×` (`147.8 ms`) | `1.32×` (`141.5 ms`) | `1.33×` (`141.6 ms`) | **`1.31×`** (`145.0 ms`; **-12% ms**) |
| `compress` (46) | `1.34×` (`30.0 ms`) | `1.41×` (`30.8 ms`) | `1.29×` (`28.3 ms`) | `1.29×` (`28.2 ms`) | `1.33×` (`28.4 ms`) | `1.33×` (`27.5 ms`) | **`1.34×`** (`28.6 ms`; `zstd.dec 1.10×`) |
| `bsqlite` (210) | `1.56×` (`62.5 ms`) | `1.43×` (`59.9 ms`) | `1.45×` (`59.6 ms`) | `1.41×` (`57.8 ms`) | `1.43×` (`56.7 ms`) | `1.44×` (`57.1 ms`) | **`1.40×`** (`58.1 ms`; `win_count 1.38×`) |
| **6-App Geomean (vs O3)** | `1.30×` | `1.26×` | `1.27×` | `1.30×`* | **`1.24×`** | **`1.24×`** | **`1.25×`** (`oxo_off 1.25×`) |
| **6-App Geomean (vs thin)** | `1.37×` | `1.28×` | `1.29×` | `1.34×`* | **`1.28×`** | **`1.28×`** | **`1.28×`** *(down from `1.37×`)* |

_*Note: In Wave H3, `bgrep_literal` showed a first-exec AMFI spike (`12.2 ms`); a 7-run warm re-measure confirmed `6.75 ms` vs `9.90 ms` (`0.68×` faster than `clang -O3`). On canonical `bench/bench.py` (`8915443`, 5 runs), `selfhost` improved from `1.30× →` **`1.25×`**, with compute geomean `1.050×` and all-9 geomean `1.070×`._

### Table 1B: Compile + Link Wall Time (8 workers, 785 shards; higher speedup is better)

| App | Shards | `clang -O3` + `ld` | `clang -flto=thin` + `ld` | `oxo --lto off` (speedup) | `oxo --lto thin` (vs O3 / vs thin) |
|---|---:|---:|---:|---:|---:|
| `bsqlite` | 210 | `10,101.7 ms` | `13,548.6 ms` | `1,058.9 ms` (`9.54×`) | `1,208.9 ms` (**`8.36×`** / **`11.21×`**) |
| `bgrep` | 160 | `7,531.8 ms` | `10,263.4 ms` | `640.5 ms` (`11.76×`) | `776.5 ms` (**`9.70×`** / **`13.22×`**) |
| `bjq` | 150 | `6,089.1 ms` | `8,519.7 ms` | `592.1 ms` (`10.28×`) | `657.7 ms` (**`9.26×`** / **`12.95×`**) |
| `bawk2` | 118 | `4,704.0 ms` | `5,538.6 ms` | `463.6 ms` (`10.15×`) | `507.4 ms` (**`9.27×`** / **`10.92×`**) |
| `oxozone` | 101 | `4,060.8 ms` | `4,995.7 ms` | `451.7 ms` (`8.99×`) | `546.0 ms` (**`7.44×`** / **`9.15×`**) |
| `compress` | 46 | `1,859.1 ms` | `2,153.4 ms` | `169.7 ms` (`10.96×`) | `206.1 ms` (**`9.02×`** / **`10.45×`**) |
| **Total / 6-App Geomean** | **785** | **`34.35 s`** | **`45.02 s`** | **`3.38 s` (`10.24×` gm)** | **`3.90 s` (`8.81×` vs O3 / `11.23×` vs thin gm)** |

---

## 2. Mechanisms Built & Verified (All 6 Waves Opus-Audited)

### Classic Floor-Raisers (Waves H1–H3)
1. **Wave H1 (`e751175`) — Terminal Cleanup, Copy Partitioning, Conservative TLS CSE & `UBFX`:**
   - Fixed SCCP `Select` monotonicity + added `run_terminal_const_cleanup` (`allow_if_convert = false`) so constant chains never survive past `max_rounds`.
   - Fixed `expand_small_local_memcpy` alignment partitioner (16B `Option<i64>` partitions cleanly as `1+1+2+4+8` instead of straddling `+8`) + added op-scoped `INST_SAFE_DCE_LOAD` to eliminate dead copy-fragment loads.
   - Added fail-closed local/CFG-flow `Op.TlsAddr` CSE (invalidating across every call for Blood task-migration safety, and tightening `run_licm`): cut `__blood_rt_tls` calls **`-17% to -29%`** (`bsqlite 2,400 → 1,844`, `bjq 3,225 → 2,673`, `bgrep 1,734 → 1,232`, `step_checked 120 → 90`).
   - Added AArch64 masked variable-shift fusion (`0` redundant `and #0x3f`), nested scalar `And` canonicalization, and `UBFM` (`UBFX`) extraction (`2,289` `ubfx` emitted across `bsqlite` + `compress`).
2. **Wave H2 (`f79587e`) — Relational Difference-Constraint BCE & Descriptor-Preserving Call Forwarding:**
   - Extended `run_known_bits_bounds` with a dominator-scoped unsigned difference-constraint graph `Bound(x, y, c) ≡ unsigned(x) <= unsigned(y) + c` in $\mathbb{Z}$ (LIFO undo stack, max depth 4, max 24 edges), `Shl(1, bits)` KnownBits transfer, post-range-check back-narrowing, and Tier-2 single-latch loop-IV monotonicity.
   - Added fail-closed `desc_ro_nocap` shallow-descriptor call summaries across shards (preserving read-only `{ptr, len}` slice descriptors across mutating callees like `seed_match_tables`).
   - **Disassembly win on `zstd::find_sequences_nodict_fast`:** `__blood_trap_bounds*` calls **`41 → 13`** (all 28 hash-table traps eliminated; hot loop `bb12` has **`0` traps**!), and local descriptor `[sp]` reloads **`42 → 0`**.
   - Extended `run_jump_threading` to ignore `Op.Const` and handle small pure `Select` diamonds (`bsqlite::win_push_row` threaded all 5 `phi+select+switch` diamonds; `resume_range_cursor` threaded `bb6`).
   - Upgraded `fuzz/z3_tv.py` with **8 observable-trap relational bounds proofs** + **8 new negative mutation self-tests** (`19/19` total catch rate after I2).
3. **Wave H3 (`6bb5e75`) — Symbolic `verify_alloc`, Remat Economics, `ScratchCache`, & Loop-Boundary Region Splitting:**
   - Built `verify_alloc` (independent backward liveness, frame-area disjointness, Wave E call-save completeness + excess-def-bit rejection, and unified edge-move simulation) + `--verify-alloc` & `--stress-regs N` (`4..=26`), passing on **785/785 macro shards**!
   - Fixed zero-cost `remat_fallback` eviction (`zstd::find_sequences_nodict_fast` dropped **`63 → 9` `movk`**, `0` inside hot loop), enabled rematerializable non-TLS `Op.GlobalAddr`, and boosted tiny single-block temporaries.
   - Added fail-closed 2-slot `ScratchCache` (`x16`/`x17`) with post-emission AArch64 word sanitizer (`brotli::decode_fast_utf8` `[sp]` `221 → 194`, `bawk2::vm_exec_loop` `-10.0%`, `oxozone::emit_block` `-10.7%`).
   - Layered dominance-validated innermost-loop region splitting via sparse `region_ovr_*` overrides (free-reg promotion + cold live-through evacuation) with unified parallel-move `collect_edge_moves`.

### Novel Whole-Program & ML-Guided Bets (Waves I1–I3)
4. **Wave I1 (`a0b9dc0`) — Contract-First Closed-World Calling Conventions ("ABI as a Link-Time Output"):**
   - ThinLTO Step 6.5 assigns pre-codegen register-preservation contracts (`CC_LEAF_NARROW` & `CC_PRESERVE_MOST`, both preserving **`X9..X15` + full 128-bit `Q16..Q27`**) BEFORE parallel Phase 2 codegen — keeping all 785 shards 100% parallel and deterministic.
   - Contracted **6,407 functions** across all 6 apps (`4,791` `CC_LEAF_NARROW` + `1,616` `CC_PRESERVE_MOST`): eliminated 100% of `X9..X15`/`Q16..Q27` caller saves at `CC_PRESERVE_MOST` callsites (`compress` total caller-save `STP`/`LDP` **`-45.5%`**, `zstd::find_sequences_nodict_17` **`1,083 → 837` insns** with `0` extra prologue saves in `extend_match_tail`!).
   - Built a zero-trust emitted-machine-code decoder (`verify_cc_contract_machine_code`) with entry-SP delta tracking, jump-table `BR` validation, and `Func`/`Sig` consistency checks across all 785 shards.
5. **Wave I2 (`7dc6b08`) — Call-Slot Forwarding + Consumer-Driven Whole-Program Aggregate Specialization:**
   - `run_call_slot_opt` elided **951 `sret %tmp -> memcpy(%dst, %tmp, N)` copies** across the 6 apps (`306` in `bsqlite`, `259` in `bgrep`, `161` in `bawk2`, `146` in `bjq`).
   - Consumer-driven byte-demand analysis + private clone synthesis projected **28 producers + 7 consumers across 45 callsites** (`3,670B` avoided) without inlining — turning `bsqlite::win_row_view` (`208B` `RowView`) → `RowView.buf` (`16B` `[96, 112)`) into `win_row_view$proj_o96p_o104i64` (**0 stack frame, 0 stores, 0 spills**, returning `(X0, X1)` while preserving all 5 bounds traps) and `RowView.buf$proj_p1_o96p_o104i64` (**20 insns, 0 stack frame, 0 loads**)!
   - Added a fail-closed Pre-Phase-2 Plan Gate recounting surviving direct callsites across all shards (`785/785` shards PASS).
6. **Wave I3 (`8915443`) — Deterministic Q10 Neural Branch-Hotness Policy ("Zero-Profile PGO"):**
   - Harvested **1.27 billion real dynamic branch executions** across **25,709 executed branches** from all 6 Blood apps via `--instrument-branches` + `ml/prof_runtime.c`.
   - Trained a compact pure-integer Q10 fixed-point `28 → 32 → 16 → 1` MLP (`~2.9 KB` of `i16` weights embedded directly in `ml_policy.blood`, `<1 µs`, `0` LSB parity error vs Python, **zero external runtime**, 100% deterministic for 3-stage bit-exact self-hosting!).
   - **Strict 6-Fold Leave-One-App-Out Cross-Validation** (every app evaluated completely unseen; full report in [`ml/loao_cv_report.txt`](../ml/loao_cv_report.txt)):
     - **All executed branches (25,709):** Brier `0.1353 →` **`0.1080` (-20.2%)**, accuracy `73.2% →` **`80.9%` (+7.7pp)**, high-confidence cold precision **`95.2%`** (37.7% coverage) vs. Wu-Larus baseline — winning on **6/6 unseen apps**!
     - **Active non-static-cold branches (17,275):** Brier `0.1837 →` **`0.1469` (-20.0%)**, accuracy `62.7% →` **`73.7%` (+11.0pp)**, high-confidence cold precision **`87.8%`**.
   - **Honest interleaved A/B runtime ablation (`--no-ml-branch` vs `--ml-branch`, 9 runs):** `-0.42%` geomean across 6 apps (`bawk2 -1.80%`, `bsqlite -1.33%`, `bgrep_regex -2.46%`, `compress -0.32%`, `oxozone -0.11%`) at `+4.1%` ThinLTO / `+0.2%` `--lto off` compile-wall delta — confirming Apple Silicon's hardware TAGE predictor hides most pure layout gains while establishing the Q10 deterministic MLP infrastructure for future high-ceiling policies (regalloc eviction & ThinLTO inlining).

---

## 3. Final End-to-End Correctness Gates (`8915443`)

- **Native & `FileCheck`-style Tests:** **196 / 196 PASS** (`blood check && blood test --release --engine native`).
- **5-Mode Dual-Poisoned Differential Fuzzer (`fuzz/diff_fuzz.py`):** **200 / 200 PASS** (`20.2s` wall, `--verify-alloc` + `--stress-regs 6` + dual `0x55`/`0xAA` poisoning + strict codesign) + **153 / 153 (100.0%)** 785-shard corpus signature coverage.
- **Alive2-Style Z3 SMT Translation Validator (`fuzz/z3_tv.py`):** **157 / 159 PROVED (`UNSAT`)**, 0 counterexamples, 0 errors (`28/28` scalar, **`8/8` observable-trap relational bounds**, `12/12` vector, `6/6` bounded loops, `78/80` random scalar, `25/25` random vector), **19 / 19 (100.0%)** negative mutation self-tests caught.
- **Fresh 140-Shard 3-Stage Bit-Exact Zero-`ld` Signed Self-Host (incl. `ml_policy.blood`):**
  - `Stage 1 == Stage 2 == Stage 3` SHA-256: `dab7cddb85db35a199299555497b6463aef1e6c679f47cc23ca63991e7b9ae9a` (`codesign --verify --strict` OK).
  - Stage 1 (with `--verify-alloc`!): **`721.8 ms` wall** (`direct_exe = 12.9 ms`); 100% self-hosted Stage 3: **`925.7 ms` wall** (`1.28×` vs LLVM-built Stage 1).
