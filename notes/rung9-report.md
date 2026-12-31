# Rung 9 Report — Interleaved Benchmarks, LLVM Architectural Delta Map, `OptAnalysisCache`, & Bets 1–3 (Loop Layout, ThinLTO Fixes, Shrink-Wrapping)

**Date:** 2026-12-31  
**Status:** Complete — `eb50466..865059e` shipped; final interleaved `rung9-final` 6-app macro (`6/6` EXACT) and 4-app untouched holdout (`4/4` EXACT) checkpoints recorded (`docs/assets/*.png` and `README.md` auto-synced).  
**Hardware:** Apple M4 Mac mini (`10` cores: 4P+6E, `16 GB` RAM, `arm64-apple-darwin`, Apple Clang `21.0.0`, Blood `0.0.26`)  
**Evaluation Discipline:** All Rung 9 performance changes were gated by 5-seed post-alignment interleaved `/usr/bin/time -l` measurements via [`bench/ab_layout.py`](../bench/ab_layout.py) (`--layout-seed 1..5`, `mean ± SE`), and both [`bench/macro_bench.py`](../bench/macro_bench.py) and [`bench/holdout_bench.py`](../bench/holdout_bench.py) were upgraded (`6e90cd4`) to **interleave rounds across modes** (`clang_o3`, `clang_thin`, `oxo_off`, `oxo_thin`) under `/tmp/macmini-compute.lock` (`--exclusive`).

---

## 1. Recorded Checkpoints (Rung 7 → Rung 8 → Final Interleaved Rung 9)

### Table 1A: 6-App Macro Suite (`runs/macro_index.jsonl`, 824 Shards, `oxo --lto thin` vs. `clang -flto=thin`)

| App (Shards) | Rung 7 Clean (`wave-j3-2-clean`, `ef6e361`) | Rung 8 Final (`rung8-final`, `895cfe8`) | **Rung 9 Final (`rung9-final`, `865059e`)** | Delta vs. Rung 8 / Rung 7 | Compile+Link Wall (`rung9-final`) |
|---|---:|---:|---:|---:|---:|
| `bgrep` (160) | `0.9751×` | `0.9927×` | **`0.9464×`** *(faster; literal `0.88×`)* | `-4.7%` / `-2.9%` | `762.3 ms` (`9.09×`) |
| `bjq` (150) | `1.1640×` | `1.0760×` | **`1.0526×`** *(`1.04×` vs O3)* | `-2.2%` / `-9.6%` | `685.7 ms` (`8.63×`) |
| `bawk2` (118) | `1.1843×` | `1.1467×` | **`1.0790×`** *(tsv `1.03×`, csv `1.13×`)* | `-5.9%` / `-8.9%` | `512.7 ms` (`8.84×`) |
| `compress` (46) | `1.2492×` | `1.1616×` | **`1.1623×`** *(zstd.enc `1.01×`, zstd.dec `1.09×`)* | `+0.1%` / `-7.0%` | `199.0 ms` (`9.19×`) |
| `bsqlite` (210) | `1.3871×` | `1.4312×` | **`1.2958×`** *(`1.20×` vs O3; off `1.28×`)* | **`-9.5%`** / `-6.6%` | `1,191.5 ms` (`8.29×`) |
| `oxozone` (140) | `1.3055×` | `1.2742×` | **`1.3057×`** *(`1.10×` vs O3; `clang_thin` `0.84×`)* | `+2.5%` / `+0.0%` | `619.3 ms` (`8.96×`) |
| **6-App Runtime Geomean** | `1.2037×` | `1.1722×` | **`1.1329×`** *(**`1.0898×`** vs O3!)* | **`-3.4%`** / **`-5.9%`** | — |
| **Compile+Link Wall (vs `34.63 s`)** | `3.91 s` (`8.89×`) | `3.95 s` (`8.79×`) | **`3.97 s` (`8.83×` gm)** *(off: `4.90 s`, `6.48×`)* | `+15.6 ms` (`+0.4%`) | `3,970.5 ms` total |

*Notes: `6/6` EXACT stdout/checksum parity. `bsqlite` flipped from regressing under `--lto thin` (`1.4312×`, slower than `--lto off`) to cleanly beating `--lto off` (`47.91 ms` thin vs. `51.07 ms` off, **`-9.5%`** vs. Rung 8). `bawk2/csv` dropped from `1.24×` to **`1.13×`** (`bawk2` overall **`1.0790×`**). On `oxozone`, `oxo_thin` improved sharply against `clang -O3` (`1.2371× → 1.0968×`), while interleaved measurement showed `clang -flto=thin` running at `0.84×` of `clang -O3`.*

### Table 1B: 4-App Untouched Holdout Suite (`runs/holdout_index.jsonl`, 234 Shards, Black-Box Only)

| App (Shards) | Rung 7 (`wave-j3-2`, `ad62ce9`) | Rung 8 Final (`rung8-final`, `895cfe8`) | **Rung 9 Final (`rung9-final`, `865059e`)** | Delta vs. Rung 8 / Rung 7 | Compile+Link Wall (`rung9-final`) |
|---|---:|---:|---:|---:|---:|
| `bsort` (55) | `1.1223×` | `1.1637×` | **`1.1546×`** *(`1.15×` vs O3)* | `-0.8%` / `+2.9%` | `182.7 ms` (`9.93×`) |
| `bdiff` (56) | `1.2733×` | `1.2402×` | **`1.2221×`** *(`1.22×` vs O3)* | `-1.5%` / `-4.0%` | `260.0 ms` (`8.81×`) |
| `bmd` (57) | `1.2754×` | `1.2524×` | **`1.2363×`** *(`1.22×` vs O3)* | `-1.3%` / `-3.1%` | `229.0 ms` (`8.38×`) |
| `btoml` (66) | `1.2496×` | `1.2237×` | **`1.2243×`** *(`1.18×` vs O3)* | `+0.0%` / `-2.0%` | `247.3 ms` (`10.83×`) |
| **4-App Runtime Geomean** | `1.2285×` | `1.2195×` | **`1.2089×`** *(`1.1939×` vs O3)* | **`-0.9%`** / **`-1.6%`** | — |
| **Compile+Link Wall (vs `8.70 s`)** | `0.87 s` (`9.97×`) | `0.87 s` (`9.95×`) | **`0.92 s` (`9.44×` gm)** *(off: `0.97 s`, `8.29×`)* | `+46.2 ms` (`+5.3%`) | `919.1 ms` total |
| **Holdout / Macro Generalization Ratio** | `1.021×` | `1.040×` | **`1.067×`** *(`1.2089 / 1.1329`; 3/4 apps improved, 1 flat)* | — | — |

---

## 2. Shipped Rung 9 Commits (`eb50466..865059e`)

| Commit | Scope | Changes & Measured Impact |
|---|---|---|
| `eb50466` | **Audit Closure (`AUD-041`) + Signed Range Check** | Fixed `llvm.fptosi.sat` / `llvm.fptoui.sat` OOB trap on forward-referenced SSA operands (`AUD-041` in `runs/audit_index.jsonl`, verified via `fuzz/metamorphic_test.py` `reorder_blocks` + all-intrinsics forward-ref tests). Added middle-end unsigned sub-compare → signed range-check folding with Z3 SMT proofs. |
| `0a96bb1` | **Backend Regalloc** | Fixed hot-spine call-crossing cost accounting in linear scan and added Phi spill-slot coalescing to cut redundant edge stack traffic. |
| `799d557` | **Switch / Branch & Phi GVN** | Inverted final Switch cascade branch for tighter fallthrough, added selective `TBZ`/`TBNZ` range relaxation, and added identical-Phi GVN deduplication with Z3 SMT proofs. |
| `6e90cd4` | **Measurement & Architecture Map** | Upgraded `bench/macro_bench.py` and `bench/holdout_bench.py` to interleave rounds across modes; added the 6-app hybrid middle-end vs. backend LLVM architectural delta map ([`notes/llvm-delta-map.md`](llvm-delta-map.md)) decomposing the post-`799d557` gap into ~55–65% middle-end / ~35–45% backend and defining the 6-bet roadmap to `<= 1.00×`. |
| `915b82d` | **Bet 1: Loop Layout + Guarded SIMD + Bool Phi** | Loop-aware hot-body placement (sinking rare intra-loop match/exit blocks after the latch for 1-taken-branch scan loops), guarded pre-LICM SIMD rotation (preventing SIMD setup hoisting above `< 32B` fast-path guards), and `phi i8 -> i1` boolean narrowing with Z3 proofs. Primary driver of `bawk2/csv` `1.24× → 1.13×` (`bawk2` `1.147× → 1.079×`). |
| `e6a1d39` | **Compile-Time Clawback (`OptAnalysisCache`)** | Added lazy per-function CFG/dominator/loop `OptAnalysisCache` in `src/opt_mid.blood`: clawed back **`-220 ms` thin / `-358 ms` off** across the 824 macro shards with **12/12 SHA-256 bit-exact** binaries, offsetting the compile-time cost of Rung 9's new optimizations and keeping total macro compile+link wall at `3.97 s` (`8.83×`). |
| `238da7d` | **Bet 2: ThinLTO Inlining & Budget Fixes** | Fixed ThinLTO `AvailableExternally` body-drop + ML-cold rejection cascade (`bsqlite.record_prefix_fast` / `Vec.clear`), enabled single-caller `Linkage.Hidden` inlining, and replaced global clone-budget starvation with per-caller growth budgets + lifted `alwaysinline` fanout cliffs. Primary driver of `bsqlite` `1.431× → 1.296×` (`-9.5%`), `bgrep` `0.993× → 0.946×`, and `bjq` `1.076× → 1.053×`. |
| `865059e` | **Bet 3: Fast-Path Shrink-Wrapping + Free-GPR Reload Reuse** | Implemented entry fast-path shrink-wrapping (deferring CSR `STP`/`LDP` saves past fast-path early returns) and intra-block free-GPR spill reload reuse in `src/codegen_a64.blood`. Logged Oxozone's **first automated pre-ship guardrail catch** in [`runs/guardrail_catches.jsonl`](../runs/guardrail_catches.jsonl): `verify_cc_contract_machine_code` caught a shrink-wrapped `CC_LEAF_NARROW` function (`bsqlite` `0073-shard_145.ll @verify_seek_leaf_wide`) whose leading fast-path `MOVN X17` constant advanced `cc_track_step_addr` to `p_end=1` with `sp_delta=0`, bypassing `p_end==0` shrink-wrap prologue detection — fixed cleanly before shipping. |

### Verification Stack at Rung 9 Close (`865059e`)
- **Native unit, `FileCheck`, and clang-differential tests:** **`348 / 348`** (`+20` vs. Rung 8)
- **Op×Type differential matrix (`fuzz/op_type_matrix.py`):** **`1,074`** cases (dual `0x55`/`0xAA` poisoning)
- **Z3 SMT translation validation (`fuzz/z3_tv.py`):** **`160 / 166` `UNSAT`** (0 counterexamples), **`27 / 27`** mutation catch (`+14` proofs / `+2` mutation tests vs. Rung 8)
- **Guardrail ledger (`runs/guardrail_catches.jsonl`):** 1 real pre-ship machine-code contract bug caught and closed before commit

---

## 3. Handoff into Rung 10: Bets 4–6 Toward `<= 1.00×`

Rung 9 executed **Bets 1–3** from [`notes/llvm-delta-map.md`](llvm-delta-map.md) and moved the 6-app macro geomean from **`1.1722× → 1.1329×`** vs. `clang -flto=thin` (**`1.0898×`** vs. `clang -O3`!) and the 4-app untouched holdout geomean from **`1.2195× → 1.2089×`**, while holding total macro compile+link wall flat at **`3.97 s` (`8.83×`)**.

Three workloads are already at or within striking distance of parity (`bgrep 0.95×`, `bjq 1.05×`, `bawk2 1.08×`), leaving **Bets 4–6** squarely targeting the remaining three apps (`compress 1.16×`, `bsqlite 1.30×`, `oxozone 1.31×`) and broad holdout generalization (`1.21×`):

1. **Bet 4 — Guarded `Param` `dereferenceable` LICM + Loop-Scoped Non-Escaping `SlotAddr` Promotion + Tag-Known Dead-Drop Elimination** *(Targets: `oxozone`, `bsqlite`, `bjq`, holdout)*:
   - Fix `collect_dom_derefs` to walk `cfg.idom[b]` rather than single-predecessor chains and allow `noalias+nocapture` / caller-owned `Param` loads past non-freeing opaque calls (hoists `&fwd` in `oxozone.compact_func`).
   - Add a flat-SoA loop-scoped `SlotAddr` scalar promoter inside `run_licm` for allocas that only escape *after* the loop (promotes `perm.{ptr,len,cap}` in `bsqlite.finish_windows`).
   - Add local aggregate-field tag store-forwarding across joins to eliminate dead `blood_drop_t` calls.
2. **Bet 5 — Counted Mixed-Width NEON Loop Vectorizer (`u8`/`u16`/`u32`/`f32`/`f64`, 4×/8×)** *(Targets: `compress` `1.16×` where `gzip.encode.*` sits at `1.45×–1.56×`, plus `oxozone` bulk zero/copy loops)*:
   - Generalize `run_vectorize_f64_2x` into a clean flat-SoA `run_vectorize_counted_neon` supporting `zext`/`trunc`/`uitofp`/`sitofp`/`bitcast`/`select`/`min`/`max` + pairwise widening `ushll`/`ucvtf.4s` with `n >= VF` runtime overlap guards and scalar tail epilogues, plus 16B NEON lowering for small constant-count zero/copy loops.
3. **Bet 6 — General Post-RA `LDP`/`STP` Pairing + Post-Index Addressing + `CSINC`/`FMOV` Peepholes** *(Targets: all 6 macro apps + all 4 untouched holdout apps)*:
   - Single linear-pass post-emit AArch64 combiner for adjacent `[sp]` spill/reload & struct-field `ldr`/`str` → `ldp`/`stp` pairing (respecting M4 STLF narrow-store overlap guards), post-index `ldr/str [xN], #imm` folding, and `CSINC`/`CSET`/`FMOV w, s` peepholes to close the remaining backend retired-instruction gap.
4. **Deferred Backend Experiments (see [`notes/llvm-delta-map.md §4`](llvm-delta-map.md#4-backend-experiments-to-revisit)):** Selective live-range splitting (extending H3c sparse overrides across single-entry call-free chains) and lightweight on-demand machine operand constraints on `OxoIR`, evaluated strictly by cycle gain per added compile millisecond against compile-wall (`<= 4.08 s`) and peak-RSS budgets.
