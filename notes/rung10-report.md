# Rung 10 Report — Bets 4–6: Guarded `Param` LICM & Loop `SlotAddr` Promotion, Counted Mixed-Width NEON Vectorizer, & Windowed M4-Safe `LDP`/`STP` + Post-Index Codegen

**Date:** 2026-12-31  
**Status:** Complete — `08910fc..3404a60` shipped; final interleaved `rung10-final` 6-app macro (`6/6` EXACT) and 4-app untouched holdout (`4/4` EXACT) checkpoints recorded (`docs/assets/*.png` and `README.md` auto-synced).  
**Hardware:** Apple M4 Mac mini (`10` cores: 4P+6E, `16 GB` RAM, `arm64-apple-darwin`, Apple Clang `21.0.0`, Blood `0.0.26`)  
**Evaluation Discipline:** All Rung 10 changes were gated by 5-seed post-alignment interleaved `/usr/bin/time -l` measurements via [`bench/ab_layout.py`](../bench/ab_layout.py) (`--layout-seed 1..5`, `mean ± SE`) and verified at close via interleaved 5-run [`bench/macro_bench.py`](../bench/macro_bench.py) and strictly black-box [`bench/holdout_bench.py`](../bench/holdout_bench.py) under `/tmp/macmini-compute.lock` (`--exclusive`).

---

## 1. Recorded Checkpoints (Rung 7 → Rung 8 → Rung 9 → Final Interleaved Rung 10)

### Table 1A: 6-App Macro Suite (`runs/macro_index.jsonl`, 824 Shards, `oxo --lto thin` vs. `clang -flto=thin`)

| App (Shards) | Rung 7 Clean (`ef6e361`) | Rung 8 Final (`895cfe8`) | Rung 9 Final (`865059e`) | **Rung 10 Final (`rung10-final`, `3404a60`)** | Delta vs. Rung 9 / Rung 7 | Compile+Link Wall (`rung10-final`) |
|---|---:|---:|---:|---:|---:|---:|
| `bgrep` (160) | `0.9751×` | `0.9927×` | `0.9464×` | **`0.9531×`** *(literal `0.91×`, regex `1.00×`)* | `+0.7%` / `-2.3%` | `758.4 ms` (`9.14×`) |
| `bjq` (150) | `1.1640×` | `1.0760×` | `1.0526×` | **`1.0375×`** *(array `1.02×`, ndjson `1.05×`)* | `-1.4%` / `-10.9%` | `686.7 ms` (`8.61×`) |
| `bawk2` (118) | `1.1843×` | `1.1467×` | `1.0790×` | **`1.0595×`** *(tsv `1.02×`, csv `1.10×`)* | `-1.8%` / `-10.5%` | `508.7 ms` (`8.91×`) |
| `compress` (46) | `1.2492×` | `1.1616×` | `1.1623×` | **`1.0944×`** *(zstd.enc `1.00×`, zstd.dec `1.08×`, gzip.bin `1.26×`)* | **`-5.8%`** / **`-12.4%`** | `199.7 ms` (`9.16×`) |
| `oxozone` (140) | `1.3055×` | `1.2742×` | `1.3057×` | **`1.2385×`** *(`1.20×` vs O3; `clang_thin` `0.97×`)* | **`-5.1%`** / **`-5.1%`** | `618.4 ms` (`8.97×`) |
| `bsqlite` (210) | `1.3871×` | `1.4312×` | `1.2958×` | **`1.2771×`** *(`1.19×` vs O3; off `1.24×`)* | `-1.4%` / `-7.9%` | `1,197.4 ms` (`8.25×`) |
| **6-App Runtime Geomean** | `1.2037×` | `1.1722×` | `1.1329×` | **`1.1043×`** *(**`1.0893×`** vs O3!)* | **`-2.5%`** / **`-8.3%`** | — |
| **Compile+Link Wall (vs `34.63 s`)** | `3.91 s` (`8.89×`) | `3.95 s` (`8.79×`) | `3.97 s` (`8.83×`) | **`3.97 s` (`8.84×` gm)** *(off: `4.15 s`, `7.25×`)* | `-1.2 ms` (`-0.0%`) | `3,969.3 ms` total |

*Notes: `6/6` EXACT stdout/checksum parity. Every single non-leading app improved vs. Rung 9: `compress` dropped **`-5.8%`** (`1.1623× → 1.0944×`, with `zstd.encode.bvr` hitting **`1.00×`** parity vs. `clang -flto=thin` and `gzip.encode.binary` dropping to `1.26×`), `oxozone` dropped **`-5.1%`** (`1.3057× → 1.2385×`), `bawk2` dropped `-1.8%` (`1.0595×`), `bjq` dropped `-1.4%` (`1.0375×`), and `bsqlite` dropped `-1.4%` (`1.2771×`), while `bgrep` stayed decisively faster than Clang (`0.9531×`). Four of six macro apps are now `< 1.10×` (`bgrep 0.95×`, `bjq 1.04×`, `bawk2 1.06×`, `compress 1.09×`), and total compile+link wall held completely flat at **`3.97 s`** (`-1.2 ms` vs. Rung 9, well under the `4.08 s` budget).*

### Table 1B: 4-App Untouched Holdout Suite (`runs/holdout_index.jsonl`, 234 Shards, Black-Box Only)

| App (Shards) | Rung 7 (`ad62ce9`) | Rung 8 Final (`895cfe8`) | Rung 9 Final (`865059e`) | **Rung 10 Final (`rung10-final`, `3404a60`)** | Delta vs. Rung 9 / Rung 7 | Compile+Link Wall (`rung10-final`) |
|---|---:|---:|---:|---:|---:|---:|
| `bsort` (55) | `1.1223×` | `1.1637×` | `1.1546×` | **`1.1552×`** *(`1.14×` vs O3; lines `1.11×`, nums `1.20×`)* | `+0.1%` / `+2.9%` | `184.7 ms` (`9.82×`) |
| `bmd` (57) | `1.2754×` | `1.2524×` | `1.2363×` | **`1.2180×`** *(`1.22×` vs O3)* | **`-1.5%`** / **`-4.5%`** | `192.1 ms` (`10.00×`) |
| `bdiff` (56) | `1.2733×` | `1.2402×` | `1.2221×` | **`1.2266×`** *(`1.23×` vs O3)* | `+0.4%` / `-3.7%` | `256.6 ms` (`8.93×`) |
| `btoml` (66) | `1.2496×` | `1.2237×` | `1.2243×` | **`1.2383×`** *(`1.19×` vs O3; off `1.17×`)* | `+1.1%` / `-0.9%` | `241.4 ms` (`11.10×`) |
| **4-App Runtime Geomean** | `1.2285×` | `1.2195×` | `1.2089×` | **`1.2091×`** *(`1.1929×` vs O3)* | `+0.0%` / **`-1.6%`** | — |
| **Compile+Link Wall (vs `8.70 s`)** | `0.87 s` (`9.97×`) | `0.87 s` (`9.95×`) | `0.92 s` (`9.44×`) | **`0.87 s` (`9.93×` gm)** *(off: `0.94 s`, `8.55×`)* | **`-44.3 ms`** (`-4.8%`) | `874.8 ms` total |
| **Holdout / Macro Generalization Ratio** | `1.021×` | `1.040×` | `1.067×` | **`1.095×`** *(`1.2091 / 1.1043`)* | — | — |

*Notes: `4/4` EXACT stdout/checksum parity, strictly black-box (zero profiling, disassembly, or IR inspection). `bmd` improved `-1.5%` (`1.2363× → 1.2180×`) and holdout compile+link wall recovered `-44.3 ms` back to **`0.87 s` (`9.93×` speedup)**, while overall holdout thin geomean held flat (`1.2089× → 1.2091×`, `1.1929×` vs O3). Because Rung 10's largest macro jumps came from `compress`'s counted mixed-width NEON vectorization (`-5.8%`) and `oxozone`'s `Param` deref LICM (`-5.1%`), the holdout-to-macro ratio widened slightly (`1.067× → 1.095×`). That is a clear signal for Rung 11: broad, non-workload-specific wins (register allocation, scalar loop/memory optimization, ThinLTO/SROA, and general AArch64 codegen) are what will pull **both** `bsqlite`/`oxozone` and the untouched holdout apps down in lockstep.*

---

## 2. Shipped Rung 10 Commits (`08910fc..3404a60`)

| Commit | Bet / Scope | Changes & Measured Impact |
|---|---|---|
| `08910fc` | **Bet 4: Guarded `Param` `dereferenceable` LICM + Loop-Scoped `SlotAddr` Promotion + Hammock GVN / Switch `KnownBits`** | Fixed `collect_dom_derefs` to walk `cfg.idom[b]` rather than single-predecessor chains and enabled guarded `Param` `dereferenceable` / `noalias+nocapture` load hoisting past non-freeing calls (hoisting `&fwd` in `oxozone.compact_func`); added flat-SoA loop-scoped `SlotAddr` scalar promotion inside `run_licm` for allocas escaping only after the loop (promoting `perm.{ptr,len,cap}` in `bsqlite.finish_windows`); added hammock GVN load/tag forwarding and `Switch` case `KnownBits` propagation with expanded Z3 SMT proofs (`fuzz/z3_tv.py`). |
| `a17b415` | **Workflow Docs** | Documented linear-history rebase preference in [`AGENTS.md`](../AGENTS.md). |
| `4756644` | **Bet 5: Counted Mixed-Width NEON Loop Vectorizer + Immediate Shift/MinMax Emitters** | Generalized `run_vectorize_f64_2x` into flat-SoA `run_vectorize_counted_neon` supporting mixed-width `u8`/`u16`/`u32`/`f32`/`f64` counted innermost loops (`zext`/`trunc`/`uitofp`/`sitofp`/`bitcast`/`select`/`min`/`max`, pairwise widening `USHLL`/`UCVTF.4S`, immediate vector shifts & `SMIN`/`SMAX`/`UMIN`/`UMAX` emitters in `src/aarch64_enc.blood` + `src/codegen_a64.blood`) with runtime overlap guards and scalar tail epilogues. Vectorized **`81` functions** across the macro corpus, driving **`gzip.encode` `-11.4%`** and cutting `compress` from `1.1623× → 1.0944×` (`-5.8%`). Logged our 2nd pre-ship automated guardrail catch in [`runs/guardrail_catches.jsonl`](../runs/guardrail_catches.jsonl) (`--verify-each` caught `INST_V128_F32` flag bit set on vector `Op.SIToFP`/`UIToFP` in `compress @plan_lay_out` before commit). |
| `3404a60` | **Bet 6: Windowed M4-Safe `LDP`/`STP` Pairing, Post-Index Addressing, & `CSINC`/`FMOV`/`SUBS` Peepholes** | Added a windowed post-emit AArch64 combiner in `src/codegen_a64.blood` + encoders in `src/aarch64_enc.blood` for adjacent/windowed `[sp]` spill/reload and struct-field `LDR`/`STR` → `LDP`/`STP` pairing (preserving Apple M4 STLF narrow-store overlap safety), post-index `LDR`/`STR [xN], #imm` address-update folding, and `CSINC`/`FMOV w, s`/`SUBS` peepholes. Eliminated **`-28.5k` static instructions** across the 824-shard macro corpus and delivered broad backend instruction reductions across `oxozone`, `bsqlite`, `bawk2`, `bjq`, and `bmd` at zero compile-wall regression (`3.97 s` total). |

### Verification Stack at Rung 10 Close (`3404a60`)
- **Native unit, `FileCheck`, and clang-differential tests:** **`358 / 358`** (`+10` vs. Rung 9)
- **Op×Type differential matrix (`fuzz/op_type_matrix.py`):** **`1,074`** cases (dual `0x55`/`0xAA` poisoning)
- **Z3 SMT translation validation (`fuzz/z3_tv.py`):** **`167 / 173` `UNSAT`** (0 counterexamples), **`30 / 30`** mutation catch (`+7` proofs / `+3` mutation tests vs. Rung 9)
- **Guardrail ledger (`runs/guardrail_catches.jsonl`):** 2 real pre-ship bugs caught automatically (`verify_cc_contract_machine_code` in Rung 9; `--verify-each` in Rung 10)
- **3-Stage Bit-Exact Signed Self-Hosting:** `Stage 1 == Stage 2 == Stage 3` identical signed ARM64 executable (`codesign --verify --strict` OK)

---

## 3. Residual Gap Breakdown & Handoff into Rung 11 (Path from `1.1043×` to `<= 1.00×`)

Rungs 9 and 10 executed all **6 bets** from [`notes/llvm-delta-map.md`](llvm-delta-map.md), cutting the 6-app macro geomean from **`1.2037×` (Rung 7) → `1.1722×` (Rung 8) → `1.1329×` (Rung 9) → `1.1043×` (Rung 10)** vs. `clang -flto=thin` (**`1.0893×`** vs. `clang -O3`) while keeping compile+link wall completely flat at **`3.97 s` (`8.84×` speedup)** across 824 shards.

The remaining **`+10.43pp`** macro gap is now **heavily concentrated in just two apps** — while the untouched holdout suite (`1.2091×`, `1.095×` holdout/macro) shows where general compiler quality still lags LLVM:

| Residual Bucket | Current Standing (`rung10-final`) | Where the Remaining Gap Lives | Primary Rung 11 Levers |
|---|---:|---|---|
| **1. `bsqlite` (210 shards)** | **`1.2771×`** *(`1.19×` vs O3)* | Broadly `+21%..+38%` across all 9 SQL/window queries (`range_scan_1k 1.38×`, `group_by_agg 1.38×`, window queries `1.21×..1.31×`); `clang_thin` beats `clang -O3` by `-7%`. | Fresh `/usr/bin/sample` + `llvm-objdump` delta vs. `clang -flto=thin` on post-Bet-4/6 `bsqlite`: remaining dead `blood_drop_t` / aggregate-tag propagation across CFG joins, cross-shard ThinLTO inlining & post-inline micro-SROA/DCE, and hot-loop register pressure / spill splitting. |
| **2. `oxozone` (140 shards)** | **`1.2385×`** *(`1.20×` vs O3)* | Compiler self-host (`compact_func`, `run_dom_gvn_peephole_forward`, `allocate_func`, `emit_block`): high live-variable pressure across switch/loop-heavy functions, bulk zero/copy loops, and non-local load redundancy. | Selective live-range splitting across call-free inner chains (extending H3c sparse overrides per [`llvm-delta-map.md §4`](llvm-delta-map.md#4-backend-experiments-to-revisit)), remaining cross-join Load PRE / alias precision, and bulk 16B NEON zero/copy lowering. |
| **3. `compress` (46 shards)** | **`1.0944×`** | `zstd.encode` is already **`1.00×`** and `zstd.decode` **`1.08×`**; remaining gap is `gzip.encode.{binary 1.26×, text 1.39×, random 1.47×}` and `brotli.decode 1.26×`. | Inspect remaining non-vectorized `gzip.encode` hot loops (hash-chain/match-finder & bit-writer loops) and `brotli.decode` switch/bitstream dispatch. |
| **4. Near-Parity Trio (`bgrep`, `bjq`, `bawk2`)** | **`0.95× / 1.04× / 1.06×`** | Only `bawk2/csv` (`1.10×`) and `bjq/ndjson` (`1.05×`) sit meaningfully above `1.02×`; `bgrep` beats Clang (`0.95×`). | General backend improvements (spill/reload reduction, post-RA scheduling / operand constraints, multi-way `CCMP` chains) will push `bjq` and `bawk2` to `<= 1.00×` without app-specific hacks. |
| **5. Untouched Holdout Generalization** | **`1.2091×`** *(`1.095×` vs macro)* | `bsort 1.16×`, `bmd 1.22×`, `bdiff 1.23×`, `btoml 1.24×` (strictly black-box). Notably `btoml` runs `1.17×` `--lto off` vs `1.19×` `--lto thin` (vs O3). | Prioritize **general** middle-end, ThinLTO cost-model (including ML-guided or cleaner per-caller clone/inlining economics so `--lto thin` never regresses vs `--lto off`), and regalloc/splitting improvements — then re-verify holdout convergence at the Rung 11 checkpoint. |

### Recommended First Step for Rung 11
Before writing any Rung 11 pass, re-run a fresh post-`3404a60` profile + side-by-side `llvm-objdump` disassembly sweep on **`bsqlite`**, **`oxozone`**, and **`compress/gzip`** (and check whether a refreshed `HYB_LLVM_OPT` split is warranted now that `1.20× → 1.10×` has absorbed the original Rung 9–10 map), then synthesize the next 3–4 general bets with Fable/Astra while guarding the **`<= 4.08 s`** compile+link wall ceiling (`3.97 s` today, `~110 ms` headroom).
