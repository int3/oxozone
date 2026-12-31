# Rung 11 Report — Bets 1–4: Fast `UMulOvf`/`MADD`/`PMULL2` & Per-Callsite TCO, Lockstep-IV Phi Unification & Call-Save Span Merging, ThinLTO Multi-Site Inliner Rebalancing, & Closed-World IPA `readonly`/`nocapture` + Predicated-Diamond/MinMax NEON Vectorization

**Date:** 2026-12-31  
**Status:** Complete — `9a4fbef..de08abe` shipped; final interleaved `rung11-final` 6-app macro (`6/6` EXACT) and 4-app untouched holdout (`4/4` EXACT) checkpoints recorded (`docs/assets/*.png` and `README.md` auto-synced).  
**Hardware:** Apple M4 Mac mini (`10` cores: 4P+6E, `16 GB` RAM, `arm64-apple-darwin`, Apple Clang `21.0.0`, Blood `0.0.26`)  
**Evaluation Discipline:** All Rung 11 changes were gated by 5-seed post-alignment interleaved `/usr/bin/time -l` measurements via [`bench/ab_layout.py`](../bench/ab_layout.py) (`--layout-seed 1..5`, `mean ± SE`) and verified at close via interleaved 5-run [`bench/macro_bench.py`](../bench/macro_bench.py) and strictly black-box [`bench/holdout_bench.py`](../bench/holdout_bench.py) under `/tmp/macmini-compute.lock` (`--exclusive`).

---

## 1. Recorded Checkpoints (Rung 7 → Rung 9 → Rung 10 → Final Interleaved Rung 11)

### Table 1A: 6-App Macro Suite (`runs/macro_index.jsonl`, 824 Shards, `oxo --lto thin` vs. `clang -flto=thin`)

| App (Shards) | Rung 7 Clean (`ef6e361`) | Rung 9 Final (`865059e`) | Rung 10 Final (`3404a60`) | **Rung 11 Final (`rung11-final`, `de08abe`)** | Delta vs. Rung 10 / Rung 7 | Compile+Link Wall (`rung11-final`) |
|---|---:|---:|---:|---:|---:|---:|
| `bgrep` (160) | `0.9751×` | `0.9464×` | `0.9531×` | **`0.9524×`** *(`0.94×` vs O3; literal `0.91×`, regex `1.00×`)* | `-0.1%` / `-2.3%` | `758.8 ms` (`9.14×`) |
| `bjq` (150) | `1.1640×` | `1.0526×` | `1.0375×` | **`1.0294×`** *(`1.02×` vs O3; array `1.02×`, ndjson `1.04×`)* | `-0.8%` / `-11.6%` | `717.3 ms` (`8.25×`) |
| `bawk2` (118) | `1.1843×` | `1.0790×` | `1.0595×` | **`1.0587×`** *(`1.03×` vs O3; tsv `1.00×`, csv `1.12×`)* | `-0.1%` / `-10.6%` | `513.9 ms` (`8.82×`) |
| `compress` (46) | `1.2492×` | `1.1623×` | `1.0944×` | **`1.0606×`** *(`1.04×` vs O3; zstd.enc `1.04×`, gzip.bin `1.08×`, gzip.rand `1.04×`)* | **`-3.1%`** / **`-15.1%`** | `209.7 ms` (`8.72×`) |
| `oxozone` (140) | `1.3055×` | `1.3057×` | `1.2385×` | **`1.1933×`** *(`1.15×` vs O3; `clang_thin` `0.96×`)* | **`-3.6%`** / **`-8.6%`** | `632.1 ms` (`8.78×`) |
| `bsqlite` (210) | `1.3871×` | `1.2958×` | `1.2771×` | **`1.2289×`** *(`1.17×` vs O3; off `1.23×`)* | **`-3.8%`** / **`-11.4%`** | `1,210.3 ms` (`8.16×`) |
| **6-App Runtime Geomean** | `1.2037×` | `1.1329×` | `1.1043×` | **`1.0831×`** *(**`1.0552×`** vs O3!)* | **`-1.9%`** / **`-10.0%`** | — |
| **Compile+Link Wall (vs `34.63 s`)** | `3.91 s` (`8.89×`) | `3.97 s` (`8.83×`) | `3.97 s` (`8.84×`) | **`4.04 s` (`8.64×` gm)** *(off: `4.21 s`, `7.12×`)* | `+72.7 ms` (`+1.8%`) | `4,042.1 ms` total |

*Notes: `6/6` EXACT stdout/checksum parity. Every single macro app improved vs. Rung 10: the three largest laggards all dropped sharply — `bsqlite` **`-3.8%`** (`1.2771× → 1.2289×`, `1.17×` vs O3), `oxozone` **`-3.6%`** (`1.2385× → 1.1933×`, breaking below `1.20×` and `1.15×` vs O3), and `compress` **`-3.1%`** (`1.0944× → 1.0606×`, with `gzip.encode.binary` dropping `1.26× → 1.08×` and `gzip.encode.random` `1.47× → 1.04×`) — while `bjq` moved to `1.0294×`, `bawk2/tsv` hit **`1.00×`** parity, and `bgrep` stayed decisively faster than Clang (`0.9524×`). The 6-app geomean broke well below `1.10×` to **`1.0831×`** vs. `clang -flto=thin` (**`1.0552×`** vs. `clang -O3`, a full `-10.0%` cumulative reduction since Rung 7), while total compile+link wall stayed under the `4.08 s` budget at **`4.04 s` (`8.64×` geomean speedup)**.*

### Table 1B: 4-App Untouched Holdout Suite (`runs/holdout_index.jsonl`, 234 Shards, Black-Box Only)

| App (Shards) | Rung 7 (`ad62ce9`) | Rung 9 Final (`865059e`) | Rung 10 Final (`3404a60`) | **Rung 11 Final (`rung11-final`, `de08abe`)** | Delta vs. Rung 10 / Rung 7 | Compile+Link Wall (`rung11-final`) |
|---|---:|---:|---:|---:|---:|---:|
| `bsort` (55) | `1.1223×` | `1.1546×` | `1.1552×` | **`1.1562×`** *(`1.14×` vs O3; lines `1.10×`, nums `1.22×`)* | `+0.1%` / `+3.0%` | `186.0 ms` (`9.75×`) |
| `bdiff` (56) | `1.2733×` | `1.2221×` | `1.2266×` | **`1.1966×`** *(`1.17×` vs O3)* | **`-2.4%`** / **`-6.0%`** | `249.8 ms` (`9.17×`) |
| `btoml` (66) | `1.2496×` | `1.2243×` | `1.2383×` | **`1.2213×`** *(`1.16×` vs O3; off `1.17×`)* | **`-1.4%`** / **`-2.3%`** | `249.1 ms` (`10.75×`) |
| `bmd` (57) | `1.2754×` | `1.2363×` | `1.2180×` | **`1.2327×`** *(`1.22×` vs O3)* | `+1.2%` / `-3.3%` | `193.2 ms` (`9.94×`) |
| **4-App Runtime Geomean** | `1.2285×` | `1.2089×` | `1.2091×` | **`1.2013×`** *(**`1.1731×`** vs O3)* | **`-0.6%`** / **`-2.2%`** | — |
| **Compile+Link Wall (vs `8.70 s`)** | `0.87 s` (`9.97×`) | `0.92 s` (`9.44×`) | `0.87 s` (`9.93×`) | **`0.88 s` (`9.89×` gm)** *(off: `0.93 s`, `8.64×`)* | `+3.3 ms` (`+0.4%`) | `878.1 ms` total |
| **Holdout / Macro Generalization Ratio** | `1.021×` | `1.067×` | `1.095×` | **`1.109×`** *(`1.2013 / 1.0831`)* | — | — |

*Notes: `4/4` EXACT stdout/checksum parity, strictly black-box (zero profiling, disassembly, or IR inspection). Rung 11's general optimizer, ThinLTO inliner, and register-allocator improvements carried directly over to the untouched holdout suite: `bdiff` dropped **`-2.4%`** (`1.2266× → 1.1966×`, breaking below `1.20×`), `btoml` dropped **`-1.4%`** (`1.2383× → 1.2213×`, and `--lto thin` at `1.160×` vs O3 now cleanly beats `--lto off` at `1.171×` vs O3 — fixing the Rung 10 ThinLTO regression on `btoml`!), pulling the 4-app holdout geomean down to **`1.2013×`** vs. `clang -flto=thin` (**`1.1731×`** vs. `clang -O3`, `-1.7%` vs. Rung 10's `1.1929×`) while holding holdout compile+link wall flat at **`0.88 s` (`9.89×` geomean speedup)**.*

---

## 2. Shipped Rung 11 Commits (`9a4fbef..de08abe`)

| Commit | Bet / Scope | Changes & Measured Impact |
|---|---|---|
| `9a4fbef` | **Bet 1: Fast `UMulOvf`/`MADD`, Direct NEON `PMULL`/`PMULL2`, Per-Callsite TCO, & Cold-Block Layout** | Replaced heavyweight checked-multiply lowering with fast AArch64 `UMulOvf`/`SMulOvf` (`MUL`+`UMULH`/`SMULH`) and fused `PtrAdd` address arithmetic into `MADD`/`MSUB`; added direct NEON `PMULL`/`PMULL2` encoding (`emit_pmull2_1q` + `cc_decode` coverage) for carry-less CRC/hashing; generalized sibling tail-call optimization to per-callsite TCO (`promote_sibling_tail_calls`), added dead `mov w` elision, and tightened cold-block layout. Logged our 3rd pre-ship automated guardrail catch in [`runs/guardrail_catches.jsonl`](../runs/guardrail_catches.jsonl) (`--verify-each` caught stale block `succ0`/`succ1` after rewriting `Op.Br(join_ret_blk)` to `Op.Ret` in `bsqlite`). |
| `58b89c8` | **Bet 2: Lockstep-IV Phi Unification, Multi-Edge Spill Coalescing, & Call-Save Span Merging** | Added congruent lockstep induction-variable Phi unification in `src/opt_mid.blood` with Z3 SMT proofs (`fuzz/z3_tv.py`), reducing redundant loop-carried IVs and register pressure across hot inner loops; added multi-edge spill-slot coalescing (with `setjmp`/swap safety) and consecutive call-save span merging (including partial holes, FP/vector regs, and C2 escalation) in `src/codegen_a64.blood`. Delivered broad spill and caller-save reductions across `oxozone`, `bsqlite`, and holdout apps. |
| `d232a9e` | **Bet 3: ThinLTO / Phase-2 Inliner Rebalancing (`opt_is_same_caller_multisite_bloat` & Tiny-Helper Unblocking)** | Added a same-caller multi-site bloat guard (`opt_is_same_caller_multisite_bloat`) across both `src/lto_thin.blood` and `src/opt_mid.blood` to prevent single-caller multi-site frame/spill blowups (`pair_sites >= 2..4` on non-trivial callees) while keeping tiny/0-call/`alwaysinline`/const-branch helpers unblocked; raised the §6.0 specialization floor (`> 48` ops) so tiny helpers aren't poisoned as spec wrappers; expanded Phase 1.5/1.5b pre-opt and §6c 1-hop transitive closure for forwarding wrappers and hot `inlinehint` leaves. Documented all updated cuts in [`notes/heuristic-registry.md`](heuristic-registry.md); eliminated the ThinLTO regression on `btoml` and drove major `bsqlite`/`oxozone` gains. |
| `de08abe` | **Bet 4: Closed-World IPA `readonly`/`nocapture` Inference & Predicated-Diamond / MinMax NEON Vectorization** | Added intra-module and cross-shard closed-world IPA parameter analysis (`opt_analyze_func_param_masks`, `opt_analyze_func_param_ro_nocap`, `opt_analyze_func_desc_ro_nocap`) propagating `readonly`/`nocapture` and slice-descriptor facts across call graphs (with `returns_twice` fail-closed guards); extended `run_vectorize_counted_neon` to predicated diamond bodies and horizontal min/max reductions with `SMAXV`/`SMINV`/`UMAXV`/`UMINV` encoders (`src/aarch64_enc.blood` + `fuzz/cc_decode_crosscheck.py`), plus Z3 SMT equivalence proofs (`fuzz/z3_tv.py`). Drove `compress` (`gzip.encode.binary` `1.26× → 1.08×`, `gzip.encode.random` `1.47× → 1.04×`) and unlocked additional cross-call LICM/forwarding across `bsqlite` and `oxozone`. |

### Verification Stack at Rung 11 Close (`de08abe`)
- **Native unit, `FileCheck`, and clang-differential tests:** **`371 / 371`** (`+13` vs. Rung 10)
- **AArch64 machine-code decoder cross-check (`fuzz/cc_decode_crosscheck.py`):** **`508,274`** words / **`257`** mnemonics (`0` mismatches)
- **Op×Type differential matrix (`fuzz/op_type_matrix.py`):** **`1,074`** cases (dual `0x55`/`0xAA` poisoning)
- **6-mode dual-poisoned differential fuzzer (`fuzz/diff_fuzz.py`):** **`180 / 180`** PASS
- **Z3 SMT translation validation (`fuzz/z3_tv.py`):** **`173 / 181` `UNSAT`** (0 counterexamples), **`31 / 31`** mutation catch (`+6` proofs / `+1` mutation test vs. Rung 10)
- **Metamorphic macro-shard harness (`fuzz/metamorphic_test.py`):** **`3 / 3`** PASS
- **Pass-boundary & allocator verification (`--verify-each --verify-alloc`):** **`824 / 824`** macro shards PASS
- **Guardrail ledger (`runs/guardrail_catches.jsonl`):** 3 real pre-ship bugs caught automatically (`verify_cc_contract_machine_code` in Rung 9; `--verify-each` in Rung 10 and Rung 11 Bet 1)
- **3-Stage Bit-Exact Signed Self-Hosting:** `Stage 1 == Stage 2 == Stage 3` identical signed ARM64 executable (`7d3a0638c5d11af5cb554064e8cba9616813649bf4743e4d2cb30ae657ff3715`, `codesign --verify --strict` OK)

---

## 3. Residual Gap Breakdown & Handoff into Rung 12 (Path from `1.0831×` to `<= 1.00×`)

Rung 11 cut the 6-app macro geomean from **`1.1043× → 1.0831×`** vs. `clang -flto=thin` (**`1.0552×`** vs. `clang -O3`, `-10.0%` cumulative since Rung 7) and pulled the untouched 4-app holdout geomean down from **`1.2091× → 1.2013×`** (**`1.1731×`** vs. `clang -O3`) while staying under the `4.08 s` compile+link wall ceiling (**`4.04 s`**, `8.64×` speedup across 824 shards).

The remaining **`+8.31pp`** macro gap vs. `clang -flto=thin` is increasingly concentrated, and compile+link wall headroom is now tight (`~38 ms` below `4.08 s`):

| Residual Bucket | Current Standing (`rung11-final`) | Where the Remaining Gap Lives | Primary Rung 12 Levers |
|---|---:|---|---|
| **1. `bsqlite` (210 shards)** | **`1.2289×`** *(`1.17×` vs O3)* | Improved `-3.8%`, but still `+13%..+36%` across SQL/window queries (`group_by_agg 1.36×`, `range_scan_1k 1.32×`, window queries `1.13×..1.25×`). | Fresh post-`de08abe` `/usr/bin/sample` + `llvm-objdump` delta on `bsqlite` hot queries: cross-shard specialization / dead aggregate field elimination, loop-invariant memory/descriptor forwarding, and inner-loop spill elimination. |
| **2. `oxozone` (140 shards)** | **`1.1933×`** *(`1.15×` vs O3)* | Broke below `1.20×` (`-3.6%`), still the #2 macro gap; switch/loop-heavy compiler passes (`compact_func`, `allocate_func`, `emit_block`, `run_dom_gvn_peephole_forward`). | General register-allocation / live-range splitting improvements across switch/loop-heavy CFGs, cross-join load redundancy, and compile-time clawback (directly speeding up both `oxozone` runtime AND the `4.04 s` build-wall ceiling!). |
| **3. `compress` & `bawk2`** | **`1.0606×` / `1.0587×`** | `compress` dropped `-3.1%` (`gzip.bin 1.08×`, `gzip.rand 1.04×`, `zstd.enc 1.04×`, `zstd.dec 1.07×`), leaving `brotli.decode 1.29×` and `gzip.encode.text 1.24×`; `bawk2` is `1.00×` on TSV and `1.12×` on CSV. | General switch/bitstream dispatch codegen (`brotli.decode`, `bawk2/csv`) and remaining scalar loop/match-finder overhead (`gzip.encode.text`). |
| **4. Parity Leaders (`bgrep`, `bjq`)** | **`0.9524×` / `1.0294×`** | `bgrep` leads Clang (`0.95×`; literal `0.91×`, regex `1.00×`); `bjq` is within `2.9%` (`array 1.02×`, `ndjson 1.04×`). | General backend polish pushes `bjq` to `<= 1.00×`. |
| **5. Untouched Holdout Generalization & Wall Ceiling** | **`1.2013×`** *(`1.173×` vs O3; `1.109×` holdout/macro)* | `bsort 1.16×`, `bdiff 1.20×`, `btoml 1.22×`, `bmd 1.23×` (strictly black-box); macro compile+link wall is `4.04 s` (`~38 ms` under `4.08 s`). | Pair Rung 12 runtime bets with a lightweight compile-time clawback pass (which also improves `oxozone` runtime!) and prioritize general middle-end/regalloc/ThinLTO wins (including batched MLGO evaluation of [`notes/heuristic-registry.md`](heuristic-registry.md) inliner features) to pull both macro and untouched holdout toward `1.00×`. |
