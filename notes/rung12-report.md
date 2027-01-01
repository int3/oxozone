# Rung 12 Report — Bets 0–6: Parallel ThinLTO Planning (`-420 ms` Wall), Call-Crossing CSR Relocation & H3c Spill Splitting, Loop `memset`/`memcpy` Idioms & Small-Alloca SROA, AArch64 Peepholes, `SROACostSavings` + `EFF_MAY_FREE` IPA, & Algebraic Overflow/BCE + Wide Match-Loop Unrolling

**Date:** 2027-01-01  
**Status:** Complete — `a7887a4..f53cc25` shipped (Bet 5 cleanly reverted after 5-seed ablation); final interleaved `rung12-final` 6-app macro (`6/6` EXACT) and 4-app untouched holdout (`4/4` EXACT) checkpoints recorded (`docs/assets/*.png` and `README.md` auto-synced).  
**Hardware:** Apple M4 Mac mini (`10` cores: 4P+6E, `16 GB` RAM, `arm64-apple-darwin`, Apple Clang `21.0.0`, Blood `0.0.26`)  
**Evaluation Discipline:** All Rung 12 changes were gated by 5-seed post-alignment interleaved `/usr/bin/time -l` measurements via [`bench/ab_layout.py`](../bench/ab_layout.py) (`--layout-seed 1..5`, `mean ± SE`) and verified at close via interleaved 5-run [`bench/macro_bench.py`](../bench/macro_bench.py) and strictly black-box [`bench/holdout_bench.py`](../bench/holdout_bench.py) under `/tmp/macmini-compute.lock` (`--exclusive`).

---

## 1. Recorded Checkpoints (Rung 7 → Rung 10 → Rung 11 → Final Interleaved Rung 12)

### Table 1A: 6-App Macro Suite (`runs/macro_index.jsonl`, 824 Shards, `oxo --lto thin` vs. `clang -flto=thin`)

| App (Shards) | Rung 7 Clean (`ef6e361`) | Rung 10 Final (`3404a60`) | Rung 11 Final (`de08abe`) | **Rung 12 Final (`rung12-final`, `f53cc25`)** | Delta vs. Rung 11 / Rung 7 | Compile+Link Wall (`rung12-final`) |
|---|---:|---:|---:|---:|---:|---:|
| `bgrep` (160) | `0.9751×` | `0.9531×` | `0.9524×` | **`0.9514×`** *(`0.95×` vs O3; literal `0.91×`, regex `1.00×`)* | `-0.1%` / `-2.4%` | `687.1 ms` (`10.09×`) |
| `bjq` (150) | `1.1640×` | `1.0375×` | `1.0294×` | **`1.0040×`** *(`0.99×` vs O3; array `1.00×`, ndjson `1.01×`)* | **`-2.5%`** / **`-13.8%`** | `627.8 ms` (`9.42×`) |
| `bawk2` (118) | `1.1843×` | `1.0595×` | `1.0587×` | **`1.0536×`** *(`1.02×` vs O3; tsv `1.01×`, csv `1.09×`)* | `-0.5%` / `-11.0%` | `465.5 ms` (`9.74×`) |
| `compress` (46) | `1.2492×` | `1.0944×` | `1.0606×` | **`1.0803×`** *(`1.10×` vs O3; brotli `1.05×`, gzip.bin `1.03×`, zstd.enc `1.11×`)* | `+1.9%` / `-13.5%` | `185.1 ms` (`9.88×`) |
| `oxozone` (140) | `1.3055×` | `1.2385×` | `1.1933×` | **`1.1717×`** *(`1.13×` vs O3; `clang_thin` `0.96×`)* | **`-1.8%`** / **`-10.3%`** | `586.1 ms` (`9.47×`) |
| `bsqlite` (210) | `1.3871×` | `1.2771×` | `1.2289×` | **`1.2283×`** *(`1.15×` vs O3; off `1.21×`)* | `-0.1%` / `-11.5%` | `1,070.5 ms` (`9.22×`) |
| **6-App Runtime Geomean** | `1.2037×` | `1.1043×` | `1.0831×` | **`1.0775×`** *(**`1.0521×`** vs O3!)* | **`-0.5%`** / **`-10.5%`** | — |
| **Compile+Link Wall (vs `34.63 s`)** | `3.91 s` (`8.89×`) | `3.97 s` (`8.84×`) | `4.04 s` (`8.64×`) | **`3.62 s` (`9.63×` gm)** *(off: `4.21 s`, `7.13×`)* | **`-420.1 ms` (`-10.4%`)** | `3,622.0 ms` total |

*Notes: `6/6` EXACT stdout/checksum parity. Five of six macro apps improved vs. Rung 11: `bjq` achieved effective parity with `clang -flto=thin` (**`1.0040×`**, **`0.99×`** vs. `clang -O3`, dropping **`-2.5%`** with `array 1.002×` and `ndjson 1.006×`), `oxozone` dropped another **`-1.8%`** (`1.1933× → 1.1717×`, `1.13×` vs. O3), `bawk2` improved to `1.0536×` (`1.02×` vs. O3, `csv 1.116× → 1.095×`), `bgrep` edged to **`0.9514×`**, and `bsqlite` edged to `1.2283×` (`1.15×` vs. O3; `range_scan_1k 1.317× → 1.282×`, `group_by_agg 1.360× → 1.329×`, `point_pk_select 1.142× → 1.083×`). On `compress`, Bet 2's backward-loop `bzero` idiom slashed `brotli.decode.text` by **`-18.9%`** (`1.288× → 1.045×`) and `gzip.encode.text`/`binary` improved `-7.0%`/`-4.5%` (`1.239× → 1.152×`, `1.077× → 1.028×`), while `zstd.encode.bvr` swung `+7.2%` (`1.038× → 1.113×`), pulling the `compress` aggregate from `1.0606× → 1.0803×`. Crucially, Bet 0's bit-exact parallel ThinLTO planner cut total macro compile+link wall by **`-420.1 ms` (`-10.4%`)** to **`3.62 s` (`9.63×` geomean speedup vs. `clang -flto=thin`)**, opening **`~458 ms`** of headroom below the `4.08 s` budget.*

> **Post-R12 Addendum (`zstd.encode.bvr`):** Post-R12 diagnostics (`/tmp/rung13-diagnostics.md`) proved that `zstd.encode.bvr`'s `1.038× → 1.113×` swing was a ~50/50 `±6.0%` per-process bimodal jump present on *both* `oxo_thin` (`~12.67 ms` fast / `~13.42 ms` slow) and `clang_thin` (`~12.09 ms` fast / `~12.82 ms` slow) — **NOT** a Rung 12 commit regression (true mode-matched ratio `1.047×`; R12 vs. R11 mode-matched delta `+0.7%`).

### Table 1B: 4-App Untouched Holdout Suite (`runs/holdout_index.jsonl`, 234 Shards, Black-Box Only)

| App (Shards) | Rung 7 (`ad62ce9`) | Rung 10 Final (`3404a60`) | Rung 11 Final (`de08abe`) | **Rung 12 Final (`rung12-final`, `f53cc25`)** | Delta vs. Rung 11 / Rung 7 | Compile+Link Wall (`rung12-final`) |
|---|---:|---:|---:|---:|---:|---:|
| `bsort` (55) | `1.1223×` | `1.1552×` | `1.1562×` | **`1.1685×`** *(`1.15×` vs O3; lines `1.12×`, nums `1.22×`)* | `+1.1%` / `+4.1%` | `171.5 ms` (`10.58×`) |
| `bdiff` (56) | `1.2733×` | `1.2266×` | `1.1966×` | **`1.1875×`** *(`1.18×` vs O3)* | **`-0.8%`** / **`-6.7%`** | `232.3 ms` (`9.86×`) |
| `btoml` (66) | `1.2496×` | `1.2383×` | `1.2213×` | **`1.2165×`** *(`1.17×` vs O3; off `1.18×`)* | **`-0.4%`** / **`-2.7%`** | `228.7 ms` (`11.71×`) |
| `bmd` (57) | `1.2754×` | `1.2180×` | `1.2327×` | **`1.2327×`** *(`1.21×` vs O3)* | `0.0%` / `-3.4%` | `186.1 ms` (`10.32×`) |
| **4-App Runtime Geomean** | `1.2285×` | `1.2091×` | `1.2013×` | **`1.2010×`** *(**`1.1773×`** vs O3)* | **`-0.0%`** / **`-2.2%`** | — |
| **Compile+Link Wall (vs `8.70 s`)** | `0.87 s` (`9.97×`) | `0.87 s` (`9.93×`) | `0.88 s` (`9.89×`) | **`0.82 s` (`10.60×` gm)** *(off: `0.96 s`, `8.36×`)* | **`-59.6 ms` (`-6.8%`)** | `818.5 ms` total |
| **Holdout / Macro Generalization Ratio** | `1.021×` | `1.095×` | `1.109×` | **`1.115×`** *(`1.2010 / 1.0775`)* | — | — |

*Notes: `4/4` EXACT stdout/checksum parity, strictly black-box (zero profiling, disassembly, or IR inspection). Holdout compile+link wall plunged **`-59.6 ms` (`-6.8%`)** to **`0.82 s` (`10.60×` geomean speedup vs. `clang -flto=thin`, `11.71×` on `btoml`)**, while `bdiff` improved another **`-0.8%`** (`1.1966× → 1.1875×`), `btoml` improved **`-0.4%`** (`1.2213× → 1.2165×`, with `--lto thin` still beating `--lto off`), `bmd` held flat vs. ThinLTO (`1.2327×`, improving `1.22× → 1.21×` vs. O3), and `bsort` ticked up `+1.1%`, keeping the 4-app holdout geomean essentially flat at **`1.2010×`**.*

---

## 2. Shipped Rung 12 Commits (`a7887a4..f53cc25`) & Reverted Bet 5

| Commit | Bet / Scope | Changes & Measured Impact |
|---|---|---|
| `a7887a4` | **Bet 0: Bit-Exact Parallel ThinLTO Planning, Precomputed Call Targets & Sparse IPA Fixpoints** | Parallelized ThinLTO `plan` summary/pre-opt work across workers, precomputed `mod_sig_target` lookup tables to eliminate repeated symbol-table resolution during IPA/inlining, and converted dense IPA propagation loops into sparse worklist fixpoints in `src/lto_thin.blood`, `src/opt_mid.blood`, and `src/codegen_a64.blood`. Delivered **`-540 ms`** immediate wall-time clawback (`-420.1 ms` net across all of Rung 12, taking macro builds from `4.04 s → 3.62 s` / `9.63×` and holdout from `0.88 s → 0.82 s` / `10.60×`) with **12/12 SHA-256 bit-exact** binary identity. |
| `8e49b56` | **Bet 1: Call-Crossing CSR Relocation (C2c), Read-Only & Low-Use H3c Loop Spill Splitting, & Phi-Web Coalescing** | Added C2c per-interval caller-saved → callee-saved relocation and 1-for-`k` (`k <= 3`) CSR swapping (`RAGreedy::tryReassign`-style) plus depth-0 caller-save split call-count caps (`std_call_cnt <= 8`, `all_call_cnt <= 3`) in `src/codegen_a64.blood`; raised H3c loop-region limits (`<= 384` blocks, `<= 12` GPRs) and added read-only / low-use (`u_hot <= 2 && per_iter > u_hot * 2`) live-through spill splitting with shared evacuation slots; added Phi-web and switch-join coalescing. Drove large spill and caller-save reductions across `oxozone`, `bjq`, and `bsqlite`. |
| `d9951ef` | **Bet 2: Forward/Backward `bzero`/`memset`/`memcpy` Loop Idioms, Small-Alloca `memcpy` SROA, & `UBFX` Fusion** | Extended loop idiom recognition in `src/opt_mid.blood` to forward and backward `bzero`/`memset`/`memcpy` loops (matching `brotli.append_zeroed` → `_bzero`, cutting `brotli.decode.text` by **`-18.9%`** from `1.288× → 1.045×`); generalized pre-SROA small-alloca `memcpy` expansion + sub-word Dom-GVN forwarding and AArch64 `UBFX` bitfield fusion (`bawk2.vm_exec_loop` and `bawk2/csv 1.116× → 1.095×`). |
| `a03ec80` | **Bet 3: Multi-Use `ICmp` Flag Sharing, Branchless `65..80B` `memmove`, Const-Mul Strength Reduction, & AArch64 Peepholes** | Added same-block multi-use `ICmp` NZCV flag sharing across `Select`/`CondBr` consumers, branchless overlap-safe `65..80B` inline `memmove`/`memcpy` (`VSCRATCH0..3` + `SCRATCH0/1`), `2^a ± 2^b` constant multiply strength reduction (`match_const_mul_shift_add`), loop offset-base reassociation/hoisting + C2d zero-spill loop-constant remat promotion, and AArch64 peepholes (`bic`, `orn`, `eon`, `tst`, `tbz`/`tbnz #63/#31`, `ldrb`/`ldrh` narrowing, single-block `ccmn`). Ablated out 2-block short-circuit `ccmp` folding after 5-seed measurement showed `-0.58%..-0.60%` better cycles without it. Logged guardrail catch #4 (`selfhost-parity` caught Pass 2b `cand_rptr_ok` folding reg-indexed `PtrAdd` into narrowed `And(Load, 0xff/0xffff)` in `oxozone`). |
| `140320d` | **Bet 4: `SROACostSavings` Pointer-Arg Inlining Bonus, `EFF_MAY_FREE` IPA, & Alias-Aware LICM/GVN** | Added `opt_callsite_sroa_savings` (capped at `24`, `<= 1/3` cost/growth discount, up to `+12` score bonus) to reward inlining callees that unlock local `SlotAddr` SROA across `src/lto_thin.blood` and `src/opt_mid.blood`; added `EFF_MAY_FREE` closed-world IPA effect tracking (`src/ir.blood`, `src/llvm_parse.blood`, `src/lto_thin.blood`, `src/opt_mid.blood`) unlocking non-aliasing stack/heap and `readonly`-call LICM/GVN across calls that cannot free memory. |
| *(reverted)* | **Bet 5: Post-Emit `BranchFolding` + Broader `layout_rpo` Rotation** | Implemented and tested post-emit `BranchFolding` (tail-merging / whole-block dedup) and broader `layout_rpo` loop rotation, then **cleanly reverted** after 5-seed A/B ablation showed `+0.08%..+0.26%` cycle regressions (Oxozone's RPO cold-sinking already keeps cold trap blocks out of hot I-cache lines). Earned its keep via guardrail catch #5 (`verify_cc_contract_machine_code` caught zero-byte fallthrough alias dropping in `bsqlite`). |
| `f53cc25` | **Bet 6: Algebraic Overflow/BCE Elimination, Dominated-Fact GVN & 2-Hop Join Splitting, Cold Loop-Bearing Fn Opt, & Wide Match-Loop 4× Unrolling** | Added algebraic overflow and bounds-check elimination in `src/opt_mid.blood` (**`-4,288`** overflow intrinsics eliminated across macro apps), dominated-fact GVN and 2-hop join splitting, cold loop-bearing function optimization routing, and wide-stride 2-stream (`step_c >= 8 && body_loads >= 2`) early-exit 4× match-loop unrolling (`bjq` pushed to `1.0040×`, `gzip.encode.text`/`binary` improved). |

### Verification Stack at Rung 12 Close (`f53cc25`)
- **Native unit, `FileCheck`, and clang-differential tests:** **`390 / 390`** (`+19` vs. Rung 11)
- **AArch64 machine-code decoder cross-check (`fuzz/cc_decode_crosscheck.py`):** **`502,313`** words / **`267`** mnemonics (`+10` mnemonics vs. Rung 11, `0` mismatches)
- **Op×Type differential matrix (`fuzz/op_type_matrix.py`):** **`1,074`** cases (dual `0x55`/`0xAA` poisoning)
- **6-mode dual-poisoned differential fuzzer (`fuzz/diff_fuzz.py`):** **`180 / 180`** PASS
- **Z3 SMT translation validation (`fuzz/z3_tv.py`):** **`173 / 181` `UNSAT`** (0 counterexamples), **`31 / 31`** mutation catch
- **Metamorphic macro-shard harness (`fuzz/metamorphic_test.py`):** **`3 / 3`** PASS
- **Pass-boundary & allocator verification (`--verify-each --verify-alloc`):** **`824 / 824`** macro shards PASS
- **Guardrail ledger (`runs/guardrail_catches.jsonl`):** **5** real pre-ship bugs caught automatically across Rungs 9–12, including two in Rung 12 (`#4` `selfhost-parity` in Bet 3 on `oxozone @thread_eval_j_inst` and `#5` `verify_cc_contract_machine_code` in Bet 5 on `bsqlite @lockdep_retire_if_ready_impl`)
- **3-Stage Bit-Exact Signed Self-Hosting:** `Stage 1 == Stage 2 == Stage 3` identical signed ARM64 executable (`fd8771de882fd5a1ab3ce0605343c6014ff94f387a1457b54c616b73e7cb06e3`, `codesign --verify --strict` OK)

---

## 3. Residual Gap Breakdown & Handoff into Rung 13 (Path from `1.0775×` to `<= 1.00×`)

Rung 12 broke two key milestones simultaneously: **`bjq` reached parity (`1.0040×` vs. `clang -flto=thin`, `0.99×` vs. `clang -O3`)** alongside `bgrep` (`0.9514×`), and **macro compile+link wall plunged `-420 ms` (`-10.4%`) to `3.62 s` (`9.63×` geomean speedup)** — while the 6-app runtime geomean improved to **`1.0775×`** vs. `clang -flto=thin` (**`1.0521×`** vs. `clang -O3`, `-10.5%` cumulative since Rung 7) and untouched holdout wall fell to **`0.82 s` (`10.60×`)** at **`1.2010×`** runtime geomean.

With **`~458 ms`** of fresh compile-wall headroom, Rung 13 can focus sharply on the remaining **`+7.75pp`** gap:

| Residual Bucket | Current Standing (`rung12-final`) | Where the Remaining Gap Lives | Primary Rung 13 Levers |
|---|---:|---|---|
| **1. `bsqlite` (210 shards)** | **`1.2283×`** *(`1.15×` vs O3)* | Largest macro laggard (`group_by_agg 1.33×`, `range_scan_1k 1.28×`, window queries `1.12×..1.26×`). | Fresh post-`f53cc25` `/usr/bin/sample` + `llvm-objdump` delta on `group_by_agg`, `range_scan_1k`, and window aggregates: cross-shard specialization, aggregate/iterator SROA, and inner-loop memory/register traffic. |
| **2. `oxozone` (140 shards)** | **`1.1717×`** *(`1.13×` vs O3)* | Improved `-1.8%` in Rung 12; still #2 macro gap on large switch/loop compiler passes. | Further linear-scan/splitting & switch-dispatch codegen refinements, plus cross-block load/store redundancy in large CFGs. |
| **3. `compress` (46 shards)** | **`1.0803×`** *(`1.10×` vs O3)* | `brotli.decode.text` plunged `-18.9%` (`1.29× → 1.05×`) and `gzip.encode.binary` is `1.03×`, while `gzip.encode.text` is `1.15×`. *(Post-R12 addendum: `/tmp/rung13-diagnostics.md` proved `zstd.encode.bvr`'s `1.038× → 1.113×` swing was a ~50/50 `±6.0%` per-process bimodal jump on both `oxo_thin` and `clang_thin`, true mode-matched ratio `1.047×`, NOT a commit regression.)* | Inspect `gzip.encode.text` hot match loop (do not chase the bimodal `zstd.encode.bvr` artifact). |
| **4. `bawk2`, `bjq`, `bgrep`** | **`1.0536×` / `1.0040×` / `0.9514×`** | `bgrep` leads (`0.95×`), `bjq` hit parity (`1.00×`; `0.99×` vs O3), and `bawk2` is `1.05×` (`tsv 1.01×`, `csv 1.09×`). | Push `bawk2/csv` below `1.05×` via general VM/lexer switch & byte-scan optimizations. |
| **5. Untouched Holdout Generalization** | **`1.2010×`** *(`1.177×` vs O3; `1.115×` holdout/macro)* | `bsort 1.17×`, `bdiff 1.19×`, `btoml 1.22×`, `bmd 1.23×` (strictly black-box). | Prioritize broad, general middle-end/regalloc/ThinLTO wins (and evaluate batched ML policies from [`notes/heuristic-registry.md`](heuristic-registry.md) using the `~458 ms` compile-wall headroom) to move both macro and untouched holdout down together. |
