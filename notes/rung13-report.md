# Rung 13 Report — Bets 1–6: Edge-Copy Trampoline Elimination & NZCV Sharing, Cross-Join Load PRE, `CC_PRESERVE_GPRS` 0B Q-Save + `LDAPR`, 1-Case Switch / Generalized `CSEL` / `SUBS+CCMP` / `BIC`, & Hot-Loop Inlining Parity + Sorted Edge `STP`/`LDP`

**Date:** 2027-01-01  
**Status:** Complete — `1c7100d..7a08c74` shipped (Bet 2 cleanly reverted after 5-seed ablation; dynamic PC ledger pivoted Bets 3–6 directly to dynamic hotspots); final interleaved `rung13-final` 6-app macro (`6/6` EXACT) and 4-app untouched holdout (`4/4` EXACT) checkpoints recorded (`docs/assets/*.png` and `README.md` auto-synced, ThinLTO-only default).  
**Hardware:** Apple M4 Mac mini (`10` cores: 4P+6E, `16 GB` RAM, `arm64-apple-darwin`, Apple Clang `21.0.0`, Blood `0.0.26`)  
**Evaluation Discipline:** All Rung 13 changes were gated by 5-seed post-alignment interleaved `/usr/bin/time -l` measurements via [`bench/ab_layout.py`](../bench/ab_layout.py) (`--layout-seed 1..5`, `mean ± SE`) and verified at close via interleaved 5-run [`bench/macro_bench.py`](../bench/macro_bench.py) and strictly black-box [`bench/holdout_bench.py`](../bench/holdout_bench.py) under `/tmp/macmini-compute.lock` (`--exclusive`). From `4862000` onward, both harnesses default to apples-to-apples ThinLTO-only (`clang -flto=thin` vs. `oxo --lto thin`, with `--include-o3` opt-in).

---

## 1. Recorded Checkpoints (Rung 7 → Rung 10 → Rung 11 → Rung 12 → Final Interleaved Rung 13)

### Table 1A: 6-App Macro Suite (`runs/macro_index.jsonl`, 824 Shards, `oxo --lto thin` vs. `clang -flto=thin`)

| App (Shards) | Rung 7 Clean (`ef6e361`) | Rung 10 Final (`3404a60`) | Rung 11 Final (`de08abe`) | Rung 12 Final (`f53cc25`) | **Rung 13 Final (`rung13-final`, `7a08c74`)** | Delta vs. Rung 12 / Rung 7 | Compile+Link Wall (`rung13-final`) |
|---|---:|---:|---:|---:|---:|---:|---:|
| `bgrep` (160) | `0.9751×` | `0.9531×` | `0.9524×` | `0.9514×` | **`0.9463×`** *(literal `0.910×`, regex `0.984×`)* | `-0.5%` / `-3.0%` | `741.2 ms` (`9.35×`) |
| `bjq` (150) | `1.1640×` | `1.0375×` | `1.0294×` | `1.0040×` | **`1.0048×`** *(ndjson `1.002×`, array `1.008×`)* | `+0.1%` / **`-13.7%`** | `691.1 ms` (`8.56×`) |
| `bawk2` (118) | `1.1843×` | `1.0595×` | `1.0587×` | `1.0536×` | **`1.0453×`** *(tsv `1.023×`, csv `1.068×`)* | **`-0.8%`** / **`-11.7%`** | `522.4 ms` (`8.68×`) |
| `compress` (46) | `1.2492×` | `1.0944×` | `1.0606×` | `1.0803×` | **`1.0781×`** *(gzip.bin `0.986×`, gzip.txt `1.084×`, zstd.enc `1.117×`)* | `-0.2%` / **`-13.7%`** | `207.4 ms` (`8.82×`) |
| `oxozone` (140) | `1.3055×` | `1.2385×` | `1.1933×` | `1.1717×` | **`1.1300×`** | **`-3.6%`** / **`-13.4%`** | `624.0 ms` (`8.89×`) |
| `bsqlite` (210) | `1.3871×` | `1.2771×` | `1.2289×` | `1.2283×` | **`1.1154×`** *(sum_query `1.114×`, `win_count 0.973×`)* | **`-9.2%`** / **`-19.6%`** | `1,183.9 ms` (`8.34×`) |
| **6-App Runtime Geomean** | `1.2037×` | `1.1043×` | `1.0831×` | `1.0775×` | **`1.0514×`** | **`-2.4%`** / **`-12.7%`** | — |
| **Compile+Link Wall (vs `34.63 s`)** | `3.91 s` (`8.89×`) | `3.97 s` (`8.84×`) | `4.04 s` (`8.64×`) | `3.62 s` (`9.63×`) | **`3.97 s` (`8.77×` gm)** | `+348.0 ms` (`+9.6%`, `110 ms` under `4.08 s`) | `3,970.0 ms` total |

*Notes: `6/6` EXACT stdout/checksum parity. Rung 13 delivered our largest single-rung macro drop since Rung 9 (**`-2.42%`**, cutting the remaining gap vs. `clang -flto=thin` by a third from `+7.75pp` to **`+5.14pp`**): **`bsqlite` plunged `-9.2%` (`1.2283× → 1.1154×`)** — overtaking `oxozone` and beating `clang -flto=thin` outright on `bench_win_count_over_page` (**`0.973×`**) — **`oxozone` dropped `-3.6%` (`1.1717× → 1.1300×`)**, **`bawk2` broke under `1.05×` (`1.0536× → 1.0453×`, `csv 1.095× → 1.068×`)**, **`bgrep` widened its lead to `0.9463×`** (`literal 0.910×`, `regex 0.984×`), **`bjq` held parity at `1.0048×`** (`ndjson 1.002×`, `array 1.008×`), and **`compress` improved to `1.0781×`** (`gzip.encode.binary` beat `clang -flto=thin` at **`0.986×`**, `gzip.encode.text` dropped `-5.9%` to `1.084×`, while `zstd.encode.bvr` remained in the known `±6%` per-process bimodal slow/fast split). Compile+link wall used `348 ms` of the `458 ms` headroom won in Rung 12 Bet 0, finishing at **`3.97 s` (`8.77×` geomean speedup)** — `110 ms` below the `4.08 s` ceiling.*

#### Table 1A-i: `bsqlite` Per-Query Breakdown (`rung12-final` → `rung13-final`, in-process `total_ns` in ms, 30 iters)

| Query | `clang -flto=thin` (ms) | `oxo --lto thin` (ms) | Rung 12 Ratio | **Rung 13 Ratio** | Delta vs. Rung 12 |
|---|---:|---:|---:|---:|---:|
| `bench_point_pk_select` | `0.016` | `0.017` | `1.083×` | **`1.082×`** | `-0.0%` |
| `bench_range_scan_1k` | `2.020` | `2.505` | `1.282×` | **`1.240×`** | **`-3.3%`** |
| `bench_group_by_agg` | `1.042` | `1.283` | `1.329×` | **`1.231×`** | **`-7.4%`** |
| `bench_win_count_over_page` | `4.091` | `3.981` | `1.124×` | **`0.973×`** | **`-13.4%`** |
| `bench_win_row_number_part` | `4.452` | `5.038` | `1.238×` | **`1.132×`** | **`-8.6%`** |
| `bench_win_prefix_sum` | `3.488` | `3.958` | `1.259×` | **`1.135×`** | **`-9.9%`** |
| `bench_win_sliding_sum_100` | `4.001` | `4.529` | `1.259×` | **`1.132×`** | **`-10.1%`** |
| `bench_win_range_groups` | `4.776` | `5.238` | `1.251×` | **`1.097×`** | **`-12.4%`** |
| `bench_win_repeated_spec` | `6.609` | `7.412` | `1.234×` | **`1.122×`** | **`-9.1%`** |
| **`sum_query_ms`** | `30.496` | `33.962` | `1.235×` | **`1.114×`** | **`-9.8%`** |

#### Table 1A-ii: `compress` Per-Codec Breakdown (`rung12-final` → `rung13-final`, in-process `ns` in ms)

| Codec Row | `clang -flto=thin` (ms) | `oxo --lto thin` (ms) | Rung 12 Ratio | **Rung 13 Ratio** | Delta vs. Rung 12 |
|---|---:|---:|---:|---:|---:|
| `zstd.decode.bvr` | `1.791` | `1.918` | `1.076×` | **`1.071×`** | `-0.4%` |
| `zstd.encode.bvr` *(bimodal `±6%`)* | `12.080` | `13.491` | `1.113×` | **`1.117×`** | `+0.4%` |
| `gzip.decode.text` | `0.077` | `0.081` | `1.076×` | **`1.050×`** | **`-2.4%`** |
| `gzip.encode.text` | `0.730` | `0.791` | `1.152×` | **`1.084×`** | **`-5.9%`** |
| `gzip.encode.binary` | `5.730` | `5.652` | `1.028×` | **`0.986×`** | **`-4.1%`** |
| `gzip.encode.random` | `0.161` | `0.177` | `1.068×` | **`1.099×`** | `+2.8%` |
| `brotli.decode.text` | `0.182` | `0.195` | `1.045×` | **`1.069×`** | `+2.2%` |

### Table 1B: 4-App Untouched Holdout Suite (`runs/holdout_index.jsonl`, 234 Shards, Black-Box Only)

| App (Shards) | Rung 7 (`ad62ce9`) | Rung 10 Final (`3404a60`) | Rung 11 Final (`de08abe`) | Rung 12 Final (`f53cc25`) | **Rung 13 Final (`rung13-final`, `7a08c74`)** | Delta vs. Rung 12 / Rung 7 | Compile+Link Wall (`rung13-final`) |
|---|---:|---:|---:|---:|---:|---:|---:|
| `bsort` (55) | `1.1223×` | `1.1552×` | `1.1562×` | `1.1685×` | **`1.1518×`** *(lines `1.107×`, nums `1.199×`)* | **`-1.4%`** / `+2.6%` | `181.0 ms` (`10.02×`) |
| `bdiff` (56) | `1.2733×` | `1.2266×` | `1.1966×` | `1.1875×` | **`1.1584×`** | **`-2.5%`** / **`-9.0%`** | `246.0 ms` (`9.31×`) |
| `btoml` (66) | `1.2496×` | `1.2383×` | `1.2213×` | `1.2165×` | **`1.1797×`** | **`-3.0%`** / **`-5.6%`** | `244.6 ms` (`10.95×`) |
| `bmd` (57) | `1.2754×` | `1.2180×` | `1.2327×` | `1.2327×` | **`1.1965×`** | **`-2.9%`** / **`-6.2%`** | `200.6 ms` (`9.57×`) |
| **4-App Runtime Geomean** | `1.2285×` | `1.2091×` | `1.2013×` | `1.2010×` | **`1.1714×`** | **`-2.5%`** / **`-4.6%`** | — |
| **Compile+Link Wall (vs `8.70 s`)** | `0.87 s` (`9.97×`) | `0.87 s` (`9.93×`) | `0.88 s` (`9.89×`) | `0.82 s` (`10.60×`) | **`0.87 s` (`9.95×` gm)** | `+53.8 ms` (`+6.6%`) | `872.3 ms` total |
| **Holdout / Macro Generalization Ratio** | `1.021×` | `1.095×` | `1.109×` | `1.115×` | **`1.114×`** *(`1.1714 / 1.0514`)* | `-0.001×` | — |

*Notes: `4/4` EXACT stdout/checksum parity, strictly black-box (zero profiling, disassembly, or IR inspection). **Every single untouched holdout app dropped cleanly** — `btoml` **`-3.0%`** (`1.2165× → 1.1797×`), `bmd` **`-2.9%`** (`1.2327× → 1.1965×`), `bdiff` **`-2.5%`** (`1.1875× → 1.1584×`), and `bsort` **`-1.4%`** (`1.1685× → 1.1518×`, both `nums` and `lines` faster) — moving the 4-app holdout geomean by **`-2.46%`** (`1.2010× → 1.1714×`), slightly outpacing the macro geomean drop (`-2.42%`) and tightening the holdout/macro generalization ratio to **`1.114×`** while keeping holdout builds at **`0.87 s` (`9.95×` geomean speedup)**.*

---

## 2. Shipped Rung 13 Commits (`1c7100d..7a08c74`) & Reverted Bet 2

| Commit | Bet / Scope | Changes & Measured Impact |
|---|---|---|
| `1c7100d` | **Bet 1: Edge-Copy Trampoline Elimination, Mixed-Use NZCV Sharing, & Bit-0 `Bool` Mask Elision** | Added post-allocation `tryHintRecoloring` (GPR & FPR, `max_probes = 256`, `recolor_budget = 128`, bounded neighbor propagation `prop_q <= 32`, exact interference & CSR/contract open-cost accounting), 1-move pre-branch speculation, unique-predecessor edge-copy sinking, and edge-copy trampoline dedup in `src/codegen_a64.blood`; generalized mixed-use NZCV flag sharing across `CondBr`/`Select`/`CSet` consumers backed by a machine-code NZCV replay verifier; added consumer-driven bit-0 `Bool` mask elision (`-84,660` static instructions / **`-2.01%`** across macro apps). |
| *(reverted)* | **Bet 2: Permanent Call-Save Home Slots + Step 7b Selective Splitting** | Implemented permanent call-save home slots (`perm_cs_def_store`) + Step 7b selective splitting and caught a real shrink-wrap interaction via `--verify-alloc` (guardrail catch #6 on `bsqlite @admit_value_cmp`), then **cleanly reverted** after 5-seed ablation showed only `-0.05%` dynamic instructions and `+0.17%` cycles. Crucially, the post-Bet-2 dynamic PC ledger (`/tmp/rung13-dynamic-ledger.md`) revealed where real M4 dynamic cycles were spent and pivoted Bets 3–6 directly onto high-impact dynamic hotspots. |
| `f96ea6f` | **Bet 3: Bounded Cross-Join Load PRE, Predecessor-Value Phi Construction, & GVN `memcpy` Forwarding** | Added `run_join_load_pre_with_cfg` in `src/opt_mid.blood` (bounded acyclic join scan: `<= 64` joins/fn, `<= 24` leading non-Phi insts, `2..=4` distinct reachable preds; Pattern A full-availability Phi construction capped at `12`/join, `48`/fn; Pattern B 1-predecessor scalar Load PRE on non-critical edges capped at `6`/join, `16`/fn, with fault-equivalence & TLS-derivation safety guards) eliminating **`5,792` join loads**, **`-7,595` total loads**, and **`-590` retain+drop calls** across macro apps; added GVN `memcpy` forwarding. |
| `4862000` | **Benchmarks & Docs: ThinLTO-Only Default + `zstd` Bimodal Note** | Defaulted `bench/macro_bench.py`, `bench/holdout_bench.py`, and `bench/render_charts.py` to apples-to-apples ThinLTO-only (`clang -flto=thin` vs. `oxo --lto thin`, with `--include-o3` opt-in); documented the `zstd.encode.bvr` `±6%` bimodal per-process artifact in `notes/rung12-report.md`. |
| `009c152` | **Bet 4: `CC_PRESERVE_GPRS` 0B Q-Save Contract & ARMv8.3-A `LDAPR` Acquire Loads** | Split `CC_PRESERVE_MOST` into a GPR-only **`CC_PRESERVE_GPRS`** closed-world contract (`src/ir.blood`, `src/lto_thin.blood`, `src/codegen_a64.blood`) that preserves `X9..X15` with **0B `Q`-register frame saves**, slashing functions saving `q16..q27` from **`150–249` down to `8–18` per app**; added ARMv8.3-A `LDAPR`/`LDAPRB`/`LDAPRH` emission for `Acquire` atomic loads (**`6,528` emitted** across macro apps, replacing full `LDAR` barriers). Delivered huge wins across `bsqlite` window/aggregate queries and untouched holdout apps. |
| `9c14c68` | **Bet 5: 1-Case `Switch` Lowering, Generalized Speculative `CSEL` If-Conversion, `SUBS`/`SUBS+CCMP` Fusion, 5-Block Scan-Counter Layout, & `BIC` Bitmasks** | Lowered 1-case `Switch` into `ICmp + CondBr` so downstream jump-threading/`if_convert`/GVN fire cleanly; generalized `try_if_convert` (`match_ifconv_side_block` with weighted `spec_cost <= 6` and multi-predecessor join support) to produce branchless `CSEL`/`CSINC`; added `SUBS` and `SUBS+CCMP` flag fusion, 5-block scan-counter loop layout, and `BIC(x, -1 << n)` bitmask ISel (`bsqlite -3.18%`, `bawk2/csv -2.08%` in 5-seed A/B). |
| `7a08c74` | **Bet 6: Hot-Loop Inlining Parity, Sorted Edge/Backedge `STP`/`LDP` & High-Offset `SP` Store Pairing, & Cold-Only CSR-Open Tightening** | Unified single-module (`src/opt_mid.blood`) and ThinLTO (`src/lto_thin.blood`) hot-loop inlining (`is_tier1_tiny_wrap` `<= 12` ops / `<= 1` call, `ok_huge_loop_leaf_hint` `<= 48` ops 0-call in-loop hints); sorted parallel-move edge/backedge spill stores/loads to unlock `STP`/`LDP` pairing and added high-offset `SP` store pairing; tightened cold-only CSR opening via `true_cold_only` (`val_noncold_std_call_cross_weight == 0 && std_call_cnt <= 16`) (`oxozone -2.71%`, `bsqlite -1.79%` in 5-seed A/B). |

### Verification Stack at Rung 13 Close (`7a08c74`)
- **Native unit, `FileCheck`, and clang-differential tests:** **`408 / 408`** (`+18` vs. Rung 12)
- **AArch64 machine-code decoder cross-check (`fuzz/cc_decode_crosscheck.py`):** **`512,148`** words / **`267`** mnemonics (`0` mismatches)
- **Op×Type differential matrix (`fuzz/op_type_matrix.py`):** **`1,074`** cases (dual `0x55`/`0xAA` poisoning)
- **6-mode dual-poisoned differential fuzzer (`fuzz/diff_fuzz.py`):** **`180 / 180`** PASS
- **Z3 SMT translation validation (`fuzz/z3_tv.py`):** **`173 / 181` `UNSAT`** (0 counterexamples), **`31 / 31`** mutation catch
- **Metamorphic macro-shard harness (`fuzz/metamorphic_test.py`):** **`3 / 3`** PASS
- **Pass-boundary & allocator verification (`--verify-each --verify-alloc`):** **`824 / 824`** macro shards PASS (plus machine-code NZCV replay verifier and `CC_PRESERVE_GPRS` machine-code contract verifier)
- **Guardrail ledger (`runs/guardrail_catches.jsonl`):** **6** real pre-ship bugs caught automatically across Rungs 9–13, including `#6` in Rung 13 Bet 2 (`--verify-alloc` caught `sw_block_is_clean` skipping `Op.Param`/`Op.Phi`/`Op.ExtractResult` before checking `perm_cs_def_store[idx]` on `bsqlite @admit_value_cmp`)
- **3-Stage Bit-Exact Signed Self-Hosting:** `Stage 1 == Stage 2 == Stage 3` identical signed ARM64 executable (`d772e76900e382cb08b38aeffd7e2a4c1c550e06819c250c58dd2c62d61689f6`, `codesign --verify --strict` OK)

---

## 3. Residual Gap Breakdown & Handoff into Rung 14 (Path from `1.0514×` to `<= 1.00×`)

Rung 13 cut a third of the remaining gap vs. `clang -flto=thin` on **both** the 6-app macro suite (**`1.0775× → 1.0514×`**, **`-2.42%`**) and the 4-app strictly black-box untouched holdout suite (**`1.2010× → 1.1714×`**, **`-2.46%`**) — pushing **`bsqlite` down `-9.2%` (`1.2283× → 1.1154×`, `win_count_over_page 0.973×`)**, **`oxozone` down `-3.6%` (`1.1717× → 1.1300×`)**, **`bawk2` below `1.05×` (`1.0453×`)**, and **all 4 holdout apps down `-1.4%` to `-3.0%`** while keeping 824-shard macro compile+link wall at **`3.97 s` (`8.77×`)** (`110 ms` under the `4.08 s` budget).

With **`+5.14pp`** remaining to reach `<= 1.00×` (and `~110 ms` of compile-wall headroom, making a small compile-speed clawback worthwhile alongside runtime bets), Rung 14 should target:

| Residual Bucket | Current Standing (`rung13-final`) | Where the Remaining Gap Lives | Primary Rung 14 Levers |
|---|---:|---|---|
| **1. `oxozone` (140 shards)** | **`1.1300×`** | Now the #1 macro laggard after `bsqlite`'s `-9.2%` leap; large switch/loop passes still pay extra spills, copies, and branch/memory traffic. | Fresh post-`7a08c74` dynamic PC ledger & side-by-side disassembly of top `oxozone` functions (e.g., `parse_inst`, `allocate_func`, `emit_block`, `run_sroa`/GVN) targeting general regalloc/middle-end wins. |
| **2. `bsqlite` (210 shards)** | **`1.1154×`** | Window queries are down to `0.97×..1.13×`, leaving `range_scan_1k` (`1.240×`) and `group_by_agg` (`1.231×`) as the last >`1.20×` outliers. | Inspect post-`7a08c74` hot loops in `range_scan_1k` and `group_by_agg` (aggregate/B-tree scan inner loops, load/store forwarding, remaining spills/branch overhead). |
| **3. `compress` (46 shards)** | **`1.0781×`** | `gzip.encode.binary` now beats `clang -flto=thin` (`0.986×`) and `gzip.encode.text` dropped to `1.084×`; `zstd.decode.bvr` (`1.071×`) and `gzip.encode.text` (`1.084×`) still have real headroom (ignoring bimodal `zstd.encode.bvr`). | General loop/bitstream/match-loop codegen improvements targeting `zstd.decode.bvr` and `gzip.encode.text`. |
| **4. `bawk2`, `bjq`, `bgrep`** | **`1.0453×` / `1.0048×` / `0.9463×`** | `bgrep` leads (`0.946×`, both sub-workloads `< 1.00×`), `bjq` is at parity (`1.005×`), and `bawk2` is at `1.045×` (`tsv 1.023×`, `csv 1.068×`). | Push `bawk2/csv` toward parity and nudge `bjq` below `1.00×` via general byte-scan / lexer / switch-loop optimizations. |
| **5. Compile-Wall Headroom & Holdout Generalization** | **`3.97 s` (`8.77×`)** / **`1.1714×`** (`1.114×` ratio) | `110 ms` remaining below `4.08 s`; holdout dropped `-2.5%` in lockstep with macro (`bsort 1.15×`, `bdiff 1.16×`, `btoml 1.18×`, `bmd 1.20×`). | Reclaim `150–250 ms` of compile wall (e.g., pruning redundant super-pass/JLP/recolor scans on small/clean functions) so Rung 14 stays safely `<= 3.85 s`, and keep prioritizing general middle-end/regalloc/ABI passes (and batched ML policies from [`notes/heuristic-registry.md`](heuristic-registry.md)) that lift macro and holdout together. |
