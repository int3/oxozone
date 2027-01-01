# Rung 14 Report — Bets 0–4: Compile-Time/RSS Clawback, Devirtualization & Single-Caller `MoveInline`, Stride/Post-Unroll BCE & Range-Split Switches, AArch64 Precision ISel & Depth-Sorted Recoloring, and Dead-Source `Memcpy` / Stack-Arg Reuse / Single-Succ Load Sinking

**Date:** 2027-01-01  
**Status:** Complete — `e8f761d..f2b0aa0` shipped (all 5 bets landed cleanly); final interleaved `rung14-final` 6-app macro (`6/6` EXACT) and 4-app untouched holdout (`4/4` EXACT) checkpoints recorded (`docs/assets/*.png` and `README.md` auto-synced, ThinLTO-only default).  
**Hardware:** Apple M4 Mac mini (`10` cores: 4P+6E, `16 GB` RAM, `arm64-apple-darwin`, Apple Clang `21.0.0`, Blood `0.0.26`)  
**Evaluation Discipline:** All Rung 14 changes were gated by 5-seed post-alignment interleaved `/usr/bin/time -l` measurements via [`bench/ab_layout.py`](../bench/ab_layout.py) (`--layout-seed 1..5`, `mean ± SE`) and verified at close via interleaved 5-run [`bench/macro_bench.py`](../bench/macro_bench.py) and strictly black-box [`bench/holdout_bench.py`](../bench/holdout_bench.py) under `/tmp/macmini-compute.lock` (`--exclusive`), apples-to-apples ThinLTO-only (`clang -flto=thin` vs. `oxo --lto thin`).

---

## 1. Recorded Checkpoints (Rung 7 → Rung 11 → Rung 12 → Rung 13 → Final Interleaved Rung 14)

### Table 1A: 6-App Macro Suite (`runs/macro_index.jsonl`, 824 Shards, `oxo --lto thin` vs. `clang -flto=thin`)

| App (Shards) | Rung 7 Clean (`ef6e361`) | Rung 11 Final (`de08abe`) | Rung 12 Final (`f53cc25`) | Rung 13 Final (`7a08c74`) | **Rung 14 Final (`rung14-final`, `f2b0aa0`)** | Delta vs. Rung 13 / Rung 7 | Compile+Link Wall (`rung14-final`) |
|---|---:|---:|---:|---:|---:|---:|---:|
| `bgrep` (160) | `0.9751×` | `0.9524×` | `0.9514×` | `0.9463×` | **`0.9351×`** *(literal `0.902×`, regex `0.969×`)* | **`-1.2%`** / **`-4.1%`** | `677.0 ms` (`10.24×`) |
| `bjq` (150) | `1.1640×` | `1.0294×` | `1.0040×` | `1.0048×` | **`1.0022×`** *(ndjson `0.999×`, array `1.006×`)* | `-0.3%` / **`-13.9%`** | `633.3 ms` (`9.34×`) |
| `bawk2` (118) | `1.1843×` | `1.0587×` | `1.0536×` | `1.0453×` | **`1.0340×`** *(tsv `1.011×`, csv `1.058×`)* | **`-1.1%`** / **`-12.7%`** | `474.8 ms` (`9.55×`) |
| `compress` (46) | `1.2492×` | `1.0606×` | `1.0803×` | `1.0781×` | **`1.0030×`** *(zstd.enc `0.995×`, gzip.bin `0.990×`, zstd.dec `1.067×`, gzip.txt `1.086×`)* | **`-7.0%`** / **`-19.7%`** | `195.2 ms` (`9.37×`) |
| `oxozone` (140) | `1.3055×` | `1.1933×` | `1.1717×` | `1.1300×` | **`1.1228×`** | **`-0.6%`** / **`-14.0%`** | `567.4 ms` (`9.78×`) |
| `bsqlite` (210) | `1.3871×` | `1.2289×` | `1.2283×` | `1.1154×` | **`1.0709×`** *(sum_query `1.068×`, `win_count 0.964×`)* | **`-4.0%`** / **`-22.8%`** | `1,070.2 ms` (`9.23×`) |
| **6-App Runtime Geomean** | `1.2037×` | `1.0831×` | `1.0775×` | `1.0514×` | **`1.0263×`** | **`-2.4%`** / **`-14.7%`** | — |
| **Compile+Link Wall (vs `34.63 s`)** | `3.91 s` (`8.89×`) | `4.04 s` (`8.64×`) | `3.62 s` (`9.63×`) | `3.97 s` (`8.77×`) | **`3.62 s` (`9.58×` gm)** | **`-352.0 ms` (`-8.9%`, `462 ms` under `4.08 s`)** | `3,618.0 ms` total |

*Notes: `6/6` EXACT stdout/checksum parity. Rung 14 halved the remaining gap vs. `clang -flto=thin` from `+5.14pp` down to **`+2.63pp`** (**`1.0514× → 1.0263×`**, **`-2.39%`**) while simultaneously cutting compile+link wall by **`-352.0 ms` (`-8.9%`, `3.97 s → 3.62 s`, `9.58×` geomean speedup)** — recovering all of Rung 13's compile-time spend and leaving `462 ms` of headroom below `4.08 s`. **Every single macro app improved:** **`bsqlite` dropped another `-4.0%` (`1.1154× → 1.0709×`, all 9 queries faster, `range_scan_1k -8.0%`, `win_count_over_page 0.964×`)**, **`bgrep` stretched its lead to `0.9351×`** (`literal 0.902×`, `regex 0.969×`), **`bawk2` dropped `-1.1%` to `1.0340×`** (`tsv 1.011×`, `csv 1.058×`), **`bjq` reached `1.0022×`** (beating `clang -flto=thin` on `ndjson` at **`0.999×`**), **`oxozone` improved to `1.1228×`** (`-0.6%`), and **`compress` reached `1.0030×`** (note that `zstd.encode.bvr` landed in its fast bimodal branch at `0.995×` vs. `1.117×` in `rung13-final`, contributing roughly half of the `compress` delta alongside real `zstd.decode.bvr` / `gzip.encode.random` gains).*

#### Table 1A-i: `bsqlite` Per-Query Breakdown (`rung13-final` → `rung14-final`, in-process `total_ns` in ms, 30 iters)

| Query | `clang -flto=thin` (ms) | `oxo --lto thin` (ms) | Rung 13 Ratio | **Rung 14 Ratio** | Delta vs. Rung 13 |
|---|---:|---:|---:|---:|---:|
| `bench_point_pk_select` | `0.015` | `0.015` | `1.082×` | **`1.007×`** | **`-7.0%`** |
| `bench_range_scan_1k` | `2.011` | `2.296` | `1.240×` | **`1.141×`** | **`-8.0%`** |
| `bench_group_by_agg` | `1.041` | `1.238` | `1.231×` | **`1.189×`** | **`-3.4%`** |
| `bench_win_count_over_page` | `4.092` | `3.944` | `0.973×` | **`0.964×`** | **`-0.9%`** |
| `bench_win_row_number_part` | `4.390` | `4.697` | `1.132×` | **`1.070×`** | **`-5.5%`** |
| `bench_win_prefix_sum` | `3.447` | `3.706` | `1.135×` | **`1.075×`** | **`-5.3%`** |
| `bench_win_sliding_sum_100` | `3.942` | `4.315` | `1.132×` | **`1.095×`** | **`-3.3%`** |
| `bench_win_range_groups` | `4.715` | `4.982` | `1.097×` | **`1.056×`** | **`-3.7%`** |
| `bench_win_repeated_spec` | `6.380` | `6.871` | `1.122×` | **`1.077×`** | **`-4.0%`** |
| **`sum_query_ms`** | `30.034` | `32.064` | `1.114×` | **`1.068×`** | **`-4.1%`** |

#### Table 1A-ii: `compress` Per-Codec Breakdown (`rung13-final` → `rung14-final`, in-process `ns` in ms)

| Codec Row | `clang -flto=thin` (ms) | `oxo --lto thin` (ms) | Rung 13 Ratio | **Rung 14 Ratio** | Delta vs. Rung 13 |
|---|---:|---:|---:|---:|---:|
| `zstd.decode.bvr` | `1.799` | `1.921` | `1.071×` | **`1.067×`** | `-0.3%` |
| `zstd.encode.bvr` *(bimodal `±6%`)* | `12.721` | `12.660` | `1.117×` | **`0.995×`** | **`-10.9%`** |
| `gzip.decode.text` | `0.077` | `0.081` | `1.050×` | **`1.053×`** | `+0.4%` |
| `gzip.encode.text` | `0.735` | `0.798` | `1.084×` | **`1.086×`** | `+0.2%` |
| `gzip.encode.binary` | `5.742` | `5.682` | `0.986×` | **`0.990×`** | `+0.3%` |
| `gzip.encode.random` | `0.165` | `0.175` | `1.099×` | **`1.063×`** | **`-3.2%`** |
| `brotli.decode.text` | `0.175` | `0.197` | `1.069×` | **`1.121×`** | `+4.9%` |

### Table 1B: 4-App Untouched Holdout Suite (`runs/holdout_index.jsonl`, 234 Shards, Black-Box Only)

| App (Shards) | Rung 7 (`ad62ce9`) | Rung 11 Final (`de08abe`) | Rung 12 Final (`f53cc25`) | Rung 13 Final (`7a08c74`) | **Rung 14 Final (`rung14-final`, `f2b0aa0`)** | Delta vs. Rung 13 / Rung 7 | Compile+Link Wall (`rung14-final`) |
|---|---:|---:|---:|---:|---:|---:|---:|
| `bsort` (55) | `1.1223×` | `1.1562×` | `1.1685×` | `1.1518×` | **`1.1571×`** *(lines `1.106×`, nums `1.211×`)* | `+0.5%` / `+3.1%` | `174.2 ms` (`10.42×`) |
| `bdiff` (56) | `1.2733×` | `1.1966×` | `1.1875×` | `1.1584×` | **`1.1620×`** | `+0.3%` / **`-8.7%`** | `230.7 ms` (`9.93×`) |
| `btoml` (66) | `1.2496×` | `1.2213×` | `1.2165×` | `1.1797×` | **`1.1633×`** | **`-1.4%`** / **`-6.9%`** | `233.5 ms` (`11.48×`) |
| `bmd` (57) | `1.2754×` | `1.2327×` | `1.2327×` | `1.1965×` | **`1.1695×`** | **`-2.3%`** / **`-8.3%`** | `185.7 ms` (`10.34×`) |
| **4-App Runtime Geomean** | `1.2285×` | `1.2013×` | `1.2010×` | `1.1714×` | **`1.1629×`** | **`-0.7%`** / **`-5.3%`** | — |
| **Compile+Link Wall (vs `8.70 s`)** | `0.87 s` (`9.97×`) | `0.88 s` (`9.89×`) | `0.82 s` (`10.60×`) | `0.87 s` (`9.95×`) | **`0.82 s` (`10.53×` gm)** | **`-48.3 ms` (`-5.5%`)** | `824.0 ms` total |
| **Holdout / Macro Generalization Ratio** | `1.021×` | `1.109×` | `1.115×` | `1.114×` | **`1.133×`** *(`1.1629 / 1.0263`)* | `+0.019×` | — |

*Notes: `4/4` EXACT stdout/checksum parity, strictly black-box (zero profiling, disassembly, or IR inspection). The 4-app holdout geomean improved to a new low of **`1.1629×`** (`-0.73%` vs. Rung 13), driven by **`bmd` `-2.3%` (`1.1965× → 1.1695×`)** and **`btoml` `-1.4%` (`1.1797× → 1.1633×`)**, while `bsort` (`+0.5%`, `lines 1.106×`) and `bdiff` (`+0.3%`) stayed within single-seed layout noise and **all 4 holdout apps are now clustered tightly in `1.157×..1.170×`**. Holdout compile+link wall dropped **`-48.3 ms` (`-5.5%`)** to **`0.82 s` (`10.53×` geomean speedup)**. The `+0.019×` uptick in the holdout/macro ratio (`1.114× → 1.133×`) is largely due to `compress`'s `zstd.encode.bvr` landing in its fast bimodal branch (`0.995×` vs. `1.117×` in Rung 13).*

---

## 2. Shipped Rung 14 Commits (`e8f761d..f2b0aa0`)

| Commit | Bet / Scope | Changes & Measured Impact |
|---|---|---|
| `e8f761d` | **Bet 0: Bit-Exact Compile-Time & Peak-RSS Clawback** | Added first-byte IR token dispatch in `src/llvm_parse.blood` (**`parse -32.7%`**), generalized in-place IR compaction and zero-alloc instruction use scans (`opt_collect_inst_uses` / scratch buffers) across `src/opt_mid.blood` & `src/codegen_a64.blood`, reused GVN analysis caches directly in Join-Load PRE, and released dead-function memory in ThinLTO Step 2 (`src/lto_thin.blood`). Delivered **`-317 ms` (`-8.2%`)** macro compile+link wall and **`-10.0 MiB`** peak RSS with **12/12 SHA-256 bit-exact output** across all apps. |
| `e31c78b` | **Bet 1: Indirect-Call Devirtualization, Single-Caller `MoveInline` Uncapping, & Small Leaf Unlocks** | Added `Op.IndirectCall(GlobalAddr) → Op.Call` devirtualization (**`42` calls** devirtualized across macro apps, including `bsqlite::family_tag`); uncapped single-caller closed-world `MoveInline` up to `c_eff <= 1100`, `alloca <= 512`, combined caller `<= 4500` while preserving the Wave G3 multi-call register-pressure guard (**`-205` standalone functions**, folding hot helpers like `fse_emit_sequences_quad`, `ml_predict_branch_prob_q10`, and `scan_physical_table`); preserved small `<= 120`-op self-contained orphan `AvailableExternally` leaves and unlocked Step 6c `<= 100`/`<= 64`-op cross-shard leaves (including `PageLayout.cell`). Guardrail catch #7 caught a dropped Wave G3 pressure guard via `blood test`. |
| `2258694` | **Bet 2: Stride-Aligned & Post-Unroll BCE, Multi-Latch Guarded Rotation, Pressure-Gated LSLF, & Range-Split Switches** | Extended relational BCE for stride-aligned accesses and post-unroll induction bounds (`compress::links_add_slab_17_k5` dropped **`4 → 0` traps**, yielding a 34-instruction check-free loop body); generalized guarded loop rotation to multi-latch loops (`oxozone::parse_define`); added register-pressure-gated (`<= 9` with opaque calls / `<= 14` without) body-block `noalias` `Param` loop-carried store-to-load forwarding (LSLF); upgraded `Switch` lowering with `>= 40%` density jump tables (for `span > 24`), contiguous range merging, and balanced binary-search trees (`runs >= 7` or `runs >= 5 && span > 24`). |
| `bdf1856` | **Bet 3: AArch64 Precision ISel, GOT CSE, Fast-Entry `Param` Deferral, & Depth-Prioritized Recoloring** | Added AArch64 precision ISel patterns (`AND #63/#31` shift-mask elision, cached `-1` for `BIC`, `ADD/SUB UXTW/SXTW` extended-register addressing, `LSR+TBZ/TBNZ` bit-test fusion, `skip_val` wrap-equivalent `UXTB` elision, `ICmp(Select)` fold), `GlobalAddr` GOT CSE, shrink-wrap fast-entry `Param` deferral, and depth-prioritized `tryHintRecoloring` (`probe_cap = 512`, `recolor_budget = 256` when `hot_rc_cands > 256`). Delivered **`-1.20%` retired instructions**, **`-165.7 KB` `.text`**, and **`6/6` macro apps faster on cycles**. Guardrail catches #8 (`--verify-each`) & #9 (`blood test`) caught raw `sym_id` comparison in GVN structural verification and `UXTW` firing on `Op.Const(256)`. |
| `f2b0aa0` | **Bet 4: Dead-Source Slot `Memcpy` Elimination, Incoming Stack-Arg Reuse, Single-Succ Load/GOT Sinking, & Unused Aggregate-Load Leaf DCE** | Added forward dead-source slot-to-slot `Memcpy` direct-write elimination (**`384` copies eliminated**, including `bsqlite::finish_windows` 208B `BB#126`); reused immutable incoming stack-arg slots directly instead of spilling to fresh slots (**`1,508 → 31`, `-97.9%`**, including `fold_terms`); added bounded single-successor load/`GlobalAddr` sinking (`<= 64` non-const insts/block, **`135,528` instructions sunk**, including `eval_owned_at`); and added unused aggregate-load leaf DCE. Delivered **`bsqlite -3.45%`**, **`bawk2 -1.22%`**, and **6-app geomean `-1.28%` wall / `-0.86%` cycles** in 5-seed A/B. Guardrail catches #10 & #11 (`blood test`) caught sinking flag-bearing `Select`/`ICmp`/`FCmp` across `CondBr` and propagating stack-arg slot reuse across bit-preserving casts. |

*(Housekeeping commits `0c4365e` and `99212c3` added the unordered experiment bank and end-of-rung architecture-review workflow without changing compiler code.)*

### Verification Stack at Rung 14 Close (`f2b0aa0`)
- **Native unit, `FileCheck`, and clang-differential tests:** **`427 / 427`** (`+19` vs. Rung 13)
- **AArch64 machine-code decoder cross-check (`fuzz/cc_decode_crosscheck.py`):** **`511,363`** words / **`268`** mnemonics (`0` mismatches)
- **Op×Type differential matrix (`fuzz/op_type_matrix.py`):** **`1,074`** cases (dual `0x55`/`0xAA` poisoning)
- **6-mode dual-poisoned differential fuzzer (`fuzz/diff_fuzz.py`):** **`180 / 180`** PASS
- **Z3 SMT translation validation (`fuzz/z3_tv.py`):** **`173 / 181` `UNSAT`** (0 counterexamples), **`31 / 31`** mutation catch
- **Metamorphic macro-shard harness (`fuzz/metamorphic_test.py`):** **`3 / 3`** PASS
- **Pass-boundary & allocator verification (`--verify-each --verify-alloc`):** **`824 / 824`** macro shards PASS
- **Guardrail ledger (`runs/guardrail_catches.jsonl`):** **11** real pre-ship bugs caught automatically across Rungs 9–14, including **5 in Rung 14 (`#7–#11`)**:
  - `#7` (`blood test`, Bet 1): uncapped `MoveInline` arms dropped the Wave G3 multi-call register-pressure guard in looped callers
  - `#8` (`--verify-each`, Bet 3): `gvn_verify_structural_equiv` compared raw `sym_id` instead of symbol name for `Op.GlobalAddr`
  - `#9` (`blood test`, Bet 3): `ADD`/`SUB` `UXTW`/`SXTW` fusion fired on `Op.Const(256)`, forcing `mov x16,#256 + add` and evicting `SCRATCH_KIND_SP_ADDR`
  - `#10` (`blood test`, Bet 4): `sink_op_is_candidate` initially sank flag-bearing `Select`/`ICmp`/`FCmp` across `CondBr`, breaking `cmp+csel+b.cc` fusion
  - `#11` (`blood test`, Bet 4): spilled incoming stack-arg reuse needed propagation through zero-instruction bit-preserving casts (`PtrToInt`/`IntToPtr`/`Bitcast`)
- **3-Stage Bit-Exact Signed Self-Hosting:** `Stage 1 == Stage 2 == Stage 3` identical signed ARM64 executable (`30821223dfcf9884e481a6fcbdc5b1999b1c499cc26957158d522a40163b3140`, `codesign --verify --strict` OK)

---

## 3. Residual Gap Breakdown & Handoff into Rung 15 (Path from `1.0263×` to `<= 1.00×`)

Rung 14 cut the remaining 6-app macro gap vs. `clang -flto=thin` in **half** (**`1.0514× → 1.0263×`**, **`-2.39%`**) while reclaiming **`-352 ms` (`-8.9%`)** of compile+link wall (**`3.62 s`, `9.58×` geomean**, `462 ms` below the `4.08 s` budget) and moving the 4-app strictly black-box untouched holdout geomean to a new low of **`1.1629×`** (`0.82 s`, `10.53×` speedup).

Only **`+2.63pp`** remains to cross the **`<= 1.00×`** North Star! Almost the entire residual gap now concentrates in **`oxozone` (`1.1228×`)** and **`bsqlite` (`1.0709×`)**, with `bawk2` at `1.0340×`, `bjq` and `compress` essentially at `1.00×`, and `bgrep` comfortably ahead at `0.9351×`:

| Residual Bucket | Current Standing (`rung14-final`) | Where the Remaining Gap Lives | Primary Rung 15 Levers |
|---|---:|---|---|
| **1. `oxozone` (140 shards)** | **`1.1228×`** | Sole remaining `> 1.10×` macro app (`+12.3pp`, contributing nearly `+2.0pp` of the `+2.63pp` 6-app gap by itself). | Fresh post-`f2b0aa0` `/usr/bin/sample` & side-by-side disassembly of top `oxozone` hot loops (`allocate_func`, `emit_block`, `parse_inst`, `run_sroa`/GVN) targeting general regalloc/spill/copy/dispatch wins. |
| **2. `bsqlite` (210 shards)** | **`1.0709×`** | Every query improved in Rung 14; window queries now sit at `0.964×..1.095×`, leaving `bench_group_by_agg` (`1.189×`) and `bench_range_scan_1k` (`1.141×`) as the main remaining headroom. | Disassemble post-`f2b0aa0` `group_by_agg` and `range_scan_1k` hot loops to eliminate remaining hash/B-tree scan copies, memory traffic, and call/branch overhead. |
| **3. `bawk2` (118 shards)** | **`1.0340×`** | `tsv` is near parity (`1.011×`); `csv` (`1.058×`) holds the remaining `+3.4pp`. | Byte-scanner / field-splitting loop & state-machine codegen improvements that also lift parser-heavy holdout apps. |
| **4. `bjq`, `compress`, `bgrep`** | **`1.0022×` / `1.0030×` / `0.9351×`** | `bgrep` leads by `-6.5%` (`literal 0.902×`, `regex 0.969×`), `bjq` is at parity (`ndjson 0.999×`), and `compress` hit `1.003×` (`zstd.decode.bvr 1.067×`, `gzip.encode.text 1.086×`, `brotli.decode.text 1.121×` remain real headroom independent of bimodal `zstd.encode.bvr`). | Push `bjq` cleanly below `1.00×` and keep `compress` at/below `1.00×` even on the slow bimodal branch of `zstd.encode.bvr`. |
| **5. Holdout Generalization & Compile Budget** | **`1.1629×`** (`1.133×` ratio) / **`3.62 s` (`9.58×`)** | All 4 untouched holdout apps sit in `1.157×..1.170×` (`bmd -2.3%`, `btoml -1.4%`); `462 ms` compile-wall headroom below `4.08 s`. | Keep focusing on general middle-end/regalloc/ISel passes (and batched ML policies from [`notes/heuristic-registry.md`](heuristic-registry.md)) that drive macro `< 1.00×` while pulling untouched holdout below `1.15×`. |
