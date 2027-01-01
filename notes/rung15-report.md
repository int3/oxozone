# Rung 15 Report — Bets 1–4: Join-Phi Spill-Web Coalescing & Trap-Only Frameless Leaves, Decision-Log Precision Inlining, V128 Constant Pool / 2×8B→V128 Forwarding / Zero-Spill Loop Promotion / Precision ISel, and Acyclic Non-Exit Jump Threading & Correlated-Diamond Merging

**Date:** 2027-01-01  
**Status:** Complete — `df5db67..e3e1da5` shipped (all 4 bets landed cleanly, 0 reverts); final interleaved `rung15-final` 6-app macro (`6/6` EXACT, **`1.0137×`**) and 4-app untouched holdout (`4/4` EXACT, **`1.1540×`**) checkpoints recorded (`docs/assets/*.png` and `README.md` auto-synced, ThinLTO-only default).  
**Hardware:** Apple M4 Mac mini (`10` cores: 4P+6E, `16 GB` RAM, `arm64-apple-darwin`, Apple Clang `21.0.0`, Blood `0.0.26`)  
**Evaluation Discipline:** All Rung 15 changes were gated by 5-seed post-alignment interleaved `/usr/bin/time -l` measurements via [`bench/ab_layout.py`](../bench/ab_layout.py) (`--layout-seed 1..5`, `mean ± SE`, equal-length `argv[0]`) and verified at close via interleaved 5-run [`bench/macro_bench.py`](../bench/macro_bench.py) and strictly black-box [`bench/holdout_bench.py`](../bench/holdout_bench.py) under `/tmp/macmini-compute.lock` (`--exclusive`), apples-to-apples ThinLTO-only (`clang -flto=thin` vs. `oxo --lto thin`).

---

## 1. Recorded Checkpoints (Rung 7 → Rung 12 → Rung 13 → Rung 14 → Final Interleaved Rung 15)

### Table 1A: 6-App Macro Suite (`runs/macro_index.jsonl`, 824 Shards, `oxo --lto thin` vs. `clang -flto=thin`)

| App (Shards) | Rung 7 Clean (`ef6e361`) | Rung 12 Final (`f53cc25`) | Rung 13 Final (`7a08c74`) | Rung 14 Final (`f2b0aa0`) | **Rung 15 Final (`rung15-final`, `e3e1da5`)** | Delta vs. Rung 14 / Rung 7 | Compile+Link Wall (`rung15-final`) | Peak RSS (`--jobs 6`) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `bgrep` (160) | `0.9751×` | `0.9514×` | `0.9463×` | `0.9351×` | **`0.9311×`** *(literal `0.889×`, regex `0.975×`)* | **`-0.4%`** / **`-4.5%`** | `727.9 ms` (`9.52×`) | `326.3 MiB` |
| `compress` (46) | `1.2492×` | `1.0803×` | `1.0781×` | `1.0030×` | **`0.9938×`** *(zstd.enc `0.989×`, gzip.bin `0.986×`, brotli.dec `0.989×`, zstd.dec `1.060×`)* | **`-0.9%`** / **`-20.4%`** | `216.0 ms` (`8.47×`) | `121.5 MiB` |
| `bjq` (150) | `1.1640×` | `1.0040×` | `1.0048×` | `1.0022×` | **`0.9986×`** *(ndjson `0.999×`, array `0.999×`)* | **`-0.4%`** / **`-14.2%`** | `692.9 ms` (`8.54×`) | `264.9 MiB` |
| `bawk2` (118) | `1.1843×` | `1.0536×` | `1.0453×` | `1.0340×` | **`1.0250×`** *(tsv `0.993×`, csv `1.059×`)* | **`-0.9%`** / **`-13.5%`** | `509.1 ms` (`8.90×`) | `249.2 MiB` |
| `bsqlite` (210) | `1.3871×` | `1.2283×` | `1.1154×` | `1.0709×` | **`1.0579×`** *(sum_query `1.055×`, `win_count 0.959×`)* | **`-1.2%`** / **`-23.7%`** | `1,156.4 ms` (`8.54×`) | `480.5 MiB` |
| `oxozone` (140) | `1.3055×` | `1.1717×` | `1.1300×` | `1.1228×` | **`1.0831×`** | **`-3.5%`** / **`-17.0%`** | `757.5 ms` (`7.33×`) | `357.9 MiB` |
| **6-App Runtime Geomean** | `1.2037×` | `1.0775×` | `1.0514×` | `1.0263×` | **`1.0137×`** | **`-1.2%`** / **`-15.8%`** | — | `480.5 MiB` max |
| **Compile+Link Wall (vs `34.63 s`)** | `3.91 s` (`8.89×`) | `3.62 s` (`9.63×`) | `3.97 s` (`8.77×`) | `3.62 s` (`9.58×`) | **`4.06 s` (`8.52×` gm)** | `+441.8 ms` (`+12.2%`, `20 ms` under `4.08 s`) | `4,059.8 ms` total | — |

*Notes: `6/6` EXACT stdout/checksum parity. Rung 15 cut the remaining gap vs. `clang -flto=thin` nearly in **half again**, from `+2.63pp` down to **`+1.37pp`** (**`1.0263× → 1.0137×`**, **`-1.23%`**). **Every single one of the 6 macro apps improved vs. Rung 14**, and **3 of 6 macro apps now beat `clang -flto=thin` outright:** **`bgrep` (`0.9311×`, `literal 0.889×`)**, **`compress` (`0.9938×`, all 7/7 codecs improved; `zstd.encode.bvr` landed in matching fast bimodal mode for both `oxo_thin` at `12.632 ms` and `clang_thin` at `12.777 ms`, `0.989×`)**, and **`bjq` (`0.9986×`, both `ndjson 0.999×` and `array 0.999×` beating `clang_thin`)**. **`oxozone`** delivered the biggest single-app breakthrough of the rung (**`-3.5%`, `1.1228× → 1.0831×`**, breaking `< 1.10×` for the first time), **`bsqlite`** dropped another **`-1.2%` (`1.0709× → 1.0579×`)**, and **`bawk2`** dropped **`-0.9%` to `1.0250×`** (`tsv` now beating `clang_thin` at **`0.993×`**). Clean compile+link wall rose `+441.8 ms` to `4,059.8 ms` (`4.06 s`, `8.52×` geomean speedup) — still `20.2 ms` under the `4.08 s` budget, flagging a bit-exact Rung 16 Bet 0 compile-time/RSS clawback as the clean opening move for Rung 16.*

#### Table 1A-i: `bsqlite` Per-Query Breakdown (`rung14-final` → `rung15-final`, in-process `total_ns` in ms, 30 iters)

| Query | `clang -flto=thin` (ms) | `oxo --lto thin` (ms) | Rung 14 Ratio | **Rung 15 Ratio** | Delta vs. Rung 14 |
|---|---:|---:|---:|---:|---:|
| `bench_point_pk_select` | `0.015` | `0.016` | `1.007×` | `1.097×` | `+8.9%` *(15 µs floor)* |
| `bench_range_scan_1k` | `1.996` | `2.207` | `1.141×` | **`1.106×`** | **`-3.1%`** |
| `bench_group_by_agg` | `1.058` | `1.235` | `1.189×` | **`1.167×`** | **`-1.9%`** |
| `bench_win_count_over_page` | `4.161` | `3.991` | `0.964×` | **`0.959×`** | **`-0.5%`** |
| `bench_win_row_number_part` | `4.471` | `4.752` | `1.070×` | **`1.063×`** | **`-0.7%`** |
| `bench_win_prefix_sum` | `3.517` | `3.764` | `1.075×` | **`1.070×`** | **`-0.4%`** |
| `bench_win_sliding_sum_100` | `4.022` | `4.342` | `1.095×` | **`1.080×`** | **`-1.4%`** |
| `bench_win_range_groups` | `4.793` | `5.025` | `1.056×` | **`1.048×`** | **`-0.8%`** |
| `bench_win_repeated_spec` | `6.559` | `6.949` | `1.077×` | **`1.060×`** | **`-1.6%`** |
| **`sum_query_ms`** | `30.592` | `32.282` | `1.068×` | **`1.055×`** | **`-1.2%`** |

#### Table 1A-ii: `compress` Per-Codec Breakdown (`rung14-final` → `rung15-final`, in-process `ns` in ms)

| Codec Row | `clang -flto=thin` (ms) | `oxo --lto thin` (ms) | Rung 14 Ratio | **Rung 15 Ratio** | Delta vs. Rung 14 |
|---|---:|---:|---:|---:|---:|
| `zstd.decode.bvr` | `1.820` | `1.930` | `1.067×` | **`1.060×`** | **`-0.7%`** |
| `zstd.encode.bvr` *(bimodal `±6%`)* | `12.777` | `12.632` | `0.995×` | **`0.989×`** | **`-0.7%`** |
| `gzip.decode.text` | `0.079` | `0.080` | `1.053×` | **`1.018×`** | **`-3.4%`** |
| `gzip.encode.text` | `0.743` | `0.791` | `1.086×` | **`1.065×`** | **`-1.9%`** |
| `gzip.encode.binary` | `5.813` | `5.731` | `0.990×` | **`0.986×`** | **`-0.4%`** |
| `gzip.encode.random` | `0.168` | `0.175` | `1.063×` | **`1.042×`** | **`-1.9%`** |
| `brotli.decode.text` | `0.186` | `0.184` | `1.121×` | **`0.989×`** | **`-11.7%`** |

### Table 1B: 4-App Untouched Holdout Suite (`runs/holdout_index.jsonl`, 234 Shards, Black-Box Only)

| App (Shards) | Rung 7 (`ad62ce9`) | Rung 12 Final (`f53cc25`) | Rung 13 Final (`7a08c74`) | Rung 14 Final (`f2b0aa0`) | **Rung 15 Final (`rung15-final`, `e3e1da5`)** | Delta vs. Rung 14 / Rung 7 | Compile+Link Wall (`rung15-final`) |
|---|---:|---:|---:|---:|---:|---:|---:|
| `bsort` (55) | `1.1223×` | `1.1685×` | `1.1518×` | `1.1571×` | **`1.1425×`** *(lines `1.087×`, nums `1.201×`)* | **`-1.3%`** / `+1.8%` | `182.6 ms` (`9.94×`) |
| `bdiff` (56) | `1.2733×` | `1.1875×` | `1.1584×` | `1.1620×` | **`1.1438×`** | **`-1.6%`** / **`-10.2%`** | `253.4 ms` (`9.04×`) |
| `btoml` (66) | `1.2496×` | `1.2165×` | `1.1797×` | `1.1633×` | **`1.1447×`** | **`-1.6%`** / **`-8.4%`** | `280.5 ms` (`9.55×`) |
| `bmd` (57) | `1.2754×` | `1.2327×` | `1.1965×` | `1.1695×` | `1.1856×` | `+1.4%` / **`-7.0%`** | `197.5 ms` (`9.72×`) |
| **4-App Runtime Geomean** | `1.2285×` | `1.2010×` | `1.1714×` | `1.1629×` | **`1.1540×`** | **`-0.8%`** / **`-6.1%`** | — |
| **Compile+Link Wall (vs `8.70 s`)** | `0.87 s` (`9.97×`) | `0.82 s` (`10.60×`) | `0.87 s` (`9.95×`) | `0.82 s` (`10.53×`) | **`0.91 s` (`9.56×` gm)** | `+90.0 ms` (`+10.9%`) | `914.0 ms` total |
| **Holdout / Macro Generalization Ratio** | `1.021×` | `1.115×` | `1.114×` | `1.133×` | **`1.138×`** *(`1.1540 / 1.0137`)* | `+0.005×` | — |

*Notes: `4/4` EXACT stdout/checksum parity, strictly black-box (zero profiling, disassembly, or IR inspection). The 4-app untouched holdout geomean reached a new all-time low of **`1.1540×`** (`-0.77%` vs. Rung 14), with **3 of 4 untouched apps (`bsort 1.1425×`, `bdiff 1.1438×`, `btoml 1.1447×`) dropping cleanly below `1.15×`** (`bsort_lines` now `1.087×`). Holdout and macro improved nearly in lockstep (`-0.77%` holdout vs. `-1.23%` macro), holding the generalization ratio essentially flat (`1.133× → 1.138×`, `+0.005×`).*

---

## 2. Shipped Rung 15 Commits (`df5db67..e3e1da5`)

| Commit | Bet / Scope | Changes & Verified 5-Seed A/B Impact |
|---|---|---|
| `df5db67` | **Bet 1: Pass-Through Join-Phi Spill-Web Coalescing, Cross-Block Scaled-Index Fusion, & Trap-Only Leaf `FP/LR` Elimination** | Identified pass-through post-grow join Phis (`pt_phi_hdr`, `eff_hot_non_phi_uses <= 1`, non-overlapping with header Phi `h`) to keep them coalesced in `h`'s spill slot online/post-GPR and co-promoted into `h`'s GPR under H3c; relaxed cross-block scaled-index fusion across all 3 `fused_idx_uses` sites with consumer weight/depth propagation (`oxozone::compact_func` `-160` insns / `-5.55%`, eliminating all 5× `[sp,#0x220]` reloads and 24B struct spill bounce); omitted prologue/epilogue `FP/LR` on zero-frame trap-only leaves (`812` functions converted across 6 apps, incl. `bawk2::rec_mask64`, with independent pre-emit `verify_alloc` Check #6b + post-emit `verify_trap_only_fp_lr_machine_code` BFS verifier). **5-seed A/B:** 6-app geomean **`-0.55% ± 0.26%` cycles**, **`-0.69% ± 0.00%` retired insns**, **`-0.50% ± 0.25%` wall**, **`-13.4 KB` `.text`** (`oxozone -2.00%` cycles / `-2.50%` insns / `-2.10%` wall, `compress -1.34%` cycles). Guardrail catch #12 (`verify_shrink_wrap_machine_code`) caught `sw_block_is_clean` permitting `CmpXchg`/`AtomicRmw` with non-register pointer inside shrink-wrap fast-path prefix `F`. |
| `73e4a20` | **Bet 2: Decision-Log Precision Inlining Unlocks (ThinLTO + Single-Module Parity)** | Built from an exact first-rejecting-predicate decision log across all 15 hot uninlined call sites; widened Phase 1.5 pre-opt for `inlinehint <= 600` / small `<= 140`-op hint leaves / `is_wrapper_inner` (`sole_caller <= 500`), relaxed Phase 1.5b frozen-leaf caps (`inlinehint <= 48`, `alwaysinline sret <= 48` up to `32B` alloca, TLS-only `alwaysinline <= 48`), added small-caller (`init_eff <= 300`) non-loop zero-hot-call (`<= 120` ops, `cold_calls >= 1`, `pair_sites == 1`) & TLS-only leaf (`<= 65` ops) unlocks, relaxed `opt_move_inline_profitable` for mutually-exclusive tail-call dispatchers (`non_tail_hot_calls == 0`), and raised Phase 2 priority-3 batch cap `128 → 384` (unstarving `vm_exec_loop` → `8× rec_mask64`, `vm_cmp_field_bytes_vs_num` → `parse_awk_num_bytes`, `eval_cmp` → `cmp_num_slice`, `std.rt.buf_alloc_*` → `cache_take`, `std.Map.*` → `seek_*`) while keeping the Wave G3 `non_tls >= 2` guard intact after ablation. **Verified A/B:** `bawk2_csv` **`-2.63%` insns**, `bgrep_literal` **`-3.12%` cycles**, `oxozone` **`-0.31%` cycles**, 3-seed 6-app ablation confirmed **`-0.78%` geomean cycles** (`+0.48%` lost if reverted), `+24.8 ms` compile wall. |
| `fe5bddc` | **Bet 3: Shared 16B-Aligned V128 Constant Pool, 2×8B→V128 GVN Forwarding, Zero-Spill Loop `SlotAddr`/`vzero` Promotion, Precision ISel (`LDRSH`/`LDRSW`/`SMADDL`/`CINC`), & 4+-Way `Or(ICmp)` Bitmask Switch** | Added deduplicated 16B-aligned `OdrMergeable`/`HiddenWeakDef` V128 constant pool (`dup.2d` `1,259 → 196`, pool `ldr q` `88 → 1,202`), GVN 2×8B→`Load(Ty.V128)` forwarding + `FMOV Dd, Xn` lane-0 zeroing (`std.seek_9fd137` frame `#0x60 → #0x40`), C2d-GPR/FPR + H3c zero-spill loop `SlotAddr` & `MOVI` `VConst` promotion (`add x, sp, #off` `-2,151`) + `cc_decode_insn`-verified intra-block `vscratch0` zero-cache, `LDRSH`/`LDRSW`/`SMADDL`/`SMSUBL`/`SMULL`/`CINC` ISel (`cinc` `+195`, `ldrsw` `+15`, `ldrsh` `0 → 9`), and 4+-leaf `Or(ICmp)` → `Op.Switch` bitmask routing (`lsr x17` `+191`, incl. `skip_ws`). **5-seed A/B:** 6-app geomean **`-0.22% ± 0.21%` cycles**, **`-0.21% ± 0.00%` retired insns**, **`-0.28% ± 0.10%` wall**, **`-0.20%` `.text`** (`oxozone -0.65%` cycles / `-0.71%` insns / `-0.75%` wall, `bgrep -0.45%` cycles, `bsqlite -0.45%` cycles, `bjq -0.46%` cycles). Guardrail catch #13 (`--verify-each`) caught `run_fold_bool_tree_to_switch` omitting `succ0`/`succ1` update on in-place `CondBr → Switch` rewrite. |
| `e3e1da5` | **Bet 4: Acyclic Non-Exit Jump Threading, Phi-Trampoline Forwarding, Correlated-Diamond Merging, & `Switch`/`ICmp` Edge Facts** | Added exact flat outside-use dominance repair (`ou_head`/`ou_inst`/`ou_blk`/`ou_next`, `thread_dom_child`, `thread_child_protected_from_bypass`) unlocking batched acyclic non-exit & loop-backedge constant-Phi/correlated-branch threading; added Phase 0 Phi-only `Br(D)` trampoline forwarding (`2..=16` preds, `d_pcnt + t_preds <= 32`); added Component 3 consecutive correlated-diamond merging (Shapes 1–3, eliminating repeated `tbz w28, #0` diamonds in `bsqlite::fold_terms` and `oxozone::compact_func`); and added `Switch`/scalar-`ICmp` edge implication facts across `idom` ancestor edges (`run_jump_threading_cached` cap `3 → 8` rounds, breaking after dominance-dependent CFG mutations so `cfg.idom` stays exact). Eliminated **`3,055` redundant branches** (`2,462` threaded + `593` diamond merges) and **`-220.0 KB` `.text`** across 6 apps (`bsqlite -88 KB`, `bawk2 -51 KB`). **5-seed A/B:** **all 6/6 apps improved simultaneously** on cycles, insns, wall, and `.text` — 6-app geomean **`-0.31% ± 0.11%` cycles**, **`-1.36% ± 0.00%` retired insns**, **`-0.28% ± 0.17%` wall**, **`-1.26%` `.text`** (`bgrep_regex -3.75%` insns, `bjq -2.14%` insns, `bsqlite -1.54%` insns / `-0.45%` cycles, `bawk2 -1.46%` insns / `-0.50%` cycles, `oxozone -0.47%` cycles). Guardrail catch #14 (`--verify-each`) caught stale `cfg.idom`/`pred_flat` after earlier Phase 0 / Part A CFG mutation in `bgrep.try_search_flat_striped`. |

### Verification Stack at Rung 15 Close (`e3e1da5`)
- **Native unit, `FileCheck`, and clang-differential tests:** **`433 / 433`** (`+6` test suites vs. Rung 14, `0` failed)
- **AArch64 machine-code decoder cross-check (`fuzz/cc_decode_crosscheck.py`):** **`507,569`** distinct words / **`270`** mnemonics (`0` unknowns, `0` mismatches)
- **Op×Type differential matrix (`fuzz/op_type_matrix.py`):** **`1,074`** cases (`606` PASS, `468` clean REJECT, `0` FAIL, `0` OERR, dual `0x55`/`0xAA` poisoning)
- **6-mode dual-poisoned differential fuzzer (`fuzz/diff_fuzz.py`):** **`180 / 180`** PASS (`c99`, `ir`, `lto`, `vector`, `memframe`, `structural`)
- **Z3 SMT translation validation (`fuzz/z3_tv.py`):** **`173 / 181` `UNSAT`** (`0` counterexamples, `0` errors), **`31 / 31`** (`100.0%`) mutation catch, `INVENTORY_GATE: PASS`
- **Metamorphic macro-shard harness (`fuzz/metamorphic_test.py`):** **`3 / 3`** PASS (`reorder_blocks`, `permute_manifest`, `rename_internal_syms`)
- **Pass-boundary & allocator verification (`--verify-each --verify-alloc`):** **`824 / 824`** macro shards PASS (`6/6` `codesign --verify --strict` OK)
- **Parallel determinism (`compress --jobs 1 == --jobs 6`):** Bit-exact SHA-256 (`15bb2ae516f6991568f374c8df1a67741da3a896b90ebfbb0cdd35482a8513d0`)
- **Guardrail ledger (`runs/guardrail_catches.jsonl`):** **14** real pre-ship bugs caught automatically across Rungs 9–15, including **3 in Rung 15 (`#12–#14`)**:
  - `#12` (`verify_shrink_wrap_machine_code`, Bet 1): `sw_block_is_clean` allowed `CmpXchg`/`CASAL` `AtomicRmw` with non-`LOC_REG` pointer inside shrink-wrap fast-path prefix `F`
  - `#13` (`--verify-each`, Bet 3): `run_fold_bool_tree_to_switch` rewrote `CondBr → Switch` in-place without updating cached `f.blocks[bi].succ0`/`succ1`
  - `#14` (`--verify-each`, Bet 4): Phase 0 trampoline forwarding and Part A dominance-dependent threading scanned subsequent blocks against stale `cfg.idom`/`pred_flat` after an earlier CFG mutation
- **3-Stage Bit-Exact Signed Self-Hosting:** `Stage 2 == Stage 3` identical signed ARM64 executable (`4aa79b96e8b9e099a9f2ae1396d39e8e913f2ed95483a9edd75aa18e10d59b4f`, `codesign --verify --strict` OK)

---

## 3. Residual Gap Breakdown & Handoff into Rung 16 (Final `+1.37pp` to `<= 1.00×`)

Rung 15 halved the remaining 6-app macro gap vs. `clang -flto=thin` again (**`1.0263× → 1.0137×`**, **`-1.23%`**), pushing **3 of 6 apps below `1.00×`** (`bgrep 0.9311×`, `compress 0.9938×`, `bjq 0.9986×`), slashing **`oxozone` by `-3.5%` to `1.0831×`**, bringing **`bsqlite` down to `1.0579×`** and **`bawk2` to `1.0250×`**, and moving the strictly black-box untouched holdout geomean to a new low of **`1.1540×`** (`bsort`, `bdiff`, `btoml` all `1.143×..1.145×`).

Only **`+1.37pp`** remains to cross the **`<= 1.00×`** Runtime North Star! Every single remaining gap is small and sharply localized, with one important compile-time constraint (`4.06 s` is `20 ms` under the `4.08 s` ceiling):

| Residual Bucket | Current Standing (`rung15-final`) | Where the Remaining Gap Lives | Primary Rung 16 Levers |
|---|---|---|---|
| **0. Compile-Time & RSS Headroom (Bet 0)** | **`4.06 s` (`8.52×`)** / **`480.5 MiB`** | Only `20.2 ms` below the `4.08 s` clean compile+link budget after Rung 15's `+442 ms` (`oxozone` `567 → 758 ms`, `bsqlite` `1070 → 1156 ms`, mainly from jump-threading `8`-round CFG/outside-use scans, Phase 1.5 widened pre-opt, and Bet 1/3 regalloc passes). | Open Rung 16 with a **bit-exact Bet 0 compile-time & RSS clawback** targeting `-350..-500 ms` (lazy outside-use construction & fast-skip in `run_jump_threading_round`, incremental/capped Phase 1.5 pre-opt, and hot-path allocation cleanup in `allocate_func_with_opts`) to restore `~3.6 s` (`> 9.5×`) before spending compile time on runtime bets. |
| **1. `oxozone` (140 shards)** | **`1.0831×`** | Dropped `-3.5%` in Rung 15 (`1.1228× → 1.0831×`), still the largest single contributor (`+1.34pp` of the `+1.37pp` 6-app gap by itself). | Fresh post-`e3e1da5` `/usr/bin/sample` + side-by-side disassembly of top `oxozone` hot loops (`allocate_func`, `emit_block`, `parse_inst`, `run_sroa`/GVN/hash-table probes) targeting general regalloc/loop/dispatch improvements. |
| **2. `bsqlite` (210 shards)** | **`1.0579×`** | Window queries now sit at `0.959×..1.080×` (`sum_query_ms 1.055×`), while `bench_group_by_agg` (`1.167×`) and `bench_range_scan_1k` (`1.106×`) hold the biggest remaining query gaps. | Targeted post-`e3e1da5` disassembly of `group_by_agg` and `range_scan_1k` hot loops to eliminate remaining hash/B-tree scan memory traffic, register pressure, and branch/dispatch overhead. |
| **3. `bawk2` (118 shards)** | **`1.0250×`** | `tsv` now beats `clang_thin` (`0.993×`); `csv` (`1.059×`) carries 100% of the remaining `+2.5pp`. | Fresh post-`e3e1da5` `bawk2_csv` hot-loop inspection (CSV byte-scanner / field-splitting / VM loop) — wins here also generalize directly to parser-heavy holdout apps. |
| **4. `bgrep`, `compress`, `bjq` & Untouched Holdout** | **`0.9311×` / `0.9938×` / `0.9986×`** & **`1.1540×` holdout** | All 3 macro apps beat `clang -flto=thin` (`compress` improved on 7/7 codecs including `brotli.decode.text 0.989×`); 3/4 holdout apps are below `1.15×`. | Protect all 3 sub-`1.00×` macro apps with zero regressions, push 6-app macro geomean cleanly below **`1.00×`**, and keep driving strictly black-box holdout toward `< 1.13×` via general middle-end/regalloc/ISel passes (plus batched ML policy opportunities from [`notes/heuristic-registry.md`](heuristic-registry.md)). |
