# Rung 16 Report — Bets 0–3: Bit-Exact Compile/RSS Clawback, Pure Early-Exit Partial Inlining & Precision ThinLTO, Backend CFG/Layout/2-Move Speculation/`CCMP`, and Pun-Forwarding / Escaped-Slot Sinking / Cold `GlobalAddr` Remat / Const-Phi `Select` / 128-Bit Sparse-Switch Pre-Filter

**Date:** 2027-01-02  
**Status:** Complete — `dd84469..871f726` shipped (all 4 bets landed cleanly, 0 reverts); final interleaved `rung16-final` 6-app macro (`6/6` EXACT, **`1.0110×`**) and 4-app untouched holdout (`4/4` EXACT, **`1.1465×`** — first time `< 1.15×`!) checkpoints recorded (`docs/assets/*.png` and `README.md` auto-synced, ThinLTO-only default).  
**Hardware:** Apple M4 Mac mini (`10` cores: 4P+6E, `16 GB` RAM, `arm64-apple-darwin`, Apple Clang `21.0.0`, Blood `0.0.26`)  
**Evaluation Discipline:** All Rung 16 changes were gated by 5-seed post-alignment interleaved `/usr/bin/time -l` measurements via [`bench/ab_layout.py`](../bench/ab_layout.py) (`--layout-seed 1..5`, `mean ± SE`, equal-length `argv[0]`), Opus soundness audits, and verified at close via interleaved 5-run [`bench/macro_bench.py`](../bench/macro_bench.py) and strictly black-box [`bench/holdout_bench.py`](../bench/holdout_bench.py) under `/tmp/macmini-compute.lock` (`--exclusive`), apples-to-apples ThinLTO-only (`clang -flto=thin` vs. `oxo --lto thin`), plus a 9-run interleaved equal-length `argv[0]` bimodal stability check on `compress` (`zstd.encode.bvr`).

---

## 1. Recorded Checkpoints (Rung 7 → Rung 13 → Rung 14 → Rung 15 → Final Interleaved Rung 16)

### Table 1A: 6-App Macro Suite (`runs/macro_index.jsonl`, 824 Shards, `oxo --lto thin` vs. `clang -flto=thin`)

| App (Shards) | Rung 7 Clean (`ef6e361`) | Rung 13 Final (`7a08c74`) | Rung 14 Final (`f2b0aa0`) | Rung 15 Final (`e3e1da5`) | **Rung 16 Final (`rung16-final`, `871f726`)** | Delta vs. Rung 15 / Rung 7 | Compile+Link Wall (`rung16-final`) | Peak RSS (`--jobs 6`) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `bgrep` (160) | `0.9751×` | `0.9463×` | `0.9351×` | `0.9311×` | **`0.9316×`** *(literal `0.896×`, regex `0.969×`)* | `+0.1%` / **`-4.5%`** | `688.6 ms` (`10.07×`) | **`291.2 MiB`** *(`-10.8%`)* |
| `bawk2` (118) | `1.1843×` | `1.0453×` | `1.0340×` | `1.0250×` | **`1.0038×`** *(tsv `0.993×`, csv `1.015×`)* | **`-2.1%`** / **`-15.2%`** | `474.7 ms` (`9.55×`) | **`219.3 MiB`** *(`-12.0%`)* |
| `bjq` (150) | `1.1640×` | `1.0048×` | `1.0022×` | `0.9986×` | `1.0073×` *(ndjson `1.000×`, array `1.015×`)* | `+0.9%` / **`-13.5%`** | `633.8 ms` (`9.33×`) | **`233.6 MiB`** *(`-11.8%`)* |
| `compress` (46) | `1.2492×` | `1.0781×` | `1.0030×` | `0.9938×` | `1.0182×` *(zstd.enc `1.024×`, gzip.bin `0.983×`, zstd.dec `1.058×`, brotli.dec `1.194×`)* | `+2.5%`\* / **`-18.5%`** | `209.2 ms` (`8.74×`) | **`113.5 MiB`** *(`-6.6%`)* |
| `bsqlite` (210) | `1.3871×` | `1.1154×` | `1.0709×` | `1.0579×` | **`1.0480×`** *(sum_query `1.040×`, `win_count 0.935×`)* | **`-0.9%`** / **`-24.4%`** | `1,411.6 ms`\* (`7.00×`) | **`428.0 MiB`** *(`-10.9%`)* |
| `oxozone` (140) | `1.3055×` | `1.1300×` | `1.1228×` | `1.0831×` | **`1.0626×`** | **`-1.9%`** / **`-18.6%`** | `582.8 ms` (`9.52×`) | **`318.4 MiB`** *(`-11.0%`)* |
| **6-App Runtime Geomean** | `1.2037×` | `1.0514×` | `1.0263×` | `1.0137×` | **`1.0110×`** | **`-0.3%`** / **`-16.0%`** | — | **`428.0 MiB` max** *(`-10.9%`)* |
| **Compile+Link Wall (vs `34.63 s`)** | `3.91 s` (`8.89×`) | `3.97 s` (`8.77×`) | `3.62 s` (`9.58×`) | `4.06 s` (`8.52×`) | **`4.00 s` (`8.97×` gm)** *(warm `3.57 s`)* | **`-59.1 ms`** (`-1.5%`, `79 ms` under `4.08 s`) | `4,000.7 ms` total | — |

*\*Notes: `6/6` EXACT stdout/checksum parity (`codesign --verify --strict` OK). Rung 16 delivered decisive wins on all three primary gap apps from the post-Rung-15 profile: **`bawk2`** plunged **`-2.1%` to `1.0038×`** (`bawk2_csv` **`1.059× → 1.015×`**, `-4.2%`, `bawk2_tsv 0.993×`), **`oxozone`** dropped another **`-1.9%` to `1.0626×`**, and **`bsqlite`** dropped **`-0.9%` to `1.0480×`** with **all 9/9 queries improving vs. Rung 15** (`sum_query_ms 1.055× → 1.040×`). Peak RSS dropped **`-6.6%` to `-12.0%`** across all 6 apps (`480.5 → 428.0 MiB` max, `-52.5 MiB`) via Bet 0's scratch-buffer reuse and parsed-IR exact-fit shrinking. Clean compile+link wall improved from `4,059.8 ms` (`8.52×` gm) to **`4,000.7 ms` (`8.97×` gm)** despite a cold-cache first-app build spike on `bsqlite` (`1,411.6 ms`; the other 5 apps all dropped sharply, e.g. `oxozone 757.5 → 582.8 ms` `-23.1%`, and a warmed `--jobs 6` build immediately afterward completed all 6 apps in **`3,570 ms`** with `bsqlite` at `1,060 ms`). On `compress`, Rung 15's canonical `0.9938×` benefited from an unmatched fast/slow `zstd.encode.bvr` draw (post-Rung-15 mode-matched `zstd.encode.bvr` was `1.038×` fast/fast and `1.034×` slow/slow, mode-matched `compress ~1.028×`, mode-matched 6-app geomean `~1.022×`); in Rung 16, mode-matched `zstd.encode.bvr` improved to **`1.0226×` / `1.0279×`** (see Table 1A-ii), giving a **`~-1.0pp`** mode-matched 6-app improvement (`~1.022× → 1.0115× / 1.0120×`).*

#### Table 1A-i: `bsqlite` Per-Query Breakdown (`rung15-final` → `rung16-final`, in-process `total_ns` in ms, 30 iters)

| Query | `clang -flto=thin` (ms) | `oxo --lto thin` (ms) | Rung 15 Ratio | **Rung 16 Ratio** | Delta vs. Rung 15 |
|---|---:|---:|---:|---:|---:|
| `bench_point_pk_select` | `0.015` | `0.015` | `1.097×` | **`0.981×`** | **`-10.6%`** *(15 µs floor)* |
| `bench_range_scan_1k` | `2.007` | `2.137` | `1.106×` | **`1.065×`** | **`-3.7%`** |
| `bench_group_by_agg` | `1.039` | `1.173` | `1.167×` | **`1.129×`** | **`-3.3%`** |
| `bench_win_count_over_page` | `4.111` | `3.842` | `0.959×` | **`0.935×`** | **`-2.5%`** |
| `bench_win_row_number_part` | `4.391` | `4.588` | `1.063×` | **`1.045×`** | **`-1.7%`** |
| `bench_win_prefix_sum` | `3.445` | `3.659` | `1.070×` | **`1.062×`** | **`-0.8%`** |
| `bench_win_sliding_sum_100` | `3.945` | `4.222` | `1.080×` | **`1.070×`** | **`-0.9%`** |
| `bench_win_range_groups` | `4.705` | `4.846` | `1.048×` | **`1.030×`** | **`-1.8%`** |
| `bench_win_repeated_spec` | `6.459` | `6.838` | `1.059×` | **`1.059×`** | **`-0.1%`** |
| **`sum_query_ms`** | `30.116` | `31.319` | `1.055×` | **`1.040×`** | **`-1.5%`** *(9/9 improved!)* |

#### Table 1A-ii: `compress` Per-Codec Breakdown & 9-Run Mode-Matched `zstd.encode.bvr` Stability

| Codec Row | `clang -flto=thin` (ms) | `oxo --lto thin` (ms) | Rung 15 Ratio | **Rung 16 Ratio** | Delta vs. Rung 15 |
|---|---:|---:|---:|---:|---:|
| `zstd.decode.bvr` | `1.798` | `1.903` | `1.060×` | **`1.058×`** | **`-0.2%`** |
| `zstd.encode.bvr` *(bimodal `±4%`, slow/slow matched)* | `12.653` | `12.951` | `0.989×`\* | `1.024×` | `+3.5%`\* *(mode-matched `-1.0%`)* |
| `gzip.decode.text` | `0.077` | `0.081` | `1.018×` | `1.052×` | `+3.4%` |
| `gzip.encode.text` | `0.731` | `0.775` | `1.065×` | **`1.061×`** | **`-0.5%`** |
| `gzip.encode.binary` | `5.723` | `5.625` | `0.986×` | **`0.983×`** | **`-0.3%`** |
| `gzip.encode.random` | `0.160` | `0.172` | `1.042×` | `1.071×` | `+2.8%` |
| `brotli.decode.text` | `0.183` | `0.218` | `0.989×` | `1.194×` | `+20.7%` *(+0.035 ms)* |

**9-Run Equal-Length `argv[0]` Interleaved `zstd.encode.bvr` Stability Check (`--exclusive`):**
- `clang_thin` sorted `zstd.encode.bvr` (ms): `[11.752, 11.775, 11.778, 11.808, 11.823, 11.890 | 12.428, 12.632, 12.687]` → fast mode (6/9) median **`11.793 ms`**, slow mode (3/9) median **`12.632 ms`**.
- `oxo_thin` sorted `zstd.encode.bvr` (ms): `[12.010, 12.040, 12.078, 12.167 | 12.740, 12.940, 12.985, 12.991, 13.082]` → fast mode (4/9) median **`12.059 ms`**, slow mode (5/9) median **`12.985 ms`**.
- **Canonical `rung16-final` mode verification:** Both compilers landed in the **matching slow mode** (`clang 12.653 ms` vs. `oxo 12.951 ms`, **`1.0236×`**).
- **Mode-matched ratios & 6-app geomean:**
  - **Fast / Fast:** `zstd.encode.bvr 1.0226×` (improved from post-R15 `1.038×`), `compress 1.0209×`, **6-app geomean `1.0115×`**.
  - **Slow / Slow:** `zstd.encode.bvr 1.0279×` (improved from post-R15 `1.034×`), `compress 1.0242×`, **6-app geomean `1.0120×`**.
  - **Unmatched worst-case (9-run raw median: `clang` fast `11.823` vs `oxo` slow `12.740`):** `compress 1.0506×`, 6-app geomean `1.0163×`.
  - Verdict: Rung 16 cut the mode-matched gap by **`~1.0pp`** (`~1.022× → 1.0115× / 1.0120×`); we are not yet `<= 1.00×` (needing **`~1.2pp`** mode-matched / **`~1.7pp`** bimodal-proof in Rung 17).

### Table 1B: 4-App Untouched Holdout Suite (`runs/holdout_index.jsonl`, 234 Shards, Black-Box Only)

| App (Shards) | Rung 7 (`ad62ce9`) | Rung 13 Final (`7a08c74`) | Rung 14 Final (`f2b0aa0`) | Rung 15 Final (`e3e1da5`) | **Rung 16 Final (`rung16-final`, `871f726`)** | Delta vs. Rung 15 / Rung 7 | Compile+Link Wall (`rung16-final`) |
|---|---:|---:|---:|---:|---:|---:|---:|
| `bsort` (55) | `1.1223×` | `1.1518×` | `1.1571×` | `1.1425×` | **`1.1381×`** *(lines `1.093×`, nums `1.185×`)* | **`-0.4%`** / `+1.4%` | **`172.3 ms` (`10.54×`)** |
| `bmd` (57) | `1.2754×` | `1.1965×` | `1.1695×` | `1.1856×` | **`1.1424×`** | **`-3.6%`** / **`-10.4%`** | **`190.7 ms` (`10.07×`)** |
| `bdiff` (56) | `1.2733×` | `1.1584×` | `1.1620×` | `1.1438×` | `1.1495×` | `+0.5%` / **`-9.7%`** | **`229.2 ms` (`9.99×`)** |
| `btoml` (66) | `1.2496×` | `1.1797×` | `1.1633×` | `1.1447×` | `1.1560×` | `+1.0%` / **`-7.5%`** | **`251.5 ms` (`10.65×`)** |
| **4-App Runtime Geomean** | `1.2285×` | `1.1714×` | `1.1629×` | `1.1540×` | **`1.1465×`** | **`-0.65%`** / **`-6.7%`** | — |
| **Compile+Link Wall (vs `8.70 s`)** | `0.87 s` (`9.97×`) | `0.87 s` (`9.95×`) | `0.82 s` (`10.53×`) | `0.91 s` (`9.56×`) | **`0.84 s` (`10.31×` gm)** | **`-70.4 ms` (`-7.7%`)** | `843.7 ms` total |
| **Holdout / Macro Generalization Ratio** | `1.021×` | `1.114×` | `1.133×` | `1.138×` | **`1.134×`** *(`1.1465 / 1.0110`)* | **`-0.004×`** *(tightened!)* | — |

*Notes: `4/4` EXACT stdout/checksum parity, strictly black-box (zero profiling, disassembly, or IR inspection). The 4-app untouched holdout geomean broke **`< 1.15×` for the first time (`1.1465×`, `-0.65%` vs. Rung 15)**, led by a massive **`-3.6%` leap on `bmd` (`1.1856× → 1.1424×`)** and a new best on **`bsort` (`1.1381×`)**, while compile+link wall plunged **`-7.7%` to `843.7 ms` (`10.31×` geomean speedup vs. `clang -flto=thin`)** and the Holdout/Macro generalization ratio improved (`1.138× → 1.134×`).*

---

## 2. Shipped Rung 16 Commits (`dd84469..871f726`)

| Commit | Bet / Scope | Changes, Audit Fixes, & Verified Impact |
|---|---|---|
| `dd84469` | **Bet 0: Bit-Exact Compile-Time & RSS Clawback** | Parallelized ThinLTO `plan` Steps `2/3/1.5/1.5b/6.25A/6.5/8` and pre-Phase-2 contract/call gates across workers with deterministic merge order and early release of dead planning tables before Phase 2; reused bounded `OptAnalysisCache`, `CompactScratch`, and `RegAllocScratch` buffers across functions; added lazy jump-threading fast-skip when no candidate join exists, `first_del_blk` fast path + sparse compaction in `compact_func_apply_core`, unmodified GVN/SCCP compaction skip, single-pass H3c conflict scan with `[min, max]` bounding-box fast-reject, and exact-fit shrinking of power-of-2 over-allocated `Func` SoA buffers in `parse_define`. **Verified:** 6/6 macro apps 100% bit-exact SHA-256 vs. baseline (`--jobs 1 == --jobs 6`), 3-stage bit-exact self-hosting, Opus `VERDICT: PASS`; cuts peak RSS **`-6.6%..-12.0%`** across all 6 macro apps (`480.5 → 428.0 MiB` max), drops warmed 6-app compile+link wall to **`3.57 s`** (`843.7 ms` / `10.31×` on holdout). |
| `d90517f` | **Bet 1: Pure Early-Exit Partial Inlining & Precision ThinLTO Unlocks** | Added general pure early-exit partial inlining (`opt_try_build_early_exit_stub`, `opt_run_partial_inlining_postpass`, `LTO_EDGE_PARTIAL`) peeling verified pure guard prefixes (`<= 20` pure ops, `<= 6` guards) while routing slow paths to `INST_CALL_NOINLINE` calls; added ThinLTO unlocks (`has_xsh_caller` 1-hop Phase 1.5/1.5b pre-opt & export, single-site `sret inlinehint <= 100` Phase 1.5b frozen leaf, `>= 4,000`-op sole-caller tiny `MoveInline`, cold-caller tiny 0-call leaf inlining, Hop-1/Hop-2 transitive gates). **Opus audit fixes (caught & resolved pre-ship):** rejected visited loop-header re-entry and evaluated block Phis in parallel in `opt_partial_probe_early_ret`, gated pure-step arms on unvisited targets, preserved `INST_PINNED`, enforced callsite ABI compatibility unconditionally, and guarded Step 6b.5 against moved callees (locked with swap-probe loop re-entry witness & 2-guard negative safety suite + `workers=1 == workers=2` ThinLTO determinism test). |
| `3b69ca8` | **Bet 2: Backend CFG Polish — Bare Branch-Chain Redirect, `scan5` / 2-Move / Post-`CMP` Speculation, Hot-Boundary Trampolines, & `CCMP` Fusion** | **Piece 2A:** O(`N`) cycle-safe path-compressed bare branch-chain redirect (`redir_blk`) across branch patches, relaxation margin scans, and jump tables, plus dead pure-jump elision preserving nearest-predecessor fallthrough & redirect-target invariants. **Piece 2B:** 5-block scan-counter latch-first layout (`[U, L, H, B, S]`) under ML branch partitioning (clearing stale `ml_cold_blk` on promoted blocks), depth-0 non-cold 2-move & post-`CMP` pre-`B.cond` move speculation with dependency ordering and swap-cycle rejection, and hot/cold-boundary trampoline placement with fallthrough prevention and `verify_alloc` guard. **Piece 2C:** `Op.Select` boolean `CCMP` fusion across all 4 polarities, subword `I8`/`I16` signed/unsigned `CCMP`/`CCMN` extension & `imm5` encoding, and adjacent 2-block short-circuit `CondBr → CMP+CCMP` fusion. Directly drove **`bawk2_csv` `-4.2%`** (`1.059× → 1.015×`), **`bmd` `-3.6%`**, and `bsqlite` range/window query speedups. |
| `871f726` | **Bet 3: GVN Scalar Pun-Forwarding, Escaped-Slot Store Sinking, Multi-Pred `Switch` JT, Cold `GlobalAddr` Remat, Const-Phi `Select` Folding, & 128-Bit Sparse-Switch Pre-Filter** | **Piece 3A-i:** Same-width bit-preserving scalar pun forwarding (`I32↔F32`, `I64↔F64↔Ptr`) in `run_dom_gvn_with_cfg` with GVN dedup (fixing `bsqlite::fast_agg_row` & `finish_windows` `Val` union overhead). **Piece 3A-ii:** Single-target escaped-slot store sinking (`run_sink_escaped_slot_stores_cached`) with exact CFG reachability guards across sibling loops, irreducible cycles, captured-slot re-entry/release barriers, and `LifetimeEnd` ordering. **Piece 3A-iii:** Multi-predecessor `Op.Switch` Component 3 correlated-diamond jump threading with pre-mutation redirect/uniqueness verification. **Piece 3B:** Cold & call-arg-only non-TLS `GlobalAddr` and `PtrToInt(GlobalAddr)` `always_remat`, plus region-aware `inst_emits_zero_code_in_block` for 2-block `CCMP` fusion, register-borrow scans, and skipped-block `verify_alloc` guardrails. **Piece 3C:** Constant-Phi `Select` folding (`run_const_phi_select_fold_cached`) into join Phis or single SSA values. **Piece 3D:** Zero-false-positive-ASCII 128-bit (`key & 127`) bitmask pre-filter for hot sparse switches (`span > 63`) with default-trampoline reuse and `TBZ` branch relaxation (targeting `oxozone::parse_define`). Logged 2 automated pre-ship guardrail catches (`#15`, `#16`). |

### Verification Stack at Rung 16 Close (`871f726`)
- **Native unit, `FileCheck`, and clang-differential tests (`blood test --release --engine native`):** **`443 / 443`** (`+10` test suites vs. Rung 15, `0` failed)
- **Per-commit heavy verification gates (run across `dd84469`, `d90517f`, `3b69ca8`, `871f726`):** `fuzz/op_type_matrix.py`, 6-mode dual-poisoned `fuzz/diff_fuzz.py`, `fuzz/z3_tv.py`, `fuzz/metamorphic_test.py`, `fuzz/cc_decode_crosscheck.py`, `--verify-each --verify-alloc` across 824 macro shards, 3-stage bit-exact signed self-hosting, and Opus soundness audits (`VERDICT: PASS`).
- **Canonical checkpoint parity & charts:** **`6 / 6`** macro apps EXACT + `codesign --verify --strict` OK; **`4 / 4`** untouched holdout apps EXACT + `codesign --verify --strict` OK; `uv run --with matplotlib python3 bench/render_charts.py --check` PASS.
- **Guardrail ledger (`runs/guardrail_catches.jsonl`):** **16** real pre-ship bugs caught automatically across Rungs 9–16, including **2 in Rung 16 (`#15–#16`)**:
  - `#15` (`--verify-each`, Bet 3): Same-width scalar pun forwarding in `run_dom_gvn_with_cfg` passed `kax = 0` instead of `kax = INVALID_ID` to `gvn_lookup_entry`/`gvn_push_entry` for rewritten `Op.PtrToInt`/`IntToPtr`/`Bitcast`, caught on `bsqlite.fts_eval_rhs`.
  - `#16` (`verify_alloc`, Bet 3): Setting `remat_fallback = true` on 1-operand `Op.PtrToInt(GlobalAddr)` allowed linear scan to demote `PtrToInt` to `LOC_REMAT` while leaving its `GlobalAddr` operand in `LOC_REG`, mismatching `blk_live_in_gprs` in `verify_alloc`.

---

## 3. Residual Gap Breakdown & Handoff into Rung 17 (Final `+1.10pp` to `<= 1.00×` Bimodal-Proof)

Rung 16 drove **`bawk2` to parity (`1.0038×`, `bawk2_csv -4.2%`)**, cut **`oxozone` another `-1.9%` to `1.0626×`**, improved **9/9 `bsqlite` queries (`1.0480×`, `sum_query 1.040×`)**, slashed **Peak RSS `-10.9%` (`480.5 → 428.0 MiB`)** and **warmed compile wall to `3.57 s`** (`843.7 ms` / `10.31×` on holdout), and pushed the strictly black-box **untouched holdout geomean below `1.15×` for the first time (`1.1465×`, `bmd -3.6%`)**.

Only **`+1.10pp` canonical (`+1.15..1.20pp` mode-matched; `~1.7pp` bimodal-proof)** remains to cross **`<= 1.00×`**!

| Residual Bucket | Current Standing (`rung16-final`) | Where the Remaining Gap Lives | Primary Rung 17 Levers |
|---|---|---|---|
| **1. `oxozone` (140 shards)** | **`1.0626×`** (`-1.9%` in R16) | Still the #1 single-app contributor (`+1.01pp` of the `+1.10pp` geomean gap). | Fresh post-`871f726` `xctrace` + disassembly of remaining `oxozone` hotspots (`_tlv_get_addr` across non-suspending calls, `compact_func`, `allocate_func_with_opts`, `std.seek_*`, small parser helpers). |
| **2. `bsqlite` (210 shards)** | **`1.0480×`** (`-0.9%` in R16; 9/9 queries improved) | `bench_group_by_agg` (`1.129×`) and `bench_range_scan_1k` (`1.065×`) + sliding/prefix window queries (`1.062–1.070×`); `win_count` now beats Clang at **`0.935×`**. | Post-`871f726` disassembly of `group_by_agg` (short-trip `<= 7` unroll suppression, `group_for_key_slice` spills) and `record_prefix` cold-call LICM; also investigate `bsqlite` first-run build wall variance (`1,411 ms` cold vs `1,060 ms` warm). |
| **3. `compress` (46 shards)** | **`1.0182×`** *(mode-matched `1.021–1.024×`)* | `zstd.encode.bvr` improved mode-matched to `1.023×/1.028×`, `zstd.decode.bvr` is `1.058×`, and `brotli.decode.text` regressed `0.989× → 1.194×` (`+0.035 ms`). | Disassemble `brotli.decode.text` regression + `zstd.run_seqs_nowrap` (`1.058×`) & `zstd.find_sequences_nodict_17` spills/backedges to push mode-matched `compress` cleanly `< 1.00×` (worth **`-0.35 to -0.45pp`** on 6-app geomean). |
| **4. `bjq`, `bawk2`, `bgrep` & Untouched Holdout** | **`1.0073×` / `1.0038×` / `0.9316×`** & **`1.1465×` holdout** | `bawk2` is at parity (`1.0038×`), `bjq_ndjson` is `1.000×` (`bjq_array 1.015×`), `bgrep` crushes Clang at `0.9316×`; holdout reached a new all-time best `1.1465×` (`1.134×` generalization ratio). | Reclaim `bjq_array`'s tiny `+0.9%` tick, push 6-app macro geomean cleanly **`<= 0.99×` bimodal-proof**, and continue driving strictly black-box holdout lower via general middle-end/regalloc/ISel passes (plus batched ML policy opportunities from [`notes/heuristic-registry.md`](heuristic-registry.md)). |
