# Rung 17 Report — Bets 1–3: `AvailableExternally` Hint Reconciliation & Frozen-Leaf Closure, Adjacent Byte-Load Combining (`REV16`) / Link-Time Local GOT Relaxation / Short-Tail Unroll Suppression, & Direct Unary Spill Reload / `Switch` `ScratchCache` / Cold-Aware LSLF

**Date:** 2027-01-02  
**Status:** Complete · Starting compiler `871f726` · Shipped `32b6cd4`, `3bf6b9c`, `bba65c8` (all 3 bets landed cleanly, 0 reverts) · [Rung 16 checkpoint](rung16-report.md) · [Roadmap](idea-bank.md) · [Research index](README.md#current-work)  
**Hardware:** Apple M4 Mac mini (`10` cores: 4P+6E, `16 GB` RAM, `arm64-apple-darwin`, Apple Clang `21.0.0`, Blood `0.0.26`)  
**Evaluation Discipline:** All Rung 17 bets were gated by controlled advisor ablations (eliminating five unproductive proposals before writing compiler code), 5-seed post-alignment interleaved `/usr/bin/time -l` measurements via [`bench/ab_layout.py`](../bench/ab_layout.py), Opus soundness audits (`VERDICT: PASS`), and verified at close via interleaved 5-run [`bench/macro_bench.py`](../bench/macro_bench.py) and strictly black-box [`bench/holdout_bench.py`](../bench/holdout_bench.py) under `/tmp/macmini-compute.lock` (`--exclusive`), apples-to-apples ThinLTO-only (`clang -flto=thin` vs. `oxo --lto thin`), plus a 9-run interleaved equal-length `argv[0]` bimodal stability check on `compress` (`zstd.encode.bvr`).

> *Note on living report provenance:* This first live report was started mid-rung (`bdf64ec`) and completed at checkpoint. The opening plan, original forecasts, and controlled binary-sweep records from mid-rung are preserved verbatim below.

---

## 1. Starting Point

The [`rung16-final` ledger](../runs/macro_index.jsonl) recorded **`1.0110×`** runtime on Apple M4 against `clang -O3 -flto=thin` on identical Blood `0.0.26` IR (`6/6` EXACT parity, 6 workers, 824 shards). Clean compile and link took **`4.0007 s`** cold and `3.57 s` on a warm repeat, with peak RSS of `428.0 MiB`. The separate black-box [holdout checkpoint](../runs/holdout_index.jsonl) recorded **`1.1465×`** (`4/4` EXACT).

Matching the two timing modes of `zstd.encode.bvr` gave an estimated **`1.0115–1.0120×`** wall ratio. The opening counter run gave `1.0124×` cycles and `1.0376×` retired instructions. The largest remaining app gaps were Oxozone itself (`1.0626×` wall, about 27M extra cycles) and `bsqlite` (`1.0480×` wall). The goal was `<= 1.00×` on the six-app geomean with the [existing verification gates](../AGENTS.md).

---

## 2. Opening Plan and Forecasts

The ranges below are Neon's initial estimates in percentage points of suite runtime. They overlap. Fable's independent review estimated **`0.997–1.006×`** overall. Both forecasts predated the controlled ablations below. These were candidates at opening, with scope subject to the controls.

| Roadmap | Opening evidence and proposed change | Control and stop condition | Forecast |
|---|---|---|---|
| [LTO-06](idea-bank.md#lto-06) to [LTO-08](idea-bank.md#lto-08) | `decode_dist_bp` retained calls to `peek_bp` after import. `span_eq` and `LocalFields.val` had hints on discarded definitions. Follow selected imports and reconcile hints. | Trace actual surviving calls. Separate leaf closure, attribute reconciliation and policy in ablations. Reject incompatible signatures and conflicting attributes. Stop on code growth without cycle gains. | −1.00 to −1.40 |
| [BE-01](idea-bank.md#be-01), [BE-05](idea-bank.md#be-05) | Hot stack traffic in `fast_agg_collect_with_key` and `run_seqs_nowrap`. Try preserving loop bounds, forwarding short spills and hoisting masks. | Classify spill homes vs addressable slots first. Compare executed reloads, new edge moves and cycles against unchanged allocation. Stress registers and verify reused slots. | −0.90 to −1.25 |
| [BE-03](idea-bank.md#be-03), [BE-04](idea-bank.md#be-04), [BE-06](idea-bank.md#be-06), [BE-07](idea-bank.md#be-07) | CSV loop crossed a cache line. Zstd had a two-branch miss path. Also consider multi-result selects and direct addressing. | Isolate layout with fixed neighbors. Vary latch and reload independently. Check Phi values and relocations before generalizing. Drop effects that disappear under controlled placement. | −0.85 to −1.05 |
| [MID-01](idea-bank.md#mid-01) to [MID-03](idea-bank.md#mid-03) | Look for residual small libc copies, over-unrolled short loops and missed load or bounds hoists. | Count eligible executed cases under current lowering first. Check overlapping copies, zero trips, aliasing and traps. Stop if the residual is cold or duplicated work dominates. | −0.50 to −0.65 |

---

## 3. Progress, Controlled Ablations, and Shipped Commits (`32b6cd4`, `3bf6b9c`, `bba65c8`)

### Controlled Advisor Ablations That Prevented Wasted Work

Before writing compiler passes, controlled binary/IR ablations ruled out five plausible-looking proposals that either showed no real M4 cycle win or regressed code size / pressure:

| Trial / Scope | Controlled Finding | Decision |
|---|---|---|
| **64B CSV loop alignment** (`BE-03`, Astra, R16 `bawk2_oxo_thin`) | Shifting the 36-byte inner loop of `find_nth_field_byte_opt` across all 15 4-byte offsets (13 randomized rounds/offset, fixed neighbors) produced `93.890M` (offset `<= 28`) vs. `93.893M` (offset `> 28`) — zero pooled line-crossing penalty (see [CSV loop placement](#csv-loop-placement)). | **Dropped.** Avoided a speculative loop-padding heuristic and kept the unexplained CSV cost open. |
| **Zstd latch rotation & match-reload bypass** (`BE-04`, Astra, R16 `compress_oxo_thin`) | Rotating the two miss-latch instructions above the loop body lost in both timing modes (`12.044 → 12.100 ms` fast, `12.799 → 12.837 ms` slow); bypassing the `0x1000833d4` reload reduced instructions with mixed timings and lost when combined (`12.106 / 12.911 ms`, see [Zstd latch and reload](#zstd-latch-and-reload)). | **Dropped.** Prevented a layout-fragile loop-rotation pass that would have hurt `zstd.encode.bvr`. |
| **Unconstrained `alwaysinline` expansion** (Bet 1 ablation) | Blanket expansion of high-fanout / multi-hop `alwaysinline` callees inflated code size and compile wall without commensurate cycle wins. | **Dropped** in favor of bounded 2-hop selected-graph frozen-leaf closure (`4,096`-op charge-once cap/shard), conflict-vetoed AE hint reconciliation, and tightly scoped structural unlocks (`32b6cd4`). |
| **Multi-Phi `csel` if-conversion widening** (`BE-06` ablation) | Widening diamond if-conversion (`try_if_convert`) to speculate heavier multi-Phi arms (e.g., `zstd.run_seqs_nowrap` repeat-offset path) raised live register pressure and wasted work without net cycle wins across layout seeds. | **Dropped.** Preserved the existing `spec_cost <= 6` / `Phis <= 6` guardrails. |
| **H3c spine-block promotion expansion** (Bet 3 regalloc ablation) | Extending H3c loop-region promotion across heavy hot-spine blocks increased boundary copy traffic and displaced outer live ranges without net M4 cycle gains. | **Dropped** in favor of zero-displacement codegen/middle-end wins: direct unary spill/remat reload (`get_gpr_or_xzr_into`), `Op.Switch` `ScratchCache`, inliner coldness preservation, and cold-aware `run_lslf_step` register budgeting (`bba65c8`). |

#### CSV loop placement

[Raw CSV observations](../runs/rung17/csv-alignment.csv) · Rung 16 `bawk2_oxo_thin` · 13 randomized rounds per offset (seed 811). Temporarily moved the suffix of `find_nth_field_byte_opt` at file offsets `[0x24b7c, 0x24c08)` by 0 to 56 bytes in steps of four into existing padding, retargeting the nine incoming branches while keeping neighboring functions fixed. Re-signed the temporary binaries, verified exact parity against Clang's CSV output (`50418`), and collected cycles and retired instructions with `/usr/bin/time -l` under the exclusive compute lock.

| Placement of 36-byte loop | Median cycles |
|---|---:|
| Original offset 60 | 94.011M |
| Offset 0 | 93.564M |
| All samples with offset ≤28 | 93.890M |
| All samples with offset >28 | 93.893M |

The observed effect of the proposed four-byte shift was a 0.48% difference between those two offsets; the pooled comparison gave no support for a general 4% penalty from crossing a 64-byte cache line.

#### Zstd latch and reload

[Raw codec observations](../runs/rung17/zstd.csv) · Rung 16 `compress_oxo_thin` · 17 randomized rounds per variant (seed 1418), same lock and counters. Each temporary re-signed binary matched Clang's seven codec row signatures. `encode` is `zstd.encode.bvr` nanoseconds, `total` sums the codec rows in nanoseconds, and counters cover the whole process. Split `encode` at `12.36 ms` to compare medians within modes.

| Variant | Change in `find_sequences_nodict_17` | Fast (ms) | Slow (ms) |
|---|---|---:|---:|
| 0 | Original | 12.044 | 12.799 |
| 1 | Move the two latch instructions at `0x1000832b8` above the loop body, skip them on entry and invert the match branch | 12.100 | 12.837 |
| 2 | On three paths with valid X16, jump past the reload at `0x1000833d4`. Retain the store and slow-path reload. | 12.014 | 12.811 |
| 3 | Both changes | 12.106 | 12.911 |

These diagnostics confirmed that samples attributed to a branch or load can persist on the surrounding dependency chain even after removing the instruction.

### Shipped Rung 17 Commits (`32b6cd4`, `3bf6b9c`, `bba65c8`)

| Commit | Bet / Scope | Changes, Opus Audit Fixes, & Verified Impact |
|---|---|---|
| [`32b6cd4`](https://github.com/int3/oxozone/commit/32b6cd4) | **Bet 1: `AvailableExternally` Hint Reconciliation, Bounded Frozen-Leaf Closure, & Structural Inline Unlocks** (`LTO-06..08`) | **Parser/IR (`ir.blood`, `llvm_parse.blood`):** Record `AvailableExternally` define signature IDs in `Module.ae_sig_ids` even when bodies are skipped, and map `optnone`/`naked` attributes to `is_noinline`. **ThinLTO Step 1b (`lto_thin.blood`):** Order-invariant union of compatible `inlinehint`/`alwaysinline` attributes from `AvailableExternally` copies onto canonical prevailing definitions, with unconditional veto on any AE `noinline`/`optnone`/`naked`/`cold` conflict and strict ABI/signature compatibility checking (`sret` size/align, `fastcc`, `vararg`, `ext`, `noreturn`, `returns_twice`, `nobuiltin`, return/param types). **ThinLTO Step 6c.5:** Bounded selected-graph frozen-leaf closure (2 hops, `4,096`-op charge-once cap per destination shard) using an isolated frontier writing only to `shard_trans_approved_*` while preserving ABI, importability, promotion, and ownership guards — immediately recovered **`brotli.decode.text`** (`1.194× → 1.042×`). **Structural unlocks (`lto_thin`, `opt_mid`):** Widened partial-inlining postpass to `hot_returning_calls <= 2`, allowed cold-caller tiny `alwaysinline` TLS-only leaves (`<= 32` ops), raised Tier-1 hinted leaf cap to `32` ops, and widened large-caller tiny-hint and transitive wrapper gates. **Opus audit catches closed pre-ship:** unconditional AE conflict veto *before* signature check (`noinline`/`optnone`/`naked`/`cold`), isolated Step 6c.5 frontier preventing `shard_approved_*` pollution, and strict partial-inlining rejection of callees with moved children / `no_clone_export` / spec wrappers (locked with 4 ThinLTO regression tests). |
| [`3bf6b9c`](https://github.com/int3/oxozone/commit/3bf6b9c) | **Bet 2: Adjacent Byte-Load Combining (`REV16`), Link-Time Local GOT Relaxation (`ADRP+ADD`), & Short-Tail Remainder Unroll Suppression** (`BE-07`, `BE-08`, `MID-02`) | **Piece 2A (`opt_mid`, `aarch64_enc`, `codegen_a64`):** Combined adjacent same-block non-volatile/non-atomic `Load(I8) + ZExt/SExt + Shl + Or` trees (2/4/8 bytes, LE & BE) into a single widened `Load(I16/I32/I64)` + `ArchIntr.Bswap`, folded `Bswap(Bswap(x)) → x`, added AArch64 `REV16` encoding (`emit_rev16`), emitted single-insn `REV16 Wd, Wa` for zero-extended `I16` `Bswap`, and marked `I16` `Bswap` already zero-extended in `is_already_zext`. **Piece 2B (`macho_exe`):** Relaxed link-time GOT references (`GotPage21`/`GotLoad12`) targeting non-TLV locally defined non-interposable or hidden/local (`N_PEXT`) symbols directly to `ADRP + ADD`, omitting unneeded `__DATA_CONST,__got` slots after validating every live fixup site. **Piece 2C (`opt_mid`):** Shared `unroll_skip_hdrs` across vectorization and runtime/early-exit 4× unrolling, and added `is_provably_short_tail_init` to suppress dead 4× re-unrolling of masked-limit remainder loops. **Opus audit catches closed pre-ship:** conservative barrier rejection of any intervening store/atomic/fence/call/div/rem/terminator/non-pure intrinsic in byte-load combining, complete live-fixup validation + empty-GOT Mach-O section layout handling in `macho_exe`, and strict unsigned masked-limit checks in `is_provably_short_tail_init` (locked with 6 permanent unit, encoding, Mach-O/empty-GOT, and clang-O3 differential execution tests). |
| [`bba65c8`](https://github.com/int3/oxozone/commit/bba65c8) | **Bet 3: Direct Unary Spill/Remat Reload, `Op.Switch` `ScratchCache`, Inliner Coldness Preservation, & Cold-Aware LSLF Budget** (`BE-05`, `MID-03`) | **Piece 3B (`codegen_a64`):** Added `get_gpr_or_xzr_into` so unary/cast/extend/bitcast ops with `LOC_SPILL` or `LOC_REMAT` inputs load or rematerialize directly into their allocated destination GPR on a `ScratchCache` miss (eliminating `ldr x16, [sp,#off]; mov rd, x16` chains while preserving `ScratchCache` hits and `verify_alloc` hit-tracking), and enabled `ScratchCache` across `Op.Switch` (`op_allows_scratch_cache`) with explicit `sc_clear` + disable before switch lowering. **Piece 3C (`opt_mid`):** Propagated both caller `call_cold` and callee `!prof` `Block.is_cold` flags through `inline_call_sites_batch` and `inline_call_site`, and made `run_lslf_step`'s loop register-pressure budget cold-aware (`lp_reg_budget = 16` when no hot opaque call is present vs. `9` with hot opaque calls, ignoring cold-only calls such as `Vec` `buf_grow_val` slow paths so `2× Vec {ptr, len, cap}` fields promote cleanly across cold growth branches). **Opus audit catches closed pre-ship:** full `verify_alloc` `ScratchCacheHit` telemetry inside `get_gpr_or_xzr_into`, explicit `sc_clear`/`ec.sc.enabled = false` before `Op.Switch` dispatch, and coldness preservation in both single-site and batched inliners with positive/negative LSLF safety tests (locked with 3 permanent tests). Directly drove **`bsqlite -3.18%`** (`sum_query_ms 1.040× → 1.004×`) and **`bdiff -5.36%`** / **`bmd -2.37%`** on untouched holdout! |

---

## 4. Final Checkpoint (`rung17-final` @ `bba65c8`)

> **Important corpus note (`oxozone` self-host refresh):** During Rung 17, the cached `oxozone` self-host benchmark IR in `bench/.cache/macro_ir/oxozone/ir/` was refreshed from **140 shards** to **203 shards** (`+63` shards / `+45%` larger IR, bringing the 6-app macro total from `824` to **`887` shards**). Both `oxozone_clang_thin` (`bench/.cache/macro_bin/oxozone/oxozone_clang_thin.meta.json`) and `oxozone_oxo_thin` compile the **exact same manifest** (`manifest_sha256: 8958cb5b8adb715da8ec83c200292b6d17d7dc2897671fab4dca73b182ee9f2f`), so `clang_thin` vs. `oxo_thin` remains 100% apples-to-apples, while `oxozone`'s standalone runtime ratio (`1.0626×` on 140 sh → `1.0872×` on 203 sh), build wall (`582.8 ms → 1,336.5 ms`), and Peak RSS (`318.4 → 626.5 MiB`) reflect the larger 203-shard compiler corpus. Across the **5 unchanged macro apps** (`bsqlite`, `bgrep`, `bjq`, `bawk2`, `compress` — 684 shards), the 5-app runtime geomean dropped from `1.0010×` to **`0.9955×`** (`-0.55%`, first time beating `clang -flto=thin`!) and clean compile+link wall improved `-31.8 ms` (`3,417.9 → 3,386.1 ms` cold; `3,130.9 ms` warm).

### Table 4A: 6-App Macro Suite (`runs/macro_index.jsonl`, `macro-20270102-045038-bba65c8`, 887 Shards, `oxo --lto thin` vs. `clang -flto=thin`)

| App (Shards) | Rung 7 Clean (`ef6e361`) | Rung 14 Final (`f2b0aa0`) | Rung 15 Final (`e3e1da5`) | Rung 16 Final (`871f726`) | **Rung 17 Final (`rung17-final`, `bba65c8`)** | Delta vs. Rung 16 / Rung 7 | Compile+Link Wall (`rung17-final`) | Peak RSS (`--jobs 6`) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `bgrep` (160) | `0.9751×` | `0.9351×` | `0.9311×` | `0.9316×` | **`0.9271×`** *(literal `0.897×`, regex `0.959×`)* | **`-0.5%`** / **`-4.9%`** | **`676.0 ms` (`10.26×`)** | `296.9 MiB` |
| `bawk2` (118) | `1.1843×` | `1.0340×` | `1.0250×` | `1.0038×` | `1.0083×` *(tsv `1.009×`, csv **`1.008×`**)* | `+0.5%` / **`-14.9%`** | **`469.5 ms` (`9.66×`)** | `231.2 MiB` |
| `bjq` (150) | `1.1640×` | `1.0022×` | `0.9986×` | `1.0073×` | **`1.0067×`** *(ndjson `1.004×`, array **`1.010×`**)* | **`-0.1%`** / **`-13.5%`** | **`631.5 ms` (`9.37×`)** | `238.6 MiB` |
| `compress` (46) | `1.2492×` | `1.0030×` | `0.9938×` | `1.0182×` | `1.0238×` *(zstd.enc `1.031×`, gzip.bin `0.990×`, zstd.dec `1.069×`, brotli.dec **`1.042×`**)* | `+0.6%` / **`-18.0%`** | **`188.2 ms` (`9.72×`)** | `119.5 MiB` |
| `bsqlite` (210) | `1.3871×` | `1.0709×` | `1.0579×` | `1.0480×` | **`1.0147×`** *(sum_query **`1.004×`**, win_count **`0.938×`**)* | **`-3.2%`** / **`-26.8%`** | `1,420.9 ms` *(warm `1,129.2 ms`, `6.95×`)* | **`425.7 MiB`** |
| `oxozone` (203\*) | `1.3055×` | `1.1228×` | `1.0831×` | `1.0626×` | `1.0872×`\* *(203-shard refreshed corpus)* | *(corpus +63 sh)* | `1,336.5 ms` (`8.52×`) | `626.5 MiB`\* |
| **5-App Unchanged Geomean** | `1.1842×` | `1.0080×` | `1.0004×` | `1.0010×` | **`0.9955×`** *(first time `< 1.00×`!)* | **`-0.55%`** / **`-15.9%`** | `3,386.1 ms` *(warm `3,130.9 ms`)* | **`425.7 MiB` max** |
| **6-App Runtime Geomean** | `1.2037×` | `1.0263×` | `1.0137×` | `1.0110×` | **`1.0102×`** | **`-0.08%`** / **`-16.1%`** | — | `626.5 MiB` max\* |
| **Compile+Link Wall (vs `40.47 s`\*)** | `3.91 s` (`8.89×`) | `3.62 s` (`9.58×`) | `4.06 s` (`8.52×`) | `4.00 s` (`8.97×`) | **`4.72 s` (`9.01×` gm)** *(warm `4.47 s` on 887 sh)* | **`+0.04×` speedup** | `4,722.6 ms` total | — |

*\*Notes: `6/6` EXACT stdout/checksum parity (`codesign --verify --strict` OK). Even absorbing the `+63`-shard `oxozone` corpus expansion (`140 → 203` shards, `clang_thin` total build `34.63 s → 40.47 s`), the 6-app runtime geomean improved to a new all-time best **`1.0102×`** (mode-matched **`1.0095×` / `1.0106×`**) and the 6-app compile+link geomean speedup climbed to **`9.01×`** (`4.72 s` cold / `4.47 s` warm vs. `40.47 s`). **`bsqlite`** delivered the headline macro breakthrough — plunging **`-3.18%` to `1.0147×`** with in-process **`sum_query_ms` reaching `1.0041×` (virtual parity with `clang -flto=thin`!)** and three window queries beating Clang outright (`win_count 0.938×`, `win_prefix_sum 0.996×`, `win_range_groups 0.999×`). **`bgrep`** set a new best (**`0.9271×`**), **`bawk2_csv`** improved further (`1.0148× → 1.0080×`), and **`brotli.decode.text`** recovered cleanly from the Rung 16 Bet 1 regression (`1.1941× → 1.0416×`).*

#### Table 4A-i: `bsqlite` Per-Query Breakdown (`rung16-final` → `rung17-final`, in-process `total_ns` in ms, 30 iters)

| Query | `clang -flto=thin` (ms) | `oxo --lto thin` (ms) | Rung 16 Ratio | **Rung 17 Ratio** | Delta vs. Rung 16 |
|---|---:|---:|---:|---:|---:|
| `bench_point_pk_select` | `0.0149` | `0.0155` | `0.981×` | `1.040×` | `+6.1%` *(0.6 µs floor)* |
| `bench_range_scan_1k` | `1.9905` | `2.0773` | `1.065×` | **`1.044×`** | **`-2.0%`** |
| `bench_group_by_agg` | `1.0345` | `1.1278` | `1.129×` | **`1.090×`** | **`-3.4%`** |
| `bench_win_count_over_page` | `3.9954` | `3.7456` | `0.935×` | **`0.938×`** | `+0.3%` *(beats Clang!)* |
| `bench_win_row_number_part` | `4.3993` | `4.4186` | `1.045×` | **`1.004×`** | **`-3.9%`** |
| `bench_win_prefix_sum` | `3.4733` | `3.4602` | `1.062×` | **`0.996×`** | **`-6.2%`** *(beats Clang!)* |
| `bench_win_sliding_sum_100` | `3.9505` | `4.0746` | `1.070×` | **`1.031×`** | **`-3.6%`** |
| `bench_win_range_groups` | `4.7189` | `4.7140` | `1.030×` | **`0.999×`** | **`-3.0%`** *(beats Clang!)* |
| `bench_win_repeated_spec` | `6.4811` | `6.5473` | `1.059×` | **`1.010×`** | **`-4.6%`** |
| **`sum_query_ms`** | `30.0582` | `30.1808` | `1.040×` | **`1.004×`** | **`-3.4%`** *(7/8 major queries down `-2.0%..-6.2%`!)* |

#### Table 4A-ii: `compress` Per-Codec Breakdown & 9-Run Mode-Matched `zstd.encode.bvr` Stability

| Codec Row | `clang -flto=thin` (ms) | `oxo --lto thin` (ms) | Rung 16 Ratio | **Rung 17 Ratio** | Delta vs. Rung 16 |
|---|---:|---:|---:|---:|---:|
| `zstd.decode.bvr` | `1.7892` | `1.9130` | `1.058×` | `1.069×` | `+1.0%` |
| `zstd.encode.bvr` *(bimodal `±4%`, slow/slow matched)* | `12.6440` | `13.0333` | `1.024×` | `1.031×` | `+0.7%` |
| `gzip.decode.text` | `0.0770` | `0.0815` | `1.052×` | `1.058×` | `+0.6%` |
| `gzip.encode.text` | `0.7320` | `0.7780` | `1.061×` | `1.063×` | `+0.2%` |
| `gzip.encode.binary` | `5.7130` | `5.6568` | `0.983×` | **`0.990×`** | `+0.7%` *(beats Clang)* |
| `gzip.encode.random` | `0.1604` | `0.1730` | `1.071×` | `1.079×` | `+0.7%` |
| **`brotli.decode.text`** | `0.1852` | `0.1929` | `1.194×` | **`1.042×`** | **`-12.8%`** *(R16 Bet 1 regression fixed!)* |

**9-Run Equal-Length `argv[0]` Interleaved `zstd.encode.bvr` Stability Check (`--exclusive`):**
- `clang_thin` sorted `zstd.encode.bvr` (ms): `[11.703, 11.746, 11.775 | 12.387, 12.402, 12.445, 12.548, 12.548, 12.584]` → fast mode (3/9) median **`11.746 ms`**, slow mode (6/9) median **`12.496 ms`**.
- `oxo_thin` sorted `zstd.encode.bvr` (ms): `[11.971, 11.972, 12.010, 12.034, 12.129 | 12.670, 12.908, 12.922, 12.931]` → fast mode (5/9) median **`12.010 ms`**, slow mode (4/9) median **`12.915 ms`**.
- **Canonical `rung17-final` mode verification:** Both compilers landed in the **matching slow mode** (`clang 12.644 ms` vs. `oxo 13.033 ms`, `1.0308×`).
- **Mode-matched ratios & 6-app geomean** (canonical non-`zstd.enc` sum: `CT 8.6568 ms`, `OX 8.7952 ms`):
  - **Fast / Fast:** `zstd.encode.bvr 1.0225×`, `compress 1.0197×`, **6-app geomean `1.0095×`**.
  - **Slow / Slow:** `zstd.encode.bvr 1.0335×`, `compress 1.0263×`, **6-app geomean `1.0106×`**.
  - **9-run raw median (OX fast `12.129` vs. CT slow `12.402`):** `zstd.encode.bvr 0.9780×`, `compress 0.9936×`, 6-app geomean `1.0052×`.
  - **Worst-case unmatched (CT fast `11.746` vs. OX slow `12.915`):** `zstd.encode.bvr 1.0995×`, `compress 1.0641×`, **6-app geomean `1.0167×`**.

### Table 4B: 4-App Untouched Holdout Suite (`runs/holdout_index.jsonl`, `holdout-20270102-045057-bba65c8`, 234 Shards, Black-Box Only)

| App (Shards) | Rung 7 (`ad62ce9`) | Rung 14 Final (`f2b0aa0`) | Rung 15 Final (`e3e1da5`) | Rung 16 Final (`871f726`) | **Rung 17 Final (`rung17-final`, `bba65c8`)** | Delta vs. Rung 16 / Rung 7 | Compile+Link Wall (`rung17-final`) |
|---|---:|---:|---:|---:|---:|---:|---:|
| `bsort` (55) | `1.1223×` | `1.1571×` | `1.1425×` | `1.1381×` | **`1.1335×`** *(lines `1.095×`, nums `1.174×`)* | **`-0.4%`** / `+1.0%` | **`175.9 ms` (`10.32×`)** |
| `bdiff` (56) | `1.2733×` | `1.1620×` | `1.1438×` | `1.1495×` | **`1.0879×`** | **`-5.4%`** / **`-14.6%`** | **`253.6 ms` (`9.03×`)** |
| `bmd` (57) | `1.2754×` | `1.1695×` | `1.1856×` | `1.1424×` | **`1.1153×`** | **`-2.4%`** / **`-12.6%`** | **`191.4 ms` (`10.03×`)** |
| `btoml` (66) | `1.2496×` | `1.1633×` | `1.1447×` | `1.1560×` | `1.1583×` | `+0.2%` / **`-7.3%`** | **`236.0 ms` (`11.35×`)** |
| **4-App Runtime Geomean** | `1.2285×` | `1.1629×` | `1.1540×` | `1.1465×` | **`1.1235×`** | **`-2.01%`** / **`-8.5%`** | — |
| **Compile+Link Wall (vs `8.70 s`)** | `0.87 s` (`9.97×`) | `0.82 s` (`10.53×`) | `0.91 s` (`9.56×`) | `0.84 s` (`10.31×`) | **`0.86 s` (`10.15×` gm)** | `+13.2 ms` (`+1.6%`) | `856.9 ms` total |
| **Holdout / Macro Generalization Ratio** | `1.021×` | `1.133×` | `1.138×` | `1.134×` | **`1.112×`** *(`1.1235 / 1.0102`)* | **`-0.022×`** *(sharpest drop!)* | — |

*Notes: `4/4` EXACT stdout/checksum parity, strictly black-box (zero profiling, disassembly, or IR inspection). Rung 17's general compiler improvements delivered Oxozone's **largest single-rung untouched-holdout leap since Rung 13 (`1.1465× → 1.1235×`, `-2.01%`)**, smashing `< 1.13×` for the first time with **`bdiff` plunging `-5.4%` to `1.0879×`** (first holdout app `< 1.09×`!), **`bmd` dropping `-2.4%` to `1.1153×`**, and **`bsort` setting a new best at `1.1335×`**, while tightening the Holdout/Macro generalization ratio by `-0.022×` (`1.134× → 1.112×`) at **`10.15×`** compile+link speedup (`856.9 ms` vs. `8.70 s`).*

### Verification Stack at Rung 17 Close (`bba65c8`)

- **Native unit, `FileCheck`, and clang-differential tests (`blood test --release --engine native`):** **`456 / 456`** (`+13` new tests vs. Rung 16, `0` failed)
- **Per-commit heavy verification gates (run across `32b6cd4`, `3bf6b9c`, `bba65c8`):** `fuzz/op_type_matrix.py`, 6-mode dual-poisoned `fuzz/diff_fuzz.py`, `fuzz/z3_tv.py`, `fuzz/metamorphic_test.py`, `fuzz/cc_decode_crosscheck.py`, `--verify-each --verify-alloc`, 3-stage bit-exact signed self-hosting, and Opus soundness audits (`VERDICT: PASS`).
- **Canonical checkpoint parity & charts:** **`6 / 6`** macro apps EXACT + `codesign --verify --strict` OK; **`4 / 4`** untouched holdout apps EXACT + `codesign --verify --strict` OK; `uv run --with matplotlib python3 bench/render_charts.py --check` PASS.

---

## 5. Forecast Reconciliation & Handoff into Rung 18

### Opening Forecasts vs. Measured Outcomes

- **What beat expectations:** Generalization and `bsqlite`! The **5 unchanged macro apps crossed below parity (`0.9955×`, `-0.55%` vs. Rung 16)**, **`bsqlite`** fell **`-3.18%` to `1.0147×`** (`sum_query_ms 1.0041×`, practically matching `clang -flto=thin` across 9 SQL/window queries!), and the **strictly black-box 4-app untouched holdout geomean plunged `-2.01%` (`1.1465× → 1.1235×`, `bdiff -5.4%`, `bmd -2.4%`)**, proving that Rung 17's general passes (AE hint reconciliation, frozen-leaf closure, adjacent byte-load combining / `REV16`, link-time GOT relaxation, short-tail unroll suppression, direct unary spill reload, inliner coldness preservation, and cold-aware LSLF) transferred directly to unseen codebases.
- **Why the 6-app headline stopped at `1.0102×` (vs. Neon's optimistic `0.970–0.980×` and Fable's `0.997–1.006×`):**
  1. **Controlled ablations properly eliminated ~1.5 pp of illusory opening estimates** (64B CSV padding `-0.33 pp`, Zstd latch rotation & reload bypass `-0.45 pp`, unconstrained `alwaysinline`, multi-Phi `csel`, H3c spine block) — saving weeks of brittle code while validating Fable's much closer `0.997–1.006×` calibration.
  2. **The `oxozone` self-host corpus expanded mid-rung (`140 → 203` shards, `+45%` IR)**, shifting `oxozone`'s ratio from `1.0626×` (old 140-sh IR) to `1.0872×` (new 203-sh IR) — adding `~+0.38 pp` to the 6-app geomean relative to an unchanged 140-sh baseline (without that corpus refresh, the 6-app geomean would have landed at `~1.006×`, right inside Fable's opening interval!).

### Next Actions (Rung 18)

1. **Fairness & hygiene items agreed for Rung 18:** Implement **[FAIR-01](idea-bank.md#fair-01)** (remove name-based trap coldness and unresolved `nofree` shortcuts so Oxozone derives coldness/effects purely from identical IR facts available to Clang) and **[FAIR-02](idea-bank.md#fair-02)** (symbol-renaming invariance check).
2. **Close the final `+1.02 pp` canonical (`+0.95–1.06 pp` mode-matched; `~1.7 pp` bimodal-proof) gap to `<= 1.00×`:**
   - **Fresh post-`bba65c8` profile on the 203-shard `oxozone` corpus (`1.0872×`, now carrying ~`+1.40 pp` of the 6-app gap alone!):** Disassemble the refreshed 203-shard `oxozone` binary vs. `clang_thin` to target the largest general compiler wins.
   - **Residual `compress` (`1.0238×`, `zstd.dec 1.069×`, `zstd.enc 1.031×`) & `bsqlite` (`1.0147×`, `group_by_agg 1.090×`, `range_scan_1k 1.044×`):** Finish closing `group_by_agg` and `zstd.decode` spill/reload gaps and reclaim any remaining `oxozone` build-wall headroom.
   - **Reconcile roadmap & corpus tracking:** Update [notes/idea-bank.md](idea-bank.md) states (`BE-05`, `BE-06`, `BE-07`, `BE-08`, `MID-02`, `MID-03`) and [notes/benchmark-corpus.md](benchmark-corpus.md) (`887` shards / 203-shard `oxozone` refresh) at Rung 18 opening.
