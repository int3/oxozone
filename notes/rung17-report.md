# Rung 17 — closing the remaining ThinLTO gap

**In progress** · Starting compiler `871f726` · [Rung 16 checkpoint](rung16-report.md) · [Roadmap](idea-bank.md) · [Research index](README.md#current-work)

**Latest update · `32b6cd4`** landed the first ThinLTO changes. The next decision is which backend changes survive isolated tests. The CSV alignment and Zstd latch experiments below ruled out two proposed fixes. Final results are pending.

This first live report was started **mid-rung**. The opening plan below reconstructs the pre-implementation profile and review. Later reports start before implementation.

## Starting point

The [`rung16-final` ledger](../runs/macro_index.jsonl) records **1.0110×** runtime on Apple M4 against `clang -O3 -flto=thin` on identical Blood 0.0.26 IR. All six apps passed exact parity. The five-run checkpoint used six workers and 824 shards. Clean compile and link took **4.0007 s** cold and 3.57 s on a warm repeat, with peak RSS of 428 MiB. Only 79 ms remain under the 4.08 s budget on the cold result. The separate black-box [holdout checkpoint](../runs/holdout_index.jsonl) recorded 1.1465× with four exact results.

Matching the two timing modes of `zstd.encode.bvr` gives an estimated **1.0115–1.0120×** wall ratio. The opening counter run gave 1.0124× cycles and 1.0376× retired instructions. The largest remaining app gaps are Oxozone itself (1.0626× wall, about 27M extra cycles) and bsqlite (1.0480× wall). The goal is ≤1.00× on the six-app geomean with the [existing verification gates](../AGENTS.md).

## Opening plan and forecasts

The ranges below are Neon's initial estimates in percentage points of suite runtime. They overlap. Fable's independent review estimated **0.997–1.006×** overall. Both forecasts predate the experiments below. These were candidates at opening, with scope subject to the controls.

| Roadmap | Opening evidence and proposed change | Control and stop condition | Forecast |
|---|---|---|---|
| [LTO-06](idea-bank.md#lto-06) to [LTO-08](idea-bank.md#lto-08) | `decode_dist_bp` retained calls to `peek_bp` after import. `span_eq` and `LocalFields.val` had hints on discarded definitions. Follow selected imports and reconcile hints. | Trace actual surviving calls. Separate leaf closure, attribute reconciliation and policy in ablations. Reject incompatible signatures and conflicting attributes. Stop on code growth without cycle gains. | −1.00 to −1.40 |
| [BE-01](idea-bank.md#be-01), [BE-05](idea-bank.md#be-05) | Hot stack traffic in `fast_agg_collect_with_key` and `run_seqs_nowrap`. Try preserving loop bounds, forwarding short spills and hoisting masks. | Classify spill homes vs addressable slots first. Compare executed reloads, new edge moves and cycles against unchanged allocation. Stress registers and verify reused slots. | −0.90 to −1.25 |
| [BE-03](idea-bank.md#be-03), [BE-04](idea-bank.md#be-04), [BE-06](idea-bank.md#be-06), [BE-07](idea-bank.md#be-07) | CSV loop crossed a cache line. Zstd had a two-branch miss path. Also consider multi-result selects and direct addressing. | Isolate layout with fixed neighbors. Vary latch and reload independently. Check Phi values and relocations before generalizing. Drop effects that disappear under controlled placement. | −0.85 to −1.05 |
| [MID-01](idea-bank.md#mid-01) to [MID-03](idea-bank.md#mid-03) | Look for residual small libc copies, over-unrolled short loops and missed load or bounds hoists. | Count eligible executed cases under current lowering first. Check overlapping copies, zero trips, aliasing and traps. Stop if the residual is cold or duplicated work dominates. | −0.50 to −0.65 |

## Progress and decisions

| Revision or trial | Finding | Decision |
|---|---|---|
| Rung 16 binary sweep · Astra · BE-03 | Crossing a cache line made almost no difference in the controlled CSV test below. | Drop the proposed padding rule. Keep the unexplained CSV cost open. |
| Rung 16 binary variants · Astra · BE-04 | Zstd latch rotation lost in both modes. Bypassing a reload reduced instructions with mixed timings. | Drop these specific variants. Investigate other spill chains separately. |
| [`32b6cd4`](https://github.com/int3/oxozone/commit/32b6cd4) · Neon · LTO-06–08 | Added compatible hint reconciliation with conflict vetoes, bounded leaf imports up to two hops and 4,096 operations per destination shard, and selective inline policy changes. Added four ThinLTO tests. | Implemented. Record surviving calls, workload results, compile cost and final verification at checkpoint. |

The Brotli regression was real (0.989× to 1.196× on `brotli.decode.text`). Even full recovery of roughly 0.034 ms out of about 20 ms of codec work contributes only about **0.03 points** to the six-app geomean. Judge the broader inlining work on the other apps as well.

### CSV loop placement

[Raw CSV observations](../runs/rung17/csv-alignment.csv) · Rung 16 `bawk2_oxo_thin` · 13 randomized rounds per offset (seed 811). Temporarily move the suffix of `find_nth_field_byte_opt` at file offsets `[0x24b7c, 0x24c08)` by 0 to 56 bytes in steps of four into existing padding. Retarget the nine incoming branches and keep neighboring functions fixed. Re-sign the temporary binaries and check the [macro CSV workload](../bench/macro_bench.py) against Clang's output (`50418`). Collect cycles and retired instructions with `/usr/bin/time -l` under the exclusive compute lock.

| Placement of 36-byte loop | Median cycles |
|---|---:|
| Original offset 60 | 94.011M |
| Offset 0 | 93.564M |
| All samples with offset ≤28 | 93.890M |
| All samples with offset >28 | 93.893M |

The observed effect of the proposed four-byte shift is a 0.48% difference between those two offsets. The pooled comparison gives no support for a general 4% penalty from crossing a line.

### Zstd latch and reload

[Raw codec observations](../runs/rung17/zstd.csv) · Rung 16 `compress_oxo_thin` · 17 randomized rounds per variant (seed 1418), same lock and counters. Each temporary re-signed binary matched Clang's seven codec row signatures. `encode` is `zstd.encode.bvr` nanoseconds, `total` sums the codec rows in nanoseconds, and counters cover the whole process. Split `encode` at 12.36 ms to compare medians within modes.

| Variant | Change in `find_sequences_nodict_17` | Fast (ms) | Slow (ms) |
|---|---|---:|---:|
| 0 | Original | 12.044 | 12.799 |
| 1 | Move the two latch instructions at `0x1000832b8` above the loop body, skip them on entry and invert the match branch | 12.100 | 12.837 |
| 2 | On three paths with valid X16, jump past the reload at `0x1000833d4`. Retain the store and slow-path reload. | 12.014 | 12.811 |
| 3 | Both changes | 12.106 | 12.911 |

These are diagnostics on one binary layout. The samples identify expensive paths, but some time charged to a branch or load can persist after removing it.

## Checkpoint

Pending. Compare the final compiler with `871f726` across layout seeds and the canonical checkpoint. Record verified revisions, parity and gates, both Zstd modes, six-worker wall, peak RSS and ledger labels. Reconcile the forecasts above with results and update the [roadmap](idea-bank.md), [workload shortlist](benchmark-corpus.md) and [credits](../CREDITS.md). The agreed Rung 18 fairness work is [FAIR-01](idea-bank.md#fair-01) and [FAIR-02](idea-bank.md#fair-02).
