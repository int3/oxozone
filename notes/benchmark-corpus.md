# Benchmark corpus

[Current work](README.md#current-work) · [Roadmap DATA-01](idea-bank.md#data-01) · [Suggest a workload](../CONTRIBUTING.md)

## Current suites

| Suite | Membership | Use |
|---|---|---|
| [Macro](../bench/macro_bench.py) | bsqlite (210), bgrep (160), bjq (150), bawk2 (118), oxozone (203), compress (46) · **887 shards** | Development, profiling and the six-app headline. [Recorded runs](../runs/macro_index.jsonl) |
| [Holdout](../bench/holdout_bench.py) | bsort (55), bdiff (56), bmd (57), btoml (66) · **234 shards** | Black-box checkpoint runs only. Never inspect IR, profile, disassemble or tune against these apps. [Recorded runs](../runs/holdout_index.jsonl) |

**Rung 17 macro corpus refresh (`824 → 887` shards):** During Rung 17, the cached `oxozone` self-host benchmark IR was refreshed from **140 shards** to **203 shards** (`+63` shards, `manifest_sha256: 8958cb5b8adb715da8ec83c200292b6d17d7dc2897671fab4dca73b182ee9f2f`). Both `oxozone_clang_thin` and `oxozone_oxo_thin` compile this exact manifest, so every comparison remains 100% identical-IR apples-to-apples; the five unchanged macro apps (`684` shards) are tracked alongside the 6-app headline for historical continuity.

Both compilers receive identical LLVM IR. Require exact output or checksum parity before timing. Keep compile and link time separate from program runtime. See [workflow and gates](../AGENTS.md) for commands and the compute lock.

## Expansion under evaluation

Jez requested more representative workloads during the Rung 13 review. The scouting pass covered public Blood projects and unused examples in Blood itself. **Ten projects emitted IR with Blood 0.0.26.** The shortlist records build feasibility only. Workloads below are proposals. No expansion benchmark results or assignments to development or validation have been recorded here. The existing suites are unchanged.

| Project and source revision | IR shards | Workload to validate | Build notes |
|---|---:|---|---|
| [BloodJS](https://github.com/s4wave/BloodJS/tree/768986be38e6) `768986be38e6` | 198 | Run a fixed script exercising VM dispatch and object access. Check its deterministic result. | Standard release |
| [bloodpdf](https://github.com/ilyasakin/bloodpdf/tree/9f989b69d92e) `9f989b69d92e` | 170 | Render a fixed HTML/CSS document with a fixed creation date. Compare PDF bytes. | Local toolchain |
| [blood-sound](https://github.com/anomalyco/blood-sound/tree/0ef69fe1defd) `0ef69fe1defd` | 146 | Process a fixed impulse offline through the room model. Compare PCM samples. | Local toolchain, `sounds_cli.band.main` in `cli/` |
| [blood-scanner](https://github.com/hashgraph-online/blood-scanner/tree/ccfd32864e42) `ccfd32864e42` | 105 | Analyze a fixed local fixture offline. Compare stable report fields with no timestamps. | Update packages, local toolchain |
| [bloodspark](https://github.com/gl00mt1t4n/bloodspark/tree/1893aced0e37) `1893aced0e37` | 50 | Run fixed-seed transformer forward and backward passes. Check the result. | Update packages |
| [silero.blood](https://github.com/Heman10x-NGU/silero.blood/tree/15049a944f54) `15049a944f54` | 35 | Run voice detection on synthetic mono PCM. Compare frame probabilities. | Local toolchain |
| Blood `apps/bsed` | 94 | Apply fixed substitutions to logs. Compare output bytes. | Standard release |
| Blood `apps/bcsv` | 90 | Compute statistics on `rows500k.csv`. Compare output. | Standard release |
| Blood `apps/bbat` | 72 | Highlight a fixed source bundle without a terminal. Compare output bytes. | Standard release |
| Blood `apps/bfzf` | 66 | Rank a fixed list of paths with fixed queries. Compare ordered results. | Standard release |

The release probe used `blood build --release --emit ir`. Local toolchain means `BLOOD_TOOLCHAIN=local`. The cached [Blood apps](https://github.com/anomalyco/blood/tree/5e39bf1df33b6f948a10ad29dc8060682bf0233d/apps) were at `5e39bf1df33b` when this registry was created. The original scout did not pin those four builds individually. Recheck revisions, dependency locks and fixture redistribution rights before adoption.

## How to admit a workload

1. Pin the project and input generator or dataset, exact command and expected output. Prefer representative CPU work that adds a distinct code shape and runs long enough to measure reliably.
2. When idle, check both compilers on the same IR under the [compute lock](../AGENTS.md). Test repeatability, parity and sensitivity to startup and I/O. Use black-box checks for potential validation projects. Record exclusions and reasons here, independent of which compiler wins.
3. Publish the development and validation split **before profiling**. A project used to guide optimizations remains development data. Keep new scores separate so the original series stays comparable.
4. Link the harness, pinned inputs, first ledger label and decision in this file. Record subsequent changes the same way.

**Other leads.** `bbox3d` needs deterministic scenes, `blood-webp` an image driver, `bproto` a schema bundle and `microgpt-blood` a bounded workload. `bwc` and `bhash` are narrower kernel probes. Revisit when a contributor supplies a representative fixture or the coverage gap becomes important.
