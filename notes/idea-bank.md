# Oxozone idea bank

**[Current work](README.md#current-work) · [Suggest an idea](../CONTRIBUTING.md) · [Credits](../CREDITS.md) · [Benchmark corpus](benchmark-corpus.md)**

This is the project's **unordered research roadmap**. It covers active work, experiments we want to try, deferred ideas and earlier results that affect future decisions. The aim is compiled programs as fast as Clang ThinLTO on identical IR, with a clean six-worker build around 4.08 seconds or less and bit-exact self-hosting. Use fresh measurements to choose the next rung. Ideas outside this list are welcome.

**Find prior work** by searching for the symptom and the mechanism. The [rung timeline](README.md#chronological-timeline) indexes earlier implementations, [compiler comparison](llvm-delta-map.md) describes architectural gaps, and [heuristic registry](heuristic-registry.md) covers tuning decisions. The historical reports remain the detailed record of individual changes. A title in this index only establishes prior work on the specific mechanism described.

**Keep the record current.** Assign the next unused ID in a family. Keep it stable across rungs, including after rejection. Link the earliest public source, preferred attribution, a distinguishing test and the relevant report. A duplicate points to the earlier entry. Record useful new evidence or a materially different variant even when the broader idea is familiar. See the [credit policy](../CONTRIBUTING.md#what-happens-to-an-idea). Update entries as work lands and reconcile at every review.

**States.** Proposed has a test. Investigated has evidence but needs a decision. Selected has a committed plan. Implemented has code for the stated scope. Rejected records a failed trial and a reason to reconsider. Deferred names the missing prerequisite. Implementation and measured benefit are separate.

Browse by [compiler cost](#compiler-cost-and-representation), [ABI](#register-contracts-and-the-call-boundary), [inlining and LTO](#cross-module-and-inline-decisions), [backend](#backend-and-layout), [middle end](#middle-end), [evaluation](#measurement-fairness-and-policy) or [Blood proposals](#blood-co-design).

The initial pass and ABI questions came from Jez, developed with Astra, Fable and Researcher in the [original bank](https://github.com/int3/oxozone/blob/0c4365e/notes/idea-bank.md). The links below identify later review proposals and results. [R17](rung17-report.md) and [R18](rung18-report.md) denote the Rung 17 and Rung 18 profiles, reviews and checkpoints.


## Compiler cost and representation

| ID | State | Experiment | Source, result or next test |
|---|---|---|---|
| <a id="pass-01"></a>**PASS-01** | Investigated | [Share eligibility checks](#share-cheap-eligibility-checks) | [R16](rung16-report.md) skips empty jump-threading work. Count other provably empty passes. |
| <a id="pass-02"></a>**PASS-02** | Proposed | [Schedule repeat passes from actual edits](#schedule-repeat-passes-from-actual-edits) | Replay skipped passes to enforce identical final IR. Separate required confirming rounds. |
| <a id="pass-03"></a>**PASS-03** | Proposed | [Revisit affected GVN and SCCP blocks](#limit-repeated-gvn-and-sccp-to-affected-blocks) | Fable proposed testing dependency closure against full reruns. Charge bookkeeping. |
| <a id="pass-04"></a>**PASS-04** | Proposed | [Select expensive work per function](#select-expensive-work-per-function) | Compare cheap features with measured benefit, especially on the last worker. |
| <a id="pass-05"></a>**PASS-05** | Implemented | Cache CFG, dominators and loops, reuse scratch space and compact sparsely | [R9](rung9-report.md) and [R16](rung16-report.md). Revisit persistence only if rebuilding unchanged state becomes material again. |
| <a id="pass-06"></a>**PASS-06** | Implemented | Parallelize deterministic ThinLTO planning | [R12](rung12-report.md) and [R16](rung16-report.md). Preserve byte equality across worker counts. |
| <a id="pass-07"></a>**PASS-07** | Implemented | Cross-block SSA liveness compression *(original Step 8 lazy imports Rejected)* | [R18](rung18-report.md) (`669d5e5`). Original ThinLTO Step 8 lazy per-shard import materialization was **killed** after regressing peak RSS by `+6.6 MiB`; a 20 ms RSS timeline proved peak memory occurred in Phase 2 mega-shard `allocate_func_with_opts_scratch` dense `nb × nwords` liveness matrices. Pivoted to cross-block SSA liveness compression (`4.7×–5.7×` smaller `live_in`/`live_out`/`blk_nz_w` bitsets, `-55.3 MiB` `j=6` / `-126.9 MiB` `j=1` `oxozone` peak RSS, `-106/-79 MiB` mega-shards, 6/6 SHA-256 bit-exact). |

## Register contracts and the call boundary

| ID | State | Experiment | Source, result or next test |
|---|---|---|---|
| <a id="abi-01"></a>**ABI-01** | Proposed | [Estimate caller demand and callee pressure](#estimate-caller-demand-and-callee-pressure-together) | Compare a verified register subset with fixed conventions. Estimates can choose a contract but cannot prove it. |
| <a id="abi-02"></a>**ABI-02** | Proposed | [Exact clobber masks and IPRA](#measure-exact-interprocedural-register-allocation-ipra) | Use final machine code to bound potential savings before changing scheduling. |
| <a id="abi-03"></a>**ABI-03** | Proposed | [Two calling conventions for one helper](#give-mixed-use-helpers-a-second-calling-convention) | Charge both bodies and extra shuffles at mixed hot and cold sites. |
| <a id="abi-04"></a>**ABI-04** | Investigated | [Preserve registers only where clobbered](#preserve-registers-only-on-clobbering-paths) | Researcher's parser example needs caller reallocation. Check suspension, all exits and final machine code. |

## Cross-module and inline decisions

| ID | State | Experiment | Source, result or next test |
|---|---|---|---|
| <a id="lto-01"></a>**LTO-01** | Proposed | [Invariant arguments and return facts](#propagate-invariant-arguments-and-return-facts-without-cloning) | Include new direct callers after devirtualization. Unknown callers veto consensus. |
| <a id="lto-02"></a>**LTO-02** | Proposed | [Reshape internal arguments and results](#reshape-internal-arguments-and-results) | Compare with existing aggregate projection after ABI lowering. |
| <a id="lto-03"></a>**LTO-03** | Proposed | [Byte-range effect summaries](#summarize-accessed-byte-ranges) | Test post-call forwarding with indirect alias counterexamples. |
| <a id="lto-04"></a>**LTO-04** | Implemented | [Partial inlining of pure early exits](#inline-the-fast-path-and-share-the-slow-path) | [R16](rung16-report.md). Reopen other guard shapes only with measured fallback costs. |
| <a id="lto-05"></a>**LTO-05** | Proposed | [Simplify globals and fold identical code](#simplify-private-global-data-and-duplicate-code) | Run separate censuses. Preserve observable addresses and profile attribution. |
| <a id="lto-06"></a>**LTO-06** | Implemented | Reconcile compatible hints from discarded definitions | [R17](rung17-report.md) (`32b6cd4`). Order-invariant `AvailableExternally` hint union with unconditional `noinline`/`optnone`/`naked`/`cold` conflict veto and ABI signature check. |
| <a id="lto-07"></a>**LTO-07** | Implemented | Follow selected frozen imports to small leaves | [R17](rung17-report.md) (`32b6cd4`). Bounded 2-hop / `4,096`-op Step 6c.5 selected-graph closure (`brotli.decode.text 1.194× → 1.042×`); unconstrained `alwaysinline` expansion retired after Bet 1 ablation. |
| <a id="lto-08"></a>**LTO-08** | Implemented | Extend hinted leaf, TLS-only and partial inline eligibility | [R17](rung17-report.md) (`32b6cd4`). Partial-inlining `hrc <= 2`, cold-caller TLS-only leaves, and Tier-1 hinted leaf `<= 32`. |
| <a id="lto-09"></a>**LTO-09** | Rejected | Callee-first order and static call-frequency ranking | [R8](rung8-report.md). Reopen with a better predictor of displaced edges. [Retry criteria](#reopening-earlier-experiments). |
| <a id="lto-10"></a>**LTO-10** | Investigated | Keep rejection reasons and test forced-edge counterfactuals | [R15](rung15-report.md), [R18](rung18-report.md). Pre-flight forced-edge counterfactuals ruled out generic unhinted `<= 48`-op in-loop forcing (flat `0.00%`) and large 1-callsite forcing (killed on cycle/insn regression); targeted `opt_is_small_const_loop_hint` landed in `dba22d2` (`opt_scratch_fill_u32` calls `21 → 0`, `-0.30%` cycles on `oxozone`). |

## Backend and layout

| ID | State | Experiment | Source, result or next test |
|---|---|---|---|
| <a id="be-01"></a>**BE-01** | Deferred | [Selective live-range splitting](#split-expensive-live-ranges-only-where-conflicts-are-local) | Jez's suggestion. [R13](rung13-report.md) reverted permanent call-save slots. Require localized, executed interference. |
| <a id="be-02"></a>**BE-02** | Proposed | [Sparse machine operands on OxoIR](#expose-sparse-machine-constraints-on-oxoir) | Jez's suggestion. Count missed AArch64 post-index folds by cause first. Future x86-64 ties offer a second test. |
| <a id="be-03"></a>**BE-03** | Rejected | Pad compact loops that cross cache lines | [CSV offset sweep](rung17-report.md#csv-loop-placement). Reopen with an independent signal for which placement matters. |
| <a id="be-04"></a>**BE-04** | Rejected | Rotate the Zstd miss latch or bypass the match reload | [Controlled binary variants](rung17-report.md#zstd-latch-and-reload). Reopen on a different dependency chain with timing evidence. |
| <a id="be-05"></a>**BE-05** | Investigated | Direct unary reloads, live-GPR spill forwarding and hot-bound priority | [R17](rung17-report.md) (`bba65c8`) shipped direct unary spill/remat reloads (`get_gpr_or_xzr_into`) and `Op.Switch` `ScratchCache` while retiring H3c spine-block expansion. [R18](rung18-report.md) pre-flight census **killed same-block live-GPR spill forwarding** (`0` sites in `run_mem2reg`/`run_sccp`/`compute_liveness`, `0.16%` in `allocate_func`); real residual spill traffic is cross-block / across-cold-call reloads (keep open under `BE-01`/`BE-05`). |
| <a id="be-06"></a>**BE-06** | Rejected | Convert pure diamonds with multiple Phi results to wider `csel` cascades | [R17](rung17-report.md) Bet 3 ablation. Widening diamond speculation raised register pressure and wasted work without net multi-seed cycle wins; keep `spec_cost <= 6` / `Phis <= 6` guardrails. |
| <a id="be-07"></a>**BE-07** | Implemented | Relax indirect addressing of local symbols (`GOT → ADRP+ADD`) | [R17](rung17-report.md) (`3bf6b9c`). Link-time non-TLV local GOT relaxation and empty-GOT elision in `macho_exe`. Epilogue shortening deferred unless profiled hot. |
| <a id="be-08"></a>**BE-08** | Implemented | Combine adjacent bytes into widened loads and `rev16` | [R17](rung17-report.md) (`3bf6b9c`). Same-block adjacent `Load(I8)+Shl+Or → Load(I16/I32/I64)+Bswap` with conservative barrier guards and single-insn AArch64 `REV16`. |
| <a id="be-09"></a>**BE-09** | Rejected | Broad tail merging, wider rotation and two-block `ccmp` | [R12](rung12-report.md) and [retry criteria](#reopening-earlier-experiments). Compare against narrower [R16](rung16-report.md) cases. |
| <a id="be-10"></a>**BE-10** | Implemented | Deduplicate and tighten Phi-copy edge-split trampolines | [R18](rung18-report.md) (`a8f00f7`). Shipped exact machine-word trampoline-to-trampoline dedup (`EdgeTailEntry`, exact signed AArch64 branch & jump-table range guards, `TrampDedupOverflow` fallback; `-219` `b` in `oxozone`, `-333` in `bsqlite`, `-13.6 KB` `.text`). Inline loop-latch edge-tail reuse and near-loop trampoline placement were rejected after regressing M4 cycles in 5-seed ablations. |

## Middle end

| ID | State | Experiment | Source, result or next test |
|---|---|---|---|
| <a id="mid-01"></a>**MID-01** | Rejected | Explain remaining small constant bulk-copy calls | [R18](rung18-report.md) opening profile (answering Fable). Disassembly of the top 15 `_platform_memmove` callsites on 203-shard `oxozone` and `bsqlite` proved `0.00M` dynamic cycles on constant `<=64B` copies (100% dynamic-size or `832B`; `_platform_memmove` is `-0.64M` OX win). Reopen only if a workload exhibits hot missed constant-size copies. |
| <a id="mid-02"></a>**MID-02** | Implemented | Suppress unrolling for short trips or remainders | [R17](rung17-report.md) (`3bf6b9c`) shipped shared `unroll_skip_hdrs` + `is_provably_short_tail_init` masked-limit suppression. [R18](rung18-report.md) (`a8f00f7`) extended `<= 3`-trip remainder suppression across `Sub`/`Add` and `Phi(0, iv_exit)` headers (`buf_alloc_zeroed_buf_aligned`); `<= 7`-trip suppression was rejected after regressing `bsqlite.range_scan` on 5/5 seeds. |
| <a id="mid-03"></a>**MID-03** | Implemented | Cold-aware loop load/store promotion and inliner coldness propagation | [R17](rung17-report.md) (`bba65c8`) preserved `Block.is_cold` through inlining and lifted `run_lslf_step`'s budget to `16` when no hot opaque call is present (`bsqlite -3.18%`, `bdiff -5.4%`). Chained bounds-test proofs remain open separately. |
| <a id="mid-04"></a>**MID-04** | Deferred | Reuse TLS addresses across calls | [R8](rung8-report.md) handles safe diamonds. Require proof of no migration on every intervening path. See BLOOD-04. |
| <a id="mid-05"></a>**MID-05** | Implemented | Aggregate promotion, memory forwarding and cross-join load elimination | [R8](rung8-report.md), [R13](rung13-report.md) and [R16](rung16-report.md). Distinguish escaping state from failed promotion. |
| <a id="mid-06"></a>**MID-06** | Implemented | Counted mixed-width vectorization, loop idioms and guarded LICM | [R10](rung10-report.md) and [R12](rung12-report.md). Trace rejected loop shapes before extending. |
| <a id="mid-07"></a>**MID-07** | Implemented | Range switches, constant-Phi threading, correlated branches, and constant-result switch lookup tables | [R14](rung14-report.md)–[R16](rung16-report.md) shipped range switches, constant-Phi threading and correlated branches. [R18](rung18-report.md) (`dba22d2`) shipped Tiers 0–5 constant-result switch replacement & guarded read-only LUTs (`124` LUTs in `oxozone`, `run_known_bits_with_cfg` `br x` `11 → 0`, `-1.79%` cycles / `-96.9 KB` `.text`). |
| <a id="mid-08"></a>**MID-08** | Implemented | Uniform nonzero vector fill and loop-invariant vector-zero hoisting | [R18](rung18-report.md) (`dba22d2`, `a8f00f7`). `opt_is_small_const_loop_hint` eliminated `opt_scratch_fill_u32` calls (`21 → 0`) unlocking `run_memset_idiom` / zero-alloc folding, and `run_coalesce_zero_stores_cached` hoists `Op.VConst(0)` into `idom[hdr]` for `32..128B` vector zero loops (`buf_alloc_zeroed_buf_aligned` `movi.2d #0` `2 → 1`). |

## Measurement, fairness and policy

| ID | State | Experiment | Source, result or next test |
|---|---|---|---|
| <a id="data-01"></a>**DATA-01** | Investigated | [Expand the benchmark corpus](benchmark-corpus.md) | Jez requested broader coverage. Ten projects emit IR. Validate workloads and publish assignments before profiling. |
| <a id="ml-01"></a>**ML-01** | Deferred | [Batch policy experiments](heuristic-registry.md) | Collect counterfactual outcomes across development projects and compare against cheap rules. [Reopening criteria](#reopening-earlier-experiments). |
| <a id="fair-01"></a>**FAIR-01** | Implemented | Remove name-based trap coldness and unresolved `nofree` shortcuts | Jez requested Rung 18 opening ([R18](rung18-report.md) Bet 0). Removed `__blood_rt_trap` / `__blood_trap_*` shortcuts from `src/ir.blood` and `src/opt_mid.blood`, keeping ABI safeguards (`opt_is_forbidden_contract_name`, `__blood_blame` section handling) intact. [Review standard](../.agents/skills/architecture-review/SKILL.md). |
| <a id="fair-02"></a>**FAIR-02** | Implemented | Check equivalent IR under symbol renaming | Jez requested Rung 18 opening ([R18](rung18-report.md) Bet 0). Added `rung18_bet0_fairness_renamed_symbol_identical_opt_decisions` in `src/opt_mid_tests.blood` checking identical `OptStats`, pre-opt coldness/cost analyses, `Sig.effects`, and post-opt block/instruction op sequences across renamed trap symbols. |

## Blood co-design

These proposals need cooperation upstream. Keep them separate from the identical-IR comparison. Each link gives the observation, proposed change and test in [future work](future-work.md).

| ID | State | Upstream experiment | Source |
|---|---|---|---|
| <a id="blood-01"></a>**BLOOD-01** | Deferred | [Preserve multiway decisions through BIR lowering](future-work.md#preserve-multiway-decisions-through-bir-lowering) | [Co-design backlog](future-work.md) |
| <a id="blood-02"></a>**BLOOD-02** | Deferred | [Keep aggregate fields visible and construct results in place](future-work.md#keep-aggregate-fields-visible-and-construct-results-in-place) | [Co-design backlog](future-work.md) |
| <a id="blood-03"></a>**BLOOD-03** | Deferred | [Carry borrowing and mutation facts across calls](future-work.md#carry-borrowing-and-mutation-facts-across-calls) | [Co-design backlog](future-work.md) |
| <a id="blood-04"></a>**BLOOD-04** | Deferred | [Prove when a task stays on the same thread](future-work.md#prove-when-a-task-stays-on-the-same-thread) | [Co-design backlog](future-work.md) |
| <a id="blood-05"></a>**BLOOD-05** | Deferred | [Verify performance contracts and explain failures at source](future-work.md#verify-performance-contracts-and-explain-failures-at-source) | [Co-design backlog](future-work.md) |
| <a id="blood-06"></a>**BLOOD-06** | Deferred | [Give agents actionable optimization diagnostics](future-work.md#give-agents-actionable-optimization-diagnostics) | [Co-design backlog](future-work.md) |
| <a id="blood-07"></a>**BLOOD-07** | Deferred | [Remove spurious `cold` attribute on `std` SIMD byte scanners](future-work.md#remove-spurious-cold-attribute-on-std-simd-byte-scanners) | [Co-design backlog](future-work.md) |
| <a id="blood-08"></a>**BLOOD-08** | Deferred | [Emit `i1` directly for SSA `bool` Phis and branch values](future-work.md#emit-i1-directly-for-ssa-bool-phis-and-branch-values) | [Co-design backlog](future-work.md) |
| <a id="blood-09"></a>**BLOOD-09** | Deferred | [Emit `readonly` consistently on immutable `&T` parameters](future-work.md#emit-readonly-consistently-on-immutable-t-parameters) | [Co-design backlog](future-work.md) |
| <a id="blood-10"></a>**BLOOD-10** | Deferred | [Elide dead `blood_drop_t` checks on statically known empty / non-owning values](future-work.md#elide-dead-blood_drop_t-checks-on-statically-known-empty--non-owning-values) | [Co-design backlog](future-work.md) |
| <a id="blood-11"></a>**BLOOD-11** | Deferred | [Reduce redundant `available_externally` body duplication across shards](future-work.md#reduce-redundant-available_externally-body-duplication-across-shards) | [Co-design backlog](future-work.md) |

## Experiment details

At each review, start with fresh profiles and side-by-side disassembly on identical development IR. Compare against `clang -flto=thin` and measure clean six-worker compile and link time including candidate discovery. Check gains across interleaved layout seeds and refresh the budget from the [latest checkpoint](README.md#current-work).

## Pass selection and repeated analysis

**Baseline at `e31c78b`.** A temporary trace of the six ThinLTO macro apps (824 shards) counted 31,124 functions entering `run_final_func_opt_cached` and 1,119 taking the short cold path. The full path made a median 47 optimization routine calls (90th percentile 88, maximum 117). The trace counted 1,558,036 calls at selected pipeline sites including early returns, loop transforms and final cleanup through `promote_sibling_tail_calls`. Repeated calls count each time. The count excludes planning, earlier promotion and inline cleanup, inner iterations and codegen. GVN, peepholes and forwarding share a traversal. The enclosing [super-pass](../src/opt_mid.blood) still calls up to 14 routines per round before optional SROA and DCE.

**Trace summary.** Each unchanged round ended its phase immediately. Of 37,943 such rounds (44% of 86,037), 12,684 were the first attempt in that phase and 25,259 confirmed convergence after earlier edits. They consumed **18.5% of measured component time**. Recovering that entire share would require knowing convergence in advance.

| Phase and round | Entered | No change reported | Total ms | No-change ms |
|---|---:|---:|---:|---:|
| Before loops 1 | 31,124 | 6,808 | 2,394.9 | 30.4 |
| Before loops 2 | 24,316 | 9,459 | 1,385.6 | 90.7 |
| Before loops 3 | 14,454 | 11,121 | 874.4 | 376.7 |
| Before loops 4 | 3,333 | 2,526 | 394.0 | 198.3 |
| After loop changes 1 | 9,343 | 5,876 | 686.8 | 293.9 |
| After loop changes 2 | 3,467 | 2,153 | 317.3 | 131.8 |

GVN took 35.1% and SCCP took 16.5% of the 6.05 s instrumented total. Devirtualization in these rounds reported a change once and took 0.13%. Earlier devirtualization runs separately. Skipping an infrequent rewrite may save little. Stopping at round three would miss 807 productive fourth rounds.

<details>
<summary>How to repeat the census at <code>e31c78b</code></summary>

The aggregate table above is the retained record. The temporary instrumentation ran outside the repository. For each ThinLTO macro shard, count entries into the full pipeline and short cold path separately. In `run_super_pass_cached` log phase, round index, entry IR size, per-routine nanoseconds and one bit per routine reporting change. Count 12 unconditional component calls plus the two gated calls when enabled, and count optional promotion and its follow-up DCE separately. Log loop and terminal cleanup calls at their call sites outside the rounds. Stop counting at sibling tail-call promotion.

Time components before formatting logs. The single-worker timing census and four-worker count run produced identical binaries for each app. Instrumentation overhead, parallelism and the unmeasured rest of the build prevent conversion to clean wall savings. Measure those separately with an uninstrumented six-worker A/B.

</details>

### Share cheap eligibility checks

`run_tls_cse_cached`, `run_narrow_bool_phis`, `opt_func_has_indirect_call` and the copy passes each look for relevant operations. Try collecting conservative presence bits during an existing traversal or compaction. A known absence skips work. New instructions set bits, deletions may leave them set, and an untracked edit means unknown. Counts such as two TLS addresses need a saturating counter or a separate check.

Compare against the existing early exits. Measure IR visits avoided, summary maintenance, clean wall and peak memory. Recompute under verification and check binary identity. Drop bits whose maintenance costs more than the searches.

### Schedule repeat passes from actual edits

After a round where only GVN reported a change, 11,066 of 11,316 follow-ups reported no change, 241 reported GVN alone and **nine reported changes outside GVN**. Five ran successful SCCP and CFG cleanup, three GVN and CFG cleanup, and one post-loop case changed SCCP, GVN, DCE and CFG. Examples include `regex.pat_symbol` and `std.compress.zstd.fse_write_desc`. The nine are occurrences across binaries, including shared library code.

The existing `prev_jlp_trigger` and `prev_lcf_ch` flags already gate join-load PRE and memmove downgrading. Try a fixed-order pending-pass bitset fed by edits such as a changed branch operand, new memory access or newly constant argument. A later pass can re-enable an earlier one for the next round. Keep existing iteration caps, conservative fallback for unknown edits and required legalization, TLS and ABI checks. Track analysis invalidation separately from rewrite opportunities. For example, join-load PRE consumes GVN context. Invalidate or rebuild that context when skipping its producer.

Replay the full pipeline from the same input in verification builds. Compare final IR, including the nine exceptions and cases after inlining and rotation. Investigate any divergence before claiming an equivalent speedup. Evaluate intentional differences as a separate optimization policy, and require bit-exact output across worker counts. [LLVM's analysis invalidation model](https://llvm.org/docs/NewPassManager.html) is relevant to cache lifetime. The rewrite triggers need their own validation.

### Limit repeated GVN and SCCP to affected blocks

If most edits touch a few blocks in large functions, first log which blocks a dependency worklist would visit. SCCP must follow changed uses, Phi inputs and executable edges into joins. GVN must account for dominance, memory kills and incoming facts. A changed block's dominator subtree alone misses effects at a join reachable by another path. Start with unchanged CFGs, fall back to a full traversal on unknown dependencies and compare facts and final IR against full reruns. Stop if bookkeeping costs more than the visits saved.

### Select expensive work per function

A diagnostic override could force an optional pass on or off for a stable function and pipeline phase. Compare the default, a wider search and a cheap selector on the same input. Sample small functions too, and measure downstream code size, spills and compile cost. Fixed work units keep worker completion order out of decisions.

A learned selector is interesting only if it beats structural gates after feature cost. [Jayatilaka et al.](https://doi.org/10.1145/3458744.3473355) studied predicting unproductive passes. An Oxozone experiment could score end-to-end payoff, test interactions between passes and rotate the excluded macro project, grouping shared library bodies together to prevent leakage. The untouched holdouts remain outside training and selection.

## Register contracts across modules

**Baseline.** [ThinLTO step 6.5](../src/lto_thin.blood) fixes contracts before parallel codegen. `CC_LEAF_NARROW` and `CC_PRESERVE_MOST` both protect X9–X15 and Q16–Q27. The former restricts the register pool. [Rung 13](rung13-report.md) added `CC_PRESERVE_GPRS` for X9–X15 alone. The [allocator](../src/codegen_a64.blood) already saves selected subsets, but a returning call can force a whole protected class to be saved.

### Estimate caller demand and callee pressure together

`opt_func_contract_analysis` counts definitions. The planner checks whether a caller uses vectors anywhere. A caller can use vectors heavily yet have no Q value live through the call. Try estimating peak simultaneous values by class and the values live across each surviving call. Test the improved classifier with the existing conventions first. Then try a small family of masks within the existing extra-preserved pools.

For example, a callee needing X9–X10 could promise X11–X15. The allocator must honor that promise even if the estimate was wrong. Compare caller saves removed against callee saves, spills, argument moves and lost tail calls. Start with private, non-recursive callees reached only by direct calls. [Santhanam and Odnert §1.2](https://static.aminer.org/pdf/20170130/pdfs/pldi/a1g7yfonz9kjuuygsiiqfb2evmcrvr05.pdf#page=2) describe planning across frequently interacting procedures without imposing a compilation order.

### Measure exact interprocedural register allocation (IPRA)

A static scan of the six Rung 13 macro binaries found 34,608 matched X9–X15 save/restore instances around direct Blood calls. Only 869 targeted a callee with no calls or out-of-function branches. In 720 of those cases the register was absent from the callee's explicit operands. The scan matched identical SP operands within 12 instructions on either side without crossing another branch. It pools local and cross-module calls. It cannot prove the saves are redundant or give them a runtime weight.

As a first test, separate same-shard from imported targets and weight the matched sites by executed calls. Include a second population of callees with no returning call that can clobber the mask, such as leaves with a proven terminal trap edge. Stop if the opportunities are cold.

An offline experiment can propagate physical clobbers from finalized callees and intersect with actual caller live-through masks. Include argument setup, result registers, implicit writes, nested calls, W/X aliases and partial SIMD preservation. A register absent from a helper's local instructions may be clobbered by a descendant. Unknown targets and incompatible tail edges force conservative treatment.

Compare this estimate with reallocating selected callers using frozen callee masks. Savings on the old allocation can miss newly profitable assignments. One pilot could compile a bounded set of exact-definition leaves in parallel, freeze their compiled units and verified masks, then compile the remaining shards in parallel. Measure idle workers at that barrier, peak memory and clean wall time. [LLVM collects register usage](https://llvm.org/doxygen/RegUsageInfoCollector_8cpp_source.html) and [propagates masks](https://llvm.org/doxygen/RegUsageInfoPropagate_8cpp_source.html). The [linking spec](../docs/linking-lto-spec.md) records why full IPRA was deferred.

### Give mixed-use helpers a second calling convention

Step 6.5 chooses one contract per definition. Count helpers whose hot callers prefer the standard ABI while rare branches in other callers force expensive saves or a frame on the common path. Compare a private preserving variant for those branches with the single body. A wrapper calling the original may simply move saves into the wrapper. Charge clone size, extra compile time and actual frequency of each path.

### Preserve registers only on clobbering paths

Recheck surviving calls after [Rung 15](rung15-report.md) before using this historical example. In the Rung 13 `bawk2` binary, `vm_cmp_field_bytes_vs_num` saves X0–X2 and X4–X7 around `parse_awk_num_bytes` (three STPs and one STR starting at `0x100057758`). This is one unweighted site. Ordinary parsing and argument/result handling clobber all seven. Moving the parser's frame cannot remove those saves. The fast digit loop also writes X9, but appears to leave X10–X15 untouched. Try reallocating caller values into that subset and protecting it across `num_parse_slow`. Measure moving the existing FP/LR save past successful fast parsing separately.

Try one slow region that saves the promised subset before its first clobber and restores it on every returning exit. Reject paths that clobber earlier, re-enter with incompatible save state, or tail-call a weaker contract. Compare with existing frame shrink-wrapping and inlining. [Chow](https://www.cs.tufts.edu/~nr/cs257/archive/fred-chow/p85-chow.pdf) treats interprocedural assignment and intraprocedural save placement separately.

**Shared verification.** Every preservation mask is a binding ABI guarantee. Keep linker scratch registers, the platform register, frame and link register obligations outside the experiment. Preserving a D register only covers the low half of Q. [LLVM issue 57482](https://github.com/llvm/llvm-project/issues/57482) illustrates the risk of treating reserved registers as ordinary allocator choices. Exclude suspension unless the runtime preserves the contract across a task switch. Check every caller signature against its definition and independently replay final machine code, including helpers introduced by lowering. A failed contract requires rejection or replanning all affected callers.

## Information across calls

### Propagate invariant arguments and return facts without cloning

[Step 4](../src/lto_thin.blood) already propagates effects and parameter facts over the call graph. Tally internal callees whose live direct calls agree on a scalar constant, and callees returning a constant, unmodified argument or bounded scalar on every normal exit. Start with integer constants and preserve effects even when a result folds. Use the final live edge set after inlining. Mark address-taken and externally callable targets unknown for the pilot. Later devirtualization or cloning must preserve the consensus or invalidate it before use. Recursive components need a sound fixed point or conservative fallback.

Measure branches and parameters removed, reduced inline growth and summary cost. For mixed inputs, compare one budgeted [specialization](https://llvm.org/docs/doxygen/FunctionSpecialization_8cpp_source.html) with the current tiny-wrapper path. A useful second case is propagating a known callback through a wrapper beyond `e31c78b`'s direct constant-target devirtualization. See [LLVM IPSCCP and dead argument elimination](https://llvm.org/docs/Passes.html).

### Reshape internal arguments and results

Count unused parameters, unused result components and pointer arguments consumed as a few fields. Step 6.25 already projects selected `sret` producer/consumer pairs using `ArgByteDemand`. The producer rewrite initially creates a full local result slot. Check which bytes, stores and calls survive cleanup. Log size, demand and clone-budget rejections separately from legality failures. A separate extension could solve byte demand to a fixed point in small recursive components.

Compare dropping a dead scalar, [passing demanded fields](https://llvm.org/docs/doxygen/ArgumentPromotion_8cpp_source.html) and retaining the current memory ABI. Check register pressure, stack arguments and displaced copies across both sides. A speculative caller load needs proof of safety and equivalent timing relative to writes. Exclude escaping or externally observable signatures. Immutable incoming stack-slot reuse is a cheaper control when reshaping the ABI buys little.

### Summarize accessed byte ranges

A helper that updates only a descriptor's length might leave its data pointer reusable. Try bounded per-argument read/write intervals on exact definitions. Preserve facts only with proven disjointness across aliases, lifetime changes, frees and intervening calls. A store through a pointer loaded from a descriptor can still alias that descriptor. Track indirect writes separately and require an alias proof before preserving a load. Collapse unknown or excessive ranges to conservative effects. Test aliasing arguments and partial overlap, then count loads actually eliminated by GVN, PRE and LICM.

### Inline the fast path and share the slow path

[Rung 16](rung16-report.md) shipped the pure early-exit case. For other guard shapes, compare a small guard plus straight-line success path with whole-body inlining and keeping the call. Suitable cases have an expensive fallback and few live values crossing into it. Start with a single entry and a simple exit. Charge extra parameter shuffles, duplicated checks, frame growth and lost tail calls. Reject if the fallback needs captured stack state or changes trap, drop or TLS ordering.

### Simplify private global data and duplicate code

Try separate censuses for private globals with one provable initializer and for identical internal code after relocation normalization. A first fold could target immutable scalar loads. A first code-sharing test could require identical bytes and relocations, compatible unwind and ABI metadata and unobservable function identity. Exclude TLS, interposable symbols and address comparisons. Measure text, relocations and runtime separately. Keep an alias map for profiles since merged addresses lose per-function attribution.

## Selective backend work

### Split expensive live ranges only where conflicts are local

[Rung 9](rung9-report.md) shipped local reuse with shrink-wrapping. Reuse alone against `238da7d` moved suite cycles by +0.07% ± 0.17% over five seeds. [Rung 12](rung12-report.md) added reassignment and extended H3c. [Rung 13 Bet 2](rung13-report.md) reverted permanent call-save homes plus selective splitting at −0.05% instructions and +0.17% cycles.

Reopen when **executed** reloads of the same spilled SSA value survive across a hot call-free chain and the blocking interference is confined to a few edges. Exclude loads of addressable fields and cold call saves. Compare a free-register split with an extended search allowing one cold-path eviction. Price all edge copies, interference and caller saves. Reuse an existing valid spill home and check joins, Phi moves, reused slots and call masks under register stress. [LLVM SplitKit](https://llvm.org/doxygen/SplitKit_8h_source.html) separates live-range analysis and editing. [LLVM Greedy](https://llvm.org/doxygen/RegAllocGreedy_8cpp_source.html) bounds region growth by work.

### Expose sparse machine constraints on OxoIR

A Rung 12 static scan found 208 non-SP post-indexed instructions against 4,254 in clang ThinLTO, yet only 165 nearby base updates with a different register in Oxo. Trace whether the missing opportunity is a pointer recurrence or a register mismatch before changing allocation. The existing `try_find_post_index_ptradd` needs a suitable pointer update, tied base registers and legal operand overlap. Count failures by reason before adding sparse ties, early reads, late writes or clobber masks to the fusion plan. [regalloc2 operands](https://docs.rs/regalloc2/latest/regalloc2/struct.Operand.html) illustrate how to encode timing and ties. Compare with forming a pointer induction variable and with the existing post-allocation fold. Keep an independent machine-code check for implicit writes. Drop the added metadata if a local fold does as well after copies and spills. Future x86-64 memory operands would be a separate test of the same representation.

## Reopening earlier experiments

| Previous result | What would change the decision? |
|---|---|
| [Rung 8](rung8-report.md) rejected callee-first inlining under fixed growth limits and static frequency sorting under the fixed clone budget. | Show a new signal predicting profitable displaced edges, including cleanup and pressure in the caller. |
| [Rung 12](rung12-report.md) reverted post-emit tail merging with wider rotation. Removing two-block short-circuit `CCMP` also improved cycles. | Find repeated **executed** tails or costly mispredictions, then ablate each transformation separately. Keep Rung 13's flag sharing as the control. |
| [Rung 13](rung13-report.md) recorded a 1.114× ratio between holdout and macro geomeans. | Check whether a proposed policy still wins when each development app is left out in turn. Compare against simple rules and charge feature collection. Reserve holdouts for black-box checkpoint reporting. |

For a joint [heuristic batch](heuristic-registry.md), first collect counterfactual outcomes for decisions with substantial cost and variation across projects. Keep legality and resource limits explicit. If a cheap deterministic gate matches the learned selector on excluded macro projects, prefer the gate.
