# Oxozone vs. LLVM Architectural Delta Map (Post-Rung-8/9, `HEAD 799d557`)

This document quantifies the exact remaining runtime gap between Oxozone (`--lto thin`, `HEAD 799d557`) and Apple Clang 21 (`-O3 -flto=thin`) across the 6 canonical macro apps (9 workloads), decomposes it into **middle-end** vs. **backend** shares via a parity-verified hybrid split, and maps every remaining architectural delta against local `~/src/llvm-project` to guide the Rung 9–10 roadmap to `<= 1.00×`.

---

## 1. Post-Rung-8/9 (`799d557`) 6-App Hybrid Split

**Protocol:** Interleaved `/usr/bin/time -l` under exclusive compute lock (`--exclusive`), 5 alternating rounds (+1 warmup) across 3 deterministic layout seeds (`--layout-seed 1..3`) for `OXO_THIN` and `HYB_INL`, verified for **100% exact output parity** on all 9 workloads (full raw tables in `/tmp/rung9-hybrid-split.md`).
- **`OXO_THIN`**: `/tmp/oxo` (`799d557`, `--batch --lto thin --direct-exe -O3 --jobs 6`).
- **`HYB_INL`**: Per-shard LLVM 22 `opt -passes='cgscc(inline)'` (0 LLVM function passes; 823/824 shards accepted) → `oxo 799d557 --lto thin`. Isolates pure intra-shard inlining policy.
- **`HYB_LLVM_OPT`**: Apple Clang 21 post-ThinLTO IR (`*.4.opt.bc`) → syntax/odd-width/i128-minmax rewrite → `/tmp/oxo -c -O3` per shard (642/824 = 77.9% shards accepted; unsupported LLVM-21 vector/intrinsic shards fall back to paired `app.N.thinlto.o`). Isolates **middle-end (`OXO → HYB`)** vs. **backend (`HYB → CLANG_THIN`)**.
- **`HCTL`**: Relinked Clang `*.thinlto.o` control (`1.0028×` cycles / `0.9995×` insns / `1.0001×` internal ms geomean vs. `CLANG_THIN` — zero driver/relink bias).

| App / Workload | `OXO_THIN` Cyc | `HYB_INL` Cyc | `HYB_LLVM_OPT` Cyc | `OXO / HYB` Insns | IPC (`CT / HYB / OXO`) | `HYB` Dyn Cov | Raw Split: Mid / BE (pp) | Cov-Adj Split: Mid / BE (pp) |
|---|---:|---:|---:|---:|---|---:|---:|---:|
| **`bsqlite/all`** | **1.3262×** | 1.3044× | **1.1185×** | `1.295× / 1.115×` | `6.39 / 6.37 / 6.24` | 71.2% | +20.8 / +11.9 | **+16.0 / +16.6** |
| **`bgrep/literal`** | **0.8898×** | 0.8828× | **0.8899×** | `0.822× / 0.906×` | `2.60 / 2.64 / 2.40` | 100.0% | −0.0 / −11.0 | **−0.0 / −11.0** |
| **`bgrep/regex`** | **1.0295×** | 1.0396× | **1.0149×** | `1.151× / 1.088×` | `3.72 / 3.99 / 4.16` | 88.7% | +1.5 / +1.5 | **+1.3 / +1.7** |
| **`bjq/ndjson`** | **1.0796×** | 1.0766× | **1.0351×** | `1.181× / 1.119×` | `4.42 / 4.77 / 4.83` | 92.2% | +4.4 / +3.5 | **+4.2 / +3.8** |
| **`bjq/array`** | **1.0605×** | 1.0647× | **1.0504×** | `1.197× / 1.148×` | `3.75 / 4.10 / 4.23` | 96.1% | +1.0 / +5.0 | **+0.8 / +5.2** |
| **`bawk2/tsv`** | **1.0808×** | **1.0190×** | **1.1265×*** | `1.410× / 1.157×` | `3.76 / 3.86 / 4.91` | 99.8% | −4.6 / +12.7* | **−4.6 / +12.7*** |
| **`bawk2/csv`** | **1.2382×** | 1.2412× | **1.0709×** | `1.091× / 1.034×` | **`6.31 / 6.09 / 5.56`** | 44.3% | +16.7 / +7.1 | **+7.8 / +16.0** |
| **`oxozone/bb`** | **1.2477×** | 1.2129× | **1.0619×** | `1.347× / 1.118×` | `4.05 / 4.26 / 4.37` | 62.5% | +18.6 / +6.2 | **+14.9 / +9.9** |
| **`compress/suite`** | **1.1579×** | 1.1914× | **1.0048×** | `1.351× / 1.004×` | `3.84 / 3.83 / 4.48` | 41.5% | +15.3 / +0.5 | **+14.6 / +1.2** |
| **6-App Geomean (Cyc)** | **1.1464×** | **1.1382×** | **1.0446×** | `1.225× / 1.075×` | — | — | **+10.2 (70%) / +4.5 (30%)** | **+8.0 (54%) / +6.7 (46%)** |
| **6-App Geomean (Int ms)** | **1.1409×** | **1.1426×** | **1.0464×** | — | — | — | +9.5 (67%) / +4.6 (33%) | — |

*\*Methodological notes:*
1. **Honest coverage bounds:** Fallback shards in `HYB_LLVM_OPT` (where Clang 21 synthesized `<N x iN>` vector `zext`/`trunc`/`sitofp`/`smax.v2i64`/`memset.pattern` that Oxozone's parser does not yet accept) use Clang's backend, so raw `HYB_LLVM_OPT` (`+4.46pp` backend) understates backend share on `compress` (`41.5%` cov), `bawk2/csv` (`44.3%` cov, `vm_exec_loop` fallback), `oxozone` (`62.5%` cov, `compact_func` fallback), and `bsqlite` (`71.2%` cov). Extrapolating `1 + (r_hyb − 1) / dyn_cov` yields the coverage-adjusted upper bound (**`+6.68pp` backend / `+7.96pp` middle-end**).
2. **Opposing ThinLTO contract bias:** `HYB_LLVM_OPT` compiles per shard with `oxo -c` (no `CC_LEAF_NARROW` / `CC_COLD_PRESERVE` contracts), visibly penalizing `bawk2/tsv` (`1.1265×` despite `−25.3pp` fewer insns).
3. **Bottom line:** The remaining **`+14.64pp`** (`1.1464×` cycles) splits **~55–65% middle-end (~8.0–9.5pp) vs. ~35–45% backend (~5.0–6.5pp)**. Neither half alone reaches `<= 1.00×`. Pure intra-shard inlining (`HYB_INL`) alone recovers only `−0.82pp` geomean (`−6.2pp` `bawk2/tsv`, `−3.5pp` `oxozone`, `−2.2pp` `bsqlite`, `+3.4pp` regression on `compress`), proving that inlining must be paired with post-inline cleanup and cross-shard import fixes.

---

## 2. Ranked Architectural Delta Buckets (LLVM vs. Oxozone)

Ranked by measured 6-app suite geomean ceiling (post-`799d557`, after `0a96bb1` call-crossing cost + Phi spill-slot coalescing and `799d557` Switch inversion + selective TBZ + Phi dedup).

### Bucket 1: ThinLTO / CGSCC Inlining Policy & Post-Inline Cleanup — **Ceiling: ~3.0–4.0pp**
- **LLVM architecture:**
  - `llvm/lib/Transforms/IPO/FunctionImport.cpp:859-980` (`ModuleImportsManager::computeImportForFunction`): per-callsite threshold with transitive decay (`Threshold * HotnessMultiplier`), **zero global clone budget**, and no cross-function poisoning.
  - `llvm/lib/Analysis/InlineCost.cpp:244-287, 952-1057` (`CallAnalyzer`): call-site-specific SROA savings (`SROACostSavings`), constant-argument simplification, call-setup credit (`-getCallsiteCost`), loop-depth multiplier, and unconditional `alwaysinline` regardless of caller size.
  - `llvm/lib/Transforms/IPO/Inliner.cpp:221-300`: bottom-up CGSCC interleaving of `inline` with function simplification (`sroa`, `early-cse`, `instcombine`, `simplifycfg`) so callees shrink *before* their callers evaluate them.
- **Oxozone (`799d557`) gaps:**
  1. **Global 8% `clone_budget` starvation** (`src/lto_thin.blood:3521-3523, 3824`): high-fanout drop/retain helpers exhaust the global budget, starving hot `bsqlite`/`bjq`/`bawk2` helpers (`Vec.clear`, `Bytes.push_bytes`, `win_row_view`, `owned_of`, `fs_scan_line`).
  2. **Unconditional `AvailableExternally` body drop + ML-cold rejection cascade** (`src/lto_thin.blood:5260-5264, 3604-3616` → `src/opt_mid.blood:8339-8352, 8419-8433`): dropping local `available_externally` `Vec.clear`/`varint` marks them `is_imported=1`; ML-cold filtering leaves 2 `Vec.clear` calls in `bsqlite.record_prefix_fast`, inflating `hot_returning_calls` to `2` and blocking `record_prefix -> record_prefix_fast` (regressing vs. `--lto off`).
  3. **`no_clone_export` poisoning & rigid caller-size/fanout cliffs** (`src/lto_thin.blood:3469, 3568, 3586-3591`; `src/opt_mid.blood:7462-7470, 8385-8412`): MoveInlining a helper into a wrapper poisons `no_clone_export` for all 51 callers (`bawk2` `find_byte`); `sites <= 16` blocks `bjq.skip_scalar_fast` (`alwaysinline`, 23 sites, 20–24% of `bjq`); `caller_is_huge (6000)` / `large (2000)` blocks hot `bawk2.vm_exec_loop` / `bsqlite.eval_partition` helpers; `can_discard_body` excludes `Linkage.Hidden` single-caller callees (`src/opt_mid.blood:7377-7379`).
- **Oxozone-native design:** Replace the global 8% `clone_budget` with per-caller growth caps + hot-loop-depth priority; preserve local `available_externally` bodies for tiny/hint callees (or exempt `Vec.clear`-class `<= 40` eff_ops callees from ML-cold rejection); decouple `no_clone_export` from MoveInline when post-MoveInline size stays `<= 180` eff_ops; lift `alwaysinline` loop-site `sites <= 16` cap; run a fast bottom-up micro-SROA+DCE pass on single-caller callees before scoring.
- **Effort / Risk:** **Medium / Low** (well-localized in `lto_thin.blood` + `opt_mid.blood`; watch compile wall & I-cache bloat on `compress`).

### Bucket 2: Middle-End Memory Promotion, Guarded LICM & Load PRE / Dead-Drop Cleanup — **Ceiling: ~2.5–3.5pp**
- **LLVM architecture:**
  - `llvm/lib/Transforms/Scalar/LICM.cpp:1640-1775` (`promoteLoopAccessesToScalars` + `isSafeToExecuteUnconditionally`): promotes loop-local non-escaping `alloca` fields (e.g., `bsqlite.finish_windows`'s `perm` `Vec`, which only escapes *after* the loop) into loop-carried scalar Phis + preheader load / exit store. Uses `LoopSafetyInfo` & `dereferenceable` across non-freeing calls rather than aborting on any `EFF_WRITES_MEM` call in the function.
  - `llvm/lib/Transforms/Scalar/GVN.cpp:2038-2135, 2407-2525` (`processNonLocalLoad` + `performLoadPRE`): eliminates partially redundant loads across CFG joins and propagates known enum/struct tags stored to stack allocas across branches, killing dead `blood_drop_t` calls (`bsqlite.finish_windows`: 25 vs. 12 drops).
  - `llvm/lib/Transforms/InstCombine/InstCombinePHI.cpp:780-855` (`foldPHIArgZextsIntoPHI`): narrows `phi i8` of `zext i1` + constants to `phi i1` (eliminating extra compares/branches in `bjq`).
- **Oxozone (`799d557`) gaps:**
  1. **`run_licm` `safe_deref` + `has_opaque_write` over-conservatism** (`src/opt_mid.blood:19771-19925` + `collect_dom_derefs` `:19449-19505` + `pre_loop_has_no_may_free`): in `oxozone.compact_func`, `%arg_3` (`fwd`, `noalias dereferenceable(24)`) fails `safe_deref` in both inner loops because `pre_loop_no_free` is poisoned by earlier allocator calls and `collect_dom_derefs` aborts at multi-pred merges (`if p1 - p0 != 1 { break }`). Outer-loop hoisting fails because `has_opaque_write` skips `local_nocap_mask` for `Op.Param`.
  2. **No loop-scoped scalar promotion of post-loop-escaping allocas**: `run_mem2reg_and_sroa` (`src/opt_mid.blood:629`) is whole-function all-or-nothing, leaving `bsqlite.finish_windows`'s `perm.{ptr,len,cap}` on the stack (`3 [sp]` loads/iter).
  3. **Unguarded LICM hoisting before loop rotation** (`src/opt_mid.blood:19536` vs. `:19580`, `run_loop_rotate_for_licm` `:21912`): in `bawk2.find_nth_field_byte_opt`, `run_licm` hoists 6 SIMD setup insns (`dup.16b`, 4× `mov/movk`, `dup.2d`) above the `< 32B` guard (`83.8%` of CSV lines!). `HYB_LLVM_OPT` proves fixing this + loop layout lifts `bawk2/csv` IPC from `5.56 → 6.09`!
  4. **No cross-join Load PRE / aggregate store-to-load tag propagation** (`src/opt_mid.blood:13448`, `run_jump_threading` `:27545`): leaves redundant tag reloads + dead `blood_drop_t` checks in `bsqlite.finish_windows`.
- **Oxozone-native design:**
  - Fix `collect_dom_derefs` to walk `cfg.idom[b]` instead of single-pred chains, and add a `no_free` check (distinguishing `Param` `dereferenceable` on non-freed caller-owned stack refs / `noalias+nocapture` params from heap frees) + allow `local_nocap_mask` `Op.Param` loads past `has_opaque_write` when calls only touch disjoint regions or take `nocapture readonly`.
  - Add a focused **loop-scoped `SlotAddr` scalar promoter** inside `run_licm` (only for loops with 0 escaping uses of the `SlotAddr` inside the loop body, single preheader, and dominating exit store).
  - Sink/guard pure vector-setup ops (`VInsert`/`VShuffle`/`VConst`) or run two-block guard rotation before LICM so `< 32B` fast paths execute 0 SIMD setup.
  - Add `phi i8 -> i1` narrowing in `run_dom_gvn_peephole_forward` + local aggregate-field store-forward to eliminate dead tag drops.
- **Effort / Risk:** **Medium / Medium** (all flat-SoA passes, O(N) per loop; strict Z3 translation validation for every memory-hoisting/promotion rule).

### Bucket 3: Counted Mixed-Width Integer/FP Loop Vectorization (NEON 4×/8×) — **Ceiling: ~2.0–2.5pp**
- **LLVM architecture:**
  - `llvm/lib/Transforms/Vectorize/LoopVectorize.cpp:7450-7575` (`LoopVectorizationLegality` + VPlan cost model) & `SLPVectorizer.cpp:6736-7500` (`BoUpSLP`): vectorizes countable innermost loops with mixed widths (`i16` load → `zext` → `i32` / `f32` `ucvtf.4s` → `bit.16b` → `i16`/`i32` store) using runtime pointer-overlap checks and scalar epilogue tails.
- **Oxozone (`799d557`) gap:**
  - `run_vectorize_f64_2x` (`src/opt_mid.blood:22914`) ONLY handles 2-block `f64` 2× loops (single `iv_phi`, 3-inst header).
  - In **`compress`** (`1.1579×` cycles, `+35.1%` insns, `88%` of gap in `gzip.encode.*`), `deflate_planned`/`plan_lay_out` runs scalar `30 insns/elem` with per-element `scvtf`/`fmov` GPR↔FP crossings vs. Clang's 8× NEON (`4.5 insns/elem`, **6.7× fewer insns**). `HYB_LLVM_OPT` confirms `compress`'s entire `+15.8pp` gap collapses to `+0.5–1.2pp` once these loops are vectorized! Also hits `oxozone.run_dom_gvn_peephole_forward` bulk zeroing/copies (`6` vs. `141` NEON insns).
- **Oxozone-native design:** Do **NOT** port VPlan or general SLP. Instead, generalize `run_vectorize_f64_2x` into a clean **flat-SoA `run_vectorize_counted_neon`** supporting `u8`/`u16`/`u32`/`f32`/`f64` straight-line innermost counted loops (including `zext`/`trunc`/`uitofp`/`sitofp`/`bitcast`/`select`/`min`/`max` + pairwise widening `ushll`/`ucvtf.4s` → 4× or 8× NEON with `n >= VF` guard + scalar tail, reusing `disjoint` / runtime alias checks) plus 16B-chunk `memset`/`memcpy` NEON lowering for small constant-count loops.
- **Effort / Risk:** **Medium-High / Medium** (self-contained in `opt_mid.blood` + ~10 NEON emitters in `codegen_a64.blood`; zero compile-time cost on non-loop functions; Z3-verifiable per lane).

### Bucket 4: Register Allocation Local/Region Splitting & Intra-Block Reload Reuse — **Ceiling: ~2.0–3.0pp**
- **LLVM architecture:**
  - `llvm/lib/CodeGen/RegAllocGreedy.cpp:540-590, 2005-2043, 2773-2845` (`RAGreedy::selectOrSplitImpl`, `tryEvict`, `trySplit` → `tryLocalSplit` / `tryRegionSplit` / `tryBlockSplit`) + `llvm/lib/CodeGen/SplitKit.cpp`: when a long-lived value cannot stay in a register globally (e.g., 10 `Vec`s in `oxozone.compact_func` or `bsqlite` query loops), `SplitKit` splits it around hot blocks/regions so it lives in a physical GPR across multiple uses within a block or inner loop, reloading **once** instead of on every instruction.
- **Oxozone (`799d557`) gap:**
  - Wimmer-Mössenböck linear scan (`src/codegen_a64.blood:5269-5410`) is **whole-interval all-or-nothing** (aside from cold-call caller-save splitting). Once spilled, a value is reloaded from `[sp]` into `X16`/`X17` at every single use.
  - `ScratchCache` (`src/codegen_a64.blood:8099-8175, 8713-8725`) only caches **2 slots (`X16`/`X17`)**, is restricted to a narrow straight-line allowlist (`op_allows_scratch_cache`), and is wiped on any non-allowlisted op (`Select`, `Call`, `Switch`, `ExtractResult`, etc.) — so hot spill-heavy blocks in `oxozone.compact_func` (Loop B), `bsqlite.project`/`finish_windows`, and `bjq.walk_trie` still reload the exact same `[sp]` slot 3–6× per block (`bsqlite` `HYB_LLVM_OPT` still sits at `1.119×` raw / `1.166×` cov-adj, `oxozone` `1.062×` / `1.099×` cov-adj, `bjq` `1.043×` / `1.045×` cov-adj!).
- **Oxozone-native design:** Avoid full `SplitKit` SSA reconstruction. Instead, build two surgical flat-array upgrades in `codegen_a64.blood`:
  1. **Intra-block free-register reload cache (local splitting):** During `emit_block`, track which currently-unallocated caller/callee GPRs are free across a block sub-interval (already computable from `gpr_active` / liveness!) and promote hot spilled values with `>= 2` intra-block uses into a free GPR for the duration of the block (or up to the next call), instead of thrashing 2 scratch regs `X16`/`X17`.
  2. **Inner-loop live-range splitting for outer-loop spilled values:** For values spilled globally (high outer-loop pressure) that have `>= 2` uses inside a lower-pressure inner loop (where a physical reg is free across the inner loop), hoist 1 reload to the inner preheader and keep it in that reg for the inner loop.
- **Effort / Risk:** **Medium-High / Medium** (strictly verified by `--verify-alloc` + existing regalloc stress tests).

### Bucket 5: Loop-Aware Block Placement (1-Taken-Branch Hot Loop Layout) & Fast-Path Shrink-Wrapping — **Ceiling: ~1.5–2.2pp**
- **LLVM architecture:**
  - `llvm/lib/CodeGen/MachineBlockPlacement.cpp:2165-2295` (`findBestLoopTop`, `findBestLoopExit`, `selectBestSuccessor`, `shouldTailDuplicate`): rotates hot search/scan loops so the **latch + header fall through** and the rare match/exit block is placed **out-of-line**, yielding **1 taken branch per iteration** instead of 2.
  - `llvm/lib/CodeGen/ShrinkWrap.cpp:780-895` (`ShrinkWrapImpl::performShrinkWrapping` + `updateSaveRestorePoints`): computes the lowest dominator (`Save`) and highest post-dominator (`Restore`) of all blocks touching CSRs or stack slots (lifted outside loops via `MLI`), so fast-path early returns (e.g., `bsqlite.record_prefix` 99.9% fast hit) execute **zero** callee-saved `stp`/`ldp` pairs!
- **Oxozone (`799d557`) gaps:**
  1. **2-taken-branch scalar scan loops:** `codegen_a64.blood:1385-1430` (Wave K1.1 loop rotation) only handles single-backedge loops where latch ends in unconditional `Op.Br(H)` and header branches directly to exit. In `bawk2.find_nth_field_byte_opt` (and similar scan loops), the `if (byte == delim) { rare_match }` branch sits *inside* the loop body before the backedge, so `oxo` emits `b.ne +skip_match; ...; b.lo loop_hdr` — **2 taken branches every 6 insns**, crashing M4 IPC (`6.31 → 5.56`, **+16.0pp** cov-adj backend gap on `bawk2/csv`!).
  2. **Zero shrink-wrapping (`src/codegen_a64.blood:10324-10726`)**: `emit_prologue` always saves ALL `used_callee_gprs`/`fprs` at block 0, even when entry branches straight to a leaf/fast-path return (`bsqlite.record_prefix` saves & restores 10 CSRs `x19–x28` on 99.9% fast-path hits!).
- **Oxozone-native design:**
  - **Extended loop-body hot-path layout (`codegen_a64.blood:1385+`):** Inside innermost loops, identify rare side-exit/cold-diamond blocks (blocks ending in `ret`/loop-exit or with lower ML/static weight than the loop-continuation successor) and sink them *after* the loop latch, placing the continuation/latch block immediately after the header compare so the common path falls through (`b.eq rare_match` not-taken + `b.lo hdr` taken = **1 taken branch/iter**).
  - **Entry-fast-path shrink-wrapping (200-LOC version of `ShrinkWrap.cpp`):** Restrict initially to the highest-value pattern (entry block 0 + 1–2 fast-path blocks touching zero CSRs and zero spills returning early, with single dominating slow-path entry block `S` outside loops where prologue is placed, and matching epilogue only on slow-path exits). Zero general CFG complexity, captures `bsqlite.record_prefix` and all guard-then-work functions cleanly!
- **Effort / Risk:** **Low-Medium / Low** (block layout is layout-only; fast-path shrink-wrapping is easily verified by `--verify-alloc` + stack-pointer balance assertions).

### Bucket 6: AArch64 Post-RA Load/Store Pairing, Post-Index Addressing & MI Peepholes — **Ceiling: ~1.0–1.8pp**
- **LLVM architecture:**
  - `llvm/lib/Target/AArch64/AArch64LoadStoreOptimizer.cpp:3169-3286` (`optimizeBlock`): 6 post-RA local transforms: (1) store→load forwarding (`str w1; ldrh w2 → lsr`), (2) narrow zero-store widening (`strh wzr ×2 → str wzr`), (3) general `ldr`/`str` → `ldp`/`stp` pairing (not just prologues/epilogues/256B copies!), (4) base-reg update folding into **post-index/pre-index** (`ldr x0, [x2]; add x2, x2, #8 → ldr x0, [x2], #8`), (5) split-offset addressing, (6) `umov`+`str` → direct FPR subreg store.
  - `llvm/lib/Target/AArch64/AArch64MIPeepholeOpt.cpp:1-70`: splits 2-part immediates into `add`/`sub`/`and` pairs, strips redundant 32-bit zero-extending `mov w, w`, simplifies redundant `csel`, removes redundant `movi 0` high halves.
  - `llvm/lib/Target/AArch64/AArch64ISelLowering.cpp:4335-4465, 13313-13730` (`emitConjunctionRec` arbitrary-depth `CCMP` trees, `LowerSELECT_CC` → `CSINC`/`CSINV`/`CSNEG`/`TST`+`CSEL`).
- **Oxozone (`799d557`) gaps:**
  - `ldp`/`stp` in `codegen_a64.blood` is only emitted for prologue/epilogue (`:10391-10717`), call-spill saves (`:11182-11232`), and bulk memcpy (`:11554-11557`) — **never** for general adjacent IR loads/stores or spill reloads/stores in basic blocks.
  - Zero post-index `ldr/str [xN], #imm` folding in pointer-walking loops (`bsqlite`, `bjq`, `bawk2`).
  - `emit_ccmp_bool_flags` (`src/codegen_a64.blood:11269-11326`) only fuses 2-way `And`/`Or(ICmp, ICmp)`, not `cmp+ccmp` chains or `Select`→`CSINC`/`TST` patterns (`compress.plan_hurry_direct`: 6 insns vs. Clang's 3 insns `tst; csel; csinc`; `bawk2`: `mov.s w6, v2[0]` vs. `fmov w12, s0`, `cmp #1; b.eq; sub #1` vs. `subs #1; b.eq`).
- **Oxozone-native design:** Add a single linear-pass **post-emit AArch64 peephole / pairing pass** over emitted block instructions (or pre-emit adjacent-pair combiner in `emit_block`) for: (a) adjacent `ldr`/`str` → `ldp`/`stp` on same base (especially `[sp]` spill/reload pairs + struct field loads/stores), (b) `ldr`/`str` + `add base, base, #imm` → post-index, (c) `Select(cond, x+1, x)` / `Select(cond, 1, 0)` → `CSINC`/`CSET` and `fmov w, s` for lane-0 extract.
- **Effort / Risk:** **Low-Medium / Low** (peepholes are local, O(N), and directly reduce dynamic retired instructions across all 6 apps — note `HYB_LLVM_OPT` still has `+7.45%` retired instructions over `CLANG_THIN`!).

---

## 3. Rung 9–10 Roadmap to `<= 1.00×`

Starting from **`1.1464×`** (`HEAD 799d557`, compile wall **`4.10 s`** across 824 shards), closing `>= 15pp` requires capturing **both** middle-end (`~8–9.5pp`) and backend (`~5–6.5pp`) wins while staying `<= 4.08 s` compile wall:

| Step | Architectural Bet | Target Apps | Est. Suite Gain | Effort / Risk |
|---:|---|---|---:|---|
| **1** | **Loop-Aware Hot-Body Placement (1-Taken-Branch Scan Loops) + Guarded SIMD Sinking** (sink rare intra-loop match/exit blocks after latch; don't hoist `VInsert`/`VConst` above `< 32B` guard) | `bawk2/csv` (−12–16pp), `bsqlite`, `bjq` | **−2.0 to −2.5pp** | Low / Low |
| **2** | **ThinLTO Inlining Fixes (Kill 8% Global Clone Budget + Fix AE Drop / `no_clone_export` / `alwaysinline` Fanout + Single-Caller `Hidden`)** (recovers `record_prefix_fast`, `skip_scalar_fast`, `find_byte`, `fs_scan_line`, `Vec.clear`, `win_row_view`) | `bsqlite`, `bawk2`, `bjq`, `oxozone` | **−2.5 to −3.5pp** | Medium / Low |
| **3** | **Intra-Block Free-GPR Reload Reuse + Inner-Loop Spill Splitting + Entry Fast-Path Shrink-Wrapping** (eliminates multi-reload storms in `compact_func` / `bsqlite` + 10-CSR fast-path tax in `record_prefix`) | `oxozone` (−6–8pp), `bsqlite` (−4–6pp), `bjq` | **−2.5 to −3.5pp** | Med-High / Med |
| **4** | **Guarded `Param` `dereferenceable` LICM + Loop-Scoped Non-Escaping `SlotAddr` Promotion + Tag-Known Dead-Drop Elimination** (hoists `&fwd` in `compact_func`, promotes `perm` `Vec` in `finish_windows`, kills dead `blood_drop_t`, narrows `phi i8 -> i1`) | `oxozone`, `bsqlite`, `bjq` | **−2.0 to −3.0pp** | Medium / Med |
| **5** | **Counted Mixed-Width NEON Loop Vectorizer (`u8`/`u16`/`u32`/`f32`/`f64`, 4×/8×)** (vectorizes `compress.plan_lay_out` & deflate planning/histogram loops + 16B zero/copy loops) | `compress` (−12–14pp!), `oxozone` | **−2.0 to −2.5pp** | Med-High / Med |
| **6** | **General `LDP`/`STP` Pairing + Post-Index Addressing + `CSINC`/`FMOV` Peepholes** (closes the remaining `+7.5%` backend retired-instruction tax across all 6 apps) | All 6 apps (`bsqlite`, `bjq`, `bawk2`, `oxozone`) | **−1.5 to −2.0pp** | Low-Med / Low |
| **Total** | **Projected Cumulative Suite Impact (`1.1464×` → `~0.98–1.01×`)** | **All 6 macro apps** | **−12.5 to −17.0pp** | — |

### What NOT to Copy from LLVM (Guardrails for `<= 4.08 s` Compile Wall & Flat SoA IR)
1. **Do NOT build a SelectionDAG / MachineIR multi-pass framework:** Oxozone's direct flat-SoA IR → AArch64 lowering is why Oxozone compiles 6×–10× faster than Clang. Keep all backend upgrades (free-GPR reload cache, loop-body block layout, fast-path shrink-wrapping, adjacent `ldp`/`stp` + post-index peephole) as single-pass O(N) flat-array passes over `Func` / `CodeBuf`.
2. **Do NOT port `MemorySSA` / full `NewGVN` / `SCEV`:** LLVM's pointer-chasing `MemorySSA` + `ScalarEvolution` + fixpoint `InstCombine` dominate Clang's compile time. Our targeted `collect_dom_derefs` idom walk, loop-scoped `SlotAddr` promoter, and single-pass `phi i8 -> i1` + aggregate tag forward capture ~85% of the runtime value at <5% of the compile cost.
3. **Do NOT port full `SplitKit` + `RAGreedy` iterative recoloring or general `SLPVectorizer`:** Full iterative live-range splitting + recoloring adds 3–5× regalloc compile cost; intra-block free-GPR reload reuse + inner-loop splitting captures the bulk of `compact_func` and `bsqlite` spills in linear time. Likewise, general bottom-up SLP graph matching is complex and rarely fires outside narrow kernels — counted loop NEON vectorization hits `compress`'s 14.6pp gap directly.
4. **Do NOT blindly copy LLVM's unrestricted `cgscc(inline)` without cleanup:** `HYB_INL` proves naive `cgscc(inline)` *regresses* `compress` (`+3.35pp`) and adds `+15.9%` compile wall (`4.15 s → 4.80 s`). Always pair inlining adjustments with post-inline SROA/DCE and per-caller growth caps.
