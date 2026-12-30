# Oxozone Heuristic Registry

> Living inventory of Oxozone's tunable compiler heuristics, their exact code locations, current calibrated values, and ML-replacement suitability.
> Maintained under the **batched-ML tracking discipline**: keep analytical / rule-based heuristics explicit and documented until a coherent ML policy batch is trained and validated end-to-end (following lessons from Google's MLGO and Meta's Magellan compiler ML systems).

## Literature & Design Takeaways (MLGO / Magellan)

1. **High-value ML targets have wide action spaces, cheap static features, and large variance across workloads** (inlining decisions, regalloc eviction/splitting, block/function layout).
2. **Low-value ML targets are hard safety/compile-time caps** (e.g., `24,000` raw-op safety cap, stack-growth guards in recursive SCCs, 128B inline `memcpy` hardware-throughput cutoffs) — keep these analytical and deterministic.
3. **Training data must be de-confounded from code-layout noise** (use `--layout-seed` multi-seed A/B evaluation via `bench/ab_layout.py`, and measure both `instructions retired` and wall/cycles).
4. **Ship only policies that preserve 100% deterministic builds** (fixed integer/quantized weights in-tree, zero runtime randomness, zero external model I/O).

---

## 1. Inliner & ThinLTO Tiers (`src/lto_thin.blood`, `src/opt_mid.blood`)

| Heuristic | Exact Location | Current Value(s) | Role | ML Suitability |
|---|---|---|---|---|
| Global ThinLTO `CloneInline` budget | `src/lto_thin.blood:3485-3486`, `3753` | `max(8% of total_live_eff_ops, 2,000)` | Caps total cross-shard code growth for Tier 2/3 heuristic clones | **Medium** — global budget is a policy knob (size/speed tradeoff); per-edge allocation within budget is **High** (MLGO-style inliner) |
| Hard raw-op caller cap | `src/lto_thin.blood:3341, 3421, 3710` | `24,000` raw ops (bounded `oversize_cap` exception only for `<= 32` eff-op 0-call 0-alloca leaves) | Prevents pathological compile-time / regalloc blowup on giant generated functions | **Keep analytical** (hard safety guardrail) |
| Caller size tiers (Small / Medium / Large / Huge) | `src/opt_mid.blood:4564-4589`, `src/lto_thin.blood:3353-3360, 3547, 3616, 3735-3748` | `< 500`, `< 2,000`, `< 6,000`, `>= 6,000` eff ops; growth caps `200%/40%`, `150%/25%`, `8%`, `2%` (min `300`) | Prevents huge dispatch/interpreter callers from losing I-cache locality while letting small hot loops absorb helpers | **High** — prime candidate for learned cost-benefit score (MLGO) |
| Tier 0 unconditional `alwaysinline` gate | `src/opt_mid.blood:4707-4715`, `src/lto_thin.blood:3548, 3720` | `c_eff <= 100`; tightened to `<= 64` (or `hrc == 0`) when `caller_is_huge` (`>= 6,000`) or `direct_call_sites > 16` | Honors small `alwaysinline` helpers without letting high-fanout/huge `alwaysinline` bombs bloat callers | **Low–Medium** — mostly an attribute/fanout safeguard |
| Low-fanout & medium `alwaysinline` tiers | `src/lto_thin.blood:3550-3552, 3582, 3609-3615` | Low-fanout: `c_sz <= 540`, `sites <= 4`, `!huge`; Medium: `100 < c_sz <= 260`, `sites <= 16` (`has_sret \|\| hrc <= 2 \|\| c_sz <= 160`); Huge-loop: `c_sz <= 100`, `sites <= 4` | Controls cross-shard cloning of larger `alwaysinline` templates (especially `sret` & loop sites) | **High** — fanout × size × loop-depth interaction is classic MLGO territory |
| Tier 1 budget-exempt leaves & tiny wrappers | `src/lto_thin.blood:3579-3581, 3722-3724` | Leaf: `hrc == 0 && c_sz <= 24 && !loops && alloca == 0` (or tiny TLS accessor); Tiny wrap: `c_sz <= 12 && hrc <= 1 && !loops && alloca == 0 && !rec` | Always inlines trivial accessors/wrappers whose call overhead exceeds body size | **Low** — near-always profitable analytically |
| Heuristic `CloneInline` size & `hrc` cuts | `src/lto_thin.blood:3616-3646` | Large callers (`>= 2,000`): loop leaf `hrc == 0, <= 65`; loop hint `<= 160, hrc <= 2`; zero-call `<= 80` (loop) / `<= 55` (non-loop). Normal callers: hint `<= 240, hrc <= 3` (loop/single) or `<= 120, hrc <= 2`; leaf `hrc == 0, <= 115` (loop) / `<= 65`; `hrc <= 1, <= 40` (or `<= 85` Tier 3 in loop); `hrc == 2, <= 35`; tail-only `hrc <= 3, <= 110` (loop) / `<= 65` | Balances call elimination and constant propagation against I-cache & register pressure | **High** — highest-impact MLGO target (replaces ~15 hand-tuned threshold cuts with a single learned inline score) |
| MoveInline profitability & wrapper guard | `src/opt_mid.blood:4668-4689`, `src/lto_thin.blood:3285, 3341-3365` | Tiny wrapper `<= 32` eff ops (`>= 2` sites) guarded against absorbing `> 65` callee; `MoveInline` profitable for tiny wrapper (`<= 1,200`), `<= 120 && hrc <= 1`, or `hrc == 0 && <= 250 && alloca <= 256`; blocks `hrc >= 2` into looped callers `> 80` | Decides when single-use private functions should fold into their sole caller | **Medium–High** — call-heavy single-use folding trades stack/reg pressure vs call overhead |
| Recursive-SCC stack-growth guard | `src/lto_thin.blood:3571, 3716`, `src/opt_mid.blood:4755` | Single callee `alloca_bytes <= 256`, cumulative `added_alloca <= 512` | Prevents stack overflow in recursive functions | **Keep analytical** (correctness/safety bound) |
| Callsite priority score (`opt_inline_score`) | `src/opt_mid.blood:4592-4612` | `+40` const-branch arg, `+15` const arg, `+30` sret/slot arg, `+35` `hrc == 0`, `+25` in-loop, `+20` always, `+25` hint, `-20 * hrc`, `-eff_ops / 4` | Ranks candidate edges within each tier under finite caller/global budgets | **High** — directly replaceable by a linear/MLP MLGO model over the same static features |
| Phase 1.5 pre-opt export filter | `src/lto_thin.blood:2388-2391, 2666` | Export if `alwaysinline`/`inlinehint`, tiny wrapper (`<= 6` callers, `<= 2,000` ops), single-use `<= 800`, or `<= 280` ops & `<= 24` sites | Bounds cross-shard pre-optimization compile time | **Low** — compile-time filter |
| ML cold-block inline gate | `src/lto_thin.blood:3561-3570` | Blocks non-trivial (`> 24` pure leaf, non-Tier-0) cloning into `ml_compute_cold_blocks` | Keeps cold error/panic paths compact (uses `src/ml_policy.blood`) | **Already ML-assisted** — iterate weights with multi-seed profiling |

---

## 2. Register Allocation, Loop-Region Splitting (H3c) & Remat (`src/codegen_a64.blood`)

| Heuristic | Exact Location | Current Value(s) | Role | ML Suitability |
|---|---|---|---|---|
| Loop depth weight multiplier (`depth_weight_mult`) | `src/codegen_a64.blood:2687-2692` | Exponential per nesting depth (`d=0 -> 1`, `d=1 -> 16`, `d=2 -> 256`, ...) | Weights register-allocation priority and spill cost by loop nesting | **Medium** — static loop trip-count estimation / ML block-frequency prediction (Magellan-style) can refine fixed `16^d` |
| Loop & Phi spill-weight bonuses | `src/codegen_a64.blood:3034-3076` | Loop backedge Phi: `+bmult * 4` (`4x` bonus); non-backedge in-loop Phi: `+bmult * 2`; ML-cold block discount: `base / 4` (floor `1`) | Keeps loop-carried induction/accumulator Phis resident in registers over single-use temporaries | **High** — MLGO RegAlloc eviction/priority model directly targets these weights |
| Call-save split cost (`interval_reg_split_cost` / `interval_evict_cost_for_reg`) | `src/codegen_a64.blood:1834-1899`, `4089-4094` | Callee-saved (`X19..X28`, scalar `D8..D15`): `0`; scratch/contract-immune (`X9..X15`, `Q16..Q27`): `std_call_cross_weight * 2`; caller-saved (`X0..X8`, `V0..V15`): `call_cross_weight * 2` (+ `tls_cross_weight * 2` on `X0`); cold/ML-cold call weight: `1` (or capped at `2`) | Decides whether to split around cold calls in caller-saved regs vs consume a callee-saved register | **High** — strong MLGO/Magellan eviction & split-decision target |
| H3c loop-region block cap | `src/codegen_a64.blood:5503, 5531, 5545, 5558` | `<= 256` blocks per natural loop region (Pass 0 innermost + Pass 1 depth-2 outer shell) | Bounds compile time & region-boundary complexity for loop-local register promotion | **Keep analytical** (compile-time bound) |
| H3c per-loop GPR promotion cap | `src/codegen_a64.blood:5503, 5943` | `<= 8` promoted GPRs per loop region (`promoted_cnt >= 8`) | Prevents excessive entry/exit reload/store traffic and keeps scratch/allocation headroom | **Medium** — could be driven by a learned boundary-cost vs loop-benefit predictor |
| H3c outer↔inner boundary & cold-call split costs | `src/codegen_a64.blood:5505, 5961-6120` | `8x` outer↔inner boundary cost weighting; cold-call split extra cost on `r <= 15` | Avoids thrashing registers across nested loop shells and around cold in-loop calls | **Medium–High** — good candidate once per-loop profiling data exists |
| `SlotAddr` / `PtrAdd` / `Const` / `GlobalAddr` / `VConst` remat rules | `src/codegen_a64.blood:1859-1865, 3119-3210, 4766, 4854, 4952` | `SlotAddr` & `PtrAdd(SlotAddr, Const)`: `always_remat`; `PtrAdd(base, off)` in `[-256, 32760]`: folded into load/store users; `Const`: `always_remat` outside loops or cost 1, else `remat_fallback` (`cost <= 1 -> 0`, `cost == 2 -> w/2`, `cost >= 3 -> 3w/4`); `GlobalAddr`: `cost = 2` (local) / `3` (extern); `VConst` `MOVI`: `cost = 1` | Avoids wasting registers on cheaply rematerializable addresses/constants while keeping expensive multi-instruction constants in regs inside hot loops | **Low–Medium** — closely tied to exact AArch64 instruction cost; `remat_base_weight` ratios (`0`, `1/2`, `3/4`) are moderately tunable |
| Block layout (`layout_rpo`) loop rotation & gap sinking | `src/codegen_a64.blood:1329-1540` | Bottom-tested multi-block loop rotation cap: `<= 32` blocks (`rot_idxs.len() > 32`); out-of-loop intervening early-exit sink cap: `<= 4` blocks (`gap_idxs.len() > 4`); ML branch-guided DFS when ML hints fire | Eliminates per-iteration unconditional backedge `b` and preserves `L -> H -> exit` fallthrough | **Medium** — block ordering / branch probability estimation (already partially ML-guided via `src/ml_policy.blood`) |

---

## 3. Middle-End Optimization Passes (`src/opt_mid.blood`, `src/codegen_a64.blood`)

| Heuristic | Exact Location | Current Value(s) | Role | ML Suitability |
|---|---|---|---|---|
| Super-pass fixpoint rounds | `src/opt_mid.blood:196, 201` | `-O3`: `4` rounds (`-O2`: `3`, `-O1`: `1`); post-loop cleanup: `2` rounds | Bounds middle-end compile time | **Keep analytical** |
| Inline `memcpy` / `memmove` / `memset` size limit | `src/opt_mid.blood:4449, 14659-14661, 21999`, `src/codegen_a64.blood:1699-1722, 10454-10955` | `<= 128` bytes (`0..128B` constant-size non-volatile lowered to `LDP/STP` `Q`/`X`/`XZR`; `> 128B` calls libc) | Avoids call overhead on small fixed copies/fills without blowing up code size vs Apple Silicon optimized libc `memcpy`/`memset` | **Keep analytical** (microarchitecture sweet spot; easy to verify with microbenchmarks) |
| Small constant-trip loop full unroll (`run_small_loop_unroll`) | `src/opt_mid.blood:16110-16288` | Single-block loop, `<= 24` insts (`hb.inst_len <= 24`), constant trip count `2 <= trip <= 8`, up to `4` rounds | Eliminates branch/IV overhead on tiny fixed-trip loops | **Medium** — unroll factor / size cutoff can be tuned via ML or auto-tuning |
| Runtime 4x loop unroll (`run_runtime_unroll_4x`) | `src/opt_mid.blood:17462-17835` | Fixed `4x` factor; `1..=2` blocks, `1..=6` Phis, body `<= 32` insts (2-block) / `<= 34` insts (1-block), constant trip `>= 4`, up to `16` loops/fn | Amortizes loop control & exposes ILP/LDP-STP pairing on M4 | **Medium–High** — choosing unroll factor (`1x`/`2x`/`4x`) based on reg pressure & body ops is a good ML target |
| Multi-Phi `if`-conversion (`try_if_convert`) | `src/opt_mid.blood:12070-12145` | Triangle or diamond, pure scalar side ops `<= 6` total (`t_cnt + f_cnt <= 6`), join Phis `<= 6` | Converts unpredictable short branches into branchless `CSEL`/`CSINC` | **High** — branch predictability vs critical-path latency is a classic ML/PGO decision |
| GVN memory-entry tracking window | `src/opt_mid.blood:9215, 9295` | `128` memory entries | Bounds alias-check time in GVN load forwarding | **Keep analytical** (compile-time cap) |
| Inline batch size cap | `src/opt_mid.blood:5130, 5712` | `128` sites per batch | Bounds peak IR growth per inlining wave | **Keep analytical** (compile-time cap) |
| 2x `f64` NEON loop vectorizer | `src/opt_mid.blood:16563-17405` | Canonical innermost `f64` loops -> `2x V128` (`4x f64`/iter) with runtime alias/overflow guard | Vectorizes scalar `f64` reduction/map loops | **Low–Medium** — profitability guard could incorporate trip-count prediction |
| Static ML branch predictor (`ml_policy.blood`) | `src/ml_policy.blood` | Linear/logistic static edge classifier (`--ml-branch` default on) | Feeds `ml_compute_cold_blocks` for ThinLTO inliner gating, block layout, and regalloc cold-block discounting | **Active ML model** — retrain in batched waves using instrumented macro profiles |

---

## Batched-ML Priority Queue (Summary)

1. **Batch 1 (Highest ROI):** Unified ThinLTO / mid-end **Inliner score + tier gate** (`src/lto_thin.blood:3547-3647`, `src/opt_mid.blood:4564-4612`), trained with multi-seed `--layout-seed` instruction & cycle targets.
2. **Batch 2:** **RegAlloc spill/eviction priority & cold-call split cost** (`src/codegen_a64.blood:1834-1899, 3034-3076`).
3. **Batch 3:** **If-conversion profitability & runtime unroll factor** (`src/opt_mid.blood:12074, 17462`) + refreshed **`ml_policy.blood` branch weights**.
