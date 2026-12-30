# Rung 8 Report — Wave K: Verification Hardening, Compile/RSS Clawback, SROA Punning/Sub-Word Pack, & Middle-End/Codegen Gains *(In Progress)*

**Date:** 2026-12-30  
**Status:** In progress — `173d8f3..30697b4` shipped; final `K2.3d` (post-SROA zero-store coalescing + disjoint `memmove→memcpy` + partial-zero-`memset` SROA) and final Rung 8 macro + untouched holdout checkpoint pending.  
**Hardware:** Apple M4 Mac mini (`10` cores: 4P+6E, `16 GB` RAM, `arm64-apple-darwin`, Apple Clang `21.0.0`, Blood `0.0.26`)  
**Evaluation Discipline Adopted in Rung 8:** All post-`K2.0a` performance changes are gated by 5-seed post-alignment interleaved `/usr/bin/time -l` measurements via [`bench/ab_layout.py`](../bench/ab_layout.py) (`--layout-seed 1..5`, reported as `mean ± SE`) to de-confound Apple Silicon code-layout/I-cache alignment noise. Tunable heuristic constants are tracked in [`notes/heuristic-registry.md`](heuristic-registry.md).

---

## 1. Recorded Checkpoints (Rung 8 Start → Mid-Rung)

### Table 1A: 6-App Macro Suite (`runs/macro_index.jsonl`, 824 Shards, `oxo --lto thin` vs. `clang -flto=thin`)

| App (Shards) | Rung 8 Start (`wave-j3-2-clean`, `ef6e361`) | Wave K1 Final (`wave-k1-final`, `2ffcc0b`) | **Mid-Rung (`wave-k2-2a`, `5f5e971`)** | Final Rung 8 |
|---|---:|---:|---:|---:|
| `bgrep` (160) | `0.975×` | `0.994×` | **`0.975×`** *(faster)* | *pending* |
| `bjq` (150) | `1.164×` | `1.186×` | **`1.186×`** | *pending* |
| `bawk2` (118) | `1.184×` | `1.149×` | **`1.147×`** | *pending* |
| `compress` (46) | `1.249×` | `1.261×` | **`1.236×`** | *pending* |
| `oxozone` (140) | `1.306×` | `1.288×` | **`1.287×`** | *pending* |
| `bsqlite` (210) | `1.387×` | `1.384×` | **`1.335×`** | *pending* |
| **6-App Runtime Geomean** | `1.2037×` | `1.2037×` | **`1.1883×`** | *pending* |
| **Compile+Link Wall (vs `34.63 s`)** | `3.91 s` (`8.89×`) | `4.01 s` (`8.67×`) | **`3.88 s` (`8.96×`)** | *pending* |

### Table 1B: 4-App Untouched Holdout Suite (`runs/holdout_index.jsonl`, 234 Shards)

| App (Shards) | Wave J3-2 (`ad62ce9`) | Wave K1 Final (`2ffcc0b`) | **Mid-Rung (`wave-k2-2a`, `5f5e971`)** | Final Rung 8 |
|---|---:|---:|---:|---:|
| `bsort` (55) | `1.122×` | `1.198×` | **`1.208×`** | *pending* |
| `btoml` (66) | `1.250×` | `1.247×` | **`1.232×`** | *pending* |
| `bdiff` (56) | `1.273×` | `1.258×` | **`1.250×`** | *pending* |
| `bmd` (57) | `1.275×` | `1.279×` | **`1.268×`** | *pending* |
| **4-App Runtime Geomean** | `1.2285×` | `1.2451×` | **`1.2390×`** | *pending* |
| **Compile+Link Wall (vs `8.70 s`)** | `0.87 s` (`9.97×`) | `0.88 s` (`9.84×`) | **`0.84 s` (`10.33×`)** | *pending* |

---

## 2. Shipped Commits (`173d8f3..30697b4`)

### Verification Hardening & Audit Closure (`AUD-030..040`)

| Commit | Scope | Changes & Verification Impact |
|---|---|---|
| `173d8f3` | **K1.0** | Fail-closed odd-width integer rejection (`AUD-030..032`: odd-width GEP/vector/global/aggregate/scalar ops), exact `<N x i1> → iN` NEON movemask lowering, exact `i128` `smin`/`smax`/`umin`/`umax`. |
| `91be1ff` | **Hardening Part A** | Added append-only `runs/audit_index.jsonl`, `fuzz/op_type_matrix.py`, 6th `structural` CFG generator in `fuzz/diff_fuzz.py`, and strict coverage + Z3 inventory gates. |
| `5768f49` | **Hardening Part B** | Closed 35 vector matrix bugs (`AUD-033` vector div/rem/bswap, `AUD-034` unrecognized `@llvm.*`), 4 Phi verifier blind spots (`AUD-035`), `PendingRef` forward-struct misclassification (`AUD-036`), added `--verify-each`, `fuzz/cc_decode_crosscheck.py` (**500,800** distinct AArch64 words vs `llvm-objdump`), and `fuzz/metamorphic_test.py` (`reorder_blocks`, `permute_manifest`, `rename_internal_syms` on 46-shard `compress`). |
| `3a66151` | **K2.0a** | Closed `AUD-037` fail-closed vector casts (`sitofp`/`uitofp`/`fptosi`/`fptoui`/`fpext`/`fptrunc`/`ptrtoint`/`inttoptr`), expanded `op_type_matrix.py` to 1,001 cases, added `--layout-seed` + `bench/ab_layout.py`, and created `notes/heuristic-registry.md`. |
| `fa4e9fd` | **K2.0c** | Closed `AUD-038`: fixed `compact_func_apply` OOB trap on surviving unreachable blocks targeting dropped blocks in `try_if_convert`, `try_fold_affine_switch`, `run_memset_idiom_snap`, and `run_loop_rotate_for_licm`. |
| `6635556` | **K2.2b** | Added fail-closed `--inline-fuzz-seed` ThinLTO legality stress hook across randomized edge orderings (after Rule A budget re-ordering was refuted). |

### Compile-Time & Peak RSS Clawback

| Commit | Scope | Changes & Measured Impact |
|---|---|---|
| `af4f085` | **K2.0b** | Bit-exact compile-time clawback across `opt_mid.blood` & `codegen_a64.blood`: **`-226 ms` thin / `-354 ms` off** across 824 macro shards, **12/12 SHA-256 bit-identical** binaries. |
| `3188bf9` | **K2.2-live** | SSA backward-propagation liveness + 64× non-zero summary + dense oracle: **`-16%` to `-30%` peak RSS**, **12/12 SHA-256 bit-identical** binaries. |

### Backend & ThinLTO

| Commit | Scope | Changes & Measured Impact |
|---|---|---|
| `173d8f3` | **K1.1** | Generalized `layout_rpo` multi-block loop rotation and extended-register `cmp w, w, <uxtb/uxth/sxtb/sxth>` fusion (**`-2.60%` cycles / `-3.94%` insns** on `bawk2_csv`). |
| `c3d7cd2` | **K1.2** | `ScratchCache` emission replay verifier, fallthrough carry across single-predecessor edges, `CondBr` allowlist, and `commit_gpr` seeding. |
| `bf3443b` | **K1.3** | Structural ThinLTO inliner fixes: Step 6.0/6a `no_clone_export` leaks, Tier-1 tiny-wrapper budget exemption, and huge-caller loop-depth ordering. |
| `2ffcc0b` | **K1.4** | Exact unpaired-`STR` loop-overlap `LDP` unpairing to avoid Apple M4 store-to-load forwarding (STLF) stalls. |
| `5f5e971` | **K2.2a** | 256B inline non-overlapping `memcpy`, migration-safe diamond `TlsAddr` PRE, `CC_LEAF_NARROW` late-`memmove` guard (`AUD-039`), and static TLS-across-call verifier (helped drive `wave-k2-2a`: macro **`1.2037× → 1.1883×`**, `bsqlite` **`1.387× → 1.335×`**, wall **`3.88 s`**). |
| `81e6dd8` | **K2.2-scaddr** | Post-alignment `--layout-seed` padding in `macho_exe.blood` and `ScratchCache` `SP_ADDR` address caching + replay verifier (5-seed gated). |

### Middle-End Optimization (Post-`wave-k2-2a` — Final Macro/Holdout Checkpoint Pending)

| Commit | Scope | Changes & Measured Impact |
|---|---|---|
| `4d47eeb` | **K2.1** | Copy-forward-before-SROA, fixpoint field-boundary propagation, and promotable 65–128B expansion (included in `wave-k2-2a` checkpoint). |
| `0115d38` | **K2.3a** | Narrowed GVN `ArchIntr` clobbers and closed `AUD-040` (truncating `inttoptr(ptrtoint)` fold & `eval_int_cast` source-width masking); expanded `op_type_matrix.py` composed cast chains (5-seed gated). |
| `a66a35e` | **K2.3c-S2** | SROA same-width scalar punning (`{i32,f32}`, `{i64,f64,ptr}`) with escape/TLS laundering hardening and late call-crossing TLS demotion (5-seed gated). |
| `9e17f98` | **K2.3c-S1** | Generalized SROA sub-word integer pack/unpack and wide-copy splitting with Z3 proofs (5-seed gated). |
| `71007f3` | **K2.3e-1** | `Select` bool-fact decomposition, structural vector-op GVN (`Op.Intr` `aux_pool` + `VShuffle` masks + `--verify-each` hit assert), and cold-SIMD vector CSE (5-seed gated). |
| `ad79bf2` | **K2.3e-2** | `noalias && readonly` immutable-parameter GVN survival across intervening writes and 0-Phi jump-threading (5-seed gated). |
| `30697b4` | **K2.3b** | Folded `icmp` chains into `Switch` and added single-target bitmask cluster splitting; verification stack now at **320/320** native tests, **1,074** `op_type_matrix.py` cases, and **141/147** Z3 SMT proofs (**23/23** mutation catch) (5-seed gated). |

---

## 3. Key Tradeoffs & Refuted / Reverted Experiments

1. **H3c loop-region block cap `256 → 640`:** Widening the natural-loop region-splitting cap from 256 to 640 blocks increased boundary spill/reload traffic and compile overhead without clearing 5-seed noise; kept at `256`.
2. **K1.4 Part B VM `pc`/`end` promotion:** Special-cased promotion of interpreter `pc`/`end` values failed 5-seed validation due to entry/exit reload overhead across dispatch arms; reverted.
3. **K2.1 Step 2 bottom-up inlining under locked thresholds:** Enabling bottom-up inlining without re-calibrating Tier budgets saturated finite caller growth caps on lower-value leaf chains; deferred to batched ML inliner tuning.
4. **K2.2b Rule A clone-budget re-ordering:** Prioritizing ThinLTO clone budgets by static call frequency saturated bounded clone budgets with static-frequency mispredictions and failed 5-seed validation; refuted and reverted (retained only the `--inline-fuzz-seed` legality stress hook).
5. **Middle-end DSE:** General middle-end dead-store elimination added compile-time overhead without statistically significant 5-seed runtime gains on Blood IR (where SROA + local copy-forwarding already remove the dominant dead local stores); reverted.
6. **`C1`/`C2` ad-hoc inlining tweaks:** Candidate threshold/tier adjustments (`C1`/`C2`) failed 5-seed A/B significance while risking compile-wall and code-size drift; rejected under the heuristic-registry batched-ML discipline.
7. **`plan_run_both` zero-fill special-casing:** Targeted zero-fill matching for `compress/deflate::plan_run_both` did not justify bespoke IR matching; superseded by general post-SROA zero-store coalescing (`K2.3d`).

---

## 4. Remaining to Close Rung 8

1. **`K2.3d` — Memory-Init & SROA Cleanup:** Post-SROA zero-store → `intr.memset` coalescing, disjoint `memmove → memcpy` narrowing, and partial-zero-`memset` SROA.
2. **Final Rung 8 Checkpoint:** Full uncontended 6-app macro + 4-app untouched holdout run (`bench/macro_bench.py --record` + `bench/holdout_bench.py --record`, auto-refreshing `docs/assets/*.png` and `README.md`), 3-stage bit-exact signed self-host, and closing this report before transitioning to **Rung-only naming (`Rung 9`, `Rung 10`, …)**.
