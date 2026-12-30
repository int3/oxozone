# Rung 8 Report — Wave K: Verification Hardening, Compile/RSS Clawback, SROA Punning/Sub-Word Pack, & Middle-End/Codegen Gains

**Date:** 2026-12-30  
**Status:** Complete — `173d8f3..895cfe8` shipped; final `rung8-final` 6-app macro (`6/6` EXACT) and 4-app untouched holdout (`4/4` EXACT) checkpoints recorded (`docs/assets/*.png` and `README.md` auto-synced).  
**Hardware:** Apple M4 Mac mini (`10` cores: 4P+6E, `16 GB` RAM, `arm64-apple-darwin`, Apple Clang `21.0.0`, Blood `0.0.26`)  
**Evaluation Discipline Adopted in Rung 8:** All post-`K2.0a` performance changes are gated by 5-seed post-alignment interleaved `/usr/bin/time -l` measurements via [`bench/ab_layout.py`](../bench/ab_layout.py) (`--layout-seed 1..5`, reported as `mean ± SE`) to de-confound Apple Silicon code-layout/I-cache alignment noise. Tunable heuristic constants are tracked in [`notes/heuristic-registry.md`](heuristic-registry.md).

---

## 1. Recorded Checkpoints (Rung 8 Start → Mid-Rung → Final)

### Table 1A: 6-App Macro Suite (`runs/macro_index.jsonl`, 824 Shards, `oxo --lto thin` vs. `clang -flto=thin`)

| App (Shards) | Rung 8 Start (`wave-j3-2-clean`, `ef6e361`) | Wave K1 Final (`wave-k1-final`, `2ffcc0b`) | Mid-Rung (`wave-k2-2a`, `5f5e971`) | **Final Rung 8 (`rung8-final`, `895cfe8`)** | Compile+Link Wall (`rung8-final`) |
|---|---:|---:|---:|---:|---:|
| `bgrep` (160) | `0.975×` | `0.994×` | `0.975×` | **`0.993×`** *(faster)* | `747.4 ms` (`9.28×`) |
| `bjq` (150) | `1.164×` | `1.186×` | `1.186×` | **`1.076×`** *(`-7.6%`)* | `669.0 ms` (`8.84×`) |
| `bawk2` (118) | `1.184×` | `1.149×` | `1.147×` | **`1.147×`** *(`-3.2%`)* | `507.7 ms` (`8.93×`) |
| `compress` (46) | `1.249×` | `1.261×` | `1.236×` | **`1.162×`** *(`-7.0%`)* | `211.5 ms` (`8.65×`) |
| `oxozone` (140) | `1.306×` | `1.288×` | `1.287×` | **`1.274×`** *(`-2.4%`)* | `631.7 ms` (`8.79×`) |
| `bsqlite` (210) | `1.387×` | `1.384×` | `1.335×` | **`1.431×`** *(off: `1.301×` vs O3)* | `1187.7 ms` (`8.32×`) |
| **6-App Runtime Geomean** | `1.2037×` | `1.2037×` | `1.1883×` | **`1.1722×`** *(`-2.6%` vs start; `1.1527×` vs O3)* | — |
| **Compile+Link Wall (vs `34.63 s`)** | `3.91 s` (`8.89×`) | `4.01 s` (`8.67×`) | `3.88 s` (`8.96×`) | **`3.95 s` (`8.79×` gm)** *(off: `4.36 s`, `6.88×`)* | `3,954.9 ms` total |

### Table 1B: 4-App Untouched Holdout Suite (`runs/holdout_index.jsonl`, 234 Shards, Black-Box Only)

| App (Shards) | Wave J3-2 (`ad62ce9`) | Wave K1 Final (`2ffcc0b`) | Mid-Rung (`wave-k2-2a`, `5f5e971`) | **Final Rung 8 (`rung8-final`, `895cfe8`)** | Compile+Link Wall (`rung8-final`) |
|---|---:|---:|---:|---:|---:|
| `bsort` (55) | `1.122×` | `1.198×` | `1.208×` | **`1.164×`** *(`-3.6%` vs mid)* | `186.5 ms` (`9.73×`) |
| `btoml` (66) | `1.250×` | `1.247×` | `1.232×` | **`1.224×`** *(`-0.7%` vs mid)* | `242.6 ms` (`11.04×`) |
| `bdiff` (56) | `1.273×` | `1.258×` | `1.250×` | **`1.240×`** *(`-0.8%` vs mid)* | `255.2 ms` (`8.98×`) |
| `bmd` (57) | `1.275×` | `1.279×` | `1.268×` | **`1.252×`** *(`-1.2%` vs mid)* | `188.6 ms` (`10.18×`) |
| **4-App Runtime Geomean** | `1.2285×` | `1.2451×` | `1.2390×` | **`1.2195×`** *(`-1.6%` vs mid; `1.2021×` vs O3)* | — |
| **Compile+Link Wall (vs `8.70 s`)** | `0.87 s` (`9.97×`) | `0.88 s` (`9.84×`) | `0.84 s` (`10.33×`) | **`0.87 s` (`9.95×` gm)** *(off: `0.99 s`, `8.11×`)* | `872.9 ms` total |
| **Holdout / Macro Generalization Ratio** | `1.021×` *(vs clean)* | `1.034×` | `1.043×` | **`1.040×`** *(`1.2195 / 1.1722`; 4/4 apps improved post-`k2-2a`)* | — |

---

## 2. Shipped Commits (`173d8f3..895cfe8`)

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

### Middle-End Optimization (Post-`wave-k2-2a` — Captured in `rung8-final`)

| Commit | Scope | Changes & Measured Impact |
|---|---|---|
| `4d47eeb` | **K2.1** | Copy-forward-before-SROA, fixpoint field-boundary propagation, and promotable 65–128B expansion (included in `wave-k2-2a` checkpoint). |
| `0115d38` | **K2.3a** | Narrowed GVN `ArchIntr` clobbers and closed `AUD-040` (truncating `inttoptr(ptrtoint)` fold & `eval_int_cast` source-width masking); expanded `op_type_matrix.py` composed cast chains (5-seed gated). |
| `a66a35e` | **K2.3c-S2** | SROA same-width scalar punning (`{i32,f32}`, `{i64,f64,ptr}`) with escape/TLS laundering hardening and late call-crossing TLS demotion (5-seed gated). |
| `9e17f98` | **K2.3c-S1** | Generalized SROA sub-word integer pack/unpack and wide-copy splitting with Z3 proofs (5-seed gated). |
| `71007f3` | **K2.3e-1** | `Select` bool-fact decomposition, structural vector-op GVN (`Op.Intr` `aux_pool` + `VShuffle` masks + `--verify-each` hit assert), and cold-SIMD vector CSE (5-seed gated). |
| `ad79bf2` | **K2.3e-2** | `noalias && readonly` immutable-parameter GVN survival across intervening writes and 0-Phi jump-threading (5-seed gated). |
| `30697b4` | **K2.3b** | Folded `icmp` chains into `Switch` and added single-target bitmask cluster splitting (5-seed gated). |
| `895cfe8` | **K2.3d** | Post-SROA zero-store → `intr.memset` coalescing, disjoint `memmove → memcpy` downgrade, and partial-zero-`memset` SROA (`+8` native tests, `+5` Z3 SMT proofs, `+2` mutation tests). Verification stack at Rung 8 close: **328/328** native tests, **1,074** `op_type_matrix.py` cases, and **146/152** Z3 SMT proofs (**25/25** mutation catch). Combined post-`k2-2a` middle-end wave drove `bjq` **`1.186× → 1.076×`**, `compress` **`1.236× → 1.162×`** (`zstd.encode.bvr` **`1.01×`**), macro geomean **`1.1883× → 1.1722×`**, and untouched holdout **`1.2390× → 1.2195×`** (4/4 holdout apps improved). |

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

## 4. Generalization Analysis & Top Residual Targets for Rung 9

The post-`wave-k2-2a` middle-end wave (`K2.3a..e`) delivered the cleanest cross-suite generalization of the project so far: **every single untouched holdout app improved** (`bsort 1.208× → 1.164×`, `btoml 1.232× → 1.224×`, `bdiff 1.250× → 1.240×`, `bmd 1.268× → 1.252×`, holdout geomean **`1.2390× → 1.2195×`**), maintaining a tight **`1.040×`** holdout-to-macro ratio (`1.2195 / 1.1722`) while compile+link wall remained near `~8.8×` (macro) and `~10.0×` (holdout) faster than `clang -flto=thin`.

Starting with the next cycle, Oxozone transitions to **Rung-only naming (`Rung 9`, `Rung 10`, …)**. The top residual performance targets entering **Rung 9** are:

1. **`bsqlite` (`1.431×` vs `clang -flto=thin`; `oxo --lto off` is `1.301×` vs `clang -O3`):** Window-function queries (`bench_win_prefix_sum 1.56×`, `bench_win_sliding_sum_100 1.54×`, `bench_win_range_groups 1.52×`, `bench_win_repeated_spec 1.47×`) regress under `--lto thin` relative to `--lto off` (`52.7 ms` vs `51.0 ms`). Investigating ThinLTO over-inlining / register-pressure blowup and code-layout alignment on the window-eval hot loop is the #1 single-app lever.
2. **`compress` gzip/deflate encoder (`1.45×–1.57×` vs `clang -flto=thin`) & `brotli.decode.text` (`1.31×`):** While `zstd.encode.bvr` reached **`1.01×`** (parity!) and `zstd.decode.bvr` reached `1.10×`, `gzip.encode.*` accounts for almost the entire remaining `compress` gap (`1.162×`).
3. **`oxozone` self-hosted compiler (`1.274×` vs `clang -flto=thin`):** Still dominated by huge switch/dispatcher register pressure (`parse_inst`, `allocate_func`, `emit_block`) and cross-block spill/reload traffic.
4. **`bawk2_csv` (`1.24×` vs `clang -flto=thin`, while `bawk2_tsv` is `1.06×`):** State-machine parsing and per-field buffer loops remain the main gap in `bawk2`.
5. **Batched ML Heuristic Tuning (`notes/heuristic-registry.md`):** Offline data-driven calibration of ThinLTO inliner budgets and regalloc eviction/splitting policies (rather than ad-hoc single-constant tweaks) to improve both macro and untouched holdout workloads simultaneously while preserving compile speed (`~9–10×`).
