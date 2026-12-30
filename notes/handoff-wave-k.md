# Wave K Handoff & Self-Contained Project State

**Prepared:** 2026-12-30 · **Base Commit:** `0045a7a` (`origin/master`) · **Host:** Apple M4 Mac mini (10 cores: 4P+6E, 16 GB RAM, `arm64-apple-darwin`)  
**Goal:** Drive `oxo --lto thin` from **`1.19×` → `<= 1.00×`** runtime geomean vs. `clang -flto=thin` across the 6-app real-world Blood macro suite (824 shards, 6/6 EXACT parity) while staying `>= 7×–9×` faster to compile+link (`<= ~4.08 s`) and preserving 3-stage bit-exact signed self-hosting.

---

## 1. Thesis & Vertical-Integration Boundary

- **Core thesis:** Drop LLVM's multi-IR modularity tax (`LLVM IR → SelectionDAG/MachineIR → MCInst`, 80–120 passes, bitcode LTO, external `ld` + `codesign`) and target `arm64-apple-darwin` directly using **one flat SoA SSA IR (`OxoIR`)**, ~5 fused macro-passes, in-memory zero-bitcode ThinLTO, contract-first closed-world calling conventions, consumer-driven aggregate projection, deterministic pure-integer Q10 ML policies, and a zero-`ld` direct `MH_EXECUTE` linker.
- **Frozen pre-`BIR` seam:** `OxoModule → ResolvedProgram → OptimizationPlan → CompiledUnit → LinkPlan`. Blood `0.0.26`'s emitted LLVM IR subset is North Star #1.
- **Vertical-integration rule:** Do **not** build brittle backend hacks to recover frontend information that belongs in a higher-level IR (like Blood `BIR`). Invest in genuine backend, whole-program closed-world LTO/ABI/projection, register allocation, AArch64 codegen, and oracle-gated deterministic ML policies.

---

## 2. Current Verified State (`0045a7a`, Apple M4 Mac mini)

### Local Toolchain & Cached Inputs (All Pre-Installed & Populated)
- **Tools:** Blood `v0.0.26` (`export PATH="$HOME/.blood/bin:$PATH"`), Apple Clang `21.0.0`, `xcrun llvm-objdump`, `/usr/bin/sample`, Homebrew Z3 `5.5.0` (`/opt/homebrew/bin/z3`), `uv` (`~/.local/bin/uv`), `claude` (`~/.local/bin/claude`), `codex` (`~/.local/bin/codex`), `~/.local/bin/with-compute-lock`.
- **Populated Caches (zero network rebuild needed):**
  - `bench/.cache/repos/blood` (`v0.0.26`)
  - `bench/.cache/macro_ir/*` (824 shards), `bench/.cache/macro_corpus`, `bench/.cache/macro_bin/*` (cached `clang_o3` & `clang_thin` baselines → `--skip-clang-build` works cleanly!)
  - `bench/.cache/holdout_ir/*` (234 shards), `bench/.cache/holdout_corpus`, `bench/.cache/holdout_bin/*` (cached `clang_thin` baselines)

### Benchmarks (`oxo --lto thin` vs. `clang -flto=thin`, 5-Run Median, 100% EXACT Parity)
- **6-App Real-World Macro Suite (`bench/macro_bench.py`, 824 shards, 6/6 EXACT):**
  - **Runtime geomean:** **`1.19×`** vs. `clang -flto=thin`
    - `bgrep` (160 shards): **`0.94×`** (already beating `clang -flto=thin`!)
    - `bjq` (150 shards): **`1.09×`** (clean preview `1.17×`)
    - `bawk2` (118 shards): **`1.09×`** (clean preview `1.18×`)
    - `compress` (46 shards): **`1.22×`** (`brotli.dec` down from `6.09× → 1.33×`; `gzip.enc.*` `1.48×–1.61×`, `zstd.enc` `1.09×–1.15×`)
    - `oxozone` (140 shards): **`1.33×`** (clean preview `1.30×`)
    - `bsqlite` (210 shards): **`1.40×`** clean preview (`1.55×` in contended final run — #1 remaining log-gap contributor)
  - **Compile+link wall:** Clean uncontended Wave J3-2 wall is **`~4.04 s`** vs. `34.63 s` (**`~8.5×`** vs. `clang -flto=thin`). The final recorded run hit `4.79 s` (`7.14×`) due to a brief macOS background task — re-run one clean uncontended baseline at Wave K start!
- **4-App Untouched Holdout Suite (`bench/holdout_bench.py`, 234 shards: `bsort`, `bdiff`, `bmd`, `btoml`, 4/4 EXACT):**
  - **Runtime geomean:** **`1.23×`** vs. `clang -flto=thin` (`bsort 1.12×`, `btoml 1.25×`, `bdiff 1.27×`, `bmd 1.28×`)
  - **Compile+link wall:** **`0.87 s`** vs. `8.70 s` (**`9.97×`** faster than `clang -flto=thin`)

### All Verification Gates Green (`0045a7a`)
- `234/234` native tests (`blood check && blood test --release --engine native`)
- `150/150`–`200/200` 5-mode dual-poisoned diff fuzz (`153/153` corpus coverage, `--verify-alloc`, `--stress-regs 6`)
- `112`–`162` Z3 SMT proofs (`0` counterexamples, `20/20` negative mutation self-tests caught)
- 153-shard 3-stage bit-exact signed self-host (`aa98b34b...`, `--verify-alloc`, `codesign --verify --strict`)

---

## 3. What Shipped in Waves J0–J3 (`01aeac5..0045a7a`)

| Commit | Wave | Key Changes & Measured Impact |
|---|---|---|
| `01aeac5` | **J0** | Lazy `available_externally` skip (-15–20% compile wall), cold dead-slot cleanup (`brotli.dec` **`6.03× → 1.33×`**), shared multi-`ret` epilogues + CFG verifier, adaptive AMFI warmup in `macro_bench.py`. |
| `a14bf9b` | **J1-1** | Unified ODR linkage split (`WeakOdr`/`LinkonceOdr` vs interposable `Weak`/`Linkonce`), callsite `noinline`/`alwaysinline`, exact 3-color DFS `has_loops`, `<= 64 B` `Memmove` load-all-then-store-all SROA. |
| `42e33ff` | **J1-2** | Phase 1.5b bottom-up leaf collapse, §6.0 specialization-wrapper ordering, callsite-specific binding approvals + per-callsite `loop_depth`, fanout-aware Tier 0/1/2 inlining (**>99%** `bsqlite` `alwaysinline` drop elimination). |
| `90e8146`–`d1ea5cf` | **Docs/Bench** | Moved 21 `.blood` sources into `src/`, added ozone logo & ThinLTO-only `render_charts.py`, added untouched 4-app `holdout_bench.py`, dropped microbenchmarks & non-ThinLTO `clang -O3` bars from `README.md`. |
| `5101552` | **J2** | `noalias` + `dereferenceable(N)` param propagation, strict local-no-store capture analysis, post-LICM relational BCE, multi-loop LICM starvation fix, `VInsert + VShuffle` splat fusion, generalized repeated-byte `I16`/`I32`/`I64` `run_memset_idiom` + copy-forwarding. |
| `ad62ce9` | **J3-1** | 5 linear-scan spill-weight fixes, depth-2 multi-level loop region splitting (`256` blks / `8` GPRs), Darwin `_tlv_get_addr` preserve-all CC `{X0, X16, X17, LR, NZCV}` w/ live `pthread_create` canary test. |
| `0045a7a` | **J3-2** | Affine & bitmask switches (`534` emitted), `Xor(b,1)`/`TBZ`/`TBNZ`/shift-mask peepholes, `+125.6k` scalar `LDP`/`STP` pairs, fail-closed `CC_KIND_UNKNOWN` decoder & 64-bit `reg_copy_of` copy elision. |

---

## 4. User Preferences & Non-Negotiable Operating Rules

1. **North Star:** Drive `oxo --lto thin` to **`<= 1.00×` vs. `clang -flto=thin`** (apples-to-apples ThinLTO vs. ThinLTO!) while staying `>= 7×–9×` faster to compile+link (`<= ~4.08 s` across 824 shards) and preserving 3-stage bit-exact self-hosting. Do not stop at intermediate milestones.
2. **README Discipline:** Keep [README.md](../README.md) crisp and human-focused with **ONLY** the logo + the two ThinLTO-only real-world charts (`docs/assets/macro_bench.png`, `docs/assets/holdout_bench.png`, regenerated via `uv run --with matplotlib python3 bench/render_charts.py`) and **ONLY** `docs/spec.md` & `docs/linking-lto-spec.md` under Documentation. Never re-introduce synthetic microbenchmarks or non-ThinLTO `clang -O3` bars into `README.md`.
3. **Periodic GitHub Pushes:** Run `git push origin master` after **every** completed, Opus-audited wave commit so progress stays visible on GitHub.
4. **Strict Holdout Discipline:** **NEVER** profile, disassemble, inspect IR, or tune heuristics against `bench/holdout_bench.py` (`bsort`, `bdiff`, `bmd`, `btoml`). Run it strictly at wave checkpoints to validate out-of-distribution generalization.
5. **Systematic Bug-Class Closure:** Whenever Opus, self-hosting, or macro apps uncover a bug, close the **entire bug class** in `func_verify_detail`, `verify_alloc`, `verify_cc_contract_machine_code`, `fuzz/diff_fuzz.py` (dual `0x55`/`0xAA` poisoning), and/or `fuzz/z3_tv.py` — never settle for a point unit test. Lock in every perf win with a `FileCheck`-style codegen regression test in `src/*_tests.blood`.
6. **Compute Lock Discipline (`~/.local/bin/with-compute-lock`):**
   - `--shared`: builds, `blood test`, diff fuzzing, Z3 SMT, 3-stage self-host.
   - `--exclusive`: timing benchmarks (`macro_bench.py`, `holdout_bench.py`) and `/usr/bin/sample`.
   - **No lock:** `claude`/`codex` LLM calls, `git push`, file edits.
7. **Strict Orchestrator Discipline (see [AGENTS.md](../AGENTS.md)):** Keep the main conversation clean — delegate profiling/disassembly (`research`), coding/tests/benchmarks (`self`), soundness audits (`claude -p --model opus --effort high --no-session-persistence --tools=`), and wave design advice in parallel to **Fable** (`claude -p --model fable --effort high --no-session-persistence --tools=`) and **Astra** (`codex exec -m gpt-6.3-astra -s read-only -c 'approval_policy="never"' -c 'model_reasoning_effort="high"' --ephemeral`). Flag any `claude`/`codex` auth error to the user immediately rather than skipping.

---

## 5. Exact Wave K Starting Playbook

### Step 1: Clean Post-J3-2 Baseline Confirmation
Verify clean uncontended M4 wall time (`~4.04 s`) & per-app ratios (under `--exclusive`, using cached clang baselines):
```sh
export PATH="$HOME/.blood/bin:$PATH"
~/.local/bin/with-compute-lock --shared -- blood build --release -o /tmp/oxo
~/.local/bin/with-compute-lock --exclusive -- python3 bench/macro_bench.py --oxo /tmp/oxo --skip-clang-build --runs 5 --jobs 6 --record --label wave-j3-2-clean
```
*(If wall time & ratios beat the contended `4.79 s` run, regenerate `docs/assets/macro_bench.png` via `uv run --with matplotlib python3 bench/render_charts.py` and refresh `README.md`.)*

### Step 2: Fresh Post-J3 Profiles & Side-by-Side Disassembly (via `research` subagent)
Run `/usr/bin/sample` (under `--exclusive`) + `xcrun llvm-objdump -d` side-by-side against `clang -flto=thin` across the **5 remaining lagging macro apps** (`bsqlite`, `oxozone`, `compress`, `bjq`, `bawk2` — **never** holdout apps!):
- **`bsqlite` (`~1.40×` vs thin — #1 log-gap contributor!):** Profile post-J3 hot functions (`eval_partition`, `project`, `win_push_row`, `eval_one_window`, `finish_groups`, `range_scan`, `group_by`). Break down surviving `[sp]` traffic into **aggregate stack slots vs. regalloc spills vs. call-saves**, inspect missed consumer-driven aggregate projections / specialization, and measure cold landing-pad I-cache bloat.
- **`oxozone` (`~1.30×` vs thin):** Inspect `compact_func`, `build_cfg` (J1-1 promoted `202 → 5` slots to SSA, which now spill across calls!), `allocate_func_with_opts`, `run_dom_gvn_peephole_forward`, `opt_compute_cold_blocks`, `build_ptr_decomp`.
- **`compress` (`~1.22×` vs thin):** Focus on `gzip.encode.*` (`1.48×–1.61×`: `plan_run_long`, `plan_run_both_4`, `cut_weigh` NEON idiom, `deflate_planned`) and `zstd.encode` (`1.09×–1.15×`).
- **`bjq` (`~1.09–1.17×`) & `bawk2` (`~1.09–1.18×`):** Inspect `Framer.scan_step` (497-block loop exceeding Wave J3-1's 256-block region-splitting cap), `walk_trie` cold slow-path tail-merging, `bawk2_csv` `vm_exec_loop` dispatch-arm region splitting, and `parse_awk_num_bytes` STLF / shrink-wrapping.

### Step 3: Parallel Fable + Astra Wave K Synthesis
Supply the fresh post-J3 profiles & side-by-side disassembly to **Fable** and **Astra** in parallel to rank and sequence the highest-ROI **Wave K** structural levers:
1. **IR stack-slot lifetime coloring** (`parse_inst` 23 KB, `eval_partition` 5.9 KB, `eval_stage_limited` 9.9 KB frames).
2. **Extended aggregate projection / consumer specialization & cold landing-pad outlining** (targeting `bsqlite` `[sp]` traffic & I-cache).
3. **Dispatch-arm region splitting** (`vm_exec_loop`, `emit_block`, `eval_partition`) + lifting/adapting loop-region block cap (`Framer.scan_step`).
4. **Shrink-wrapping** for fast-path leaf + cold slow-path functions (`parse_awk_num_bytes`, `walk_trie`, drop/bounds fast paths).
5. **Hot/cold code placement (`__TEXT,__text_cold`)** in `macho_exe.blood` for 5–7 MB binaries (`bsqlite`, `bgrep`, `bjq`).
6. **Oracle-gated Q10 ML regalloc eviction / gray-zone inlining policy:** Only invest in training/embedding a new Q10 MLP if an oracle study first proves **`>= 1–2%`** real headroom after structural wins above.

### Step 4: Standard Per-Wave Verification Gate (Before Every Commit & Push)
```sh
export PATH="$HOME/.blood/bin:$PATH"
~/.local/bin/with-compute-lock --shared -- sh -c 'blood check && blood test --release --engine native && blood build --release -o /tmp/oxo'
~/.local/bin/with-compute-lock --shared -- python3 fuzz/diff_fuzz.py --oxo /tmp/oxo --modes all --seeds 40 --jobs 8 --check-corpus
~/.local/bin/with-compute-lock --shared -- python3 fuzz/z3_tv.py --oxo /tmp/oxo --seeds 80 --vec-seeds 25 --self-test
# + 3-stage bit-exact --batch --lto thin --direct-exe --verify-alloc self-host + codesign --verify --strict
~/.local/bin/with-compute-lock --exclusive -- python3 bench/macro_bench.py --oxo /tmp/oxo --skip-clang-build --runs 5 --jobs 6 --record
~/.local/bin/with-compute-lock --exclusive -- python3 bench/holdout_bench.py --oxo /tmp/oxo --skip-clang-build --runs 5 --jobs 6 --record
```
Loop: **profile → Fable+Astra → wave → Opus audit → full gates → chart/README update (if improved) → `git push origin master`** until `<= 1.00×` vs. `clang -flto=thin`!
