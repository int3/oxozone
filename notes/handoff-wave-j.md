# Wave J+ Handoff & Full Project Context (Self-Contained)

**Prepared:** 2026-12-29  
**Purpose:** Everything a fresh agent on a new machine (e.g., Apple M4 Mac mini, 16 GB RAM) needs to pick up Oxozone (`oxo`) and drive it autonomously to **`<= 1.00×` vs. `clang -O3`** on the 6-app real-world Blood macro suite without needing any external wiki or prior chat history.

---

## 1. Motivation, Core Thesis, & Landscape Context

As LLM inference gets faster, compilation and verification latency increasingly bottlenecks agentic coding loops. Traditional optimizing toolchains like LLVM pay heavy compile-time cost in **human-modularity abstractions**: stacked IRs (`LLVM IR → SelectionDAG/MachineIR → MCInst`), 80–120 sequential passes over pointer-heavy object graphs, and separate translation-unit / `.o` / linker boundaries.

- **What cannot be eliminated:** Global optimizations (LICM, liveness/register allocation, DSE, loop fixpoints) depend on backward dataflow or cyclic equations, so pure zero-IR streaming cannot achieve `-O3`.
- **Oxozone's thesis:** Drop the modular abstraction tax and target 1–2 concrete machine architectures (`arm64-apple-darwin` first) using **one flat, index-based SoA SSA IR (`OxoIR`)**, a small number of fused macro-passes, zero-bitcode whole-program ThinLTO, a closed-world zero-`ld` Mach-O executable linker, and deterministic pure-integer ML-guided policies.
- **Why Blood's LLVM IR subset is North Star #1:** Blood `0.0.26` already lowers its ABI, drop glue, runtime cells, and FFI into a clean, EH-free ~51-opcode LLVM IR subset with hoisted `entry_alloca:` blocks, `fastcc` internal calls, and pre-proved attributes (`memory(...)`, `noalias`, `dereferenceable(N)`, `!range`, `cold`). Targeting it gives instant real-world validation on 785-shard Blood applications and apples-to-apples comparisons against `clang -O3` / `clang -flto=thin` on identical `.ll` inputs, while keeping a frozen 5-interface pre-`BIR` seam (`OxoModule → ResolvedProgram → OptimizationPlan → CompiledUnit → LinkPlan`).
- **Vertical-integration boundary (explicit user directive):** Do **not** spend time on lower-level backend hacks that merely recover information needlessly lost by a frontend and clearly belong in a higher-level IR (like Blood `BIR`). Invest in genuine backend, closed-world whole-program LTO/ABI/projection, register allocation, AArch64 codegen, and deterministic ML-guided optimization levers.
- **Prior art benchmarked against conceptually:** Copy-and-Patch (Xu & Kjolstad 2021), TPDE (Engelke & Schwarz 2024–2025), FTLC (Dec 2026), Blood (`anomalyco/blood`), Rattle (`anthropics/rattle`), Click & Cooper (1995), Lerner-Grove-Chambers (2002), Braun et al. (2013), Wimmer & Mössenböck (2005), ThinLTO (2017), MLGO (2021), Alive2 (2021). Full links in [README.md](../README.md).

---

## 2. Current Verified State (Rung 6 End, Measured on Laptop)

See [rung6-report.md](rung6-report.md) and [notes/README.md](README.md) for full details.

- **Compiled-Program Runtime Quality (laptop, 5-run median, 6/6 EXACT):**
  - **6-App Blood Macro Suite (785 shards, `oxo --lto thin`):** **`1.25×` vs. `clang -O3`** / **`1.28×` vs. `clang -flto=thin`**
    - `bgrep` (160 shards): **`1.07×`** (`25.28 ms` vs `23.66 ms` O3 / `23.06 ms` thin)
    - `bjq` (150 shards): **`1.14×`** (`40.98 ms` vs `35.87 ms` O3 / `35.22 ms` thin)
    - `bawk2` (118 shards): **`1.26×`** (`42.63 ms` vs `33.86 ms` O3 / `32.62 ms` thin — `csv 1.25×`, `tsv 1.29×`)
    - `oxozone` (101 shards): **`1.31×`** (`145.02 ms` vs `110.97 ms` O3 / `108.54 ms` thin)
    - `compress` (46 shards): **`1.34×`** (`28.59 ms` vs `21.28 ms` O3 / `21.68 ms` thin — `zstd.dec 1.10×`, `zstd.enc 1.18×`, `gzip.enc.bin 1.57×`, **`brotli.dec.text 6.09×`!**)
    - `bsqlite` (210 shards): **`1.40×`** (`58.14 ms` vs `41.55 ms` O3 / `39.01 ms` thin — `group_by 1.65×`, `range_scan 1.51×`, `win_* 1.38×–1.46×`)
  - **Canonical `bench/bench.py`:** `1.050×` compute geomean (8), `1.25×` `selfhost`, `1.070×` all-9 geomean.
- **Compile + Link Wall Time (laptop, 8 workers, 785 shards):**
  - `oxo --lto off`: **`3.38 s` (`10.24×` vs `clang -O3`)**
  - `oxo --lto thin`: **`3.90 s` (`8.81×` vs `clang -O3` / `11.23×` vs `clang -flto=thin`)**
- **Correctness Gates (all green, post-`ozo -> oxo` rename verified):**
  - `196/196` native tests (`blood check && blood test --release --engine native`)
  - `200/200` 5-mode dual-poisoned diff fuzz (`--verify-alloc` + `--stress-regs 6` + `153/153` corpus coverage)
  - `157/159` Z3 SMT proofs (`0` counterexamples, `19/19` negative mutation self-tests caught)
  - 140-shard 3-stage bit-exact signed self-host (`codesign --verify --strict` OK)
- **Naming convention:** Renamed `ozo` → `oxo` (CLI binary, modes `oxo_off`/`oxo_thin`, flags `--oxo`) and `OzoIR` → `OxoIR` (and all other `Ozo*`/`ozo*` identifiers) while preserving `Oxozone`/`oxozone` as the project/package/namespace name. Historical lines in `runs/*.jsonl` keep their original `ozo_*` keys.

---

## 3. First-Run Checklist on Mac Mini (Apple M4, 10 cores, 16 GB RAM)

Do **not** blindly rely on laptop timings — re-establish local baselines and re-profile on the Mac mini first (via subagents!):

1. **Toolchain check & install (if missing):**
   - **Blood `v0.0.26`:** Install via Blood's official installer (`~/.blood/bin/blood`), put `export PATH="$HOME/.blood/bin:$PATH"` in shell commands, verify `blood --version`.
   - **Python deps (`z3-solver`, `numpy`):** Install via `uv` or `pip` so `fuzz/z3_tv.py` and `ml/train_branch_mlp.py` run cleanly.
   - **Xcode / CLT tools:** Verify `clang --version`, `xcrun llvm-objdump --version` (or `/Applications/Xcode.app/.../llvm-objdump`), and `/usr/bin/sample`.
2. **Build & smoke-verify locally:**
   - `blood check && blood test --release --engine native`
   - `blood build --release -o /tmp/oxo`
   - Run `fuzz/z3_tv.py` and `fuzz/diff_fuzz.py` smoke checks.
3. **Establish fresh Mac mini baselines (watch 16 GB RAM!):**
   - Run `python3 bench/bench.py --oxo /tmp/oxo --include-selfhost --runs 5 --record --label mini-baseline`
   - Run `python3 bench/macro_bench.py --oxo /tmp/oxo --runs 5 --jobs 6 --record --label mini-baseline` (note: first run fetches/generates the 785 `.ll` shards in `bench/.cache/` and builds fresh local `clang_o3` / `clang_thin` baselines; test `--jobs 6` vs `--jobs 8` on 16 GB RAM so parallel `clang` / `oxo` workers never swap!).
4. **Re-profile on Mac mini (via `research` subagent) before coding Wave J:**
   - Confirm the laptop smoking guns below still dominate on Apple M4, AND complete the remaining ~30% profiling (especially `bsqlite`, `bawk2`, `bjq`, and `dict_step_inline`'s IR).
   - Send the fresh M4 profiles + disassembly to **Fable** and **Astra** in parallel to finalize the Wave J/K sequence toward **`<= 1.00×`**.

---

## 4. Concrete Wave J Smoking Guns Already Found (Laptop `8915443` Disassembly)

These are verified root causes observed directly in `llvm-objdump -d` and IR on the laptop — re-verify on the Mac mini and expect massive movement from fixing them:

### Smoking Gun 1 (HUGE — Cross-App): `weak_odr` Treated as Interposable (`lto_thin.blood:1572`)
- **Finding:** `lto_thin.blood` sets `let is_weak = f.linkage == Linkage.WeakOdr` and blocks `is_weak` functions from pre-optimization, MoveInline, ThinLTO inlining, transitive leaf inlining, closed-world ABI contracts, `desc_ro_nocap`, and purity/nounwind propagation.
- **Impact:** **100% of Blood's `alwaysinline` drop glue** (`__blood_drop_t_Str`, `__blood_drop_t_*`: `892` `weak_odr` + `3,172` `linkonce_odr` in `bsqlite`; `221` `weak_odr` in `oxozone`) is marked `weak_odr hidden ... alwaysinline`! Blocking them leaves **`37,390` drop calls vs `14,142` in `clang_thin`** (`bsqlite`: `17,858` vs `5,857`; `oxozone::parse_inst`: `358` calls to `__blood_drop_t_Str` vs `0` in clang!). Worse: passing `&local_slot` to an uninlined drop call **makes the slot escape and kills SROA** on local `Str`/`Vec`/`Option`/struct variables across every app!
- **Fix:** Split non-ODR `Linkage.Weak` / `Linkage.Linkonce` (truly interposable) from ODR-safe `Linkage.WeakOdr` / `Linkage.LinkonceOdr` in `ir.blood` + `llvm_parse.blood` + `lto_thin.blood` + `opt_mid.blood`. Only non-ODR `Weak`/`Linkonce` (not `WeakOdr`/`LinkonceOdr`) are interposable! Also verify `opt_mid.blood` intra-shard inlining allows `WeakOdr`/`LinkonceOdr` `alwaysinline`.

### Smoking Gun 2 (HUGE — Cross-App I-Cache & Size): Unshared Multi-`ret` Epilogues
- **Finding:** Every `Ret` block emits a full callee-saved register restore + stack teardown sequence (`10–14` insns). Across all 6 apps, `oxo_thin` emits **`2×–3.1×` more `ret` instructions** than `clang_thin`:
  - `bsqlite`: **`22,523` vs `7,171` (`3.14×`)** (~15,350 duplicated epilogues ≈ 700 KB of dead I-cache bloat!)
  - `bjq`: `11,738` vs `4,144`; `bgrep`: `10,804` vs `4,368`; `bawk2`: `7,261` vs `3,242`; `oxozone`: `5,161` vs `2,420` (`parse_inst` alone duplicates a 14-insn callee-save epilogue **263 times**!).
- **Fix:** When a function has `>= 2` `Ret` blocks and non-trivial epilogue (`>= 2` callee-saved regs or frame teardown `>= 4` insns), emit ONE shared epilogue block and have non-fallthrough `Ret` blocks set return registers and branch (`b .epilogue`) to it (keep 0-cost single-insn `ret` when frameless leaf).

### Smoking Gun 3 (HUGE — `brotli.decode.text` `6.09×`!): `brotli::dict_step_inline` `240 KB` Stack Frame
- **Finding:** `brotli::dict_step_inline` allocates `sub sp, sp, #0x3c, lsl #12; sub sp, sp, #0x300` (**246 KB stack frame**) in `oxo_thin` vs **0 KB** in `clang_thin`!
- **Suspected root cause (verify in IR first!):** Copying a read-only constant global (e.g., the 122 KB Brotli static dictionary) into a local `alloca` via `memcpy`, where the local `alloca` is only ever read (never mutated). Forwarding read-only `memcpy(local_alloca, @const_global, N)` directly to `@const_global` + deleting the dead local `alloca` should collapse `brotli.decode.text` from `6.09×` right down toward `~1.0×`!

### Smoking Gun 4 (HUGE — `oxozone`, `compress/gzip`, `bsqlite`): Missing `dereferenceable(N)` & `noalias` Propagation
- **Finding:** Blood emits `ptr noalias nonnull readonly align 8 dereferenceable(N)` on struct pointer parameters, and `llvm_parse.blood` currently discards `dereferenceable(N)` and `noalias` on params.
- **Concrete victims:**
  - `oxozone::starts_with_kw` (hot byte loop): reloads `[x0, #0x528]` and `[x0, #0x530]` every iteration because `run_licm` can't prove `[x0 + 0x528]` is dereferenceable.
  - `compress::deflate::plan_run_both_4` (`gzip.encode.binary` `1.57×`): `oxo_thin` has `435` insns / `18` calls / `34` traps vs `clang_thin` `357` insns / `2` calls / `0` traps! Its 259-iteration zeroing loop reloads `[x20]`/`[x20, #8]` and runs `__blood_trap_bounds` every iteration because stores through the loaded slice pointer clobber `REGION_GLOBAL` — with `arg_noalias_mask` + `arg_deref_bytes`, `[x20]`/`[x20, #8]` hoist out, Wave H2 relational BCE kills all 17 loop traps, and `run_memset_idiom` lowers the loop to `_memset`/`stp xzr`!
  - Also check why 4×-unrolled zeroing loops in `brotli::decode_meta_single_full` (`2176B` and `16384B`!) and `huff_scratch_new` missed `run_memset_idiom` (and why they zero a temp stack buffer only to immediately `memcpy` it to the destination!).

### Smoking Gun 5 (Medium-High — `oxozone` & `bsqlite`): Darwin `_tlv_get_addr` Preserve-All CC
- On `arm64-apple-darwin`, `_tlv_get_addr` preserves **all** registers except `X0` (and NZCV). Currently `Op.TlsAddr` is treated as clobbering caller-saved registers, causing needless spills around TLS lookups in `oxozone` and `bsqlite`.

### Smoking Gun 6 (High — `bsqlite` & `brotli`): Tiny/Hot Inlining + Branchless Small-Switch Folding
- `bsqlite::apply_dir` (`inlinehint`, 27 IR lines, #2 hottest in `bsqlite` on laptop) was NOT inlined (`apply_dir` calls `flip_ord`, a 3-case mapping `0->2, 1->1, 2->0` — branchless `2 - ord`!).
- `bsqlite::project_deferred` (`1,177` insns vs `0` in clang), `eval_proj_col`, `brotli::load_prev2` (`53` insns, called inside `decode_fast_utf8` loop!), `brotli::take` (`57` insns), `brotli::decode_chunk` (`767` insns vs `0` in clang) were not inlined.
- Folding small dense constant `Switch` mappings to branchless arithmetic/`csel`/`.rodata` lookup tables cleans up enum/ord helpers across `bsqlite` and `oxozone`.

### Smoking Gun 7 (High — Multi-App `[sp]` Traffic `1.4×–1.8×`): Multi-Level Loop & Dispatch-Arm Region Splitting + Deterministic ML Policies
- Wave H3c region splitting only handled innermost loops with 0 sub-loops, `<= 64` blocks, and `<= 4` promoted GPRs — skipping real macro hot loops (`bsqlite::eval_partition` `2,163` vs `1,281` `[sp]`, `resume_range_cursor` `231` vs `87`, `bawk2::vm_exec_loop` / `vm_exec_builtin` `539` vs `189` / `vm_exec_sub_op` `523` vs `184` / `teddy_walk` `542` vs `178`, `oxozone::compact_func` / `emit_block`).
- **ML-guided opportunities (building on proven `ml_policy.blood` Q10 MLP + 6-fold LOAO-CV):**
  1. **Deterministic Q10 Regalloc Eviction MLP** (MLGO's #2 production win) using dynamic loop weights and `verify_alloc` safety net.
  2. **Outcome-Driven / Q10 ML ThinLTO Inlining Policy** trained on real post-codegen deltas (`Δspills`, `Δhot_insns`, `Δcalls`, `Δframe`) on gray-zone edges across all 6 apps with strict 6-fold LOAO-CV.

### Smoking Gun 8 (Compile-Speed Bank + Layout/Codegen Polish)
- **Lazy `available_externally` parsing:** 87.3 MB (20.3%, 35,848 defs) of the 785-shard corpus are `available_externally` bodies parsed into `OxoIR` and immediately discarded in `lto_thin.blood`. Skipping them lazily reclaims ~15–20% compile wall time so aggressive `<= 1.00×` passes stay `>= 9–10×` faster than `clang -O3`.
- **Adjacent-field `LDP`/`STP` pairing** in `codegen_a64.blood`.
- **Cold-code outlining (`__TEXT,__text_cold` / hot call-graph clustering in `macho_exe.blood`)** for 5–7 MB binaries like `bsqlite`, `bgrep`, `bjq`.

---

## 5. Remaining Profiling Needed Before Wave J Execution (~30%)

Have a `research` subagent run these on the Mac mini after `mini-baseline` completes:
1. Inspect `brotli::dict_step_inline` IR to confirm the exact cause of the `240 KB` frame.
2. CPU-sample (`sample` / `llvm-objdump -d`) `bsqlite`, `bawk2`, `bjq`, `oxozone`, and `compress` on the M4 Mac mini.
3. Check why `oxozone` `parse` is `44.8 ms` vs `26.2 ms` (`1.71×` on laptop) beyond `__blood_drop_t_Str` + shared epilogues + `starts_with_kw` `dereferenceable(N)`.
4. Feed the full M4 profile summary into parallel **Fable** and **Astra** consultations, then execute Waves J0, J1, J2, ... until the 6-app macro geomean hits **`<= 1.00×` vs `clang -O3`**!
