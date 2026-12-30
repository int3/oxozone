# Oxozone (`oxo`)

Ultra-fast `-O3`-class optimizing compiler backend written in Blood (`0.0.26`), targeting AArch64 macOS first and Blood's emitted LLVM IR subset as North Star #1.

Read [notes/handoff-wave-k.md](notes/handoff-wave-k.md), [notes/README.md](notes/README.md), [docs/spec.md](docs/spec.md), and [docs/linking-lto-spec.md](docs/linking-lto-spec.md) at session start. Keep this file tight (<120 lines); put deep analyses, rung reports, and wave plans in `notes/`.

## North Star & Scope

- **Runtime North Star:** **`<= 1.00×` compiled-program runtime geomean vs. `clang -flto=thin`** (apples-to-apples ThinLTO vs. ThinLTO) across the 6-app real-world Blood macro suite (`bsqlite`, `bgrep`, `bjq`, `bawk2`, `oxozone`, `compress` — 824 `.ll` shards, 100% exact stdout/checksum parity) while staying **vastly faster to compile & link** (`>= 7×–9×` faster than `clang -flto=thin`) and preserving 3-stage bit-exact self-hosting.
- **No premature stops:** During an autonomous `/goal` run, treat **`<= 1.00×`** (not an intermediate wave count or `1.05×`) as the exit condition — keep looping profile → advisor review → wave → Opus audit → verify → benchmark → `git push` until `<= 1.00×` is achieved or a verified, data-backed structural floor is reached.
- **Vertical-integration principle:** Do NOT spend time on lower-level recovery hacks that belong in a higher-level IR (like Blood `BIR`). Lean into genuinely backend, whole-program closed-world LTO/ABI/projection, register allocation, AArch64 codegen, and deterministic ML-guided optimization levers (pure-integer Q10 MLPs or GPU-trained policies whose inference stays bit-exact and dependency-free).
- **Untouched holdouts & host baselines:** Always re-run baselines and CPU profiles on the current host before planning waves. Validate out-of-distribution generalization at wave checkpoints via `bench/holdout_bench.py` (`bsort`, `bdiff`, `bmd`, `btoml`, 234 shards) — **NEVER profile, disassemble, or tune heuristics against the holdout apps!**

## Repo Layout

```text
oxozone/
├── package.blood             # Blood 0.0.26 package manifest (`src: "src"`, entry `oxozone.main`)
├── src/
│   ├── ir.blood              # Flat SoA OxoIR data model, fail-closed verifier, exact IR dump
│   ├── llvm_parse.blood      # Zero-alloc LLVM IR parser & legalizer (i128, V256/V512->NxV128)
│   ├── opt_mid.blood         # Vector SROA/mem2reg, copy forwarding, Click-Cooper, KnownBits, loops
│   ├── lto_thin.blood        # Zero-bitcode ThinLTO: binding edges, contracts, agg projection, plan gate
│   ├── ml_policy.blood       # Deterministic pure-integer Q10 neural policies ("Zero-Profile PGO")
│   ├── codegen_a64.blood     # TPDE-style 2-sweep AArch64 backend, loop-region splitting, verify_alloc
│   ├── aarch64_enc.blood     # Pure Armv8.2/LSE/NEON/SHA-256 AArch64 instruction encoder
│   ├── compiled_unit.blood   # Frozen pre-BIR CompiledUnit atoms & relocations
│   ├── macho.blood           # Relocatable ARM64 Mach-O .o emitter
│   ├── macho_exe.blood       # Zero-ld closed-world ARM64 MH_EXECUTE linker + ad-hoc codesign
│   ├── batch.blood           # In-process parallel fork batch driver
│   ├── main.blood            # `oxo` CLI driver (`-c`, `--batch`, `--lto thin`, `--direct-exe`, `--verify-alloc`, `--stress-regs`, `--ml-branch`)
│   └── *_tests.blood         # Unit, FileCheck-style codegen, interpreter, and clang-diff suites
├── ml/                       # Branch profiler runtime, 6-fold LOAO-CV trainer, weights & CV report
├── bench/                    # macro_bench.py (6 apps, 824 shards), holdout_bench.py (4 apps, 234 shards), render_charts.py
├── fuzz/                     # diff_fuzz.py (5-mode dual-poisoned) & z3_tv.py (scalar/V128/bounds/loop SMT)
├── notes/                    # Chronological rung index (notes/README.md), rung reports, Wave K handoff
├── runs/                     # Append-only index.jsonl, macro_index.jsonl, & holdout_index.jsonl ledgers
└── docs/                     # spec.md, linking-lto-spec.md, assets/ (logo.png & ThinLTO benchmark PNGs)
```

## Records & Reports

- **Internal engineering logs & ledgers:** [notes/README.md](notes/README.md), [notes/handoff-wave-k.md](notes/handoff-wave-k.md), [notes/rung3-report.md](notes/rung3-report.md)–[notes/rung6-report.md](notes/rung6-report.md), [ml/loao_cv_report.txt](ml/loao_cv_report.txt), [runs/macro_index.jsonl](runs/macro_index.jsonl), and [runs/holdout_index.jsonl](runs/holdout_index.jsonl).
- **README & GitHub discipline:** Keep [README.md](README.md) focused on the logo + **only** the two ThinLTO-only real-world charts (`docs/assets/macro_bench.png`, `docs/assets/holdout_bench.png`, regenerated via `uv run --with matplotlib python3 bench/render_charts.py`) — no microbenchmarks or non-ThinLTO `clang -O3` bars. Run `git push origin master` after every completed, Opus-audited wave commit.

## Workflow & Gates

- Read `~/.blood/toolchains/v0.0.26/share/skill/SKILL.md` before writing `.blood` code; ensure `~/.blood/bin` is on `PATH`.
- **Compute lock discipline:** Run builds/tests/fuzzing under `~/.local/bin/with-compute-lock --shared -- ...` and timing benchmarks under `~/.local/bin/with-compute-lock --exclusive -- ...` (never hold locks across LLM/network calls).
- **Build binary:** `blood build --release -o /tmp/oxo`
- **Inner loop:** `blood test`
- **Finish gate:** `blood check && blood test --release --engine native`
- **Fuzz & SMT gate (after optimizer/codegen/LTO changes):**
  - `python3 fuzz/diff_fuzz.py --oxo /tmp/oxo --modes all --seeds 40 --jobs 8 --check-corpus`
  - `python3 fuzz/z3_tv.py --oxo /tmp/oxo --seeds 80 --vec-seeds 25 --self-test`
- **Self-host gate:** 3-stage bit-exact `--batch --lto thin --direct-exe` self-host (`Stage 1 == Stage 2 == Stage 3`, `codesign --verify --strict`).
- **Benchmark gates:** `python3 bench/macro_bench.py --oxo /tmp/oxo --runs 5 --jobs 6 --record` and (at wave checkpoints) `python3 bench/holdout_bench.py --oxo /tmp/oxo --runs 5 --jobs 6 --record` (add `--skip-clang-build` when cached baselines exist).

## Verification & Optimization Discipline

- **Close every escaped bug class mechanically:** Whenever a bug escapes our harnesses (caught by Opus, self-hosting, or real Blood apps), do not stop at a point unit test — systematically extend `func_verify_detail`, `verify_alloc`, `verify_cc_contract_machine_code`, `fuzz/diff_fuzz.py` (with dual `0x55`/`0xAA` poisoning), and/or `fuzz/z3_tv.py` so the entire bug class is caught automatically going forward.
- **Lock in codegen wins:** Whenever a missed optimization is closed, add a lightweight `FileCheck`-style codegen/IR regression test (`src/*_tests.blood`) asserting the expected instruction pattern / spill count / frame size so it cannot silently regress.
- **Identical `.ll` inputs & exact parity first:** Always compare against `clang -O3` / `clang -flto=thin` on identical `.ll` inputs, verify 100% checksum/stdout parity before timing, and keep **Compiled-Program Runtime Quality** visually separated from **Compile+Link Speed**.
- **Disassemble before optimizing:** Never guess why runtime lags `clang -flto=thin`. Profile with `/usr/bin/sample` and inspect `llvm-objdump -d` side-by-side against `clang -flto=thin` (via a subagent, on macro apps only), recording root causes and ablations in `notes/` and `runs/`.

## Model Roles (Strict Orchestrator Discipline)

Each model has a distinct role — follow only the instructions for the model you are:

- **Primary agent (Neon — Orchestrator ONLY):** Keep the main conversation clean for strategy, wave planning, advisor synthesis, and Opus audit tracking. **Delegate ALL profiling, disassembly sweeps, file editing, test runs, and benchmark runs to subagents** (`research` for read-only profiling/analysis, `self` for coding/verification/benchmarking). Never bloat the main context with raw disassembly or long build logs.
  - **Opus spot-check:** Invoke via `claude -p --model opus --effort high --no-session-persistence --tools=` on every substantive compiler pass (optimizer soundness, regalloc/liveness, ABI, LTO, Mach-O) to catch subtle miscompilations.
  - **Fable & Astra advisors:** Invoke **Fable** via `claude -p --model fable --effort high --no-session-persistence --tools=` and **Astra** via `codex exec -m gpt-6.3-astra -s read-only -c 'approval_policy="never"' -c 'model_reasoning_effort="high"' --ephemeral` when planning waves or tackling hard optimization/regalloc/ML trade-offs, always supplying fresh local profiles and side-by-side disassembly first.
  - **Auth errors:** If `claude` or `codex` fails due to token refresh or auth errors, flag it to the user rather than silently skipping the review or consultation.
- **Reviewer (Opus):** Audit the supplied code/diff directly for soundness, miscompiles, and edge cases. Do not invoke `claude` or `codex` CLIs.
- **Advisor (Fable / Astra):** Analyze the supplied disassembly/metrics directly and return concrete engineering recommendations. Do not invoke `claude` or `codex` CLIs.
