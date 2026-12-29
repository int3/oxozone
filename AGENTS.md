# Oxozone

Ultra-fast `-O3`-class optimizing compiler backend written in Blood (`0.0.26`), targeting AArch64 macOS first and Blood's emitted LLVM IR subset as North Star #1.

Read [docs/spec.md](docs/spec.md), [docs/linking-lto-spec.md](docs/linking-lto-spec.md), [notes/README.md](notes/README.md), and [runs/index.jsonl](runs/index.jsonl) / [runs/macro_index.jsonl](runs/macro_index.jsonl) at session start. Keep this file tight (<120 lines); put deep analyses and rung reports in `notes/`.

## Repo Layout

```text
oxozone/
├── ir.blood              # Flat SoA OzoIR data model, fail-closed verifier, exact IR dump
├── llvm_parse.blood      # Zero-alloc LLVM IR parser & legalizer (i128, V256/V512->NxV128)
├── opt_mid.blood         # Vector SROA/mem2reg, copy forwarding, Click-Cooper, KnownBits, loops
├── lto_thin.blood        # Zero-bitcode ThinLTO: binding edges, contracts, agg projection, plan gate
├── ml_policy.blood       # Deterministic pure-integer Q10 neural branch-hotness MLP ("Zero-Profile PGO")
├── codegen_a64.blood     # TPDE-style 2-sweep AArch64 backend, loop-region splitting, verify_alloc
├── aarch64_enc.blood     # Pure Armv8.2/LSE/NEON/SHA-256 AArch64 instruction encoder
├── compiled_unit.blood   # Frozen pre-BIR CompiledUnit atoms & relocations
├── macho.blood           # Relocatable ARM64 Mach-O .o emitter
├── macho_exe.blood       # Zero-ld closed-world ARM64 MH_EXECUTE linker + ad-hoc codesign
├── batch.blood           # In-process parallel fork batch driver
├── main.blood            # CLI driver (`-c`, `--batch`, `--lto thin`, `--direct-exe`, `--verify-alloc`, `--stress-regs`, `--ml-branch`)
├── *_tests.blood         # Unit, FileCheck-style codegen, interpreter, and clang-diff suites
├── ml/                   # Branch profiler runtime, 6-fold LOAO-CV trainer, weights & CV report
├── bench/                # bench.py (compute+selfhost) & macro_bench.py (6 Blood apps, 785 shards)
├── fuzz/                 # diff_fuzz.py (5-mode dual-poisoned) & z3_tv.py (scalar/V128/bounds/loop SMT)
├── notes/                # Chronological rung index (notes/README.md) & disassembly reports
├── runs/                 # Append-only index.jsonl & macro_index.jsonl ledgers
└── docs/                 # spec.md & linking-lto-spec.md
```

## Workflow & Gates

- Read `~/.blood/toolchains/v0.0.26/share/skill/SKILL.md` before writing `.blood` code; ensure `~/.blood/bin` is on `PATH`.
- **Inner loop:** `blood test`
- **Finish gate:** `blood check && blood test --release --engine native`
- **Fuzz & SMT gate (after optimizer/codegen/LTO changes):**
  - `python3 fuzz/diff_fuzz.py --oxozone /tmp/oxozone --modes all --seeds 40 --jobs 8 --check-corpus`
  - `python3 fuzz/z3_tv.py --oxozone /tmp/oxozone --seeds 80 --vec-seeds 25 --self-test`
- **Self-host gate:** 3-stage bit-exact `--batch --lto thin --direct-exe` self-host (`Stage 1 == Stage 2 == Stage 3`, `codesign --verify --strict`).
- **Benchmark gates:** `python3 bench/bench.py --oxozone /tmp/oxozone --include-selfhost --runs 5 --record` and `python3 bench/macro_bench.py --oxozone /tmp/oxozone --runs 5 --record`.

## Verification & Optimization Discipline

- **Close every escaped bug class mechanically:** Whenever a bug escapes our harnesses (caught by Opus, self-hosting, or real Blood apps), do not stop at a point unit test — extend `func_verify_detail`, `fuzz/diff_fuzz.py` (with dual `0x55`/`0xAA` poisoning), and/or `fuzz/z3_tv.py` so that the entire bug class is caught automatically going forward.
- **Lock in codegen wins:** Whenever a missed optimization is closed, add a lightweight `FileCheck`-style codegen/IR regression test (`*_tests.blood`) asserting the expected instruction pattern / spill count / frame size so it cannot silently regress.
- **Identical `.ll` inputs & exact parity first:** Always compare against `clang -O3` / `clang -flto=thin` on identical `.ll` inputs, verify 100% checksum/stdout parity before timing, and keep **Compiled-Program Runtime Quality** visually separated from **Compile+Link Speed**.
- **Disassemble before optimizing:** Never guess why runtime lags `-O3`. Profile with `/usr/bin/sample` and inspect `llvm-objdump -d` side-by-side against `clang -O3`, recording root causes and ablations in `notes/` and `runs/`.

## Model Roles

Each model has a distinct role — follow only the instructions for the model you are:

- **Primary agent (Neon):** Orchestrates architecture, benchmarks, subagent implementation, and consultations below.
  - **Opus spot-check (`claude -p --model opus --effort high --no-session-persistence --tools=`):** Audit substantive compiler passes (optimizer soundness, regalloc/liveness, ABI, LTO, Mach-O) for subtle miscompilation bugs.
  - **Fable & Astra advisors:** Consult on hard optimization/regalloc/architecture trade-offs by presenting concrete profiles, disassembly, and measured bottlenecks first.
- **Reviewer (Opus):** Audit the supplied code/diff directly for soundness, miscompiles, and edge cases. Do not invoke `claude` or `codex` CLIs.
- **Advisor (Fable / Astra):** Analyze the supplied disassembly/metrics directly and return concrete engineering recommendations. Do not invoke `claude` or `codex` CLIs.
