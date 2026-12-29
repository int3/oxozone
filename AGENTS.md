# Oxozone

Ultra-fast `-O3`-class optimizing compiler backend written in Blood (`0.0.26`), targeting AArch64 macOS first and Blood's emitted LLVM IR subset as North Star #1.

Read [docs/spec.md](docs/spec.md), [notes/README.md](notes/README.md), and [runs/index.jsonl](runs/index.jsonl) at session start. Keep this file tight (<120 lines); put deep analyses and rung reports in `notes/`.

## Repo Layout

```text
oxozone/
├── ir.blood              # Flat SoA OzoIR data model, verifier, dump
├── llvm_parse.blood      # Zero-alloc LLVM IR text parser & adapter (~108 MB/s)
├── opt_mid.blood         # SROA/mem2reg, selective inlining, Click-Cooper super-pass, gated loops
├── codegen_a64.blood     # TPDE-style 2-sweep AArch64 liveness, regalloc, fused isel & emission
├── aarch64_enc.blood     # Pure Armv8.2/LSE/NEON AArch64 instruction encoder
├── macho.blood           # 64-bit ARM64 Mach-O relocatable .o emitter (Apple ld compatible)
├── main.blood            # Drop-in CLI driver (`oxozone -c [flags] in.ll -o out.o`, `--time`, `-O0..-O3`)
├── *_tests.blood         # Unit, interpreter-equivalence, and clang-differential test suites
├── bench/                # Canonical compile-time & runtime benchmark suite vs opt -O3 | llc -O3
├── notes/                # Chronological rung index (notes/README.md) and disassembly-grounded reports
├── runs/                 # Append-only index.jsonl ledger of every benchmark & optimization ablation
└── docs/spec.md          # Complete IR & backend architecture spec
```

## Workflow & Gates

- Read `~/.blood/toolchains/v0.0.26/share/skill/SKILL.md` before writing `.blood` code; ensure `~/.blood/bin` is on `PATH`.
- **Inner loop:** `blood test`
- **Finish gate:** `blood check && blood lint && blood test --release --engine native`
- **Self-host gate (after compiler changes):** `blood build --release -o /tmp/oxozone` + 2-stage bit-for-bit check via `blood build --emit ir`.
- **Benchmark gate:** `python3 bench/bench.py --record` (appends canonical row to `runs/index.jsonl`).

## Measurement & Optimization Discipline

- **Identical `.ll` inputs:** Always compare `oxozone -O3` against `opt -O3 | llc -O3` / `clang -O3` on the exact same `.ll` files (`clang -emit-llvm -O0 -Xclang -disable-O0-optnone` or `blood build --emit ir`).
- **Verify before measuring:** Every benchmark checks exact checksum/stdout parity with `clang -O3` before recording timing.
- **Disassemble before optimizing:** Never guess why runtime lags `-O3`. Inspect `llvm-objdump -d` side-by-side against `clang -O3` to identify the exact mechanical cause (spills, dead constants, missed fusion, missed LICM/inlining) and record it in `notes/`.
- **Ablate compile-time cost vs. runtime gain:** Every new pass must earn its compile-time cost; record rejected passes and dead ends in `runs/index.jsonl` and `notes/README.md`.

## Model Roles

Each model has a distinct role — follow only the instructions for the model you are:

- **Primary agent (Neon):** Orchestrates architecture, benchmarks, subagent implementation, and consultations below.
  - **Opus spot-check (`claude -p --model opus --effort high --no-session-persistence --tools=`):** Audit substantive compiler passes (optimizer soundness, regalloc/liveness, ABI, Mach-O) for subtle miscompilation bugs.
  - **Fable & Astra advisors:** Consult on hard optimization/regalloc/architecture trade-offs by presenting concrete disassembly & measured bottlenecks first.
- **Reviewer (Opus):** Audit the supplied code/diff directly for soundness, miscompiles, and edge cases. Do not invoke `claude` or `codex` CLIs.
- **Advisor (Fable / Astra):** Analyze the supplied disassembly/metrics directly and return concrete engineering recommendations. Do not invoke `claude` or `codex` CLIs.
