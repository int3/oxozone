# Oxozone (`oxo`)

Ultra-fast `-O3`-class optimizing compiler backend written in Blood (`0.0.26`), targeting AArch64 macOS first and Blood's emitted LLVM IR subset as North Star #1.

**Single source of truth for standing rules.** Read [notes/README.md](notes/README.md), the live/latest rung report ([notes/rung18-report.md](notes/rung18-report.md), linked under [Current work](notes/README.md#current-work)), [notes/heuristic-registry.md](notes/heuristic-registry.md), [docs/spec.md](docs/spec.md), and [docs/linking-lto-spec.md](docs/linking-lto-spec.md) at session start.

## North Star & Scope

- **Runtime North Star:** **`<= 1.00×` compiled-program runtime geomean vs. `clang -flto=thin`** (apples-to-apples ThinLTO vs. ThinLTO) across the 6-app real-world Blood macro suite (`bsqlite`, `bgrep`, `bjq`, `bawk2`, `oxozone`, `compress` — 887 `.ll` shards; 100% exact stdout/checksum parity; latest `rung18-final` checkpoint @ `669d5e5`: canonical 5-run `1.0190×` w/ 5/5 opposite-mode `zstd.encode.bvr` draw, **30-paired-run equal-length `argv[0]` mode-matched `1.0055–1.0060×`** `[1.0035×, 1.0089×]` 6-app / **`0.9952–0.9958×`** `[0.9932×, 0.9975×]` 5 unchanged apps / **`1.1254×`** 4-app untouched holdout) while staying **`>= 7×–9×` faster to compile & link** (`8.91×` geomean at `4.79 s` cold / `4.44 s` warm vs. `40.47 s` across 887 shards; `oxozone` RSS `571.2 MiB` `j=6` / `509.9 MiB` `j=1`) and preserving 3-stage bit-exact signed self-hosting.
- **No premature stops:** During an autonomous `/goal` run, treat **`<= 1.00×`** (not an intermediate rung or `1.05×`) as the exit condition — keep looping profile → advisor synthesis → implementation → Opus audit → verify → benchmark → `git push` until `<= 1.00×` is achieved or a verified, data-backed structural floor is reached.
- **Vertical-integration boundary:** Do NOT build brittle backend hacks to recover frontend information that belongs in a higher-level IR (like Blood `BIR`). Invest in genuine backend, whole-program closed-world LTO/ABI/projection, register allocation, AArch64 codegen, and oracle-gated deterministic ML policies (pure-integer Q10 MLPs whose inference stays bit-exact and dependency-free).
- **Strict holdout discipline:** Validate out-of-distribution generalization at rung checkpoints via `bench/holdout_bench.py` (`bsort`, `bdiff`, `bmd`, `btoml` — 234 shards). **NEVER profile, disassemble, inspect IR, or tune heuristics/thresholds/ML weights against the holdout apps.**

## Roadmap, `notes/`, & README Discipline

- **Project memory lives in git.** Chat, agent memory and temporary files are scratch space. Neon owns the live report and roadmap updates through the existing delegation workflow. Keep only publishable decisions and evidence. Never copy private conversations, credentials, machine-specific paths or entire traces into the repo.
- **Opening a rung.** Use the [report template](.agents/skills/architecture-review/rung-template.md). Register selected experiments in the [idea bank](notes/idea-bank.md), link the live report from the root README and [notes index](notes/README.md), then commit and push before implementation. Preserve the initial forecasts, including disagreements.
- **During a rung.** Update the report and affected roadmap entries alongside each substantive commit. Record failed and abandoned trials too, including those with no code commit. Push these updates as work lands. For a decision-changing measurement keep the revision, workload, control, method or command, result, uncertainty and a link to small supporting data or a reproducer when needed. Separate hypotheses, sampled costs and measured gains.
- **At close.** Record final gates, ledger labels, forecasts vs outcomes, open questions and next actions. Reconcile outstanding ideas, decisions and promises from chat and scratch files with the roadmap, [corpus](notes/benchmark-corpus.md), co-design notes and [credits](CREDITS.md). Update the notes index and keep the most recent report linked until the next opens. Publish with the checkpoint. No extra review cycle.
- **Ideas and credit.** Follow [CONTRIBUTING.md](CONTRIBUTING.md). Assign stable IDs at intake, search earlier results and credit specific contributions, including evidence that rules out a costly approach. Link duplicates and independent extensions. Keep the bank unordered and open to ideas from outside it.
- **Before every end-of-rung review**, all advisors (Fable, Astra and Researcher) must read the [architecture-review skill](.agents/skills/architecture-review/SKILL.md). Neon should include that path alongside the fresh evidence in the review brief. Apply the five questions during the existing review. Do not run this research in the background while Neon implements a rung.
- **Rung-only roadmap (from Rung 9 onward):** Do NOT create nested "Wave" / "sub-wave" codes (like `K2.3c-S1`). Use **Rungs (`Rung 9`, `Rung 10`, …)** for major milestone checkpoints (`notes/rung<N>-report.md`) and plain descriptive commit titles inside each rung.
- **Blood co-design backlog:** When Oxozone has to reconstruct a fact or undo work that Blood could handle more directly, add or update an entry in [notes/future-work.md](notes/future-work.md). Review at rung checkpoints. Record evidence, the proposed upstream change and a way to test it. Keep this work deferred while targeting LLVM parity on identical inputs.
- **`notes/` discipline:** Keep `notes/` strictly as a chronological record of decisions, tradeoffs, and measured state (`notes/README.md`, `notes/rung<N>-report.md`, plus durable registries like `notes/heuristic-registry.md`). Never put standing agent instructions in `notes/`; if a temporary `notes/handoff-*.md` is ever created, delete it once absorbed.
- **README & auto-chart discipline:** Keep the project navigation in [README.md](README.md) outside generated benchmark regions. Limit graphics to the logo and the two ThinLTO-only real-world charts (`docs/assets/macro_bench.png`, `docs/assets/holdout_bench.png`) and **only** `docs/spec.md` & `docs/linking-lto-spec.md` under Documentation — never re-introduce synthetic microbenchmarks or non-ThinLTO `clang -O3` bars. `bench/macro_bench.py --record` and `bench/holdout_bench.py --record` automatically refresh both PNGs and `README.md` via `bench/render_charts.py --update-readme` (check freshness anytime with `bench/render_charts.py --check`); commit the refreshed charts + `README.md` alongside checkpoint ledgers.
- **Git history & periodic pushes:** Keep history linear — **always rebase (`git pull --rebase origin master`), never create merge commits.** Run `git push origin master` after every completed, Opus-audited commit so progress stays synced on GitHub.

## Measurement & Heuristic Discipline

- **Disassemble before optimizing:** Never guess why runtime lags `clang -flto=thin`. Profile with `/usr/bin/sample` and inspect `xcrun llvm-objdump -d` side-by-side against `clang -flto=thin` (via a `research` subagent, on macro apps only), recording root causes and ablations in `notes/` and `runs/`.
- **5-seed post-alignment A/B evaluation:** Always evaluate perf changes with 5-seed post-alignment interleaved `/usr/bin/time -l` via `bench/ab_layout.py` (`--layout-seed 1..5`, reported as `mean ± SE`) — never trust single-seed timings. Respect the `<= ~4.08 s` clean macro compile+link wall ceiling.
- **Heuristic registry (no ad-hoc hand-tuning):** Register tunable heuristic constants in [notes/heuristic-registry.md](notes/heuristic-registry.md) for periodic batched ML evaluation rather than ad-hoc threshold tweaking.
- **Identical `.ll` inputs & exact parity first:** Always compare against `clang -flto=thin` on identical `.ll` inputs, verify 100% checksum/stdout parity before timing, and keep **Compiled-Program Runtime Quality** visually separated from **Compile+Link Speed**.

## Repo Layout

```text
oxozone/
├── package.blood             # Blood 0.0.26 package manifest (`src: "src"`, entry `oxozone.main`)
├── src/                      # Compiler & test sources: ir, llvm_parse, opt_mid, lto_thin, ml_policy,
│                             # codegen_a64, aarch64_enc, compiled_unit, macho, macho_exe, batch, main, *_tests
├── ml/                       # Branch profiler runtime, 6-fold LOAO-CV trainer, weights & CV report
├── bench/                    # macro_bench.py (6 apps, 887 shards), holdout_bench.py (4 apps, 234 shards),
│                             # ab_layout.py (5-seed --layout-seed A/B), render_charts.py (--update-readme / --check)
├── fuzz/                     # diff_fuzz.py (6-mode), op_type_matrix.py, z3_tv.py, metamorphic_test.py, cc_decode_crosscheck.py
├── notes/                    # Live report, historical index, research roadmap, corpus, heuristics and co-design
├── runs/                     # Append-only index.jsonl, macro_index.jsonl, holdout_index.jsonl, audit_index.jsonl
└── docs/                     # spec.md, linking-lto-spec.md, assets/ (logo.png & ThinLTO benchmark PNGs)
```

## Workflow, Compute Lock & Verification Gates

- Read `~/.blood/toolchains/v0.0.26/share/skill/SKILL.md` before writing `.blood` code; ensure `~/.blood/bin` is on `PATH`.
- **Compute lock discipline (`~/.local/bin/with-compute-lock`):**
  - `--shared`: builds, `blood test`, diff fuzzing, op×type matrix, Z3 SMT, metamorphic/crosscheck, 3-stage self-host.
  - `--exclusive`: timing benchmarks (`macro_bench.py`, `holdout_bench.py`, `ab_layout.py`) and `/usr/bin/sample`.
  - **No lock:** `claude`/`codex` LLM calls, git/file edits, light scripts (<1 s).
- **Build & native tests:** `blood check && blood test --release --engine native && blood build --release -o /tmp/oxo`
- **Two-stage verification cadence (fast inner loop, single heavy gate):**
  - *Builder / implementation:* run `blood check`, `blood test --release --engine native`, and the **targeted subset** of fuzz/Z3/matrix/`--verify-each --verify-alloc` most relevant to the touched subsystem (e.g., `--modes vector`/`memframe`/`structural`, targeted Z3 proofs, `--verify-each --verify-alloc` on affected macro apps) to catch bugs immediately at implementation time, then run 5-seed A/B.
  - *Post-Opus finish gate (once, after Opus `VERDICT: PASS`):* run the full heavy suite below once before committing:
    - `python3 fuzz/diff_fuzz.py --oxo /tmp/oxo --modes all --seeds 40 --jobs 8 --check-corpus` (6-mode dual-poisoned)
    - `python3 fuzz/op_type_matrix.py --oxo /tmp/oxo --jobs 6`
    - `python3 fuzz/z3_tv.py --oxo /tmp/oxo --seeds 80 --vec-seeds 25 --self-test`
    - `python3 fuzz/metamorphic_test.py --oxo /tmp/oxo` and `python3 fuzz/cc_decode_crosscheck.py --oxo /tmp/oxo` (when changing parser, LTO, codegen, or decoder)
    - Pass-boundary & ThinLTO stress checks: `--verify-each --verify-alloc` (887 shards) and `--inline-fuzz-seed <N>`
    - **Self-host gate:** 3-stage bit-exact `--batch --lto thin --direct-exe --verify-alloc` self-host (`Stage 1 == Stage 2 == Stage 3`, `codesign --verify --strict`).
- **Continuous guardrail scoreboard (`runs/guardrail_catches.jsonl`):** Whenever any automated verifier (`verify_alloc`, `--verify-each`, `cc_decode`, `diff_fuzz`, `z3_tv`, `op_type_matrix`, `metamorphic_test`, `--inline-fuzz-seed`, or 3-stage self-host) catches a real regression or newly exposed bug during development — *before* Opus audit — append a 1-line JSON entry (`date`, `base_commit`, `change`, `detector`, `severity`, `summary`, `repro_hint`) to `runs/guardrail_catches.jsonl` so we can track which guardrails earn their keep continuously.
- **External reference repos:** Use the local LLVM checkout at `~/src/llvm-project` when comparing passes or AArch64 lowering against LLVM; if an agent needs to clone any other external repo to inspect it, clone into a scratch directory (e.g. `/tmp/`), never inside this repo.
- **Benchmark checkpoint gates:**
  - `python3 bench/macro_bench.py --oxo /tmp/oxo --skip-clang-build --runs 5 --jobs 6 --record --label <label>`
  - `python3 bench/holdout_bench.py --oxo /tmp/oxo --skip-clang-build --runs 5 --jobs 6 --record --label <label>`
  - Both `--record` runs auto-refresh `docs/assets/*.png` and `README.md`; verify cleanly with `uv run --with matplotlib python3 bench/render_charts.py --check`.
- **Close every escaped bug class mechanically:** Log findings in `runs/audit_index.jsonl`, extend `func_verify_detail` / `--verify-each` / `verify_alloc` / `verify_cc_contract_machine_code` / `diff_fuzz.py` / `op_type_matrix.py` / `z3_tv.py` to cover the entire bug class (never settle for a point unit test), and lock in perf wins with `FileCheck`-style codegen regression tests in `src/*_tests.blood`.

## Model Roles (Strict Orchestrator Discipline)

Each model has a distinct role — follow only the instructions for the model you are:

- **Primary agent (Neon — Orchestrator ONLY):** Keep the main conversation clean for strategy, rung planning, advisor synthesis, and Sol audit tracking. **Delegate ALL profiling, disassembly sweeps, file editing, test runs, and benchmark runs to subagents** (`research` for read-only profiling/analysis, `self` for coding/verification/benchmarking). Never bloat the main context with raw disassembly or long build logs.
  - **Sol adversarial audit:** Invoke via `codex exec -m gpt-6.2-sol -s read-only -c 'approval_policy="never"' --effort high --ephemeral` on every substantive compiler pass (optimizer soundness, regalloc/liveness, ABI, LTO, Mach-O) to catch subtle miscompilations.
  - **Rung-end advisors (Astra & Carbon):** **Advisor 1 (Astra)** and **Advisor 2 (Carbon)** serve as the rung-end advisors in the brainstorm room when planning rungs or tackling hard optimization/regalloc/ML trade-offs, always supplying fresh local profiles and side-by-side disassembly first (no `claude` CLI calls).
  - **Auth errors:** If `codex` fails due to token refresh or auth errors, flag it to the user immediately rather than silently skipping.
- **Reviewer (Sol):** Audit the supplied code/diff directly for soundness, miscompiles, and edge cases. Do not invoke `codex` or `claude` CLIs.
- **Advisors (Astra / Carbon):** Analyze the supplied disassembly/metrics directly and return concrete engineering recommendations. Do not invoke `codex` or `claude` CLIs.
