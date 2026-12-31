# Future work with Blood

**Deferred at Rung 8.** The immediate goal is to match LLVM’s optimized runtime on the same Blood-generated IR while retaining Oxozone’s compile speed. The headline comparison pairs `oxo --lto thin` with `clang -O3 -flto=thin`. The [benchmark ledger](../runs/macro_index.jsonl) also records plain `clang -O3`.

These proposals could change the input to both compilers. A useful comparison would run both compilers on the original and revised IR, verify identical program results, and report frontend time, backend compile and link time, and runtime separately. The observations below describe existing work. Any savings from co-design remain unmeasured.

## Rung 8 observations and proposals

### Preserve multiway decisions through BIR lowering

**Difficulty:** Low–Medium (localized to BIR match/condition lowering).

[Rung 8](rung8-report.md) recovered switches from equality chains in `30697b4`. For a match or membership test on one value with constant, side-effect-free alternatives, Blood could emit LLVM `switch` directly. Oxozone would still choose comparisons, bit tests or jump tables for the target.

**Test.** Trace the repeated delimiter checks in `bjq.walk_trie` back to source. Compare emitted blocks and compile time with chain recovery disabled. Include ordered guards and distinct incoming values at common targets as counterexamples.

### Keep aggregate fields visible and construct results in place

**Difficulty:** High (touches BIR aggregate representation, ABI lowering, and drop-order invariants).

[Rung 6](rung6-report.md) eliminated 951 temporary result copies across six apps. [Rung 8](rung8-report.md) reconstructed fields across mixed-width accesses and copies. Blood knows the destination, active variant and initialized fields before lowering. It could construct directly into a proven-safe destination and keep tags and payloads separate until their layout becomes observable.

**Test.** Compare temporary slots, copies and scalar replacement time in `bsqlite` and `bjq`. Check overlapping arguments, padding, partial initialization, failure cleanup and drop order. Cross-module decisions about which fields consumers need can stay in ThinLTO.

### Carry borrowing and mutation facts across calls

**Difficulty:** Medium–High (requires verified BIR summary export + backend metadata ingestion).

In [Rung 6](rung6-report.md), preserving shallow slice descriptors across calls cut stack reloads from 42 to 0 in `find_sequences_nodict_fast`. A callee can mutate elements while leaving the pointer and length intact. Blood could export verified facts about descriptor writes, element writes and capture separately.

**Test.** Compare inferred and exported summaries per call. Include reallocation, escaped aliases and callbacks. A stable descriptor alone gives no proof of exclusive access to its elements.

### Prove when a task stays on the same thread

**Difficulty:** Medium (BIR suspension analysis already exists; needs runtime contract + callback soundness).

[Rung 8](rung8-report.md) limited TLS address reuse to paths safe under task migration. Blood has a [BIR suspension analysis](https://github.com/anomalyco/blood/blob/5e39bf1/compiler/bir/suspends.blood) with test coverage. Broader TLS reuse would need a runtime guarantee that a returning call preserves thread identity, including through callbacks.

**Test.** Count additional safe opportunities in `bsqlite.step_checked`. Exercise task migration and unknown foreign calls. Keep the [TLS safety invariant](../docs/linking-lto-spec.md) whenever the guarantee is unavailable.

### Verify performance contracts and explain failures at source

**Difficulty:** Medium (extends existing `heap_alloc.blood` + `budget_audit.blood`).

Blood already [classifies heap operations](https://github.com/anomalyco/blood/blob/5e39bf1/compiler/codegen/heap_alloc.blood) and has an experimental [budget audit](https://github.com/anomalyco/blood/blob/5e39bf1/compiler/emit/budget_audit.blood). A first contract could certify zero charges to Blood’s heap counter for every reachable specialization of a selected function. Buffer copies and suspension would need separate checks.

**Test.** Pilot the audit on a small set of hot functions. Report the shortest call path to a possible charge, including implicit copies. Distinguish an unknown result from a proven violation. Check missing summaries, warm builds and changes confined to a callee. Compare generated code with checks off to catch instrumentation or lost inlining.

### Give agents actionable optimization diagnostics

**Difficulty:** Medium–High (needs structured optimization remarks plumbed back to source spans).

[Rung 8](rung8-report.md) found that growing a helper by inlining its callees could block its own callers from inlining it. A source diagnostic could identify both edges and the operation responsible for growth. Other useful witnesses include an address escaping to a helper or an owning read forcing a clone when a borrowed view suffices.

**Test.** Compare time and edit attempts to resolve a missed optimization with a source-level explanation versus a raw IR-size warning. Check correctness, compile time and runtime of the resulting programs. This would test whether the advice helps without teaching agents to chase unstable thresholds.

---

## Upstream Blood quick wins (general IR quality)

These are smaller, frontend-local improvements observed in the Blood `0.0.26` macro shards that improve IR quality for **both** LLVM (`clang -flto=thin`) and Oxozone without coupling Blood to any Oxozone-specific convention.

### Remove spurious `cold` attribute on `std` SIMD byte scanners

**Difficulty:** Trivial (1–2 lines in `std` annotations / lowering).

`std` currently emits `cold noinline` on multi-block SIMD scanners like `find_byte2_far` and `find_byte3_far`, even though they are hot paths in `bjq` and `bgrep` (`#3`/`#5` hottest functions in `bjq`). Marking them `cold` causes optimizers (including Oxozone's cold-tier router and LLVM's cold heuristics) to skip or under-optimize their SIMD bodies — in Rung 8 (`71007f3`), simply running vector GVN on `find_byte2_far` cut it by `-32.4%` (`373 → 252` ARM64 insns) and cut `bjq_array` by `-1.9%` cycles.

**Test.** Drop `cold` from `find_byte2_far` / `find_byte3_far` (keep `noinline` if intended to protect caller size), rebuild `bjq` and `bgrep` shards, and verify both `clang -flto=thin` and `oxo --lto thin` code size, register spills, and 5-seed cycles.

### Emit `i1` directly for SSA `bool` Phis and branch values

**Difficulty:** Low–Medium (localized to LLVM IR emitter for `bool` SSA locals/Phis; memory representation stays `i8`).

Blood currently lowers SSA `bool` Phis as `phi i8` and emits `trunc i8 to i1` at every branch consumer. Those extra truncations hide branch conditions from jump-threading and GVN; narrowing `phi i8 → phi i1` in LLVM `instcombine` was worth `-2.4%..-3.3%` on `bjq` when combined with jump-threading. Keeping `i8` only at memory boundaries (`load`/`store`/struct fields) and `i1` in SSA registers/Phis matches standard Rust/Clang LLVM IR.

**Test.** Verify `bool` memory ABI (`0`/`1` byte stores, struct sizes, FFI) stays bit-identical, count surviving `trunc i8 to i1` across `bjq` and `bsqlite` shards, and run differential tests on `bool` Phis, selects, and loads of arbitrary non-zero bytes.

### Emit `readonly` consistently on immutable `&T` parameters

**Difficulty:** Low (attribute emission in LLVM function-signature lowering, gated on interior-mutability checks).

Blood already emits `noalias readonly` on some slice pointer parameters (which unlocked `-5.1% / -6.7%` cycles on `bjq` in `ad79bf2`), but omits `readonly` on immutable struct/value references (`&T` without interior mutability) and sometimes leaves `&mut` descriptors without clear aliasing facts. Adding `readonly` wherever Blood's borrow checker already proves no mutation through `&T` (and no interior mutability / `Cell` / `UnsafeCell`) lets both LLVM and Oxozone keep descriptor loads invariant across calls and joins without whole-program alias analysis.

**Test.** Audit interior-mutability types (`Cell`, atomics, `UnsafeCell`, raw pointers) so `readonly` is never emitted on mutable backing memory; measure redundant reloads eliminated in `oxozone.compact_func`, `bjq.walk_trie`, and `bsqlite` under both `clang` and `oxo`.

### Elide dead `blood_drop_t` checks on statically known empty / non-owning values

**Difficulty:** Medium (requires BIR ownership/constant-state tracking before drop-glue emission).

In `bawk2.vm_exec_loop`, `bsqlite.finish_windows`, and `bjq.run_array_elems`, Blood emits runtime `cap != 0` branches and `@__blood_drop_t_Str` / `buf_free_sized` calls on freshly constructed empty (`cap == 0`) or borrowed `Str`/`Vec` values. Even when dead at runtime, the extra drop blocks create CFG joins and escape edges that block GVN, SROA, and leaf calling conventions (in Rung 8 diagnostics, eliminating those dead drops alone removed 21 `buf_free_sized` calls across `bjq`/`bawk2` and 13 dead drop checks in `bsqlite.finish_windows`).

**Test.** Count emitted `@__blood_drop_t_*` and `buf_free_sized` calls in `bsqlite`, `bawk2`, and `bjq` before and after; include adversarial tests for partial moves, early returns, panics/unwinds, and reassigned empty-to-owned locals so live drops are never omitted.

### Reduce redundant `available_externally` body duplication across shards

**Difficulty:** Medium (module-splitting / shard-emission heuristic in Blood's multi-shard codegen).

Many shards currently duplicate identical `available_externally` stdlib helper bodies (e.g., `Vec.clear`, `internal.varint`). Under ThinLTO, those duplicated bodies inflate `.ll` size and parse time for both `clang -flto=thin` and `oxo`, and when ThinLTO strips `available_externally` definitions during cross-shard planning (`lto_thin.blood:5262`), subtle inline-cost divergences can appear (`bsqlite`'s `record_prefix_fast` inlined under `--lto off` but missed under `--lto thin`). Emitting shared `available_externally` bodies only for tiny `alwaysinline` / single-block helpers (or letting ThinLTO import larger bodies from their defining shard) shrinks input IR for every backend.

**Test.** Measure total `.ll` bytes, parse time, and end-to-end compile+link wall for both `clang -flto=thin` and `oxo --lto thin` across the 824 macro shards, and verify no runtime regression on `--lto off` or `--lto thin` (especially `bsqlite.record_prefix`).
