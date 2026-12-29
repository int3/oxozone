# Oxozone Linking, Zero-Bitcode ThinLTO & Pre-`BIR` Architecture Spec

**Status:** Draft v1 (synthesized from Wave E measurements + parallel Astra & Fable design reviews)  
**Target:** `arm64-apple-darwin` first, with clean hooks for direct Blood `BIR` ingestion, direct `MH_EXECUTE` emission, and future `MAP_JIT`.

---

## 1. Ground-Truth Measurements (77-Shard Wave E Self-Host)

Before choosing an architecture, we measured the actual link and cross-shard call costs on the 77-shard Wave E build (`30 MB` textual `.ll`, `~15–25 MB` in-memory SoA `OzoIR`, `1.9 MB` `__text`, `99` external undefined symbols, single dylib `/usr/lib/libSystem.B.dylib`):

| Operation | Wall (`real`) | User CPU | Sys | Notes |
|---|---:|---:|---:|---|
| 77× `oxozone -c` via `xargs -P` | `350 ms` | `1,980 ms` | `360 ms` | 77 OS processes, 77 `.o` files |
| `clang` driver → `ld` on 77 `.o` | `200–250 ms` | `90 ms` | `50 ms` | **~180 ms is `clang` driver overhead** |
| `clang` driver → `ld` on 1 merged `.o` | `60 ms` | `80 ms` | `20 ms` | `ld -r` merged `3.5 MB` object |
| **Direct `ld` (no `clang`) on 77 `.o`** | **`20 ms`** | `60 ms` | `20 ms` | Apple `ld` itself is already `20 ms`! |
| **Direct `ld` (no `clang`) on 1 merged `.o`** | **`20 ms`** | `50 ms` | `10 ms` | Zero dyld/codesign/C-interop risk |

And across the 77 shards (`2,966` defined functions):
- **`86%` of internal calls cross shard boundaries:** `27,921` cross-shard vs. `4,574` same-shard.
- **`16,010` cross-shard calls** target tiny `<= 60`-line helpers (`Eq_for_Op` `695×`, `Eq_for_Ty` `396×`, `reg5` `344×`, `consume_kw` `307×`, `codebuf_emit32` `268×`, `std.rt.tls_get` `232×`, `std.rt.root_at` `228×`).

### Key Architectural Takeaways
1. **Direct `ld` already links in `20 ms`.** Dropping the `clang` driver wrapper and emitting **1 merged `MH_OBJECT` → direct `ld`** captures ~90% of the link-time win immediately with zero `LC_DYLD_CHAINED_FIXUPS` / ad-hoc signing / SDK / native-C-interop risk, and serves as the permanent golden oracle and C-interop fallback.
2. **The #1 runtime & build-time opportunity is In-Process Batch + Zero-Bitcode ThinLTO.** Keeping the whole program's `OzoIR` (~15–25 MB) in memory eliminates 77 process spawns, unlocks whole-program dead-function GC, and tears down the 86% cross-shard call wall.
3. **Direct `MH_EXECUTE` (skipping `ld` completely) and `MAP_JIT` plug into the exact same atom-based `CompiledUnit` + `LinkPlan` seam**, so we build them cleanly on top without blocking `BIR`.

---

## 2. The Five Frozen Pre-`BIR` Interfaces

Everything between frontends (`.ll` today, `BIR` tomorrow), the optimizer/backend, and output sinks (`MH_OBJECT`, `MH_EXECUTE`, `MAP_JIT`) passes through five immutable boundaries:

```text
LLVM IR shards / BIR modules
        │
        ▼  [Phase 1: Parallel Ingest — worker-local interners, zero shared locks]
   OzoModule[]               (immutable semantic IR, local SymRefs only)
        │
        ▼  [Global Coordination: Single-threaded, deterministic]
  ResolvedProgram            (canonical SymIds, LinkEnvironment, SCCs, GlobalSummary)
        │
        ▼  [Global Planner: Single-threaded, deterministic, binding]
  OptimizationPlan           (live set, CloneInline / MoveInline tree, emit set, work bundles)
        │
        ▼  [Phase 2: Parallel Optimize & Codegen — function/bundle scheduled, lock-free reads]
  CompiledUnit[]             (atom-granular code/data buffers + semantic Fixups)
        │
        ▼  [Final Atom GC + Placement + Patching]
     LinkPlan
   ┌────┼────────┐
   ▼    ▼        ▼
MH_OBJECT   MH_EXECUTE   MAP_JIT
(+ direct ld) (pure-Blood) (future)
```

### 2.1 `OzoModule` (Frontend-Owned Semantic Input)
- Frontends emit **semantic facts**, never LLVM linkage strings (`llvm_parse.blood` maps LLVM linkage/visibility onto `Binding`; `BIR` emits `Binding` directly):
  - `SymDecl`: `stable_id: u128` (content/path hash, never process-local dense ID), `kind` (`Func | Data | Tlv | Import`), `binding` (`Local | Strong | OdrMergeable | Weak | Interposable | AvailableExternally`), `ffi_visible: bool`, `addr_significant: bool`, `cc`, `sig_hash`, `attrs` (`noinline`, `cold`, `noreturn`, `returns_twice`, `may_suspend`, `readonly`, `nofree`, `nosync`), `section_kind`, `size`, `align`.
  - `FrozenFunc`: Self-contained `OzoFunc` referencing other entities only via module-local `SymRef`s and containing no shard-interned types or mutable optimizer scratch state, so Phase 2 cloning is a pure copy + `module_remap` table lookup.
  - `OzoGlobal`: `symbol`, `storage_class` (`RoBytes | RoPtrs | Writable | ZeroFill | TlvInit | TlvZero | Blame`), `align`, `size`, `init_bytes`, semantic `GlobalRef[]` (supporting function/global refs, TLS backing refs, `Difference32`, and addends — `BIR` never manufactures LLVM constant expressions).
  - `LocalSummary`: Precomputed during parallel ingest (`inst_count`, `alloca_bytes`, direct callsites with `(callee, is_cold_site, is_tail)`, non-call symbol refs, `may_suspend`).
  - `init_fns`: Ordered module constructors.

### 2.2 `ResolvedProgram` (Immutable Global Semantic View)
Built once serially after Phase 1 so symbol IDs are 100% deterministic (identical output at 1 and $N$ threads):
- **`LinkEnvironment` MUST be fixed before planning:** `ClosedExecutable | MixedNative | Relocatable | JitSession`.
  - In `MixedNative` (when `native-src:` C `.o`/`.a` inputs exist), every `ffi_visible` or `hidden` symbol potentially referenced by native objects is treated as externally reachable (or resolved by scanning native `.o` undefined tables) so the optimizer never deletes a symbol needed by C code.
- **Separate symbol identity keys:**
  - `ExternalSymbolKey`: canonical linkage name.
  - `PrivateSymbolKey`: `(stable_module_id, local_def_id)` — guarantees private globals/constants referenced inside cross-shard imported bodies preserve exact pointer identity and never collide across shards.
- **Independent derived resolution booleans (never conflate linkage, visibility, and emission):**
  - `prevailing_def` (lowest deterministic module index for `OdrMergeable`), `binding_final`, `body_equivalent`, `externally_reachable`, `must_emit`, `may_inline`, `may_internalize`, `is_direct_local`.
- **Tarjan/Kosaraju SCC condensation** + conservative bottom-up `GlobalSummary` propagation over the SCC DAG (every bit has a safe conservative default).

### 2.3 `OptimizationPlan` (Deterministic, Binding Global Decisions)
Solving all six cross-shard inlining failure modes **before** any Phase 2 worker starts:
1. **1 caller ≠ 1 call site:** Track `direct_call_sites`, `distinct_callers`, and `noncall_refs` (global inits, blame, init lists, TLV inits, indirect calls). Large single-use move-inlining requires `direct_call_sites == 1 && noncall_refs == 0 && !must_emit`.
2. **Two explicit inline edge classes (`CloneInline` vs. `MoveInline`):**
   - `CloneInline`: Small helpers (`<= 12` tiny / `<= 40` standard / `<= 60` with constant args or hot loop), charged against a ~10% global IR growth budget.
   - `MoveInline`: Single-use non-recursive callee (initial cap `<= 400` insts, ablate `600`), bound to its sole caller and omitted from standalone emission.
   - **No transitive cloning explosion:** Evaluate `MoveInline` chains first and forbid `CloneInline` of any wrapper that absorbed a large `MoveInline`. Cap accumulated chain size (`<= 2,000` insts) and reject inlining alloca-heavy callees into recursive SCCs (macOS secondary pthreads default to 512 KB stack!).
3. **No recursive SCC expansion:** Reject intra-SCC inline edges in v1.
4. **No inline/delete race:** `OptimizationPlan` validates eligibility up front (no `FrameAddr`, no unsupported varargs, matching ABI, bounded frame growth) so `MoveInline` edges are **binding** (forced inline); the owning shard only omits the standalone body for committed `MoveInline` targets. (In v1, verify with post-codegen atom GC as a safety net.)
5. **Cold call sites:** Coldness is a **call-site** property (e.g. inside an `is_cold` block or trap branch), not just a callee property—never move-inline a cold panic/error helper into a hot function!
6. **Leaf pre-optimization tier (Phase 1.5):** Optimize the small set of hot `CloneInline` leaf helpers (`<= 40` insts) **once**, freeze them, and import the already-simplified bodies into callers (avoids re-running SROA/GVN on `Eq_for_Op` 695 times!).

### 2.4 `CompiledUnit` (Atom-Granular Relocatable Native Output)
A flat SoA container of independently placeable **atoms** (not one indivisible `.text` blob per shard, and zero Mach-O encoding details):

```text
Atom {
    kind:       Code | RoBytes | RoPtrs | WritableData | ZeroFill
                | TlvInit | TlvZero | Blame | JumpTable
    buf_off:    u32
    file_size:  u32
    mem_size:   u64
    align:      u32
    first_fix:  u32
    fix_count:  u32
    owner:      SymId
}

Fixup {
    atom:       AtomId
    offset:     u32
    kind:       Call26 | Jump26 | Page21 | PageOff12Add | PageOff12Ldst(sz)
                | GotPage21 | GotLoad12 | TlvPage21 | TlvLoad12
                | Abs64 | Delta32 | TlvTemplateOff64
    target:     SymId
    sub_target: SymId   // used by Delta32 (plus - minus + addend)
    addend:     i64
}
```

Key invariants:
- **Every cross-atom reference is an explicit `Fixup`** (even within the same shard); intra-atom references are pre-resolved. Immediate fields at fixup sites are zeroed; addends live in `Fixup.addend`.
- **Linker synthesizes stubs, GOT, TLV descriptors (`__thread_vars`), and `__init_offsets`.** Codegen never emits Mach-O TLV descriptor byte blobs (keeps `CompiledUnit` clean for `MAP_JIT` and ELF!).
- **No GOT relaxation pass needed:** Because `ResolvedProgram` already knows `is_direct_local` before Phase 2, codegen emits `ADRP+ADD` directly for local symbols and reserves `GotPage21`/`GotLoad12` strictly for external imports or `Replaceable` JIT bindings.
- **Immutable buffers:** Linking copies atom bytes into the output image and patches there—never mutates cached `CompiledUnit` bytes.
- **Post-codegen atom GC:** Runs over actual emitted `Fixup`s from entry/init/exported roots, deleting any helper that ended up inlined at every call site (e.g. `Eq_for_Op` if inlined at all 695 sites).

### 2.5 `LinkPlan` & Output Sinks
- **Sink A (Default & Permanent Fallback): Single Merged `MH_OBJECT` → Direct `ld` (`20 ms`)**
  - Concatenates surviving atoms by section, resolves intra-section static fixups where safe (or re-encodes as Mach-O relocs cleanly), writes 1 `.o`, and invokes `ld -arch arm64 -platform_version macos 15.0.0 15.0.0 -syslibroot <sdk> -lSystem` directly (no `clang` driver).
  - Handles native C `.o`/`.a`, extra dylibs, frameworks, >120 MiB images, and acts as the differential oracle for Sink B.
- **Sink B (Opt-In Zero-`ld` Fast Path): Direct `MH_EXECUTE` (Closed-World `arm64-apple-darwin`)**
  - Eligible when: pure Blood (no native `.o`/`.a`), `libSystem.B.dylib`-only imports (verified at link time via `dlsym(RTLD_DEFAULT, name)` so typos fail at link time, not launch!), `max_branch_va - min_branch_va <= 128 MiB - 4` (no branch islands needed; oversized images automatically fall back to Sink A until Phase F5 capacity-bounded chunks!).
  - **Three distinct page constants (NEVER share a single `PAGE_SIZE`!):**
    - `ADRP_PAGE_SIZE = 4096` (AArch64 architectural `ADRP`)
    - `VM_PAGE_SIZE = 16384` (Darwin arm64 VM & `LC_DYLD_CHAINED_FIXUPS`)
    - `CODESIG_PAGE_SIZE = 4096` (ad-hoc `LC_CODE_SIGNATURE` CodeDirectory blocks)
  - **Exact Mach-O details:**
    - Segments: `__PAGEZERO` (4 GiB), `__TEXT` (`__text`, `__stubs`, `__init_offsets` `S_INIT_FUNC_OFFSETS`, `__const`, `__blood_blame`), `__DATA_CONST` (`__const`, `__got`), `__DATA` (`__thread_vars` `S_THREAD_LOCAL_VARIABLES`, `__thread_data`, `__thread_bss`, `__bss`), `__LINKEDIT`.
    - **TLV descriptors:** Synthesized by linker (`+0`: chained bind to `__tlv_bootstrap`, `+8`: `0`, `+16`: `VA(backing) - VA(first_tls_template_sec)` — NOT a rebased pointer!). Set `MH_HAS_TLV_DESCRIPTORS`.
    - **Chained fixups:** `DYLD_CHAINED_PTR_64_OFFSET = 6`, `DYLD_CHAINED_IMPORT = 1`, `next` stride in **4-byte units** (`(next_addr - cur_addr) / 4`), built in one clean pass over sorted fixup sites per 16 KiB output page (since a single 16 KiB page can span multiple shards' data!).
    - **Ad-hoc signing:** Embedded big-endian SuperBlob + CodeDirectory (4 KiB SHA-256 slots covering all preceding file bytes, computed last). Always write to a temp file and `rename()` atomically (overwriting a signed Mach-O inode in place triggers macOS signature-cache SIGKILL!).
    - **Backtraces:** Keep `x29` reserved as frame pointer across all functions + emit `LC_SYMTAB` locals and `LC_FUNCTION_STARTS` (ULEB128 deltas) for `sample`/`atos`.
- **Sink C (Future): `MAP_JIT`**
  - Uses `Binding.Replaceable` hook, nearby GOT cells for far `dlsym` targets, `pthread_jit_write_protect_np`, and `sys_icache_invalidate`.

---

## 3. Hard Soundness Invariants (Caught in Design Review)

1. **TLS hoisting hazard when inlining `std.rt.tls_get`:** Once `tls_get` is inlined across shards, GVN/LICM must NEVER hoist or CSE `Op.TlsAddr` across any call that could suspend/migrate a Blood task across OS threads. Treat `Op.TlsAddr` as reading volatile thread state clobbered by any non-leaf / `may_suspend` / unknown call.
2. **Short-branch relaxation in `codegen_a64.blood`:** `TBZ`/`TBNZ` (±32 KiB) and `B.cond`/`CBZ`/`CBNZ` (±1 MiB) currently patch directly without relaxation. Before enabling cross-shard single-caller inlining, add explicit range checks on every branch patch and `B.cond` inversion trampolines for >±1 MiB targets.
3. **Interprocedural summaries — keep it lean (defer IPRA!):**
   - **Ship in F3:** `prevailing/escape/refcount`, `effective_size`, `cold`/`noreturn`/`noinline` (plus a **preserve-most calling convention** for cold non-address-taken callees like `buf_grow` / traps!), conservative `EffectMask`, and `ReturnInfo` (`Constant` / `NonNull` / `Range`).
   - **Defer:** IPRA (requires post-regalloc clobber masks → serializes Phase 2 callee-before-caller!).
4. **Branch islands (defer until >120 MiB images, then use provably bounded chunks):**
   - A naive `112 MiB` safety margin has no proof if intervening islands exceed `16 MiB`.
   - When >120 MiB images are ever needed, use **capacity-bounded chunks** (`C + 12*K + P <= 96 MiB`, splitting at atom boundaries) with reserved per-chunk 12-byte `ADRP x16; ADD x16; BR x16` veneer slots — provably zero-fixpoint and single-pass parallel. Until then, `<= 128 MiB - 4` takes the 0-island fast path and larger images fall back to Sink A (`ld`).
5. **Incremental caching (defer until cold batch builds are fast, keep keys clean now):**
   - Never persist process-local `SymId` numbers in cache keys; always key on `stable_id: u128` + consumed summary/inline-tree digest.
6. **Determinism gate:** Every phase MUST produce bit-for-bit identical output at 1, 2, 4, and $N$ worker threads.

---

## 4. Phased Rollout Plan

| Phase | Scope | Verification Gate |
|---|---|---|
| **F0: Atoms + Short-Branch Safety + Direct `ld`** | Introduce `CompiledUnit` atom spans & semantic `Fixup`s behind existing `.o` writer; add `B.cond`/`TBZ` range checks + relaxation; guard `Op.TlsAddr` against CSE across calls; invoke direct `ld` (no `clang` driver). | `120/120` tests, bit-exact 3-stage self-host, link wall time `~200 ms → ~20 ms`. |
| **F1: In-Process Batch Mode (No LTO yet)** | `oxozone --batch <manifest/shards...> -o out`: parallel Blood `fork` ingest → deterministic `SymId` merge → parallel compile, still emitting `.o`s. Measures Blood allocator/concurrency scaling & peak RSS. | Byte-identical output at 1 vs $N$ workers; measure compile wall & RSS vs 77-process baseline. |
| **F2: Single Merged `MH_OBJECT` (`LinkPlan` Sink A)** | Merge `CompiledUnit` atoms into 1 `MH_OBJECT` + direct `ld`. **Pre-`BIR` seam is now frozen** (`BIR` integration can start anytime from here!). | Merged `.o` + direct `ld` passes full 77-shard 3-stage self-host & all 9 benchmarks. |
| **F3: Zero-Bitcode ThinLTO** | Ablate independently with `ld` as oracle: (1) whole-program GC + ODR dedup, (2) leaf pre-opt + cross-shard tiny-helper `CloneInline`, (3) conservative `EffectMask`/`ReturnInfo` summaries, (4) `OptimizationPlan` single-use `MoveInline` (`<= 400` insts). | Measure selfhost & `blood_bench` vs both `clang -O3` AND `clang -flto=thin`; verify compile time stays ≥5× faster. |
| **F4: Direct `MH_EXECUTE` (Sink B, Small Images)** | Closed-world `arm64-apple-darwin` executable writer (headers, `libSystem` stubs/GOT, `DYLD_CHAINED_PTR_64_OFFSET`, TLV descriptors, `__init_offsets`, ad-hoc SHA-256 `LC_CODE_SIGNATURE`, `LC_FUNCTION_STARTS`, atomic temp+rename). | Differential checks vs Sink A (`otool -l`, `dyld_info -fixups`, `codesign --verify --strict`), ASLR launch, multi-thread TLS test, 3-stage self-host. |
| **BIR + F5** | Plug Blood's binary `BIR` adapter directly into `OzoModule` (skipping `.ll` emit + parse entirely!); add function-level native cache & capacity-bounded branch islands only when needed. | End-to-end `blood build` using Oxozone natively. |
