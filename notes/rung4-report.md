# Rung 4 Report — Wave D: Closing the Last 10% to `clang -O3`

**Date:** 2026-12-28  
**Hardware:** Apple Silicon (`arm64-apple-darwin`, macOS 15+, `clang 21.1.3`, `blood 0.0.26`)  
**Suite:** `bench/bench.py --include-selfhost --runs 5 --record` — 8 compute benchmarks (7 C via identical `.ll` + 1 real 33-shard Blood benchmark) + 70-shard self-hosting benchmark (`100%` exact checksum & bit-exact `.o` verification), plus fresh 77-shard 3-stage bit-exact self-hosting.

---

## 1. Progression Summary (`clang -O3` = `1.00×`)

| Benchmark | Rung 2 Baseline | Wave C | **Wave D (Audited, 5-run)** | Wave D vs. Baseline | Compile CPU Speedup |
|---|---:|---:|---:|---:|---:|
| `nbody` | `0.74×` | `0.77×` | **`0.74×`** | — | `3.20×` |
| `crc32` | `1.39×` | `1.00×` | **`1.00×`** | **1.39× faster** | `2.76×` |
| `matmul` | `4.12×` | `1.00×` | **`1.01×`** | **4.08× faster** | `2.72×` |
| `qsort` | `1.30×` | `1.13×` | **`1.05×`** | **1.24× faster** | `2.97×` |
| `sha256` | `1.56×` | `1.06×` | **`1.07×`** | **1.46× faster** | `2.93×` |
| `blood_bench` (33 shards) | `1.54×` | `1.13×` | **`1.08×`** | **1.43× faster** | **`11.49×`** (`216 ms` vs `2,481 ms`) |
| `sieve` | `2.68×` | `1.27×` | **`1.16×`** | **2.31× faster** | `2.24×` |
| `json_scan` *(w/ `-O0` `noinline`)* | `1.76×` | `1.67×` | **`1.26×`** | **1.40× faster** | `3.34×` |
| `selfhost` (70 shards) | `3.27×` | `1.77×` | **`1.34×`** | **2.44× faster** | **`8.66×`** (`3.34×` wall) |
| **Compute Geomean (8)** | `1.674×` | `1.105×` | **`1.038×`** | **-38.0%** | — |
| **All-9 Geomean** | `1.803×` | `1.164×` | **`1.067×`** | **-40.8%** | — |

### Fresh 3-Stage Bit-for-Bit Self-Hosting (Final Audited Wave D, 77 Shards)
- `Stage 1 == Stage 2 == Stage 3` SHA-256: `929ead0b2c85751e96e632ec85deffff0d6744f8653f890a91095a0adfc4e59c`
- `clang -O3`: `15.85s` user CPU / `2.06s` wall
- `oxozone` (LLVM-built Stage 1): **`1.98s` user CPU / `0.60s` wall** (**8.0× faster CPU / 3.4× faster wall**)
- `oxozone` (**100% self-hosted Stage 3**): **`3.05s` user CPU / `0.77s` wall** (**5.2× faster CPU / 2.7× faster wall than `clang -O3`**; only `1.54×` CPU / `1.28×` wall vs. LLVM-compiled `oxozone`).

---

## 2. Mechanism Breakdown (Grounded in Disassembly + Astra & Fable Reviews)

1. **Wave D.1 — Sound `i128` Tuple Legalization + `Op.UMulHi`/`SMulHi` (`selfhost 1.77× → 1.36×`):**
   - `--time` profiling of Stage 2 on `0053-shard_63.ll` revealed a `14.9×` parser slowdown (`197 ms` vs `13 ms`). Disassembly of `std.hash_bytes` caught `eor x0, x0, x0, lsr #0` (`== 0`!): Blood's `std.hash_short8`, `std.hash_bytes_long`, and `std.num.parse_f64_bytes` use `zext i64 -> i128; mul i128; lshr i128 64; trunc`, which previously truncated to `Ty.I64` so every ≥8-byte string hashed to `0` (`O(N^2)` map probing in both parser and codegen).
   - Legalized `i128` as `ValRep.Tuple([lo, hi])` with first-class `Op.UMulHi`/`SMulHi` (`UMULH`/`SMULH`), exact 128-bit literal parsing, shifts (`0`, `1..63`, `64`, `65..127`, dynamic), all 10 `icmp` predicates, Darwin ARM64 ABI guards, and hard errors for unhandled wide widths. `std.hash_short8` now compiles to `mul; umulh; eor; ret` (4 instructions); Stage 2 `parse` dropped `13.4×` and `codegen` dropped `1.65×`.
2. **Wave D.2 — Same-Base Constant-Offset Alias Analysis, Field Promotion, `memset` Idiom & Range Folding (`json_scan 1.67× → 1.26×`, `sieve 1.27× → 1.16×`, `blood_bench 1.13× → 1.08×`):**
   - Cached $O(N)$ pointer-offset decomposition (`PtrDecomp`) + modular interval disjointness (`const_ranges_disjoint`) wired into GVN/forwarding and LICM, plus loop-carried store-to-load forwarding (`run_loop_store_load_forward`) and guarded loop rotation for LICM (`run_loop_rotate_for_licm`). Eliminated all `s->buf`, `s->len`, and `s->pos` reloads from both `scan_string` and `scan_number` loops (`0` non-`i8` loads).
   - Byte-fill `memset` loop-idiom recognition before unrolling: rewrote `sieve_once`'s 1 MB init loop into zero-trip & wrap-guarded `_memset`, and collapsed Blood's `std.ctrl_load16` 16-byte stack zero loop into straight-line `stp xzr, xzr`.
   - Signed/unsigned integer range-check folding (expressions + consecutive 2-branch CFG pairs): `c < '0' || c > '9'` → `(c - '0') u> 9` (`sub; cmp #9; b.hi`).
   - Non-interposable `hidden` tiny-leaf inlining (`mix64`, `xorshift64`, `insertion_sort` all inlined in `blood_bench`; `41` calls inlined in `0022-shard_0.ll`).
3. **Wave D.3 — Wimmer-Mössenböck Lifetime Holes, Overflow-Branch Fusion & Bottom-Tested Loops (`qsort 1.13× → 1.05×`, `selfhost 1.36× → 1.34×`, `-83.6k` insts):**
   - Disassembly of Stage 2 `allocate_func` and `emit_block` showed >95% of `[sp]` accesses were real register spills caused by contiguous `[start, end]` intervals holding `X0..X15` hostage across 12,000-instruction lifetime holes in giant `match` functions.
   - Built per-value sorted disjoint live-range segments from exact `live_in`/`live_out` bitsets + `active`/`inactive` linear scan + multi-occupant weighted eviction + copy/Phi/call-arg/return affinities + dying-source reuse.
   - Fused Blood `UAddOvf`/`SAddOvf`/`USubOvf`/`SSubOvf` + `ExtractResult(1)` + `CondBr` directly into `adds/subs; b.hs/b.vs/b.lo` (2 instructions instead of 6).
   - Decoupled `layout_rpo` bottom-tested loop layout + multi-use `PtrAdd` folding turned `qsort`'s inner scan loop from 7 instructions into 4 (`add; ldr [x0, x1, lsl #3]; cmp; b.lt`), matching `clang -O3`.
   - Self-hosted Stage 1 binary dropped `-18.5%` instructions (`451k → 368k`), `-20.0%` `[sp]` accesses (`72.4k → 57.9k`), `-24.8%` `mov`s (`98.3k → 73.9k`), and `-17.2%` `bl` calls (`23.3k → 19.3k`).

---

## 3. Independent Opus Soundness Audit Wins (All Fixed & Regression-Tested)

- **Wave D.1 (`llvm_parse.blood`):** Odd-width `i128` casts (`i48`), atomic `i128` load/store rejection, Darwin `x7`/stack/vararg ABI guards + bidirectional clang-linked tests, wide-element vector cast guard, and `parse_cast_op` trailing metadata guard on aliased/forward-ref sentinels.
- **Wave D.2 (`opt_mid.blood`):** Rejected loop rotation when a latch value lives in `hdr_pure`, when `body` already has a `Phi`, or when non-`hdr` edges into `exit_blk` aren't dominated by `body`; required 2-block `memset` stores to be in `body` (not `hdr`); fixed stale `n` in Part 2 of `run_range_check_fold`; restricted `collect_dom_derefs` to unique-predecessor chains so off-dominator `free(p)` can never be missed.
- **Wave D.3 (`codegen_a64.blood`):** Verified `Op.Trunc`, cross-block `PtrAdd` folding, and destructive `FMLA` accumulator handling clean; added explicit `<= 0xFFFF_FFFF` guard for `Ty.I32` `Op.Const` in `is_already_zext`.
- **Gate:** `blood check` clean, `118/118` `blood test --release --engine native` passing, `9/9` benchmarks bit-exact, `3/3` self-host stages bit-identical.
