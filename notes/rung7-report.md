# Rung 7 Report — Waves J0–J3-2: ODR ThinLTO, `noalias`/Deref, Depth-2 Region Splitting, Darwin TLS CC, & AArch64 Switch/`LDP`/`STP` Codegen

**Date:** 2026-12-30  
**Commits:** `01aeac5..0045a7a` (clean post-Rung 7 baseline confirmed at `ef6e361`)  
**Hardware:** Apple M4 Mac mini (`10` cores: 4P+6E, `16 GB` RAM, `arm64-apple-darwin`, Apple Clang `21.0.0`, Blood `0.0.26`)  
**Suites:**
- **Real-World Blood Macro Suite ([`bench/macro_bench.py`](../bench/macro_bench.py)):** 6 large Blood `0.0.26` applications (**824 `.ll` shards** total: `bsqlite` 210, `bgrep` 160, `bjq` 150, `oxozone` 140, `bawk2` 118, `compress` 46), `6` parallel workers, median of `5` runs after adaptive AMFI warmup, `6/6` EXACT stdout/checksum parity.
- **Untouched Holdout Suite ([`bench/holdout_bench.py`](../bench/holdout_bench.py)):** Introduced in `9cd3509` — 4 pure-Blood applications (**234 `.ll` shards**: `bsort` 55, `bdiff` 56, `bmd` 57, `btoml` 66), never profiled or tuned against, `4/4` EXACT parity.
- **3-Stage Bit-Exact Self-Host:** Freshly emitted **153-shard** Oxozone IR, `--batch --lto thin --direct-exe --verify-alloc`.

---

## 1. Benchmark Progression (Apple M4, `oxo --lto thin` vs. `clang -flto=thin`)

### Table 1A: 6-App Real-World Macro Suite (`runs/macro_index.jsonl`, 824 Shards)

| App (Shards) | M4 Baseline (`mini-baseline`) | Wave J0 (`01aeac5`) | Wave J1-2 (`42e33ff`) | Wave J2 (`5101552`) | Wave J3-1 (`ad62ce9`) | Wave J3-2 (`0045a7a`*) | **Clean J3-2 (`ef6e361`)** |
|---|---:|---:|---:|---:|---:|---:|---:|
| `bgrep` (160) | `0.975×` | `0.982×` | `0.977×` | `0.985×` | `0.977×` | `0.940×` | **`0.975×`** *(faster)* |
| `bjq` (150) | `1.127×` | `1.126×` | `1.196×` | `1.207×` | `1.175×` | `1.094×` | **`1.164×`** |
| `bawk2` (118) | `1.244×` | `1.225×` | `1.201×` | `1.185×` | `1.166×` | `1.090×` | **`1.184×`** |
| `compress` (46) | `1.263×` | `1.265×` | `1.220×` | `1.229×` | `1.229×` | `1.218×` | **`1.249×`** |
| `oxozone` (140) | `1.341×` | `1.358×` | `1.329×` | `1.346×` | `1.323×` | `1.326×` | **`1.306×`** |
| `bsqlite` (210) | `1.525×` | `1.325×` | `1.482×` | `1.432×` | `1.432×` | `1.547×`* | **`1.387×`** |
| **6-App Runtime Geomean** | `1.2340×` | `1.2065×` | `1.2245×` | `1.2226×` | `1.2086×` | `1.1870×`* | **`1.2037×`** |
| **Compile+Link Wall (vs `34.63 s`)** | `3.86 s` (`9.07×`) | `3.79 s` (`9.22×`) | `4.01 s` (`8.60×`) | `3.94 s` (`8.83×`) | `4.04 s` (`8.61×`) | `4.79 s`* (`7.14×`) | **`3.91 s` (`8.89×`)** |

_*Note: The initial `wave-j3-2` run (`ad62ce9-dirty`) overlapped with a macOS background task (`4.79 s` compile wall, `bsqlite 1.547×`); re-running uncontended at `ef6e361` (`wave-j3-2-clean`) established the clean Rung 7 exit baseline at **`1.2037×`** runtime geomean and **`3.91 s` (`8.89×`)** compile+link wall._

### Table 1B: 4-App Untouched Holdout Suite (`runs/holdout_index.jsonl`, 234 Shards)

| App (Shards) | Wave J1-2 (`90e8146`) | Wave J2 (`9cd3509`) | Wave J3-1 (`d1ea5cf`) | **Wave J3-2 (`ad62ce9`)** |
|---|---:|---:|---:|---:|
| `bsort` (55) | `1.234×` | `1.225×` | `1.211×` | **`1.122×`** |
| `btoml` (66) | `1.282×` | `1.290×` | `1.272×` | **`1.250×`** |
| `bdiff` (56) | `1.184×` | `1.238×` | `1.232×` | **`1.273×`** |
| `bmd` (57) | `1.233×` | `1.276×` | `1.268×` | **`1.275×`** |
| **4-App Runtime Geomean** | `1.2329×` | `1.2570×` | `1.2454×` | **`1.2285×`** |
| **Compile+Link Wall (vs `8.70 s`)** | `0.86 s` (`10.10×`) | `0.88 s` (`9.88×`) | `0.87 s` (`10.01×`) | **`0.87 s` (`9.97×`)** |

---

## 2. Mechanisms Shipped (All Waves Opus-Audited)

| Commit | Wave | Key Changes & Measured Impact |
|---|---|---|
| `01aeac5` | **J0** | Lazy `available_externally` skip (-15–20% compile wall on discarded bodies), cold dead-slot cleanup (`brotli.decode.text` **`6.03× → 1.33×`**, collapsing the `246 KB` stack frame in `dict_step_inline`), shared multi-`ret` epilogues + CFG verifier (eliminating 2×–3.1× epilogue I-cache duplication), and adaptive AMFI warmup in `bench/macro_bench.py`. |
| `a14bf9b` | **J1-1** | Split ODR-safe `WeakOdr`/`LinkonceOdr` from truly interposable `Weak`/`Linkonce` (unblocking 100% of Blood's `alwaysinline` drop glue from ThinLTO & intra-shard inlining), callsite `noinline`/`alwaysinline` attributes, exact 3-color DFS `has_loops`, and `<= 64 B` `Memmove` load-all-then-store-all SROA. |
| `42e33ff` | **J1-2** | Phase 1.5b bottom-up leaf collapse with private-symbol re-promotion, §6.0 specialization-wrapper ordering, callsite-specific binding approvals + per-callsite `loop_depth`, and fanout-aware Tier 0/1/2 inlining (**>99%** `bsqlite` `alwaysinline` drop elimination). |
| `90e8146`–`d1ea5cf` | **Repo/Bench** | Moved 21 `.blood` sources into `src/`, introduced the untouched 4-app holdout suite (`bench/holdout_bench.py`, `9cd3509`), added ThinLTO-only `bench/render_charts.py`, and anchored `README.md` charts strictly to `oxo --lto thin` vs. `clang -flto=thin`. |
| `5101552` | **J2** | Propagated `noalias` + `dereferenceable(N)` parameter attributes, added strict local-no-store capture analysis and speculated-load metadata clearing, post-LICM relational BCE, multi-loop LICM starvation fix, `VInsert + VShuffle` NEON splat fusion, and generalized repeated-byte `I16`/`I32`/`I64` `run_memset_idiom` + copy-forwarding. |
| `ad62ce9` | **J3-1** | Five linear-scan spill-weight fixes, depth-2 multi-level loop region splitting (`256` blocks / `8` promoted GPRs), and Darwin `_tlv_get_addr` preserve-all CC modeling exact clobber set `{X0, X16, X17, LR, NZCV}` validated by a live `pthread_create` canary test. |
| `0045a7a` | **J3-2** | Affine & bitmask switch lowering (`534` emitted), `Xor(b,1)`/`TBZ`/`TBNZ`/shift-mask peepholes, `+125.6k` scalar `LDP`/`STP` pairs, fail-closed `CC_KIND_UNKNOWN` decoder, and full-64-bit `reg_copy_of` copy elision. |

---

## 3. Verification Gates at Rung 7 Close (`0045a7a` / `ef6e361`)

- **Native & `FileCheck`-Style Tests:** `234 / 234` PASS (`blood check && blood test --release --engine native`).
- **5-Mode Dual-Poisoned Differential Fuzzer (`fuzz/diff_fuzz.py`):** `150/150`–`200/200` PASS (`--verify-alloc`, `--stress-regs 6`, `153/153` macro corpus coverage).
- **Z3 SMT Translation Validator (`fuzz/z3_tv.py`):** `112`–`162` proved (`UNSAT`), `0` counterexamples, `20/20` negative mutation self-tests caught.
- **153-Shard 3-Stage Bit-Exact Zero-`ld` Signed Self-Host:** `Stage 1 == Stage 2 == Stage 3` SHA-256 `aa98b34b...` (`--verify-alloc`, `codesign --verify --strict` OK).
