# Oxozone — Chronological Record & Notes Index

Single chronological map of every rung, compile-time and runtime benchmarks against `clang -O3` (`opt -O3 | llc -O3`) on Apple Silicon (`arm64-apple-darwin`), and durable engineering lessons. See [runs/index.jsonl](../runs/index.jsonl) for the exact append-only benchmark ledger.

## Chronological Timeline

| Rung | Date | Git SHA | Compile Speed vs. `clang -O3` (70 Blood shards) | Self-Host Runtime vs. `clang -O3` | Compute Geomean vs. `clang -O3` | Key Breakthroughs & Mechanism |
|---|---|---|---|---|---|---|
| **Rung 0: Baseline Backend** | 2026-12-28 | `421ad69` / `2af3b64` | ~12.4× less CPU (`0.19s` vs `2.36s` on 33 shards) | — | — | Verified AArch64 encoder (257/257 bit-exact), Mach-O `.o` emitter (TLV + `__blood_blame` + `__mod_init_func`), 108 MB/s Blood LLVM-IR parser, Opus-audited TPDE-style baseline codegen. |
| **Rung 1–2: Fused `-O3` + Bit-Exact Self-Host** | 2026-12-28 | `c3753e7` | **12.4× less CPU** (`1.06s` vs `13.12s` user; `0.54s` vs `2.07s` wall) | **4.15× slower** (`4.40s` vs `1.06s` user) | *(measuring in Rung 2 baseline)* | SROA/mem2reg (-79% allocas, -65% loads), selective inlining, Click-Cooper super-pass, region-aware LICM, multi-width `V256` NEON, **3-stage bit-for-bit `-O3` self-hosting** (`b28ecd9b...`) across all 70 shards (25 MB). |

## Durable Lessons & Dead Ends (Do Not Repeat)

1. **`ExtractResult` adjacency invariant:** `codegen_a64` writes secondary results at the producer (`UAddOvf`, `CmpXchg`, multi-ret `Call`). Any hoisting/motion pass (`run_licm`, `run_sccp`) MUST keep `ExtractResult` adjacent in the same block; `func_verify_ssa` enforces this strictly.
2. **Vector casts are NOT scalar identities:** `OzoIR` represents `<16 x i8>`, `<16 x i1>`, `<8 x i16>`, and `<8 x i8>` all as `Ty.V128` with lane width in `aux`. Never apply `src_ty == dst_ty` identity folding to `Ty.V128`/`Ty.V256`.
3. **Darwin Mach-O text relocations:** Apple `ld` forbids `Unsigned64` pointer relocations in `__TEXT,__const`. Always route pointer-bearing constant globals to `__DATA,__const` (`MachSecKind.DataConst`).
4. **Negative FP offsets > 256B explode into `SUB + LDR`:** Addressing spills via negative `FP` offsets (`LDUR` only reaches `-256B`) caused 9,723 `SUB` instructions in a single 1.5 MB shard. Always address spill/local slots via positive `SP` offsets (`[sp, #0..32760]`) and never allocate registers/spill slots to `Op.Const` or `Op.SlotAddr`.
