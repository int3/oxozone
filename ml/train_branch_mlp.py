#!/usr/bin/env python3
"""Wave I3: Real 6-App Dynamic Branch-Profile Harvester & Strict 6-Fold LOAO-CV MLP Trainer.

Run via:
    uv run --with numpy python3 ml/train_branch_mlp.py [--reharvest] [--oxo /tmp/oxo]

Architecture:
    - 28 pure structural Q10 IR features (ZERO function names, symbol hashes, or app IDs)
    - 2-Layer MLP: 28 -> 32 (ReLU) -> 16 (ReLU) -> 1 (Sigmoid), quantized to i16 Q10 (Q=1024)
    - Exact pure-integer Q10 forward pass matching `src/ml_policy.blood` to 0 LSB error
    - Strict 6-Fold Leave-One-App-Out Cross-Validation (LOAO-CV) across:
      bsqlite, bgrep, bjq, bawk2, oxozone, compress
"""

from __future__ import annotations

import argparse
import json
import math
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from typing import Any

import numpy as np


REPO_ROOT = Path(__file__).resolve().parent.parent
ML_DIR = REPO_ROOT / "ml"
BENCH_CACHE = REPO_ROOT / "bench" / ".cache"
MACRO_IR_DIR = BENCH_CACHE / "macro_ir"
MACRO_CORPUS_DIR = BENCH_CACHE / "macro_corpus"
BLOOD_REPO_DIR = BENCH_CACHE / "repos" / "blood"
BLOOD_BENCH_MANIFEST = BENCH_CACHE / "ir" / "blood_bench" / "MANIFEST.txt"
ML_POLICY_BLOOD = REPO_ROOT / "src" / "ml_policy.blood"
DATASET_CACHE = ML_DIR / "dataset_cache.npz"
REPORT_PATH = ML_DIR / "loao_cv_report.txt"
REF_VECTORS_PATH = ML_DIR / "reference_vectors.json"
WEIGHTS_NO_BSQLITE_PATH = ML_DIR / "weights_no_bsqlite.json"
WEIGHTS_ALL_PATH = ML_DIR / "weights_all.json"

APPS = ("bsqlite", "bgrep", "bjq", "bawk2", "oxozone", "compress")
NUM_FEATS = 28
H1_DIM = 32
H2_DIM = 16
MIN_EXEC_COUNT = 16

SIGMOID_LUT = np.array(
    [
        0, 0, 1, 1, 1, 1, 2, 2,
        2, 3, 4, 5, 7, 9, 11, 14,
        18, 24, 30, 38, 49, 62, 78, 98,
        122, 152, 187, 228, 275, 329, 387, 448,
        512, 576, 637, 695, 749, 796, 837, 872,
        902, 926, 946, 962, 975, 986, 994, 1000,
        1006, 1010, 1013, 1015, 1017, 1019, 1020, 1021,
        1022, 1022, 1022, 1023, 1023, 1023, 1023, 1024,
        1024,
    ],
    dtype=np.int64,
)


def find_manifest(ir_dir: Path) -> Path:
    for name in ("manifest.txt", "MANIFEST.txt"):
        p = ir_dir / name
        if p.is_file():
            return p
    raise FileNotFoundError(f"Missing manifest in {ir_dir}")


def run_checked(cmd: list[str], *, cwd: Path | None = None, env: dict[str, str] | None = None) -> None:
    res = subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )
    if res.returncode != 0:
        msg = (res.stderr or res.stdout).strip()
        raise RuntimeError(f"Command failed (rc={res.returncode}): {' '.join(cmd)}\n{msg[:1000]}")


def ensure_prof_runtime_obj() -> Path:
    src = ML_DIR / "prof_runtime.c"
    obj = ML_DIR / "prof_runtime.o"
    if not obj.is_file() or src.stat().st_mtime > obj.stat().st_mtime:
        run_checked(["clang", "-O3", "-c", str(src), "-o", str(obj)])
    return obj


def harvest_app(app: str, oxozone_bin: str, prof_obj: Path, jobs: int) -> dict[str, np.ndarray]:
    ir_dir = MACRO_IR_DIR / app / "ir"
    manifest = find_manifest(ir_dir)
    print(f"[harvest] {app}: instrumenting & compiling...", flush=True)
    t0 = time.perf_counter()

    with tempfile.TemporaryDirectory(prefix=f"oxo_prof_{app}_") as tmp:
        tmp_p = Path(tmp)
        meta_dir = tmp_p / "meta"
        exe_path = tmp_p / f"{app}_inst"
        prof_path = tmp_p / "prof.txt"

        build_cmd = [
            oxozone_bin,
            "--batch",
            "--manifest",
            str(manifest),
            "--lto",
            "thin",
            "--no-ml-branch",
            "--instrument-branches",
            str(meta_dir),
            "--jobs",
            str(jobs),
            str(prof_obj),
            "-o",
            str(exe_path),
        ]
        run_checked(build_cmd)
        t_build = time.perf_counter() - t0
        print(f"[harvest] {app}: built in {t_build:.2f}s; running corpus workload...", flush=True)

        base_env = os.environ.copy()
        base_env["OXO_PROF_OUT"] = str(prof_path)

        t_run0 = time.perf_counter()
        if app == "bsqlite":
            run_checked([str(exe_path), "all", "10"], env=base_env)
        elif app == "compress":
            run_checked([str(exe_path)], cwd=BLOOD_REPO_DIR, env=base_env)
        elif app == "oxozone":
            out_bb = tmp_p / "blood_bench"
            run_checked(
                [
                    str(exe_path),
                    "--batch",
                    "--manifest",
                    str(BLOOD_BENCH_MANIFEST),
                    "--lto",
                    "thin",
                    "--direct-exe",
                    "--jobs",
                    "1",
                    "-o",
                    str(out_bb),
                ],
                env=base_env,
            )
        elif app == "bgrep":
            env = base_env.copy()
            env["LC_ALL"] = "C"
            env["BGREP_NO_CACHE"] = "1"
            log_path = str(MACRO_CORPUS_DIR / "log50m.txt")
            run_checked([str(exe_path), "--no-config", "-j1", "-c", "ERROR", log_path], env=env)
            run_checked(
                [str(exe_path), "--no-config", "-j1", "svc-(0[0-9]|1[0-5]).*ms=[89][0-9]{2}", log_path],
                env=env,
            )
        elif app == "bjq":
            env = base_env.copy()
            env["LC_ALL"] = "C"
            run_checked(
                [str(exe_path), "-c", "select(.status >= 400) | {id, level, ms}", str(MACRO_CORPUS_DIR / "events.ndjson")],
                env=env,
            )
            run_checked(
                [str(exe_path), "-r", ".[] | select(.status >= 500) | .id", str(MACRO_CORPUS_DIR / "array15m.json")],
                env=env,
            )
        elif app == "bawk2":
            env = base_env.copy()
            env["LC_ALL"] = "C"
            run_checked(
                [str(exe_path), "-F", r"\t", r'{s+=$3} END{printf "%.0f\n", s}', str(MACRO_CORPUS_DIR / "rows500k.tsv")],
                env=env,
            )
            run_checked(
                [str(exe_path), "-F,", "NR>1 && $5==500 {n++} END{print n}", str(MACRO_CORPUS_DIR / "rows500k.csv")],
                env=env,
            )
        else:
            raise ValueError(f"Unknown app: {app}")
        t_run = time.perf_counter() - t_run0

        # Load metadata features (bid -> (cold_hint, feats))
        meta: dict[int, tuple[int, list[int]]] = {}
        for jf in sorted(meta_dir.glob("shard_*.jsonl")):
            with jf.open("r", encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    rec = json.loads(line)
                    meta[int(rec["id"])] = (int(rec["c"]), rec["f"])

        # Aggregate dynamic counts (multiple sub-workloads append to prof_path)
        counts: dict[int, list[int]] = {}
        if not prof_path.is_file():
            raise RuntimeError(f"Profile output missing for {app}: {prof_path}")
        with prof_path.open("r", encoding="utf-8") as fh:
            for line in fh:
                parts = line.split()
                if len(parts) != 3:
                    continue
                bid = int(parts[0])
                tk = int(parts[1])
                nt = int(parts[2])
                cur = counts.get(bid)
                if cur is None:
                    counts[bid] = [tk, nt]
                else:
                    cur[0] += tk
                    cur[1] += nt

        # Join (meta, counts) keeping branches with total >= MIN_EXEC_COUNT
        feats_list: list[list[int]] = []
        cold_list: list[int] = []
        taken_list: list[int] = []
        ntaken_list: list[int] = []
        matched = 0
        for bid, (tk, nt) in sorted(counts.items()):
            info = meta.get(bid)
            if info is None:
                continue
            matched += 1
            if tk + nt < MIN_EXEC_COUNT:
                continue
            c_hint, fvec = info
            feats_list.append(fvec)
            cold_list.append(c_hint)
            taken_list.append(tk)
            ntaken_list.append(nt)

        X_q10 = np.array(feats_list, dtype=np.int32)
        cold_hint = np.array(cold_list, dtype=np.uint8)
        taken = np.array(taken_list, dtype=np.int64)
        ntaken = np.array(ntaken_list, dtype=np.int64)
        total = taken + ntaken
        y = taken / np.maximum(total, 1)
        print(
            f"[harvest] {app}: run={t_run:.2f}s meta={len(meta)} exec={matched} "
            f"kept(>={MIN_EXEC_COUNT})={len(y)} non_cold={(cold_hint == 0).sum()} "
            f"mean_p={y.mean():.3f} extreme(<=10%|>=90%)={((y <= 0.10) | (y >= 0.90)).mean()*100:.1f}%",
            flush=True,
        )
        return {
            "X_q10": X_q10,
            "cold_hint": cold_hint,
            "taken": taken,
            "ntaken": ntaken,
        }


def harvest_all(oxozone_bin: str, jobs: int, reharvest: bool) -> dict[str, dict[str, np.ndarray]]:
    if not reharvest and DATASET_CACHE.is_file():
        print(f"[harvest] Loading cached dataset from {DATASET_CACHE}", flush=True)
        npz = np.load(DATASET_CACHE)
        data: dict[str, dict[str, np.ndarray]] = {}
        for app in APPS:
            data[app] = {
                "X_q10": npz[f"{app}_X_q10"],
                "cold_hint": npz[f"{app}_cold_hint"],
                "taken": npz[f"{app}_taken"],
                "ntaken": npz[f"{app}_ntaken"],
            }
        return data

    prof_obj = ensure_prof_runtime_obj()
    data = {}
    save_dict: dict[str, np.ndarray] = {}
    for app in APPS:
        d = harvest_app(app, oxozone_bin, prof_obj, jobs)
        data[app] = d
        for k, v in d.items():
            save_dict[f"{app}_{k}"] = v
    np.savez_compressed(DATASET_CACHE, **save_dict)
    print(f"[harvest] Saved dataset cache to {DATASET_CACHE}", flush=True)
    return data


# ============================================================================
# Exact Pure-Integer Q10 MLP Forward Pass (Bit-Exact Parity with ml_policy.blood)
# ============================================================================


def q10_sigmoid_vec(logit_q10: np.ndarray) -> np.ndarray:
    x = logit_q10.astype(np.int64)
    out = np.empty_like(x, dtype=np.int64)
    lo = x <= -8192
    hi = x >= 8192
    mid = (~lo) & (~hi)
    out[lo] = 0
    out[hi] = 1024
    if np.any(mid):
        shifted = x[mid] + 8192
        idx = shifted >> 8
        rem = shifted & 255
        y0 = SIGMOID_LUT[idx]
        y1 = SIGMOID_LUT[idx + 1]
        out[mid] = y0 + (((y1 - y0) * rem + 128) >> 8)
    return out


def q10_predict_batch(
    X_q10: np.ndarray,
    W1: np.ndarray,
    B1: np.ndarray,
    W2: np.ndarray,
    B2: np.ndarray,
    W3: np.ndarray,
    B3: int,
) -> np.ndarray:
    """Exact pure-integer Q10 forward pass matching `ml_predict_branch_prob_q10` to 0 LSB."""
    x = X_q10.astype(np.int64)
    acc1 = B1.astype(np.int64)[None, :] * 1024 + x @ W1.astype(np.int64).T
    h1 = np.where(acc1 > 0, acc1 >> 10, 0)

    acc2 = B2.astype(np.int64)[None, :] * 1024 + h1 @ W2.astype(np.int64).T
    h2 = np.where(acc2 > 0, acc2 >> 10, 0)

    out_acc = np.int64(B3) * 1024 + h2 @ W3.astype(np.int64)
    logit_q10 = out_acc >> 10  # Exact floor div by 1024 matching ml_rshift10_floor
    return q10_sigmoid_vec(logit_q10)


# ============================================================================
# Wu-Larus Static Heuristic Baseline
# ============================================================================


def wu_larus_baseline(X_q10: np.ndarray) -> np.ndarray:
    """Standard static heuristic baseline:
    - direct trap / reaches trap: 0.01 (if true traps) / 0.99 (if false traps)
    - backedge: 0.88 (if true is backedge) / 0.12 (if false is backedge)
    - loop exit: 0.15 (if true exits loop) / 0.85 (if false exits loop)
    - early return: 0.35 (if true ends ret) / 0.65 (if false ends ret)
    - else: 0.50
    """
    n = X_q10.shape[0]
    p = np.full(n, 0.50, dtype=np.float64)

    t_back = X_q10[:, 13] > 0
    f_back = X_q10[:, 14] > 0
    t_exit = X_q10[:, 15] > 0
    f_exit = X_q10[:, 16] > 0
    t_ret = X_q10[:, 18] > 0
    f_ret = X_q10[:, 19] > 0
    t_trap = (X_q10[:, 20] > 0) | (X_q10[:, 24] > 0)
    f_trap = (X_q10[:, 21] > 0) | (X_q10[:, 25] > 0)

    # Apply in ascending priority (lowest priority first, highest priority overwrites)
    p[t_ret & ~f_ret] = 0.35
    p[f_ret & ~t_ret] = 0.65
    p[t_exit & ~f_exit] = 0.15
    p[f_exit & ~t_exit] = 0.85
    p[t_back & ~f_back] = 0.88
    p[f_back & ~t_back] = 0.12
    p[t_trap & ~f_trap] = 0.01
    p[f_trap & ~t_trap] = 0.99
    return p


# ============================================================================
# NumPy Adam Trainer for 28 -> 32 -> 16 -> 1 ReLU MLP
# ============================================================================


def sigmoid_f64(z: np.ndarray) -> np.ndarray:
    z_c = np.clip(z, -30.0, 30.0)
    return 1.0 / (1.0 + np.exp(-z_c))


def train_mlp(
    X_train_q10: np.ndarray,
    y_train: np.ndarray,
    sample_weights: np.ndarray,
    *,
    seed: int = 42,
    epochs: int = 320,
    batch_size: int = 512,
    lr: float = 4e-3,
    l2: float = 4e-4,
) -> dict[str, Any]:
    rng = np.random.default_rng(seed)
    X = X_train_q10.astype(np.float64) / 1024.0
    y = y_train.astype(np.float64)
    w = sample_weights.astype(np.float64)
    w = w * (len(w) / np.maximum(w.sum(), 1e-12))

    # He initialization
    W1 = rng.normal(0.0, math.sqrt(2.0 / NUM_FEATS), size=(H1_DIM, NUM_FEATS))
    B1 = np.zeros(H1_DIM, dtype=np.float64)
    W2 = rng.normal(0.0, math.sqrt(2.0 / H1_DIM), size=(H2_DIM, H1_DIM))
    B2 = np.zeros(H2_DIM, dtype=np.float64)
    W3 = rng.normal(0.0, math.sqrt(1.0 / H2_DIM), size=(H2_DIM,))
    B3 = np.array(0.0, dtype=np.float64)

    params = [W1, B1, W2, B2, W3, B3]
    m_adam = [np.zeros_like(p) for p in params]
    v_adam = [np.zeros_like(p) for p in params]
    beta1, beta2, eps = 0.9, 0.999, 1e-8
    step = 0
    n = X.shape[0]

    for ep in range(epochs):
        # Cosine LR decay
        cur_lr = lr * (0.10 + 0.90 * 0.5 * (1.0 + math.cos(math.pi * ep / epochs)))
        perm = rng.permutation(n)
        for start in range(0, n, batch_size):
            idx = perm[start : start + batch_size]
            xb = X[idx]
            yb = y[idx]
            wb = w[idx]
            wsum = float(wb.sum())
            if wsum <= 0.0:
                continue

            # Forward
            z1 = xb @ W1.T + B1[None, :]
            a1 = np.maximum(0.0, z1)
            z2 = a1 @ W2.T + B2[None, :]
            a2 = np.maximum(0.0, z2)
            logit = a2 @ W3 + B3
            pred = sigmoid_f64(logit)

            # Backward (weighted BCE)
            dlogit = (pred - yb) * (wb / wsum)
            gW3 = dlogit @ a2 + l2 * W3
            gB3 = np.array(dlogit.sum(), dtype=np.float64)

            da2 = np.outer(dlogit, W3)
            dz2 = da2 * (z2 > 0.0)
            gW2 = dz2.T @ a1 + l2 * W2
            gB2 = dz2.sum(axis=0)

            da1 = dz2 @ W2
            dz1 = da1 * (z1 > 0.0)
            gW1 = dz1.T @ xb + l2 * W1
            gB1 = dz1.sum(axis=0)

            grads = [gW1, gB1, gW2, gB2, gW3, gB3]
            step += 1
            b1_corr = 1.0 - beta1**step
            b2_corr = 1.0 - beta2**step
            for pi in range(len(params)):
                m_adam[pi] = beta1 * m_adam[pi] + (1.0 - beta1) * grads[pi]
                v_adam[pi] = beta2 * v_adam[pi] + (1.0 - beta2) * (grads[pi] ** 2)
                m_hat = m_adam[pi] / b1_corr
                v_hat = v_adam[pi] / b2_corr
                params[pi] -= cur_lr * m_hat / (np.sqrt(v_hat) + eps)

            # Keep weights safely inside Q10 i16 dynamic range [-12.0, +12.0]
            for pi in (0, 2, 4):
                np.clip(params[pi], -12.0, 12.0, out=params[pi])
            for pi in (1, 3):
                np.clip(params[pi], -12.0, 12.0, out=params[pi])
            B3 = np.clip(params[5], -12.0, 12.0)
            params[5] = B3

    # Quantize to exact Q10 i16
    W1_q = np.clip(np.round(params[0] * 1024.0), -32000, 32000).astype(np.int16)
    B1_q = np.clip(np.round(params[1] * 1024.0), -32000, 32000).astype(np.int16)
    W2_q = np.clip(np.round(params[2] * 1024.0), -32000, 32000).astype(np.int16)
    B2_q = np.clip(np.round(params[3] * 1024.0), -32000, 32000).astype(np.int16)
    W3_q = np.clip(np.round(params[4] * 1024.0), -32000, 32000).astype(np.int16)
    B3_q = int(np.clip(np.round(float(params[5]) * 1024.0), -32000, 32000))

    return {
        "W1": W1_q,
        "B1": B1_q,
        "W2": W2_q,
        "B2": B2_q,
        "W3": W3_q,
        "B3": B3_q,
    }


def evaluate_predictions(
    p: np.ndarray,
    taken: np.ndarray,
    ntaken: np.ndarray,
) -> dict[str, float]:
    total = taken + ntaken
    y = taken / np.maximum(total, 1)
    log_w = np.log1p(total.astype(np.float64))
    p_c = np.clip(p.astype(np.float64), 1e-6, 1.0 - 1e-6)

    # Unweighted & log-weighted BCE (log-loss) and Brier score
    bce_vec = -(y * np.log(p_c) + (1.0 - y) * np.log(1.0 - p_c))
    brier_vec = (p_c - y) ** 2

    bce = float(bce_vec.mean())
    bce_w = float((bce_vec * log_w).sum() / np.maximum(log_w.sum(), 1e-12))
    brier = float(brier_vec.mean())
    brier_w = float((brier_vec * log_w).sum() / np.maximum(log_w.sum(), 1e-12))

    # Binary direction accuracy (on branches with y != 0.5)
    decided = np.abs(y - 0.5) > 1e-9
    if np.any(decided):
        correct = (p[decided] >= 0.5) == (y[decided] > 0.5)
        acc = float(correct.mean())
        acc_w = float((correct * log_w[decided]).sum() / np.maximum(log_w[decided].sum(), 1e-12))
    else:
        acc = 0.0
        acc_w = 0.0

    # High-confidence cold precision:
    # (a) @ 0.10 / 0.90: predicted cold edge is actually taken < 15% of the time
    pred_cold_10 = (p <= 0.10) | (p >= 0.90)
    if np.any(pred_cold_10):
        actual_cold_edge_rate = np.where(p <= 0.10, y, 1.0 - y)
        hc10_prec = float((actual_cold_edge_rate[pred_cold_10] < 0.15).mean())
        hc10_cov = float(pred_cold_10.mean())
        hc10_cnt = int(pred_cold_10.sum())
    else:
        hc10_prec, hc10_cov, hc10_cnt = float("nan"), 0.0, 0

    # (b) @ Oxozone sinking threshold 64/1024 (~6.25%) / 960/1024 (~93.75%)
    pred_cold_oxo = (p <= 64.0 / 1024.0) | (p >= 960.0 / 1024.0)
    if np.any(pred_cold_oxo):
        actual_cold_edge_rate = np.where(p <= 64.0 / 1024.0, y, 1.0 - y)
        hco_prec = float((actual_cold_edge_rate[pred_cold_oxo] < 0.15).mean())
        hco_cov = float(pred_cold_oxo.mean())
        hco_cnt = int(pred_cold_oxo.sum())
    else:
        hco_prec, hco_cov, hco_cnt = float("nan"), 0.0, 0

    return {
        "n": float(len(y)),
        "bce": bce,
        "bce_w": bce_w,
        "brier": brier,
        "brier_w": brier_w,
        "acc": acc,
        "acc_w": acc_w,
        "hc10_prec": hc10_prec,
        "hc10_cov": hc10_cov,
        "hc10_cnt": float(hc10_cnt),
        "hco_prec": hco_prec,
        "hco_cov": hco_cov,
        "hco_cnt": float(hco_cnt),
    }


def build_train_split(data: dict[str, dict[str, np.ndarray]], train_apps: list[str]) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    xs, ys, ws = [], [], []
    for app in train_apps:
        d = data[app]
        total = d["taken"] + d["ntaken"]
        y = d["taken"] / np.maximum(total, 1)
        # App-balanced, log-execution-weighted sample weights (so every app has equal total weight!)
        w_app = np.log1p(total.astype(np.float64))
        w_app = w_app / np.maximum(w_app.sum(), 1e-12)
        xs.append(d["X_q10"])
        ys.append(y)
        ws.append(w_app)
    return np.concatenate(xs, axis=0), np.concatenate(ys, axis=0), np.concatenate(ws, axis=0)


def format_i16_array(name: str, arr: np.ndarray, per_line: int = 16) -> str:
    flat = arr.reshape(-1).tolist()
    lines = [f"pub const {name}: [i16; {len(flat)}] = ["]
    for i in range(0, len(flat), per_line):
        chunk = ", ".join(str(v) for v in flat[i : i + per_line])
        lines.append(f"    {chunk},")
    lines.append("]")
    return "\n".join(lines)


def emit_weights_to_blood(weights: dict[str, Any]) -> None:
    src = ML_POLICY_BLOOD.read_text(encoding="utf-8")
    begin_marker = "// BEGIN GENERATED ML WEIGHTS"
    end_marker = "// END GENERATED ML WEIGHTS"
    i0 = src.index(begin_marker)
    i1 = src.index(end_marker) + len(end_marker)

    body = "\n".join(
        [
            begin_marker,
            format_i16_array("ML_W1", weights["W1"], per_line=16),
            format_i16_array("ML_B1", weights["B1"], per_line=16),
            format_i16_array("ML_W2", weights["W2"], per_line=16),
            format_i16_array("ML_B2", weights["B2"], per_line=16),
            format_i16_array("ML_W3", weights["W3"], per_line=16),
            f"pub const ML_B3: i16 = {int(weights['B3'])}",
            end_marker,
        ]
    )
    new_src = src[:i0] + body + src[i1:]
    ML_POLICY_BLOOD.write_text(new_src, encoding="utf-8")
    print(f"[emit] Updated quantized Q10 weights in {ML_POLICY_BLOOD}", flush=True)


def save_weights_json(path: Path, weights: dict[str, Any]) -> None:
    obj = {
        "W1": weights["W1"].tolist(),
        "B1": weights["B1"].tolist(),
        "W2": weights["W2"].tolist(),
        "B2": weights["B2"].tolist(),
        "W3": weights["W3"].tolist(),
        "B3": int(weights["B3"]),
    }
    path.write_text(json.dumps(obj, indent=2) + "\n", encoding="utf-8")


def load_weights_json(path: Path) -> dict[str, Any]:
    obj = json.loads(path.read_text(encoding="utf-8"))
    return {
        "W1": np.array(obj["W1"], dtype=np.int16),
        "B1": np.array(obj["B1"], dtype=np.int16),
        "W2": np.array(obj["W2"], dtype=np.int16),
        "B2": np.array(obj["B2"], dtype=np.int16),
        "W3": np.array(obj["W3"], dtype=np.int16),
        "B3": int(obj["B3"]),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Wave I3 Branch-Hotness Harvester & 6-Fold LOAO-CV Trainer")
    ap.add_argument("--oxo", "--oxozone", dest="oxo", default="/tmp/oxo", help="Path to oxo compiler binary (default: /tmp/oxo)")
    ap.add_argument("--jobs", type=int, default=8, help="Parallel compilation workers")
    ap.add_argument("--reharvest", action="store_true", help="Force re-harvesting dynamic branch profiles")
    ap.add_argument("--epochs", type=int, default=320, help="Adam training epochs")
    ap.add_argument("--emit-weights-json", default="", help="Emit a previously saved weights JSON into src/ml_policy.blood and exit")
    args = ap.parse_args()

    if args.emit_weights_json:
        w = load_weights_json(Path(args.emit_weights_json))
        emit_weights_to_blood(w)
        return 0

    data = harvest_all(args.oxo, args.jobs, args.reharvest)

    lines: list[str] = []
    def log(s: str = "") -> None:
        print(s, flush=True)
        lines.append(s)

    log("=" * 108)
    log("Oxozone Wave I3 — Strict 6-Fold Leave-One-App-Out Cross-Validation (LOAO-CV) Report")
    log("Model: Pure-Integer Q10 2-Layer MLP (28 -> 32 -> 16 -> 1, ReLU, 1473 i16 params, 2.9 KB)")
    log(f"Filter: Branches with dynamic count >= {MIN_EXEC_COUNT} | ZERO symbol/function/app-ID features")
    log("=" * 108)
    log()
    log("## 1. Dataset Summary (Real Dynamic Branch Executions across 6 Blood Apps)")
    log("| App | Executed (>=16) | Non-Static-Cold (`c==0`) | Mean Taken | Extreme (<=10% or >=90%) | Total Dyn Execs |")
    log("|---|---:|---:|---:|---:|---:|")
    tot_br = 0
    tot_nc = 0
    tot_dyn = 0
    for app in APPS:
        d = data[app]
        tot = d["taken"] + d["ntaken"]
        y = d["taken"] / np.maximum(tot, 1)
        nc = int((d["cold_hint"] == 0).sum())
        ext = float(((y <= 0.10) | (y >= 0.90)).mean() * 100.0)
        tot_br += len(y)
        tot_nc += nc
        tot_dyn += int(tot.sum())
        log(f"| {app} | {len(y):,} | {nc:,} | {y.mean():.3f} | {ext:.1f}% | {int(tot.sum()):,} |")
    log(f"| **TOTAL** | **{tot_br:,}** | **{tot_nc:,}** | — | — | **{tot_dyn:,}** |")
    log()

    # Strict 6-Fold LOAO-CV
    fold_all_mlp: list[dict[str, float]] = []
    fold_all_wl: list[dict[str, float]] = []
    fold_nc_mlp: list[dict[str, float]] = []
    fold_nc_wl: list[dict[str, float]] = []
    weights_no_bsqlite: dict[str, Any] | None = None

    log("## 2. Strict 6-Fold LOAO-CV — ALL Executed Branches (Held-Out Unseen App, Q10 Integer MLP vs Wu-Larus)")
    log("| Held-Out App | N | WL LogLoss | MLP LogLoss | WL Brier | MLP Brier | WL Acc (Unw/LogW) | MLP Acc (Unw/LogW) | HC<=10% Prec (Cov) | Oxo<=6.2% Prec (Cov) |")
    log("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|")

    nc_rows: list[str] = []
    for held_out in APPS:
        train_apps = [a for a in APPS if a != held_out]
        X_tr, y_tr, w_tr = build_train_split(data, train_apps)
        weights = train_mlp(X_tr, y_tr, w_tr, seed=42, epochs=args.epochs)
        if held_out == "bsqlite":
            weights_no_bsqlite = weights

        d_te = data[held_out]
        p_q10 = q10_predict_batch(
            d_te["X_q10"],
            weights["W1"], weights["B1"],
            weights["W2"], weights["B2"],
            weights["W3"], weights["B3"],
        ) / 1024.0
        p_wl = wu_larus_baseline(d_te["X_q10"])

        m_mlp = evaluate_predictions(p_q10, d_te["taken"], d_te["ntaken"])
        m_wl = evaluate_predictions(p_wl, d_te["taken"], d_te["ntaken"])
        fold_all_mlp.append(m_mlp)
        fold_all_wl.append(m_wl)

        def fmt_p(v: float) -> str:
            return "—" if math.isnan(v) else f"{v*100:.1f}%"

        log(
            f"| {held_out} | {int(m_mlp['n']):,} | {m_wl['bce']:.4f} | {m_mlp['bce']:.4f} "
            f"| {m_wl['brier']:.4f} | {m_mlp['brier']:.4f} "
            f"| {m_wl['acc']*100:.1f}% / {m_wl['acc_w']*100:.1f}% "
            f"| {m_mlp['acc']*100:.1f}% / {m_mlp['acc_w']*100:.1f}% "
            f"| {fmt_p(m_mlp['hc10_prec'])} ({m_mlp['hc10_cov']*100:.1f}%) "
            f"| {fmt_p(m_mlp['hco_prec'])} ({m_mlp['hco_cov']*100:.1f}%) |"
        )

        # Non-static-cold subset (`cold_hint == 0`, i.e., where ML actually acts at runtime!)
        nc_mask = d_te["cold_hint"] == 0
        m_nc_mlp = evaluate_predictions(p_q10[nc_mask], d_te["taken"][nc_mask], d_te["ntaken"][nc_mask])
        m_nc_wl = evaluate_predictions(p_wl[nc_mask], d_te["taken"][nc_mask], d_te["ntaken"][nc_mask])
        fold_nc_mlp.append(m_nc_mlp)
        fold_nc_wl.append(m_nc_wl)
        nc_rows.append(
            f"| {held_out} | {int(m_nc_mlp['n']):,} | {m_nc_wl['bce']:.4f} | {m_nc_mlp['bce']:.4f} "
            f"| {m_nc_wl['brier']:.4f} | {m_nc_mlp['brier']:.4f} "
            f"| {m_nc_wl['acc']*100:.1f}% / {m_nc_wl['acc_w']*100:.1f}% "
            f"| {m_nc_mlp['acc']*100:.1f}% / {m_nc_mlp['acc_w']*100:.1f}% "
            f"| {fmt_p(m_nc_mlp['hc10_prec'])} ({m_nc_mlp['hc10_cov']*100:.1f}%) "
            f"| {fmt_p(m_nc_mlp['hco_prec'])} ({m_nc_mlp['hco_cov']*100:.1f}%) |"
        )

    def avg_metric(ms: list[dict[str, float]], k: str) -> float:
        vals = [m[k] for m in ms if not math.isnan(m[k])]
        return sum(vals) / len(vals) if vals else float("nan")

    log(
        f"| **6-App Mean** | **{tot_br:,}** "
        f"| **{avg_metric(fold_all_wl, 'bce'):.4f}** | **{avg_metric(fold_all_mlp, 'bce'):.4f}** "
        f"| **{avg_metric(fold_all_wl, 'brier'):.4f}** | **{avg_metric(fold_all_mlp, 'brier'):.4f}** "
        f"| **{avg_metric(fold_all_wl, 'acc')*100:.1f}% / {avg_metric(fold_all_wl, 'acc_w')*100:.1f}%** "
        f"| **{avg_metric(fold_all_mlp, 'acc')*100:.1f}% / {avg_metric(fold_all_mlp, 'acc_w')*100:.1f}%** "
        f"| **{avg_metric(fold_all_mlp, 'hc10_prec')*100:.1f}% ({avg_metric(fold_all_mlp, 'hc10_cov')*100:.1f}%)** "
        f"| **{avg_metric(fold_all_mlp, 'hco_prec')*100:.1f}% ({avg_metric(fold_all_mlp, 'hco_cov')*100:.1f}%)** |"
    )
    log()
    log("## 3. Strict 6-Fold LOAO-CV — Non-Static-Cold Branches Only (`c == 0`, Active ML Decision Surface)")
    log("| Held-Out App | N | WL LogLoss | MLP LogLoss | WL Brier | MLP Brier | WL Acc (Unw/LogW) | MLP Acc (Unw/LogW) | HC<=10% Prec (Cov) | Oxo<=6.2% Prec (Cov) |")
    log("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
    for r in nc_rows:
        log(r)
    log(
        f"| **6-App Mean** | **{tot_nc:,}** "
        f"| **{avg_metric(fold_nc_wl, 'bce'):.4f}** | **{avg_metric(fold_nc_mlp, 'bce'):.4f}** "
        f"| **{avg_metric(fold_nc_wl, 'brier'):.4f}** | **{avg_metric(fold_nc_mlp, 'brier'):.4f}** "
        f"| **{avg_metric(fold_nc_wl, 'acc')*100:.1f}% / {avg_metric(fold_nc_wl, 'acc_w')*100:.1f}%** "
        f"| **{avg_metric(fold_nc_mlp, 'acc')*100:.1f}% / {avg_metric(fold_nc_mlp, 'acc_w')*100:.1f}%** "
        f"| **{avg_metric(fold_nc_mlp, 'hc10_prec')*100:.1f}% ({avg_metric(fold_nc_mlp, 'hc10_cov')*100:.1f}%)** "
        f"| **{avg_metric(fold_nc_mlp, 'hco_prec')*100:.1f}% ({avg_metric(fold_nc_mlp, 'hco_cov')*100:.1f}%)** |"
    )
    log()

    # Train final model on all 6 apps and save both full & no-bsqlite variants
    print("[train] Training final 6-app Q10 model...", flush=True)
    X_all, y_all, w_all = build_train_split(data, list(APPS))
    final_weights = train_mlp(X_all, y_all, w_all, seed=42, epochs=args.epochs)
    save_weights_json(WEIGHTS_ALL_PATH, final_weights)
    if weights_no_bsqlite is not None:
        save_weights_json(WEIGHTS_NO_BSQLITE_PATH, weights_no_bsqlite)
    emit_weights_to_blood(final_weights)

    # Generate 8 deterministic reference vectors for bit-exact Blood vs Python parity unit tests
    rng = np.random.default_rng(2026)
    sample_idx = rng.choice(X_all.shape[0], size=min(6, X_all.shape[0]), replace=False)
    ref_vecs: list[list[int]] = [
        [0] * NUM_FEATS,  # all-zero vector
        # canonical hot loop backedge (ult + rhs_zero=0 + true_is_backedge + depth=1)
        [0, 0, 1024, 0, 0, 0, 0, 0, 0, 0, 0, 1024, 0, 1024, 0, 0, 1024, 256, 0, 1024, 0, 0, 0, 0, 0, 0, 1024, 256],
    ]
    for si in sample_idx:
        ref_vecs.append(X_all[int(si)].tolist())
    ref_arr = np.array(ref_vecs, dtype=np.int32)
    ref_preds = q10_predict_batch(
        ref_arr,
        final_weights["W1"], final_weights["B1"],
        final_weights["W2"], final_weights["B2"],
        final_weights["W3"], final_weights["B3"],
    ).tolist()
    ref_out = [{"feats": v, "expected_q10": int(p)} for v, p in zip(ref_vecs, ref_preds)]
    REF_VECTORS_PATH.write_text(json.dumps(ref_out, indent=2) + "\n", encoding="utf-8")
    log("## 4. Bit-Exact Q10 Reference Test Vectors")
    for idx_v, item in enumerate(ref_out):
        log(f"  vec[{idx_v}]: expected_q10 = {item['expected_q10']} ({item['expected_q10']/1024.0:.4f})")

    REPORT_PATH.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"[done] Wrote report to {REPORT_PATH}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
