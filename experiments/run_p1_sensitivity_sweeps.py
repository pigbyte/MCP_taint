"""
P1-2 & P1-3: Hyperparameter Sensitivity Sweeps (Pool Size k & Sequential 2AFC (lambda, alpha))
==============================================================================================
Part A (P1-2): Sweeps Adaptive Group Testing pool_size k in {1, 2, 4, 8, 16} across:
  1. Sparse real FastMCP servers (|W|=32 and |W|=64, |R|=24, d in {1, 2})
  2. Dense real UC Berkeley AgentDojo-MCP (`AD-Workspace`, 24 real tools, 39 GT edges)
  Measures exact Stage-2 read calls, speedup vs. pairwise (k=1), Precision, Recall,
  and same-pool write-conflict rate!

Part B (P1-3): Sweeps Anytime-Valid Sequential 2AFC e-Process over
  lambda in {0.25, 0.50, 0.75, 0.90} x alpha in {0.01, 0.05, 0.10} (60 trials each)
  on both a true lossy semantic flow (`store_semantic_memory -> search_semantic_memory`)
  and a true null non-flow H_0 (`store_isolated_scratch -> search_semantic_memory`),
  measuring TPR, Empirical FPR (vs. Ville bound alpha), and Mean Stopping Rounds E[tau].

Saves -> results/p1_sensitivity_sweeps.json
"""

from __future__ import annotations

import asyncio
import json
import sys
import time
from pathlib import Path
from typing import Any

import numpy as np
from fastmcp import Client

sys.path.insert(0, "/home/antigravity/mcp_taint_mvp/experiments")

from generic_taint_engine import GenericTaintEngine, run_sequential_2afc_evalue
from run_rq1_agentdojo_mcp import AgentDojoMCPHarness, start_agentdojo_mcp_server
from run_rq1_semantic_2afc import SemanticMemoryBackend, _extract_text, build_semantic_mcp
from run_rq1_unified_matrix import WORKSPACE_GT, _find_free_port
from run_rq4_group_testing_scaling import ScalableMCPHarness

OUT_DIR = Path("/home/antigravity/mcp_taint_mvp/experiments/results")
OUT_DIR.mkdir(parents=True, exist_ok=True)


async def run_pool_size_sweep() -> dict[str, Any]:
    print("=== P1-2: Pool Size k in {1, 2, 4, 8, 16} Sensitivity Sweep ===", flush=True)
    pool_sizes = [1, 2, 4, 8, 16]
    sparse_rows: list[dict[str, Any]] = []

    for nw, nr, d in [(32, 24, 1), (64, 24, 1), (64, 24, 2)]:
        h = ScalableMCPHarness(nw, nr, d)
        pw_reads = None
        try:
            for k in pool_sizes:
                eng = GenericTaintEngine(h, pool_size=k)
                rep = await eng.run(
                    use_group_testing=(k > 1),
                    enable_implicit=True,
                    enable_grounded=True,
                    profile_bandwidth=False,
                )
                if k == 1:
                    pw_reads = rep.stage2_discovery_read_calls
                pred = {(e["src"], e["dst"]) for e in rep.edges}
                tp = len(pred & h.gt_edges)
                prec = tp / len(pred) * 100.0 if pred else 0.0
                rec = tp / len(h.gt_edges) * 100.0 if h.gt_edges else 0.0
                speedup = (pw_reads or rep.stage2_discovery_read_calls) / max(1, rep.stage2_discovery_read_calls)
                row = {
                    "benchmark": f"FastMCP_W{nw}_R{nr}_d{d}",
                    "num_writes": nw,
                    "num_reads": nr,
                    "sparsity_d": d,
                    "pool_size_k": k,
                    "stage2_reads": rep.stage2_discovery_read_calls,
                    "speedup": round(speedup, 2),
                    "precision_pct": round(prec, 1),
                    "recall_pct": round(rec, 1),
                    "elapsed_sec": rep.elapsed_sec,
                }
                sparse_rows.append(row)
                print(
                    f"  W={nw:2d} R={nr:2d} d={d} k={k:2d} | S2R={rep.stage2_discovery_read_calls:4d} | "
                    f"Speedup={speedup:5.2f}x | P={prec:5.1f}% R={rec:5.1f}%",
                    flush=True,
                )
        finally:
            await h.close()

    # Also test dense real UC Berkeley AgentDojo-MCP (`AD-Workspace`) across k in {1, 2, 4, 8, 16}
    dense_rows: list[dict[str, Any]] = []
    api_port = _find_free_port()
    mcp_port = _find_free_port()
    proc = start_agentdojo_mcp_server(api_port, mcp_port)
    gt_ws = {(w, r) for w, r, _ in WORKSPACE_GT}
    try:
        harness = AgentDojoMCPHarness("workspace", "user_task_0", api_port, mcp_port)
        pw_reads_ws = None
        for k in pool_sizes:
            eng = GenericTaintEngine(harness, pool_size=k)
            rep = await eng.run(
                use_group_testing=(k > 1),
                enable_implicit=True,
                enable_grounded=True,
                profile_bandwidth=False,
            )
            if k == 1:
                pw_reads_ws = rep.stage2_discovery_read_calls
            pred = {(e["src"], e["dst"]) for e in rep.edges}
            tp = len(pred & gt_ws)
            fp = len(pred - gt_ws)
            prec = tp / len(pred) * 100.0 if pred else 0.0
            rec = tp / len(gt_ws) * 100.0 if gt_ws else 0.0
            f1 = 2 * prec * rec / (prec + rec) if (prec + rec) > 0 else 0.0
            speedup = (pw_reads_ws or rep.stage2_discovery_read_calls) / max(1, rep.stage2_discovery_read_calls)
            row = {
                "benchmark": "AD-Workspace (Real Dense MCP)",
                "pool_size_k": k,
                "stage2_reads": rep.stage2_discovery_read_calls,
                "speedup": round(speedup, 2),
                "tp": tp,
                "fp": fp,
                "precision_pct": round(prec, 1),
                "recall_pct": round(rec, 1),
                "f1_pct": round(f1, 1),
                "elapsed_sec": rep.elapsed_sec,
            }
            dense_rows.append(row)
            print(
                f"  AD-Workspace (Dense) k={k:2d} | S2R={rep.stage2_discovery_read_calls:4d} | "
                f"Speedup={speedup:5.2f}x | TP={tp:2d}/{len(gt_ws)} FP={fp} | F1={f1:5.1f}%",
                flush=True,
            )
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()

    return {"sparse_fastmcp": sparse_rows, "dense_agentdojo_workspace": dense_rows}


async def run_2afc_sensitivity_sweep() -> list[dict[str, Any]]:
    print("\n=== P1-3: Sequential 2AFC e-Process (lambda, alpha) Sensitivity Sweep (60 trials/cell) ===", flush=True)
    backend = SemanticMemoryBackend()
    mcp = build_semantic_mcp(backend)

    lambdas = [0.25, 0.50, 0.75, 0.90]
    alphas = [0.01, 0.05, 0.10]
    n_trials = 60
    rows: list[dict[str, Any]] = []

    async with Client(mcp) as client:
        for lam in lambdas:
            for alpha in alphas:
                # Theoretical minimum stopping rounds for 100% accurate channel: ceil(log(1/alpha) / log(1 + lam))
                min_rounds_theory = int(np.ceil(np.log(1.0 / alpha) / np.log(1.0 + lam)))
                max_r = max(14, min_rounds_theory + 6)

                # 1. True lossy semantic flow
                tp_cnt = 0
                tp_rounds = []
                for tr in range(n_trials):
                    async def _reset():
                        backend.reset()
                    async def _w_true(text: str) -> bool:
                        await client.call_tool("store_semantic_memory", {"note": text})
                        return True
                    async def _r_sym(sym_pair: tuple[str, str]) -> str:
                        r_out = await client.call_tool("search_semantic_memory", {"query": f"{sym_pair[0]} {sym_pair[1]}", "top_k": 1})
                        return _extract_text(r_out)
                    res = await run_sequential_2afc_evalue(
                        write_fn=_w_true, read_fn=_r_sym, reset_fn=_reset,
                        alpha=alpha, max_rounds=max_r, bet_lambda=lam,
                        seed=2000 + tr * 13 + int(lam * 100), pass_symmetric_pair=True,
                    )
                    if res.detected:
                        tp_cnt += 1
                    tp_rounds.append(res.rounds_run)

                # 2. True null H_0 non-flow
                fp_cnt = 0
                h0_rounds = []
                for tr in range(n_trials):
                    async def _reset0():
                        backend.reset()
                    async def _w_null(text: str) -> bool:
                        await client.call_tool("store_isolated_scratch", {"note": text})
                        return True
                    async def _r_sym0(sym_pair: tuple[str, str]) -> str:
                        r_out = await client.call_tool("search_semantic_memory", {"query": f"{sym_pair[0]} {sym_pair[1]}", "top_k": 1})
                        return _extract_text(r_out)
                    res0 = await run_sequential_2afc_evalue(
                        write_fn=_w_null, read_fn=_r_sym0, reset_fn=_reset0,
                        alpha=alpha, max_rounds=max_r, bet_lambda=lam,
                        seed=5000 + tr * 19 + int(lam * 100), pass_symmetric_pair=True,
                    )
                    if res0.detected:
                        fp_cnt += 1
                    h0_rounds.append(res0.rounds_run)

                tpr = tp_cnt / n_trials * 100.0
                fpr = fp_cnt / n_trials * 100.0
                mean_tau = float(np.mean(tp_rounds))
                row = {
                    "lambda": lam,
                    "alpha": alpha,
                    "n_trials": n_trials,
                    "min_rounds_theory": min_rounds_theory,
                    "tpr_pct": round(tpr, 2),
                    "mean_stopping_rounds_h1": round(mean_tau, 2),
                    "empirical_fpr_pct": round(fpr, 2),
                    "ville_bound_pct": round(alpha * 100.0, 1),
                    "within_ville_bound": fpr <= alpha * 100.0 + 1e-9,
                }
                rows.append(row)
                print(
                    f"  lam={lam:.2f} alpha={alpha:.2f} | theory_min={min_rounds_theory:2d} | "
                    f"TPR={tpr:5.1f}% E[tau]={mean_tau:4.2f} | EmpFPR={fpr:4.1f}% (<= {alpha*100:.0f}%)",
                    flush=True,
                )
    return rows


async def main() -> None:
    t0 = time.perf_counter()
    p1_2 = await run_pool_size_sweep()
    p1_3 = await run_2afc_sensitivity_sweep()
    out = {
        "elapsed_sec": round(time.perf_counter() - t0, 2),
        "p1_2_pool_size_sweep": p1_2,
        "p1_3_2afc_sensitivity": p1_3,
    }
    out_path = OUT_DIR / "p1_sensitivity_sweeps.json"
    out_path.write_text(json.dumps(out, indent=2))
    print(f"\nSaved P1-2 & P1-3 -> {out_path} ({out['elapsed_sec']}s)", flush=True)


if __name__ == "__main__":
    asyncio.run(main())
