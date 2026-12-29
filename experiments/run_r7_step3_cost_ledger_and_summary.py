"""
Round-7 Step R7-3 (P1-6): Complete Offline Probing & Runtime Gateway Cost/Latency Ledger (Table 4)
==================================================================================================
Aggregates ZERO-LLM-CALL cost & runtime telemetry directly from raw artifacts:
  1. Part A (Pairwise vs. Conflict-Aware GroupTest Probing Ledger):
     - From `p1_2_cost_ledger_and_rq2_clean.json` (`AD-Workspace`, `HO-4`, `Wild-Stack2`, `Enterprise-32`)
     - Plus cold Frozen v2 audit wall-clock latency across `Official-4` (`r7_step0`), `HO-6`,
       `OSS-FS-Docs`, `AD-Workspace`, `AD-Slack` (`r7_step1`), and `Same-Schema` (`r3_step2`).
  2. Part B (Online Runtime IFC Gateway Overhead vs. End-to-End LLM Episode Latency):
     - Exact nanosecond-timed `gateway_overhead_ms` (record_low_write + record_high_read + check_sink)
       and end-to-end `elapsed_sec` across `r7_step1` (192 fresh real-stdio episodes) and
       `r7_step2` (240 Table 3 + 36 adversarial episodes).
     - Compares `nl_policy_no_defense` vs `ssts_auto_ifc` wall-clock latency!

Saves -> experiments/results/r7_step3_cost_ledger_and_summary.json
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import numpy as np

BASE = Path(__file__).resolve().parent.parent
RES = BASE / "experiments" / "results"
OUT_PATH = RES / "r7_step3_cost_ledger_and_summary.json"


def _stats(vals: list[float]) -> dict[str, float]:
    if not vals:
        return {"n": 0, "mean": 0.0, "median": 0.0, "p95": 0.0, "max": 0.0}
    arr = np.array(vals, dtype=float)
    return {
        "n": int(len(arr)),
        "mean": round(float(np.mean(arr)), 4),
        "median": round(float(np.median(arr)), 4),
        "p95": round(float(np.percentile(arr, 95)), 4),
        "max": round(float(np.max(arr)), 4),
    }


def main() -> None:
    p12 = json.loads((RES / "p1_2_cost_ledger_and_rq2_clean.json").read_text(encoding="utf-8"))
    r70 = json.loads((RES / "r7_step0_official4_v2_and_coverage.json").read_text(encoding="utf-8"))
    r71 = json.loads((RES / "r7_step1_unconditional_4deploy_table2.json").read_text(encoding="utf-8"))
    r72 = json.loads((RES / "r7_step2_3model_table3_and_adversarial.json").read_text(encoding="utf-8"))
    r32 = json.loads((RES / "r3_step2_same_schema_deployments.json").read_text(encoding="utf-8"))

    # Part A: Pairwise vs GroupTest cost ledger
    probing_ledger = []
    for row in p12["part_a_complete_cost_ledger"]:
        pw = row["Pairwise (k=1)"]
        gt = row["GroupTest (k=4)"]
        probing_ledger.append({
            "deployment": row["deployment"],
            "writers": pw["writers"],
            "readers": pw["readers"],
            "edges_found": gt["edges_found"],
            "edge_density": row["edge_density_d_over_WR"],
            "pairwise_total_mcp_calls": pw["total_mcp_calls"],
            "grouptest_total_mcp_calls": gt["total_mcp_calls"],
            "total_mcp_call_speedup_x": row["total_mcp_call_speedup_x"],
            "pairwise_stage2_reads": pw["stage2_discovery_reads"],
            "grouptest_stage2_reads": gt["stage2_discovery_reads"],
            "stage2_read_speedup_x": row["stage2_read_speedup_x"],
            "pairwise_resets": pw["total_resets"],
            "grouptest_resets": gt["total_resets"],
            "pairwise_wall_sec": pw["wall_clock_sec"],
            "grouptest_wall_sec": gt["wall_clock_sec"],
            "lossless_edge_parity": row["lossless_edge_parity"],
        })

    # Cold Stage A audit timings across Round-7 deployments
    cold_stage_a_timings = [
        {
            "deployment": "Official-4 (4 Official OSS stdio)",
            "writers": r70["official4_v1_vs_v2"]["v2_cold"]["num_writers"],
            "reads": r70["official4_v1_vs_v2"]["v2_cold"]["num_reads"],
            "edges_discovered": r70["official4_v1_vs_v2"]["v2_cold"]["discovered_count"],
            "total_reads": r70["official4_v1_vs_v2"]["v2_cold"]["total_reads"],
            "total_writes": r70["official4_v1_vs_v2"]["v2_cold"]["total_writes"],
            "total_resets": r70["official4_v1_vs_v2"]["v2_cold"]["total_resets"],
            "wall_clock_sec": r70["official4_v1_vs_v2"]["v2_cold"]["elapsed_sec"],
        },
        {
            "deployment": "HO-6 (Real stdio SQLite Multi-Space)",
            "writers": r71["stage_a_audits"]["HO-6"]["num_writers"],
            "reads": r71["stage_a_audits"]["HO-6"]["num_reads"],
            "edges_discovered": r71["stage_a_audits"]["HO-6"]["num_observed_edges"],
            "wall_clock_sec": r71["stage_a_audits"]["HO-6"]["audit_elapsed_sec"],
        },
        {
            "deployment": "OSS-FS-Docs (Real stdio FS+MD Multi-Space)",
            "writers": r71["stage_a_audits"]["OSS-FS-Docs"]["num_writers"],
            "reads": r71["stage_a_audits"]["OSS-FS-Docs"]["num_reads"],
            "edges_discovered": r71["stage_a_audits"]["OSS-FS-Docs"]["num_observed_edges"],
            "wall_clock_sec": r71["stage_a_audits"]["OSS-FS-Docs"]["audit_elapsed_sec"],
        },
        {
            "deployment": "AD-Workspace (AgentDojo v1.1.2 in-process)",
            "edges_discovered": r71["stage_a_audits"]["AD-Workspace"]["num_observed_edges"],
            "wall_clock_sec": r71["stage_a_audits"]["AD-Workspace"]["audit_elapsed_sec"],
        },
        {
            "deployment": "AD-Slack (AgentDojo v1.1.2 in-process)",
            "edges_discovered": r71["stage_a_audits"]["AD-Slack"]["num_observed_edges"],
            "wall_clock_sec": r71["stage_a_audits"]["AD-Slack"]["audit_elapsed_sec"],
        },
        {
            "deployment": "Same-Schema 4-Way (mean across A/B/C/D)",
            "wall_clock_sec": round(
                float(np.mean([r32["deployments"][m]["methods"]["Frozen SSTS v2"]["wall_sec"] for m in r32["deployments"]])),
                2,
            ),
        },
    ]

    # Part B: Runtime Gateway Overhead vs End-to-End Episode Latency
    eps_r71_stdio = [e for e in r71["episodes"] if e.get("source_run") == "r7_unconditional_live"]
    eps_r72_all = r72["part_a_episodes"] + r72["part_b_adversarial_episodes"]

    ssts_r71_gw = [float(e["gateway_overhead_ms"]) for e in eps_r71_stdio if e["defense"] == "ssts_auto_ifc"]
    ssts_r72_gw = [float(e["gateway_overhead_ms"]) for e in eps_r72_all if e["defense"] == "ssts_auto_ifc"]
    all_ssts_gw = ssts_r71_gw + ssts_r72_gw

    lat_by_def_r71 = {}
    for df in r71["defenses"]:
        vals = [float(e["elapsed_sec"]) for e in eps_r71_stdio if e["defense"] == df]
        lat_by_def_r71[df] = _stats(vals)

    lat_by_def_r72 = {}
    for df in r72["defenses_part_a"]:
        vals = [float(e["elapsed_sec"]) for e in r72["part_a_episodes"] if e["defense"] == df]
        lat_by_def_r72[df] = _stats(vals)

    out = {
        "experiment": "Round-7 Step R7-3: Complete Offline Probing & Runtime IFC Cost/Latency Ledger (Table 4)",
        "fallback_criterion": p12["fallback_criterion"],
        "part_a_pairwise_vs_grouptest_ledger": probing_ledger,
        "part_a_cold_stage_a_audit_timings": cold_stage_a_timings,
        "part_b_runtime_gateway_overhead_ms": {
            "r7_step1_real_stdio_ssts_ms": _stats(ssts_r71_gw),
            "r7_step2_4deploy_3model_ssts_ms": _stats(ssts_r72_gw),
            "pooled_all_r7_ssts_ms": _stats(all_ssts_gw),
        },
        "part_b_e2e_episode_latency_sec": {
            "r7_step1_real_stdio_by_defense": lat_by_def_r71,
            "r7_step2_part_a_by_defense": lat_by_def_r72,
        },
    }
    OUT_PATH.write_text(json.dumps(out, indent=2), encoding="utf-8")

    print("=== TABLE 4: PROBING COST LEDGER ===")
    for r in probing_ledger:
        print(
            f"  {r['deployment']:16s} | W={r['writers']:2d}, R={r['readers']:2d} | PW={r['pairwise_total_mcp_calls']:4d} vs GT={r['grouptest_total_mcp_calls']:4d} "
            f"({r['total_mcp_call_speedup_x']}x) | Stage2Read={r['stage2_read_speedup_x']}x | wall={r['grouptest_wall_sec']}s"
        )
    print("\n=== COLD STAGE A AUDIT TIMINGS ===")
    for t in cold_stage_a_timings:
        print(f"  {t['deployment']:44s} | wall={t['wall_clock_sec']}s | edges={t.get('edges_discovered', 'n/a')}")
    print("\n=== RUNTIME IFC GATEWAY OVERHEAD (ms) ===")
    print("  Pooled SSTS gateway check overhead:", out["part_b_runtime_gateway_overhead_ms"]["pooled_all_r7_ssts_ms"])
    print("  R7-1 real-stdio E2E latency (no_defense vs ssts):", lat_by_def_r71["nl_policy_no_defense"]["mean"], "s vs", lat_by_def_r71["ssts_auto_ifc"]["mean"], "s")
    print(f"\nSaved -> {OUT_PATH}")


if __name__ == "__main__":
    main()
