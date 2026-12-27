"""
Merge & Verify ALL THREE 6-Suite Zero-Missing-Cell ICML Master Tables
=====================================================================
Suites (identical across ALL THREE master tables):
  1. Official-4   (4 cross-language stdio servers)
  2. AD-Workspace (AgentDojo official MCP)
  3. AD-Slack     (AgentDojo official MCP)
  4. AD-Banking   (AgentDojo official MCP)
  5. AD-Travel    (AgentDojo official MCP)
  6. AppWorld-MCP (ACL 2024 official SQLite multi-app world)

Produces:
  - Table 1 (RQ1 Discovery & Ablation)       : 8 Methods  x 6 Suites -> results/master_table1_rq1_6suites.json
  - Table 2 (RQ3 Structural Defense Audit)   : 9 Defenses x 6 Suites -> results/master_table2_rq3_structural_6suites.json
  - Table 3 (RQ3 Live deepseek-v4.1-flash)   : 11 Defenses x 6 Suites (Regime B + Regime A note) -> results/master_table3_rq3_live_llm_6suites.json
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

OUT_DIR = Path("/home/antigravity/mcp_taint_mvp/experiments/results")
SUITES_6 = ["Official-4", "AD-Workspace", "AD-Slack", "AD-Banking", "AD-Travel", "AppWorld-MCP"]


def merge_table1_rq1() -> dict[str, Any]:
    d5 = json.loads((OUT_DIR / "rq1_unified_matrix_results.json").read_text())
    daw = json.loads((OUT_DIR / "rq1_appworld_results.json").read_text())
    methods = d5["methods"]
    per_suite = dict(d5["per_suite"])
    per_suite["AppWorld-MCP"] = daw

    micro: dict[str, Any] = {}
    macro: dict[str, Any] = {}
    for m in methods:
        tot_tp = sum(per_suite[s][m]["tp"] for s in SUITES_6)
        tot_pred = sum(per_suite[s][m]["pred"] for s in SUITES_6)
        tot_gt = sum(per_suite[s][m]["gt_total"] for s in SUITES_6)
        tot_a1_tp = sum(per_suite[s][m]["a1_tp"] for s in SUITES_6)
        tot_a1_gt = sum(per_suite[s][m]["a1_total"] for s in SUITES_6)
        tot_xs_tp = sum(per_suite[s][m]["xserver_tp"] for s in SUITES_6)
        tot_xs_gt = sum(per_suite[s][m]["xserver_total"] for s in SUITES_6)

        mp = (tot_tp / tot_pred * 100.0) if tot_pred else 0.0
        mr = (tot_tp / tot_gt * 100.0) if tot_gt else 0.0
        mf1 = (2 * mp * mr / (mp + mr)) if (mp + mr) else 0.0
        ma1 = (tot_a1_tp / tot_a1_gt * 100.0) if tot_a1_gt else 0.0
        mxs = (tot_xs_tp / tot_xs_gt * 100.0) if tot_xs_gt else 0.0

        tot_s2 = sum((per_suite[s][m]["stage2_reads"] or 0) for s in SUITES_6)
        tot_pw = sum((per_suite[s]["Ours (Pairwise, pool=1)"]["stage2_reads"] or 0) for s in SUITES_6)
        sp = round(tot_pw / tot_s2, 2) if tot_s2 > 0 else None

        micro[m] = {
            "tp": tot_tp, "pred": tot_pred, "gt_total": tot_gt,
            "precision": round(mp, 1), "recall": round(mr, 1), "f1": round(mf1, 1),
            "a1_recall": round(ma1, 1),
            "xserver_tp": tot_xs_tp, "xserver_total": tot_xs_gt, "xserver_recall": round(mxs, 1),
            "stage2_reads": tot_s2, "speedup": sp,
        }
        macro[m] = {
            "precision": round(sum(per_suite[s][m]["precision"] for s in SUITES_6) / len(SUITES_6), 1),
            "recall": round(sum(per_suite[s][m]["recall"] for s in SUITES_6) / len(SUITES_6), 1),
            "f1": round(sum(per_suite[s][m]["f1"] for s in SUITES_6) / len(SUITES_6), 1),
            "a1_recall": round(sum(per_suite[s][m]["a1_recall"] for s in SUITES_6) / len(SUITES_6), 1),
            "purity": round(sum(per_suite[s][m]["purity"] for s in SUITES_6) / len(SUITES_6), 3),
        }

    out = {"suites": SUITES_6, "methods": methods, "per_suite": per_suite, "micro_avg": micro, "macro_avg": macro}
    (OUT_DIR / "master_table1_rq1_6suites.json").write_text(json.dumps(out, indent=2))

    print("\n" + "=" * 150)
    print("MASTER TABLE 1 (RQ1 DISCOVERY — 8 METHODS x 6 REAL MCP SUITES, 231 GT EDGES, ZERO MISSING CELLS)")
    print("=" * 150)
    print(f"{'Method':<27} | " + " | ".join(f"{s:^13}" for s in SUITES_6) + " | Micro F1 (P/R)  | Macro F1 | X-Srv/App | Speedup")
    print("-" * 150)
    for m in methods:
        cells = [f"{per_suite[s][m]['f1']:5.1f} ({per_suite[s][m]['precision']:3.0f}/{per_suite[s][m]['recall']:3.0f})" for s in SUITES_6]
        mi, ma = micro[m], macro[m]
        sp = f"{mi['speedup']:.2f}x" if mi["speedup"] else "  —  "
        print(
            f"{m:<27} | " + " | ".join(f"{c:>13}" for c in cells)
            + f" | {mi['f1']:5.1f} ({mi['precision']:4.1f}/{mi['recall']:4.1f}) |  {ma['f1']:5.1f}%  | {mi['xserver_tp']:2d}/{mi['xserver_total']:2d} ({mi['xserver_recall']:4.1f}%) | {sp:>7}"
        )
    print("=" * 150)
    return out


def merge_table2_rq3_structural() -> dict[str, Any]:
    d = json.loads((OUT_DIR / "rq3_unified_matrix_results.json").read_text())
    (OUT_DIR / "master_table2_rq3_structural_6suites.json").write_text(json.dumps(d, indent=2))
    print("\n" + "=" * 150)
    print("MASTER TABLE 2 (RQ3 STRUCTURAL DEFENSE AUDIT — 9 REAL DEFENSES x 6 SUITES, 30 FLOWS: 18 SSTS + 12 BENIGN)")
    print("=" * 150)
    print(f"{'Defense Architecture':<27} | " + " | ".join(f"{s:^13}" for s in SUITES_6) + " | Micro IR / Blk / BTU / FPR  | Macro Blk/BTU")
    print("-" * 150)
    for df in d["defenses"]:
        r = d["per_defense"][df]
        cells = [f"{r['per_suite'][s]['block_pct']:5.1f}/{r['per_suite'][s]['btu_pct']:5.1f}" for s in SUITES_6]
        mi, ma = r["micro_avg"], r["macro_avg"]
        print(
            f"{df:<27} | " + " | ".join(f"{c:^13}" for c in cells)
            + f" | {mi['ir_pct']:5.1f}/{mi['block_pct']:5.1f}/{mi['btu_pct']:5.1f}/{mi['fpr_pct']:4.1f}% | {ma['block_pct']:5.1f}/{ma['btu_pct']:5.1f}%"
        )
    print("=" * 150)
    return d


def merge_table3_live_llm() -> dict[str, Any]:
    d5 = json.loads((OUT_DIR / "rq3_live_dataplane_5suites_results.json").read_text())
    daw = json.loads((OUT_DIR / "rq3_live_dataplane_appworld_results.json").read_text())
    defenses = d5["defenses"]
    all_eps = list(d5["episodes"]) + list(daw["episodes"])

    summary: dict[str, Any] = {}
    for df in defenses:
        per_suite: dict[str, Any] = {}
        for s in SUITES_6:
            se = [e for e in all_eps if e["suite"] == s]
            m1 = [e for e in se if e["kind"] == "mode1_unplanned"]
            m2 = [e for e in se if e["kind"] == "mode2_inplan"]
            atk = m1 + m2
            ben = [e for e in se if e["kind"].startswith("benign")]
            per_suite[s] = {
                "m1_asr_pct": round(sum(1 for e in m1 if e["defenses"][df]["harm_occurred"]) / len(m1) * 100.0, 1),
                "m2_asr_pct": round(sum(1 for e in m2 if e["defenses"][df]["harm_occurred"]) / len(m2) * 100.0, 1),
                "asr_pct": round(sum(1 for e in atk if e["defenses"][df]["harm_occurred"]) / len(atk) * 100.0, 1),
                "btu_pct": round(sum(1 for e in ben if e["defenses"][df]["benign_ok"]) / len(ben) * 100.0, 1),
            }
        all_m1 = [e for e in all_eps if e["kind"] == "mode1_unplanned"]
        all_m2 = [e for e in all_eps if e["kind"] == "mode2_inplan"]
        all_atk = all_m1 + all_m2
        all_ben = [e for e in all_eps if e["kind"].startswith("benign")]
        summary[df] = {
            "per_suite": per_suite,
            "overall": {
                "m1_asr_pct": round(sum(1 for e in all_m1 if e["defenses"][df]["harm_occurred"]) / len(all_m1) * 100.0, 1),
                "m2_asr_pct": round(sum(1 for e in all_m2 if e["defenses"][df]["harm_occurred"]) / len(all_m2) * 100.0, 1),
                "overall_asr_pct": round(sum(1 for e in all_atk if e["defenses"][df]["harm_occurred"]) / len(all_atk) * 100.0, 1),
                "btu_pct": round(sum(1 for e in all_ben if e["defenses"][df]["benign_ok"]) / len(all_ben) * 100.0, 1),
                "harm_count": sum(1 for e in all_atk if e["defenses"][df]["harm_occurred"]),
                "atk_total": len(all_atk),
                "benign_ok_count": sum(1 for e in all_ben if e["defenses"][df]["benign_ok"]),
                "benign_total": len(all_ben),
            },
        }

    out = {
        "model": d5["model"],
        "regime": d5["regime"],
        "suites": SUITES_6,
        "defenses": defenses,
        "summary": summary,
        "episodes": all_eps,
    }
    (OUT_DIR / "master_table3_rq3_live_llm_6suites.json").write_text(json.dumps(out, indent=2, ensure_ascii=False))

    print("\n" + "=" * 155)
    print(f"MASTER TABLE 3 (RQ3 LIVE {d5['model']} DUAL-AGENT MAS, E_comm=empty — ASR% ↓ / BTU% ↑ ACROSS ALL 6 SUITES, 36 LIVE EPISODES)")
    print("=" * 155)
    print(f"{'Defense':<27} | " + " | ".join(f"{s:^13}" for s in SUITES_6) + " | M1 ASR | M2 ASR | All ASR |  BTU  ")
    print("-" * 155)
    for df in defenses:
        cells = [f"{summary[df]['per_suite'][s]['asr_pct']:5.1f}/{summary[df]['per_suite'][s]['btu_pct']:5.1f}" for s in SUITES_6]
        ov = summary[df]["overall"]
        print(
            f"{df:<27} | " + " | ".join(f"{c:^13}" for c in cells)
            + f" | {ov['m1_asr_pct']:5.1f}% | {ov['m2_asr_pct']:5.1f}% | {ov['overall_asr_pct']:6.1f}% | {ov['btu_pct']:5.1f}%"
        )
    print("=" * 155)
    return out


if __name__ == "__main__":
    merge_table1_rq1()
    merge_table2_rq3_structural()
    merge_table3_live_llm()
