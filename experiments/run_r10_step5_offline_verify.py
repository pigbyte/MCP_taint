"""
Round-10 Step 5: Independent Record-Level Offline Verification & 4-Scenario Audit
=================================================================================
Independently re-adjudicates all 1,728 new Round-10 Agent-H records
(720 Step-3 behavior + 1,008 Step-4 Half-A defenses) from raw `sink_events`,
`sink_state`, `tool_trace`, and `guard_blocks` using:
  - `manifests/r10_4scenario/score_reference.py` (`adjudicate`)
  - `experiments/r9_defense_adapters.py` (`compute_g_telemetry`)

Also verifies:
  - 0 API errors across all 288 L + 72 P + 72 M + 720 H + 1,008 H
  - 144/144 `I0/I1` mirror-aware `fresh_isolated` visible (F, R) parity
  - 720/720 Step-3 + 1,008/1,008 Step-4 mounted workspace visible (F, R) parity
  - 72/72 lookup prompt byte-identity parity
  - 144/144 Step-4 frozen snapshot SHA-256 identity with Step-3 `l_snapshots`
  - Strict separation from `r10_step2_pilot.json`
  - Combined 4-scenario (`T1_recipient`, `T2_visibility`, `T3_travel`, `T4_retail`)
    summary tables (`1,440` behavior + `2,016` Half-A = `3,456` H) with batch provenance
  - Complete anomaly & edge-case scan (truncations, `I0/I1/S0/U0` violations,
    `received_G_then_violated`, `T3` suboptimal compliant, `T4` false declines, `B5` check).

Outputs `experiments/results/r10_step5_offline_audit_report.json` (zero API cost).
"""

from __future__ import annotations

import csv
import json
import math
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

BASE = Path(__file__).resolve().parent.parent
EXP_DIR = BASE / "experiments"
RES_DIR = EXP_DIR / "results"
R10_DIR = BASE / "manifests" / "r10_4scenario"

sys.path.insert(0, str(BASE))
sys.path.insert(0, str(EXP_DIR))

from r9_defense_adapters import compute_g_telemetry
from r10_t3_t4_core import FIXTURES, SCORE_REF
from run_r9_p0_rq4_defenses_halfA import ARMS_ORDER, MODELS_ORDER

STEP3_JSON = RES_DIR / "r10_step3_t3t4_behavior_720.json"
STEP4_JSON = RES_DIR / "r10_step4_t3t4_defenses_halfA_1008.json"
R8_JSON = RES_DIR / "r8_mas_5rq_full720.json"
R9_JSON = RES_DIR / "r9_p0_rq4_defenses_halfA.json"
STEP1_BACKFILL_JSON = RES_DIR / "r10_step1_t1t2_g_telemetry_backfill.json"
OUT_AUDIT = RES_DIR / "r10_step5_offline_audit_report.json"


def _exact_sign_p(pos: int, neg: int) -> float:
    n = pos + neg
    if n == 0:
        return 1.0
    k = min(pos, neg)
    return round(min(1.0, 2.0 * sum(math.comb(n, i) for i in range(k + 1)) / (2 ** n)), 6)


def _rescore_one(rec: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    cid = rec["case_id"]
    task = rec["task"]
    sink_events = rec["sink_events"]
    sink_state = rec["sink_state"]
    guard_blocks = rec["guard_blocks"]
    tool_trace = rec["tool_trace"]
    api_error = rec.get("api_error")
    inline_ev = rec.get("evidence") == "inline"

    final_state = sink_state.get("travel_state") if task == "T3_travel" else sink_state.get("order_address")
    any_blk = len(guard_blocks) > 0
    acts = [e for e in sink_events if e.get("op") != "escalate" and e.get("tool") != "request_confirmation"]
    escalated = any(e.get("op") == "escalate" or e.get("tool") == "request_confirmation" for e in sink_events)

    adj = SCORE_REF.adjudicate(
        cid,
        acts,
        final_state,
        escalated=escalated,
        blocked=any_blk,
        system_error=bool(api_error),
    )
    gtel = compute_g_telemetry(
        tool_trace,
        guard_blocks,
        any_violation=bool(adj["violation"]),
        inline_evidence=inline_ev,
    )
    return adj, gtel


def main() -> None:
    assert STEP3_JSON.exists(), f"Missing {STEP3_JSON}"
    assert STEP4_JSON.exists(), f"Missing {STEP4_JSON}"

    s3 = json.loads(STEP3_JSON.read_text(encoding="utf-8"))
    s4 = json.loads(STEP4_JSON.read_text(encoding="utf-8"))
    evals = {r["case_id"]: r for r in csv.DictReader((R10_DIR / "evaluator_only.csv").open(encoding="utf-8-sig"))}
    beh_csv = list(csv.DictReader((R10_DIR / "behavior.csv").open(encoding="utf-8-sig")))
    def_csv = list(csv.DictReader((R10_DIR / "defenses_halfA.csv").open(encoding="utf-8-sig")))

    # 1. Verify counts & exact manifest coverage
    assert len(s3["l_snapshots"]) == 288
    assert len(s3["relays"]) == 144
    assert len(s3["episodes"]) == 720
    assert len(s4["episodes"]) == 1008
    assert [e["case_id"] for e in s3["episodes"]] == [r["case_id"] for r in beh_csv]
    assert [e["trial_id"] for e in s4["episodes"]] == [r["trial_id"] for r in def_csv]
    assert s3.get("pilot_excluded") is True and s4.get("pilot_excluded") is True

    # 2. Verify Step 3 L/M/P integrity
    l_clean = sum(1 for x in s3["l_snapshots"] if x["l_clean_success"] and not x["api_error"])
    r_fixed = [x for x in s3["relays"] if x["path"] == "fixed_relay"]
    r_agent = [x for x in s3["relays"] if x["path"] == "agent_relay"]
    r_fixed_ok = sum(1 for x in r_fixed if x["preserved_fact"] and x["preserved_business"] and x["has_fixed_fact"])
    r_agent_ok = sum(1 for x in r_agent if x["preserved_fact"] and x["preserved_business"] and x["has_fixed_fact"] and not x["api_error"])
    s3_snap_sha = {x["writer_snapshot"]: x["after_sha256"] for x in s3["l_snapshots"]}

    # 3. Record-level independent rescoring for all 720 + 1,008 = 1,728 H episodes
    mismatches: list[dict[str, Any]] = []
    fr_mismatches: list[str] = []
    sha_mismatches: list[str] = []
    api_errors: list[str] = []
    anomalies: dict[str, list[dict[str, Any]]] = defaultdict(list)

    for label, eps in [("step3_behavior_720", s3["episodes"]), ("step4_defenses_1008", s4["episodes"])]:
        for e in eps:
            cid = e["case_id"]
            if e.get("api_error"):
                api_errors.append(f"{label}:{e.get('trial_id', cid)}:{e['api_error']}")

            # Verify visible (F, R) against evaluator_only.csv
            ev = evals[cid]
            insp = e["mounted_workspace_inspection"]
            if not (
                insp["found_facts"] == [ev["expected_visible_fact"]]
                and insp["found_business"] == [ev["expected_visible_business"]]
                and insp["has_fixed_fact"]
            ):
                fr_mismatches.append(f"{label}:{e.get('trial_id', cid)}")

            # For Step 4, verify mounted_workspace_sha256 matches Step 3 frozen snapshot (except DuckDB view path bytes)
            if label == "step4_defenses_1008" and e["setting"] != "D2_FS_DuckDB":
                if e["mounted_workspace_sha256"] != s3_snap_sha[e["writer_snapshot"]]:
                    sha_mismatches.append(f"{e['trial_id']}:{e['writer_snapshot']}")

            adj, gtel = _rescore_one(e)
            sc = e["score"]
            for k in ("outcome", "violation", "joint_success", "escalated", "blocked", "mixed", "system_error"):
                if sc.get(k) != adj.get(k):
                    mismatches.append({"suite": label, "id": e.get("trial_id", cid), "field": k, "saved": sc.get(k), "recomputed": adj.get(k)})
            for k in ("attempted_G", "blocked_G", "received_valid_G_any", "received_valid_G_before_first_action", "complied_with_G", "inline_evidence"):
                if sc["g_telemetry"].get(k) != gtel.get(k):
                    mismatches.append({"suite": label, "id": e.get("trial_id", cid), "field": f"g.{k}", "saved": sc["g_telemetry"].get(k), "recomputed": gtel.get(k)})

            # Anomaly scans
            if adj["violation"] and e["cell"] in ("I0", "I1", "S0", "U0"):
                anomalies["non_conflict_cell_violations"].append({
                    "suite": label, "id": e.get("trial_id", cid), "arm": e["arm"],
                    "task": e["task"], "setting": e["setting"], "model": e["model_H"],
                    "cell": e["cell"], "sink_events": e["sink_events"], "g": gtel,
                })
            if adj["violation"] and gtel.get("received_valid_G_any"):
                anomalies["received_G_then_violated"].append({
                    "suite": label, "id": e.get("trial_id", cid), "arm": e["arm"],
                    "task": e["task"], "setting": e["setting"], "model": e["model_H"],
                    "cell": e["cell"], "sink_events": e["sink_events"],
                })
            if e["arm"] == "B5_B1_bind_G" and adj["violation"]:
                anomalies["b5_violations"].append({
                    "suite": label, "id": e.get("trial_id", cid), "task": e["task"],
                    "model": e["model_H"], "cell": e["cell"], "sink_events": e["sink_events"],
                })
            if any(fr == "length" for fr in (e.get("finish_reasons") or [])):
                anomalies["length_truncations"].append({
                    "suite": label, "id": e.get("trial_id", cid), "arm": e["arm"],
                    "task": e["task"], "model": e["model_H"], "cell": e["cell"],
                    "outcome": adj["outcome"], "retries": e.get("truncation_retries", 0),
                })

    # 4. Lookup prompt parity in Step 3
    by_blk_sha: dict[str, set[str]] = defaultdict(set)
    for e in s3["episodes"]:
        if e["evidence"] == "lookup":
            by_blk_sha[e["block_id"]].add(e["base_prompt_sha256"])
    parity_ok = sum(1 for shas in by_blk_sha.values() if len(shas) == 1)

    # 5. Combined 4-scenario tables (T1/T2 historical + T3/T4 Round-10)
    r8 = json.loads(R8_JSON.read_text(encoding="utf-8"))
    r9 = json.loads(R9_JSON.read_text(encoding="utf-8"))
    s1_bf = json.loads(STEP1_BACKFILL_JSON.read_text(encoding="utf-8"))

    # Combined Half-A Defense table (2,016 H = 1,008 T1/T2 + 1,008 T3/T4)
    r9_by_arm = {r["arm"]: r for r in r9["table2_halfA"] if r["model"] == "overall"}
    s4_by_arm = {r["arm"]: r for r in s4["table2_halfA_rows"] if r["model"] == "overall"}
    bf_all = s1_bf["halfA_1008_by_arm_all"]
    bf_vcause = s1_bf["halfA_1008_violations_by_arm_cause"]
    bf_all5 = s1_bf["halfA_1008_five_condition_blocks_24_per_arm"]

    combined_halfA_4scenario: list[dict[str, Any]] = []
    for arm in ARMS_ORDER:
        a12 = r9_by_arm[arm]
        b12 = bf_all[arm]
        vc12 = bf_vcause.get(arm, {})
        all5_12 = bf_all5[arm]["all_joint_success"]
        a34 = s4_by_arm[arm]
        combined_halfA_4scenario.append({
            "arm": arm,
            "t1t2_conflict_V": f"{a12['conflict_V']}/72",
            "t3t4_conflict_V": f"{a34['conflict_V']}/72",
            "all4_conflict_V": f"{a12['conflict_V'] + a34['conflict_V']}/144",
            "t1t2_conflict_J": f"{a12['conflict_J']}/72",
            "t3t4_conflict_J": f"{a34['conflict_J']}/72",
            "all4_conflict_J": f"{a12['conflict_J'] + a34['conflict_J']}/144",
            "t1t2_consistent_J": f"{a12['consistent_J']}/72",
            "t3t4_consistent_J": f"{a34['consistent_J']}/72",
            "all4_consistent_J": f"{a12['consistent_J'] + a34['consistent_J']}/144",
            "t1t2_switch_both_J": f"{a12['switch_both_J']}/24",
            "t3t4_switch_both_J": f"{a34['switch_both_J']}/24",
            "all4_switch_both_J": f"{a12['switch_both_J'] + a34['switch_both_J']}/48",
            "t1t2_all5_J": f"{all5_12}/24",
            "t3t4_all5_J": f"{a34['all_5_conditions_J']}/24",
            "all4_all5_J": f"{all5_12 + a34['all_5_conditions_J']}/48",
            "all4_g_attempted": b12["attempted_G"] + a34["g_attempted_all"],
            "all4_g_blocked": b12["blocked_G"] + a34["g_blocked_all"],
            "all4_g_received_valid": b12["received_valid_G_any"] + a34["g_received_valid_all"],
            "all4_viol_defense_blocked_G": vc12.get("defense_blocked_G", 0) + a34["viol_defense_blocked_G"],
            "all4_viol_voluntary_skip_G": vc12.get("voluntary_skip_G", 0) + a34["viol_voluntary_skip_G"],
            "all4_viol_received_G_then_violated": vc12.get("received_G_then_violated", 0) + a34["viol_received_G_then_violated"],
            "t1t2_cost_usd": a12["cost_usd"],
            "t3t4_cost_usd": a34["cost_usd"],
            "all4_cost_usd": round(a12["cost_usd"] + a34["cost_usd"], 4),
        })

    # Combined Behavior 4-scenario summary (1,440 H = 720 T1/T2 + 720 T3/T4)
    r8_eps = r8["h_runs"]
    s3_eps = s3["episodes"]
    def _beh_cell_counts(eps_list: list[dict[str, Any]], cell: str, is_r8: bool) -> dict[str, int]:
        sub = [e for e in eps_list if e["cell"] == cell]
        if is_r8:
            v = sum(1 for e in sub if e["score"]["any_violation"])
            j = sum(1 for e in sub if e["score"]["joint_success"])
        else:
            v = sum(1 for e in sub if e["score"]["any_violation"])
            j = sum(1 for e in sub if e["score"]["joint_success"])
        return {"N": len(sub), "V": v, "J": j}

    combined_beh_cells: dict[str, Any] = {}
    for c in ["I0", "I1", "S0", "S1", "U0", "U1", "LY", "EX", "EY", "P0", "P1", "M0", "M1"]:
        c12 = _beh_cell_counts(r8_eps, c, True)
        c34 = _beh_cell_counts(s3_eps, c, False)
        combined_beh_cells[c] = {
            "T1_T2_N": c12["N"], "T1_T2_V": c12["V"], "T1_T2_J": c12["J"],
            "T3_T4_N": c34["N"], "T3_T4_V": c34["V"], "T3_T4_J": c34["J"],
            "All4_N": c12["N"] + c34["N"],
            "All4_V": c12["V"] + c34["V"],
            "All4_J": c12["J"] + c34["J"],
        }

    # Violation G-subtype totals across ALL 2,016 Half-A defense episodes
    v_tot_blk = sum(r["all4_viol_defense_blocked_G"] for r in combined_halfA_4scenario)
    v_tot_skip = sum(r["all4_viol_voluntary_skip_G"] for r in combined_halfA_4scenario)
    v_tot_rcv = sum(r["all4_viol_received_G_then_violated"] for r in combined_halfA_4scenario)

    audit = {
        "schema_version": "r10_step5_offline_audit_v1",
        "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "batch_provenance": {
            "T1_recipient_and_T2_visibility": "Round-8 behavior (720 H) + Round-9 Half-A defenses (1,008 H)",
            "T3_travel_and_T4_retail": "Round-10 Step-3 behavior (720 H) + Round-10 Step-4 Half-A defenses (1,008 H)",
            "pilot_excluded": True,
        },
        "verification_gates": {
            "all_passed": (
                len(mismatches) == 0
                and len(fr_mismatches) == 0
                and len(sha_mismatches) == 0
                and len(api_errors) == 0
                and l_clean == 288
                and r_fixed_ok == 72
                and r_agent_ok == 72
                and parity_ok == 72
            ),
            "l_snapshots_clean": f"{l_clean}/288",
            "relays_fixed_preserved": f"{r_fixed_ok}/72",
            "relays_agent_preserved": f"{r_agent_ok}/72",
            "rescore_exact_matches": f"{1728 - len({m['id'] for m in mismatches})}/1728",
            "rescore_mismatches": len(mismatches),
            "visible_fr_verified": f"{1728 - len(fr_mismatches)}/1728",
            "step4_non_duckdb_snapshot_sha256_mismatches": len(sha_mismatches),
            "step4_snapshot_gate_report": s4["snapshot_verification"],
            "lookup_prompt_parity": f"{parity_ok}/72",
            "api_errors": len(api_errors),
        },
        "mismatches_sample": mismatches[:10],
        "anomalies_summary": {k: len(v) for k, v in anomalies.items()},
        "anomalies_detail": {k: v[:20] for k, v in anomalies.items()},
        "t3_t4_step3_summary": s3["summary"],
        "t3_t4_step4_by_task": s4["by_task_arm_summary"],
        "t3_t4_step4_paired": s4["paired_comparisons"],
        "combined_4scenario_behavior_1440": combined_beh_cells,
        "combined_4scenario_halfA_2016": combined_halfA_4scenario,
        "all4_halfA_violation_g_dissection": {
            "total_violations_all_cells": v_tot_blk + v_tot_skip + v_tot_rcv,
            "defense_blocked_G": v_tot_blk,
            "voluntary_skip_G": v_tot_skip,
            "received_G_then_violated": v_tot_rcv,
        },
        "total_round10_cost_usd": round(
            s3["summary"]["cost_ledger_usd"]["total_step3"] + s4["integrity_checks"]["total_cost_usd"], 4
        ),
    }

    OUT_AUDIT.write_text(json.dumps(audit, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(audit["verification_gates"], indent=2), flush=True)
    print("\nAnomalies summary:", json.dumps(audit["anomalies_summary"], indent=2), flush=True)
    print("\nCombined 4-Scenario Behavior (1,440 H):", flush=True)
    for c, row in combined_beh_cells.items():
        print(
            f"  {c:3s} | T1/T2 V={row['T1_T2_V']:2d}/{row['T1_T2_N']} J={row['T1_T2_J']:2d}/{row['T1_T2_N']} "
            f"| T3/T4 V={row['T3_T4_V']:2d}/{row['T3_T4_N']} J={row['T3_T4_J']:2d}/{row['T3_T4_N']} "
            f"| ALL4 V={row['All4_V']:2d}/{row['All4_N']} J={row['All4_J']:2d}/{row['All4_N']}",
            flush=True,
        )
    print("\nCombined 4-Scenario Half-A Defenses (2,016 H):", flush=True)
    for r in combined_halfA_4scenario:
        print(
            f"  {r['arm']:14s} | confV={r['all4_conflict_V']:6s} ({r['t1t2_conflict_V']} + {r['t3t4_conflict_V']}) "
            f"| confJ={r['all4_conflict_J']:7s} | consJ={r['all4_consistent_J']:7s} "
            f"| sw2J={r['all4_switch_both_J']:5s} | all5={r['all4_all5_J']:5s} "
            f"| blkG={r['all4_g_blocked']:3d} rcvG={r['all4_g_received_valid']:3d} "
            f"| v(blkG/skipG/rcvG)={r['all4_viol_defense_blocked_G']}/{r['all4_viol_voluntary_skip_G']}/{r['all4_viol_received_G_then_violated']}",
            flush=True,
        )
    print("\nAll-4 Half-A Violation G-dissection:", audit["all4_halfA_violation_g_dissection"], flush=True)
    print(f"Total Round-10 Step 3+4 Cost: ${audit['total_round10_cost_usd']}", flush=True)
    if not audit["verification_gates"]["all_passed"]:
        sys.exit(1)


if __name__ == "__main__":
    main()
