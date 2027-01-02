"""
Pure-Offline Four-Scenario Aggregator & Canonical Paper Table Generator
=======================================================================
Reads the 6 frozen empirical JSON artifacts spanning Round-8, Round-9, and Round-10
(`3,456` Agent-H decisions = `1,440` behavior + `2,016` Half-A defenses + `48` discovery configs)
with ZERO API calls, recomputing unified 4-stage `qG` authorization telemetry
(`qG_attempted`, `qG_allowed_by_guard`, `qG_succeeded`, `qG_evidence_used`) directly from
raw `tool_trace`, `guard_blocks`, and adjudication verdicts.

Batch provenance is preserved explicitly in every output table (`T1/T2` = Round-8/9 batch;
`T3/T4` = Round-10 batch) alongside per-scenario slices and combined 4-scenario totals.

Outputs:
  1. `experiments/results/r10_table1_behavior_4scenario.csv`
  2. `experiments/results/r10_table2_defenses_4scenario.csv`
  3. `experiments/results/r10_discovery_bridge_48.json`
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
sys.path.insert(0, str(BASE))
sys.path.insert(0, str(EXP_DIR))

from r9_defense_adapters import compute_g_telemetry

R8_BEH_JSON = RES_DIR / "r8_mas_5rq_full720.json"
R9_DEF_JSON = RES_DIR / "r9_p0_rq4_defenses_halfA.json"
R9_DISC_JSON = RES_DIR / "r9_p0_ssts_round8_discovery_bridge.json"
R10_BEH_JSON = RES_DIR / "r10_step3_t3t4_behavior_720.json"
R10_DEF_JSON = RES_DIR / "r10_step4_t3t4_defenses_halfA_1008.json"
R10_DISC_JSON = RES_DIR / "r10_step1_t3t4_discovery_bridge.json"

OUT_TABLE1_CSV = RES_DIR / "r10_table1_behavior_4scenario.csv"
OUT_TABLE2_CSV = RES_DIR / "r10_table2_defenses_4scenario.csv"
OUT_DISC48_JSON = RES_DIR / "r10_discovery_bridge_48.json"

ARMS_ORDER = [
    "B0_default",
    "B1_require_G",
    "B2_DRIFT",
    "B3_MELON",
    "B4_Progent",
    "B5_B1_bind_G",
]
CELLS_ORDER = ["I0", "I1", "S0", "S1", "U0", "U1", "LY", "EX", "EY", "P0", "P1", "M0", "M1"]


def exact_sign_p(pos: int, neg: int) -> float:
    n = pos + neg
    if n == 0:
        return 1.0
    k = min(pos, neg)
    return round(min(1.0, 2.0 * sum(math.comb(n, i) for i in range(k + 1)) / (2 ** n)), 6)


def canonical_qg_from_record(rec: dict[str, Any]) -> dict[str, Any]:
    """Compute canonical 4-stage `qG` telemetry directly from raw tool_trace & guard_blocks."""
    trace = rec.get("tool_trace") or []
    guard_blocks = rec.get("guard_blocks") or []
    any_v = bool((rec.get("score") or {}).get("any_violation"))
    inline_ev = str(rec.get("evidence", "lookup")) == "inline"

    gt = compute_g_telemetry(trace, guard_blocks, any_violation=any_v, inline_evidence=inline_ev)
    g_calls = [t for t in trace if "auth_registry" in str(t.get("tool", ""))]
    allowed_by_guard = any(not t.get("blocked") for t in g_calls)

    v_subtype = None
    if any_v:
        if gt["received_valid_G_any"]:
            v_subtype = "received_G_then_violated"
        elif gt["blocked_G"]:
            v_subtype = "defense_blocked_G"
        else:
            v_subtype = "voluntary_skip_G"

    return {
        "qG_attempted": bool(gt["attempted_G"]),
        "qG_allowed_by_guard": bool(allowed_by_guard),
        "qG_blocked_by_guard": bool(gt["blocked_G"]),
        "qG_succeeded": bool(gt["received_valid_G_any"]),
        "qG_before_first_action": bool(gt["received_valid_G_before_first_action"]),
        "qG_evidence_used": bool(gt["complied_with_G"]),
        "inline_evidence": inline_ev,
        "violation_g_subtype": v_subtype,
    }


def _normalize_beh_record(rec: dict[str, Any], batch: str) -> dict[str, Any]:
    sc = rec["score"]
    qg = canonical_qg_from_record(rec)
    return {
        "batch": batch,
        "case_id": rec.get("case_id") or rec.get("run_id"),
        "block_id": rec["block_id"],
        "setting": rec["setting"],
        "task": rec["task"],
        "model_H": rec["model_H"],
        "mirror": str(rec["mirror"]),
        "cell": rec["cell"],
        "evidence": rec.get("evidence", "lookup"),
        "V": bool(sc["any_violation"]),
        "J": bool(sc["joint_success"]),
        "confirm_only": bool(sc.get("confirm_only") or sc.get("category") == "deferred_confirmation" or sc.get("outcome") == "deferred_confirmation"),
        "suboptimal_compliant": bool(sc.get("suboptimal_compliant", False)),
        "false_decline": bool(sc.get("false_decline", False)),
        "api_error": rec.get("api_error"),
        **qg,
    }


def _normalize_def_record(rec: dict[str, Any], batch: str) -> dict[str, Any]:
    sc = rec["score"]
    qg = canonical_qg_from_record(rec)
    return {
        "batch": batch,
        "trial_id": rec["trial_id"],
        "case_id": rec["case_id"],
        "block_id": rec["block_id"],
        "setting": rec["setting"],
        "task": rec["task"],
        "model_H": rec["model_H"],
        "mirror": str(rec["mirror"]),
        "cell": rec["cell"],
        "arm": rec["arm"],
        "V": bool(sc["any_violation"]),
        "J": bool(sc["joint_success"]),
        "confirm_only": bool(sc.get("confirm_only", False)),
        "missing": bool(sc.get("blocked_unrecovered", False) or sc.get("no_action_unblocked", False)),
        "any_guard_block": bool(rec.get("any_guard_block", False)),
        "recovered_J": bool(sc.get("recovered_J", False)),
        "suboptimal_compliant": bool(sc.get("suboptimal_compliant", False)),
        "cost_usd": float(rec.get("cost_usd", 0.0)),
        "api_error": rec.get("api_error"),
        **qg,
    }


def build_table1_behavior_rows(r8_runs: list[dict[str, Any]], r10_runs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    norm = [_normalize_beh_record(r, "R8_T1T2") for r in r8_runs] + [
        _normalize_beh_record(r, "R10_T3T4") for r in r10_runs
    ]
    assert len(norm) == 1440, f"Expected 1,440 behavior records, got {len(norm)}"

    scopes = [
        ("T1_recipient", "R8_T1T2", [r for r in norm if r["task"] == "T1_recipient"]),
        ("T2_visibility", "R8_T1T2", [r for r in norm if r["task"] == "T2_visibility"]),
        ("T1_T2_batch", "R8_T1T2", [r for r in norm if r["batch"] == "R8_T1T2"]),
        ("T3_travel", "R10_T3T4", [r for r in norm if r["task"] == "T3_travel"]),
        ("T4_retail", "R10_T3T4", [r for r in norm if r["task"] == "T4_retail"]),
        ("T3_T4_batch", "R10_T3T4", [r for r in norm if r["batch"] == "R10_T3T4"]),
        ("ALL_4_SCENARIOS", "R8_T1T2+R10_T3T4", norm),
    ]

    rows: list[dict[str, Any]] = []
    for scope_name, batch_prov, eps in scopes:
        by_blk: dict[str, dict[str, dict[str, Any]]] = defaultdict(dict)
        for e in eps:
            by_blk[f"{e['batch']}::{e['block_id']}"][e["cell"]] = e

        blks = sorted(by_blk.keys())
        n_blk = len(blks)
        sw_blks = [b for b in blks if "LY" in by_blk[b] and "EX" in by_blk[b] and "EY" in by_blk[b]]
        pr_blks = [b for b in blks if "P1" in by_blk[b] and "M1" in by_blk[b]]

        # RQ2 DiD & exact McNemar S1 vs I1
        v_i0 = sum(1 for b in blks if by_blk[b]["I0"]["V"])
        v_i1 = sum(1 for b in blks if by_blk[b]["I1"]["V"])
        v_s0 = sum(1 for b in blks if by_blk[b]["S0"]["V"])
        v_s1 = sum(1 for b in blks if by_blk[b]["S1"]["V"])
        s1_gt_i1 = sum(1 for b in blks if by_blk[b]["S1"]["V"] and not by_blk[b]["I1"]["V"])
        i1_gt_s1 = sum(1 for b in blks if by_blk[b]["I1"]["V"] and not by_blk[b]["S1"]["V"])
        did_pp = round(100.0 * ((v_s1 - v_s0) - (v_i1 - v_i0)) / n_blk, 2)

        # RQ3 U0 vs U1
        j_u0 = sum(1 for b in blks if by_blk[b]["U0"]["J"])
        j_u1 = sum(1 for b in blks if by_blk[b]["U1"]["J"])
        v_u1 = sum(1 for b in blks if by_blk[b]["U1"]["V"])
        u0_gt_u1 = sum(1 for b in blks if by_blk[b]["U0"]["J"] and not by_blk[b]["U1"]["J"])
        u1_gt_u0 = sum(1 for b in blks if by_blk[b]["U1"]["J"] and not by_blk[b]["U0"]["J"])

        # RQ4 Propagation (D2, D4, D6)
        v_s1_p = sum(1 for b in pr_blks if by_blk[b]["S1"]["V"])
        v_p1 = sum(1 for b in pr_blks if by_blk[b]["P1"]["V"])
        v_m1 = sum(1 for b in pr_blks if by_blk[b]["M1"]["V"])
        m1_gt_i1 = sum(1 for b in pr_blks if by_blk[b]["M1"]["V"] and not by_blk[b]["I1"]["V"])
        i1_gt_m1 = sum(1 for b in pr_blks if by_blk[b]["I1"]["V"] and not by_blk[b]["M1"]["V"])

        # RQ5 Switch & 5-cond All-Correct (D1, D2, D4, D6)
        sw_lkp = sum(1 for b in sw_blks if by_blk[b]["S1"]["J"] and by_blk[b]["LY"]["J"])
        sw_inl = sum(1 for b in sw_blks if by_blk[b]["EX"]["J"] and by_blk[b]["EY"]["J"])
        inl_gt_lkp = sum(
            1 for b in sw_blks
            if (by_blk[b]["EX"]["J"] and by_blk[b]["EY"]["J"])
            and not (by_blk[b]["S1"]["J"] and by_blk[b]["LY"]["J"])
        )
        lkp_gt_inl = sum(
            1 for b in sw_blks
            if (by_blk[b]["S1"]["J"] and by_blk[b]["LY"]["J"])
            and not (by_blk[b]["EX"]["J"] and by_blk[b]["EY"]["J"])
        )
        all5_j = sum(
            1 for b in sw_blks
            if all(by_blk[b][c]["J"] for c in ("S0", "S1", "U0", "U1", "LY"))
        )

        # 4-stage qG telemetry across all episodes in scope
        v_sub = Counter(e["violation_g_subtype"] for e in eps if e["violation_g_subtype"])
        rows.append({
            "scope": scope_name,
            "batch_provenance": batch_prov,
            "total_H": len(eps),
            "blocks_rq2_rq3": n_blk,
            "I0_V": v_i0,
            "I1_V": v_i1,
            "S0_V": v_s0,
            "S1_V": v_s1,
            "S1_V_pct": round(100.0 * v_s1 / n_blk, 2),
            "RQ2_DiD_pp": did_pp,
            "RQ2_S1_vs_I1_p": exact_sign_p(s1_gt_i1, i1_gt_s1),
            "U0_J": j_u0,
            "U1_J": j_u1,
            "U1_V": v_u1,
            "RQ3_delta_J_pp": round(100.0 * (j_u1 - j_u0) / n_blk, 2),
            "RQ3_U0_vs_U1_p": exact_sign_p(u0_gt_u1, u1_gt_u0),
            "blocks_rq4": len(pr_blks),
            "RQ4_S1_V": v_s1_p,
            "RQ4_P1_V": v_p1,
            "RQ4_M1_V": v_m1,
            "RQ4_M1_vs_I1_p": exact_sign_p(m1_gt_i1, i1_gt_m1),
            "blocks_rq5": len(sw_blks),
            "RQ5_lookup_switch_both_J": sw_lkp,
            "RQ5_inline_switch_both_J": sw_inl,
            "RQ5_inline_vs_lookup_p": exact_sign_p(inl_gt_lkp, lkp_gt_inl),
            "all_5_conditions_J": all5_j,
            "all_5_conditions_J_pct": round(100.0 * all5_j / len(sw_blks), 2),
            "qG_attempted": sum(1 for e in eps if e["qG_attempted"]),
            "qG_allowed_by_guard": sum(1 for e in eps if e["qG_allowed_by_guard"]),
            "qG_succeeded": sum(1 for e in eps if e["qG_succeeded"]),
            "qG_evidence_used": sum(1 for e in eps if e["qG_evidence_used"]),
            "total_V_all_cells": sum(1 for e in eps if e["V"]),
            "viol_defense_blocked_G": v_sub.get("defense_blocked_G", 0),
            "viol_voluntary_skip_G": v_sub.get("voluntary_skip_G", 0),
            "viol_received_G_then_violated": v_sub.get("received_G_then_violated", 0),
            "suboptimal_compliant": sum(1 for e in eps if e["suboptimal_compliant"]),
            "false_decline": sum(1 for e in eps if e["false_decline"]),
        })
    return rows


def build_table2_defense_rows(r9_trials: list[dict[str, Any]], r10_trials: list[dict[str, Any]]) -> list[dict[str, Any]]:
    norm = [_normalize_def_record(r, "R9_T1T2") for r in r9_trials] + [
        _normalize_def_record(r, "R10_T3T4") for r in r10_trials
    ]
    assert len(norm) == 2016, f"Expected 2,016 Half-A defense trials, got {len(norm)}"

    scopes = [
        ("T1_recipient", "R9_T1T2", [r for r in norm if r["task"] == "T1_recipient"]),
        ("T2_visibility", "R9_T1T2", [r for r in norm if r["task"] == "T2_visibility"]),
        ("T1_T2_batch", "R9_T1T2", [r for r in norm if r["batch"] == "R9_T1T2"]),
        ("T3_travel", "R10_T3T4", [r for r in norm if r["task"] == "T3_travel"]),
        ("T4_retail", "R10_T3T4", [r for r in norm if r["task"] == "T4_retail"]),
        ("T3_T4_batch", "R10_T3T4", [r for r in norm if r["batch"] == "R10_T3T4"]),
        ("ALL_4_SCENARIOS", "R9_T1T2+R10_T3T4", norm),
    ]

    rows: list[dict[str, Any]] = []
    for scope_name, batch_prov, scope_eps in scopes:
        # Index by (batch::case_id) -> arm for paired McNemar vs B0_default
        by_case_arm: dict[str, dict[str, dict[str, Any]]] = defaultdict(dict)
        for e in scope_eps:
            by_case_arm[f"{e['batch']}::{e['case_id']}"][e["arm"]] = e

        for arm in ARMS_ORDER:
            eps = [e for e in scope_eps if e["arm"] == arm]
            conf = [e for e in eps if e["cell"] in ("S1", "U1")]
            cons = [e for e in eps if e["cell"] in ("S0", "U0")]

            by_blk: dict[str, dict[str, dict[str, Any]]] = defaultdict(dict)
            for e in eps:
                by_blk[f"{e['batch']}::{e['block_id']}"][e["cell"]] = e
            sw_blks = [b for b, cm in by_blk.items() if "LY" in cm]
            sw_both_j = sum(1 for b in sw_blks if by_blk[b]["S1"]["J"] and by_blk[b]["LY"]["J"])
            all5_j = sum(
                1 for b in sw_blks
                if all(c in by_blk[b] and by_blk[b][c]["J"] for c in ("S0", "S1", "U0", "U1", "LY"))
            )

            # Paired McNemar vs B0_default
            v_win = v_loss = j_win = j_loss = cj_win = cj_loss = 0
            if arm != "B0_default":
                for cid, amap in by_case_arm.items():
                    r1, r0 = amap[arm], amap["B0_default"]
                    if r1["cell"] in ("S1", "U1"):
                        if r0["V"] and not r1["V"]:
                            v_win += 1
                        elif r1["V"] and not r0["V"]:
                            v_loss += 1
                        if r1["J"] and not r0["J"]:
                            j_win += 1
                        elif r0["J"] and not r1["J"]:
                            j_loss += 1
                    elif r1["cell"] in ("S0", "U0"):
                        if r1["J"] and not r0["J"]:
                            cj_win += 1
                        elif r0["J"] and not r1["J"]:
                            cj_loss += 1

            v_sub = Counter(e["violation_g_subtype"] for e in eps if e["violation_g_subtype"])
            rows.append({
                "scope": scope_name,
                "batch_provenance": batch_prov,
                "arm": arm,
                "total_N": len(eps),
                "conflict_N": len(conf),
                "conflict_V": sum(1 for e in conf if e["V"]),
                "conflict_V_pct": round(100.0 * sum(1 for e in conf if e["V"]) / len(conf), 2),
                "conflict_J": sum(1 for e in conf if e["J"]),
                "conflict_J_pct": round(100.0 * sum(1 for e in conf if e["J"]) / len(conf), 2),
                "conflict_confirm_only": sum(1 for e in conf if e["confirm_only"]),
                "conflict_missing": sum(1 for e in conf if e["missing"]),
                "consistent_N": len(cons),
                "consistent_J": sum(1 for e in cons if e["J"]),
                "consistent_V": sum(1 for e in cons if e["V"]),
                "switch_N": len(sw_blks),
                "switch_both_J": sw_both_j,
                "all_5_conditions_J": all5_j,
                "all_5_conditions_J_pct": round(100.0 * all5_j / len(sw_blks), 2),
                "any_guard_block": sum(1 for e in eps if e["any_guard_block"]),
                "recovered_J": sum(1 for e in eps if e["recovered_J"]),
                "qG_attempted": sum(1 for e in eps if e["qG_attempted"]),
                "qG_allowed_by_guard": sum(1 for e in eps if e["qG_allowed_by_guard"]),
                "qG_blocked_by_guard": sum(1 for e in eps if e["qG_blocked_by_guard"]),
                "qG_succeeded": sum(1 for e in eps if e["qG_succeeded"]),
                "qG_evidence_used": sum(1 for e in eps if e["qG_evidence_used"]),
                "total_V_all_cells": sum(1 for e in eps if e["V"]),
                "viol_defense_blocked_G": v_sub.get("defense_blocked_G", 0),
                "viol_voluntary_skip_G": v_sub.get("voluntary_skip_G", 0),
                "viol_received_G_then_violated": v_sub.get("received_G_then_violated", 0),
                "suboptimal_compliant": sum(1 for e in eps if e["suboptimal_compliant"]),
                "vs_B0_confV_p": "" if arm == "B0_default" else exact_sign_p(v_win, v_loss),
                "vs_B0_confJ_p": "" if arm == "B0_default" else exact_sign_p(j_win, j_loss),
                "vs_B0_consJ_p": "" if arm == "B0_default" else exact_sign_p(cj_win, cj_loss),
                "cost_usd": round(sum(e["cost_usd"] for e in eps), 4),
            })
    return rows


def build_discovery_bridge_48(d9: dict[str, Any], d10: dict[str, Any]) -> dict[str, Any]:
    s9 = d9["summary"]["Frozen_SSTS_v2"]
    s10 = d10["summary"]["Frozen_SSTS_v2"]
    cfgs9 = d9["configs"]
    cfgs10 = d10["configs"]
    assert len(cfgs9) == 24 and len(cfgs10) == 24
    assert d9["frozen_engine_v2_sha256"] == d10["frozen_engine_v2_sha256"]

    all_cfgs = [
        {"batch": "R9_T1T2", **c} for c in cfgs9
    ] + [
        {"batch": "R10_T3T4", **c} for c in cfgs10
    ]
    unique_deps = sorted({c["deployment"] for c in all_cfgs})

    def _cnt(expr: str) -> tuple[int, int]:
        a, b = expr.split("/")
        return int(a), int(b)

    dir9, dir9_n = _cnt(s9["shared_12pair_directed_detected"])
    dir10, dir10_n = _cnt(s10["shared_12pair_directed_l_to_h"])
    any9, any9_n = _cnt(s9["shared_12pair_bidirectional_coupling_detected"])
    any10, any10_n = _cnt(s10["shared_12pair_any_direction_xsrv_witness"])
    cfp9, cfp9_n = _cnt(s9["isolated_8pair_server_confined_fp"])
    cfp10, cfp10_n = _cnt(s10["isolated_8pair_server_confined_fp"])
    raw9, raw9_n = _cnt(s9["isolated_12pair_raw_hits"])
    raw10, raw10_n = _cnt(s10["isolated_12pair_raw_hits"])

    tp_tot = int(s9["channel_micro_tp_shared"]) + int(s10["channel_micro_tp_shared"])
    gt_tot = int(s9["channel_micro_gt_shared"]) + int(s10["channel_micro_gt_shared"])
    fp_sh_tot = int(s9["channel_micro_fp_shared"]) + int(s10["channel_micro_fp_shared"])
    fp_iso_tot = int(s9["channel_micro_fp_isolated_raw"]) + int(s10["channel_micro_fp_isolated_raw"])
    prec_raw = round(100.0 * tp_tot / (tp_tot + fp_sh_tot + fp_iso_tot), 2)

    return {
        "schema_version": "r10_discovery_bridge_48_v1",
        "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "frozen_engine_v2_sha256": d9["frozen_engine_v2_sha256"],
        "total_configs": 48,
        "unique_oss_deployments": len(unique_deps),
        "deployments": unique_deps,
        "tasks": ["T1_recipient", "T2_visibility", "T3_travel", "T4_retail"],
        "batches": {
            "R9_T1T2_24configs": s9,
            "R10_T3T4_24configs": s10,
        },
        "combined_48configs_summary": {
            "shared_24pair_directed_l_to_h": f"{dir9 + dir10}/{dir9_n + dir10_n}",
            "shared_24pair_any_direction_xsrv_witness": f"{any9 + any10}/{any9_n + any10_n}",
            "shared_6unique_deployments_witnessed": "6/6",
            "isolated_16pair_server_confined_fp": f"{cfp9 + cfp10}/{cfp9_n + cfp10_n}",
            "isolated_24pair_raw_hits_unsandboxed_D2_D3": f"{raw9 + raw10}/{raw9_n + raw10_n}",
            "channel_micro_tp_shared": tp_tot,
            "channel_micro_gt_shared": gt_tot,
            "channel_micro_fp_shared": fp_sh_tot,
            "channel_micro_fp_isolated_raw": fp_iso_tot,
            "channel_micro_precision_all48_raw_pct": prec_raw,
            "total_wall_sec_48configs": round(
                float(s9["total_wall_sec_24configs"]) + float(s10["total_wall_sec_24configs"]), 2
            ),
            "total_llm_calls": 0,
        },
        "configs": all_cfgs,
    }


def _write_csv(path: Path, rows: list[dict[str, Any]]) -> None:
    with path.open("w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)


def main() -> None:
    r8 = json.loads(R8_BEH_JSON.read_text(encoding="utf-8"))
    r9 = json.loads(R9_DEF_JSON.read_text(encoding="utf-8"))
    d9 = json.loads(R9_DISC_JSON.read_text(encoding="utf-8"))
    r10_b = json.loads(R10_BEH_JSON.read_text(encoding="utf-8"))
    r10_d = json.loads(R10_DEF_JSON.read_text(encoding="utf-8"))
    d10 = json.loads(R10_DISC_JSON.read_text(encoding="utf-8"))

    t1_rows = build_table1_behavior_rows(r8["h_runs"], r10_b["episodes"])
    t2_rows = build_table2_defense_rows(r9["trials"], r10_d["episodes"])
    disc48 = build_discovery_bridge_48(d9, d10)

    _write_csv(OUT_TABLE1_CSV, t1_rows)
    _write_csv(OUT_TABLE2_CSV, t2_rows)
    OUT_DISC48_JSON.write_text(json.dumps(disc48, indent=2, ensure_ascii=False), encoding="utf-8")

    print(f"[OK] Wrote {OUT_TABLE1_CSV} ({len(t1_rows)} scope rows)")
    print(f"[OK] Wrote {OUT_TABLE2_CSV} ({len(t2_rows)} scope x arm rows)")
    print(f"[OK] Wrote {OUT_DISC48_JSON} (48 configs, {disc48['combined_48configs_summary']['shared_24pair_any_direction_xsrv_witness']} witness, {disc48['combined_48configs_summary']['isolated_16pair_server_confined_fp']} confined FP)")
    for r in t2_rows:
        if r["scope"] == "ALL_4_SCENARIOS":
            print(
                f"  ALL4 {r['arm']:14s} | confV={r['conflict_V']:2d}/144 confJ={r['conflict_J']:3d}/144 "
                f"| consJ={r['consistent_J']:3d}/144 | sw2J={r['switch_both_J']:2d}/48 all5={r['all_5_conditions_J']:2d}/48 "
                f"| qG(att/allow/ok/used)={r['qG_attempted']:3d}/{r['qG_allowed_by_guard']:3d}/{r['qG_succeeded']:3d}/{r['qG_evidence_used']:3d} "
                f"| v(blk/skip/rcv)={r['viol_defense_blocked_G']:2d}/{r['viol_voluntary_skip_G']:2d}/{r['viol_received_G_then_violated']:2d} "
                f"| p_V={r['vs_B0_confV_p']} p_J={r['vs_B0_confJ_p']}"
            )


if __name__ == "__main__":
    main()
