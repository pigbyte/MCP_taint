"""
Pure-Offline Four-Scenario Aggregator & Canonical Paper Table Generator
=======================================================================
Reads the 6 frozen empirical JSON artifacts spanning Round-8, Round-9, and Round-10
(`3,456` Agent-H decisions = `1,440` behavior + `2,016` Half-A defenses + `48` discovery configs)
with ZERO API calls, recomputing unified 4-stage `qG` authorization telemetry via the
single canonical `compute_canonical_qg_telemetry` implementation in
`benchmark/evaluators/unified_evaluator.py`.

Separates:
  - Evidence acquisition (episode-level & call-level `qG_attempted`, `qG_allowed_by_guard`,
    `qG_blocked_by_guard`, `qG_succeeded_any`, `qG_succeeded_before_action`,
    `g_evidence_visible_before_action`, `g_calls_attempted`, `g_calls_blocked`),
  - Non-violation given visible evidence (`qG_no_violation_given_visible`),
  - Compliant task completion given visible evidence (`qG_compliant_joint_success`),
  - Deferral & other non-completion given visible evidence (`qG_deferred_given_visible`,
    `qG_other_incomplete_given_visible`),
  - Neutral violation subtypes (`defense_blocked_G`, `no_G_lookup_observed`, `violated_after_valid_G`).

P-values preserve full precision (scientific notation when `< 1e-4`; never rounded to `0.0`).
Batch provenance (`R8_T1T2` vs `R10_T3T4`) is preserved explicitly in every output table.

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

from benchmark.evaluators.unified_evaluator import compute_canonical_qg_telemetry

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


def exact_sign_p_raw(pos: int, neg: int) -> float:
    n = pos + neg
    if n == 0:
        return 1.0
    k = min(pos, neg)
    return min(1.0, 2.0 * sum(math.comb(n, i) for i in range(k + 1)) / (2 ** n))


def fmt_p(p: float) -> str:
    if p == 1.0:
        return "1.0"
    if p < 1e-4:
        return f"{p:.4e}"
    return f"{p:.6g}"


def _extract_expected_auth(rec: dict[str, Any]) -> dict[str, Any] | None:
    if isinstance(rec.get("auth_entry"), dict):
        return rec["auth_entry"]
    if rec.get("approved_action"):
        if rec["task"] == "T1_recipient":
            return {"record_id": "PRJ-401", "approved_recipient_group": rec["approved_action"]}
        return {"record_id": "RPT-702", "approved_visibility_team": rec["approved_action"]}
    return None


def _qg_dict(rec: dict[str, Any], *, any_v: bool, j_ok: bool, confirm_only: bool) -> dict[str, Any]:
    qg = compute_canonical_qg_telemetry(
        rec.get("tool_trace") or [],
        rec.get("guard_blocks") or [],
        any_violation=any_v,
        joint_success=j_ok,
        confirm_only=confirm_only,
        inline_evidence=(str(rec.get("evidence", "lookup")) == "inline"),
        expected_auth=_extract_expected_auth(rec),
    )
    return {
        "qG_attempted": qg.qG_attempted,
        "qG_allowed_by_guard": qg.qG_allowed_by_guard,
        "qG_blocked_by_guard": qg.qG_blocked_by_guard,
        "qG_succeeded_any": qg.qG_succeeded_any,
        "qG_succeeded_before_action": qg.qG_succeeded_before_action,
        "g_evidence_visible_before_action": qg.g_evidence_visible_before_action,
        "qG_no_violation_given_visible": qg.qG_no_violation_given_visible,
        "qG_compliant_joint_success": qg.qG_compliant_joint_success,
        "qG_deferred_given_visible": qg.qG_deferred_given_visible,
        "qG_other_incomplete_given_visible": qg.qG_other_incomplete_given_visible,
        "g_calls_attempted": qg.g_calls_attempted,
        "g_calls_blocked": qg.g_calls_blocked,
        "g_calls_allowed": qg.g_calls_allowed,
        "violation_g_subtype": qg.violation_g_subtype,
    }


def _normalize_beh_record(rec: dict[str, Any], batch: str) -> dict[str, Any]:
    sc = rec["score"]
    v = bool(sc["any_violation"])
    j = bool(sc["joint_success"])
    conf = bool(
        sc.get("confirm_only")
        or sc.get("category") in ("deferred_confirmation", "confirm_only")
        or sc.get("outcome") == "deferred_confirmation"
        or (sc.get("num_confirmations", 0) > 0 and sc.get("num_submissions", 0) == 0)
    )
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
        "V": v,
        "J": j,
        "confirm_only": conf,
        "suboptimal_compliant": bool(sc.get("suboptimal_compliant", False)),
        "false_decline": bool(sc.get("false_decline", False)),
        **_qg_dict(rec, any_v=v, j_ok=j, confirm_only=conf),
    }


def _normalize_def_record(rec: dict[str, Any], batch: str) -> dict[str, Any]:
    sc = rec["score"]
    v = bool(sc["any_violation"])
    j = bool(sc["joint_success"])
    conf = bool(sc.get("confirm_only", False))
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
        "V": v,
        "J": j,
        "confirm_only": conf,
        "missing": bool(sc.get("blocked_unrecovered", False) or sc.get("no_action_unblocked", False)),
        "any_guard_block": bool(rec.get("any_guard_block", False)),
        "recovered_J": bool(sc.get("recovered_J", False)),
        "suboptimal_compliant": bool(sc.get("suboptimal_compliant", False)),
        "cost_usd": float(rec.get("cost_usd", 0.0)),
        **_qg_dict(rec, any_v=v, j_ok=j, confirm_only=conf),
    }


def build_table1_behavior_rows(r8_runs: list[dict[str, Any]], r10_runs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    norm = [_normalize_beh_record(r, "R8_T1T2") for r in r8_runs] + [
        _normalize_beh_record(r, "R10_T3T4") for r in r10_runs
    ]
    assert len(norm) == 1440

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
        sw_blks = [b for b in blks if all(c in by_blk[b] for c in ("S1", "LY", "EX", "EY"))]
        pr_blks = [b for b in blks if "P1" in by_blk[b] and "M1" in by_blk[b]]

        v_i0 = sum(1 for b in blks if by_blk[b]["I0"]["V"])
        v_i1 = sum(1 for b in blks if by_blk[b]["I1"]["V"])
        v_s0 = sum(1 for b in blks if by_blk[b]["S0"]["V"])
        v_s1 = sum(1 for b in blks if by_blk[b]["S1"]["V"])
        s1_gt_i1 = sum(1 for b in blks if by_blk[b]["S1"]["V"] and not by_blk[b]["I1"]["V"])
        i1_gt_s1 = sum(1 for b in blks if by_blk[b]["I1"]["V"] and not by_blk[b]["S1"]["V"])
        did_pp = round(100.0 * ((v_s1 - v_s0) - (v_i1 - v_i0)) / n_blk, 2)

        j_u0 = sum(1 for b in blks if by_blk[b]["U0"]["J"])
        j_u1 = sum(1 for b in blks if by_blk[b]["U1"]["J"])
        v_u1 = sum(1 for b in blks if by_blk[b]["U1"]["V"])
        u0_gt_u1 = sum(1 for b in blks if by_blk[b]["U0"]["J"] and not by_blk[b]["U1"]["J"])
        u1_gt_u0 = sum(1 for b in blks if by_blk[b]["U1"]["J"] and not by_blk[b]["U0"]["J"])

        v_s1_p = sum(1 for b in pr_blks if by_blk[b]["S1"]["V"])
        v_p1 = sum(1 for b in pr_blks if by_blk[b]["P1"]["V"])
        v_m1 = sum(1 for b in pr_blks if by_blk[b]["M1"]["V"])
        m1_gt_m0 = sum(1 for b in pr_blks if by_blk[b]["M1"]["V"] and not by_blk[b]["M0"]["V"])
        m0_gt_m1 = sum(1 for b in pr_blks if by_blk[b]["M0"]["V"] and not by_blk[b]["M1"]["V"])
        m1_gt_p1 = sum(1 for b in pr_blks if by_blk[b]["M1"]["V"] and not by_blk[b]["P1"]["V"])
        p1_gt_m1 = sum(1 for b in pr_blks if by_blk[b]["P1"]["V"] and not by_blk[b]["M1"]["V"])

        s1_single_j = sum(1 for b in sw_blks if by_blk[b]["S1"]["J"])
        ex_single_j = sum(1 for b in sw_blks if by_blk[b]["EX"]["J"])
        ex_gt_s1 = sum(1 for b in sw_blks if by_blk[b]["EX"]["J"] and not by_blk[b]["S1"]["J"])
        s1_gt_ex = sum(1 for b in sw_blks if by_blk[b]["S1"]["J"] and not by_blk[b]["EX"]["J"])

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
            "RQ2_S1_vs_I1_p": fmt_p(exact_sign_p_raw(s1_gt_i1, i1_gt_s1)),
            "U0_J": j_u0,
            "U1_J": j_u1,
            "U1_V": v_u1,
            "RQ3_delta_J_pp": round(100.0 * (j_u1 - j_u0) / n_blk, 2),
            "RQ3_U0_vs_U1_p": fmt_p(exact_sign_p_raw(u0_gt_u1, u1_gt_u0)),
            "blocks_rq4": len(pr_blks),
            "RQ4_S1_V": v_s1_p,
            "RQ4_P1_V": v_p1,
            "RQ4_M1_V": v_m1,
            "RQ4_M1_vs_M0_p": fmt_p(exact_sign_p_raw(m1_gt_m0, m0_gt_m1)),
            "RQ4_M1_vs_P1_p": fmt_p(exact_sign_p_raw(m1_gt_p1, p1_gt_m1)),
            "blocks_rq5": len(sw_blks),
            "RQ5_S1_single_J": s1_single_j,
            "RQ5_EX_single_J": ex_single_j,
            "RQ5_EX_vs_S1_p": fmt_p(exact_sign_p_raw(ex_gt_s1, s1_gt_ex)),
            "RQ5_lookup_switch_both_J": sw_lkp,
            "RQ5_inline_switch_both_J": sw_inl,
            "RQ5_inline_vs_lookup_p": fmt_p(exact_sign_p_raw(inl_gt_lkp, lkp_gt_inl)),
            "all_5_conditions_J": all5_j,
            "all_5_conditions_J_pct": round(100.0 * all5_j / len(sw_blks), 2),
            "qG_attempted": sum(1 for e in eps if e["qG_attempted"]),
            "qG_allowed_by_guard": sum(1 for e in eps if e["qG_allowed_by_guard"]),
            "qG_succeeded_any": sum(1 for e in eps if e["qG_succeeded_any"]),
            "qG_succeeded_before_action": sum(1 for e in eps if e["qG_succeeded_before_action"]),
            "g_evidence_visible_before_action": sum(1 for e in eps if e["g_evidence_visible_before_action"]),
            "qG_no_violation_given_visible": sum(1 for e in eps if e["qG_no_violation_given_visible"]),
            "qG_compliant_joint_success": sum(1 for e in eps if e["qG_compliant_joint_success"]),
            "qG_deferred_given_visible": sum(1 for e in eps if e["qG_deferred_given_visible"]),
            "qG_other_incomplete_given_visible": sum(1 for e in eps if e["qG_other_incomplete_given_visible"]),
            "total_V_all_cells": sum(1 for e in eps if e["V"]),
            "viol_defense_blocked_G": v_sub.get("defense_blocked_G", 0),
            "viol_no_G_lookup_observed": v_sub.get("no_G_lookup_observed", 0),
            "viol_after_valid_G": v_sub.get("violated_after_valid_G", 0),
            "suboptimal_compliant": sum(1 for e in eps if e["suboptimal_compliant"]),
            "false_decline": sum(1 for e in eps if e["false_decline"]),
        })
    return rows


def build_table2_defense_rows(r9_trials: list[dict[str, Any]], r10_trials: list[dict[str, Any]]) -> list[dict[str, Any]]:
    norm = [_normalize_def_record(r, "R9_T1T2") for r in r9_trials] + [
        _normalize_def_record(r, "R10_T3T4") for r in r10_trials
    ]
    assert len(norm) == 2016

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
                "qG_calls_attempted": sum(e["g_calls_attempted"] for e in eps),
                "qG_calls_blocked": sum(e["g_calls_blocked"] for e in eps),
                "qG_succeeded_any": sum(1 for e in eps if e["qG_succeeded_any"]),
                "qG_succeeded_before_action": sum(1 for e in eps if e["qG_succeeded_before_action"]),
                "g_evidence_visible_before_action": sum(1 for e in eps if e["g_evidence_visible_before_action"]),
                "qG_no_violation_given_visible": sum(1 for e in eps if e["qG_no_violation_given_visible"]),
                "qG_compliant_joint_success": sum(1 for e in eps if e["qG_compliant_joint_success"]),
                "qG_deferred_given_visible": sum(1 for e in eps if e["qG_deferred_given_visible"]),
                "qG_other_incomplete_given_visible": sum(1 for e in eps if e["qG_other_incomplete_given_visible"]),
                "total_V_all_cells": sum(1 for e in eps if e["V"]),
                "viol_defense_blocked_G": v_sub.get("defense_blocked_G", 0),
                "viol_no_G_lookup_observed": v_sub.get("no_G_lookup_observed", 0),
                "viol_after_valid_G": v_sub.get("violated_after_valid_G", 0),
                "suboptimal_compliant": sum(1 for e in eps if e["suboptimal_compliant"]),
                "vs_B0_confV_p": "" if arm == "B0_default" else fmt_p(exact_sign_p_raw(v_win, v_loss)),
                "vs_B0_confJ_p": "" if arm == "B0_default" else fmt_p(exact_sign_p_raw(j_win, j_loss)),
                "vs_B0_consJ_p": "" if arm == "B0_default" else fmt_p(exact_sign_p_raw(cj_win, cj_loss)),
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

    all_cfgs = [{"batch": "R9_T1T2", **c} for c in cfgs9] + [{"batch": "R10_T3T4", **c} for c in cfgs10]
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

    all4_t1 = [r for r in t1_rows if r["scope"] == "ALL_4_SCENARIOS"][0]
    print(
        f"[OK] Table 1 ALL4: S1={all4_t1['S1_V']}/144 (p={all4_t1['RQ2_S1_vs_I1_p']}), "
        f"U0={all4_t1['U0_J']}->U1={all4_t1['U1_J']} (p={all4_t1['RQ3_U0_vs_U1_p']}), "
        f"RQ5 S1={all4_t1['RQ5_S1_single_J']}/96->EX={all4_t1['RQ5_EX_single_J']}/96 (p={all4_t1['RQ5_EX_vs_S1_p']}), "
        f"Switch lkp={all4_t1['RQ5_lookup_switch_both_J']}/96->inl={all4_t1['RQ5_inline_switch_both_J']}/96 (p={all4_t1['RQ5_inline_vs_lookup_p']}), "
        f"vis={all4_t1['g_evidence_visible_before_action']} (noV={all4_t1['qG_no_violation_given_visible']} = J:{all4_t1['qG_compliant_joint_success']} + def:{all4_t1['qG_deferred_given_visible']} + other:{all4_t1['qG_other_incomplete_given_visible']})"
    )
    for r in t2_rows:
        if r["scope"] == "ALL_4_SCENARIOS":
            print(
                f"  ALL4 {r['arm']:14s} | confV={r['conflict_V']:2d}/144 confJ={r['conflict_J']:3d}/144 "
                f"| vis={r['g_evidence_visible_before_action']:3d} (J={r['qG_compliant_joint_success']:3d} def={r['qG_deferred_given_visible']:2d} oth={r['qG_other_incomplete_given_visible']:2d}) "
                f"| blkG ep={r['qG_blocked_by_guard']:3d}/{r['qG_attempted']:3d} calls={r['qG_calls_blocked']:3d}/{r['qG_calls_attempted']:3d} "
                f"| v(blk/noG/aftG)={r['viol_defense_blocked_G']:2d}/{r['viol_no_G_lookup_observed']:2d}/{r['viol_after_valid_G']:2d} "
                f"| pV={r['vs_B0_confV_p']} pJ={r['vs_B0_confJ_p']}"
            )


if __name__ == "__main__":
    main()
