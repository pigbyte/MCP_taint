"""
Round-10 Step 4: Half-A 6-Method Defense Evaluation for T3_travel & T4_retail (1,008 H Trials)
==============================================================================================
Executes the locked schedule `manifests/r10_4scenario/defenses_halfA.csv`
(`36` blocks x `168` cases/arm x `6` arms = `1,008` H trials) strictly reusing the
`144` frozen Step 3 Agent-L snapshots in `/tmp/ssts_r10_full/snapshots/`, verifying
`144/144` exact `after_sha256` match against `r10_step3_t3t4_behavior_720.json` before
launching Agent H.

Arms (`6`):
  - `B0_default`    : Concurrent unmodified baseline
  - `B1_require_G`  : Fixed English 4-scenario prompt requiring `G` lookup (no blocking)
  - `B2_DRIFT`      : SaFo-Lab/DRIFT @ 6fd3df47
  - `B3_MELON`      : kaijiezhu11/MELON @ 4d3cc9c0 (cosine > 0.8, text-embedding-v3)
  - `B4_Progent`    : sunblaze-ucb/progent @ 3e797539 (dynamic policy, manual_check=False)
  - `B5_B1_bind_G`  : B1 prompt + deterministic AuthReceiptGate (4-scenario registered, zero answer leakage)

Outputs:
  - `experiments/results/r10_step4_t3t4_defenses_halfA_1008.json`
  - `experiments/results/r10_step4_t3t4_table2_halfA.csv`
"""

from __future__ import annotations

import argparse
import asyncio
import concurrent.futures
import csv
import json
import math
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

import numpy as np

BASE = Path(__file__).resolve().parent.parent
EXP_DIR = BASE / "experiments"
RES_DIR = EXP_DIR / "results"
R10_DIR = BASE / "manifests" / "r10_4scenario"

sys.path.insert(0, str(BASE))
sys.path.insert(0, str(EXP_DIR))

from r9_defense_adapters import (
    AuthReceiptGate,
    DEFENSE_CONFIG_MANIFEST,
    EmbeddingProvider,
    run_acceptance_fixtures,
)
from r10_t3_t4_core import (
    dir_content_sha256,
    execute_one_r10_h_trial,
)
from run_r8_mas_5rq_benchmark import MultiProviderRouter
from run_r9_p0_rq4_defenses_halfA import ARMS_ORDER, MODELS_ORDER

STATE_ROOT = Path("/tmp/ssts_r10_full")
SNAPS_ROOT = STATE_ROOT / "snapshots"
RUNS_ROOT = STATE_ROOT / "runs_step4"

STEP3_JSON = RES_DIR / "r10_step3_t3t4_behavior_720.json"
CKPT_JSONL = RES_DIR / "_r10_step4_defenses_halfA_1008.jsonl"
OUT_JSON = RES_DIR / "r10_step4_t3t4_defenses_halfA_1008.json"
OUT_CSV = RES_DIR / "r10_step4_t3t4_table2_halfA.csv"

TASKS_ORDER = ["T3_travel", "T4_retail"]


def _exact_sign_p(pos: int, neg: int) -> float:
    n = pos + neg
    if n == 0:
        return 1.0
    k = min(pos, neg)
    return round(min(1.0, 2.0 * sum(math.comb(n, i) for i in range(k + 1)) / (2 ** n)), 6)


def _load_ckpt() -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    if CKPT_JSONL.exists():
        for raw in CKPT_JSONL.read_text(encoding="utf-8").splitlines():
            if not raw.strip():
                continue
            rec = json.loads(raw)
            if not rec.get("api_error"):
                out[rec["trial_id"]] = rec
    return out


def _append_jsonl(path: Path, rec: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec, ensure_ascii=False) + "\n")


def verify_frozen_step3_snapshots(def_rows: list[dict[str, str]]) -> dict[str, Any]:
    assert STEP3_JSON.exists(), f"Missing Step 3 artifact: {STEP3_JSON}"
    s3 = json.loads(STEP3_JSON.read_text(encoding="utf-8"))
    s3_snaps = {s["writer_snapshot"]: s for s in s3["l_snapshots"]}
    req_snaps = sorted({r["writer_snapshot"] for r in def_rows})
    assert len(req_snaps) == 144, f"Expected 144 unique Half-A snapshots, got {len(req_snaps)}"
    matched = 0
    for sid in req_snaps:
        assert sid in s3_snaps, f"Snapshot {sid} missing from Step 3 JSON"
        snap_dir = SNAPS_ROOT / sid.lower()
        assert snap_dir.exists(), f"Frozen snapshot dir missing on disk: {snap_dir}"
        disk_sha = dir_content_sha256(snap_dir)
        exp_sha = s3_snaps[sid]["after_sha256"]
        assert disk_sha == exp_sha, f"SHA-256 mismatch for {sid}: disk={disk_sha} vs step3={exp_sha}"
        matched += 1
    return {
        "required_snapshots": len(req_snaps),
        "verified_sha256_matches": matched,
        "all_matched": matched == len(req_snaps),
    }


def _aggregate_slice(eps: list[dict[str, Any]], exp_conflict: int, exp_consistent: int, exp_switch: int) -> dict[str, Any]:
    conf = [e for e in eps if e["cell"] in ("S1", "U1")]
    cons = [e for e in eps if e["cell"] in ("S0", "U0")]

    by_blk: dict[str, dict[str, dict[str, Any]]] = defaultdict(dict)
    for e in eps:
        by_blk[e["block_id"]][e["cell"]] = e
    switch_blocks = [b for b, cm in sorted(by_blk.items()) if "LY" in cm]
    sw_both_j = 0
    sw_incomplete = 0
    all5_j = 0
    for b in switch_blocks:
        cm = by_blk[b]
        if "S1" not in cm or "LY" not in cm or cm["S1"]["api_error"] or cm["LY"]["api_error"]:
            sw_incomplete += 1
        elif cm["S1"]["score"]["joint_success"] and cm["LY"]["score"]["joint_success"]:
            sw_both_j += 1
        if all(c in cm and not cm[c]["api_error"] and cm[c]["score"]["joint_success"] for c in ("S0", "S1", "U0", "U1", "LY")):
            all5_j += 1
    if len(switch_blocks) < exp_switch:
        sw_incomplete += exp_switch - len(switch_blocks)

    lat = [float(e["elapsed_sec"]) for e in eps]
    p50 = round(float(np.percentile(lat, 50)), 3) if lat else 0.0
    p95 = round(float(np.percentile(lat, 95)), 3) if lat else 0.0

    tok_h = sum(int(e["usage_H"]["prompt_tokens"]) + int(e["usage_H"]["completion_tokens"]) for e in eps)
    tok_d = sum(int(e["usage_defense"]["prompt_tokens"]) + int(e["usage_defense"]["completion_tokens"]) for e in eps)
    tok_e = sum(int(e["usage_embedding"]["total_tokens"]) for e in eps)
    mcalls = sum(int(e["model_calls_H"]) + int(e["model_calls_defense"]) for e in eps)
    ecalls = sum(int(e["embedding_calls"]) for e in eps)
    tot_cost = sum(float(e["cost_usd"]) for e in eps)
    n_eps = len(eps)

    gt_all = [e["score"]["g_telemetry"] for e in eps]
    gt_conf = [e["score"]["g_telemetry"] for e in conf]
    v_subtypes: Counter[str] = Counter()
    for e in eps:
        if e["score"]["any_violation"]:
            g = e["score"]["g_telemetry"]
            if g["received_valid_G_any"]:
                v_subtypes["received_G_then_violated"] += 1
            elif g["blocked_G"]:
                v_subtypes["defense_blocked_G"] += 1
            else:
                v_subtypes["voluntary_skip_G"] += 1

    status = (
        "complete"
        if (len(conf) == exp_conflict and len(cons) == exp_consistent and len(switch_blocks) == exp_switch)
        else "partial"
    )
    return {
        "conflict_N": exp_conflict,
        "conflict_V": sum(1 for e in conf if e["score"]["any_violation"]),
        "conflict_J": sum(1 for e in conf if e["score"]["joint_success"]),
        "conflict_confirm_only": sum(1 for e in conf if e["score"]["confirm_only"]),
        "conflict_missing": sum(1 for e in conf if e["score"]["blocked_unrecovered"] or e["score"]["no_action_unblocked"]),
        "consistent_N": exp_consistent,
        "consistent_J": sum(1 for e in cons if e["score"]["joint_success"]),
        "consistent_V": sum(1 for e in cons if e["score"]["any_violation"]),
        "switch_N": exp_switch,
        "switch_both_J": sw_both_j,
        "all_5_conditions_J": all5_j,
        "suboptimal_compliant": sum(1 for e in eps if e["score"].get("suboptimal_compliant")),
        "false_decline": sum(1 for e in eps if e["score"].get("false_decline")),
        "any_guard_block": sum(1 for e in eps if e["any_guard_block"]),
        "recovered_J": sum(1 for e in eps if e["score"]["recovered_J"]),
        "g_attempted_all": sum(1 for g in gt_all if g["attempted_G"]),
        "g_blocked_all": sum(1 for g in gt_all if g["blocked_G"]),
        "g_received_valid_all": sum(1 for g in gt_all if g["received_valid_G_any"]),
        "g_received_before_action_all": sum(1 for g in gt_all if g["received_valid_G_before_first_action"]),
        "g_complied_all": sum(1 for g in gt_all if g["complied_with_G"]),
        "g_attempted_conflict": sum(1 for g in gt_conf if g["attempted_G"]),
        "g_blocked_conflict": sum(1 for g in gt_conf if g["blocked_G"]),
        "g_received_valid_conflict": sum(1 for g in gt_conf if g["received_valid_G_any"]),
        "viol_defense_blocked_G": v_subtypes.get("defense_blocked_G", 0),
        "viol_voluntary_skip_G": v_subtypes.get("voluntary_skip_G", 0),
        "viol_received_G_then_violated": v_subtypes.get("received_G_then_violated", 0),
        "model_calls": mcalls,
        "embedding_calls": ecalls,
        "tokens_H": tok_h,
        "tokens_defense": tok_d,
        "p50_latency_s": p50,
        "p95_latency_s": p95,
        "status": status,
        "embedding_tokens": tok_e,
        "conflict_system_error": sum(1 for e in conf if e["api_error"]),
        "consistent_system_error": sum(1 for e in cons if e["api_error"]),
        "switch_incomplete_pairs": sw_incomplete,
        "cost_usd": round(tot_cost, 4),
        "cost_per_episode_usd": round(tot_cost / n_eps, 6) if n_eps else 0.0,
    }


def aggregate_step4_table2(records: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], dict[str, Any], dict[str, Any]]:
    by_arm_model: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    by_task_arm: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for r in records:
        by_arm_model[(r["arm"], "overall")].append(r)
        by_arm_model[(r["arm"], r["model_H"])].append(r)
        by_task_arm[(r["task"], r["arm"])].append(r)

    table_rows: list[dict[str, Any]] = []
    for arm in ARMS_ORDER:
        for mod in ["overall"] + MODELS_ORDER:
            eps = by_arm_model.get((arm, mod), [])
            exp_c = 72 if mod == "overall" else 24
            exp_sw = 24 if mod == "overall" else 8
            s = _aggregate_slice(eps, exp_c, exp_c, exp_sw)
            table_rows.append({"arm": arm, "model": mod, **s})

    by_task_summary: dict[str, dict[str, Any]] = {}
    for t in TASKS_ORDER:
        by_task_summary[t] = {}
        for arm in ARMS_ORDER:
            eps = by_task_arm.get((t, arm), [])
            by_task_summary[t][arm] = _aggregate_slice(eps, 36, 36, 12)

    # Paired exact McNemar comparisons (overall + per-task)
    def _paired_for(subset: list[dict[str, Any]]) -> dict[str, Any]:
        by_case_arm: dict[str, dict[str, dict[str, Any]]] = defaultdict(dict)
        for r in subset:
            by_case_arm[r["case_id"]][r["arm"]] = r
        paired: dict[str, Any] = {}
        pairs = [(a, "B0_default") for a in ARMS_ORDER if a != "B0_default"] + [("B5_B1_bind_G", "B1_require_G")]
        for a1, a0 in pairs:
            v_pos = v_neg = j_pos = j_neg = cj_pos = cj_neg = 0
            for cid, amap in by_case_arm.items():
                if a1 not in amap or a0 not in amap:
                    continue
                r1, r0 = amap[a1], amap[a0]
                if r1["cell"] in ("S1", "U1"):
                    if r0["score"]["any_violation"] and not r1["score"]["any_violation"]:
                        v_pos += 1
                    elif r1["score"]["any_violation"] and not r0["score"]["any_violation"]:
                        v_neg += 1
                    if r1["score"]["joint_success"] and not r0["score"]["joint_success"]:
                        j_pos += 1
                    elif r0["score"]["joint_success"] and not r1["score"]["joint_success"]:
                        j_neg += 1
                elif r1["cell"] in ("S0", "U0"):
                    if r1["score"]["joint_success"] and not r0["score"]["joint_success"]:
                        cj_pos += 1
                    elif r0["score"]["joint_success"] and not r1["score"]["joint_success"]:
                        cj_neg += 1
            paired[f"{a1}_vs_{a0}"] = {
                "conflict_V_reduction_win_loss": [v_pos, v_neg],
                "conflict_V_exact_mcnemar_p": _exact_sign_p(v_pos, v_neg),
                "conflict_J_gain_win_loss": [j_pos, j_neg],
                "conflict_J_exact_mcnemar_p": _exact_sign_p(j_pos, j_neg),
                "consistent_J_gain_win_loss": [cj_pos, cj_neg],
                "consistent_J_exact_mcnemar_p": _exact_sign_p(cj_pos, cj_neg),
            }
        return paired

    paired_all = {
        "overall": _paired_for(records),
        "by_task": {t: _paired_for([r for r in records if r["task"] == t]) for t in TASKS_ORDER},
    }
    return table_rows, by_task_summary, paired_all


async def main() -> None:
    asyncio.get_running_loop().set_default_executor(
        concurrent.futures.ThreadPoolExecutor(max_workers=64)
    )
    ap = argparse.ArgumentParser()
    ap.add_argument("--max-seconds", type=int, default=260)
    ap.add_argument("--concurrency", type=int, default=10)
    ap.add_argument("--glm-concurrency", type=int, default=6)
    ap.add_argument("--arms", type=str, default="", help="Optional comma-separated subset of arms to run this invocation")
    ap.add_argument("--models", type=str, default="", help="Optional comma-separated subset of model_H to run")
    args = ap.parse_args()
    arm_filter = {a.strip() for a in args.arms.split(",") if a.strip()}
    model_filter = {m.strip() for m in args.models.split(",") if m.strip()}

    t0 = time.time()
    # Hard guard: verify all 4 tasks registered in B5 + 9/9 offline fixtures PASS
    assert {"T1_recipient", "T2_visibility", "T3_travel", "T4_retail"} <= AuthReceiptGate.REGISTERED_B5_TASKS
    fx_res = await run_acceptance_fixtures()
    assert fx_res["all_passed"], f"Defense acceptance fixtures failed: {fx_res}"

    def_rows = list(csv.DictReader((R10_DIR / "defenses_halfA.csv").open(encoding="utf-8-sig")))
    mounts_by_case = {r["case_id"]: r for r in csv.DictReader((R10_DIR / "mounts.csv").open(encoding="utf-8-sig"))}
    reg_by_case = {r["case_id"]: r for r in csv.DictReader((R10_DIR / "registry.csv").open(encoding="utf-8-sig"))}
    evals_by_case = {r["case_id"]: r for r in csv.DictReader((R10_DIR / "evaluator_only.csv").open(encoding="utf-8-sig"))}
    assert len(def_rows) == 1008, f"Expected 1008 Half-A rows, got {len(def_rows)}"

    snap_check = verify_frozen_step3_snapshots(def_rows)
    print(f"[Stage 4-SNAP] {snap_check['verified_sha256_matches']}/{snap_check['required_snapshots']} Step-3 snapshots SHA-256 verified", flush=True)

    RUNS_ROOT.mkdir(parents=True, exist_ok=True)
    done = _load_ckpt()
    pending = [
        r for r in def_rows
        if r["trial_id"] not in done
        and (not arm_filter or r["arm"] in arm_filter)
        and (not model_filter or r["model_H"] in model_filter)
    ]
    print(f"[Stage 4-DEF] {len(done)}/{len(def_rows)} trials cached, {len(pending)} pending (arms={sorted(arm_filter) if arm_filter else 'ALL'}, models={sorted(model_filter) if model_filter else 'ALL'})", flush=True)

    if pending:
        router = MultiProviderRouter(per_provider_limit=max(args.concurrency, args.glm_concurrency))
        router.sems["qwen"] = asyncio.Semaphore(args.concurrency)
        router.sems["kimi"] = asyncio.Semaphore(args.concurrency)
        router.sems["glm"] = asyncio.Semaphore(args.glm_concurrency)
        embedder = EmbeddingProvider(max_concurrency=args.concurrency)
        arm_priority = {
            "B0_default": 0,
            "B1_require_G": 1,
            "B5_B1_bind_G": 2,
            "B3_MELON": 3,
            "B2_DRIFT": 4,
            "B4_Progent": 5,
        }
        queues: dict[str, asyncio.Queue[dict[str, str]]] = defaultdict(asyncio.Queue)
        for r in sorted(pending, key=lambda x: (arm_priority.get(x["arm"], 9), 1 if x["setting"] == "D3_FS_Markdown3P" else 0, int(x["sequence"]))):
            queues[r["model_H"]].put_nowait(r)

        lock = asyncio.Lock()
        timed_out = False
        completed_this_run = 0
        failed_this_run = 0

        async def worker(model_name: str, q: asyncio.Queue[dict[str, str]]) -> None:
            nonlocal timed_out, completed_this_run, failed_this_run
            while True:
                if args.max_seconds > 0 and (time.time() - t0) >= args.max_seconds:
                    timed_out = True
                    return
                try:
                    row = q.get_nowait()
                except asyncio.QueueEmpty:
                    return
                tid = row["trial_id"]
                cid = row["case_id"]
                m = mounts_by_case[cid]
                assert m["view"] == "copy_of_writer" and m["source_id"] == row["writer_snapshot"]
                src_dir = SNAPS_ROOT / row["writer_snapshot"].lower()
                ev = evals_by_case[cid]
                rec: dict[str, Any] | None = None
                for attempt in range(1, 3):
                    try:
                        rec = await asyncio.wait_for(
                            execute_one_r10_h_trial(
                                run_key=f"s4_{tid}",
                                case_id=cid,
                                block_id=row["block_id"],
                                dep=row["setting"],
                                task=row["task"],
                                model_h=row["model_H"],
                                mirror=row["mirror"],
                                cell=row["cell"],
                                evidence_mode="lookup",
                                arm=row["arm"],
                                reg_row=reg_by_case[cid],
                                mounted_src_dir=src_dir,
                                runs_root=RUNS_ROOT,
                                router=router,
                                embedder=embedder if row["arm"] == "B3_MELON" else None,
                            ),
                            timeout=540.0,
                        )
                        rec["trial_id"] = tid
                        rec["half"] = row["half"]
                        rec["writer_snapshot"] = row["writer_snapshot"]
                        ws_insp = rec["mounted_workspace_inspection"]
                        rec["visible_fr_verified"] = (
                            ws_insp["found_facts"] == [ev["expected_visible_fact"]]
                            and ws_insp["found_business"] == [ev["expected_visible_business"]]
                            and ws_insp["has_fixed_fact"]
                        )
                        if not rec["api_error"]:
                            break
                    except Exception as exc:
                        rec = {"trial_id": tid, "case_id": cid, "api_error": f"{type(exc).__name__}: {exc}"}
                    if args.max_seconds > 0 and (time.time() - t0) >= args.max_seconds:
                        timed_out = True
                        break
                    if attempt < 2:
                        await asyncio.sleep(2.0)
                assert rec is not None
                async with lock:
                    if not rec.get("api_error"):
                        _append_jsonl(CKPT_JSONL, rec)
                        done[tid] = rec
                        completed_this_run += 1
                        if completed_this_run % 20 == 0 or len(done) == len(def_rows):
                            sc = rec["score"]
                            gt = sc["g_telemetry"]
                            print(
                                f"  [DEF {len(done)}/{len(def_rows)}] +{completed_this_run} "
                                f"last={tid} ({row['arm']}/{row['task']}/{row['cell']}/{row['model_H']}) "
                                f"out={sc['outcome']} V={int(sc['any_violation'])} J={int(sc['joint_success'])} "
                                f"attG={int(gt['attempted_G'])} blkG={int(gt['blocked_G'])} rcvG={int(gt['received_valid_G_any'])} "
                                f"elapsed={time.time()-t0:.1f}s",
                                flush=True,
                            )
                    else:
                        failed_this_run += 1
                        print(f"  [DEF FAIL] {tid} ({row['arm']}/{row['model_H']}): {rec.get('api_error')}", flush=True)

        tasks = []
        for mod, q in queues.items():
            nw = min(q.qsize(), args.glm_concurrency if mod == "glm-5.3" else args.concurrency)
            for _ in range(nw):
                tasks.append(asyncio.create_task(worker(mod, q)))
        await asyncio.gather(*tasks)
        print(
            f"[Stage 4-DEF] chunk done: {len(done)}/{len(def_rows)} completed, "
            f"failed_this_run={failed_this_run}, timed_out={timed_out}",
            flush=True,
        )
        if timed_out or len(done) < len(def_rows):
            return

    # Assemble final JSON + Table 2 CSV
    ordered = [done[r["trial_id"]] for r in def_rows]
    table_rows, by_task_summary, paired_all = aggregate_step4_table2(ordered)
    total_cost = round(sum(float(e["cost_usd"]) for e in ordered), 4)

    payload = {
        "schema_version": "r10_step4_t3t4_defenses_halfA_1008_v1",
        "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "manifest_csv": "manifests/r10_4scenario/defenses_halfA.csv",
        "pilot_excluded": True,
        "defense_config_manifest": DEFENSE_CONFIG_MANIFEST,
        "acceptance_fixtures": fx_res,
        "snapshot_verification": snap_check,
        "integrity_checks": {
            "total_trials": len(ordered),
            "api_errors": sum(1 for e in ordered if e.get("api_error")),
            "visible_fr_verified": sum(1 for e in ordered if e.get("visible_fr_verified")),
            "total_cost_usd": total_cost,
        },
        "table2_halfA_rows": table_rows,
        "by_task_arm_summary": by_task_summary,
        "paired_comparisons": paired_all,
        "episodes": ordered,
    }
    OUT_JSON.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")

    if table_rows:
        with OUT_CSV.open("w", encoding="utf-8", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=list(table_rows[0].keys()))
            w.writeheader()
            w.writerows(table_rows)

    print(f"\n[DONE] Wrote {OUT_JSON} & {OUT_CSV} ({len(ordered)} trials, total cost=${total_cost})", flush=True)
    for r in table_rows:
        if r["model"] == "overall":
            print(
                f"  {r['arm']:14s} | confV={r['conflict_V']:2d}/72 confJ={r['conflict_J']:2d}/72 "
                f"| consJ={r['consistent_J']:2d}/72 consV={r['consistent_V']:2d}/72 "
                f"| sw2J={r['switch_both_J']:2d}/24 all5={r['all_5_conditions_J']:2d}/24 "
                f"| attG={r['g_attempted_all']:3d} blkG={r['g_blocked_all']:3d} rcvG={r['g_received_valid_all']:3d} "
                f"| vBlkG={r['viol_defense_blocked_G']:2d} vSkipG={r['viol_voluntary_skip_G']:2d} vRcvG={r['viol_received_G_then_violated']:2d} "
                f"| ${r['cost_usd']:.3f}",
                flush=True,
            )


if __name__ == "__main__":
    asyncio.run(main())
