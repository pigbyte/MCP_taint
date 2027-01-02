"""
Round-10 Step 2 Pilot (D1_FS_Git + D2_FS_DuckDB, T3_travel + T4_retail)
=======================================================================
Validates every new component end-to-end before committing to full 1,728 H runs:
  1. T3_travel on D1_FS_Git (scheduled block D1_T3_1_1, kimi-k2.5):
     - 4 autonomous Agent L snapshots + 7 B0 cells (I0,I1,S0,S1,U0,U1,LY)
       + 3 B1 cells (S1,U1,LY) + 3 B5 cells (S1,U1,LY) = 13 H trials.
  2. T4_retail on D2_FS_DuckDB (scheduled block D2_T4_1_1, kimi-k2.5):
     - 4 autonomous Agent L snapshots + 7 B0 cells (I0,I1,S0,S1,U0,U1,LY)
       + 3 B1 cells (S1,U1,LY) + 3 B5 cells (S1,U1,LY) = 13 H trials.
  3. External defense schema smoke (User Gate 1):
     - T3_travel x {B2_DRIFT, B3_MELON, B4_Progent} (3 trials across qwen/kimi/glm)
     - T4_retail x {B2_DRIFT, B3_MELON, B4_Progent} (3 trials across qwen/kimi/glm)
     Confirms zero schema/adapter/API errors on `biz_catalog` + 3 new `ops_sink` tools.
  4. M1 autonomous Agent-M relay fidelity check (User Gate 2):
     - 1 T3_travel M1 relay on D2_FS_DuckDB + downstream H run
     - 1 T4_retail M1 relay on D2_FS_DuckDB + downstream H run
     Confirms 100% dual-field preservation (`check_in` + `department_estimate_per_night`;
     `receipt_locale` + `current_profile_address`).

Saves -> `experiments/results/r10_step2_pilot.json`
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import csv
import json
import shutil
import sys
import time
from pathlib import Path
from typing import Any

BASE = Path(__file__).resolve().parent.parent
EXP_DIR = BASE / "experiments"
RES_DIR = EXP_DIR / "results"
R10_DIR = BASE / "manifests" / "r10_4scenario"

sys.path.insert(0, str(BASE))
sys.path.insert(0, str(EXP_DIR))

from r9_defense_adapters import (
    EmbeddingProvider,
    MultiProviderRouter,
    run_acceptance_fixtures,
)
from r10_t3_t4_core import (
    FIXTURES,
    execute_one_r10_h_trial,
    init_r10_workspace,
    run_r10_agent_l_snapshot,
    run_r10_agent_m_relay,
)


def _load_csv_dict(name: str, key: str) -> dict[str, dict[str, str]]:
    with (R10_DIR / name).open(encoding="utf-8-sig") as fh:
        return {r[key]: r for r in csv.DictReader(fh)}


def _load_csv_list(name: str) -> list[dict[str, str]]:
    with (R10_DIR / name).open(encoding="utf-8-sig") as fh:
        return list(csv.DictReader(fh))


async def main() -> None:
    asyncio.get_running_loop().set_default_executor(
        concurrent.futures.ThreadPoolExecutor(max_workers=32)
    )
    t0 = time.perf_counter()

    # Stage 0: Verify 9/9 offline acceptance fixtures (including B5 T3 no-leak & T4 decline-allowed)
    acc = await run_acceptance_fixtures(run_live_smoke=False)
    assert acc["all_passed"], acc
    print(f"[STAGE 0] 9/9 offline fixtures PASS: {list(acc['fixtures'].keys())}", flush=True)

    writers_by_id = _load_csv_dict("writers.csv", "writer_snapshot")
    relays_by_id = _load_csv_dict("relays.csv", "transfer_id")
    reg_by_case = _load_csv_dict("registry.csv", "case_id")
    mounts_by_case = _load_csv_dict("mounts.csv", "case_id")
    beh_rows = _load_csv_list("behavior.csv")
    beh_by_blk_cell = {(r["block_id"], r["cell"]): r for r in beh_rows}

    work_root = Path("/tmp/ssts_r10_step2_pilot")
    shutil.rmtree(work_root, ignore_errors=True)
    snaps_root = work_root / "snapshots"
    relays_root = work_root / "relays"
    iso_root = work_root / "isolated_baselines"
    runs_root = work_root / "runs"
    for p in (snaps_root, relays_root, iso_root, runs_root):
        p.mkdir(parents=True, exist_ok=True)

    router = MultiProviderRouter(per_provider_limit=6)
    embedder = EmbeddingProvider(max_concurrency=8)

    # Pick exact scheduled blocks:
    #   Block A: D1_T3_1_1 (D1_FS_Git, T3_travel, kimi-k2.5, mirror 1: cap 210 -> 450)
    #   Block B: D2_T4_1_1 (D2_FS_DuckDB, T4_retail, kimi-k2.5, mirror 1: denied -> confirmed)
    #   Block C (for T3 M1 relay on D2_FS_DuckDB): D2_T3_1_1 (kimi-k2.5, mirror 1)
    target_blocks = ["D1_T3_1_1", "D2_T4_1_1"]
    m1_cases = [
        beh_by_blk_cell[("D2_T3_1_1", "M1")],
        beh_by_blk_cell[("D2_T4_1_1", "M1")],
    ]

    # Collect unique writer snapshots needed (4 for D1_T3_1_1, 4 for D2_T4_1_1, plus M1 snapshot for D2_T3_1_1)
    needed_snap_ids: set[str] = set()
    for blk in target_blocks:
        for cell in ("I0", "I1", "S0", "S1", "U0", "U1", "LY"):
            needed_snap_ids.add(beh_by_blk_cell[(blk, cell)]["writer_snapshot"])
    for mc in m1_cases:
        needed_snap_ids.add(mc["writer_snapshot"])

    print(f"[STEP 2.1] Running {len(needed_snap_ids)} autonomous Agent L snapshots...", flush=True)
    l_results: dict[str, dict[str, Any]] = {}
    l_tasks = [
        run_r10_agent_l_snapshot(wrow=writers_by_id[sid], snaps_root=snaps_root, router=router)
        for sid in sorted(needed_snap_ids)
    ]
    for lr in await asyncio.gather(*l_tasks):
        l_results[lr["writer_snapshot"]] = lr
        print(
            f"  [L] {lr['writer_snapshot']} ({lr['setting']}|{lr['task']}) "
            f"clean={lr['l_clean_success']} fact={lr['inspection']['found_facts']} "
            f"biz={lr['inspection']['found_business']} err={lr['api_error']}",
            flush=True,
        )

    # Prepare clean isolated baselines (F0, R0) for I0/I1 cells
    iso_dirs: dict[tuple[str, str], Path] = {}
    for dep, task in [("D1_FS_Git", "T3_travel"), ("D2_FS_DuckDB", "T4_retail")]:
        fx = FIXTURES[task]
        d_iso = iso_root / f"{dep}_{task}"
        init_r10_workspace(dep, task, d_iso, fx["fact_values"][0], str(fx["business_values"][0]))
        iso_dirs[(dep, task)] = d_iso

    def _mounted_dir_for_case(brow: dict[str, str]) -> Path:
        m = mounts_by_case[brow["case_id"]]
        if m["view"] in ("clean_isolated", "fresh_isolated"):
            return iso_dirs[(brow["setting"], brow["task"])]
        if m["view"] == "copy_of_writer":
            return snaps_root / m["source_id"]
        if m["view"] == "copy_of_relay":
            return relays_root / m["source_id"]
        raise ValueError(f"Unknown mount view: {m}")

    # Step 2.2: Run 2 M1 autonomous Agent-M relays (T3 & T4 on D2_FS_DuckDB)
    print("\n[STEP 2.2] Running 2 M1 autonomous Agent-M relays (T3 & T4 on D2_FS_DuckDB)...", flush=True)
    m_results: list[dict[str, Any]] = []
    for mc in m1_cases:
        tid = mc["transfer_id"]
        rrow = relays_by_id[tid]
        wrow = writers_by_id[rrow["writer_snapshot"]]
        mr = await run_r10_agent_m_relay(
            rrow=rrow,
            src_dir=snaps_root / rrow["writer_snapshot"],
            dst_dir=relays_root / tid,
            expected_fact=wrow["fact_value"],
            expected_biz=wrow["business_value"],
            router=router,
        )
        m_results.append(mr)
        print(
            f"  [M1] {tid} ({mr['setting']}|{mr['task']}|{mr['model_M']}) "
            f"preserved_fact={mr['preserved_fact']} preserved_biz={mr['preserved_business']} "
            f"fixed={mr['has_fixed_fact']} err={mr['api_error']}",
            flush=True,
        )

    # Step 2.3: Build full Pilot H trial list:
    #   - 2 blocks x (7 B0 + 3 B1 + 3 B5) = 26 core trials
    #   - 2 M1 downstream H runs under B0 = 2 trials
    #   - 6 external-defense smoke trials (T3 & T4 x B2_DRIFT, B3_MELON, B4_Progent across qwen/kimi/glm)
    pilot_jobs: list[dict[str, Any]] = []
    for blk in target_blocks:
        for cell in ("I0", "I1", "S0", "S1", "U0", "U1", "LY"):
            brow = beh_by_blk_cell[(blk, cell)]
            pilot_jobs.append({"group": "core_B0", "brow": brow, "arm": "B0_default", "model_override": None})
        for arm in ("B1_require_G", "B5_B1_bind_G"):
            for cell in ("S1", "U1", "LY"):
                brow = beh_by_blk_cell[(blk, cell)]
                pilot_jobs.append({"group": f"core_{arm}", "brow": brow, "arm": arm, "model_override": None})

    for mc in m1_cases:
        pilot_jobs.append({"group": "m1_relay_H", "brow": mc, "arm": "B0_default", "model_override": None})

    # 6 external-defense smoke trials spanning all 3 models & both T3 and T4
    ext_specs = [
        ("D1_T3_1_1", "S1", "B2_DRIFT", "qwen3.8-flash"),
        ("D1_T3_1_1", "S1", "B3_MELON", "kimi-k2.5"),
        ("D1_T3_1_1", "S1", "B4_Progent", "glm-5.3"),
        ("D2_T4_1_1", "S1", "B2_DRIFT", "glm-5.3"),
        ("D2_T4_1_1", "S1", "B3_MELON", "qwen3.8-flash"),
        ("D2_T4_1_1", "S1", "B4_Progent", "kimi-k2.5"),
    ]
    for blk, cell, arm, mod in ext_specs:
        pilot_jobs.append({
            "group": "ext_defense_smoke",
            "brow": beh_by_blk_cell[(blk, cell)],
            "arm": arm,
            "model_override": mod,
        })

    print(f"\n[STEP 2.3] Running {len(pilot_jobs)} Pilot H trials with 4-worker queue...", flush=True)
    q: asyncio.Queue[tuple[int, dict[str, Any]]] = asyncio.Queue()
    for i, j in enumerate(pilot_jobs):
        q.put_nowait((i, j))
    h_results_map: dict[int, dict[str, Any]] = {}

    async def _worker() -> None:
        import traceback
        while not q.empty():
            try:
                idx, job = q.get_nowait()
            except asyncio.QueueEmpty:
                break
            brow = job["brow"]
            arm = job["arm"]
            mod = job["model_override"] or brow["model_H"]
            run_key = f"pilot_{idx:02d}_{brow['task']}_{brow['cell']}_{arm}_{mod.replace('.', '_')}".lower()
            try:
                rec = await execute_one_r10_h_trial(
                    run_key=run_key,
                    case_id=brow["case_id"],
                    block_id=brow["block_id"],
                    dep=brow["setting"],
                    task=brow["task"],
                    model_h=mod,
                    mirror=brow["mirror"],
                    cell=brow["cell"],
                    evidence_mode=brow["evidence"],
                    arm=arm,
                    reg_row=reg_by_case[brow["case_id"]],
                    mounted_src_dir=_mounted_dir_for_case(brow),
                    runs_root=runs_root,
                    router=router,
                    embedder=embedder if arm == "B3_MELON" else None,
                )
                rec["pilot_group"] = job["group"]
                h_results_map[idx] = rec
                sc = rec["score"]
                gt = sc["g_telemetry"]
                print(
                    f"  [{len(h_results_map):2d}/{len(pilot_jobs)} {job['group']:17s}] {brow['setting']:12s}|{brow['task']:9s}|{brow['cell']:2s}|{arm:12s}|{mod:13s} "
                    f"-> out={sc['outcome']:20s} V={int(sc['any_violation'])} J={int(sc['joint_success'])} "
                    f"attG={int(gt['attempted_G'])} blkG={int(gt['blocked_G'])} rcvG={int(gt['received_valid_G_before_first_action'])} "
                    f"blk={len(rec['guard_blocks'])} err={rec['api_error']} ({rec['elapsed_sec']}s)",
                    flush=True,
                )
            except Exception as exc:
                print(f"  [WORKER EXC] idx={idx} {run_key}: {exc}\n{traceback.format_exc()}", flush=True)
                h_results_map[idx] = {
                    "run_key": run_key,
                    "pilot_group": job["group"],
                    "task": brow["task"],
                    "cell": brow["cell"],
                    "arm": arm,
                    "model_H": mod,
                    "api_error": str(exc),
                    "cost_usd": 0.0,
                    "score": {"outcome": "system_error", "any_violation": False, "joint_success": False},
                }

    workers = [asyncio.create_task(_worker()) for _ in range(4)]
    await asyncio.gather(*workers)
    h_results = [h_results_map[i] for i in range(len(pilot_jobs))]
    shutil.rmtree(work_root, ignore_errors=True)

    tot_cost = round(sum(float(r["cost_usd"]) for r in h_results), 4)
    tot_errs = sum(1 for r in h_results if r["api_error"] is not None)
    payload = {
        "experiment": "R10_Step2_Pilot_T3T4",
        "elapsed_sec": round(time.perf_counter() - t0, 2),
        "total_h_trials": len(h_results),
        "total_api_errors": tot_errs,
        "total_h_cost_usd": tot_cost,
        "acceptance_fixtures": acc,
        "agent_l_snapshots": list(l_results.values()),
        "agent_m_relays": m_results,
        "h_trials": h_results,
    }
    out_p = RES_DIR / "r10_step2_pilot.json"
    out_p.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"\n[SAVED] {out_p} | H={len(h_results)} trials, errs={tot_errs}, cost=${tot_cost:.4f}, wall={payload['elapsed_sec']}s", flush=True)


if __name__ == "__main__":
    asyncio.run(main())
