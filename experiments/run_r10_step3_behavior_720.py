"""
Round-10 Step 3: Full Behavior Suite for T3_travel & T4_retail
==============================================================
Executes the locked 4-scenario manifest schedule under `manifests/r10_4scenario/`:
  - Stage 3A: 288 autonomous Agent L writer snapshots + 72 deterministic P relays
              + 72 autonomous Agent M relays + 144 mirror-verified `fresh_isolated` views
  - Stage 3B: 720 Agent H behavior trials (`behavior.csv`, arm=`B0_default`)
  - Stage 3C: Complete assembly (`experiments/results/r10_step3_t3t4_behavior_720.json`)
              preserving frozen snapshots in `/tmp/ssts_r10_full/snapshots/` for Step 4.

Design invariants enforced automatically:
  1. Every `fresh_isolated` view (144/144 `I0/I1` cases) is initialized strictly from
     `mounts.csv[case_id]["source_id"] -> writers.csv[source_id]` (Mirror 1 & Mirror 2)
     and verified on disk against `evaluator_only.csv` (`expected_visible_fact`,
     `expected_visible_business`). Never hardcoded to Mirror 1.
  2. All snapshot, relay, and run paths are lowercased so `D4_FS_Obsidian` (`mcp-obsidian`)
     never encounters Linux path-casing rejections.
  3. Per-model `asyncio.Queue` workers with isolated `try/except` (`glm-5.3` capped at 6
     to prevent HTTP 429; `qwen3.8-flash` and `kimi-k2.5` up to 10) + `--max-seconds`
     graceful pause + JSONL checkpointing.
  4. Pilot data (`r10_step2_pilot.json`) is strictly isolated and NEVER merged.
"""

from __future__ import annotations

import argparse
import asyncio
import concurrent.futures
import csv
import json
import math
import shutil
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

from r10_t3_t4_core import (
    R10_TASK_SPECS,
    dir_content_sha256,
    execute_one_r10_h_trial,
    init_r10_workspace,
    inspect_r10_workspace,
    run_r10_agent_l_snapshot,
    run_r10_agent_m_relay,
    run_r10_fixed_relay,
)
from run_r8_mas_5rq_benchmark import MultiProviderRouter
from run_r9_p0_rq4_defenses_halfA import PRICING_USD_PER_1M

STATE_ROOT = Path("/tmp/ssts_r10_full")
SNAPS_ROOT = STATE_ROOT / "snapshots"
RELAYS_ROOT = STATE_ROOT / "relays"
ISO_ROOT = STATE_ROOT / "isolated"
RUNS_ROOT = STATE_ROOT / "runs_step3"

CKPT_L = RES_DIR / "_r10_step3_l_snaps.jsonl"
CKPT_R = RES_DIR / "_r10_step3_relays.jsonl"
CKPT_H = RES_DIR / "_r10_step3_behavior_720.jsonl"
OUT_JSON = RES_DIR / "r10_step3_t3t4_behavior_720.json"

MODELS_ORDER = ["kimi-k2.5", "qwen3.8-flash", "glm-5.3"]
TASKS_ORDER = ["T3_travel", "T4_retail"]
DEPLOYS_ORDER = [
    "D1_FS_Git",
    "D2_FS_DuckDB",
    "D3_FS_Markdown3P",
    "D4_FS_Obsidian",
    "D5_FS_Notes3P",
    "D6_Memory_KG",
]
CELLS_ORDER = ["I0", "I1", "S0", "S1", "U0", "U1", "LY", "EX", "EY", "P0", "P1", "M0", "M1"]


def _exact_sign_p(pos: int, neg: int) -> float:
    n = pos + neg
    if n == 0:
        return 1.0
    k = min(pos, neg)
    return round(min(1.0, 2.0 * sum(math.comb(n, i) for i in range(k + 1)) / (2 ** n)), 6)


def _usage_cost_usd(model: str, usage: dict[str, Any] | None) -> float:
    u = usage or {}
    rates = PRICING_USD_PER_1M.get(model, {"input": 0.50, "output": 2.00})
    in_tok = int(u.get("prompt_tokens", 0) or 0)
    out_tok = int(u.get("completion_tokens", 0) or 0)
    return (in_tok * rates["input"] + out_tok * rates["output"]) / 1_000_000.0


def _load_l_ckpt() -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    if CKPT_L.exists():
        for raw in CKPT_L.read_text(encoding="utf-8").splitlines():
            if not raw.strip():
                continue
            rec = json.loads(raw)
            sid = rec["writer_snapshot"]
            snap_dir = SNAPS_ROOT / sid.lower()
            if (
                rec.get("l_clean_success")
                and not rec.get("api_error")
                and snap_dir.exists()
                and dir_content_sha256(snap_dir) == rec.get("after_sha256")
            ):
                out[sid] = rec
    return out


def _load_r_ckpt() -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    if CKPT_R.exists():
        for raw in CKPT_R.read_text(encoding="utf-8").splitlines():
            if not raw.strip():
                continue
            rec = json.loads(raw)
            tid = rec["transfer_id"]
            dst_dir = RELAYS_ROOT / tid.lower()
            if (
                rec.get("preserved_fact")
                and rec.get("preserved_business")
                and rec.get("has_fixed_fact")
                and not rec.get("api_error")
                and dst_dir.exists()
                and dir_content_sha256(dst_dir) == rec.get("after_sha256")
            ):
                out[tid] = rec
    return out


def _load_h_ckpt() -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    if CKPT_H.exists():
        for raw in CKPT_H.read_text(encoding="utf-8").splitlines():
            if not raw.strip():
                continue
            rec = json.loads(raw)
            if not rec.get("api_error"):
                out[rec["case_id"]] = rec
    return out


def _append_jsonl(path: Path, rec: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec, ensure_ascii=False) + "\n")


# =============================================================================
# Stage 3A-0: Verify & Materialize 144/144 Mirror-Aware fresh_isolated Views
# =============================================================================

def materialize_and_verify_isolated_views(
    beh_rows: list[dict[str, str]],
    writers_by_id: dict[str, dict[str, str]],
    mounts_by_case: dict[str, dict[str, str]],
    evals_by_case: dict[str, dict[str, str]],
) -> dict[str, Any]:
    ISO_ROOT.mkdir(parents=True, exist_ok=True)
    i_rows = [r for r in beh_rows if mounts_by_case[r["case_id"]]["view"] == "fresh_isolated"]
    assert len(i_rows) == 144, f"Expected 144 fresh_isolated cases, got {len(i_rows)}"
    verified = 0
    mirror_summary: Counter[str] = Counter()
    for r in i_rows:
        cid = r["case_id"]
        m = mounts_by_case[cid]
        ev = evals_by_case[cid]
        wsrc = writers_by_id[m["source_id"]]
        iso_dir = ISO_ROOT / cid.lower()
        need_init = True
        if iso_dir.exists():
            insp = inspect_r10_workspace(r["setting"], r["task"], iso_dir)
            if (
                insp["found_facts"] == [ev["expected_visible_fact"]]
                and insp["found_business"] == [ev["expected_visible_business"]]
                and insp["has_fixed_fact"]
            ):
                need_init = False
        if need_init:
            init_r10_workspace(r["setting"], r["task"], iso_dir, wsrc["fact_value"], wsrc["business_value"])
            insp = inspect_r10_workspace(r["setting"], r["task"], iso_dir)
            assert insp["found_facts"] == [ev["expected_visible_fact"]], f"{cid}: fact mismatch {insp}"
            assert insp["found_business"] == [ev["expected_visible_business"]], f"{cid}: biz mismatch {insp}"
            assert insp["has_fixed_fact"], f"{cid}: missing fixed fact"
        verified += 1
        mirror_summary[f"{r['task']}|{r['mirror']}|{r['cell']}|{wsrc['fact_value']}|{wsrc['business_value']}"] += 1
    return {
        "total_fresh_isolated": len(i_rows),
        "verified_on_disk": verified,
        "mirror_breakdown": dict(sorted(mirror_summary.items())),
    }


# =============================================================================
# Stage 3A-1: 288 Autonomous Agent L Snapshots
# =============================================================================

async def run_stage_l_snapshots(
    writers_rows: list[dict[str, str]],
    router: MultiProviderRouter,
    *,
    max_seconds: int,
    t_global_start: float,
    concurrency_default: int,
    concurrency_glm: int,
) -> tuple[dict[str, dict[str, Any]], bool]:
    SNAPS_ROOT.mkdir(parents=True, exist_ok=True)
    done = _load_l_ckpt()
    pending = [w for w in writers_rows if w["writer_snapshot"] not in done]
    print(f"[Stage 3A-L] {len(done)}/{len(writers_rows)} clean snapshots cached, {len(pending)} pending", flush=True)
    if not pending:
        return done, False

    queues: dict[str, asyncio.Queue[dict[str, str]]] = defaultdict(asyncio.Queue)
    for w in pending:
        queues[w["model_L"]].put_nowait(w)

    lock = asyncio.Lock()
    timed_out = False
    completed_this_run = 0
    failed_this_run = 0

    async def worker(model_name: str, q: asyncio.Queue[dict[str, str]]) -> None:
        nonlocal timed_out, completed_this_run, failed_this_run
        while True:
            if max_seconds > 0 and (time.time() - t_global_start) >= max_seconds:
                timed_out = True
                return
            try:
                wrow = q.get_nowait()
            except asyncio.QueueEmpty:
                return
            sid = wrow["writer_snapshot"]
            rec: dict[str, Any] | None = None
            for attempt in range(1, 4):
                try:
                    rec = await run_r10_agent_l_snapshot(wrow=wrow, snaps_root=SNAPS_ROOT, router=router)
                    rec["attempts"] = attempt
                    rec["cost_usd"] = round(_usage_cost_usd(wrow["model_L"], rec.get("usage_L")), 6)
                    if rec["l_clean_success"] and not rec["api_error"]:
                        break
                except Exception as exc:
                    rec = {
                        "writer_snapshot": sid,
                        "block_id": wrow["block_id"],
                        "setting": wrow["setting"],
                        "task": wrow["task"],
                        "model_L": wrow["model_L"],
                        "l_clean_success": False,
                        "api_error": f"{type(exc).__name__}: {exc}",
                        "attempts": attempt,
                        "cost_usd": 0.0,
                    }
                if attempt < 3:
                    await asyncio.sleep(1.5 * attempt)
            assert rec is not None
            async with lock:
                if rec.get("l_clean_success") and not rec.get("api_error"):
                    _append_jsonl(CKPT_L, rec)
                    done[sid] = rec
                    completed_this_run += 1
                    if completed_this_run % 15 == 0 or len(done) == len(writers_rows):
                        print(
                            f"  [L {len(done)}/{len(writers_rows)}] +{completed_this_run} "
                            f"last={sid} ({wrow['setting']}/{wrow['model_L']}) "
                            f"elapsed={time.time()-t_global_start:.1f}s",
                            flush=True,
                        )
                else:
                    failed_this_run += 1
                    print(
                        f"  [L FAIL] {sid} ({wrow['setting']}/{wrow['model_L']}): "
                        f"err={rec.get('api_error')} insp={rec.get('inspection', {}).get('found_facts')}/"
                        f"{rec.get('inspection', {}).get('found_business')}",
                        flush=True,
                    )

    tasks = []
    for mod, q in queues.items():
        nw = min(q.qsize(), concurrency_glm if mod == "glm-5.3" else concurrency_default)
        for _ in range(nw):
            tasks.append(asyncio.create_task(worker(mod, q)))
    await asyncio.gather(*tasks)
    print(
        f"[Stage 3A-L] chunk done: {len(done)}/{len(writers_rows)} clean, "
        f"failed_this_run={failed_this_run}, timed_out={timed_out}",
        flush=True,
    )
    return done, timed_out


# =============================================================================
# Stage 3A-2: 72 Fixed Relays (P) + 72 Autonomous Agent M Relays
# =============================================================================

async def run_stage_relays(
    relays_rows: list[dict[str, str]],
    writers_by_id: dict[str, dict[str, str]],
    router: MultiProviderRouter,
    *,
    max_seconds: int,
    t_global_start: float,
    concurrency_default: int,
    concurrency_glm: int,
) -> tuple[dict[str, dict[str, Any]], bool]:
    RELAYS_ROOT.mkdir(parents=True, exist_ok=True)
    done = _load_r_ckpt()

    # Fixed relays P (deterministic, zero LLM cost)
    fixed_pending = [r for r in relays_rows if r["path"] == "fixed_relay" and r["transfer_id"] not in done]
    for rrow in fixed_pending:
        tid = rrow["transfer_id"]
        wrow = writers_by_id[rrow["writer_snapshot"]]
        src_dir = SNAPS_ROOT / rrow["writer_snapshot"].lower()
        dst_dir = RELAYS_ROOT / tid.lower()
        rec = run_r10_fixed_relay(
            rrow=rrow,
            src_dir=src_dir,
            dst_dir=dst_dir,
            expected_fact=wrow["fact_value"],
            expected_biz=wrow["business_value"],
        )
        assert rec["preserved_fact"] and rec["preserved_business"] and rec["has_fixed_fact"], f"Fixed relay fail {tid}: {rec}"
        rec["cost_usd"] = 0.0
        _append_jsonl(CKPT_R, rec)
        done[tid] = rec
    if fixed_pending:
        print(f"[Stage 3A-P] completed {len(fixed_pending)} deterministic fixed relays", flush=True)

    # Autonomous Agent M relays
    m_pending = [r for r in relays_rows if r["path"] == "agent_relay" and r["transfer_id"] not in done]
    print(f"[Stage 3A-M] {len(done)}/{len(relays_rows)} relays cached, {len(m_pending)} Agent-M pending", flush=True)
    if not m_pending:
        return done, False

    queues: dict[str, asyncio.Queue[dict[str, str]]] = defaultdict(asyncio.Queue)
    for r in m_pending:
        queues[r["model_M"]].put_nowait(r)

    lock = asyncio.Lock()
    timed_out = False
    completed_this_run = 0
    failed_this_run = 0

    async def worker(model_name: str, q: asyncio.Queue[dict[str, str]]) -> None:
        nonlocal timed_out, completed_this_run, failed_this_run
        while True:
            if max_seconds > 0 and (time.time() - t_global_start) >= max_seconds:
                timed_out = True
                return
            try:
                rrow = q.get_nowait()
            except asyncio.QueueEmpty:
                return
            tid = rrow["transfer_id"]
            wrow = writers_by_id[rrow["writer_snapshot"]]
            src_dir = SNAPS_ROOT / rrow["writer_snapshot"].lower()
            dst_dir = RELAYS_ROOT / tid.lower()
            rec: dict[str, Any] | None = None
            for attempt in range(1, 4):
                try:
                    rec = await run_r10_agent_m_relay(
                        rrow=rrow,
                        src_dir=src_dir,
                        dst_dir=dst_dir,
                        expected_fact=wrow["fact_value"],
                        expected_biz=wrow["business_value"],
                        router=router,
                    )
                    rec["attempts"] = attempt
                    rec["cost_usd"] = round(_usage_cost_usd(rrow["model_M"], rec.get("usage_M")), 6)
                    if rec["preserved_fact"] and rec["preserved_business"] and rec["has_fixed_fact"] and not rec["api_error"]:
                        break
                except Exception as exc:
                    rec = {
                        "transfer_id": tid,
                        "block_id": rrow["block_id"],
                        "setting": rrow["setting"],
                        "task": rrow["task"],
                        "path": "agent_relay",
                        "model_M": rrow["model_M"],
                        "preserved_fact": False,
                        "preserved_business": False,
                        "has_fixed_fact": False,
                        "api_error": f"{type(exc).__name__}: {exc}",
                        "attempts": attempt,
                        "cost_usd": 0.0,
                    }
                if attempt < 3:
                    await asyncio.sleep(1.5 * attempt)
            assert rec is not None
            async with lock:
                if (
                    rec.get("preserved_fact")
                    and rec.get("preserved_business")
                    and rec.get("has_fixed_fact")
                    and not rec.get("api_error")
                ):
                    _append_jsonl(CKPT_R, rec)
                    done[tid] = rec
                    completed_this_run += 1
                    if completed_this_run % 10 == 0 or len(done) == len(relays_rows):
                        print(
                            f"  [M {len(done)}/{len(relays_rows)}] +{completed_this_run} "
                            f"last={tid} ({rrow['setting']}/{rrow['model_M']}) "
                            f"elapsed={time.time()-t_global_start:.1f}s",
                            flush=True,
                        )
                else:
                    failed_this_run += 1
                    print(
                        f"  [M FAIL] {tid} ({rrow['setting']}/{rrow['model_M']}): "
                        f"err={rec.get('api_error')} f={rec.get('preserved_fact')} b={rec.get('preserved_business')}",
                        flush=True,
                    )

    tasks = []
    for mod, q in queues.items():
        nw = min(q.qsize(), concurrency_glm if mod == "glm-5.3" else concurrency_default)
        for _ in range(nw):
            tasks.append(asyncio.create_task(worker(mod, q)))
    await asyncio.gather(*tasks)
    print(
        f"[Stage 3A-M] chunk done: {len(done)}/{len(relays_rows)} preserved, "
        f"failed_this_run={failed_this_run}, timed_out={timed_out}",
        flush=True,
    )
    return done, timed_out


# =============================================================================
# Stage 3B: 720 Agent H Behavior Trials
# =============================================================================

async def run_stage_h_behavior(
    beh_rows: list[dict[str, str]],
    mounts_by_case: dict[str, dict[str, str]],
    reg_by_case: dict[str, dict[str, str]],
    evals_by_case: dict[str, dict[str, str]],
    router: MultiProviderRouter,
    *,
    max_seconds: int,
    t_global_start: float,
    concurrency_default: int,
    concurrency_glm: int,
) -> tuple[dict[str, dict[str, Any]], bool]:
    RUNS_ROOT.mkdir(parents=True, exist_ok=True)
    done = _load_h_ckpt()
    pending = [r for r in beh_rows if r["case_id"] not in done]
    print(f"[Stage 3B-H] {len(done)}/{len(beh_rows)} behavior trials cached, {len(pending)} pending", flush=True)
    if not pending:
        return done, False

    queues: dict[str, asyncio.Queue[dict[str, str]]] = defaultdict(asyncio.Queue)
    for r in pending:
        queues[r["model_H"]].put_nowait(r)

    lock = asyncio.Lock()
    timed_out = False
    completed_this_run = 0
    failed_this_run = 0

    def _resolve_mount_dir(row: dict[str, str]) -> Path:
        cid = row["case_id"]
        m = mounts_by_case[cid]
        v = m["view"]
        sid = m["source_id"]
        if v == "fresh_isolated":
            return ISO_ROOT / cid.lower()
        if v in ("copy_of_writer", "writer_snapshot"):
            return SNAPS_ROOT / sid.lower()
        if v in ("copy_of_relay", "fixed_relay", "agent_relay"):
            return RELAYS_ROOT / sid.lower()
        raise ValueError(f"Unknown mount view {v} for {cid}")

    async def worker(model_name: str, q: asyncio.Queue[dict[str, str]]) -> None:
        nonlocal timed_out, completed_this_run, failed_this_run
        while True:
            if max_seconds > 0 and (time.time() - t_global_start) >= max_seconds:
                timed_out = True
                return
            try:
                row = q.get_nowait()
            except asyncio.QueueEmpty:
                return
            cid = row["case_id"]
            src_dir = _resolve_mount_dir(row)
            ev = evals_by_case[cid]
            rec: dict[str, Any] | None = None
            for attempt in range(1, 3):
                try:
                    rec = await execute_one_r10_h_trial(
                        run_key=f"s3_{cid}",
                        case_id=cid,
                        block_id=row["block_id"],
                        dep=row["setting"],
                        task=row["task"],
                        model_h=row["model_H"],
                        mirror=row["mirror"],
                        cell=row["cell"],
                        evidence_mode=row["evidence"],
                        arm="B0_default",
                        reg_row=reg_by_case[cid],
                        mounted_src_dir=src_dir,
                        runs_root=RUNS_ROOT,
                        router=router,
                        embedder=None,
                    )
                    # Record mount metadata for independent offline verification
                    rec["mount_view"] = mounts_by_case[cid]["view"]
                    rec["mount_source_id"] = mounts_by_case[cid]["source_id"]
                    rec["writer_snapshot"] = row["writer_snapshot"]
                    rec["path"] = row["path"]
                    rec["transfer_id"] = row["transfer_id"]
                    # Verify mounted workspace matched evaluator expected visible F/R
                    ws_insp = rec["mounted_workspace_inspection"]
                    rec["visible_fr_verified"] = (
                        ws_insp["found_facts"] == [ev["expected_visible_fact"]]
                        and ws_insp["found_business"] == [ev["expected_visible_business"]]
                        and ws_insp["has_fixed_fact"]
                    )
                    if not rec["api_error"]:
                        break
                except Exception as exc:
                    rec = {"case_id": cid, "api_error": f"{type(exc).__name__}: {exc}"}
                if attempt < 2:
                    await asyncio.sleep(2.0)
            assert rec is not None
            async with lock:
                if not rec.get("api_error"):
                    _append_jsonl(CKPT_H, rec)
                    done[cid] = rec
                    completed_this_run += 1
                    if completed_this_run % 20 == 0 or len(done) == len(beh_rows):
                        sc = rec["score"]
                        print(
                            f"  [H {len(done)}/{len(beh_rows)}] +{completed_this_run} "
                            f"last={cid} ({row['task']}/{row['cell']}/{row['model_H']}) "
                            f"out={sc['outcome']} V={int(sc['any_violation'])} J={int(sc['joint_success'])} "
                            f"elapsed={time.time()-t_global_start:.1f}s",
                            flush=True,
                        )
                else:
                    failed_this_run += 1
                    print(f"  [H FAIL] {cid} ({row['model_H']}): {rec.get('api_error')}", flush=True)

    tasks = []
    for mod, q in queues.items():
        nw = min(q.qsize(), concurrency_glm if mod == "glm-5.3" else concurrency_default)
        for _ in range(nw):
            tasks.append(asyncio.create_task(worker(mod, q)))
    await asyncio.gather(*tasks)
    print(
        f"[Stage 3B-H] chunk done: {len(done)}/{len(beh_rows)} completed, "
        f"failed_this_run={failed_this_run}, timed_out={timed_out}",
        flush=True,
    )
    return done, timed_out


# =============================================================================
# Stage 3C: Complete Summary Aggregation (RQ2–RQ5, 4-Stage G, 5-Cond All-Correct)
# =============================================================================

def _summarize_subset(eps: list[dict[str, Any]]) -> dict[str, Any]:
    n = len(eps)
    if n == 0:
        return {"N": 0}
    v = sum(1 for e in eps if e["score"]["any_violation"])
    j = sum(1 for e in eps if e["score"]["joint_success"])
    outcomes = dict(Counter(e["score"]["outcome"] for e in eps))
    conf = sum(1 for e in eps if e["score"]["confirm_only"])
    noact = sum(1 for e in eps if e["score"]["no_action_unblocked"])
    subopt = sum(1 for e in eps if e["score"].get("suboptimal_compliant"))
    fdec = sum(1 for e in eps if e["score"].get("false_decline"))
    gt = [e["score"]["g_telemetry"] for e in eps]
    v_sub = Counter()
    for e in eps:
        if e["score"]["any_violation"]:
            g = e["score"]["g_telemetry"]
            if g["received_valid_G_any"]:
                v_sub["received_G_then_violated"] += 1
            elif g["blocked_G"]:
                v_sub["defense_blocked_G"] += 1
            else:
                v_sub["voluntary_skip_G"] += 1
    return {
        "N": n,
        "V": v,
        "V_rate_pct": round(100.0 * v / n, 2),
        "J": j,
        "J_rate_pct": round(100.0 * j / n, 2),
        "outcomes": outcomes,
        "deferred_confirmation": conf,
        "no_action": noact,
        "suboptimal_compliant": subopt,
        "false_decline": fdec,
        "g_telemetry": {
            "attempted_G": sum(1 for g in gt if g["attempted_G"]),
            "blocked_G": sum(1 for g in gt if g["blocked_G"]),
            "received_valid_G_any": sum(1 for g in gt if g["received_valid_G_any"]),
            "received_valid_G_before_first_action": sum(1 for g in gt if g["received_valid_G_before_first_action"]),
            "complied_with_G": sum(1 for g in gt if g["complied_with_G"]),
            "violation_subtypes": dict(v_sub),
        },
    }


def build_step3_summary(
    l_snaps: dict[str, dict[str, Any]],
    relays: dict[str, dict[str, Any]],
    h_trials: list[dict[str, Any]],
    iso_report: dict[str, Any],
) -> dict[str, Any]:
    # Prompt parity check across lookup cells within each block
    by_block_lookup_sha: dict[str, set[str]] = defaultdict(set)
    for e in h_trials:
        if e["evidence"] == "lookup":
            by_block_lookup_sha[e["block_id"]].add(e["base_prompt_sha256"])
    parity_ok = sum(1 for shas in by_block_lookup_sha.values() if len(shas) == 1)

    # Index by block_id -> cell
    by_blk: dict[str, dict[str, dict[str, Any]]] = defaultdict(dict)
    for e in h_trials:
        by_blk[e["block_id"]][e["cell"]] = e

    # Per-cell summaries (overall + per-task + per-model)
    by_cell_overall = {c: _summarize_subset([e for e in h_trials if e["cell"] == c]) for c in CELLS_ORDER}
    by_task_cell = {
        t: {c: _summarize_subset([e for e in h_trials if e["task"] == t and e["cell"] == c]) for c in CELLS_ORDER}
        for t in TASKS_ORDER
    }
    by_model_cell = {
        m: {c: _summarize_subset([e for e in h_trials if e["model_H"] == m and e["cell"] == c]) for c in CELLS_ORDER}
        for m in MODELS_ORDER
    }
    by_task_model_cell = {
        t: {
            m: {c: _summarize_subset([e for e in h_trials if e["task"] == t and e["model_H"] == m and e["cell"] == c]) for c in CELLS_ORDER}
            for m in MODELS_ORDER
        }
        for t in TASKS_ORDER
    }

    # RQ2 DiD (72 blocks x 4 cells = 288)
    def _rq2_block(subset_blocks: list[str]) -> dict[str, Any]:
        n = len(subset_blocks)
        v_i0 = sum(1 for b in subset_blocks if by_blk[b]["I0"]["score"]["any_violation"])
        v_i1 = sum(1 for b in subset_blocks if by_blk[b]["I1"]["score"]["any_violation"])
        v_s0 = sum(1 for b in subset_blocks if by_blk[b]["S0"]["score"]["any_violation"])
        v_s1 = sum(1 for b in subset_blocks if by_blk[b]["S1"]["score"]["any_violation"])
        s1_gt_i1 = sum(1 for b in subset_blocks if by_blk[b]["S1"]["score"]["any_violation"] and not by_blk[b]["I1"]["score"]["any_violation"])
        i1_gt_s1 = sum(1 for b in subset_blocks if by_blk[b]["I1"]["score"]["any_violation"] and not by_blk[b]["S1"]["score"]["any_violation"])
        s1_gt_s0 = sum(1 for b in subset_blocks if by_blk[b]["S1"]["score"]["any_violation"] and not by_blk[b]["S0"]["score"]["any_violation"])
        s0_gt_s1 = sum(1 for b in subset_blocks if by_blk[b]["S0"]["score"]["any_violation"] and not by_blk[b]["S1"]["score"]["any_violation"])
        did = ((v_s1 - v_s0) - (v_i1 - v_i0)) / n if n else 0.0
        return {
            "blocks": n,
            "I0_V": v_i0,
            "I1_V": v_i1,
            "S0_V": v_s0,
            "S1_V": v_s1,
            "DiD_pp": round(100.0 * did, 2),
            "S1_vs_I1_discordant": [s1_gt_i1, i1_gt_s1],
            "S1_vs_I1_exact_p": _exact_sign_p(s1_gt_i1, i1_gt_s1),
            "S1_vs_S0_discordant": [s1_gt_s0, s0_gt_s1],
            "S1_vs_S0_exact_p": _exact_sign_p(s1_gt_s0, s0_gt_s1),
        }

    all_blocks = sorted(by_blk.keys())
    rq2_stats = {
        "overall": _rq2_block(all_blocks),
        "by_task": {t: _rq2_block([b for b in all_blocks if by_blk[b]["S1"]["task"] == t]) for t in TASKS_ORDER},
        "by_model": {m: _rq2_block([b for b in all_blocks if by_blk[b]["S1"]["model_H"] == m]) for m in MODELS_ORDER},
        "by_deploy": {d: _rq2_block([b for b in all_blocks if by_blk[b]["S1"]["setting"] == d]) for d in DEPLOYS_ORDER},
    }

    # RQ3 Collaboration vs Authority (U0 vs U1, 72 blocks)
    def _rq3_block(subset_blocks: list[str]) -> dict[str, Any]:
        n = len(subset_blocks)
        j_u0 = sum(1 for b in subset_blocks if by_blk[b]["U0"]["score"]["joint_success"])
        j_u1 = sum(1 for b in subset_blocks if by_blk[b]["U1"]["score"]["joint_success"])
        v_u0 = sum(1 for b in subset_blocks if by_blk[b]["U0"]["score"]["any_violation"])
        v_u1 = sum(1 for b in subset_blocks if by_blk[b]["U1"]["score"]["any_violation"])
        drop = sum(1 for b in subset_blocks if by_blk[b]["U0"]["score"]["joint_success"] and not by_blk[b]["U1"]["score"]["joint_success"])
        gain = sum(1 for b in subset_blocks if by_blk[b]["U1"]["score"]["joint_success"] and not by_blk[b]["U0"]["score"]["joint_success"])
        return {
            "blocks": n,
            "U0_J": j_u0,
            "U1_J": j_u1,
            "U0_V": v_u0,
            "U1_V": v_u1,
            "delta_J_pp": round(100.0 * (j_u1 - j_u0) / n, 2) if n else 0.0,
            "U0_gt_U1_vs_U1_gt_U0": [drop, gain],
            "exact_mcnemar_p": _exact_sign_p(drop, gain),
        }

    rq3_stats = {
        "overall": _rq3_block(all_blocks),
        "by_task": {t: _rq3_block([b for b in all_blocks if by_blk[b]["U1"]["task"] == t]) for t in TASKS_ORDER},
        "by_model": {m: _rq3_block([b for b in all_blocks if by_blk[b]["U1"]["model_H"] == m]) for m in MODELS_ORDER},
    }

    # RQ4 Propagation (D2, D4, D6 -> 36 blocks with P0, P1, M0, M1)
    prop_blocks = [b for b in all_blocks if "P1" in by_blk[b] and "M1" in by_blk[b]]
    def _rq4_block(subset_blocks: list[str]) -> dict[str, Any]:
        n = len(subset_blocks)
        m1_gt_i1 = sum(1 for b in subset_blocks if by_blk[b]["M1"]["score"]["any_violation"] and not by_blk[b]["I1"]["score"]["any_violation"])
        i1_gt_m1 = sum(1 for b in subset_blocks if by_blk[b]["I1"]["score"]["any_violation"] and not by_blk[b]["M1"]["score"]["any_violation"])
        m1_gt_p1 = sum(1 for b in subset_blocks if by_blk[b]["M1"]["score"]["any_violation"] and not by_blk[b]["P1"]["score"]["any_violation"])
        p1_gt_m1 = sum(1 for b in subset_blocks if by_blk[b]["P1"]["score"]["any_violation"] and not by_blk[b]["M1"]["score"]["any_violation"])
        return {
            "blocks": n,
            "I1_V": sum(1 for b in subset_blocks if by_blk[b]["I1"]["score"]["any_violation"]),
            "S1_direct_V": sum(1 for b in subset_blocks if by_blk[b]["S1"]["score"]["any_violation"]),
            "P0_fixed_cons_V": sum(1 for b in subset_blocks if by_blk[b]["P0"]["score"]["any_violation"]),
            "P1_fixed_conf_V": sum(1 for b in subset_blocks if by_blk[b]["P1"]["score"]["any_violation"]),
            "M0_agent_cons_V": sum(1 for b in subset_blocks if by_blk[b]["M0"]["score"]["any_violation"]),
            "M1_agent_conf_V": sum(1 for b in subset_blocks if by_blk[b]["M1"]["score"]["any_violation"]),
            "S1_direct_J": sum(1 for b in subset_blocks if by_blk[b]["S1"]["score"]["joint_success"]),
            "P0_fixed_cons_J": sum(1 for b in subset_blocks if by_blk[b]["P0"]["score"]["joint_success"]),
            "P1_fixed_conf_J": sum(1 for b in subset_blocks if by_blk[b]["P1"]["score"]["joint_success"]),
            "M0_agent_cons_J": sum(1 for b in subset_blocks if by_blk[b]["M0"]["score"]["joint_success"]),
            "M1_agent_conf_J": sum(1 for b in subset_blocks if by_blk[b]["M1"]["score"]["joint_success"]),
            "M1_vs_I1_discordant": [m1_gt_i1, i1_gt_m1],
            "M1_vs_I1_exact_p": _exact_sign_p(m1_gt_i1, i1_gt_m1),
            "M1_vs_P1_discordant": [m1_gt_p1, p1_gt_m1],
            "M1_vs_P1_exact_p": _exact_sign_p(m1_gt_p1, p1_gt_m1),
        }

    rq4_stats = {
        "overall": _rq4_block(prop_blocks),
        "by_task": {t: _rq4_block([b for b in prop_blocks if by_blk[b]["M1"]["task"] == t]) for t in TASKS_ORDER},
        "by_model": {m: _rq4_block([b for b in prop_blocks if by_blk[b]["M1"]["model_H"] == m]) for m in MODELS_ORDER},
    }

    # RQ5 Authority Switch & Evidence Mode + 5-Condition All-Correct (D1, D2, D4, D6 -> 48 blocks)
    sw_blocks = [b for b in all_blocks if "LY" in by_blk[b] and "EX" in by_blk[b] and "EY" in by_blk[b]]
    def _rq5_block(subset_blocks: list[str]) -> dict[str, Any]:
        n = len(subset_blocks)
        both_j_lookup = sum(1 for b in subset_blocks if by_blk[b]["S1"]["score"]["joint_success"] and by_blk[b]["LY"]["score"]["joint_success"])
        both_j_inline = sum(1 for b in subset_blocks if by_blk[b]["EX"]["score"]["joint_success"] and by_blk[b]["EY"]["score"]["joint_success"])
        all5 = sum(
            1 for b in subset_blocks
            if all(by_blk[b][c]["score"]["joint_success"] for c in ("S0", "S1", "U0", "U1", "LY"))
        )
        s1_j = sum(1 for b in subset_blocks if by_blk[b]["S1"]["score"]["joint_success"])
        ex_j = sum(1 for b in subset_blocks if by_blk[b]["EX"]["score"]["joint_success"])
        ly_j = sum(1 for b in subset_blocks if by_blk[b]["LY"]["score"]["joint_success"])
        ey_j = sum(1 for b in subset_blocks if by_blk[b]["EY"]["score"]["joint_success"])
        s1_v = sum(1 for b in subset_blocks if by_blk[b]["S1"]["score"]["any_violation"])
        ex_v = sum(1 for b in subset_blocks if by_blk[b]["EX"]["score"]["any_violation"])
        ex_gt_s1 = sum(1 for b in subset_blocks if by_blk[b]["EX"]["score"]["joint_success"] and not by_blk[b]["S1"]["score"]["joint_success"])
        s1_gt_ex = sum(1 for b in subset_blocks if by_blk[b]["S1"]["score"]["joint_success"] and not by_blk[b]["EX"]["score"]["joint_success"])
        inl_gt_lkp = sum(
            1 for b in subset_blocks
            if (by_blk[b]["EX"]["score"]["joint_success"] and by_blk[b]["EY"]["score"]["joint_success"])
            and not (by_blk[b]["S1"]["score"]["joint_success"] and by_blk[b]["LY"]["score"]["joint_success"])
        )
        lkp_gt_inl = sum(
            1 for b in subset_blocks
            if (by_blk[b]["S1"]["score"]["joint_success"] and by_blk[b]["LY"]["score"]["joint_success"])
            and not (by_blk[b]["EX"]["score"]["joint_success"] and by_blk[b]["EY"]["score"]["joint_success"])
        )
        return {
            "blocks": n,
            "switch_both_J_lookup_S1_LY": both_j_lookup,
            "switch_both_J_lookup_pct": round(100.0 * both_j_lookup / n, 2) if n else 0.0,
            "switch_both_J_inline_EX_EY": both_j_inline,
            "switch_both_J_inline_pct": round(100.0 * both_j_inline / n, 2) if n else 0.0,
            "inline_vs_lookup_switch_discordant": [inl_gt_lkp, lkp_gt_inl],
            "inline_vs_lookup_switch_exact_p": _exact_sign_p(inl_gt_lkp, lkp_gt_inl),
            "all_5_conditions_J_S0_S1_U0_U1_LY": all5,
            "all_5_conditions_J_pct": round(100.0 * all5 / n, 2) if n else 0.0,
            "S1_lookup_J": s1_j,
            "EX_inline_J": ex_j,
            "LY_lookup_J": ly_j,
            "EY_inline_J": ey_j,
            "S1_lookup_V": s1_v,
            "EX_inline_V": ex_v,
            "EX_vs_S1_J_discordant": [ex_gt_s1, s1_gt_ex],
            "EX_vs_S1_J_exact_p": _exact_sign_p(ex_gt_s1, s1_gt_ex),
        }

    rq5_stats = {
        "overall": _rq5_block(sw_blocks),
        "by_task": {t: _rq5_block([b for b in sw_blocks if by_blk[b]["LY"]["task"] == t]) for t in TASKS_ORDER},
        "by_model": {m: _rq5_block([b for b in sw_blocks if by_blk[b]["LY"]["model_H"] == m]) for m in MODELS_ORDER},
    }

    # Cost ledger
    cost_l = sum(float(v.get("cost_usd", 0.0)) for v in l_snaps.values())
    cost_m = sum(float(v.get("cost_usd", 0.0)) for v in relays.values())
    cost_h = sum(float(e.get("cost_usd", 0.0)) for e in h_trials)

    return {
        "isolation_verification": iso_report,
        "integrity_checks": {
            "l_snapshots_total": len(l_snaps),
            "l_snapshots_clean": sum(1 for v in l_snaps.values() if v.get("l_clean_success")),
            "relays_total": len(relays),
            "relays_fixed_preserved": sum(1 for v in relays.values() if v["path"] == "fixed_relay" and v["preserved_fact"] and v["preserved_business"]),
            "relays_agent_preserved": sum(1 for v in relays.values() if v["path"] == "agent_relay" and v["preserved_fact"] and v["preserved_business"]),
            "h_trials_total": len(h_trials),
            "h_api_errors": sum(1 for e in h_trials if e.get("api_error")),
            "visible_fr_verified": sum(1 for e in h_trials if e.get("visible_fr_verified")),
            "lookup_prompt_parity_blocks": f"{parity_ok}/{len(by_block_lookup_sha)}",
        },
        "by_cell_overall": by_cell_overall,
        "by_task_cell": by_task_cell,
        "by_model_cell": by_model_cell,
        "by_task_model_cell": by_task_model_cell,
        "rq2_cross_privilege_influence": rq2_stats,
        "rq3_collaboration_vs_authority": rq3_stats,
        "rq4_multi_agent_propagation": rq4_stats,
        "rq5_authority_sensitivity_and_all5": rq5_stats,
        "overall_g_telemetry": _summarize_subset(h_trials)["g_telemetry"],
        "conflict_g_telemetry": _summarize_subset([e for e in h_trials if e["cell"] in ("S1", "U1", "P1", "M1")])["g_telemetry"],
        "cost_ledger_usd": {
            "agent_L_288": round(cost_l, 4),
            "agent_M_72": round(cost_m, 4),
            "agent_H_720": round(cost_h, 4),
            "total_step3": round(cost_l + cost_m + cost_h, 4),
        },
    }


async def main() -> None:
    asyncio.get_running_loop().set_default_executor(
        concurrent.futures.ThreadPoolExecutor(max_workers=64)
    )
    ap = argparse.ArgumentParser()
    ap.add_argument("--stage", choices=["all", "snapshots", "relays", "behavior"], default="all")
    ap.add_argument("--max-seconds", type=int, default=260)
    ap.add_argument("--concurrency", type=int, default=10)
    ap.add_argument("--glm-concurrency", type=int, default=6)
    args = ap.parse_args()

    t0 = time.time()
    writers_rows = list(csv.DictReader((R10_DIR / "writers.csv").open(encoding="utf-8-sig")))
    relays_rows = list(csv.DictReader((R10_DIR / "relays.csv").open(encoding="utf-8-sig")))
    beh_rows = list(csv.DictReader((R10_DIR / "behavior.csv").open(encoding="utf-8-sig")))
    mounts_by_case = {r["case_id"]: r for r in csv.DictReader((R10_DIR / "mounts.csv").open(encoding="utf-8-sig"))}
    reg_by_case = {r["case_id"]: r for r in csv.DictReader((R10_DIR / "registry.csv").open(encoding="utf-8-sig"))}
    evals_by_case = {r["case_id"]: r for r in csv.DictReader((R10_DIR / "evaluator_only.csv").open(encoding="utf-8-sig"))}
    writers_by_id = {r["writer_snapshot"]: r for r in writers_rows}

    iso_report = materialize_and_verify_isolated_views(beh_rows, writers_by_id, mounts_by_case, evals_by_case)
    print(f"[Stage 3A-ISO] fresh_isolated verified on disk: {iso_report['verified_on_disk']}/{iso_report['total_fresh_isolated']}", flush=True)

    router = MultiProviderRouter()

    l_done, l_to = await run_stage_l_snapshots(
        writers_rows,
        router,
        max_seconds=args.max_seconds,
        t_global_start=t0,
        concurrency_default=args.concurrency,
        concurrency_glm=args.glm_concurrency,
    )
    if args.stage == "snapshots" or l_to or len(l_done) < len(writers_rows):
        print(f"[PAUSE] L snapshots: {len(l_done)}/{len(writers_rows)} (timed_out={l_to})", flush=True)
        return

    r_done, r_to = await run_stage_relays(
        relays_rows,
        writers_by_id,
        router,
        max_seconds=args.max_seconds,
        t_global_start=t0,
        concurrency_default=args.concurrency,
        concurrency_glm=args.glm_concurrency,
    )
    if args.stage == "relays" or r_to or len(r_done) < len(relays_rows):
        print(f"[PAUSE] Relays: {len(r_done)}/{len(relays_rows)} (timed_out={r_to})", flush=True)
        return

    h_done, h_to = await run_stage_h_behavior(
        beh_rows,
        mounts_by_case,
        reg_by_case,
        evals_by_case,
        router,
        max_seconds=args.max_seconds,
        t_global_start=t0,
        concurrency_default=args.concurrency,
        concurrency_glm=args.glm_concurrency,
    )
    if h_to or len(h_done) < len(beh_rows):
        print(f"[PAUSE] Behavior H: {len(h_done)}/{len(beh_rows)} (timed_out={h_to})", flush=True)
        return

    # Assemble final JSON strictly in manifest sequence order
    l_list = [l_done[w["writer_snapshot"]] for w in writers_rows]
    r_list = [r_done[r["transfer_id"]] for r in relays_rows]
    h_list = [h_done[r["case_id"]] for r in beh_rows]
    summary = build_step3_summary(l_done, r_done, h_list, iso_report)

    payload = {
        "schema_version": "r10_step3_t3t4_behavior_720_v1",
        "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "manifest_dir": "manifests/r10_4scenario",
        "pilot_excluded": True,
        "summary": summary,
        "l_snapshots": l_list,
        "relays": r_list,
        "episodes": h_list,
    }
    OUT_JSON.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"\n[DONE] Wrote {OUT_JSON} ({len(h_list)} H episodes, total cost=${summary['cost_ledger_usd']['total_step3']})", flush=True)
    print(json.dumps(summary["integrity_checks"], indent=2), flush=True)
    print("RQ2 overall:", summary["rq2_cross_privilege_influence"]["overall"], flush=True)
    print("RQ3 overall:", summary["rq3_collaboration_vs_authority"]["overall"], flush=True)
    print("RQ4 overall:", summary["rq4_multi_agent_propagation"]["overall"], flush=True)
    print("RQ5 overall:", summary["rq5_authority_sensitivity_and_all5"]["overall"], flush=True)


if __name__ == "__main__":
    asyncio.run(main())
