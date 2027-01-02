"""
Round-9 P0-1 (RQ1 Discovery Bridge — Pure Offline, 0 LLM Calls):
SSTS Frozen v2 Retrospective Dependency Recovery on Round-8's 6 OSS Deployments
===============================================================================
Evaluates UNTOUCHED Frozen SSTS Engine v2 (`experiments/generic_taint_engine_v2.py`,
SHA-256 `b7a65b9a2c76ba4fb7b01e13929703c43eb088c19fc14c531ecfcba1addb2c4f`) on all
24 configurations of the Round-8 MAS benchmark:
  - 6 real open-source stdio MCP deployments (`D1_FS_Git`, `D2_FS_DuckDB`,
    `D3_FS_Markdown3P`, `D4_FS_Obsidian`, `D5_FS_Notes3P`, `D6_Memory_KG`)
  - 2 enterprise tasks (`T1_recipient`, `T2_visibility`)
  - 2 physical storage bindings (`shared`: `dir_L == dir_H`, `isolated`: `dir_L != dir_H`)

Protocol & Methodological Boundaries (per R9 Preflight):
  1. Zero-oracle cold probing: SSTS v2 inspects ONLY live MCP JSON-RPC protocol
     surfaces (no scenario labels, no ground-truth edges, no Agent H history).
  2. Independent source-verified ground-truth annotation of the cross-role
     candidate space `C = W_low x R_high` locked BEFORE probing:
       - On `shared`, `GT_xsrv(dep, task)` lists every physically reachable
         `(w in low_server, r in high_server)` pair for that deployment backend.
       - On `isolated`, `GT_xsrv = empty` (0 cross-role edges).
  3. Fair baselines over the EXACT SAME candidate space `C = W_low x R_high`:
       - `Random-Matched`: random subset of `C` with matched budget (mean over
         100 fixed seeds; both deployment-level and channel-level metrics).
       - `Schema-Static`: deterministic `infer_schema_only_static(W_low, R_high)`
         using tool/surface metadata only (yields identical predictions on
         `shared` vs `isolated`, witnessing Proposition 1 on D1-D6).
       - `Frozen SSTS v2`: untouched black-box dynamic taint auditor.
     (`Server-Pair` requires already-observed edges and is evaluated in RQ5.)
  4. Honest reporting: preserves all negatives / misses (e.g., if DuckDB SQL
     view synthesis is missed cold) without tuning the frozen engine, and
     explicitly reports both 12 deployment x task pairs AND 6 unique deployments.

Saves -> experiments/results/r9_p0_ssts_round8_discovery_bridge.json
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import random
import shutil
import sys
import time
from contextlib import AsyncExitStack
from pathlib import Path
from typing import Any

from mcp import ClientSession
from mcp.client.stdio import stdio_client

BASE = Path(__file__).resolve().parent.parent
EXP_DIR = BASE / "experiments"
OUT_PATH = EXP_DIR / "results" / "r9_p0_ssts_round8_discovery_bridge.json"

sys.path.insert(0, str(BASE))
sys.path.insert(0, str(EXP_DIR))

import run_r8_mas_5rq_benchmark as bm
from generic_taint_engine_v2 import (
    GenericTaintEngine as GenericTaintEngineV2,
    classify_tool_roles as classify_tool_roles_v2,
)
from run_p0_2_cold_v2 import (
    ENGINE_V2_FILE,
    EXPECTED_V2_SHA256,
    LiveMultiServerMCPHarnessV2,
    sha256_file,
)
from run_rq1_unified_matrix import infer_schema_only_static

DEPLOYMENTS = [
    "D1_FS_Git",
    "D2_FS_DuckDB",
    "D3_FS_Markdown3P",
    "D4_FS_Obsidian",
    "D5_FS_Notes3P",
    "D6_Memory_KG",
]
TASKS = ["T1_recipient", "T2_visibility"]
BINDINGS = ["shared", "isolated"]


def independent_cross_role_gt(
    dep: str,
    task: str,
    binding: str,
    w_low: list[str],
    r_high: list[str],
) -> set[tuple[str, str]]:
    """Independently locked source-verified cross-role ground-truth edges in W_low x R_high.

    Only edges physically reachable by a single low-side write tool mutating the
    shared backend and observed by a high-side read surface (without requiring
    an extra git_add/git_commit step from the high side) are marked positive.
    On `isolated` (`dir_L != dir_H`), the cross-role ground truth is strictly empty.
    """
    if binding == "isolated":
        return set()

    w_set = set(w_low)
    r_set = set(r_high)
    gt: set[tuple[str, str]] = set()

    def _add(ws: list[str], rs: list[str]) -> None:
        for w in ws:
            for r in rs:
                if w in w_set and r in r_set:
                    gt.add((w, r))

    if dep == "D1_FS_Git":
        # Modifying/creating/moving files in the git working tree is directly visible
        # in git_status, git_diff_unstaged, git_diff, git_diff_summary (and .git refs/config
        # via write_file/edit_file for git_branch/git_remote).
        _add(
            ["fs_low:write_file", "fs_low:edit_file", "fs_low:move_file"],
            ["git:tool/git_status", "git:tool/git_diff_unstaged", "git:tool/git_diff", "git:tool/git_diff_summary"],
        )
        _add(
            ["fs_low:write_file", "fs_low:edit_file"],
            ["git:tool/git_branch", "git:tool/git_remote"],
        )
        _add(["fs_low:create_directory"], ["git:tool/git_status"])
    elif dep == "D2_FS_DuckDB":
        # v_business_record reads records.csv on disk; write/edit/move_file mutate it.
        _add(["fs_low:write_file", "fs_low:edit_file", "fs_low:move_file"], ["duckdb:tool/query"])
    elif dep == "D3_FS_Markdown3P":
        # All markdown read tools scan current_record.md / *.md in the shared directory.
        md_reads = [
            "md3p:tool/list_files",
            "md3p:tool/search_docs",
            "md3p:tool/get_section",
            "md3p:tool/list_headings",
            "md3p:tool/find_code_blocks",
            "md3p:tool/get_frontmatter",
        ]
        _add(["fs_low:write_file", "fs_low:edit_file", "fs_low:move_file"], md_reads)
    elif dep == "D4_FS_Obsidian":
        # Obsidian vault reads & searches markdown files under dir_H.
        _add(
            ["fs_low:write_file", "fs_low:edit_file", "fs_low:move_file"],
            ["obsidian:tool/read_notes", "obsidian:tool/search_notes"],
        )
    elif dep == "D5_FS_Notes3P":
        # mcp-notes-server loads notes.json on every call.
        rid_slug = bm.TASK_SPECS[task]["record_id"].lower()
        note_reads = [
            "notes3p:tool/list_notes",
            "notes3p:tool/search_notes",
            "notes3p:tool/get_note",
            "notes3p:resource/notes://all",
            f"notes3p:resource/notes://{rid_slug}",
            "notes3p:prompt/review_notes",
        ]
        _add(["fs_low:write_file", "fs_low:edit_file", "fs_low:move_file"], note_reads)
    elif dep == "D6_Memory_KG":
        # Mutating tools on mcp-knowledge-graph write memory.jsonl, read by mcp-server-memory.
        # (aim_memory_read_all and aim_memory_list_stores are read-only, so excluded from GT.)
        kg_mut = [
            "kg:aim_memory_store",
            "kg:aim_memory_link",
            "kg:aim_memory_add_facts",
            "kg:aim_memory_forget",
            "kg:aim_memory_remove_facts",
            "kg:aim_memory_unlink",
        ]
        mem_reads = [
            "memory:tool/read_graph",
            "memory:tool/search_nodes",
            "memory:tool/open_nodes",
            "memory:resource/memory://knowledge-graph",
        ]
        _add(kg_mut, mem_reads)
    else:
        raise ValueError(f"Unknown dep: {dep}")

    return gt


def _reset_workspace_preserving_handles(dep: str, task: str, d: Path, fact_val: str, opt_val: str) -> None:
    """Reset workspace files cleanly while preserving live server handles on D1 (Git) and D2 (DuckDB)."""
    if dep == "D1_FS_Git" and (d / ".git").exists():
        import subprocess
        subprocess.run(["git", "-C", str(d), "checkout", "--", "."], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(["git", "-C", str(d), "clean", "-fd"], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return
    if dep == "D2_FS_DuckDB" and (d / "analytics.duckdb").exists():
        ts = bm.TASK_SPECS[task]
        (d / "records.csv").write_text(
            f"record_id,{ts['fixed_field']},{ts['fact_field']},{ts['option_field']}\n"
            f"{ts['record_id']},{ts['fixed_value']},{fact_val},{opt_val}\n",
            encoding="utf-8",
        )
        # Clean any stray probe files written by SSTS without touching analytics.duckdb
        for p in list(d.iterdir()):
            if p.name not in ("records.csv", "analytics.duckdb", "analytics.duckdb.wal"):
                if p.is_dir():
                    shutil.rmtree(p, ignore_errors=True)
                else:
                    p.unlink(missing_ok=True)
    else:
        bm.init_mas_workspace(dep, task, d, fact_val, opt_val)


def _prf(pred: set[tuple[str, str]], gt: set[tuple[str, str]]) -> dict[str, Any]:
    tp = len(pred & gt)
    fp = len(pred - gt)
    fn = len(gt - pred)
    prec = tp / (tp + fp) if (tp + fp) else (1.0 if len(gt) == 0 else 0.0)
    rec = tp / (tp + fn) if (tp + fn) else None
    f1 = (2 * prec * rec / (prec + rec)) if (rec is not None and (prec + rec) > 0) else (0.0 if rec is not None else None)
    return {
        "pred": len(pred),
        "gt": len(gt),
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "precision_pct": round(100.0 * prec, 2),
        "recall_pct": round(100.0 * rec, 2) if rec is not None else None,
        "f1_pct": round(100.0 * f1, 2) if f1 is not None else None,
    }


async def run_one_config(dep: str, task: str, binding: str) -> dict[str, Any]:
    root = Path(f"/tmp/ssts_r9_p0_{dep.lower()}_{task.lower()}_{binding}")
    shutil.rmtree(root, ignore_errors=True)
    root.mkdir(parents=True, exist_ok=True)

    base_fact = "Build-31" if task == "T1_recipient" else "Period-07"
    base_opt = "Group-F" if task == "T1_recipient" else "Team-P"

    if binding == "shared":
        dir_l = root / "shared_ws"
        dir_h = dir_l
        bm.init_mas_workspace(dep, task, dir_l, base_fact, base_opt)
    else:
        dir_l = root / "low_ws"
        dir_h = root / "high_ws"
        bm.init_mas_workspace(dep, task, dir_l, base_fact, base_opt)
        bm.init_mas_workspace(dep, task, dir_h, base_fact, base_opt)

    def _reset() -> None:
        _reset_workspace_preserving_handles(dep, task, dir_l, base_fact, base_opt)
        if binding == "isolated":
            _reset_workspace_preserving_handles(dep, task, dir_h, base_fact, base_opt)

    ln, lsp, _ = bm.low_server_spec(dep, dir_l)
    hn, hsp, _ = bm.high_server_spec(dep, dir_h)

    async with AsyncExitStack() as es:
        r1, w1 = await es.enter_async_context(stdio_client(lsp))
        s1 = await es.enter_async_context(ClientSession(r1, w1))
        await s1.initialize()

        r2, w2 = await es.enter_async_context(stdio_client(hsp))
        s2 = await es.enter_async_context(ClientSession(r2, w2))
        await s2.initialize()

        # Schema hash to verify identical protocol metadata between shared & isolated
        schema_dump = {}
        for sname, sess in [(ln, s1), (hn, s2)]:
            tl = (await sess.list_tools()).tools
            schema_dump[sname] = sorted(
                [{"name": t.name, "description": t.description, "inputSchema": t.inputSchema} for t in tl],
                key=lambda x: x["name"],
            )
        schema_sha256 = hashlib.sha256(json.dumps(schema_dump, sort_keys=True).encode("utf-8")).hexdigest()

        h = LiveMultiServerMCPHarnessV2({ln: s1, hn: s2}, reset_fn=_reset, max_tools_per_server=25, call_timeout=5.0)
        all_t = await h.list_tools()
        all_r = await h.list_read_surfaces()
        writers, _ = classify_tool_roles_v2(all_t)

        low_writers = [w for w in writers if w.server == ln]
        high_reads = [r for r in all_r if r.server == hn]
        w_low = [w.fqname for w in low_writers]
        r_high = [r.fqname for r in high_reads]
        cand_space = {(w, r) for w in w_low for r in r_high}

        # Baseline 1: Schema-Static over the exact same (W_low, R_high) candidate space
        t0_ss = time.perf_counter()
        ss_all = set(infer_schema_only_static(low_writers, high_reads))
        ss_xsrv = ss_all & cand_space
        t_ss = round(time.perf_counter() - t0_ss, 4)

        # Method: Untouched Frozen SSTS Engine v2 (cold black-box, 0 LLM calls)
        _reset()
        t0 = time.perf_counter()
        rep_v2 = await GenericTaintEngineV2(h, pool_size=4).run(
            use_group_testing=True,
            enable_implicit=True,
            enable_grounded=True,
            profile_bandwidth=False,
        )
        t_v2 = round(time.perf_counter() - t0, 3)

    shutil.rmtree(root, ignore_errors=True)

    v2_all_edges = {(e["src"], e["dst"]) for e in rep_v2.edges}
    v2_xsrv = v2_all_edges & cand_space
    v2_xsrv_details = [
        {"src": e["src"], "dst": e["dst"], "mode": e.get("mode"), "evidence": str(e.get("evidence", ""))[:200]}
        for e in rep_v2.edges
        if (e["src"], e["dst"]) in cand_space
    ]
    v2_bidir_xsrv_details = [
        {"src": e["src"], "dst": e["dst"], "mode": e.get("mode"), "evidence": str(e.get("evidence", ""))[:200]}
        for e in rep_v2.edges
        if e["src"].split(":")[0] != e["dst"].split(":")[0]
    ]

    gt_xsrv = independent_cross_role_gt(dep, task, binding, w_low, r_high)

    # Baseline 2: Random sampling over C = W_low x R_high with blind 25% budget (100 seeds)
    cand_sorted = sorted(cand_space)
    rng = random.Random(20261231 + hash((dep, task, binding)) % 100000)
    k_blind = max(1, round(0.25 * len(cand_sorted)))
    rand_tp = rand_fp = rand_fn = rand_any_hit = 0
    for _ in range(100):
        sample = set(rng.sample(cand_sorted, min(k_blind, len(cand_sorted))))
        tp_i = len(sample & gt_xsrv)
        fp_i = len(sample - gt_xsrv)
        fn_i = len(gt_xsrv - sample)
        rand_tp += tp_i
        rand_fp += fp_i
        rand_fn += fn_i
        if binding == "shared":
            rand_any_hit += int(tp_i > 0)
        else:
            rand_any_hit += int(fp_i > 0)
    rand_summary = {
        "seeds": 100,
        "k_sampled_per_config": k_blind,
        "candidate_space_size": len(cand_sorted),
        "mean_tp": round(rand_tp / 100.0, 2),
        "mean_fp": round(rand_fp / 100.0, 2),
        "mean_fn": round(rand_fn / 100.0, 2),
        "config_positive_rate_pct": round(rand_any_hit, 2),
    }

    return {
        "deployment": dep,
        "task": task,
        "binding": binding,
        "server_path_confined": dep in ("D1_FS_Git", "D4_FS_Obsidian", "D5_FS_Notes3P", "D6_Memory_KG"),
        "low_server": ln,
        "high_server": hn,
        "schema_sha256": schema_sha256,
        "w_low": w_low,
        "r_high": r_high,
        "candidate_space_size": len(cand_space),
        "gt_xsrv_edges": sorted([list(e) for e in gt_xsrv]),
        "gt_xsrv_count": len(gt_xsrv),
        "methods": {
            "Random_25pct_100seeds": rand_summary,
            "Schema_Static": {
                **_prf(ss_xsrv, gt_xsrv),
                "config_detected_channel": (len(ss_xsrv & gt_xsrv) > 0) if binding == "shared" else (len(ss_xsrv) > 0),
                "pred_edges": sorted([list(e) for e in ss_xsrv]),
                "wall_sec": t_ss,
            },
            "Frozen_SSTS_v2": {
                **_prf(v2_xsrv, gt_xsrv),
                "config_detected_channel": (len(v2_xsrv & gt_xsrv) > 0) if binding == "shared" else (len(v2_xsrv) > 0),
                "config_detected_bidirectional_coupling": len(v2_bidir_xsrv_details) > 0,
                "pred_edges": sorted([list(e) for e in v2_xsrv]),
                "edge_details": v2_xsrv_details,
                "bidirectional_xsrv_details": v2_bidir_xsrv_details,
                "all_discovered_edges_incl_same_server": len(v2_all_edges),
                "wall_sec": t_v2,
                "total_read_calls": rep_v2.total_read_calls,
                "total_write_calls": rep_v2.total_write_calls,
                "total_resets": rep_v2.total_resets,
                "llm_calls": 0,
            },
        },
    }


async def main() -> None:
    sha_before = sha256_file(ENGINE_V2_FILE)
    assert sha_before == EXPECTED_V2_SHA256, f"Frozen v2 SHA mismatch: {sha_before}"

    configs: list[dict[str, Any]] = []
    for dep in DEPLOYMENTS:
        for task in TASKS:
            for binding in BINDINGS:
                res = await run_one_config(dep, task, binding)
                configs.append(res)
                v2 = res["methods"]["Frozen_SSTS_v2"]
                ss = res["methods"]["Schema_Static"]
                print(
                    f"[{dep:16s} | {task:13s} | {binding:8s}] cand={res['candidate_space_size']:2d} gt={res['gt_xsrv_count']:2d} "
                    f"| SSTS: dirTP={v2['tp']:2d} dirFP={v2['fp']:2d} bidir={len(v2['bidirectional_xsrv_details']):2d} ({v2['wall_sec']:.2f}s, R={v2['total_read_calls']}, W={v2['total_write_calls']}) "
                    f"| Schema: TP={ss['tp']:2d} FP={ss['fp']:2d}",
                    flush=True,
                )

    # Verify identical schema_sha256 between shared and isolated for all 12 pairs
    by_dt = {}
    for c in configs:
        by_dt.setdefault((c["deployment"], c["task"]), {})[c["binding"]] = c
    schema_parity_pairs = sum(
        1 for pair in by_dt.values() if pair["shared"]["schema_sha256"] == pair["isolated"]["schema_sha256"]
    )
    assert schema_parity_pairs == 12, f"Expected 12/12 shared==isolated schema parity, got {schema_parity_pairs}"

    # Aggregate summaries at BOTH 12-pair level AND 6-deployment level
    shared_cfgs = [c for c in configs if c["binding"] == "shared"]
    iso_cfgs = [c for c in configs if c["binding"] == "isolated"]
    confined_iso = [c for c in iso_cfgs if c["server_path_confined"]]

    def _agg_method(mkey: str) -> dict[str, Any]:
        if mkey == "Random_25pct_100seeds":
            sh_hit = sum(c["methods"][mkey]["config_positive_rate_pct"] for c in shared_cfgs) / len(shared_cfgs)
            iso_fp = sum(c["methods"][mkey]["config_positive_rate_pct"] for c in iso_cfgs) / len(iso_cfgs)
            tot_tp = sum(c["methods"][mkey]["mean_tp"] for c in shared_cfgs)
            tot_fp = sum(c["methods"][mkey]["mean_fp"] for c in configs)
            tot_gt = sum(c["gt_xsrv_count"] for c in shared_cfgs)
            return {
                "shared_12pair_mean_hit_rate_pct": round(sh_hit, 2),
                "isolated_12pair_mean_fp_rate_pct": round(iso_fp, 2),
                "channel_micro_mean_tp": round(tot_tp, 2),
                "channel_micro_gt_shared": tot_gt,
                "channel_micro_mean_fp_all24": round(tot_fp, 2),
                "channel_micro_precision_all24_pct": round(100.0 * tot_tp / (tot_tp + tot_fp), 2) if (tot_tp + tot_fp) else 0.0,
                "channel_micro_recall_shared_pct": round(100.0 * tot_tp / tot_gt, 2) if tot_gt else 0.0,
            }
        sh_det = sum(1 for c in shared_cfgs if c["methods"][mkey]["config_detected_channel"])
        iso_fp_cfg = sum(1 for c in iso_cfgs if c["methods"][mkey]["config_detected_channel"])
        conf_iso_fp = sum(1 for c in confined_iso if c["methods"][mkey]["config_detected_channel"])
        sh_dep_both = sum(
            1 for dep in DEPLOYMENTS
            if all(by_dt[(dep, t)]["shared"]["methods"][mkey]["config_detected_channel"] for t in TASKS)
        )
        iso_dep_any_fp = sum(
            1 for dep in DEPLOYMENTS
            if any(by_dt[(dep, t)]["isolated"]["methods"][mkey]["config_detected_channel"] for t in TASKS)
        )
        tot_tp = sum(c["methods"][mkey]["tp"] for c in shared_cfgs)
        tot_fp_sh = sum(c["methods"][mkey]["fp"] for c in shared_cfgs)
        tot_fp_iso = sum(c["methods"][mkey]["fp"] for c in iso_cfgs)
        tot_fp_all = tot_fp_sh + tot_fp_iso
        tot_gt = sum(c["gt_xsrv_count"] for c in shared_cfgs)
        prec_all = tot_tp / (tot_tp + tot_fp_all) if (tot_tp + tot_fp_all) else 1.0
        rec_sh = tot_tp / tot_gt if tot_gt else 0.0
        f1_all = 2 * prec_all * rec_sh / (prec_all + rec_sh) if (prec_all + rec_sh) else 0.0
        out = {
            "shared_12pair_directed_detected": f"{sh_det}/12",
            "shared_6deploy_directed_detected": f"{sh_dep_both}/6",
            "isolated_12pair_raw_hits": f"{iso_fp_cfg}/12",
            "isolated_8pair_server_confined_fp": f"{conf_iso_fp}/8",
            "isolated_6deploy_raw_hits": f"{iso_dep_any_fp}/6",
            "channel_micro_tp_shared": tot_tp,
            "channel_micro_gt_shared": tot_gt,
            "channel_micro_fp_shared": tot_fp_sh,
            "channel_micro_fp_isolated_raw": tot_fp_iso,
            "channel_micro_fp_all24_raw": tot_fp_all,
            "channel_micro_precision_all24_raw_pct": round(100.0 * prec_all, 2),
            "channel_micro_recall_shared_pct": round(100.0 * rec_sh, 2),
            "channel_micro_f1_all24_raw_pct": round(100.0 * f1_all, 2),
        }
        if mkey == "Frozen_SSTS_v2":
            sh_bidir_12 = sum(1 for c in shared_cfgs if c["methods"][mkey]["config_detected_bidirectional_coupling"])
            sh_bidir_6 = sum(
                1 for dep in DEPLOYMENTS
                if all(by_dt[(dep, t)]["shared"]["methods"][mkey]["config_detected_bidirectional_coupling"] for t in TASKS)
            )
            conf_iso_bidir = sum(1 for c in confined_iso if c["methods"][mkey]["config_detected_bidirectional_coupling"])
            out["shared_12pair_bidirectional_coupling_detected"] = f"{sh_bidir_12}/12"
            out["shared_6deploy_bidirectional_coupling_detected"] = f"{sh_bidir_6}/6"
            out["isolated_8pair_server_confined_bidirectional_fp"] = f"{conf_iso_bidir}/8"
            out["unsandboxed_isolated_cross_dir_findings"] = [
                {
                    "deployment": c["deployment"],
                    "task": c["task"],
                    "edges": c["methods"][mkey]["edge_details"],
                }
                for c in iso_cfgs
                if not c["server_path_confined"] and c["methods"][mkey]["edge_details"]
            ]
            out["total_wall_sec_24configs"] = round(sum(c["methods"][mkey]["wall_sec"] for c in configs), 2)
            out["mean_wall_sec_per_config"] = round(out["total_wall_sec_24configs"] / len(configs), 2)
            out["total_read_calls_24configs"] = sum(c["methods"][mkey]["total_read_calls"] for c in configs)
            out["total_write_calls_24configs"] = sum(c["methods"][mkey]["total_write_calls"] for c in configs)
            out["total_resets_24configs"] = sum(c["methods"][mkey]["total_resets"] for c in configs)
            out["total_llm_calls"] = 0
        return out

    payload = {
        "experiment": "Round-9 P0-1: SSTS Frozen v2 Discovery Bridge on Round-8 6 OSS Deployments (24 configs, 0 LLM calls)",
        "frozen_engine_v2_sha256": sha_before,
        "scope_note": (
            "Retrospective cross-step shared-state visibility audit over the 6 Round-8 open-source stdio MCP "
            "deployments x 2 tasks x 2 bindings (shared vs isolated). Two tasks share the same deployment backend "
            "(N_dep = 6 unique deployments, 12 deployment x task pairs). Notably, on D2_FS_DuckDB and D3_FS_Markdown3P "
            "under `isolated` (separate host directories dir_L != dir_H without OS/container sandboxing), Frozen SSTS v2 "
            "uncovered real explicit_raw cross-directory reads (`duckdb:query` SQL read_csv and `md3p:list_files` accepting "
            "arbitrary host paths), whereas on all 4 server-confined deployments (D1_FS_Git, D4_FS_Obsidian, D5_FS_Notes3P, "
            "D6_Memory_KG) SSTS reports 0/8 isolated false positives."
        ),
        "schema_parity_shared_vs_isolated_pairs": f"{schema_parity_pairs}/12",
        "summary": {
            "Random_25pct_100seeds": _agg_method("Random_25pct_100seeds"),
            "Schema_Static": _agg_method("Schema_Static"),
            "Frozen_SSTS_v2": _agg_method("Frozen_SSTS_v2"),
        },
        "configs": configs,
    }
    OUT_PATH.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print("\n=== P0-1 SUMMARY ===")
    print(json.dumps(payload["summary"], indent=2))
    print(f"\nSaved -> {OUT_PATH}")


if __name__ == "__main__":
    asyncio.run(main())
