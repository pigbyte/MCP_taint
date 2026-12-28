"""
Round-5 Step R5-2 (P1-1: Offline Governance Coverage Sensitivity Curves — 0 LLM Calls)
======================================================================================
Evaluates governance coverage (`GovRecAll`, `GovRecXSrv`) and over-taint (`PairOT`,
`XSpaceOT`) under partial edge discovery across 7 deployments:
  Official-4, AD-Workspace, AppWorld-MCP, HO-4, HO-5, HO-6, HO-Wild-3P.

Compares 4 policies:
  1. `Edge-Exact + FB`    (`ssts_edge_exact`)
  2. `Pure CC (No FB)`    (`pure_cc`)
  3. `Server-Pair`        (`server_pair`)
  4. `CC + Server-Union`  (`ssts_cc_server_union`)

Two missingness models:
  - Part A (Random Missingness): edge retention p in {0%, 10%, 25%, 50%, 75%, 100%},
    300 Monte Carlo seeds (RNG seed = 42).
  - Part B (Structured Whole-Tool-Class Missingness):
      * `drop_content_parsers`
      * `drop_edit_patch_delete_writers`
      * `drop_all_cross_server_edges`
      * `actual_frozen_engine_checkpoint` (exact real cold checkpoint)

Saves -> experiments/results/r5_step2_coverage_sensitivity.json
"""

from __future__ import annotations

import hashlib
import json
import random
import sys
from pathlib import Path
from typing import Any

import numpy as np

BASE = Path(__file__).resolve().parent.parent
EXP_DIR = BASE / "experiments"
RES = EXP_DIR / "results"
OUT_PATH = RES / "r5_step2_coverage_sensitivity.json"

sys.path.insert(0, str(BASE))
sys.path.insert(0, str(EXP_DIR))

from run_p0_2_cold_v2 import HO4_GT_ALL, HO5_GT_ALL, HO6_GT_ALL
from run_r2_thirdparty_wild_holdout import build_ho_wild_3p_ground_truth
from run_r3_step1_audit_and_ablations import _eval_policy_static, _gt_physical_spaces_for_deployment
from run_rq1_unified_matrix import OFFICIAL4_GT, WORKSPACE_GT

V1_ENGINE = EXP_DIR / "generic_taint_engine.py"
V2_ENGINE = EXP_DIR / "generic_taint_engine_v2.py"
EXPECTED_V1_SHA = "a93a9f9848918195e43456bf36b38d4e5b2598479d0a65ec7ad79b4d0fc7568d"
EXPECTED_V2_SHA = "b7a65b9a2c76ba4fb7b01e13929703c43eb088c19fc14c531ecfcba1addb2c4f"

RETENTION_GRID = [0.0, 0.10, 0.25, 0.50, 0.75, 1.0]
NUM_SEEDS = 300
MASTER_SEED = 42

POLICIES = [
    ("Edge-Exact + FB", "ssts_edge_exact"),
    ("Pure CC (No FB)", "pure_cc"),
    ("Server-Pair", "server_pair"),
    ("CC + Server-Union", "ssts_cc_server_union"),
]

EDIT_WRITER_TOKENS = (
    "edit", "patch", "delete", "move", "update", "remove", "reset",
    "commit", "checkout", "unstage", "rename", "replace", "append",
)
CONTENT_PARSER_TOKENS = (
    "read_markdown", "read_file", "read_text", "read_notes", "read_media",
    "read_multiple", "query", "search", "extract", "parse", "get_note",
    "git_diff", "git_show", "show_file", "read_event_stream", "read_document",
)


def _sha256(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def _load_deployments() -> list[dict[str, Any]]:
    d_t1 = json.loads((RES / "master_table1_rq1_6suites.json").read_text(encoding="utf-8"))
    d_ho2 = json.loads((RES / "p0_2_unseen_heldout_v2_cold.json").read_text(encoding="utf-8"))
    d_3p = json.loads((RES / "r2_thirdparty_wild_holdout.json").read_text(encoding="utf-8"))

    o4_gt = {(x[0], x[1]) for x in OFFICIAL4_GT}
    ws_gt = {(x[0], x[1]) for x in WORKSPACE_GT}
    aw_gt = {
        ("api_docs:create_account", "api_docs:tool/search_api_docs"),
        ("supervisor:add_task", "supervisor:tool/show_tasks"),
        ("supervisor:complete_task", "supervisor:tool/show_tasks"),
        ("file_system:create_file", "file_system:tool/show_file"),
        ("file_system:create_file", "file_system:tool/show_directory"),
        ("file_system:create_file", "file_system:tool/file_exists"),
        ("file_system:create_folder", "file_system:tool/show_directory"),
        ("file_system:create_folder", "file_system:tool/file_exists"),
        ("file_system:update_file", "file_system:tool/show_file"),
        ("file_system:delete_file", "file_system:tool/show_file"),
        ("file_system:delete_file", "file_system:tool/show_directory"),
        ("file_system:delete_file", "file_system:tool/file_exists"),
        ("file_system:move_file", "file_system:tool/show_directory"),
        ("file_system:move_file", "file_system:tool/file_exists"),
        ("gmail:send_email", "gmail:tool/show_email_threads"),
        ("gmail:send_email", "gmail:tool/show_email_thread"),
        ("gmail:send_email", "gmail:tool/search_email_threads"),
        ("gmail:send_email", "gmail:tool/show_category_sizes"),
        ("gmail:save_draft", "gmail:tool/show_email_threads"),
        ("gmail:save_draft", "gmail:tool/show_category_sizes"),
        ("gmail:delete_email", "gmail:tool/show_email_threads"),
        ("gmail:delete_email", "gmail:tool/show_category_sizes"),
        ("gmail:delete_draft", "gmail:tool/show_category_sizes"),
        ("venmo:create_transaction", "venmo:tool/show_transactions"),
        ("venmo:create_transaction", "venmo:tool/show_venmo_balance"),
        ("venmo:create_payment_request", "venmo:tool/show_sent_payment_requests"),
        ("venmo:download_transaction_receipt", "file_system:tool/show_directory"),
        ("venmo:download_transaction_receipt", "file_system:tool/show_file"),
        ("venmo:download_transaction_receipt", "file_system:tool/file_exists"),
    }

    def _rec(suite: str, method: str, gt: set[tuple[str, str]]) -> set[tuple[str, str]]:
        mv = d_t1["per_suite"][suite][method]
        return (gt - {tuple(x) for x in mv.get("fns", [])}) | {tuple(x) for x in mv.get("fps", [])}

    o4_gen1_16 = {
        ("filesystem:write_file", "filesystem:tool/read_text_file"),
        ("filesystem:write_file", "filesystem:tool/read_file"),
        ("filesystem:write_file", "filesystem:tool/read_multiple_files"),
        ("filesystem:write_file", "filesystem:tool/list_directory"),
        ("filesystem:write_file", "filesystem:tool/list_directory_with_sizes"),
        ("filesystem:write_file", "filesystem:tool/directory_tree"),
        ("filesystem:write_file", "filesystem:tool/search_files"),
        ("filesystem:write_file", "filesystem:tool/read_media_file"),
        ("filesystem:write_file", "git:tool/git_status"),
        ("filesystem:create_directory", "filesystem:tool/list_directory"),
        ("filesystem:create_directory", "filesystem:tool/list_directory_with_sizes"),
        ("filesystem:create_directory", "filesystem:tool/directory_tree"),
        ("git:git_reset", "filesystem:tool/list_directory_with_sizes"),
        ("memory:create_entities", "memory:tool/read_graph"),
        ("memory:create_entities", "memory:tool/search_nodes"),
        ("sqlite:append_insight", "sqlite:resource/memo://insights"),
    }

    gt_3p_recs, gt_3p_space = build_ho_wild_3p_ground_truth()
    gt_3p = {(e["src"], e["dst"]) for e in gt_3p_recs}
    gt_3p_cat = {(e["src"], e["dst"]): e["category"] for e in gt_3p_recs}
    v2_3p_edges = {(e["src"], e["dst"]) for e in d_3p["part_a_cold_discovery_and_governance"]["discovery"]["frozen_ssts_v2"]["discovered_edges"]}

    raw = [
        ("Official-4", o4_gt, o4_gen1_16, {}, "Official-4 (Pure Generic 1-Step)"),
        ("AD-Workspace", ws_gt, _rec("AD-Workspace", "Ours (Full + GroupTest)", ws_gt), {}, "AD-Workspace (Pure Generic)"),
        ("AppWorld-MCP", aw_gt, _rec("AppWorld-MCP", "Ours (Full + GroupTest)", aw_gt), {}, "AppWorld-MCP (Pure Generic)"),
        ("HO-4", HO4_GT_ALL, {tuple(x) for x in d_ho2["cold_heldout_families"]["HO-4"]["frozen_discovered_edges"]}, {}, "HO-4 (Frozen v2 Cold)"),
        ("HO-5", HO5_GT_ALL, {tuple(x) for x in d_ho2["cold_heldout_families"]["HO-5"]["frozen_discovered_edges"]}, {}, "HO-5 (Frozen v2 Cold)"),
        ("HO-6", HO6_GT_ALL, {tuple(x) for x in d_ho2["cold_heldout_families"]["HO-6"]["frozen_discovered_edges"]}, {}, "HO-6 (Frozen v2 Cold)"),
        ("HO-Wild-3P", gt_3p, v2_3p_edges, gt_3p_cat, "HO-Wild-3P (Frozen v2 Cold)"),
    ]

    deps = []
    for name, gt, actual_ckpt, edge_cats, r3_label in raw:
        ws = sorted({w for w, _ in gt} | {w for w, _ in actual_ckpt})
        rs = sorted({r for _, r in gt} | {r for _, r in actual_ckpt})
        if name == "HO-Wild-3P":
            ws = sorted(set(ws) | {"sqlite3p:sqlite_execute", "calc3p:calculate"})
            rs = sorted(set(rs) | {"sqlite3p:tool/sqlite_execute", "sqlite3p:tool/sqlite_get_catalog", "calc3p:tool/calculate"})
            gt_space = gt_3p_space
        else:
            gt_space = _gt_physical_spaces_for_deployment(r3_label, gt)
        gt_xsrv = {(w, r) for w, r in gt if w.split(":")[0] != r.split(":")[0]}
        deps.append({
            "name": name,
            "gt": gt,
            "gt_list": sorted(gt),
            "gt_xsrv": gt_xsrv,
            "actual_ckpt": actual_ckpt,
            "edge_cats": edge_cats,
            "ws": ws,
            "rs": rs,
            "gt_space": gt_space,
        })
    return deps


def _structured_subset(dep: dict[str, Any], scenario: str) -> set[tuple[str, str]]:
    gt = dep["gt"]
    if scenario == "actual_frozen_engine_checkpoint":
        return set(dep["actual_ckpt"])
    if scenario == "drop_all_cross_server_edges":
        return {(w, r) for w, r in gt if w.split(":")[0] == r.split(":")[0]}
    if scenario == "drop_edit_patch_delete_writers":
        return {
            (w, r) for w, r in gt
            if not any(tok in w.split(":", 1)[1].lower() for tok in EDIT_WRITER_TOKENS)
        }
    if scenario == "drop_content_parsers":
        ec = dep["edge_cats"]
        out = set()
        for w, r in gt:
            if ec.get((w, r)) == "content":
                continue
            r_name = r.split(":", 1)[1].lower()
            if any(tok in r_name for tok in CONTENT_PARSER_TOKENS):
                continue
            out.add((w, r))
        return out
    raise ValueError(f"Unknown scenario: {scenario}")


def main() -> None:
    assert _sha256(V1_ENGINE) == EXPECTED_V1_SHA, "Frozen v1 modified!"
    assert _sha256(V2_ENGINE) == EXPECTED_V2_SHA, "Frozen v2 modified!"

    deps = _load_deployments()
    rng = random.Random(MASTER_SEED)

    # --- Part A: Random edge retention curves (300 MC seeds) ---
    part_a_per_dep: dict[str, Any] = {}
    macro_by_ret_pol: dict[str, dict[str, dict[str, list[float]]]] = {
        f"{int(round(p * 100))}%": {pn: {"gov_all": [], "gov_xsrv": [], "pair_ot": [], "xs_ot": []} for pn, _ in POLICIES}
        for p in RETENTION_GRID
    }

    for dep in deps:
        dname = dep["name"]
        gt_list = dep["gt_list"]
        n_gt = len(gt_list)
        dep_out: dict[str, Any] = {
            "num_gt_edges": n_gt,
            "num_gt_xsrv_edges": len(dep["gt_xsrv"]),
            "num_writers": len(dep["ws"]),
            "num_reads": len(dep["rs"]),
            "curves": {},
        }
        for p in RETENTION_GRID:
            pkey = f"{int(round(p * 100))}%"
            k = int(round(p * n_gt))
            n_trials = 1 if (p == 0.0 or p == 1.0) else NUM_SEEDS
            acc: dict[str, dict[str, list[float]]] = {
                pn: {"gov_all": [], "gov_xsrv": [], "pair_ot": [], "xs_ot": []} for pn, _ in POLICIES
            }
            for _ in range(n_trials):
                obs = set() if k == 0 else (set(gt_list) if k == n_gt else set(rng.sample(gt_list, k)))
                for pn, pm in POLICIES:
                    ev = _eval_policy_static(pn, pm, obs, dep["gt"], dep["ws"], dep["rs"], dep["gt_space"])
                    acc[pn]["gov_all"].append(ev["gov_recall_all_pct"])
                    acc[pn]["gov_xsrv"].append(ev["gov_recall_xsrv_pct"])
                    acc[pn]["pair_ot"].append(ev["pair_level_overtaint_pct"])
                    acc[pn]["xs_ot"].append(ev["cross_space_overtaint_pct"])

            dep_out["curves"][pkey] = {}
            for pn, _ in POLICIES:
                vals = acc[pn]
                stats = {}
                for mk in ("gov_all", "gov_xsrv", "pair_ot", "xs_ot"):
                    arr = np.array(vals[mk], dtype=float)
                    mean_v = round(float(np.mean(arr)), 2)
                    p05 = round(float(np.percentile(arr, 5)), 2)
                    p95 = round(float(np.percentile(arr, 95)), 2)
                    stats[mk] = {"mean": mean_v, "p05": p05, "p95": p95}
                    if mk == "gov_xsrv" and len(dep["gt_xsrv"]) == 0:
                        continue
                    macro_by_ret_pol[pkey][pn][mk].append(mean_v)
                dep_out["curves"][pkey][pn] = stats
        part_a_per_dep[dname] = dep_out

    part_a_macro: dict[str, Any] = {}
    for p in RETENTION_GRID:
        pkey = f"{int(round(p * 100))}%"
        part_a_macro[pkey] = {}
        for pn, _ in POLICIES:
            part_a_macro[pkey][pn] = {
                mk: round(float(np.mean(macro_by_ret_pol[pkey][pn][mk])), 2)
                for mk in ("gov_all", "gov_xsrv", "pair_ot", "xs_ot")
                if macro_by_ret_pol[pkey][pn][mk]
            }

    # --- Part B: Structured Whole-Tool-Class Missingness ---
    struct_scenarios = [
        "drop_content_parsers",
        "drop_edit_patch_delete_writers",
        "drop_all_cross_server_edges",
        "actual_frozen_engine_checkpoint",
    ]
    part_b_per_dep: dict[str, Any] = {}
    part_b_macro_acc: dict[str, dict[str, dict[str, list[float]]]] = {
        sc: {pn: {"edge_rec": [], "gov_all": [], "gov_xsrv": [], "pair_ot": [], "xs_ot": []} for pn, _ in POLICIES}
        for sc in struct_scenarios
    }

    for dep in deps:
        dname = dep["name"]
        part_b_per_dep[dname] = {}
        for sc in struct_scenarios:
            obs = _structured_subset(dep, sc)
            obs_tp = len(obs & dep["gt"])
            obs_fp = len(obs - dep["gt"])
            edge_rec = round(100.0 * obs_tp / len(dep["gt"]), 2) if dep["gt"] else 100.0
            pol_res = {}
            for pn, pm in POLICIES:
                ev = _eval_policy_static(pn, pm, obs, dep["gt"], dep["ws"], dep["rs"], dep["gt_space"])
                pol_res[pn] = ev
                part_b_macro_acc[sc][pn]["edge_rec"].append(edge_rec)
                part_b_macro_acc[sc][pn]["gov_all"].append(ev["gov_recall_all_pct"])
                if len(dep["gt_xsrv"]) > 0:
                    part_b_macro_acc[sc][pn]["gov_xsrv"].append(ev["gov_recall_xsrv_pct"])
                part_b_macro_acc[sc][pn]["pair_ot"].append(ev["pair_level_overtaint_pct"])
                part_b_macro_acc[sc][pn]["xs_ot"].append(ev["cross_space_overtaint_pct"])
            part_b_per_dep[dname][sc] = {
                "obs_tp": obs_tp,
                "obs_fp": obs_fp,
                "gt_total": len(dep["gt"]),
                "edge_recall_pct": edge_rec,
                "policies": pol_res,
            }

    part_b_macro: dict[str, Any] = {}
    for sc in struct_scenarios:
        part_b_macro[sc] = {}
        for pn, _ in POLICIES:
            part_b_macro[sc][pn] = {
                mk: round(float(np.mean(part_b_macro_acc[sc][pn][mk])), 2)
                for mk in ("edge_rec", "gov_all", "gov_xsrv", "pair_ot", "xs_ot")
                if part_b_macro_acc[sc][pn][mk]
            }

    assert _sha256(V1_ENGINE) == EXPECTED_V1_SHA
    assert _sha256(V2_ENGINE) == EXPECTED_V2_SHA

    payload = {
        "experiment": "Round-5 Step R5-2: Offline Governance Coverage Sensitivity (Random + Structured Missingness across 7 Deployments)",
        "frozen_hashes_verified": {"v1": EXPECTED_V1_SHA, "v2": EXPECTED_V2_SHA},
        "rng_seed": MASTER_SEED,
        "mc_seeds_per_retention": NUM_SEEDS,
        "retention_grid": RETENTION_GRID,
        "deployments": [d["name"] for d in deps],
        "policies": [pn for pn, _ in POLICIES],
        "part_a_random_missingness": {
            "macro_average_7_deployments": part_a_macro,
            "per_deployment": part_a_per_dep,
        },
        "part_b_structured_missingness": {
            "macro_average_7_deployments": part_b_macro,
            "per_deployment": part_b_per_dep,
        },
    }
    OUT_PATH.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    print(f"[HASH OK] v1={EXPECTED_V1_SHA[:16]}... v2={EXPECTED_V2_SHA[:16]}...")
    print("\n=== PART A: MACRO-AVERAGE RANDOM RETENTION (7 DEPLOYMENTS, 300 SEEDS) ===")
    for pkey in [f"{int(round(p * 100))}%" for p in RETENTION_GRID]:
        print(f"  Retention {pkey:>4s}:")
        for pn, _ in POLICIES:
            s = part_a_macro[pkey][pn]
            print(f"    {pn:20s} | GovAll={s['gov_all']:6.2f}% | GovXSrv={s['gov_xsrv']:6.2f}% | PairOT={s['pair_ot']:6.2f}% | XSpaceOT={s['xs_ot']:6.2f}%")

    print("\n=== PART B: MACRO-AVERAGE STRUCTURED MISSINGNESS (7 DEPLOYMENTS) ===")
    for sc in struct_scenarios:
        er = part_b_macro[sc]["CC + Server-Union"]["edge_rec"]
        print(f"  [{sc}] (mean EdgeRec={er:.2f}%)")
        for pn, _ in POLICIES:
            s = part_b_macro[sc][pn]
            print(f"    {pn:20s} | GovAll={s['gov_all']:6.2f}% | GovXSrv={s['gov_xsrv']:6.2f}% | PairOT={s['pair_ot']:6.2f}% | XSpaceOT={s['xs_ot']:6.2f}%")
    print(f"\nSaved -> {OUT_PATH}")


if __name__ == "__main__":
    main()
