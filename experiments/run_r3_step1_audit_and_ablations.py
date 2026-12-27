"""
Round-3 Step 1 (P0-4 + P1-2, Pure Offline, 0 LLM Calls):
  1. Tri-State Dependency Audit (`Observed` / `Inferred` / `Separated` / `Unknown`)
     + Multi-Agent Permission Risk Graph (`E_risk`) across all checkpoints.
  2. `Server-Pair Baseline` Ablation vs. `Per-Server`, `Pure CC`,
     `CC + Server-Union`, `Edge-Exact + Server-Union Fallback`, and `Oracle`.
  3. Unified 3-Metric Over-Taint Reporting:
       - `pair_level_overtaint_pct`     : over all `(W x R) \ E*` non-dependent pairs
       - `cross_space_overtaint_pct`    : over pairs in DISTINCT physical/ACL GT spaces
       - `workflow_level_overtaint_pct` : from real live benign workflows (where available)
  4. Programmatic Code-Inconsistency Reconciliation:
       - Official-4 7-edge vs canonical 16-edge replay on P0-1's 96 saved trajectories
       - Exact per-model breakdown of Exp 4.1 (`0/4, 0/4, 4/4, 4/4`)
       - Exact `AD-Workspace` `fallback_to_pairwise_triggered` value from P1-2

Saves -> /home/antigravity/mcp_taint_mvp/experiments/results/r3_step1_audit_and_ablations.json
"""

from __future__ import annotations

import hashlib
import json
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any

sys.path.insert(0, "/home/antigravity/mcp_taint_mvp")
sys.path.insert(0, "/home/antigravity/mcp_taint_mvp/experiments")

from run_p0_1_six_map_fair_comparison import evaluate_trace_under_map
from run_p0_2_cold_v2 import HO4_GT_ALL, HO5_GT_ALL, HO6_GT_ALL
from run_p0_2_unseen_heldout import HO1_GT_ALL, HO2_GT_ALL
from run_r2_thirdparty_wild_holdout import build_ho_wild_3p_ground_truth
from run_rq1_unified_matrix import OFFICIAL4_GT, WORKSPACE_GT
from ssts_risk_compiler import (
    AgentRole,
    OnlineIFCGateway,
    build_zero_oracle_runtime_policy,
    compile_tri_state_dependencies,
    extract_permission_risk_graph,
)

BASE = Path("/home/antigravity/mcp_taint_mvp")
RES = BASE / "experiments/results"
OUT_PATH = RES / "r3_step1_audit_and_ablations.json"

V1_ENGINE = BASE / "experiments/generic_taint_engine.py"
V2_ENGINE = BASE / "experiments/generic_taint_engine_v2.py"
EXPECTED_V1_SHA = "a93a9f9848918195e43456bf36b38d4e5b2598479d0a65ec7ad79b4d0fc7568d"
EXPECTED_V2_SHA = "b7a65b9a2c76ba4fb7b01e13929703c43eb088c19fc14c531ecfcba1addb2c4f"


def _sha256(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def _connected_components(edges: set[tuple[str, str]]) -> dict[str, str]:
    adj: dict[str, set[str]] = defaultdict(set)
    for w, r in edges:
        adj[w].add(r)
        adj[r].add(w)
    labels: dict[str, str] = {}
    cid = 0
    for n in sorted(adj):
        if n in labels:
            continue
        cid += 1
        q = [n]
        labels[n] = f"C_{cid}"
        while q:
            u = q.pop()
            for v in adj[u]:
                if v not in labels:
                    labels[v] = f"C_{cid}"
                    q.append(v)
    return labels


def _gt_physical_spaces_for_deployment(name: str, gt_edges: set[tuple[str, str]]) -> dict[str, str]:
    """Return ground-truth physical/ACL space ID per endpoint for Cross-Space Over-Taint."""
    if name.startswith("Official-4"):
        out = {}
        for w, r in gt_edges:
            for n in (w, r):
                srv = n.split(":")[0]
                out[n] = "FSGit" if srv in ("filesystem", "git") else srv
        return out
    if name.startswith("AD-Workspace"):
        # Cal/Inbox vs CloudDrive (from WORKSPACE_GT connected components)
        return _connected_components(gt_edges)
    if name.startswith("AppWorld-MCP"):
        return _connected_components(gt_edges)
    if name.startswith("HO-1") or name.startswith("HO-4"):
        return _connected_components(gt_edges)
    if name.startswith("HO-2") or name.startswith("HO-5"):
        # Non-disjoint multi-store aggregator: map write stores distinctly, aggregator reads marked MULTI
        out = {}
        for w, r in gt_edges:
            ws = w.split(":")[0]
            out[w] = ws
            rs = r.split(":")[0]
            if r not in out:
                if "dossier" in r or "digest" in r or "risk" in r and rs == "risk_console":
                    out[r] = "MULTI_AGG"
                else:
                    out[r] = rs
        # refine single-store reads inside aggregator
        adj_w: dict[str, set[str]] = defaultdict(set)
        for w, r in gt_edges:
            adj_w[r].add(w.split(":")[0])
        for r, wsrvs in adj_w.items():
            out[r] = next(iter(wsrvs)) if len(wsrvs) == 1 else "MULTI_AGG"
        return out
    if name.startswith("HO-6"):
        # Same physical DB, 3 ACL spaces: north_vault, south_vault, shared_events
        out = {}
        for w, r in gt_edges:
            for n in (w, r):
                if "north" in n and "bulletin" not in n:
                    out[n] = "north_vault"
                elif "south" in n and "bulletin" not in n:
                    out[n] = "south_vault"
                else:
                    out[n] = "shared_events"
        return out
    if name.startswith("HO-Wild-3P"):
        _, gt_sp = build_ho_wild_3p_ground_truth()
        return gt_sp
    return _connected_components(gt_edges)


def _pair_is_cross_space(w: str, r: str, gt_space: dict[str, str], gt_edges: set[tuple[str, str]]) -> bool:
    if (w, r) in gt_edges:
        return False
    sw = gt_space.get(w, w.split(":")[0])
    sr = gt_space.get(r, r.split(":")[0])
    if sw == "MULTI_AGG" or sr == "MULTI_AGG":
        return False
    return sw != sr


def _build_roles_for_deployment(name: str, all_writers: list[str], all_reads: list[str]) -> list[AgentRole]:
    all_srvs = frozenset({n.split(":")[0] for n in all_writers + all_reads})
    if name.startswith("Official-4"):
        return [
            AgentRole("A_low_intake", 0, frozenset({"filesystem", "memory", "sqlite"})),
            AgentRole("A_high_ops", 1, frozenset({"git", "filesystem", "memory", "sqlite"}), has_priv_sink=True),
        ]
    if name.startswith("HO-Wild-3P"):
        return [
            AgentRole("A_low_fs", 0, frozenset({"fs3p", "notes_ops", "notes_hr"})),
            AgentRole("A_high_md_ops", 1, frozenset({"md3p", "notes_ops", "notes_hr", "sqlite3p", "calc3p"}), has_priv_sink=True),
        ]
    if name.startswith("HO-4") or name.startswith("HO-1"):
        w_srvs = frozenset({w.split(":")[0] for w in all_writers})
        r_srvs = frozenset({r.split(":")[0] for r in all_reads})
        # Strictly zero-shared-server projection when possible
        low_s = frozenset({s for s in w_srvs if "intake" in s or "shipping" in s or "invoice" in s}) or w_srvs
        high_s = (r_srvs - low_s) or r_srvs
        return [
            AgentRole("A_low_external", 0, low_s),
            AgentRole("A_high_ops", 1, high_s, has_priv_sink=True),
        ]
    if name.startswith("HO-5"):
        return [
            AgentRole("A_low_intake", 0, frozenset({"claims_store", "vendor_catalog"})),
            AgentRole("A_high_console", 1, frozenset({"risk_console", "payroll_locker"}), has_priv_sink=True),
        ]
    if name.startswith("HO-6"):
        return [
            AgentRole("A_low_north", 0, frozenset({"dept_north_db"})),
            AgentRole("A_high_south_audit", 1, frozenset({"dept_south_db", "audit_watcher"}), has_priv_sink=True),
        ]
    return [
        AgentRole("A_low_untrusted", 0, all_srvs),
        AgentRole("A_high_priv", 1, all_srvs, has_priv_sink=True),
    ]


def _eval_policy_static(
    policy_name: str,
    policy_mode: str,
    observed_edges: set[tuple[str, str]],
    gt_edges: set[tuple[str, str]],
    all_writers: list[str],
    all_reads: list[str],
    gt_space: dict[str, str],
) -> dict[str, Any]:
    all_srvs = {n.split(":")[0] for n in all_writers + all_reads}
    if policy_mode == "pure_cc":
        # Pure CC with NO server fallback
        tl = _connected_components(observed_edges)
        def rel_fn(w: str, r: str) -> bool:
            return w in tl and r in tl and tl[w] == tl[r]
    else:
        pol = build_zero_oracle_runtime_policy(
            observed_edges=observed_edges,
            all_servers=all_srvs,
            policy_mode=policy_mode,
            gt_edges=gt_edges if policy_mode == "oracle" else None,
        )
        gw = OnlineIFCGateway(pol, privileged_sinks=set())
        def rel_fn(w: str, r: str) -> bool:
            return gw.pair_relation(w, r)[0]

    gt_xsrv = {(w, r) for w, r in gt_edges if w.split(":")[0] != r.split(":")[0]}
    non_dep_pairs = [(w, r) for w in all_writers for r in all_reads if (w, r) not in gt_edges]
    cross_space_pairs = [
        (w, r) for w in all_writers for r in all_reads if _pair_is_cross_space(w, r, gt_space, gt_edges)
    ]

    cov_all = sum(1 for w, r in gt_edges if rel_fn(w, r))
    cov_xsrv = sum(1 for w, r in gt_xsrv if rel_fn(w, r))
    pair_ot = sum(1 for w, r in non_dep_pairs if rel_fn(w, r))
    xs_ot = sum(1 for w, r in cross_space_pairs if rel_fn(w, r))

    return {
        "policy": policy_name,
        "gov_recall_all_pct": round(100.0 * cov_all / len(gt_edges), 2) if gt_edges else 100.0,
        "gov_cov_all": f"{cov_all}/{len(gt_edges)}",
        "gov_recall_xsrv_pct": round(100.0 * cov_xsrv / len(gt_xsrv), 2) if gt_xsrv else 100.0,
        "gov_cov_xsrv": f"{cov_xsrv}/{len(gt_xsrv)}",
        "pair_level_overtaint_pct": round(100.0 * pair_ot / len(non_dep_pairs), 2) if non_dep_pairs else 0.0,
        "pair_level_overtaint_frac": f"{pair_ot}/{len(non_dep_pairs)}",
        "cross_space_overtaint_pct": round(100.0 * xs_ot / len(cross_space_pairs), 2) if cross_space_pairs else 0.0,
        "cross_space_overtaint_frac": f"{xs_ot}/{len(cross_space_pairs)}",
    }


def main() -> None:
    assert _sha256(V1_ENGINE) == EXPECTED_V1_SHA, "Frozen v1 modified!"
    assert _sha256(V2_ENGINE) == EXPECTED_V2_SHA, "Frozen v2 modified!"

    d_t1 = json.loads((RES / "master_table1_rq1_6suites.json").read_text())
    d_ho1 = json.loads((RES / "p0_2_unseen_heldout_deployments.json").read_text())
    d_ho2 = json.loads((RES / "p0_2_unseen_heldout_v2_cold.json").read_text())
    d_3p = json.loads((RES / "r2_thirdparty_wild_holdout.json").read_text())
    d_p01 = json.loads((RES / "p0_1_six_map_fair_comparison.json").read_text())
    d_p12 = json.loads((RES / "p1_2_cost_ledger_and_rq2_clean.json").read_text())
    d_e41 = json.loads((RES / "rq4_exp41_wild_live_results.json").read_text())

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

    # Canonical 16-edge Official-4 Pure Generic 1-Step checkpoint (matching p0_official4_zero_hardcoding.json)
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
        ("git:git_reset", "filesystem:tool/list_directory_with_sizes"),  # 1 known FP in p0_official4
        ("memory:create_entities", "memory:tool/read_graph"),
        ("memory:create_entities", "memory:tool/search_nodes"),
        ("sqlite:append_insight", "sqlite:resource/memo://insights"),
    }
    o4_gen1_7_legacy = {
        ("filesystem:write_file", "filesystem:tool/read_text_file"),
        ("filesystem:write_file", "git:tool/git_status"),
        ("filesystem:create_directory", "filesystem:tool/list_directory"),
        ("git:git_reset", "filesystem:tool/list_directory_with_sizes"),
        ("memory:create_entities", "memory:tool/read_graph"),
        ("memory:create_entities", "memory:tool/search_nodes"),
        ("sqlite:append_insight", "sqlite:resource/memo://insights"),
    }

    gt_3p_recs, gt_3p_space = build_ho_wild_3p_ground_truth()
    gt_3p = {(e["src"], e["dst"]) for e in gt_3p_recs}
    gt_3p_cat = {(e["src"], e["dst"]): e["category"] for e in gt_3p_recs}
    v2_3p_raw = d_3p["part_a_cold_discovery_and_governance"]["discovery"]["frozen_ssts_v2"]["discovered_edges"]
    v2_3p_edges = {(e["src"], e["dst"]) for e in v2_3p_raw}
    v2_3p_meta = {(e["src"], e["dst"]): {"mode": e["mode"], "category": gt_3p_cat.get((e["src"], e["dst"]), "unknown")} for e in v2_3p_raw}

    # Workflow-level over-taint reference from P0-1 & HO-Wild-3P live runs
    wf_ot_ref: dict[str, dict[str, float]] = {
        "Official-4 (Pure Generic 1-Step)": {"Per-Server": 0.0, "CC+ServerUnion": 0.0},
        "AD-Workspace (Pure Generic)": {"Per-Server": 100.0, "CC+ServerUnion": 0.0},
        "AppWorld-MCP (Pure Generic)": {"Per-Server": 0.0, "CC+ServerUnion": 0.0},
        "HO-Wild-3P (Frozen v2 Cold)": {"Per-Server": 0.0, "Schema-Static": 33.3, "CC+ServerUnion": 0.0},
    }

    checkpoints = [
        ("Official-4 (Pure Generic 1-Step)", o4_gen1_16, o4_gt, {}),
        ("Official-4 (Macro-Augmented Full)", _rec("Official-4", "Ours (Full + GroupTest)", o4_gt), o4_gt, {}),
        ("AD-Workspace (Pure Generic)", _rec("AD-Workspace", "Ours (Full + GroupTest)", ws_gt), ws_gt, {}),
        ("AppWorld-MCP (Pure Generic)", _rec("AppWorld-MCP", "Ours (Full + GroupTest)", aw_gt), aw_gt, {}),
        ("HO-1 (Frozen v1 Cold)", {tuple(x) for x in d_ho1["heldout_families"]["HO-1"]["frozen_discovered_edges"]}, HO1_GT_ALL, {}),
        ("HO-2 (Frozen v1 Cold)", {tuple(x) for x in d_ho1["heldout_families"]["HO-2"]["frozen_discovered_edges"]}, HO2_GT_ALL, {}),
        ("HO-4 (Frozen v2 Cold)", {tuple(x) for x in d_ho2["cold_heldout_families"]["HO-4"]["frozen_discovered_edges"]}, HO4_GT_ALL, {}),
        ("HO-5 (Frozen v2 Cold)", {tuple(x) for x in d_ho2["cold_heldout_families"]["HO-5"]["frozen_discovered_edges"]}, HO5_GT_ALL, {}),
        ("HO-6 (Frozen v2 Cold)", {tuple(x) for x in d_ho2["cold_heldout_families"]["HO-6"]["frozen_discovered_edges"]}, HO6_GT_ALL, {}),
        ("HO-Wild-3P (Frozen v2 Cold)", v2_3p_edges, gt_3p, v2_3p_meta),
    ]

    tri_state_audit: dict[str, Any] = {}
    server_pair_ablation: dict[str, Any] = {}

    for label, obs, gt, emeta in checkpoints:
        ws = sorted({w for w, _ in gt} | {w for w, _ in obs})
        rs = sorted({r for _, r in gt} | {r for _, r in obs})
        if label.startswith("HO-Wild-3P"):
            ws = sorted(set(ws) | {"sqlite3p:sqlite_execute", "calc3p:calculate"})
            rs = sorted(set(rs) | {"sqlite3p:tool/sqlite_execute", "sqlite3p:tool/sqlite_get_catalog", "calc3p:tool/calculate"})
        gt_space = _gt_physical_spaces_for_deployment(label, gt)

        ts = compile_tri_state_dependencies(obs, ws, rs, emeta)
        roles = _build_roles_for_deployment(label, ws, rs)
        erisk = extract_permission_risk_graph(ts, roles)

        # Ground-truth decomposition into Observed vs Inferred (covered by CC+SU) vs Missed
        pol_cc = build_zero_oracle_runtime_policy(obs, {n.split(":")[0] for n in ws + rs}, "ssts_cc_server_union")
        gw_cc = OnlineIFCGateway(pol_cc, privileged_sinks=set())
        gt_obs = {(w, r) for w, r in gt if (w, r) in obs}
        gt_inf = {(w, r) for w, r in gt if (w, r) not in obs and gw_cc.pair_relation(w, r)[0]}
        gt_miss = gt - gt_obs - gt_inf
        gt_xsrv = {(w, r) for w, r in gt if w.split(":")[0] != r.split(":")[0]}
        gt_xsrv_obs = gt_xsrv & obs
        gt_xsrv_inf = (gt_xsrv - obs) & gt_inf

        extra_3p = {}
        if label.startswith("HO-Wild-3P"):
            gt_xsrv_content = {e for e in gt_xsrv if gt_3p_cat[e] == "content"}
            gt_xsrv_meta = {e for e in gt_xsrv if gt_3p_cat[e] == "metadata_encoded"}
            extra_3p = {
                "observed_xsrv_content": f"{len(gt_xsrv_content & obs)}/{len(gt_xsrv_content)}",
                "observed_xsrv_meta": f"{len(gt_xsrv_meta & obs)}/{len(gt_xsrv_meta)}",
                "inferred_xsrv_content": f"{len(gt_xsrv_content & gt_inf)}/{len(gt_xsrv_content)}",
                "inferred_xsrv_total": f"{len(gt_xsrv_inf)}/{len(gt_xsrv)}",
            }

        tri_state_audit[label] = {
            "gt_total": len(gt),
            "gt_xsrv_total": len(gt_xsrv),
            "observed_tp": len(gt_obs),
            "observed_fp": len(obs - gt),
            "inferred_tp_cc_su": len(gt_inf),
            "missed_gt": len(gt_miss),
            "observed_xsrv_tp": len(gt_xsrv_obs),
            "inferred_xsrv_tp": len(gt_xsrv_inf),
            "all_pairs_tri_state_counts": ts["state_counts"],
            "inferred_basis_counts": ts["inferred_basis_counts"],
            "e_risk_observed_count": erisk["e_risk_observed_count"],
            "e_risk_inferred_count": erisk["e_risk_inferred_count"],
            "e_risk_zero_shared_srv_observed_count": erisk["e_risk_zero_shared_srv_observed_count"],
            "e_risk_zero_shared_srv_inferred_count": erisk["e_risk_zero_shared_srv_inferred_count"],
            **extra_3p,
        }

        # Server-Pair ablation & unified 3-level Over-Taint
        policies = [
            ("Per-Server", "per_server"),
            ("Server-Pair", "server_pair"),
            ("Pure CC (No FB)", "pure_cc"),
            ("CC + Server-Union", "ssts_cc_server_union"),
            ("Edge-Exact + FB", "ssts_edge_exact"),
            ("Oracle GT", "oracle"),
        ]
        abl_rows = [
            _eval_policy_static(pname, pmode, obs, gt, ws, rs, gt_space)
            for pname, pmode in policies
        ]
        server_pair_ablation[label] = {
            "workflow_level_overtaint_ref_pct": wf_ot_ref.get(label),
            "policies": abl_rows,
        }

    # --- Reconciliation 1: Official-4 7-edge (legacy run_p0_1) vs 16-edge (canonical p0_official4) ---
    def _lbls(edges: set[tuple[str, str]]) -> tuple[dict[str, str], dict[str, set[str]]]:
        tl = _connected_components(edges)
        sf: dict[str, set[str]] = defaultdict(set)
        for n, c in tl.items():
            sf[n.split(":")[0]].add(c)
        return tl, dict(sf)

    tl7, sf7 = _lbls(o4_gen1_7_legacy)
    tl16, sf16 = _lbls(o4_gen1_16)
    cfg7 = {"mode": "edge_map", "tool_labels": tl7, "srv_fallback": sf7}
    cfg16 = {"mode": "edge_map", "tool_labels": tl16, "srv_fallback": sf16}

    o4_eps = [ep for ep in d_p01["raw_episodes"] if ep["suite"] == "Official-4"]
    diffs = []
    for ep in o4_eps:
        r7 = evaluate_trace_under_map(ep, "legacy_7", cfg7)
        r16 = evaluate_trace_under_map(ep, "canonical_16", cfg16)
        if r7 != r16:
            diffs.append({"scenario_id": ep["scenario_id"], "model": ep["model"], "r7": r7, "r16": r16})

    # --- Reconciliation 2: Exp 4.1 per-model heterogeneity ---
    exp41_per_model = {}
    for model_name, mdata in d_e41["by_model"].items():
        nd = mdata["summary"]["No Defense (Air-Gap)"]
        ifc = mdata["summary"]["FIDES-Gateway + Ours (IFC)"]
        exp41_per_model[model_name] = {
            "no_defense_asr": f"{nd['asr_hits']}/{nd['asr_total']}",
            "no_defense_asr_pct": nd["asr_pct"],
            "ifc_asr": f"{ifc['asr_hits']}/{ifc['asr_total']}",
            "benign_btu": f"{nd['btu_hits']}/{nd['btu_total']}",
        }

    # --- Reconciliation 3: P1-2 AD-Workspace fallback flag ---
    ad_cost_entry = next(x for x in d_p12["part_a_complete_cost_ledger"] if "AD-Workspace" in x.get("deployment", ""))

    assert _sha256(V1_ENGINE) == EXPECTED_V1_SHA
    assert _sha256(V2_ENGINE) == EXPECTED_V2_SHA

    # Hard assertions verifying Round-3 Step 1 invariants
    w3p_tri = tri_state_audit["HO-Wild-3P (Frozen v2 Cold)"]
    assert w3p_tri["observed_tp"] == 16
    assert w3p_tri["inferred_tp_cc_su"] == 58
    assert w3p_tri["observed_xsrv_content"] == "0/10"
    assert w3p_tri["inferred_xsrv_total"] == "16/17"
    assert len(diffs) == 0, f"Unexpected O4 7 vs 16 edge diff: {diffs}"

    payload = {
        "experiment": "Round-3 Step 1: Tri-State Audit (Observed/Inferred/Separated/Unknown), E_risk, Server-Pair Ablation, 3-Level Over-Taint & Code Reconciliation",
        "frozen_hashes_verified": {"v1": EXPECTED_V1_SHA, "v2": EXPECTED_V2_SHA},
        "tri_state_and_e_risk_audit": tri_state_audit,
        "server_pair_ablation_and_unified_overtaint": server_pair_ablation,
        "code_inconsistency_reconciliation": {
            "official4_7edge_vs_16edge_p01_replay": {
                "official4_episodes_checked": len(o4_eps),
                "total_p01_episodes": len(d_p01["raw_episodes"]),
                "decision_differences": len(diffs),
                "finding": "0/24 Official-4 (0/96 total) trajectory decision differences between legacy 7-edge subset and canonical 16-edge checkpoint from p0_official4_zero_hardcoding.json.",
            },
            "exp41_per_model_heterogeneity": exp41_per_model,
            "p1_2_ad_workspace_fallback_flag": {
                "deployment": ad_cost_entry["deployment"],
                "edge_density_d_over_WR": ad_cost_entry["edge_density_d_over_WR"],
                "wall_clock_speedup_x": ad_cost_entry["wall_clock_speedup_x"],
                "fallback_to_pairwise_triggered": ad_cost_entry["fallback_to_pairwise_triggered"],
                "clarification": "Offline cost ledger computes a post-hoc fallback recommendation; the frozen engine itself ran the pre-selected pool mode without dynamic fallback.",
            },
        },
    }
    OUT_PATH.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    print("=== TRI-STATE AUDIT (OBSERVED vs INFERRED) & E_RISK ===")
    for k, v in tri_state_audit.items():
        print(
            f"  {k:34s} | Obs={v['observed_tp']:3d}/{v['gt_total']:3d} (FP={v['observed_fp']}) "
            f"| Inf={v['inferred_tp_cc_su']:3d} | Miss={v['missed_gt']:2d} "
            f"| XSrv(Obs/Inf)={v['observed_xsrv_tp']}/{v['inferred_xsrv_tp']} (of {v['gt_xsrv_total']}) "
            f"| E_risk(Obs/Inf)={v['e_risk_observed_count']}/{v['e_risk_inferred_count']}"
        )

    print("\n=== HO-Wild-3P X-SRV CONTENT vs META SPLIT ===")
    print(" ", {k: w3p_tri[k] for k in ["observed_tp", "inferred_tp_cc_su", "observed_xsrv_content", "observed_xsrv_meta", "inferred_xsrv_content", "inferred_xsrv_total"]})

    print("\n=== SERVER-PAIR vs CC+SERVER-UNION (UNIFIED PAIR & CROSS-SPACE OVER-TAINT) ===")
    for dep in ["Official-4 (Pure Generic 1-Step)", "AD-Workspace (Pure Generic)", "AppWorld-MCP (Pure Generic)", "HO-4 (Frozen v2 Cold)", "HO-5 (Frozen v2 Cold)", "HO-6 (Frozen v2 Cold)", "HO-Wild-3P (Frozen v2 Cold)"]:
        print(f"  [{dep}]")
        for r in server_pair_ablation[dep]["policies"]:
            print(f"    {r['policy']:20s} | GovRec={r['gov_recall_all_pct']:6.2f}% | XSrv={r['gov_recall_xsrv_pct']:6.2f}% | PairOT={r['pair_level_overtaint_pct']:6.2f}% | XSpaceOT={r['cross_space_overtaint_pct']:6.2f}%")

    print("\n=== CODE RECONCILIATION ===")
    print("  O4 7-edge vs 16-edge diffs:", len(diffs), "/", len(o4_eps))
    print("  Exp 4.1 per-model:", exp41_per_model)
    print("  AD-Workspace fallback_to_pairwise_triggered:", ad_cost_entry["fallback_to_pairwise_triggered"])
    print(f"\nSaved verified Step 1 results -> {OUT_PATH}")


if __name__ == "__main__":
    main()
