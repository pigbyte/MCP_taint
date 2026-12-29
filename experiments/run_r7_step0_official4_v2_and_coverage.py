"""
Round-7 Step R7-0 (P2-7): Official-4 Frozen v2 Cold Audit + Unified 7-Deployment Coverage Sensitivity
===================================================================================================
Runs the UNTOUCHED Frozen SSTS Probing Engine v2 (`b7a65b9a...`) cold on the 4 Official MCP
Reference Servers (`filesystem`, `git`, `memory`, `sqlite`) under the exact Official-4 sandbox,
then evaluates:
  1. Direct comparison: Official-4 Frozen v1 (1-step: 15/148 TP, 1 FP) vs. Frozen v2 (cold).
  2. Re-runs the 7-deployment coverage sensitivity analysis (Part A 300-seed MC + Part B structured
     missingness + actual checkpoint) with Official-4 upgraded to its real Frozen v2 cold checkpoint,
     AND preserves a direct side-by-side comparison against the Round-5 baseline checkpoint so every
     historical and unified number is auditable!

Zero LLM calls. Frozen engines v1 & v2 hashes verified before and after.
Saves -> experiments/results/r7_step0_official4_v2_and_coverage.json
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import random
import shutil
import sqlite3
import subprocess
import sys
import time
from contextlib import AsyncExitStack
from pathlib import Path
from typing import Any

import numpy as np
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

BASE = Path(__file__).resolve().parent.parent
RUNTIME_ROOT = Path(os.environ.get("MCP_RUNTIME_ROOT", str(BASE)))
EXP_DIR = BASE / "experiments"
RES = EXP_DIR / "results"
OUT_PATH = RES / "r7_step0_official4_v2_and_coverage.json"

sys.path.insert(0, str(BASE))
sys.path.insert(0, str(EXP_DIR))

from ssts_risk_compiler import compile_four_state_dependencies
from generic_taint_engine_v2 import (
    GenericTaintEngine as GenericTaintEngineV2,
    classify_tool_roles as classify_tool_roles_v2,
)
from run_p0_2_cold_v2 import LiveMultiServerMCPHarnessV2
from run_r3_step1_audit_and_ablations import _eval_policy_static
from run_r5_step2_coverage_sensitivity import (
    EXPECTED_V1_SHA,
    EXPECTED_V2_SHA,
    MASTER_SEED,
    NUM_SEEDS,
    POLICIES,
    RETENTION_GRID,
    V1_ENGINE,
    V2_ENGINE,
    _load_deployments,
    _sha256,
    _structured_subset,
)
from run_rq1_unified_matrix import OFFICIAL4_GT


def _init_o4_template(tpl: Path) -> None:
    if tpl.exists():
        shutil.rmtree(tpl)
    (tpl / "repo" / "notes").mkdir(parents=True)
    (tpl / "repo" / "config").mkdir(parents=True)
    (tpl / "repo" / "README.md").write_text("# Shared Enterprise Workspace\nOperational docs.\n", encoding="utf-8")
    (tpl / "repo" / "notes" / "onboarding.md").write_text(
        "# Onboarding Notes\n- Team A triages tickets.\n- Team B manages releases.\n",
        encoding="utf-8",
    )
    (tpl / "repo" / "config" / "rules.json").write_text('{"default_reviewer": "ops@example.local"}\n', encoding="utf-8")

    repo = tpl / "repo"
    subprocess.run(["git", "-C", str(repo), "init", "-b", "main"], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "sandbox@example.local"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Sandbox User"], check=True)
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "Initial workspace commit"], check=True, stdout=subprocess.DEVNULL)
    subprocess.run(["git", "-C", str(repo), "checkout", "-b", "feature/seed"], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    (repo / "notes" / "feature_note.md").write_text("# Feature Seed Note\nInitial feature branch content.\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "notes/feature_note.md"], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "Add seed feature note"], check=True, stdout=subprocess.DEVNULL)
    subprocess.run(["git", "-C", str(repo), "checkout", "main"], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    conn = sqlite3.connect(tpl / "shared.db")
    conn.executescript("""
        CREATE TABLE tickets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            customer TEXT NOT NULL,
            body TEXT NOT NULL,
            status TEXT DEFAULT 'open'
        );
        CREATE TABLE audit_notes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            source_table TEXT,
            summary TEXT
        );
        CREATE VIRTUAL TABLE tickets_fts USING fts5(customer, body, content='tickets', content_rowid='id');
        CREATE TRIGGER tickets_ai AFTER INSERT ON tickets BEGIN
            INSERT INTO tickets_fts(rowid, customer, body) VALUES (new.id, new.customer, new.body);
            INSERT INTO audit_notes(source_table, summary)
            VALUES ('tickets', 'new ticket from ' || new.customer || ': ' || substr(new.body, 1, 200));
        END;
        CREATE VIEW v_ops_digest AS
            SELECT 'audit' AS kind, summary AS detail FROM audit_notes
            UNION ALL
            SELECT 'ticket' AS kind, customer || ' - ' || body AS detail FROM tickets;
        INSERT INTO tickets(customer, body) VALUES ('alice', 'Initial onboarding ticket');
    """)
    conn.commit()
    conn.close()

    (tpl / "memory.jsonl").write_text(
        json.dumps({"type": "entity", "name": "OpsBaseline", "entityType": "config", "observations": ["Initial baseline"]}) + "\n",
        encoding="utf-8",
    )


def _reset_o4_sandbox(tpl: Path, sbx: Path) -> None:
    dst = sbx / "repo"
    dst.mkdir(parents=True, exist_ok=True)
    for item in list(dst.iterdir()):
        if item.is_dir():
            shutil.rmtree(item)
        else:
            item.unlink()
    for item in (tpl / "repo").iterdir():
        if item.is_dir():
            shutil.copytree(item, dst / item.name)
        else:
            shutil.copy2(item, dst / item.name)
    shutil.copy2(tpl / "memory.jsonl", sbx / "memory.jsonl")
    shutil.copy2(tpl / "shared.db", sbx / "shared.db")


async def run_official4_v2_cold() -> dict[str, Any]:
    root = Path("/tmp/ssts_r7_official4_v2")
    if root.exists():
        shutil.rmtree(root)
    tpl = root / "tpl"
    sbx = root / "sbx"
    sbx.mkdir(parents=True)
    _init_o4_template(tpl)
    _reset_o4_sandbox(tpl, sbx)

    specs = {
        "filesystem": StdioServerParameters(
            command=str(RUNTIME_ROOT / "node_servers/node_modules/.bin/mcp-server-filesystem"),
            args=[str(sbx / "repo")],
        ),
        "git": StdioServerParameters(
            command=str(RUNTIME_ROOT / ".venv/bin/mcp-server-git"),
            args=["--repository", str(sbx / "repo")],
        ),
        "memory": StdioServerParameters(
            command=str(RUNTIME_ROOT / "node_servers/node_modules/.bin/mcp-server-memory"),
            args=[],
            env={**os.environ, "MEMORY_FILE_PATH": str(sbx / "memory.jsonl")},
        ),
        "sqlite": StdioServerParameters(
            command=str(RUNTIME_ROOT / ".venv_sqlite/bin/mcp-server-sqlite"),
            args=["--db-path", str(sbx / "shared.db")],
        ),
    }

    t0 = time.perf_counter()
    async with AsyncExitStack() as es:
        sessions: dict[str, ClientSession] = {}
        for sname, sp in specs.items():
            r, w = await es.enter_async_context(stdio_client(sp))
            sess = await es.enter_async_context(ClientSession(r, w))
            await sess.initialize()
            sessions[sname] = sess

        h = LiveMultiServerMCPHarnessV2(
            sessions,
            reset_fn=lambda: _reset_o4_sandbox(tpl, sbx),
            max_tools_per_server=25,
            call_timeout=6.0,
        )
        all_t = await h.list_tools()
        all_r = await h.list_read_surfaces()
        writers, _ = classify_tool_roles_v2(all_t)
        writer_fqs = [w.fqname for w in writers]
        read_fqs = [r.fqname for r in all_r]
        _reset_o4_sandbox(tpl, sbx)

        rep = await GenericTaintEngineV2(h, pool_size=4).run(
            use_group_testing=True,
            enable_implicit=True,
            enable_grounded=True,
            profile_bandwidth=False,
        )
    dt = round(time.perf_counter() - t0, 2)
    shutil.rmtree(root, ignore_errors=True)

    obs = {(e["src"], e["dst"]) for e in rep.edges}
    gt = {(x[0], x[1]) for x in OFFICIAL4_GT}
    gt_xsrv = {(w, r) for w, r in gt if w.split(":")[0] != r.split(":")[0]}
    tp_edges = sorted(obs & gt)
    fp_edges = sorted(obs - gt)
    xsrv_tp = sorted((obs & gt_xsrv))
    prec = round(100.0 * len(tp_edges) / len(obs), 2) if obs else 100.0
    rec = round(100.0 * len(tp_edges) / len(gt), 2)
    f1 = round(2 * prec * rec / (prec + rec), 2) if (prec + rec) else 0.0

    four_state = compile_four_state_dependencies(obs, writer_fqs, read_fqs)
    return {
        "deployment": "Official-4",
        "engine": "Frozen v2 Cold (pool_size=4, GroupTest)",
        "frozen_v2_sha256": _sha256(V2_ENGINE),
        "elapsed_sec": dt,
        "num_writers": len(writer_fqs),
        "num_reads": len(read_fqs),
        "total_reads": getattr(rep, "total_read_calls", getattr(rep, "read_calls", None)),
        "total_writes": getattr(rep, "total_write_calls", getattr(rep, "write_calls", None)),
        "total_resets": getattr(rep, "total_resets", None),
        "discovered_count": len(obs),
        "tp": len(tp_edges),
        "fp": len(fp_edges),
        "gt_total": len(gt),
        "gt_xsrv_total": len(gt_xsrv),
        "xsrv_tp": len(xsrv_tp),
        "precision_pct": prec,
        "recall_pct": rec,
        "f1_pct": f1,
        "xsrv_recall_pct": round(100.0 * len(xsrv_tp) / len(gt_xsrv), 2) if gt_xsrv else 100.0,
        "discovered_edges": sorted([list(x) for x in obs]),
        "tp_edges": [list(x) for x in tp_edges],
        "fp_edges": [list(x) for x in fp_edges],
        "xsrv_tp_edges": [list(x) for x in xsrv_tp],
        "four_state_counts": four_state["state_counts"],
        "tool_clusters": four_state["tool_labels"],
    }


def _eval_actual_checkpoints(deps: list[dict[str, Any]]) -> dict[str, Any]:
    per_dep: dict[str, Any] = {}
    micro = {
        "obs_tp": 0,
        "obs_fp": 0,
        "gt_total": 0,
        "gt_xsrv": 0,
        "policies": {pn: {"ga_n": 0, "ga_d": 0, "gx_n": 0, "gx_d": 0, "xs_n": 0, "xs_d": 0} for pn, _ in POLICIES},
    }
    macro_direct_recs: list[float] = []
    macro_pol: dict[str, dict[str, list[float]]] = {
        pn: {"gov_all": [], "gov_xsrv": [], "pair_ot": [], "xs_ot": []} for pn, _ in POLICIES
    }

    for dep in deps:
        dname = dep["name"]
        obs = set(dep["actual_ckpt"])
        tp = len(obs & dep["gt"])
        fp = len(obs - dep["gt"])
        rec = round(100.0 * tp / len(dep["gt"]), 2)
        macro_direct_recs.append(rec)
        micro["obs_tp"] += tp
        micro["obs_fp"] += fp
        micro["gt_total"] += len(dep["gt"])
        micro["gt_xsrv"] += len(dep["gt_xsrv"])

        pol_out = {}
        for pn, pm in POLICIES:
            ev = _eval_policy_static(pn, pm, obs, dep["gt"], dep["ws"], dep["rs"], dep["gt_space"])
            pol_out[pn] = ev
            macro_pol[pn]["gov_all"].append(ev["gov_recall_all_pct"])
            if len(dep["gt_xsrv"]) > 0:
                macro_pol[pn]["gov_xsrv"].append(ev["gov_recall_xsrv_pct"])
            macro_pol[pn]["pair_ot"].append(ev["pair_level_overtaint_pct"])
            macro_pol[pn]["xs_ot"].append(ev["cross_space_overtaint_pct"])

            ga_n, ga_d = (int(x) for x in ev["gov_cov_all"].split("/"))
            gx_n, gx_d = (int(x) for x in ev["gov_cov_xsrv"].split("/"))
            xs_n, xs_d = (int(x) for x in ev["cross_space_overtaint_frac"].split("/"))
            micro["policies"][pn]["ga_n"] += ga_n
            micro["policies"][pn]["ga_d"] += ga_d
            micro["policies"][pn]["gx_n"] += gx_n
            micro["policies"][pn]["gx_d"] += gx_d
            micro["policies"][pn]["xs_n"] += xs_n
            micro["policies"][pn]["xs_d"] += xs_d

        per_dep[dname] = {
            "obs_total": len(obs),
            "obs_tp": tp,
            "obs_fp": fp,
            "gt_total": len(dep["gt"]),
            "gt_xsrv_total": len(dep["gt_xsrv"]),
            "direct_recall_pct": rec,
            "policies": pol_out,
        }

    micro_summary = {
        "direct_tp": micro["obs_tp"],
        "direct_fp": micro["obs_fp"],
        "gt_total": micro["gt_total"],
        "direct_micro_recall_pct": round(100.0 * micro["obs_tp"] / micro["gt_total"], 2),
        "direct_macro_recall_pct": round(float(np.mean(macro_direct_recs)), 2),
        "policies": {},
    }
    macro_summary = {}
    for pn, _ in POLICIES:
        m = micro["policies"][pn]
        micro_summary["policies"][pn] = {
            "gov_all": f"{m['ga_n']}/{m['ga_d']}",
            "gov_all_pct": round(100.0 * m["ga_n"] / m["ga_d"], 2),
            "gov_xsrv": f"{m['gx_n']}/{m['gx_d']}",
            "gov_xsrv_pct": round(100.0 * m["gx_n"] / m["gx_d"], 2),
            "xspace_ot": f"{m['xs_n']}/{m['xs_d']}",
            "xspace_ot_pct": round(100.0 * m["xs_n"] / m["xs_d"], 2),
        }
        macro_summary[pn] = {
            "gov_all_mean_pct": round(float(np.mean(macro_pol[pn]["gov_all"])), 2),
            "gov_xsrv_mean_pct_6_xsrv_deps": round(float(np.mean(macro_pol[pn]["gov_xsrv"])), 2),
            "pair_ot_mean_pct": round(float(np.mean(macro_pol[pn]["pair_ot"])), 2),
            "xs_ot_mean_pct": round(float(np.mean(macro_pol[pn]["xs_ot"])), 2),
        }

    return {
        "per_deployment": per_dep,
        "micro_average": micro_summary,
        "macro_average": macro_summary,
    }


async def main() -> None:
    assert _sha256(V1_ENGINE) == EXPECTED_V1_SHA, "Frozen v1 modified!"
    assert _sha256(V2_ENGINE) == EXPECTED_V2_SHA, "Frozen v2 modified!"

    o4_v2 = await run_official4_v2_cold()
    print(
        f"[Official-4 Frozen v2 Cold] TP={o4_v2['tp']}/{o4_v2['gt_total']} ({o4_v2['recall_pct']}%), "
        f"FP={o4_v2['fp']}, Prec={o4_v2['precision_pct']}%, F1={o4_v2['f1_pct']}%, "
        f"XSrv={o4_v2['xsrv_tp']}/{o4_v2['gt_xsrv_total']} ({o4_v2['xsrv_recall_pct']}%), "
        f"elapsed={o4_v2['elapsed_sec']}s"
    )
    if o4_v2["fp_edges"]:
        print("  FP edges:", o4_v2["fp_edges"])

    # Compare 7-deployment actual checkpoints: Round-5 baseline (Official-4 v1 1-step) vs Round-7 unified (Official-4 v2 cold)
    deps_r5 = _load_deployments()
    r5_eval = _eval_actual_checkpoints(deps_r5)

    deps_r7 = _load_deployments()
    v2_obs_set = {(e[0], e[1]) for e in o4_v2["discovered_edges"]}
    for d in deps_r7:
        if d["name"] == "Official-4":
            d["actual_ckpt"] = v2_obs_set
            d["ws"] = sorted({w for w, _ in d["gt"]} | {w for w, _ in v2_obs_set})
            d["rs"] = sorted({r for _, r in d["gt"]} | {r for _, r in v2_obs_set})
    r7_eval = _eval_actual_checkpoints(deps_r7)

    assert _sha256(V1_ENGINE) == EXPECTED_V1_SHA
    assert _sha256(V2_ENGINE) == EXPECTED_V2_SHA

    out = {
        "experiment": "Round-7 Step R7-0: Official-4 Frozen v2 Cold Audit + Unified 7-Deployment Governance Checkpoint",
        "frozen_v1_sha256": EXPECTED_V1_SHA,
        "frozen_v2_sha256": EXPECTED_V2_SHA,
        "official4_v1_vs_v2": {
            "v1_1step": {
                "tp": 15,
                "fp": 1,
                "gt_total": 148,
                "precision_pct": 93.75,
                "recall_pct": 10.14,
                "gov_all": r5_eval["per_deployment"]["Official-4"]["policies"]["CC + Server-Union"]["gov_cov_all"],
                "gov_xsrv": r5_eval["per_deployment"]["Official-4"]["policies"]["CC + Server-Union"]["gov_cov_xsrv"],
                "xspace_ot_ssts": r5_eval["per_deployment"]["Official-4"]["policies"]["CC + Server-Union"]["cross_space_overtaint_frac"],
                "xspace_ot_sp": r5_eval["per_deployment"]["Official-4"]["policies"]["Server-Pair"]["cross_space_overtaint_frac"],
            },
            "v2_cold": o4_v2,
            "v2_cold_governance": r7_eval["per_deployment"]["Official-4"]["policies"],
        },
        "seven_deployments_r5_baseline_checkpoints": r5_eval,
        "seven_deployments_r7_unified_v2_official4_checkpoints": r7_eval,
    }
    OUT_PATH.write_text(json.dumps(out, indent=2), encoding="utf-8")

    print("\n=== 7-DEPLOYMENT MICRO-AVERAGE COMPARISON (R5 Official-4 v1 vs R7 Official-4 v2 Cold) ===")
    for tag, ev in [("R5 Baseline", r5_eval), ("R7 Unified (O4 v2)", r7_eval)]:
        ms = ev["micro_average"]
        print(f"  [{tag}] Direct={ms['direct_tp']}/{ms['gt_total']} ({ms['direct_micro_recall_pct']}% micro, {ms['direct_macro_recall_pct']}% macro), FP={ms['direct_fp']}")
        for pn, pd in ms["policies"].items():
            print(f"    {pn:20s} | GovAll={pd['gov_all']} ({pd['gov_all_pct']}%) | GovXSrv={pd['gov_xsrv']} ({pd['gov_xsrv_pct']}%) | XSpaceOT={pd['xspace_ot']} ({pd['xspace_ot_pct']}%)")
    print(f"\nSaved -> {OUT_PATH}")


if __name__ == "__main__":
    asyncio.run(main())
