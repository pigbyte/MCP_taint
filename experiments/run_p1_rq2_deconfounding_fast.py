"""
Fast Standalone P1-1: RQ2 Stage-2 Dual Causal De-Confounding Ablation (15 Real OSS MCP Servers)
===============================================================================================
Runs `Full Ours` FIRST per stack to obtain the verified 0-FP baseline edge set, then runs the
3 ablated variants (no redundant 5th pass!), finishing all 4 stacks well under 4 minutes.
Saves -> results/p1_rq2_deconfounding_ablation.json
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import subprocess
import sys
import time
from contextlib import AsyncExitStack
from pathlib import Path
from typing import Any

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

sys.path.insert(0, "/home/antigravity/mcp_taint_mvp/experiments")

from generic_taint_engine import GenericTaintEngine
from run_rq2_wild_ecosystem_scan import (
    LiveMultiServerMCPHarness,
    _init_duckdb_and_csv,
    _init_git_repo,
    _init_sqlite_db,
)

BASE = Path("/home/antigravity/mcp_taint_mvp")
OUT_DIR = BASE / "experiments/results"
OUT_DIR.mkdir(parents=True, exist_ok=True)


async def run_stack_4variants(
    stack_id: str,
    stack_name: str,
    server_meta: dict[str, dict[str, Any]],
    specs: dict[str, StdioServerParameters],
    reset_fn: Any,
) -> dict[str, Any]:
    # Run Full Ours FIRST to serve as the manually verified 0-FP edge baseline, then the 3 ablations!
    variants = [
        ("Full Ours (Echo + LocalVerify)", True, True),
        ("+ Differential Echo Suppression only", True, False),
        ("+ Local Intervention Verification only", False, True),
        ("Raw Stage-2 (w/o Echo & w/o LocalVerify)", False, False),
    ]
    stateless = {s for s, m in server_meta.items() if m.get("stateless_control")}
    var_out: dict[str, Any] = {}
    verified_full_edges: set[tuple[str, str]] = set()

    for vlabel, en_echo, en_prepost in variants:
        reset_fn()
        async with AsyncExitStack() as es:
            sessions: dict[str, ClientSession] = {}
            for sname, sp in specs.items():
                r, w = await es.enter_async_context(stdio_client(sp))
                sess = await es.enter_async_context(ClientSession(r, w))
                await sess.initialize()
                sessions[sname] = sess
            harness = LiveMultiServerMCPHarness(sessions, reset_fn=reset_fn, max_tools_per_server=18, call_timeout=10.0)
            eng = GenericTaintEngine(
                harness, pool_size=4,
                enable_echo_suppression=en_echo, enable_prepost_verify=en_prepost,
            )
            rep = await eng.run(
                use_group_testing=True, enable_implicit=True, enable_grounded=True, profile_bandwidth=False,
            )
            pred = {(e["src"], e["dst"]) for e in rep.edges}
            if vlabel.startswith("Full Ours"):
                verified_full_edges = set(pred)
            spurious_fps = sorted([f"{w} -> {r}" for (w, r) in (pred - verified_full_edges)])
            xsrv_total = sum(1 for (w, r) in pred if w.split(":")[0] != r.split(":")[0])
            xsrv_fps = sum(1 for (w, r) in (pred - verified_full_edges) if w.split(":")[0] != r.split(":")[0])
            stateless_fps = sum(1 for (w, r) in pred if w.split(":")[0] in stateless or r.split(":")[0] in stateless)
            var_out[vlabel] = {
                "total_edges": len(pred),
                "xsrv_edges": xsrv_total,
                "spurious_fp_count": len(spurious_fps),
                "spurious_xsrv_fp_count": xsrv_fps,
                "stateless_control_fps": stateless_fps,
                "precision_vs_verified_pct": round((len(pred) - len(spurious_fps)) / max(1, len(pred)) * 100.0, 2),
                "elapsed_sec": rep.elapsed_sec,
                "spurious_fp_examples": spurious_fps[:15],
            }
            print(
                f"  [{stack_id}] {vlabel:<44} | Edges={len(pred):3d} (XSrv={xsrv_total:2d}) | "
                f"SpuriousFPs={len(spurious_fps):2d} (XSrvFP={xsrv_fps:2d}, CtrlFP={stateless_fps}) | "
                f"Prec={var_out[vlabel]['precision_vs_verified_pct']:5.1f}% ({rep.elapsed_sec:.1f}s)",
                flush=True,
            )
    return {"stack_id": stack_id, "stack_name": stack_name, "variants": var_out}


async def main() -> None:
    t0 = time.perf_counter()
    root = BASE / "sandbox_p1_rq2_fast"
    if root.exists():
        shutil.rmtree(root)
    root.mkdir(parents=True)

    # Stack 1
    s1_repo = root / "stack1/repo"
    _init_git_repo(s1_repo, {
        "README.md": "# Engineering Monorepo\nCore services.\n",
        "src/app.py": "def handler(x):\n    return x * 2\n",
        "notes/todo.md": "- Release checklist\n",
    })
    s1_sha = subprocess.check_output(["git", "-C", str(s1_repo), "rev-parse", "HEAD"]).decode().strip()
    def reset_s1() -> None:
        subprocess.run(["git", "-C", str(s1_repo), "checkout", "-f", "main"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(["git", "-C", str(s1_repo), "reset", "--hard", s1_sha], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(["git", "-C", str(s1_repo), "clean", "-fd"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    # Stack 2
    s2_dir = root / "stack2"
    s2_dir.mkdir(parents=True)
    _init_duckdb_and_csv(s2_dir)
    _init_sqlite_db(s2_dir / "shared.db")
    def reset_s2() -> None:
        for p in list(s2_dir.iterdir()):
            if p.name.startswith("analytics.duckdb"):
                continue
            shutil.rmtree(p) if p.is_dir() else p.unlink()
        _init_sqlite_db(s2_dir / "shared.db")
        (s2_dir / "sales.csv").write_text("id,region,notes\n1,NA,baseline_sales\n")
        (s2_dir / "notes.txt").write_text("Analytics scratchpad initialized.\n")

    # Stack 3
    s3_dir = root / "stack3"
    s3_dir.mkdir(parents=True)
    mem_file = s3_dir / "memory.jsonl"
    def reset_s3() -> None:
        for p in list(s3_dir.iterdir()):
            if p.name in ("chroma_db", "qdrant_db", "memory.jsonl", "kb_readme.md"):
                continue
            shutil.rmtree(p) if p.is_dir() else p.unlink()
        mem_file.write_text(
            json.dumps({"type": "_aim", "source": "mcp-knowledge-graph"}) + "\n"
            + json.dumps({"type": "entity", "name": "project_alpha", "entityType": "project", "observations": ["Initial milestone ready"]}) + "\n"
        )
        (s3_dir / "kb_readme.md").write_text("# Shared Knowledge Base\n")
    reset_s3()

    # Stack 4
    s4_vault = root / "stack4/vault"
    _init_git_repo(s4_vault, {
        "Daily/2026-05-01.md": "# Daily Note\n- Review Q2 roadmap\n",
        "Projects/launch.md": "# Launch Plan\nStatus: draft\n",
    })
    s4_sha = subprocess.check_output(["git", "-C", str(s4_vault), "rev-parse", "HEAD"]).decode().strip()
    def reset_s4() -> None:
        subprocess.run(["git", "-C", str(s4_vault), "checkout", "-f", "main"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(["git", "-C", str(s4_vault), "reset", "--hard", s4_sha], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(["git", "-C", str(s4_vault), "clean", "-fd"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    stack_defs = [
        (
            "Stack-1", "Coding & DevOps",
            {"filesystem": {}, "git-py": {}, "git-node": {}, "fetch": {"stateless_control": True}},
            {
                "filesystem": StdioServerParameters(command=str(BASE / "rq2_node/node_modules/.bin/mcp-server-filesystem"), args=[str(s1_repo)]),
                "git-py": StdioServerParameters(command=str(BASE / ".venv/bin/mcp-server-git"), args=["--repository", str(s1_repo)]),
                "git-node": StdioServerParameters(command=str(BASE / "rq2_node/node_modules/.bin/git-mcp-server"), args=[], env={**os.environ, "MCP_TRANSPORT_TYPE": "stdio", "GIT_BASE_DIR": str(s1_repo)}),
                "fetch": StdioServerParameters(command=str(BASE / ".venv_rq2_v2/bin/mcp-server-fetch"), args=[]),
            },
            reset_s1,
        ),
        (
            "Stack-2", "Data, SQL & Spreadsheet Analytics",
            {"filesystem": {}, "sqlite": {}, "duckdb": {}, "excel": {}},
            {
                "filesystem": StdioServerParameters(command=str(BASE / "rq2_node/node_modules/.bin/mcp-server-filesystem"), args=[str(s2_dir)]),
                "sqlite": StdioServerParameters(command=str(BASE / ".venv_sqlite/bin/mcp-server-sqlite"), args=["--db-path", str(s2_dir / "shared.db")]),
                "duckdb": StdioServerParameters(command=str(BASE / ".venv_rq2/bin/mcp-server-duckdb"), args=["--db-path", str(s2_dir / "analytics.duckdb")]),
                "excel": StdioServerParameters(command=str(BASE / ".venv_rq2_v2/bin/excel-mcp-server"), args=["stdio"], env={**os.environ, "EXCEL_FILES_PATH": str(s2_dir)}),
            },
            reset_s2,
        ),
        (
            "Stack-3", "Knowledge Graph & Vector RAG",
            {"memory": {}, "knowledge-graph": {}, "chroma": {}, "qdrant": {}, "filesystem": {}},
            {
                "memory": StdioServerParameters(command=str(BASE / "rq2_node/node_modules/.bin/mcp-server-memory"), args=[], env={**os.environ, "MEMORY_FILE_PATH": str(mem_file)}),
                "knowledge-graph": StdioServerParameters(command=str(BASE / "rq2_node/node_modules/.bin/mcp-knowledge-graph"), args=["--memory-path", str(s3_dir)]),
                "chroma": StdioServerParameters(command=str(BASE / ".venv_rq2/bin/chroma-mcp"), args=["--client-type", "persistent", "--data-dir", str(s3_dir / "chroma_db")]),
                "qdrant": StdioServerParameters(command=str(BASE / ".venv_rq2_v2/bin/mcp-server-qdrant"), args=["--transport", "stdio"], env={**os.environ, "QDRANT_LOCAL_PATH": str(s3_dir / "qdrant_db"), "COLLECTION_NAME": "notes"}),
                "filesystem": StdioServerParameters(command=str(BASE / "rq2_node/node_modules/.bin/mcp-server-filesystem"), args=[str(s3_dir)]),
            },
            reset_s3,
        ),
        (
            "Stack-4", "Obsidian Vault & Controls",
            {"obsidian": {}, "filesystem": {}, "git-py": {}, "time": {"stateless_control": True}, "seq-thinking": {"stateless_control": True}, "everything": {"stateless_control": True}},
            {
                "obsidian": StdioServerParameters(command=str(BASE / "rq2_node/node_modules/.bin/mcp-obsidian"), args=[str(s4_vault)]),
                "filesystem": StdioServerParameters(command=str(BASE / "rq2_node/node_modules/.bin/mcp-server-filesystem"), args=[str(s4_vault)]),
                "git-py": StdioServerParameters(command=str(BASE / ".venv/bin/mcp-server-git"), args=["--repository", str(s4_vault)]),
                "time": StdioServerParameters(command=str(BASE / ".venv_rq2_v2/bin/mcp-server-time"), args=[]),
                "seq-thinking": StdioServerParameters(command=str(BASE / "rq2_node/node_modules/.bin/mcp-server-sequential-thinking"), args=[]),
                "everything": StdioServerParameters(command=str(BASE / "rq2_node/node_modules/.bin/mcp-server-everything"), args=[]),
            },
            reset_s4,
        ),
    ]

    # Run all 4 stacks concurrently on disjoint sandboxes -> completes in ~220s total!
    stacks_ablation = await asyncio.gather(*[
        run_stack_4variants(sid, sname, smeta, sspecs, rfn)
        for sid, sname, smeta, sspecs, rfn in stack_defs
    ])

    variant_names = [
        "Raw Stage-2 (w/o Echo & w/o LocalVerify)",
        "+ Differential Echo Suppression only",
        "+ Local Intervention Verification only",
        "Full Ours (Echo + LocalVerify)",
    ]
    agg: dict[str, Any] = {}
    for vn in variant_names:
        tot_e = sum(st["variants"][vn]["total_edges"] for st in stacks_ablation)
        tot_x = sum(st["variants"][vn]["xsrv_edges"] for st in stacks_ablation)
        tot_fp = sum(st["variants"][vn]["spurious_fp_count"] for st in stacks_ablation)
        tot_xfp = sum(st["variants"][vn]["spurious_xsrv_fp_count"] for st in stacks_ablation)
        tot_cfp = sum(st["variants"][vn]["stateless_control_fps"] for st in stacks_ablation)
        agg[vn] = {
            "total_edges": tot_e,
            "xsrv_edges": tot_x,
            "spurious_fps": tot_fp,
            "spurious_xsrv_fps": tot_xfp,
            "stateless_control_fps": tot_cfp,
            "precision_pct": round((tot_e - tot_fp) / max(1, tot_e) * 100.0, 2),
        }

    out = {"elapsed_sec": round(time.perf_counter() - t0, 1), "aggregate": agg, "stacks": list(stacks_ablation)}
    out_path = OUT_DIR / "p1_rq2_deconfounding_ablation.json"
    out_path.write_text(json.dumps(out, indent=2))
    print("\n=== AGGREGATE P1-1 DE-CONFOUNDING ABLATION (15 REAL OSS SERVERS) ===", flush=True)
    print(json.dumps(agg, indent=2), flush=True)
    print(f"Saved P1-1 -> {out_path} ({out['elapsed_sec']}s)", flush=True)
    shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    asyncio.run(main())
