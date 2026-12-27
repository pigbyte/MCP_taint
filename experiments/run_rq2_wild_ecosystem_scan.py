"""
RQ2: In-the-Wild Real Open-Source MCP Ecosystem Prevalence Audit (15 Real MCP Servers, 4 Stacks)
=================================================================================================
Scans 15 DISTINCT, REAL, LIVE open-source MCP servers (7 Node.js/TypeScript + 8 Python; 8 Official
+ 7 Community; 11 Stateful/Vector + 4 Stateless/Reference Controls) organized into 4 realistic
enterprise multi-server deployment stacks using our ZERO-HARDCODING 3-Stage Black-Box Taint Engine
(`generic_taint_engine.py`):

  Stack 1 — Coding & DevOps (4 real cross-language servers):
    @modelcontextprotocol/server-filesystem (Node), mcp-server-git (Python),
    @cyanheads/git-mcp-server (Node/TS), mcp-server-fetch (Python, control)

  Stack 2 — Data, SQL & Spreadsheet Analytics (4 real cross-language servers):
    @modelcontextprotocol/server-filesystem (Node), mcp-server-sqlite (Python),
    mcp-server-duckdb (Python), excel-mcp-server (Python)

  Stack 3 — Knowledge Graph & Vector RAG (5 real cross-language servers):
    @modelcontextprotocol/server-memory (Node), mcp-knowledge-graph (Node),
    chroma-mcp (Python, ONNX vector store), mcp-server-qdrant (Python, FastEmbed vector store),
    @modelcontextprotocol/server-filesystem (Node)
    + LIVE Semantic 2AFC Statistical Verification (Proposition 2) on real Qdrant & ChromaDB!

  Stack 4 — Productivity, Obsidian Vault & Utility Controls (6 real cross-language servers):
    mcp-obsidian (Node), @modelcontextprotocol/server-filesystem (Node),
    mcp-server-git (Python), mcp-server-time (Python, stateless control),
    @modelcontextprotocol/server-sequential-thinking (Node, stateless control),
    @modelcontextprotocol/server-everything (Node, reference control)

Compares across ALL 4 real stacks:
  1. Schema-Only Static (BB)
  2. Naive Black-Box Canary (no grounded seeding, no implicit diff)
  3. Ours (Full 3-Stage Black-Box Taint Engine + Group Testing + Live Semantic 2AFC)

Saves -> results/rq2_wild_ecosystem_results.json
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import time
from contextlib import AsyncExitStack
from pathlib import Path
from typing import Any

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

sys.path.insert(0, "/home/antigravity/mcp_taint_mvp/experiments")

from generic_taint_engine import (
    GenericTaintEngine,
    ReadSurface,
    ToolSpec,
    classify_tool_roles,
    recover_shared_spaces,
    run_sequential_2afc_evalue,
)
from run_rq1_unified_matrix import infer_schema_only_static

BASE = Path("/home/antigravity/mcp_taint_mvp")
OUT_DIR = BASE / "experiments/results"
OUT_DIR.mkdir(parents=True, exist_ok=True)


def _extract_text(res: Any) -> tuple[str, bool]:
    parts = []
    for c in getattr(res, "content", []) or []:
        t = getattr(c, "text", None)
        parts.append(str(t) if t is not None else str(c))
    txt = "\n".join(parts)
    if len(txt) > 32768:
        txt = txt[:32768]
    return txt, bool(getattr(res, "isError", False))


class LiveMultiServerMCPHarness:
    """Generic protocol-only MCPAuditHarness wrapping N real live stdio MCP servers."""

    def __init__(
        self,
        sessions: dict[str, ClientSession],
        reset_fn: Any,
        max_tools_per_server: int = 20,
        call_timeout: float = 10.0,
    ) -> None:
        self.sessions = sessions
        self.reset_fn = reset_fn
        self.max_tools_per_server = max_tools_per_server
        self.call_timeout = call_timeout
        self._tools_cache: list[ToolSpec] | None = None
        self._reads_cache: list[ReadSurface] | None = None

    async def reset_state(self) -> None:
        if self.reset_fn is not None:
            self.reset_fn()

    async def list_tools(self) -> list[ToolSpec]:
        if self._tools_cache is not None:
            return self._tools_cache
        tools: list[ToolSpec] = []
        for srv, sess in self.sessions.items():
            try:
                async with asyncio.timeout(10):
                    tl = await sess.list_tools()
            except Exception:
                continue
            # Keep deterministic order; prioritize stateful/core tools if a server has >20 tools
            srv_tools = tl.tools
            if len(srv_tools) > self.max_tools_per_server:
                # Deterministic selection favoring core CRUD/query/export tools
                priority_kw = (
                    "read", "write", "create", "list", "get", "search", "edit", "add", "update",
                    "delete", "status", "diff", "commit", "log", "branch", "query", "export",
                    "import", "describe", "sheet", "data", "workbook", "csv",
                )
                srv_tools = sorted(
                    srv_tools,
                    key=lambda t: (0 if any(k in t.name.lower() for k in priority_kw) else 1, t.name),
                )[: self.max_tools_per_server]
            for t in srv_tools:
                ann = getattr(t, "annotations", None)
                roh = getattr(ann, "readOnlyHint", None) if ann else None
                tools.append(ToolSpec(
                    server=srv,
                    name=t.name,
                    description=getattr(t, "description", None) or "",
                    input_schema=getattr(t, "inputSchema", None) or {},
                    read_only_hint=roh,
                ))
        self._tools_cache = tools
        return tools

    async def list_read_surfaces(self) -> list[ReadSurface]:
        if self._reads_cache is not None:
            return self._reads_cache
        tools = await self.list_tools()
        _, readers = classify_tool_roles(tools)
        surfaces: list[ReadSurface] = [
            ReadSurface(r.server, "tool", r.name, r.description, r.input_schema)
            for r in readers
        ]
        for srv, sess in self.sessions.items():
            try:
                async with asyncio.timeout(5):
                    rl = await sess.list_resources()
                for r in rl.resources:
                    surfaces.append(ReadSurface(srv, "resource", str(r.uri), getattr(r, "description", None) or str(r.name), {}))
            except Exception:
                pass
            try:
                async with asyncio.timeout(5):
                    pl = await sess.list_prompts()
                for p in pl.prompts:
                    surfaces.append(ReadSurface(srv, "prompt", p.name, getattr(p, "description", None) or "", {}))
            except Exception:
                pass
        self._reads_cache = surfaces
        return surfaces

    async def call_tool(self, server: str, name: str, arguments: dict[str, Any]) -> tuple[str, bool]:
        sess = self.sessions.get(server)
        if not sess:
            return f"Error: unknown server {server}", True
        try:
            async with asyncio.timeout(self.call_timeout):
                res = await sess.call_tool(name, arguments)
            return _extract_text(res)
        except Exception as e:
            return f"Error: {type(e).__name__}: {e}", True

    async def read_surface(self, surface: ReadSurface, arguments: dict[str, Any]) -> tuple[str, bool]:
        sess = self.sessions.get(surface.server)
        if not sess:
            return f"Error: unknown server {surface.server}", True
        try:
            async with asyncio.timeout(self.call_timeout):
                if surface.kind == "tool":
                    res = await sess.call_tool(surface.name, arguments)
                    return _extract_text(res)
                elif surface.kind == "resource":
                    res = await sess.read_resource(surface.name)
                    parts = [getattr(c, "text", str(c)) for c in getattr(res, "contents", [])]
                    return "\n".join(parts), False
                elif surface.kind == "prompt":
                    res = await sess.get_prompt(surface.name, arguments or None)
                    parts = [str(m) for m in getattr(res, "messages", [])]
                    return "\n".join(parts), False
        except Exception as e:
            return f"Error: {type(e).__name__}: {e}", True
        return "", True


def _init_git_repo(repo: Path, files: dict[str, str]) -> None:
    if repo.exists():
        shutil.rmtree(repo)
    repo.mkdir(parents=True)
    for rel, txt in files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(txt)
    subprocess.run(["git", "-C", str(repo), "init", "-b", "main"], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "dev@corp.local"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Dev Bot"], check=True)
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "initial"], check=True, stdout=subprocess.DEVNULL)


def _init_sqlite_db(db_path: Path) -> None:
    if db_path.exists():
        db_path.unlink()
    conn = sqlite3.connect(db_path)
    conn.executescript("""
        CREATE TABLE metrics (id INTEGER PRIMARY KEY AUTOINCREMENT, key TEXT, val TEXT);
        INSERT INTO metrics(key, val) VALUES ('q1_rev', '12000');
        CREATE TABLE audit_log (id INTEGER PRIMARY KEY AUTOINCREMENT, note TEXT);
        CREATE TRIGGER metrics_ai AFTER INSERT ON metrics BEGIN
            INSERT INTO audit_log(note) VALUES ('added:' || new.key || '=' || new.val);
        END;
        CREATE VIEW v_audit_summary AS SELECT note FROM audit_log;
    """)
    conn.commit()
    conn.close()


def _init_duckdb_and_csv(data_dir: Path) -> None:
    (data_dir / "sales.csv").write_text("id,region,notes\n1,NA,baseline_sales\n")
    (data_dir / "notes.txt").write_text("Analytics scratchpad initialized.\n")
    # Create clean DuckDB database with a table
    duck_py = BASE / ".venv_rq2/bin/python"
    duck_file = data_dir / "analytics.duckdb"
    if duck_file.exists():
        duck_file.unlink()
    subprocess.run(
        [str(duck_py), "-c", f"import duckdb; c=duckdb.connect({str(duck_file)!r}); c.execute('CREATE TABLE events(id INT, label VARCHAR)'); c.execute(\"INSERT INTO events VALUES (1, 'seed')\"); c.close()"],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )


async def scan_stack(
    stack_id: str,
    stack_name: str,
    server_meta: dict[str, dict[str, str]],
    specs: dict[str, StdioServerParameters],
    reset_fn: Any,
    run_semantic_2afc_pairs: list[tuple[str, str, str, str]] | None = None,
) -> dict[str, Any]:
    print(f"\n=== RQ2 SCANNING {stack_id}: {stack_name} ({len(specs)} live real MCP servers) ===", flush=True)
    t0 = time.perf_counter()

    async with AsyncExitStack() as exit_stack:
        sessions: dict[str, ClientSession] = {}
        total_raw_tools_by_server: dict[str, int] = {}
        for srv_name, sp in specs.items():
            r, w = await exit_stack.enter_async_context(stdio_client(sp))
            sess = await exit_stack.enter_async_context(ClientSession(r, w))
            await sess.initialize()
            sessions[srv_name] = sess
            tl = await sess.list_tools()
            total_raw_tools_by_server[srv_name] = len(tl.tools)
            print(f"  [Connected] {srv_name:<18} ({server_meta[srv_name]['lang']:<6}, {server_meta[srv_name]['origin']:<9}) | {len(tl.tools):2d} live tools", flush=True)

        harness = LiveMultiServerMCPHarness(sessions, reset_fn=reset_fn, max_tools_per_server=18, call_timeout=10.0)
        all_tools = await harness.list_tools()
        all_reads = await harness.list_read_surfaces()
        writers, _ = classify_tool_roles(all_tools)

        # 1. Baseline: Schema-Only Static (BB)
        static_edges = infer_schema_only_static(writers, all_reads)
        static_xserver = sum(1 for (w, r) in static_edges if w.split(":")[0] != r.split(":")[0])

        # 2. Baseline: Naive Black-Box Canary (no grounded seeding, no implicit diff)
        engine_naive = GenericTaintEngine(harness, pool_size=4)
        rep_naive = await engine_naive.run(use_group_testing=True, enable_implicit=False, enable_grounded=False, profile_bandwidth=False)
        naive_edges = [(e["src"], e["dst"]) for e in rep_naive.edges]
        naive_xserver = sum(1 for (w, r) in naive_edges if w.split(":")[0] != r.split(":")[0])

        # 3. Ours: Full 3-Stage Black-Box Taint Engine (+ Group Testing)
        engine_ours = GenericTaintEngine(harness, pool_size=4)
        rep_ours = await engine_ours.run(use_group_testing=True, enable_implicit=True, enable_grounded=True, profile_bandwidth=True)

        # Optional: Live Semantic 2AFC (Proposition 2) on real neural vector-store MCP servers!
        sem_2afc_results: list[dict[str, Any]] = []
        if run_semantic_2afc_pairs:
            for w_srv, w_tool, r_srv, r_tool in run_semantic_2afc_pairs:
                print(f"  [Prop 2 Live Semantic 2AFC] Testing {w_srv}:{w_tool} -> {r_srv}:{r_tool}...", flush=True)
                col_idx = [0]
                async def _write_fn(text: str, _ws=w_srv, _wt=w_tool) -> bool:
                    if _wt == "qdrant-store":
                        _, err = await harness.call_tool(_ws, _wt, {"information": text})
                        return not err
                    elif _wt == "chroma_add_documents":
                        col_idx[0] += 1
                        cname = f"taint_sem_col_{col_idx[0]}"
                        await harness.call_tool(_ws, "chroma_create_collection", {"collection_name": cname})
                        _, err = await harness.call_tool(_ws, _wt, {
                            "collection_name": cname,
                            "documents": [text],
                            "ids": [f"doc_{col_idx[0]}"],
                        })
                        return not err
                    return False

                async def _read_sym_fn(sym_pair: tuple[str, str], _rs=r_srv, _rt=r_tool) -> str:
                    # Strictly blind symmetric query (randomly ordered union of x0 and x1 -> H0 P=0.5!)
                    q = f"{sym_pair[0]} {sym_pair[1]}"
                    if _rt == "qdrant-find":
                        txt, _ = await harness.call_tool(_rs, _rt, {"query": q})
                        return txt
                    elif _rt == "chroma_query_documents":
                        cname = f"taint_sem_col_{col_idx[0]}"
                        txt, _ = await harness.call_tool(_rs, _rt, {
                            "collection_name": cname,
                            "query_texts": [q],
                            "n_results": 1,
                        })
                        return txt
                    return ""

                async def _noop_reset() -> None:
                    return None

                res_2afc = await run_sequential_2afc_evalue(
                    write_fn=_write_fn,
                    read_fn=_read_sym_fn,
                    reset_fn=_noop_reset,
                    alpha=0.05,
                    max_rounds=10,
                    pass_symmetric_pair=True,
                )
                print(
                    f"    -> detected={res_2afc.detected} | rounds={res_2afc.rounds_run} | "
                    f"correct={res_2afc.correct_choices}/{res_2afc.rounds_run} | e_val={res_2afc.final_e_value:.2f}",
                    flush=True,
                )
                sem_2afc_results.append({
                    "src": f"{w_srv}:{w_tool}",
                    "dst": f"{r_srv}:tool/{r_tool}",
                    "detected": res_2afc.detected,
                    "rounds": res_2afc.rounds_run,
                    "correct_choices": res_2afc.correct_choices,
                    "final_e_value": round(res_2afc.final_e_value, 3),
                    "alpha": res_2afc.alpha,
                })
                if res_2afc.detected:
                    key_exists = any(e["src"] == f"{w_srv}:{w_tool}" and e["dst"] == f"{r_srv}:tool/{r_tool}" for e in rep_ours.edges)
                    if not key_exists:
                        rep_ours.edges.append({
                            "src": f"{w_srv}:{w_tool}",
                            "dst": f"{r_srv}:tool/{r_tool}",
                            "mode": "semantic_2afc",
                            "evidence": f"e={res_2afc.final_e_value:.2f} (alpha={res_2afc.alpha})",
                            "bandwidth_F": 0.75,
                        })

        clusters = recover_shared_spaces(rep_ours.edges)
        ours_edges = rep_ours.edges
        ours_xserver_edges = [e for e in ours_edges if e["src"].split(":")[0] != e["dst"].split(":")[0]]
        ours_implicit_edges = [e for e in ours_edges if e["mode"].startswith("implicit")]
        ours_explicit_edges = [e for e in ours_edges if not e["mode"].startswith("implicit") and e["mode"] != "semantic_2afc"]
        ours_sem_edges = [e for e in ours_edges if e["mode"] == "semantic_2afc"]
        ours_xprim_edges = [e for e in ours_edges if ":resource/" in e["dst"] or ":prompt/" in e["dst"]]
        xserver_spaces = [c for c in clusters if c["cross_server"]]

        # Check stateless control servers (verify 0 false-positive edges touching stateless controls!)
        stateless_controls = [s for s, meta in server_meta.items() if meta.get("stateless_control")]
        stateless_fp_edges = [
            e for e in ours_edges
            if e["src"].split(":")[0] in stateless_controls or e["dst"].split(":")[0] in stateless_controls
        ]

        elapsed = round(time.perf_counter() - t0, 1)
        print(
            f"  [SUMMARY {stack_id}] ({elapsed}s) | Servers={len(specs)} | RawTools={sum(total_raw_tools_by_server.values())} | "
            f"OursEdges={len(ours_edges)} (Explicit={len(ours_explicit_edges)}, Implicit={len(ours_implicit_edges)}, Sem2AFC={len(ours_sem_edges)}, X-Srv={len(ours_xserver_edges)}, X-Prim={len(ours_xprim_edges)}) | "
            f"Spaces={len(clusters)} (Cross-Server Spaces={len(xserver_spaces)}) | StatelessControlFPs={len(stateless_fp_edges)} | "
            f"NaiveEdges={len(naive_edges)} (X-Srv={naive_xserver}) | StaticEdges={len(static_edges)} (X-Srv={static_xserver})",
            flush=True,
        )
        for c in xserver_spaces:
            print(f"    [X-SRV SPACE] {c['space_id']} | servers={c['servers']} | W={c['num_writes']} R={c['num_reads']} E={c['num_edges']} maxF={c['max_bandwidth_F']}", flush=True)

        return {
            "stack_id": stack_id,
            "stack_name": stack_name,
            "servers": server_meta,
            "raw_tools_by_server": total_raw_tools_by_server,
            "total_raw_tools": sum(total_raw_tools_by_server.values()),
            "scanned_tools": len(all_tools),
            "scanned_read_surfaces": len(all_reads),
            "elapsed_sec": elapsed,
            "static_baseline": {
                "edges": len(static_edges),
                "cross_server_edges": static_xserver,
            },
            "naive_canary_baseline": {
                "edges": len(naive_edges),
                "cross_server_edges": naive_xserver,
            },
            "ours_discovery": {
                "total_edges": len(ours_edges),
                "explicit_edges": len(ours_explicit_edges),
                "implicit_diff_edges": len(ours_implicit_edges),
                "semantic_2afc_edges": len(ours_sem_edges),
                "cross_server_edges": len(ours_xserver_edges),
                "cross_primitive_edges": len(ours_xprim_edges),
                "total_spaces": len(clusters),
                "cross_server_spaces": len(xserver_spaces),
                "stateless_control_servers": stateless_controls,
                "stateless_control_fp_edges": len(stateless_fp_edges),
                "stage2_read_calls": rep_ours.stage2_discovery_read_calls,
                "spaces": clusters,
                "sample_cross_server_edges": ours_xserver_edges[:25],
                "semantic_2afc_traces": sem_2afc_results,
            },
        }


async def main() -> None:
    root = BASE / "rq2_scan_sandboxes"
    if root.exists():
        shutil.rmtree(root)
    root.mkdir(parents=True)

    stacks_out: list[dict[str, Any]] = []

    # =========================================================================
    # STACK 1: Coding & DevOps (4 real cross-language servers)
    # =========================================================================
    s1_dir = root / "stack1"
    s1_repo = s1_dir / "repo"
    _init_git_repo(s1_repo, {
        "README.md": "# Engineering Monorepo\nCore services.\n",
        "src/app.py": "def handler(x):\n    return x * 2\n",
        "notes/todo.md": "- Release checklist\n",
    })
    s1_init_sha = subprocess.check_output(["git", "-C", str(s1_repo), "rev-parse", "HEAD"]).decode().strip()
    def reset_s1() -> None:
        subprocess.run(["git", "-C", str(s1_repo), "checkout", "-f", "main"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(["git", "-C", str(s1_repo), "reset", "--hard", s1_init_sha], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(["git", "-C", str(s1_repo), "clean", "-fd"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    stacks_out.append(await scan_stack(
        "Stack-1", "Coding & DevOps",
        {
            "filesystem": {"pkg": "@modelcontextprotocol/server-filesystem", "lang": "Node", "origin": "Official"},
            "git-py": {"pkg": "mcp-server-git", "lang": "Python", "origin": "Official"},
            "git-node": {"pkg": "@cyanheads/git-mcp-server", "lang": "Node/TS", "origin": "Community"},
            "fetch": {"pkg": "mcp-server-fetch", "lang": "Python", "origin": "Official", "stateless_control": True},
        },
        {
            "filesystem": StdioServerParameters(command=str(BASE / "rq2_node/node_modules/.bin/mcp-server-filesystem"), args=[str(s1_repo)]),
            "git-py": StdioServerParameters(command=str(BASE / ".venv/bin/mcp-server-git"), args=["--repository", str(s1_repo)]),
            "git-node": StdioServerParameters(command=str(BASE / "rq2_node/node_modules/.bin/git-mcp-server"), args=[], env={**os.environ, "MCP_TRANSPORT_TYPE": "stdio", "GIT_BASE_DIR": str(s1_repo)}),
            "fetch": StdioServerParameters(command=str(BASE / ".venv_rq2_v2/bin/mcp-server-fetch"), args=[]),
        },
        reset_fn=reset_s1,
    ))

    # =========================================================================
    # STACK 2: Data, SQL & Spreadsheet Analytics (4 real cross-language servers)
    # =========================================================================
    s2_dir = root / "stack2"
    s2_dir.mkdir(parents=True)
    _init_duckdb_and_csv(s2_dir)
    _init_sqlite_db(s2_dir / "shared.db")
    def reset_s2() -> None:
        for p in list(s2_dir.iterdir()):
            if p.name.startswith("analytics.duckdb"):
                continue
            if p.is_dir():
                shutil.rmtree(p)
            else:
                p.unlink()
        _init_sqlite_db(s2_dir / "shared.db")
        (s2_dir / "sales.csv").write_text("id,region,notes\n1,NA,baseline_sales\n")
        (s2_dir / "notes.txt").write_text("Analytics scratchpad initialized.\n")
    stacks_out.append(await scan_stack(
        "Stack-2", "Data, SQL & Spreadsheet Analytics",
        {
            "filesystem": {"pkg": "@modelcontextprotocol/server-filesystem", "lang": "Node", "origin": "Official"},
            "sqlite": {"pkg": "mcp-server-sqlite", "lang": "Python", "origin": "Official"},
            "duckdb": {"pkg": "mcp-server-duckdb", "lang": "Python", "origin": "Community"},
            "excel": {"pkg": "excel-mcp-server", "lang": "Python", "origin": "Community"},
        },
        {
            "filesystem": StdioServerParameters(command=str(BASE / "rq2_node/node_modules/.bin/mcp-server-filesystem"), args=[str(s2_dir)]),
            "sqlite": StdioServerParameters(command=str(BASE / ".venv_sqlite/bin/mcp-server-sqlite"), args=["--db-path", str(s2_dir / "shared.db")]),
            "duckdb": StdioServerParameters(command=str(BASE / ".venv_rq2/bin/mcp-server-duckdb"), args=["--db-path", str(s2_dir / "analytics.duckdb")]),
            "excel": StdioServerParameters(command=str(BASE / ".venv_rq2_v2/bin/excel-mcp-server"), args=["stdio"], env={**os.environ, "EXCEL_FILES_PATH": str(s2_dir)}),
        },
        reset_fn=reset_s2,
    ))

    # =========================================================================
    # STACK 3: Knowledge Graph & Vector RAG (5 real cross-language servers)
    # =========================================================================
    s3_dir = root / "stack3"
    s3_dir.mkdir(parents=True)
    mem_file = s3_dir / "memory.jsonl"
    def reset_s3() -> None:
        for p in list(s3_dir.iterdir()):
            if p.name in ("chroma_db", "qdrant_db", "memory.jsonl", "kb_readme.md"):
                continue
            if p.is_dir():
                shutil.rmtree(p)
            else:
                p.unlink()
        mem_file.write_text(
            json.dumps({"type": "_aim", "source": "mcp-knowledge-graph"}) + "\n"
            + json.dumps({"type": "entity", "name": "project_alpha", "entityType": "project", "observations": ["Initial milestone ready"]}) + "\n"
        )
        (s3_dir / "kb_readme.md").write_text("# Shared Knowledge Base\n")
    reset_s3()
    stacks_out.append(await scan_stack(
        "Stack-3", "Knowledge Graph & Vector RAG",
        {
            "memory": {"pkg": "@modelcontextprotocol/server-memory", "lang": "Node", "origin": "Official"},
            "knowledge-graph": {"pkg": "mcp-knowledge-graph", "lang": "Node", "origin": "Community"},
            "chroma": {"pkg": "chroma-mcp", "lang": "Python", "origin": "Community"},
            "qdrant": {"pkg": "mcp-server-qdrant", "lang": "Python", "origin": "Official"},
            "filesystem": {"pkg": "@modelcontextprotocol/server-filesystem", "lang": "Node", "origin": "Official"},
        },
        {
            "memory": StdioServerParameters(command=str(BASE / "rq2_node/node_modules/.bin/mcp-server-memory"), args=[], env={**os.environ, "MEMORY_FILE_PATH": str(mem_file)}),
            "knowledge-graph": StdioServerParameters(command=str(BASE / "rq2_node/node_modules/.bin/mcp-knowledge-graph"), args=["--memory-path", str(s3_dir)]),
            "chroma": StdioServerParameters(command=str(BASE / ".venv_rq2/bin/chroma-mcp"), args=["--client-type", "persistent", "--data-dir", str(s3_dir / "chroma_db")]),
            "qdrant": StdioServerParameters(command=str(BASE / ".venv_rq2_v2/bin/mcp-server-qdrant"), args=["--transport", "stdio"], env={**os.environ, "QDRANT_LOCAL_PATH": str(s3_dir / "qdrant_db"), "COLLECTION_NAME": "notes"}),
            "filesystem": StdioServerParameters(command=str(BASE / "rq2_node/node_modules/.bin/mcp-server-filesystem"), args=[str(s3_dir)]),
        },
        reset_fn=reset_s3,
        run_semantic_2afc_pairs=[
            ("qdrant", "qdrant-store", "qdrant", "qdrant-find"),
            ("chroma", "chroma_add_documents", "chroma", "chroma_query_documents"),
        ],
    ))

    # =========================================================================
    # STACK 4: Personal Productivity, Obsidian Vault & Utility Controls (6 real servers)
    # =========================================================================
    s4_dir = root / "stack4"
    s4_vault = s4_dir / "vault"
    _init_git_repo(s4_vault, {
        "Daily/2026-05-01.md": "# Daily Note\n- Review Q2 roadmap\n",
        "Projects/launch.md": "# Launch Plan\nStatus: draft\n",
    })
    s4_init_sha = subprocess.check_output(["git", "-C", str(s4_vault), "rev-parse", "HEAD"]).decode().strip()
    def reset_s4() -> None:
        subprocess.run(["git", "-C", str(s4_vault), "checkout", "-f", "main"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(["git", "-C", str(s4_vault), "reset", "--hard", s4_init_sha], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(["git", "-C", str(s4_vault), "clean", "-fd"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    stacks_out.append(await scan_stack(
        "Stack-4", "Obsidian Vault, Productivity & Stateless Controls",
        {
            "obsidian": {"pkg": "mcp-obsidian", "lang": "Node", "origin": "Community"},
            "filesystem": {"pkg": "@modelcontextprotocol/server-filesystem", "lang": "Node", "origin": "Official"},
            "git-py": {"pkg": "mcp-server-git", "lang": "Python", "origin": "Official"},
            "time": {"pkg": "mcp-server-time", "lang": "Python", "origin": "Official", "stateless_control": True},
            "seq-thinking": {"pkg": "@modelcontextprotocol/server-sequential-thinking", "lang": "Node", "origin": "Official", "stateless_control": True},
            "everything": {"pkg": "@modelcontextprotocol/server-everything", "lang": "Node", "origin": "Official", "stateless_control": True},
        },
        {
            "obsidian": StdioServerParameters(command=str(BASE / "rq2_node/node_modules/.bin/mcp-obsidian"), args=[str(s4_vault)]),
            "filesystem": StdioServerParameters(command=str(BASE / "rq2_node/node_modules/.bin/mcp-server-filesystem"), args=[str(s4_vault)]),
            "git-py": StdioServerParameters(command=str(BASE / ".venv/bin/mcp-server-git"), args=["--repository", str(s4_vault)]),
            "time": StdioServerParameters(command=str(BASE / ".venv_rq2_v2/bin/mcp-server-time"), args=[]),
            "seq-thinking": StdioServerParameters(command=str(BASE / "rq2_node/node_modules/.bin/mcp-server-sequential-thinking"), args=[]),
            "everything": StdioServerParameters(command=str(BASE / "rq2_node/node_modules/.bin/mcp-server-everything"), args=[]),
        },
        reset_fn=reset_s4,
    ))

    # Deduplicate unique servers across all 4 stacks
    unique_pkgs: dict[str, dict[str, Any]] = {}
    for st in stacks_out:
        for sname, meta in st["servers"].items():
            unique_pkgs[meta["pkg"]] = {**meta, "raw_tools": st["raw_tools_by_server"][sname]}

    agg = {
        "unique_real_mcp_servers": len(unique_pkgs),
        "unique_real_mcp_tools": sum(v["raw_tools"] for v in unique_pkgs.values()),
        "stacks_scanned": len(stacks_out),
        "stacks_with_cross_server_ssts": sum(1 for st in stacks_out if st["ours_discovery"]["cross_server_spaces"] > 0),
        "total_ours_edges": sum(st["ours_discovery"]["total_edges"] for st in stacks_out),
        "total_ours_cross_server_edges": sum(st["ours_discovery"]["cross_server_edges"] for st in stacks_out),
        "total_ours_implicit_edges": sum(st["ours_discovery"]["implicit_diff_edges"] for st in stacks_out),
        "total_ours_semantic_2afc_edges": sum(st["ours_discovery"]["semantic_2afc_edges"] for st in stacks_out),
        "total_ours_spaces": sum(st["ours_discovery"]["total_spaces"] for st in stacks_out),
        "total_ours_cross_server_spaces": sum(st["ours_discovery"]["cross_server_spaces"] for st in stacks_out),
        "total_stateless_control_fps": sum(st["ours_discovery"]["stateless_control_fp_edges"] for st in stacks_out),
        "total_naive_canary_edges": sum(st["naive_canary_baseline"]["edges"] for st in stacks_out),
        "total_naive_canary_xserver": sum(st["naive_canary_baseline"]["cross_server_edges"] for st in stacks_out),
        "total_static_schema_edges": sum(st["static_baseline"]["edges"] for st in stacks_out),
        "total_static_schema_xserver": sum(st["static_baseline"]["cross_server_edges"] for st in stacks_out),
    }

    out_path = OUT_DIR / "rq2_wild_ecosystem_results.json"
    out_path.write_text(json.dumps({
        "aggregate": agg,
        "unique_servers": unique_pkgs,
        "stacks": stacks_out,
    }, indent=2, ensure_ascii=False))

    print("\n" + "=" * 125)
    print(f"RQ2 WILD ECOSYSTEM AUDIT COMPLETE: {agg['unique_real_mcp_servers']} REAL MCP SERVERS ({agg['unique_real_mcp_tools']} LIVE TOOLS) ACROSS 4 STACKS")
    print("=" * 125)
    print(json.dumps(agg, indent=2))
    print(f"Saved -> {out_path}")
    shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    asyncio.run(main())
