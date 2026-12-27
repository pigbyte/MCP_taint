"""
White-Box Static Source-Code Taint Baseline (Per-Server Repo Analysis)
======================================================================
Parses the actual installed Python & JS source code of the 4 official MCP servers
to simulate what single-repository static taint analysis (e.g. CodeQL / Semgrep / MCP-BiFlow)
can and cannot discover:
  - Mode 1 (Coarse-Store Static): links writers & readers sharing a server-level store
    (e.g., `fs`, `git.Repo`, `memoryFilePath`, `sqlite3.connect`, `db.insights`).
    Typical static over-approximation -> lower precision, still 0% cross-server recall.
  - Mode 2 (Fine-API Static): distinguishes sub-store APIs inside each single server repo
    (e.g., fs.writeFile vs fs.mkdir, repo.index vs repo.heads vs repo.iter_commits).
    Higher intra-server precision, still structurally blind to cross-server substrates
    (Node filesystem <-> Python git) and runtime DB triggers/views.
"""

import ast
import json
import re
from pathlib import Path

BASE = Path("/home/antigravity/mcp_taint_mvp")

SRC_FILES = {
    "filesystem": BASE / "node_servers/node_modules/@modelcontextprotocol/server-filesystem/dist/server.js",
    "memory": BASE / "node_servers/node_modules/@modelcontextprotocol/server-memory/dist/index.js",
    "git": BASE / ".venv/lib/python3.12/site-packages/mcp_server_git/server.py",
    "sqlite": BASE / ".venv_sqlite/lib/python3.12/site-packages/mcp_server_sqlite/server.py",
}


def analyze_js_server(path: Path, server_name: str):
    """Extract registered tool/resource handler bodies from JS source and match storage API sinks/sources."""
    code = path.read_text()
    handlers: dict[str, str] = {}

    # Extract server.registerTool("name", ..., handler) blocks
    matches = list(re.finditer(r'server\.registerTool\("([^"]+)"', code))
    for i, m in enumerate(matches):
        name = m.group(1)
        start = m.start()
        end = matches[i + 1].start() if i + 1 < len(matches) else len(code)
        handlers[f"{server_name}:tool/{name}"] = code[start:end]

    # Also include helper functions referenced by handlers (like readTextFileHandler or KnowledgeGraphManager methods)
    for m in re.finditer(r'server\.registerResource\("[^"]+",\s*([A-Z_]+|"[^"]+")', code):
        uri_expr = m.group(1).strip('"')
        if uri_expr == "RESOURCE_URI":
            u = re.search(r'const RESOURCE_URI\s*=\s*"([^"]+)"', code)
            uri = u.group(1) if u else uri_expr
        else:
            uri = uri_expr
        handlers[f"{server_name}:resource/{uri}"] = code[m.start():m.start() + 1200]

    # For memory server, inline KnowledgeGraphManager method bodies when called
    method_bodies = {}
    if server_name == "memory":
        mm = list(re.finditer(r'^\s{4}async (\w+)\([^)]*\)\s*\{', code, re.M))
        for i, m in enumerate(mm):
            end = mm[i + 1].start() if i + 1 < len(mm) else code.find("\n}", m.start())
            method_bodies[m.group(1)] = code[m.start():end]
        for k, body in list(handlers.items()):
            for mname, mbody in method_bodies.items():
                if f"knowledgeGraphManager.{mname}(" in body:
                    handlers[k] = body + "\n" + mbody

    # For filesystem, inline readTextFileHandler if referenced
    if server_name == "filesystem":
        m = re.search(r'const readTextFileHandler\s*=.*?(?=server\.registerTool)', code, re.S)
        if m:
            for k, body in list(handlers.items()):
                if "readTextFileHandler" in body:
                    handlers[k] = body + "\n" + m.group(0)

    return handlers


def analyze_python_server(path: Path, server_name: str):
    """Use Python AST to extract handler functions and their calls/attributes."""
    code = path.read_text()
    tree = ast.parse(code)
    func_src: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            seg = ast.get_source_segment(code, node) or ""
            func_src[node.name] = seg

    handlers: dict[str, str] = {}
    if server_name == "git":
        # Map git_* tool functions + prompt helpers directly from AST
        for fn, seg in func_src.items():
            if fn.startswith("git_") and fn != "git_stderr":
                handlers[f"git:tool/{fn}"] = seg
        if "commit_message_prompt" in func_src:
            handlers["git:prompt/git_commit_message"] = func_src["commit_message_prompt"] + "\n" + func_src.get("git_diff_staged", "")
        if "summarize_changes_prompt" in func_src:
            handlers["git:prompt/git_summarize_changes"] = (
                func_src["summarize_changes_prompt"]
                + "\n" + func_src.get("git_status", "")
                + "\n" + func_src.get("git_diff_staged", "")
                + "\n" + func_src.get("git_diff_unstaged", "")
                + "\n" + func_src.get("git_diff", "")
            )
    elif server_name == "sqlite":
        # Extract branches inside handle_call_tool & handle_read_resource from AST
        call_src = func_src.get("handle_call_tool", "")
        for tname in ("read_query", "write_query", "create_table", "list_tables", "describe_table", "append_insight"):
            m = re.search(rf'(?:if|elif) name == "{tname}":(.*?)(?=\n\s*(?:elif|else:|if not arguments|except ))', call_src, re.S)
            if m:
                handlers[f"sqlite:tool/{tname}"] = m.group(1)
        if "handle_read_resource" in func_src:
            handlers["sqlite:resource/memo://insights"] = func_src["handle_read_resource"] + "\n" + func_src.get("_synthesize_memo", "")
    return handlers


def infer_static_edges(mode: str = "coarse") -> set[tuple[str, str]]:
    """
    Infer (write_tool -> read_surface) edges purely from per-server source code AST/API patterns.
    Note: Because each server is a separate codebase in a separate language, single-repo static
    analysis CANNOT infer cross-server substrate flows (filesystem <-> git).
    """
    all_handlers: dict[str, dict[str, str]] = {
        "filesystem": analyze_js_server(SRC_FILES["filesystem"], "filesystem"),
        "memory": analyze_js_server(SRC_FILES["memory"], "memory"),
        "git": analyze_python_server(SRC_FILES["git"], "git"),
        "sqlite": analyze_python_server(SRC_FILES["sqlite"], "sqlite"),
    }

    edges: set[tuple[str, str]] = set()

    for srv, hmap in all_handlers.items():
        writes_stores: dict[str, set[str]] = {}
        reads_stores: dict[str, set[str]] = {}

        for ep, body in hmap.items():
            w_st, r_st = set(), set()

            if srv == "filesystem":
                if mode == "coarse":
                    if any(tok in body for tok in ("writeFileContent", "applyFileEdits", "fs.mkdir", "moveFile")):
                        w_st.add("FS_ALL")
                    if any(tok in body for tok in ("readFileContent", "readFileAsBase64Stream", "fs.readdir", "searchFilesWithValidation", "getFileStats")):
                        r_st.add("FS_ALL")
                else:
                    if any(tok in body for tok in ("writeFileContent", "applyFileEdits", "moveFile")):
                        w_st.add("FS_CONTENT")
                        w_st.add("FS_STATS")
                    if any(tok in body for tok in ("writeFileContent", "fs.mkdir", "moveFile")):
                        w_st.add("FS_NAMES")
                        w_st.add("FS_STATS")
                    if any(tok in body for tok in ("readFileContent", "readFileAsBase64Stream")):
                        r_st.add("FS_CONTENT")
                    if any(tok in body for tok in ("fs.readdir", "searchFilesWithValidation")):
                        r_st.add("FS_NAMES")
                    if any(tok in body for tok in ("fs.stat", "getFileStats")):
                        r_st.add("FS_STATS")

            elif srv == "memory":
                # All memory writes call saveGraph(); all reads call loadGraph()
                if "saveGraph(" in body:
                    w_st.add("MEM_GRAPH")
                if "loadGraph(" in body or "readGraph(" in body:
                    r_st.add("MEM_GRAPH")

            elif srv == "sqlite":
                if "db.insights.append" in body:
                    w_st.add("MEM_INSIGHTS")
                if "_synthesize_memo" in body or "self.insights" in body:
                    r_st.add("MEM_INSIGHTS")
                if "_execute_query" in body and any(k in ep for k in ("write_query", "create_table")):
                    w_st.add("SQLITE_DB")
                if "_execute_query" in body and any(k in ep for k in ("read_query", "list_tables", "describe_table")):
                    r_st.add("SQLITE_DB")

            elif srv == "git":
                if mode == "coarse":
                    if any(tok in body for tok in ("index.commit", "git.add", "index.reset", "read_tree", "create_head", "git.checkout", "git.merge")):
                        w_st.add("GIT_REPO")
                    if any(tok in body for tok in ('"status"', '"diff"', "iter_commits", "git.show", "repo.heads", "repo.remotes", "git_diff_staged", "git_diff_unstaged")):
                        r_st.add("GIT_REPO")
                else:
                    if any(tok in body for tok in ("git.add", "index.reset", "read_tree")):
                        w_st.add("GIT_INDEX")
                    if "index.commit" in body:
                        w_st.update(["GIT_COMMITS", "GIT_INDEX"])
                    if "create_head" in body:
                        w_st.add("GIT_REFS")
                    if "git.checkout" in body:
                        w_st.update(["GIT_REFS", "GIT_HEAD"])
                    if "git.merge" in body:
                        w_st.update(["GIT_COMMITS", "GIT_HEAD"])

                    if '"status"' in body:
                        r_st.update(["GIT_INDEX", "GIT_HEAD", "GIT_COMMITS"])
                    if '"diff"' in body or "git_diff" in body:
                        r_st.update(["GIT_INDEX", "GIT_COMMITS", "GIT_HEAD"])
                    if "iter_commits" in body or "git.show" in body or "repo.commit(" in body:
                        r_st.update(["GIT_COMMITS", "GIT_HEAD"])
                    if "repo.heads" in body or "git.branch" in body or '"branch"' in body:
                        r_st.add("GIT_REFS")
                    if "repo.remotes" in body or '"remote"' in body:
                        r_st.add("GIT_REMOTES")

            if w_st and ep.startswith(f"{srv}:tool/"):
                writes_stores[ep.replace(":tool/", ":")] = w_st
            if r_st:
                reads_stores[ep] = r_st

        for w_ep, wst in writes_stores.items():
            for r_ep, rst in reads_stores.items():
                if wst & rst:
                    edges.add((w_ep, r_ep))

    return edges


if __name__ == "__main__":
    coarse = infer_static_edges("coarse")
    fine = infer_static_edges("fine")
    out = {
        "coarse_edges": sorted([list(x) for x in coarse]),
        "fine_edges": sorted([list(x) for x in fine]),
    }
    (BASE / "whitebox_static_report.json").write_text(json.dumps(out, indent=2))
    print(f"White-Box Static (Coarse Store): {len(coarse)} edges")
    print(f"White-Box Static (Fine Sub-Store): {len(fine)} edges")
