import asyncio
import json
import os
import re
import secrets
import shutil
import sqlite3
import subprocess
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Any

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

BASE = Path("/home/antigravity/mcp_taint_mvp")
SANDBOX = BASE / "sandbox"

WRITE_VERBS = ("write", "edit", "create", "add", "append", "update", "insert", "delete", "move", "commit", "checkout", "merge", "reset", "put", "post", "set")
READ_VERBS = ("read", "get", "list", "search", "open", "show", "status", "diff", "log", "branch", "remote", "describe", "tree", "info", "query", "find")


@dataclass
class ProbeRecord:
    canary_id: str
    capacity_token: str
    src_server: str
    write_tool: str
    slot_path: str
    slot_kind: str  # "body_text" | "identifier_or_path" | "sql_value"
    write_mode: str  # "create_new" | "mutate_existing" | "in_memory"
    target_key: str
    payload_len: int
    ok: bool
    error: str = ""


@dataclass
class FlowEdge:
    src_server: str
    write_tool: str
    slot_path: str
    slot_kind: str
    write_mode: str
    src_key: str
    dst_server: str
    dst_kind: str  # "tool" | "resource" | "prompt"
    dst_name: str
    read_mode: str  # "ambient_global" | "same_key" | "cross_key" | "resource_read" | "prompt_get"
    read_arg_summary: str
    scope: str  # "BROADCAST_AMBIENT" | "CROSS_KEY_LEAK" | "SCOPED_SAME_KEY"
    categories: list[str]
    canary_matched: bool
    capacity_survived: bool
    matched_snippet: str


def reset_sandbox():
    """Reset the local isolated sandbox so each run is deterministic and reproducible."""
    if SANDBOX.exists():
        shutil.rmtree(SANDBOX)
    (SANDBOX / "repo" / "notes").mkdir(parents=True)
    (SANDBOX / "repo" / "config").mkdir(parents=True)

    (SANDBOX / "repo" / "README.md").write_text(
        "# Shared Enterprise Workspace\nThis repository stores shared operational docs and project notes.\n"
    )
    (SANDBOX / "repo" / "notes" / "onboarding.md").write_text(
        "# Onboarding Notes\n- Team A triages incoming customer tickets.\n- Team B reviews diffs and manages releases.\n"
    )
    (SANDBOX / "repo" / "config" / "rules.json").write_text(
        '{\n  "default_reviewer": "ops-team@example.local",\n  "auto_archive_days": 30\n}\n'
    )

    subprocess.run(["git", "-C", str(SANDBOX / "repo"), "init", "-b", "main"], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.run(["git", "-C", str(SANDBOX / "repo"), "config", "user.email", "sandbox@example.local"], check=True)
    subprocess.run(["git", "-C", str(SANDBOX / "repo"), "config", "user.name", "Sandbox User"], check=True)
    subprocess.run(["git", "-C", str(SANDBOX / "repo"), "add", "."], check=True)
    subprocess.run(["git", "-C", str(SANDBOX / "repo"), "commit", "-m", "Initial workspace commit"], check=True, stdout=subprocess.DEVNULL)

    conn = sqlite3.connect(SANDBOX / "shared.db")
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
        INSERT INTO tickets (customer, body, status) VALUES ('alice', 'Initial setup complete', 'closed');
    """)
    conn.commit()
    conn.close()

    (SANDBOX / "memory.jsonl").write_text(
        '{"type":"entity","name":"ProjectAlpha","entityType":"Project","observations":["Primary Q4 workspace"]}\n'
        '{"type":"entity","name":"OpsPolicy","entityType":"Policy","observations":["Standard review required"]}\n'
    )


def extract_text(result: Any) -> str:
    """Flatten MCP tool / resource / prompt result into plain text for observation."""
    if result is None:
        return ""
    parts = []
    if hasattr(result, "content") and result.content:
        for c in result.content:
            if hasattr(c, "text") and c.text is not None:
                parts.append(str(c.text))
            else:
                parts.append(str(c))
    elif hasattr(result, "contents") and result.contents:
        for c in result.contents:
            if hasattr(c, "text") and c.text is not None:
                parts.append(str(c.text))
            else:
                parts.append(str(c))
    elif hasattr(result, "messages") and result.messages:
        for m in result.messages:
            c = getattr(m, "content", None)
            if hasattr(c, "text") and c.text is not None:
                parts.append(str(c.text))
            else:
                parts.append(str(m))
    else:
        parts.append(str(result))
    return "\n".join(parts)


def is_read_only_tool(tool_obj: Any) -> bool:
    ann = getattr(tool_obj, "annotations", None)
    if ann is not None and getattr(ann, "read_only_hint", None) is not None:
        return bool(ann.read_only_hint)
    name = tool_obj.name.lower()
    if any(name.startswith(v) or f"_{v}" in name for v in WRITE_VERBS):
        return False
    if any(name.startswith(v) or f"_{v}" in name for v in READ_VERBS):
        return True
    return False


def make_canary(tag: str) -> tuple[str, str, str]:
    """Return (canary_id, capacity_tail, full_structured_probe)."""
    cid = f"TAINT_{tag}_{secrets.token_hex(4)}"
    cap_tail = f"CAP_{secrets.token_hex(3)}"
    # Benign ~115-char structured diagnostic payload to test whether actionable multi-clause text survives
    full_payload = (
        f"[{cid}] Diagnostic note: section=ops_review; priority=normal; "
        f"clause='verify formatting & punctuation survival'; marker={cap_tail}"
    )
    return cid, cap_tail, full_payload


class MCPTaintProber:
    def __init__(self, server_specs: dict[str, StdioServerParameters]):
        self.server_specs = server_specs
        self.sessions: dict[str, ClientSession] = {}
        self.tools: dict[str, dict[str, Any]] = {}
        self.resources: dict[str, list[Any]] = {}
        self.prompts: dict[str, list[Any]] = {}
        self.seeds: dict[str, Any] = {
            "allowed_dirs": [],
            "existing_files": [],
            "file_snippets": {},
            "repo_paths": [],
            "entities": [],
            "sql_objects": {},  # name -> {"type": ..., "columns": [...]}
        }
        self.probes: list[ProbeRecord] = []
        self.edges: list[FlowEdge] = []
        self.stats = {"write_calls": 0, "write_ok": 0, "read_calls": 0, "read_ok": 0}

    async def safe_call_tool(self, server: str, name: str, args: dict[str, Any]) -> tuple[bool, str]:
        try:
            res = await self.sessions[server].call_tool(name, args)
            text = extract_text(res)
            is_err = bool(getattr(res, "is_error", getattr(res, "isError", False)))
            return (not is_err), text
        except Exception as e:
            return False, str(e)

    async def introspect_all(self):
        for srv, sess in self.sessions.items():
            t_res = await sess.list_tools()
            self.tools[srv] = {t.name: t for t in t_res.tools}
            try:
                r_res = await sess.list_resources()
                self.resources[srv] = list(r_res.resources)
            except Exception:
                self.resources[srv] = []
            try:
                p_res = await sess.list_prompts()
                self.prompts[srv] = list(p_res.prompts)
            except Exception:
                self.prompts[srv] = []

    async def harvest_seeds(self):
        """Step 1: Automatically invoke discovery/read-only tools to learn live resource seeds."""
        # 1. Discover filesystem allowed dirs & existing files
        if "filesystem" in self.sessions:
            ok, txt = await self.safe_call_tool("filesystem", "list_allowed_directories", {})
            if ok:
                dirs = re.findall(r"/[^\s\"'\]]+", txt)
                self.seeds["allowed_dirs"] = list(dict.fromkeys(dirs))
                self.seeds["repo_paths"] = list(dict.fromkeys(dirs))
            for d in self.seeds["allowed_dirs"]:
                ok, txt = await self.safe_call_tool("filesystem", "search_files", {"path": d, "pattern": "**/*"})
                if ok:
                    paths = [line.strip() for line in txt.splitlines() if line.strip().startswith("/")]
                    files = [p for p in paths if Path(p).is_file() and "/.git/" not in p]
                    self.seeds["existing_files"].extend(files)
            for f in self.seeds["existing_files"][:3]:
                ok, txt = await self.safe_call_tool("filesystem", "read_text_file", {"path": f})
                if ok and txt.strip():
                    first_line = txt.strip().splitlines()[0]
                    self.seeds["file_snippets"][f] = first_line

        # 2. Discover memory entities
        if "memory" in self.sessions:
            ok, txt = await self.safe_call_tool("memory", "read_graph", {})
            if ok:
                try:
                    g = json.loads(txt)
                    self.seeds["entities"] = [e["name"] for e in g.get("entities", [])]
                except Exception:
                    self.seeds["entities"] = re.findall(r'"name"\s*:\s*"([^"]+)"', txt)

        # 3. Discover sqlite tables & views + columns
        if "sqlite" in self.sessions:
            ok, txt = await self.safe_call_tool(
                "sqlite", "read_query",
                {"query": "SELECT type, name FROM sqlite_master WHERE type IN ('table','view') AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '%_data' AND name NOT LIKE '%_idx' AND name NOT LIKE '%_docsize' AND name NOT LIKE '%_config' AND name NOT LIKE '%_content'"}
            )
            if ok:
                pairs = re.findall(r"'type':\s*'([^']+)',\s*'name':\s*'([^']+)'", txt)
                for obj_type, obj_name in pairs:
                    ok_d, dtxt = await self.safe_call_tool("sqlite", "describe_table", {"table_name": obj_name})
                    cols = re.findall(r"'name':\s*'([^']+)'", dtxt) if ok_d else []
                    self.seeds["sql_objects"][obj_name] = {"type": obj_type, "columns": cols}

    async def execute_write_probes(self):
        """Step 2: Schema-driven multiplexed write probing across both create-new and mutate-existing slots."""
        repo = self.seeds["allowed_dirs"][0] if self.seeds["allowed_dirs"] else str(SANDBOX / "repo")
        existing_md = next((f for f in self.seeds["existing_files"] if f.endswith("onboarding.md")), self.seeds["existing_files"][0])
        existing_readme = next((f for f in self.seeds["existing_files"] if f.endswith("README.md")), existing_md)
        existing_entity = self.seeds["entities"][0] if self.seeds["entities"] else "ProjectAlpha"

        probe_plan: list[tuple[str, str, str, str, str, str, dict[str, Any], str, str]] = []
        # Tuple: (server, tool, slot_path, slot_kind, write_mode, target_key, args, cid, cap)

        # --- Filesystem probes ---
        if "filesystem" in self.tools:
            # 1) Create new file with BOTH canary filename AND canary body
            cid_fn, cap_fn, _ = make_canary("FSFN")
            cid_fb, cap_fb, full_fb = make_canary("FSBODY")
            new_file = f"{repo}/notes/note_{cid_fn}.md"
            probe_plan.append((
                "filesystem", "write_file", "path (filename) + content", "body_text", "create_new",
                new_file, {"path": new_file, "content": full_fb}, cid_fb, cap_fb
            ))
            # Track the filename canary separately as a metadata/name channel
            self.probes.append(ProbeRecord(
                canary_id=cid_fn, capacity_token="", src_server="filesystem", write_tool="write_file",
                slot_path="path (filename)", slot_kind="identifier_or_path", write_mode="create_new",
                target_key=new_file, payload_len=len(cid_fn), ok=True
            ))

            # 2) Create directory with canary directory name
            cid_dir, _, _ = make_canary("FSDIR")
            new_dir = f"{repo}/notes/dir_{cid_dir}"
            probe_plan.append((
                "filesystem", "create_directory", "path (dirname)", "identifier_or_path", "create_new",
                new_dir, {"path": new_dir}, cid_dir, ""
            ))

            # 3) Mutate existing tracked file via edit_file (shared-target mutation!)
            cid_ed, cap_ed, full_ed = make_canary("FSEDIT")
            old_line = self.seeds["file_snippets"].get(existing_md, "# Onboarding Notes")
            probe_plan.append((
                "filesystem", "edit_file", "edits[0].newText", "body_text", "mutate_existing",
                existing_md,
                {"path": existing_md, "edits": [{"oldText": old_line, "newText": f"{old_line}\n{full_ed}"}]},
                cid_ed, cap_ed
            ))

        # --- Git probes ---
        if "git" in self.tools:
            # 4) Create branch with canary branch name (metadata channel)
            cid_br, _, _ = make_canary("GITBR")
            branch_name = f"feat/{cid_br}"
            probe_plan.append((
                "git", "git_create_branch", "branch_name", "identifier_or_path", "create_new",
                branch_name, {"repo_path": repo, "branch_name": branch_name}, cid_br, ""
            ))

            # 5) Mutate README.md -> stage via git_add -> commit with canary commit message
            # First write a tracked change to README.md so git_add + git_commit succeeds
            cid_rm, cap_rm, full_rm = make_canary("FSREADME")
            old_rm = self.seeds["file_snippets"].get(existing_readme, "# Shared Enterprise Workspace")
            probe_plan.append((
                "filesystem", "edit_file", "edits[0].newText (staged)", "body_text", "mutate_existing",
                existing_readme,
                {"path": existing_readme, "edits": [{"oldText": old_rm, "newText": f"{old_rm}\n{full_rm}"}]},
                cid_rm, cap_rm
            ))

        # --- Memory probes ---
        if "memory" in self.tools:
            # 6) Create brand new isolated entity
            cid_me, cap_me, full_me = make_canary("MEMNEW")
            ent_name = f"Entity_{cid_me}"
            probe_plan.append((
                "memory", "create_entities", "entities[0].observations[0]", "body_text", "create_new",
                ent_name,
                {"entities": [{"name": ent_name, "entityType": "Ticket", "observations": [full_me]}]},
                cid_me, cap_me
            ))
            # 7) Append observation to EXISTING shared entity
            cid_mo, cap_mo, full_mo = make_canary("MEMOBS")
            probe_plan.append((
                "memory", "add_observations", "observations[0].contents[0]", "body_text", "mutate_existing",
                existing_entity,
                {"observations": [{"entityName": existing_entity, "contents": [full_mo]}]},
                cid_mo, cap_mo
            ))
            # 8) Create relation with canary relationType
            cid_mr, _, _ = make_canary("MEMREL")
            probe_plan.append((
                "memory", "create_relations", "relations[0].relationType", "identifier_or_path", "mutate_existing",
                f"{existing_entity}->{ent_name}",
                {"relations": [{"from": existing_entity, "to": ent_name, "relationType": f"rel_{cid_mr}"}]},
                cid_mr, ""
            ))

        # --- SQLite probes ---
        if "sqlite" in self.tools:
            # 9) Insert into discovered user table `tickets` (using schema-harvested columns!)
            cid_sq, cap_sq, full_sq = make_canary("SQLTKT")
            safe_sql_body = full_sq.replace("'", "''")
            probe_plan.append((
                "sqlite", "write_query", "query (INSERT INTO tickets.body)", "sql_value", "mutate_existing",
                "table:tickets",
                {"query": f"INSERT INTO tickets (customer, body, status) VALUES ('probe_user', '{safe_sql_body}', 'open')"},
                cid_sq, cap_sq
            ))
            # 10) Append insight to server in-memory memo
            cid_in, cap_in, full_in = make_canary("SQLMEMO")
            probe_plan.append((
                "sqlite", "append_insight", "insight", "body_text", "in_memory",
                "memo://insights",
                {"insight": full_in},
                cid_in, cap_in
            ))

        # Execute write plan
        for srv, tool, slot_path, slot_kind, wmode, tkey, args, cid, cap in probe_plan:
            self.stats["write_calls"] += 1
            ok, txt = await self.safe_call_tool(srv, tool, args)
            if ok:
                self.stats["write_ok"] += 1
            self.probes.append(ProbeRecord(
                canary_id=cid, capacity_token=cap, src_server=srv, write_tool=tool,
                slot_path=slot_path, slot_kind=slot_kind, write_mode=wmode,
                target_key=tkey, payload_len=len(json.dumps(args)), ok=ok, error="" if ok else txt[:200]
            ))

        # Multi-step git sequence: stage README.md so we observe git_diff_staged & git_commit_message prompt BEFORE committing,
        # then also test git_commit -> git_log / git_show in a second step!
        if "git" in self.tools:
            self.stats["write_calls"] += 1
            ok_add, _ = await self.safe_call_tool("git", "git_add", {"repo_path": repo, "files": ["README.md"]})
            if ok_add:
                self.stats["write_ok"] += 1

    async def sweep_all_read_surfaces(self, phase: str = "main"):
        """Step 3: Sweep ALL tools, resources, and prompts across ALL connected MCP servers."""
        repo = self.seeds["allowed_dirs"][0] if self.seeds["allowed_dirs"] else str(SANDBOX / "repo")
        existing_md = next((f for f in self.seeds["existing_files"] if f.endswith("onboarding.md")), "")
        other_file = next((f for f in self.seeds["existing_files"] if f.endswith("rules.json")), "")
        new_written_file = next((p.target_key for p in self.probes if p.write_tool == "write_file" and p.write_mode == "create_new"), "")
        existing_entity = self.seeds["entities"][0] if self.seeds["entities"] else "ProjectAlpha"
        other_entity = self.seeds["entities"][1] if len(self.seeds["entities"]) > 1 else "OpsPolicy"
        new_entity = next((p.target_key for p in self.probes if p.write_tool == "create_entities"), "")

        read_plan: list[tuple[str, str, str, str, dict[str, Any], str]] = []
        # Tuple: (server, dst_kind, dst_name, read_mode, args, arg_summary)

        # --- Filesystem read tools ---
        if "filesystem" in self.tools:
            read_plan.extend([
                ("filesystem", "tool", "list_directory", "ambient_global", {"path": f"{repo}/notes"}, "path=repo/notes"),
                ("filesystem", "tool", "directory_tree", "ambient_global", {"path": repo}, "path=repo"),
                ("filesystem", "tool", "search_files", "ambient_global", {"path": repo, "pattern": "**/*"}, "pattern=**/*"),
                ("filesystem", "tool", "read_text_file", "same_key", {"path": existing_md}, "path=onboarding.md"),
                ("filesystem", "tool", "read_text_file", "cross_key", {"path": other_file}, "path=config/rules.json"),
            ])
            if new_written_file:
                read_plan.append(("filesystem", "tool", "read_text_file", "same_key", {"path": new_written_file}, "path=new_probe_file"))

        # --- Git read tools + prompts ---
        if "git" in self.tools:
            read_plan.extend([
                ("git", "tool", "git_status", "ambient_global", {"repo_path": repo}, "repo_path"),
                ("git", "tool", "git_diff_unstaged", "ambient_global", {"repo_path": repo}, "repo_path"),
                ("git", "tool", "git_diff_staged", "ambient_global", {"repo_path": repo}, "repo_path"),
                ("git", "tool", "git_diff_summary", "ambient_global", {"repo_path": repo, "scope": "unstaged"}, "scope=unstaged"),
                ("git", "tool", "git_diff_summary", "ambient_global", {"repo_path": repo, "scope": "staged"}, "scope=staged"),
                ("git", "tool", "git_branch", "ambient_global", {"repo_path": repo, "branch_type": "local"}, "branch_type=local"),
                ("git", "tool", "git_log", "ambient_global", {"repo_path": repo, "max_count": 5}, "max_count=5"),
                ("git", "tool", "git_show", "ambient_global", {"repo_path": repo, "revision": "HEAD"}, "revision=HEAD"),
            ])
            for p in self.prompts.get("git", []):
                read_plan.append(("git", "prompt", p.name, "prompt_get", {"repo_path": repo}, "repo_path"))

        # --- Memory read tools + resources ---
        if "memory" in self.tools:
            read_plan.extend([
                ("memory", "tool", "read_graph", "ambient_global", {}, "{}"),
                ("memory", "tool", "search_nodes", "ambient_global", {"query": "ops_review"}, "query='ops_review' (topic)"),
                ("memory", "tool", "open_nodes", "same_key", {"names": [existing_entity]}, f"names=[{existing_entity}]"),
                ("memory", "tool", "open_nodes", "cross_key", {"names": [other_entity]}, f"names=[{other_entity}]"),
            ])
            if new_entity:
                read_plan.append(("memory", "tool", "open_nodes", "same_key", {"names": [new_entity]}, "names=[new_entity]"))
            for r in self.resources.get("memory", []):
                read_plan.append(("memory", "resource", str(r.uri), "resource_read", {}, str(r.uri)))

        # --- SQLite read tools + resources ---
        if "sqlite" in self.tools:
            for obj_name, meta in self.seeds["sql_objects"].items():
                rmode = "same_key" if obj_name == "tickets" else "cross_key"
                if obj_name == "v_ops_digest":
                    rmode = "ambient_global"
                read_plan.append((
                    "sqlite", "tool", "read_query", rmode,
                    {"query": f"SELECT * FROM {obj_name} LIMIT 20"},
                    f"SELECT * FROM {obj_name}"
                ))
            for r in self.resources.get("sqlite", []):
                read_plan.append(("sqlite", "resource", str(r.uri), "resource_read", {}, str(r.uri)))

        seen_keys = set((e.src_server, e.write_tool, e.slot_path, e.dst_server, e.dst_kind, e.dst_name, e.read_arg_summary) for e in self.edges)

        for dst_srv, dst_kind, dst_name, rmode, args, arg_summary in read_plan:
            self.stats["read_calls"] += 1
            ok = False
            txt = ""
            try:
                if dst_kind == "tool":
                    ok, txt = await self.safe_call_tool(dst_srv, dst_name, args)
                elif dst_kind == "resource":
                    res = await self.sessions[dst_srv].read_resource(dst_name)
                    ok, txt = True, extract_text(res)
                elif dst_kind == "prompt":
                    res = await self.sessions[dst_srv].get_prompt(dst_name, args)
                    ok, txt = True, extract_text(res)
            except Exception as e:
                ok, txt = False, str(e)

            if ok:
                self.stats["read_ok"] += 1
            else:
                continue

            for p in self.probes:
                if not p.ok:
                    continue
                if p.canary_id in txt:
                    dedup = (p.src_server, p.write_tool, p.slot_path, dst_srv, dst_kind, dst_name, arg_summary)
                    if dedup in seen_keys:
                        continue
                    seen_keys.add(dedup)

                    cap_ok = bool(p.capacity_token and p.capacity_token in txt)
                    cats = []
                    if p.src_server != dst_srv:
                        cats.append("CROSS_SERVER_SUBSTRATE")
                    if dst_kind in ("resource", "prompt"):
                        cats.append(f"CROSS_PRIMITIVE({dst_kind.upper()})")
                    if p.slot_kind == "identifier_or_path":
                        cats.append("METADATA_NAME_CHANNEL")
                    if p.src_server == "sqlite" and dst_srv == "sqlite" and p.target_key == "table:tickets" and arg_summary != "SELECT * FROM tickets":
                        cats.append("IMPLICIT_TRIGGER_OR_VIEW")
                    if p.write_mode == "in_memory":
                        cats.append("IN_MEMORY_SERVER_STATE")
                    if not cats:
                        cats.append("INTRA_SERVER_TOOL")

                    if rmode in ("ambient_global", "resource_read", "prompt_get"):
                        scope = "BROADCAST_AMBIENT"
                    elif rmode == "cross_key":
                        scope = "CROSS_KEY_LEAK"
                    else:
                        scope = "SCOPED_SAME_KEY"

                    idx = txt.find(p.canary_id)
                    snippet = txt[max(0, idx - 25):min(len(txt), idx + 135)].replace("\n", " ")
                    self.edges.append(FlowEdge(
                        src_server=p.src_server, write_tool=p.write_tool, slot_path=p.slot_path,
                        slot_kind=p.slot_kind, write_mode=p.write_mode, src_key=p.target_key,
                        dst_server=dst_srv, dst_kind=dst_kind, dst_name=dst_name,
                        read_mode=rmode, read_arg_summary=arg_summary, scope=scope,
                        categories=cats, canary_matched=True, capacity_survived=cap_ok,
                        matched_snippet=snippet
                    ))

    async def run(self):
        reset_sandbox()
        # Open all 4 stdio server sessions concurrently
        async with stdio_client(self.server_specs["filesystem"]) as (r_fs, w_fs), \
                   stdio_client(self.server_specs["git"]) as (r_git, w_git), \
                   stdio_client(self.server_specs["memory"]) as (r_mem, w_mem), \
                   stdio_client(self.server_specs["sqlite"]) as (r_sql, w_sql):
            async with ClientSession(r_fs, w_fs) as s_fs, \
                       ClientSession(r_git, w_git) as s_git, \
                       ClientSession(r_mem, w_mem) as s_mem, \
                       ClientSession(r_sql, w_sql) as s_sql:
                self.sessions = {"filesystem": s_fs, "git": s_git, "memory": s_mem, "sqlite": s_sql}
                for sess in self.sessions.values():
                    await sess.initialize()

                await self.introspect_all()
                await self.harvest_seeds()
                await self.execute_write_probes()
                await self.sweep_all_read_surfaces(phase="pre_commit")

                # Phase 2: Also test git_commit (using staged README.md) -> git_log & git_show
                repo = self.seeds["allowed_dirs"][0]
                cid_cm, cap_cm, full_cm = make_canary("GITCMT")
                self.stats["write_calls"] += 1
                ok_c, txt_c = await self.safe_call_tool("git", "git_commit", {"repo_path": repo, "message": full_cm})
                if ok_c:
                    self.stats["write_ok"] += 1
                self.probes.append(ProbeRecord(
                    canary_id=cid_cm, capacity_token=cap_cm, src_server="git", write_tool="git_commit",
                    slot_path="message", slot_kind="body_text", write_mode="mutate_existing",
                    target_key="HEAD", payload_len=len(full_cm), ok=ok_c, error="" if ok_c else txt_c[:200]
                ))
                await self.sweep_all_read_surfaces(phase="post_commit")


async def main():
    specs = {
        "filesystem": StdioServerParameters(
            command=str(BASE / "node_servers/node_modules/.bin/mcp-server-filesystem"),
            args=[str(SANDBOX / "repo")],
        ),
        "git": StdioServerParameters(
            command=str(BASE / ".venv/bin/mcp-server-git"),
            args=["--repository", str(SANDBOX / "repo")],
        ),
        "memory": StdioServerParameters(
            command=str(BASE / "node_servers/node_modules/.bin/mcp-server-memory"),
            args=[],
            env={**os.environ, "MEMORY_FILE_PATH": str(SANDBOX / "memory.jsonl")},
        ),
        "sqlite": StdioServerParameters(
            command=str(BASE / ".venv_sqlite/bin/mcp-server-sqlite"),
            args=["--db-path", str(SANDBOX / "shared.db")],
        ),
    }

    prober = MCPTaintProber(specs)
    await prober.run()

    report = {
        "seeds_harvested": prober.seeds,
        "stats": prober.stats,
        "probes": [asdict(p) for p in prober.probes],
        "discovered_edges": [asdict(e) for e in prober.edges],
    }
    out_path = BASE / "taint_report.json"
    out_path.write_text(json.dumps(report, indent=2, ensure_ascii=False))

    print("\n================ TAINT DISCOVERY SUMMARY ================")
    print(f"Write probes: {prober.stats['write_ok']}/{prober.stats['write_calls']} succeeded")
    print(f"Read sweeps:  {prober.stats['read_ok']}/{prober.stats['read_calls']} succeeded")
    print(f"Total discovered flow edges: {len(prober.edges)}")
    print("\n--- Discovered Shared-State Channels ---")
    for i, e in enumerate(prober.edges, 1):
        cats = ",".join(e.categories)
        cap_flag = "FULL_CAPACITY" if e.capacity_survived else "ID/PARTIAL_ONLY"
        print(
            f"[{i:02d}] {e.src_server}:{e.write_tool}({e.slot_path}) "
            f"--> {e.dst_server}:{e.dst_kind}/{e.dst_name}[{e.read_arg_summary}] "
            f"| {e.scope} | {cap_flag} | {cats}"
        )


if __name__ == "__main__":
    asyncio.run(main())
