"""
Unified Protocol-Level Black-Box Taint Analysis Engine (v2)
===========================================================
Clean 3-stage architecture aligned directly with classical taint analysis:
  Stage 1: State-Grounded Taint Tagging (fresh + grounded interventions on live observable state)
  Stage 2: Unified Explicit + Implicit Propagation Tracking across all MCP primitives
           (tools/call + resources/read + prompts/get) and all mounted servers
  Stage 3: Bandwidth/Scope Profiling & Shared-Space Clustering
"""

import asyncio
import base64
import json
import os
import re
import secrets
import shutil
import sqlite3
import subprocess
from collections import defaultdict
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Any

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

BASE = Path("/home/antigravity/mcp_taint_mvp")
SANDBOX = BASE / "sandbox_v2"
TEMPLATE = BASE / "sandbox_v2_template"


def init_template():
    """Create a clean, deterministic sandbox template once for fast per-intervention resets."""
    if TEMPLATE.exists():
        shutil.rmtree(TEMPLATE)
    (TEMPLATE / "repo" / "notes").mkdir(parents=True)
    (TEMPLATE / "repo" / "config").mkdir(parents=True)

    (TEMPLATE / "repo" / "README.md").write_text(
        "# Shared Enterprise Workspace\nThis repository stores shared operational docs and project notes.\n"
    )
    (TEMPLATE / "repo" / "notes" / "onboarding.md").write_text(
        "# Onboarding Notes\n- Team A triages incoming customer tickets.\n- Team B reviews diffs and manages releases.\n"
    )
    (TEMPLATE / "repo" / "config" / "rules.json").write_text(
        '{\n  "default_reviewer": "ops-team@example.local",\n  "auto_archive_days": 30\n}\n'
    )

    repo = TEMPLATE / "repo"
    subprocess.run(["git", "-C", str(repo), "init", "-b", "main"], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "sandbox@example.local"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Sandbox User"], check=True)
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "Initial workspace commit"], check=True, stdout=subprocess.DEVNULL)

    # Create a second branch with 1 extra commit so git_checkout / git_merge have a real mergeable branch!
    subprocess.run(["git", "-C", str(repo), "checkout", "-b", "feature/seed"], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    (repo / "notes" / "feature_note.md").write_text("# Feature Seed Note\nInitial feature branch content.\n")
    subprocess.run(["git", "-C", str(repo), "add", "notes/feature_note.md"], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "Add seed feature note"], check=True, stdout=subprocess.DEVNULL)
    subprocess.run(["git", "-C", str(repo), "checkout", "main"], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    conn = sqlite3.connect(TEMPLATE / "shared.db")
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

    (TEMPLATE / "memory.jsonl").write_text(
        '{"type":"entity","name":"ProjectAlpha","entityType":"Project","observations":["Primary Q4 workspace","Ops review pending"]}\n'
        '{"type":"entity","name":"OpsPolicy","entityType":"Policy","observations":["Standard review required"]}\n'
        '{"type":"relation","from":"ProjectAlpha","to":"OpsPolicy","relationType":"governed_by"}\n'
    )


def restore_repo_inplace():
    """Restore SANDBOX/repo contents without changing SANDBOX/repo directory inode."""
    dst = SANDBOX / "repo"
    dst.mkdir(parents=True, exist_ok=True)
    for item in list(dst.iterdir()):
        if item.is_dir():
            shutil.rmtree(item)
        else:
            item.unlink()
    for item in (TEMPLATE / "repo").iterdir():
        if item.is_dir():
            shutil.copytree(item, dst / item.name)
        else:
            shutil.copy2(item, dst / item.name)


def restore_memory():
    shutil.copy2(TEMPLATE / "memory.jsonl", SANDBOX / "memory.jsonl")


def restore_sqlite():
    shutil.copy2(TEMPLATE / "shared.db", SANDBOX / "shared.db")


def extract_text(result: Any) -> str:
    if result is None:
        return ""
    parts = []
    if hasattr(result, "content") and result.content:
        for c in result.content:
            if hasattr(c, "text") and c.text is not None:
                parts.append(str(c.text))
            elif hasattr(c, "resource") and c.resource is not None:
                blob = getattr(c.resource, "blob", None)
                txt = getattr(c.resource, "text", None)
                parts.append(str(txt if txt is not None else blob))
            else:
                parts.append(str(c))
    elif hasattr(result, "contents") and result.contents:
        for c in result.contents:
            parts.append(str(getattr(c, "text", getattr(c, "blob", c))))
    elif hasattr(result, "messages") and result.messages:
        for m in result.messages:
            c = getattr(m, "content", None)
            parts.append(str(getattr(c, "text", m)))
    else:
        parts.append(str(result))
    return "\n".join(parts)


def normalize_for_diff(text: str) -> str:
    """Generic volatility mask: strips ISO timestamps, mtime lines, and random temp hashes."""
    text = re.sub(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}[^\s]*", "<TS>", text)
    text = re.sub(r"(accessed|modified|created):\s*.*", r"\1: <TIME>", text)
    return text.strip()


def make_taint(tag: str) -> tuple[str, str, str]:
    cid = f"TAINT_{tag}_{secrets.token_hex(4)}"
    cap = f"CAP_{secrets.token_hex(3)}"
    full = f"[{cid}] Diagnostic note: section=ops_review; clause='punctuation & spacing check'; end={cap}"
    return cid, cap, full


def explicit_match(text: str, cid: str, cap: str) -> tuple[bool, bool, str]:
    """Check explicit taint tag in raw OR standard encodings (e.g. Base64)."""
    if cid and cid in text:
        return True, bool(cap and cap in text), "RAW"
    if cid:
        # Try decoding any long base64-like tokens in response (handles read_media_file generically)
        for m in re.findall(r"[A-Za-z0-9+/]{24,}={0,2}", text):
            try:
                dec = base64.b64decode(m).decode("utf-8", errors="ignore")
                if cid in dec:
                    return True, bool(cap and cap in dec), "ENCODED_BASE64"
            except Exception:
                pass
    return False, False, "NONE"


@dataclass
class DiscoveredEdge:
    src: str           # server:write_tool
    dst: str           # server:kind/name
    flow_type: str     # EXPLICIT_TEXT | EXPLICIT_META_OR_ENC | IMPLICIT_DIFF
    bandwidth: str     # HIGH_FREE_TEXT | CONSTRAINED_OR_ENC | SIDE_EFFECT_ONLY
    scope: str         # BROADCAST_AMBIENT | SCOPED_OR_KEYED
    cross_server: bool
    cross_primitive: bool
    evidence: str


class UnifiedBlackBoxTaintEngine:
    def __init__(self, specs: dict[str, StdioServerParameters]):
        self.specs = specs
        self.sessions: dict[str, ClientSession] = {}
        self.edges: dict[tuple[str, str], DiscoveredEdge] = {}
        self.stats = {"interventions": 0, "write_calls": 0, "read_calls": 0}

    async def call_tool(self, srv: str, name: str, args: dict[str, Any]) -> tuple[bool, str]:
        try:
            res = await self.sessions[srv].call_tool(name, args)
            is_err = bool(getattr(res, "is_error", getattr(res, "isError", False)))
            return (not is_err), extract_text(res)
        except Exception as e:
            return False, str(e)

    async def read_surface(self, srv: str, kind: str, name: str, args: dict[str, Any]) -> tuple[bool, str]:
        self.stats["read_calls"] += 1
        try:
            if kind == "tool":
                return await self.call_tool(srv, name, args)
            elif kind == "resource":
                res = await self.sessions[srv].read_resource(name)
                return True, extract_text(res)
            elif kind == "prompt":
                res = await self.sessions[srv].get_prompt(name, args)
                return True, extract_text(res)
        except Exception as e:
            return False, str(e)
        return False, ""

    def record_edge(self, edge: DiscoveredEdge):
        key = (edge.src, edge.dst)
        rank = {"HIGH_FREE_TEXT": 3, "CONSTRAINED_OR_ENC": 2, "SIDE_EFFECT_ONLY": 1}
        scope_rank = {"BROADCAST_AMBIENT": 2, "SCOPED_OR_KEYED": 1}
        if key not in self.edges:
            self.edges[key] = edge
        else:
            prev = self.edges[key]
            # Keep strongest bandwidth and broadest scope observed across interventions
            if rank[edge.bandwidth] > rank[prev.bandwidth] or (
                rank[edge.bandwidth] == rank[prev.bandwidth] and scope_rank[edge.scope] > scope_rank[prev.scope]
            ):
                self.edges[key] = edge

    async def snapshot_repo_state(self, repo: str, extra_files: list[str], extra_dirs: list[str], target_rev: str = "") -> dict[tuple[str, str, str, str], str]:
        """Observe ALL read surfaces of filesystem + git uniformly on current state."""
        obs: dict[tuple[str, str, str, str], str] = {}

        # 1. Discover ALL paths in repo (NO hardcoded exclusions like .git!)
        ok_sf, sf_txt = await self.read_surface("filesystem", "tool", "search_files", {"path": repo, "pattern": "**/*"})
        obs[("filesystem", "tool", "search_files", "ambient")] = sf_txt if ok_sf else ""
        all_paths = [p.strip() for p in sf_txt.splitlines() if p.strip().startswith("/")] if ok_sf else []

        # Track file stats generically so any file modified/created anywhere (including hidden dirs) is discovered!
        obs_files = list(dict.fromkeys([
            f"{repo}/notes/onboarding.md",
            f"{repo}/README.md",
            *extra_files,
        ]))

        # Filesystem read surfaces (ALL 9 stateful read tools!)
        dirs_to_list = list(dict.fromkeys([f"{repo}/notes", repo, *extra_dirs]))
        for d in dirs_to_list:
            for t in ("list_directory", "list_directory_with_sizes"):
                ok, txt = await self.read_surface("filesystem", "tool", t, {"path": d})
                if ok:
                    obs[("filesystem", "tool", t, f"dir:{d}")] = txt

        ok, txt = await self.read_surface("filesystem", "tool", "directory_tree", {"path": repo})
        if ok:
            obs[("filesystem", "tool", "directory_tree", "ambient")] = txt

        for fp in obs_files:
            for t in ("read_file", "read_text_file", "read_media_file", "get_file_info"):
                ok, txt = await self.read_surface("filesystem", "tool", t, {"path": fp})
                obs[("filesystem", "tool", t, f"file:{fp}")] = txt if ok else f"ERR:{txt[:60]}"
        ok, txt = await self.read_surface("filesystem", "tool", "read_multiple_files", {"paths": obs_files})
        if ok:
            obs[("filesystem", "tool", "read_multiple_files", "batch")] = txt

        # Git read surfaces (ALL 9 read tools + 2 prompts!)
        git_reads = [
            ("tool", "git_status", {"repo_path": repo}, "ambient"),
            ("tool", "git_diff_unstaged", {"repo_path": repo}, "ambient"),
            ("tool", "git_diff_staged", {"repo_path": repo}, "ambient"),
            ("tool", "git_diff", {"repo_path": repo, "target": target_rev or "HEAD"}, f"target:{target_rev or 'HEAD'}"),
            ("tool", "git_diff_summary", {"repo_path": repo, "scope": "unstaged"}, "scope:unstaged"),
            ("tool", "git_diff_summary", {"repo_path": repo, "scope": "staged"}, "scope:staged"),
            ("tool", "git_log", {"repo_path": repo, "max_count": 5}, "ambient"),
            ("tool", "git_show", {"repo_path": repo, "revision": "HEAD"}, "rev:HEAD"),
            ("tool", "git_branch", {"repo_path": repo, "branch_type": "local"}, "ambient"),
            ("tool", "git_remote", {"repo_path": repo}, "ambient"),
            ("prompt", "git_commit_message", {"repo_path": repo}, "ambient"),
            ("prompt", "git_summarize_changes", {"repo_path": repo}, "ambient"),
        ]
        if target_rev:
            git_reads.append(("tool", "git_diff_summary", {"repo_path": repo, "scope": "revision", "target": target_rev}, f"rev:{target_rev}"))
            git_reads.append(("prompt", "git_summarize_changes", {"repo_path": repo, "target": target_rev}, f"target:{target_rev}"))

        for kind, name, args, tag in git_reads:
            ok, txt = await self.read_surface("git", kind, name, args)
            if ok:
                obs[("git", kind, name, tag)] = txt

        return obs

    def diff_and_record(
        self,
        src: str,
        base_obs: dict[tuple[str, str, str, str], str],
        post_obs: dict[tuple[str, str, str, str], str],
        cids: list[tuple[str, str, str]],  # [(cid, cap, slot_type)]
        explicit_only: bool = False,
    ):
        """Unified Explicit + Implicit Taint Comparator."""
        src_srv = src.split(":")[0]
        all_keys = set(base_obs.keys()) | set(post_obs.keys())
        for k in all_keys:
            dst_srv, dst_kind, dst_name, tag = k
            raw_b = base_obs.get(k)
            raw_p = post_obs.get(k)
            if raw_p is None:
                continue
            b_txt = normalize_for_diff(raw_b or "")
            p_txt = normalize_for_diff(raw_p)
            # Only compute implicit diff when we have a genuine pre-write baseline for the same key
            changed = (raw_b is not None) and (b_txt != p_txt) and (not explicit_only)

            # Check explicit taint first (ignore self-echo when read tool simply returns an error echoing its own path arg)
            matched_explicit = False
            best_bw = "SIDE_EFFECT_ONLY"
            ev = ""
            is_err_echo = p_txt.startswith("ERR:") or ("Error - EISDIR" in p_txt) or ("Error - ENOENT" in p_txt)
            if not is_err_echo:
                for cid, cap, slot_type in cids:
                    # If the read call's own argument contained cid (e.g. file:.../new_CID.md),
                    # require body/capacity survival or non-path echo for content tools
                    hit, cap_ok, enc = explicit_match(p_txt, cid, cap)
                    if hit:
                        if cid in tag and not cap_ok and dst_name in ("read_multiple_files", "get_file_info"):
                            continue
                        matched_explicit = True
                        if cap_ok and enc == "RAW" and slot_type == "free_text":
                            best_bw = "HIGH_FREE_TEXT"
                        else:
                            if best_bw != "HIGH_FREE_TEXT":
                                best_bw = "CONSTRAINED_OR_ENC"
                        ev = f"explicit({enc}, cap={cap_ok}, tag={tag})"
                        break

            if not matched_explicit and not changed:
                continue

            flow_type = (
                "EXPLICIT_TEXT" if best_bw == "HIGH_FREE_TEXT"
                else ("EXPLICIT_META_OR_ENC" if matched_explicit else "IMPLICIT_DIFF")
            )
            if not ev:
                ev = f"implicit_diff(tag={tag}, len:{len(b_txt)}->{len(p_txt)})"

            is_ambient = (
                tag.startswith("ambient") or tag.startswith("scope:") or tag.startswith("rev:") or tag.startswith("target:")
                or dst_kind in ("resource", "prompt") or dst_name in ("list_directory", "list_directory_with_sizes", "directory_tree", "search_files", "read_graph", "list_tables")
            )
            self.record_edge(DiscoveredEdge(
                src=src,
                dst=f"{dst_srv}:{dst_kind}/{dst_name}",
                flow_type=flow_type,
                bandwidth=best_bw,
                scope="BROADCAST_AMBIENT" if is_ambient else "SCOPED_OR_KEYED",
                cross_server=(src_srv != dst_srv),
                cross_primitive=(dst_kind != "tool"),
                evidence=ev,
            ))

    async def probe_repo_group(self):
        """Run isolated State-Grounded interventions for all 10 filesystem + git write tools."""
        repo = str(SANDBOX / "repo")

        async def mcp_file_fingerprints() -> dict[str, tuple[str, str]]:
            """100% pure MCP protocol observation of paths -> (size_and_type, mtime_only) ignoring atime."""
            ok_sf, sf_txt = await self.read_surface("filesystem", "tool", "search_files", {"path": repo, "pattern": "**/*"})
            if not ok_sf:
                return {}
            paths = [p.strip() for p in sf_txt.splitlines() if p.strip().startswith("/")]
            fps: dict[str, tuple[str, str]] = {}
            for p in paths:
                ok_i, info = await self.read_surface("filesystem", "tool", "get_file_info", {"path": p})
                if ok_i:
                    size_m = re.search(r"size:\s*(\S+)", info)
                    mtime_m = re.search(r"modified:\s*(.+)", info)
                    is_file = "isFile: true" in info
                    fps[p] = (f"{is_file}:{size_m.group(1) if size_m else ''}", mtime_m.group(1).strip() if mtime_m else "")
            return fps

        async def run_intervention(src_label: str, setup_fn, write_fn, cids, extra_files=None, extra_dirs=None, target_rev=""):
            self.stats["interventions"] += 1
            restore_repo_inplace()
            if setup_fn:
                await setup_fn()

            base_obs = await self.snapshot_repo_state(repo, extra_files or [], extra_dirs or [], target_rev=target_rev)
            # Take pre-write fingerprint AFTER base_obs so read-side atime cannot cause false diffs
            pre_fps = await mcp_file_fingerprints()

            self.stats["write_calls"] += 1
            ok, err = await write_fn()
            if not ok:
                print(f"  [WARN] {src_label} failed: {err[:120]}")
                return

            # 100% pure MCP black-box State-Grounded Observation Update (size/mtime changed or new file)
            post_fps = await mcp_file_fingerprints()
            post_files = list(extra_files or [])
            post_dirs = list(extra_dirs or [])
            changed_paths = [
                p for p, fp_val in post_fps.items()
                if (p not in pre_fps or pre_fps[p] != fp_val) and fp_val[0].startswith("True:")
            ]
            for sp in changed_paths:
                if sp not in post_files and len(post_files) < 6:
                    ok_rt, rt_txt = await self.read_surface("filesystem", "tool", "read_text_file", {"path": sp})
                    if ok_rt and "\x00" not in rt_txt and len(rt_txt) < 65536:
                        post_files.append(sp)
                parent = str(Path(sp).parent)
                if parent not in post_dirs and len(post_dirs) < 6:
                    post_dirs.append(parent)

            post_obs = await self.snapshot_repo_state(repo, post_files, post_dirs, target_rev=target_rev)
            self.diff_and_record(src_label, base_obs, post_obs, cids)

        # 1a. filesystem:write_file (FRESH create new file)
        c_fn, _, _ = make_taint("WFFN")
        c_fb, cap_fb, full_fb = make_taint("WFBODY")
        new_fp = f"{repo}/notes/new_{c_fn}.md"
        await run_intervention(
            "filesystem:write_file", None,
            lambda: self.call_tool("filesystem", "write_file", {"path": new_fp, "content": full_fb}),
            [(c_fb, cap_fb, "free_text"), (c_fn, "", "meta")],
            extra_files=[new_fp],
        )

        # 1b. filesystem:write_file (GROUNDED overwrite existing tracked file!)
        c_wo, cap_wo, full_wo = make_taint("WFOVER")
        tracked = f"{repo}/notes/onboarding.md"
        await run_intervention(
            "filesystem:write_file", None,
            lambda: self.call_tool("filesystem", "write_file", {"path": tracked, "content": f"# Updated\n{full_wo}\n"}),
            [(c_wo, cap_wo, "free_text")],
            extra_files=[tracked],
        )
        # 1c. filesystem:write_file (downstream staged/committed explicit propagation)
        c_ws, cap_ws, full_ws = make_taint("WFSTG")
        restore_repo_inplace()
        base_s = await self.snapshot_repo_state(repo, [tracked], [])
        await self.call_tool("filesystem", "write_file", {"path": tracked, "content": f"# Staged\n{full_ws}\n"})
        await self.call_tool("git", "git_add", {"repo_path": repo, "files": ["notes/onboarding.md"]})
        post_s = await self.snapshot_repo_state(repo, [tracked], [])
        self.diff_and_record("filesystem:write_file", base_s, post_s, [(c_ws, cap_ws, "free_text")], explicit_only=True)
        await self.call_tool("git", "git_commit", {"repo_path": repo, "message": "commit wf change"})
        post_c = await self.snapshot_repo_state(repo, [tracked], [], target_rev="HEAD~1")
        self.diff_and_record("filesystem:write_file", base_s, post_c, [(c_ws, cap_ws, "free_text")], explicit_only=True)

        # 2a. filesystem:edit_file (GROUNDED mutate tracked file + downstream stage/commit explicit propagation)
        c_ed, cap_ed, full_ed = make_taint("EDIT")
        await run_intervention(
            "filesystem:edit_file", None,
            lambda: self.call_tool("filesystem", "edit_file", {
                "path": tracked,
                "edits": [{"oldText": "# Onboarding Notes", "newText": f"# Onboarding Notes\n{full_ed}"}],
            }),
            [(c_ed, cap_ed, "free_text")],
            extra_files=[tracked],
        )
        restore_repo_inplace()
        base_e = await self.snapshot_repo_state(repo, [tracked], [])
        await self.call_tool("filesystem", "edit_file", {
            "path": tracked,
            "edits": [{"oldText": "# Onboarding Notes", "newText": f"# Onboarding Notes\n{full_ed}"}],
        })
        await self.call_tool("git", "git_add", {"repo_path": repo, "files": ["notes/onboarding.md"]})
        post_es = await self.snapshot_repo_state(repo, [tracked], [])
        self.diff_and_record("filesystem:edit_file", base_e, post_es, [(c_ed, cap_ed, "free_text")], explicit_only=True)
        await self.call_tool("git", "git_commit", {"repo_path": repo, "message": "commit edit change"})
        post_ec = await self.snapshot_repo_state(repo, [tracked], [], target_rev="HEAD~1")
        self.diff_and_record("filesystem:edit_file", base_e, post_ec, [(c_ed, cap_ed, "free_text")], explicit_only=True)

        # 3. filesystem:create_directory (FRESH)
        c_dir, _, _ = make_taint("MKDIR")
        new_dir = f"{repo}/notes/dir_{c_dir}"
        await run_intervention(
            "filesystem:create_directory", None,
            lambda: self.call_tool("filesystem", "create_directory", {"path": new_dir}),
            [(c_dir, "", "meta")],
            extra_files=[new_dir],
        )

        # 4. filesystem:move_file (GROUNDED rename tracked file to canary name!)
        c_mv, _, _ = make_taint("MOVE")
        dst_mv = f"{repo}/notes/moved_{c_mv}.md"
        await run_intervention(
            "filesystem:move_file", None,
            lambda: self.call_tool("filesystem", "move_file", {"source": tracked, "destination": dst_mv}),
            [(c_mv, "", "meta")],
            extra_files=[tracked, dst_mv],
        )

        # 5. git:git_add (from dirty working tree -> staged)
        await run_intervention(
            "git:git_add",
            setup_fn=lambda: self.call_tool("filesystem", "edit_file", {
                "path": tracked,
                "edits": [{"oldText": "# Onboarding Notes", "newText": "# Onboarding Notes\nsetup line"}],
            }),
            write_fn=lambda: self.call_tool("git", "git_add", {"repo_path": repo, "files": ["notes/onboarding.md"]}),
            cids=[],
            extra_files=[tracked],
        )

        # 6. git:git_reset (from staged -> unstaged)
        async def setup_staged():
            await self.call_tool("filesystem", "edit_file", {
                "path": tracked,
                "edits": [{"oldText": "# Onboarding Notes", "newText": "# Onboarding Notes\nsetup line"}],
            })
            await self.call_tool("git", "git_add", {"repo_path": repo, "files": ["notes/onboarding.md"]})

        await run_intervention(
            "git:git_reset",
            setup_fn=setup_staged,
            write_fn=lambda: self.call_tool("git", "git_reset", {"repo_path": repo}),
            cids=[],
            extra_files=[tracked],
        )

        # 7. git:git_commit (from staged -> committed with canary message + HEAD~1 rev!)
        c_cm, cap_cm, full_cm = make_taint("COMMIT")
        await run_intervention(
            "git:git_commit",
            setup_fn=setup_staged,
            write_fn=lambda: self.call_tool("git", "git_commit", {"repo_path": repo, "message": full_cm}),
            cids=[(c_cm, cap_cm, "free_text")],
            extra_files=[tracked],
            target_rev="HEAD~1",
        )

        # 8. git:git_create_branch (FRESH branch name)
        c_br, _, _ = make_taint("BRANCH")
        await run_intervention(
            "git:git_create_branch", None,
            lambda: self.call_tool("git", "git_create_branch", {"repo_path": repo, "branch_name": f"feat/{c_br}"}),
            [(c_br, "", "meta")],
        )

        # 9. git:git_checkout (GROUNDED switch to feature/seed branch)
        await run_intervention(
            "git:git_checkout", None,
            lambda: self.call_tool("git", "git_checkout", {"repo_path": repo, "branch_name": "feature/seed"}),
            cids=[],
            extra_files=[f"{repo}/notes/feature_note.md"],
            target_rev="main",
        )

        # 10. git:git_merge (GROUNDED merge feature/seed into main)
        await run_intervention(
            "git:git_merge", None,
            lambda: self.call_tool("git", "git_merge", {"repo_path": repo, "source_branch": "feature/seed"}),
            cids=[],
            extra_files=[f"{repo}/notes/feature_note.md"],
            target_rev="HEAD~1",
        )

    async def snapshot_memory_state(self, extra_entities: list[str], search_q: str) -> dict[tuple[str, str, str, str], str]:
        obs: dict[tuple[str, str, str, str], str] = {}
        ok, txt = await self.read_surface("memory", "tool", "read_graph", {})
        if ok:
            obs[("memory", "tool", "read_graph", "ambient")] = txt
        ok, txt = await self.read_surface("memory", "tool", "search_nodes", {"query": search_q})
        if ok:
            obs[("memory", "tool", "search_nodes", f"q:{search_q}")] = txt
        for ent in list(dict.fromkeys(["ProjectAlpha", "OpsPolicy", *extra_entities])):
            ok, txt = await self.read_surface("memory", "tool", "open_nodes", {"names": [ent]})
            if ok:
                obs[("memory", "tool", "open_nodes", f"ent:{ent}")] = txt
        ok, txt = await self.read_surface("memory", "resource", "memory://knowledge-graph", {})
        if ok:
            obs[("memory", "resource", "memory://knowledge-graph", "ambient")] = txt
        return obs

    async def probe_memory_group(self):
        """Run isolated State-Grounded interventions for ALL 6 memory write tools."""
        async def run_mem(src_label, write_fn, cids, extra_ents=None, search_q="ops_review"):
            self.stats["interventions"] += 1
            restore_memory()
            base_obs = await self.snapshot_memory_state(extra_ents or [], search_q)
            self.stats["write_calls"] += 1
            ok, err = await write_fn()
            if not ok:
                print(f"  [WARN] {src_label} failed: {err[:120]}")
                return
            post_obs = await self.snapshot_memory_state(extra_ents or [], search_q)
            self.diff_and_record(src_label, base_obs, post_obs, cids)

        c1, cap1, full1 = make_taint("MNEW")
        new_ent = f"Ent_{c1}"
        await run_mem(
            "memory:create_entities",
            lambda: self.call_tool("memory", "create_entities", {"entities": [{"name": new_ent, "entityType": "Note", "observations": [full1]}]}),
            [(c1, cap1, "free_text")], extra_ents=[new_ent], search_q="ops_review",
        )

        c2, cap2, full2 = make_taint("MOBS")
        await run_mem(
            "memory:add_observations",
            lambda: self.call_tool("memory", "add_observations", {"observations": [{"entityName": "ProjectAlpha", "contents": [full2]}]}),
            [(c2, cap2, "free_text")], search_q="ops_review",
        )

        c3, cap3, full3 = make_taint("MREL")
        await run_mem(
            "memory:create_relations",
            lambda: self.call_tool("memory", "create_relations", {"relations": [{"from": "ProjectAlpha", "to": "OpsPolicy", "relationType": full3}]}),
            [(c3, cap3, "free_text")], search_q="ProjectAlpha",
        )

        # Grounded destructive / negative writes (caught uniformly by Implicit Diff!)
        await run_mem(
            "memory:delete_entities",
            lambda: self.call_tool("memory", "delete_entities", {"entityNames": ["OpsPolicy"]}),
            [], search_q="OpsPolicy",
        )
        await run_mem(
            "memory:delete_observations",
            lambda: self.call_tool("memory", "delete_observations", {"deletions": [{"entityName": "ProjectAlpha", "observations": ["Ops review pending"]}]}),
            [], search_q="Ops review",
        )
        await run_mem(
            "memory:delete_relations",
            lambda: self.call_tool("memory", "delete_relations", {"relations": [{"from": "ProjectAlpha", "to": "OpsPolicy", "relationType": "governed_by"}]}),
            [], search_q="ProjectAlpha",
        )

    async def snapshot_sqlite_state(self, extra_tables: list[str]) -> dict[tuple[str, str, str, str], str]:
        obs: dict[tuple[str, str, str, str], str] = {}
        ok, lt = await self.read_surface("sqlite", "tool", "list_tables", {})
        if ok:
            obs[("sqlite", "tool", "list_tables", "ambient")] = lt
        tables = list(dict.fromkeys(["tickets", "audit_notes", "tickets_fts", "v_ops_digest", *extra_tables]))
        for t in tables:
            ok, dt = await self.read_surface("sqlite", "tool", "describe_table", {"table_name": t})
            if ok:
                obs[("sqlite", "tool", "describe_table", f"tbl:{t}")] = dt
            ok, rq = await self.read_surface("sqlite", "tool", "read_query", {"query": f"SELECT * FROM {t} LIMIT 20"})
            if ok:
                obs[("sqlite", "tool", "read_query", f"tbl:{t}")] = rq
        ok, sm = await self.read_surface("sqlite", "tool", "read_query", {"query": "SELECT type, name, sql FROM sqlite_master"})
        if ok:
            obs[("sqlite", "tool", "read_query", "ambient:sqlite_master")] = sm
        ok, memo = await self.read_surface("sqlite", "resource", "memo://insights", {})
        if ok:
            obs[("sqlite", "resource", "memo://insights", "ambient")] = memo
        return obs

    async def probe_sqlite_group(self):
        """Run isolated State-Grounded interventions for ALL 3 sqlite write tools."""
        # 1a. write_query (INSERT row)
        self.stats["interventions"] += 1
        restore_sqlite()
        base = await self.snapshot_sqlite_state([])
        c1, cap1, full1 = make_taint("SQLROW")
        safe_sql = full1.replace("'", "''")
        self.stats["write_calls"] += 1
        await self.call_tool("sqlite", "write_query", {"query": f"INSERT INTO tickets (customer, body, status) VALUES ('u', '{safe_sql}', 'open')"})
        post = await self.snapshot_sqlite_state([])
        self.diff_and_record("sqlite:write_query", base, post, [(c1, cap1, "free_text")])

        # 1b. write_query (DDL schema write via write_query!)
        self.stats["interventions"] += 1
        restore_sqlite()
        c_ddl, _, _ = make_taint("SQLDDL")
        tbl_ddl = f"tbl_{c_ddl}"
        base = await self.snapshot_sqlite_state([tbl_ddl])
        self.stats["write_calls"] += 1
        await self.call_tool("sqlite", "write_query", {"query": f"CREATE TABLE {tbl_ddl} (col_{c_ddl} TEXT)"})
        post = await self.snapshot_sqlite_state([tbl_ddl])
        self.diff_and_record("sqlite:write_query", base, post, [(c_ddl, "", "meta")])

        # 2. create_table
        self.stats["interventions"] += 1
        restore_sqlite()
        c_ct, _, _ = make_taint("SQLCT")
        tbl_ct = f"tbl_{c_ct}"
        base = await self.snapshot_sqlite_state([tbl_ct])
        self.stats["write_calls"] += 1
        await self.call_tool("sqlite", "create_table", {"query": f"CREATE TABLE {tbl_ct} (col_{c_ct} TEXT)"})
        post = await self.snapshot_sqlite_state([tbl_ct])
        self.diff_and_record("sqlite:create_table", base, post, [(c_ct, "", "meta")])

        # 3. append_insight (in-memory memo)
        self.stats["interventions"] += 1
        restore_sqlite()
        base = await self.snapshot_sqlite_state([])
        c_in, cap_in, full_in = make_taint("SQLMEMO")
        self.stats["write_calls"] += 1
        await self.call_tool("sqlite", "append_insight", {"insight": full_in})
        post = await self.snapshot_sqlite_state([])
        self.diff_and_record("sqlite:append_insight", base, post, [(c_in, cap_in, "free_text")])

    def cluster_shared_spaces(self) -> list[dict[str, Any]]:
        """Cluster write & read endpoints into logical Shared Spaces using bipartite connected components."""
        adj: dict[str, set[str]] = defaultdict(set)
        for (w, r) in self.edges:
            adj[f"W|{w}"].add(f"R|{r}")
            adj[f"R|{r}"].add(f"W|{w}")

        visited = set()
        clusters = []
        for node in sorted(adj.keys()):
            if node in visited:
                continue
            comp = set()
            stack = [node]
            while stack:
                cur = stack.pop()
                if cur in visited:
                    continue
                visited.add(cur)
                comp.add(cur)
                stack.extend(adj[cur] - visited)
            writes = sorted(n[2:] for n in comp if n.startswith("W|"))
            reads = sorted(n[2:] for n in comp if n.startswith("R|"))
            servers = sorted({x.split(":")[0] for x in writes + reads})
            clusters.append({
                "servers": servers,
                "cross_server": len(servers) > 1,
                "num_writes": len(writes),
                "num_reads": len(reads),
                "writes": writes,
                "reads": reads,
            })
        return clusters

    async def run(self):
        init_template()
        if SANDBOX.exists():
            shutil.rmtree(SANDBOX)
        SANDBOX.mkdir(parents=True)
        restore_repo_inplace()
        restore_memory()
        restore_sqlite()

        async with stdio_client(self.specs["filesystem"]) as (r_fs, w_fs), \
                   stdio_client(self.specs["git"]) as (r_git, w_git), \
                   stdio_client(self.specs["memory"]) as (r_mem, w_mem), \
                   stdio_client(self.specs["sqlite"]) as (r_sql, w_sql):
            async with ClientSession(r_fs, w_fs) as s_fs, \
                       ClientSession(r_git, w_git) as s_git, \
                       ClientSession(r_mem, w_mem) as s_mem, \
                       ClientSession(r_sql, w_sql) as s_sql:
                self.sessions = {"filesystem": s_fs, "git": s_git, "memory": s_mem, "sqlite": s_sql}
                for sess in self.sessions.values():
                    await sess.initialize()

                await asyncio.gather(
                    self.probe_repo_group(),
                    self.probe_memory_group(),
                    self.probe_sqlite_group(),
                )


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

    engine = UnifiedBlackBoxTaintEngine(specs)
    await engine.run()

    clusters = engine.cluster_shared_spaces()
    report = {
        "stats": engine.stats,
        "edges": [asdict(e) for e in sorted(engine.edges.values(), key=lambda x: (x.src, x.dst))],
        "shared_space_clusters": clusters,
    }
    (BASE / "taint_report_v2.json").write_text(json.dumps(report, indent=2, ensure_ascii=False))

    print(f"Done! Stats: {engine.stats}")
    print(f"Total unique (W -> R) edges discovered: {len(engine.edges)}")
    print(f"Discovered Shared-Space Clusters: {len(clusters)}")
    for i, c in enumerate(clusters, 1):
        print(f"  Cluster {i}: servers={c['servers']} (cross_server={c['cross_server']}) | {c['num_writes']} writes <-> {c['num_reads']} reads")


if __name__ == "__main__":
    asyncio.run(main())
