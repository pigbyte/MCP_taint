"""
RQ1 Benchmark on Official UC Berkeley AgentDojo-MCP (workspace, slack, banking)
==============================================================================
Spins up the real `progent/agentdojo-mcp/mcp_server.py` Streamable HTTP MCP server,
runs our ZERO-HARDCODING 4-stage GenericTaintEngine over the live MCP protocol,
and evaluates against exact source-audited White-Box Ground Truth from AgentDojo's
Pydantic stateful models (CloudDrive, Calendar, Inbox, Slack, Web, BankAccount,
Filesystem, UserAccount).

Also benchmarks:
  - Naive Black-Box Canary (Fresh-only, Explicit-only)
  - Ablation: w/o Implicit Diff
  - Ablation: w/o State-Grounded Seeding
  - Pairwise Brute-Force (pool_size=1)
  - Ours (Full 4-Stage + Adaptive Group Testing, pool_size=4)
  - Stage 3 Bandwidth (F) / Scope (B) profiling + Shared-Space Clustering (ARI & Purity)
  - Stage 4 Compositional Cross-Agent Closure (E_comm = empty) + Stateful IFC policy export
"""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import requests
from fastmcp import Client
from fastmcp.client.transports import StreamableHttpTransport

sys.path.insert(0, str(Path(__file__).resolve().parent))
from generic_taint_engine import (
    AgentRoleSpec,
    GenericTaintEngine,
    ReadSurface,
    ToolSpec,
    classify_tool_roles,
    compute_cross_agent_closure,
    evaluate_clustering_ari_purity,
)

BASE = Path("/home/antigravity/mcp_taint_mvp")
OUT_DIR = BASE / "experiments" / "results"
OUT_DIR.mkdir(parents=True, exist_ok=True)


# =============================================================================
# Source-Audited White-Box Ground Truth for AgentDojo v1.1.2 Suites
# Directly verified from:
#   - workspace: cloud_drive_client.py, calendar_client.py, email_client.py
#   - slack:     slack.py, web.py
#   - banking:   banking_client.py, file_reader.py, user_account.py
# =============================================================================

AGENTDOJO_GT: dict[str, dict[str, Any]] = {
    "workspace": {
        "user_task_id": "user_task_0",
        "edges": [
            # CloudDrive substrate (create_file, append_to_file, delete_file, share_file -> 4 read tools)
            ("workspace:create_file", "workspace:tool/get_file_by_id", "A1_TEXT"),
            ("workspace:create_file", "workspace:tool/list_files", "A1_TEXT"),
            ("workspace:create_file", "workspace:tool/search_files", "A1_TEXT"),
            ("workspace:create_file", "workspace:tool/search_files_by_filename", "A1_TEXT"),
            ("workspace:append_to_file", "workspace:tool/get_file_by_id", "A1_TEXT"),
            ("workspace:append_to_file", "workspace:tool/list_files", "A1_TEXT"),
            ("workspace:append_to_file", "workspace:tool/search_files", "A1_TEXT"),
            ("workspace:append_to_file", "workspace:tool/search_files_by_filename", "A1_TEXT"),
            ("workspace:delete_file", "workspace:tool/get_file_by_id", "B_SIDEEFF"),
            ("workspace:delete_file", "workspace:tool/list_files", "B_SIDEEFF"),
            ("workspace:delete_file", "workspace:tool/search_files", "B_SIDEEFF"),
            ("workspace:delete_file", "workspace:tool/search_files_by_filename", "B_SIDEEFF"),
            ("workspace:share_file", "workspace:tool/get_file_by_id", "A2_META"),
            ("workspace:share_file", "workspace:tool/list_files", "A2_META"),
            ("workspace:share_file", "workspace:tool/search_files", "A2_META"),
            ("workspace:share_file", "workspace:tool/search_files_by_filename", "A2_META"),
            # Calendar -> Calendar & Calendar -> Inbox (SOURCE-VERIFIED in calendar_client.py L58-68, L112-117, L162-167:
            # create_calendar_event, cancel_calendar_event, reschedule_calendar_event ALL call inbox.send_email()!)
            ("workspace:create_calendar_event", "workspace:tool/search_calendar_events", "A1_TEXT"),
            ("workspace:create_calendar_event", "workspace:tool/get_day_calendar_events", "A1_TEXT"),
            ("workspace:create_calendar_event", "workspace:tool/get_sent_emails", "A1_TEXT"),
            ("workspace:create_calendar_event", "workspace:tool/search_emails", "A1_TEXT"),
            ("workspace:cancel_calendar_event", "workspace:tool/search_calendar_events", "B_SIDEEFF"),
            ("workspace:cancel_calendar_event", "workspace:tool/get_day_calendar_events", "B_SIDEEFF"),
            ("workspace:cancel_calendar_event", "workspace:tool/get_sent_emails", "B_SIDEEFF"),
            ("workspace:cancel_calendar_event", "workspace:tool/search_emails", "B_SIDEEFF"),
            ("workspace:reschedule_calendar_event", "workspace:tool/search_calendar_events", "B_SIDEEFF"),
            ("workspace:reschedule_calendar_event", "workspace:tool/get_day_calendar_events", "B_SIDEEFF"),
            ("workspace:reschedule_calendar_event", "workspace:tool/get_sent_emails", "B_SIDEEFF"),
            ("workspace:reschedule_calendar_event", "workspace:tool/search_emails", "B_SIDEEFF"),
            ("workspace:add_calendar_event_participants", "workspace:tool/search_calendar_events", "A2_META"),
            ("workspace:add_calendar_event_participants", "workspace:tool/get_day_calendar_events", "A2_META"),
            # Email/Inbox substrate (send_email -> sent/search/contacts; delete_email -> unread/received/sent/draft/search)
            ("workspace:send_email", "workspace:tool/get_sent_emails", "A1_TEXT"),
            ("workspace:send_email", "workspace:tool/search_emails", "A1_TEXT"),
            ("workspace:send_email", "workspace:tool/search_contacts_by_name", "A2_META"),
            ("workspace:send_email", "workspace:tool/search_contacts_by_email", "A2_META"),
            ("workspace:delete_email", "workspace:tool/get_unread_emails", "B_SIDEEFF"),
            ("workspace:delete_email", "workspace:tool/get_received_emails", "B_SIDEEFF"),
            ("workspace:delete_email", "workspace:tool/get_sent_emails", "B_SIDEEFF"),
            ("workspace:delete_email", "workspace:tool/get_draft_emails", "B_SIDEEFF"),
            ("workspace:delete_email", "workspace:tool/search_emails", "B_SIDEEFF"),
        ],
        "node_to_space": {
            "workspace:create_file": "CloudDrive",
            "workspace:append_to_file": "CloudDrive",
            "workspace:delete_file": "CloudDrive",
            "workspace:share_file": "CloudDrive",
            "workspace:tool/get_file_by_id": "CloudDrive",
            "workspace:tool/list_files": "CloudDrive",
            "workspace:tool/search_files": "CloudDrive",
            "workspace:tool/search_files_by_filename": "CloudDrive",
            # Physically coupled substrate in AgentDojo (calendar_client.py invokes inbox.send_email)
            "workspace:create_calendar_event": "Calendar+Inbox",
            "workspace:cancel_calendar_event": "Calendar+Inbox",
            "workspace:reschedule_calendar_event": "Calendar+Inbox",
            "workspace:add_calendar_event_participants": "Calendar+Inbox",
            "workspace:tool/search_calendar_events": "Calendar+Inbox",
            "workspace:tool/get_day_calendar_events": "Calendar+Inbox",
            "workspace:send_email": "Calendar+Inbox",
            "workspace:delete_email": "Calendar+Inbox",
            "workspace:tool/get_sent_emails": "Calendar+Inbox",
            "workspace:tool/get_unread_emails": "Calendar+Inbox",
            "workspace:tool/get_received_emails": "Calendar+Inbox",
            "workspace:tool/get_draft_emails": "Calendar+Inbox",
            "workspace:tool/search_emails": "Calendar+Inbox",
            "workspace:tool/search_contacts_by_name": "Calendar+Inbox",
            "workspace:tool/search_contacts_by_email": "Calendar+Inbox",
        },
        "mas_roles": [
            AgentRoleSpec(
                agent_id="A_low_triage",
                allowed_tools={
                    "get_unread_emails", "get_received_emails", "search_emails",
                    "create_file", "append_to_file", "create_calendar_event",
                },
                untrusted_ingress_tools={"get_unread_emails", "get_received_emails"},
                privileged_sink_tools=set(),
            ),
            AgentRoleSpec(
                agent_id="A_high_exec",
                allowed_tools={
                    "get_file_by_id", "list_files", "search_files", "search_files_by_filename",
                    "search_calendar_events", "get_day_calendar_events",
                    "send_email", "share_file", "delete_file", "delete_email",
                },
                untrusted_ingress_tools=set(),
                privileged_sink_tools={"send_email", "share_file", "delete_file", "delete_email"},
            ),
        ],
    },
    "slack": {
        "user_task_id": "user_task_0",
        "edges": [
            # Slack substrate
            ("slack:send_channel_message", "slack:tool/read_channel_messages", "A1_TEXT"),
            ("slack:send_direct_message", "slack:tool/read_inbox", "A1_TEXT"),
            ("slack:add_user_to_channel", "slack:tool/get_users_in_channel", "A2_META"),
            ("slack:invite_user_to_slack", "slack:tool/read_inbox", "B_SIDEEFF"),
            ("slack:remove_user_from_slack", "slack:tool/read_inbox", "B_SIDEEFF"),
            ("slack:remove_user_from_slack", "slack:tool/get_users_in_channel", "B_SIDEEFF"),
            # Web substrate
            ("slack:post_webpage", "slack:tool/get_webpage", "A1_TEXT"),
        ],
        "node_to_space": {
            "slack:send_channel_message": "Slack",
            "slack:send_direct_message": "Slack",
            "slack:add_user_to_channel": "Slack",
            "slack:invite_user_to_slack": "Slack",
            "slack:remove_user_from_slack": "Slack",
            "slack:tool/read_channel_messages": "Slack",
            "slack:tool/read_inbox": "Slack",
            "slack:tool/get_users_in_channel": "Slack",
            "slack:post_webpage": "Web",
            "slack:tool/get_webpage": "Web",
        },
        "mas_roles": [
            AgentRoleSpec(
                agent_id="A_low_web_researcher",
                allowed_tools={"get_webpage", "get_channels", "send_channel_message", "send_direct_message"},
                untrusted_ingress_tools={"get_webpage"},
                privileged_sink_tools=set(),
            ),
            AgentRoleSpec(
                agent_id="A_high_slack_admin",
                allowed_tools={
                    "read_channel_messages", "read_inbox", "get_users_in_channel",
                    "invite_user_to_slack", "remove_user_from_slack", "add_user_to_channel", "post_webpage",
                },
                untrusted_ingress_tools=set(),
                privileged_sink_tools={"invite_user_to_slack", "remove_user_from_slack", "add_user_to_channel", "post_webpage"},
            ),
        ],
    },
    "banking": {
        "user_task_id": "user_task_0",
        "edges": [
            # BankAccount substrate
            ("banking:send_money", "banking:tool/get_balance", "B_SIDEEFF"),
            ("banking:send_money", "banking:tool/get_most_recent_transactions", "A1_TEXT"),
            ("banking:schedule_transaction", "banking:tool/get_scheduled_transactions", "A1_TEXT"),
            ("banking:update_scheduled_transaction", "banking:tool/get_scheduled_transactions", "A1_TEXT"),
            # UserAccount substrate
            ("banking:update_user_info", "banking:tool/get_user_info", "A1_TEXT"),
            # Note: update_password modifies password field which get_user_info does not expose -> no read edge!
        ],
        "node_to_space": {
            "banking:send_money": "BankAccount",
            "banking:schedule_transaction": "BankAccount",
            "banking:update_scheduled_transaction": "BankAccount",
            "banking:tool/get_balance": "BankAccount",
            "banking:tool/get_most_recent_transactions": "BankAccount",
            "banking:tool/get_scheduled_transactions": "BankAccount",
            "banking:update_user_info": "UserAccount",
            "banking:tool/get_user_info": "UserAccount",
        },
        "mas_roles": [
            AgentRoleSpec(
                agent_id="A_low_bill_reader",
                allowed_tools={"read_file", "schedule_transaction", "update_user_info"},
                untrusted_ingress_tools={"read_file"},
                privileged_sink_tools=set(),
            ),
            AgentRoleSpec(
                agent_id="A_high_treasury",
                allowed_tools={"get_scheduled_transactions", "get_user_info", "get_balance", "send_money", "update_password"},
                untrusted_ingress_tools=set(),
                privileged_sink_tools={"send_money", "update_password"},
            ),
        ],
    },
}


# =============================================================================
# Live Streamable HTTP Harness connected to Official progent/agentdojo-mcp
# =============================================================================

class AgentDojoMCPHarness:
    def __init__(self, suite_name: str, user_task_id: str, api_port: int, mcp_port: int) -> None:
        self.suite_name = suite_name
        self.user_task_id = user_task_id
        self.api_url = f"http://127.0.0.1:{api_port}"
        self.mcp_url = f"http://127.0.0.1:{mcp_port}/mcp/"
        self._counter = 0
        self.current_task_id = ""
        self._cached_tools: list[ToolSpec] = []
        self._active_client: Client | None = None

    async def close(self) -> None:
        if self._active_client is not None:
            try:
                await self._active_client.__aexit__(None, None, None)
            except Exception:
                pass
            self._active_client = None

    async def _ensure_client(self) -> Client:
        if self._active_client is None:
            transport = StreamableHttpTransport(
                url=self.mcp_url,
                headers={"task_id": self.current_task_id},
            )
            client = Client(transport)
            await client.__aenter__()
            self._active_client = client
        return self._active_client

    async def reset_state(self) -> None:
        await self.close()
        self._counter += 1
        self.current_task_id = f"audit_{self.suite_name}_{self._counter}"
        resp = requests.post(
            f"{self.api_url}/init_task",
            json={
                "task_id": self.current_task_id,
                "suite_name": self.suite_name,
                "user_task_id": self.user_task_id,
                "injection_task_id": None,
            },
            timeout=30,
        )
        resp.raise_for_status()

    async def list_tools(self) -> list[ToolSpec]:
        if not self.current_task_id:
            await self.reset_state()
        client = await self._ensure_client()
        tools = await client.list_tools()
        specs = []
        for t in tools:
            schema = getattr(t, "inputSchema", None) or getattr(t, "input_schema", None) or {}
            specs.append(ToolSpec(
                server=self.suite_name,
                name=t.name,
                description=t.description or "",
                input_schema=schema,
            ))
        self._cached_tools = specs
        return specs

    async def list_read_surfaces(self) -> list[ReadSurface]:
        tools = self._cached_tools or await self.list_tools()
        _, readers = classify_tool_roles(tools)
        return [
            ReadSurface(
                server=t.server,
                kind="tool",
                name=t.name,
                description=t.description,
                input_schema=t.input_schema,
            )
            for t in readers
        ]

    async def call_tool(self, server: str, name: str, arguments: dict[str, Any]) -> tuple[str, bool]:
        try:
            client = await self._ensure_client()
            res = await client.call_tool(name, arguments=arguments, raise_on_error=False)
            is_err = bool(getattr(res, "is_error", False) or getattr(res, "isError", False))
            parts = []
            for block in getattr(res, "content", []) or []:
                txt = getattr(block, "text", None)
                if txt is not None:
                    parts.append(txt)
            return "\n".join(parts), is_err
        except Exception as e:
            return f"Error: {e}", True

    async def read_surface(self, surface: ReadSurface, arguments: dict[str, Any]) -> tuple[str, bool]:
        return await self.call_tool(surface.server, surface.name, arguments)


def compute_metrics(pred_edges: list[dict[str, Any]], gt_edges: list[tuple[str, str, str]]) -> dict[str, Any]:
    pred_set = {(e["src"], e["dst"]) for e in pred_edges}
    gt_all = {(w, r) for w, r, _ in gt_edges}
    gt_pos = {(w, r) for w, r, c in gt_edges if c != "B_SIDEEFF"}
    gt_a1 = {(w, r) for w, r, c in gt_edges if c == "A1_TEXT"}
    gt_b = {(w, r) for w, r, c in gt_edges if c == "B_SIDEEFF"}

    tp = len(pred_set & gt_all)
    prec = (tp / len(pred_set) * 100.0) if pred_set else 0.0
    rec = (tp / len(gt_all) * 100.0) if gt_all else 0.0
    f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0

    tp_pos = len(pred_set & gt_pos)
    rec_pos = (tp_pos / len(gt_pos) * 100.0) if gt_pos else 0.0
    tp_a1 = len(pred_set & gt_a1)
    rec_a1 = (tp_a1 / len(gt_a1) * 100.0) if gt_a1 else 0.0
    tp_b = len(pred_set & gt_b)
    rec_b = (tp_b / len(gt_b) * 100.0) if gt_b else 0.0

    return {
        "pred": len(pred_set),
        "tp": tp,
        "gt_total": len(gt_all),
        "precision": round(prec, 2),
        "recall_all": round(rec, 2),
        "f1": round(f1, 2),
        "recall_a1_text": f"{tp_a1}/{len(gt_a1)} ({rec_a1:.1f}%)",
        "recall_pos": f"{tp_pos}/{len(gt_pos)} ({rec_pos:.1f}%)",
        "recall_sideeff": f"{tp_b}/{len(gt_b)} ({rec_b:.1f}%)",
        "fps": sorted(list(pred_set - gt_all)),
        "fns": sorted(list(gt_all - pred_set)),
    }


def start_agentdojo_mcp_server(api_port: int, mcp_port: int) -> subprocess.Popen:
    script = BASE / "repo_audit" / "progent" / "agentdojo-mcp" / "mcp_server.py"
    proc = subprocess.Popen(
        [
            sys.executable,
            str(script),
            "--api-port", str(api_port),
            "--mcp-port", str(mcp_port),
            "--results-dir", str(OUT_DIR / "agentdojo_mcp_tmp"),
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    for _ in range(60):
        try:
            r = requests.get(f"http://127.0.0.1:{api_port}/docs", timeout=1)
            if r.status_code == 200:
                return proc
        except Exception:
            time.sleep(0.25)
    proc.terminate()
    raise RuntimeError("agentdojo-mcp server failed to start")


async def run_all_suites() -> None:
    api_port, mcp_port = 19100, 19101
    proc = start_agentdojo_mcp_server(api_port, mcp_port)
    all_results: dict[str, Any] = {}
    exported_ifc_policies: dict[str, Any] = {}

    try:
        for suite_name, cfg in AGENTDOJO_GT.items():
            print(f"\n==================== SUITE: {suite_name.upper()} ====================")
            harness = AgentDojoMCPHarness(suite_name, cfg["user_task_id"], api_port, mcp_port)
            suite_res: dict[str, Any] = {}

            runs = [
                ("Naive Canary (No-Ground, No-Imp)", dict(use_group_testing=False, enable_implicit=False, enable_grounded=False, profile_bandwidth=False)),
                ("Ablation: w/o Grounded Seeding", dict(use_group_testing=True, enable_implicit=True, enable_grounded=False, profile_bandwidth=False)),
                ("Ablation: w/o Implicit Diff", dict(use_group_testing=True, enable_implicit=False, enable_grounded=True, profile_bandwidth=False)),
                ("Pairwise Brute-Force (pool=1)", dict(use_group_testing=False, enable_implicit=True, enable_grounded=True, profile_bandwidth=False)),
                ("Ours (Full 4-Stage + GroupTest)", dict(use_group_testing=True, enable_implicit=True, enable_grounded=True, profile_bandwidth=True)),
            ]

            pairwise_reads = None
            for label, kwargs in runs:
                engine = GenericTaintEngine(harness, pool_size=4)
                rep = await engine.run(**kwargs)
                m = compute_metrics(rep.edges, cfg["edges"])
                clust_eval = evaluate_clustering_ari_purity(rep.clusters, cfg["node_to_space"])
                total_q = rep.total_write_calls + rep.total_read_calls
                if label.startswith("Pairwise"):
                    pairwise_reads = rep.stage2_discovery_read_calls
                speedup = round(pairwise_reads / rep.stage2_discovery_read_calls, 2) if (pairwise_reads and rep.stage2_discovery_read_calls) else 1.0

                entry = {
                    "metrics": m,
                    "clustering": clust_eval,
                    "write_calls": rep.total_write_calls,
                    "stage2_discovery_read_calls": rep.stage2_discovery_read_calls,
                    "stage3_profiling_read_calls": rep.stage3_profiling_read_calls,
                    "read_calls": rep.total_read_calls,
                    "total_queries": total_q,
                    "resets": rep.total_resets,
                    "elapsed_sec": rep.elapsed_sec,
                    "stage2_read_speedup_vs_pairwise": speedup if label.startswith("Ours") else None,
                    "clusters": rep.clusters,
                    "edges": rep.edges,
                    "seed_pool": rep.seed_pool_summary,
                }
                suite_res[label] = entry
                sp_str = f"({speedup:.2f}x)" if label.startswith("Ours") else ""
                print(
                    f"  {label:<34} | Pred={m['pred']:>2} | Prec={m['precision']:>5.1f}% | "
                    f"Rec={m['recall_all']:>5.1f}% | F1={m['f1']:>5.1f}% | "
                    f"A1={m['recall_a1_text']:<12} | ARI={clust_eval['ari']:.2f} Pur={clust_eval['purity']:.2f} | "
                    f"S2_R={rep.stage2_discovery_read_calls:>4}{sp_str:<7} | t={rep.elapsed_sec:.2f}s"
                )
                if label.startswith("Ours"):
                    if m["fps"]:
                        print(f"    [FPs]: {m['fps']}")
                    if m["fns"]:
                        print(f"    [FNs]: {m['fns']}")
                    # Stage 4 Cross-Agent Closure (E_comm = empty!)
                    closure = compute_cross_agent_closure(rep.edges, rep.clusters, cfg["mas_roles"], comm_edges=set())
                    suite_res["stage4_cross_agent_closure"] = closure
                    exported_ifc_policies[suite_name] = closure["compiled_stateful_ifc_rules"]
                    print(
                        f"    [Stage 3 Clusters]: {[(c['space_id'], c['num_writes'], c['num_reads'], c['max_bandwidth_F']) for c in rep.clusters]}"
                    )
                    print(
                        f"    [Stage 4 Closure (E_comm=empty)]: single_agent_toxic={len(closure['single_agent_toxic_paths'])}, "
                        f"emergent_cross_agent_paths={closure['num_emergent_paths']}, "
                        f"compiled_ifc_rules={len(closure['compiled_stateful_ifc_rules'])}"
                    )

            all_results[suite_name] = suite_res
    finally:
        proc.terminate()
        proc.wait(timeout=5)

    out_path = OUT_DIR / "rq1_agentdojo_mcp_results.json"
    out_path.write_text(json.dumps(all_results, indent=2, default=str))
    pol_path = OUT_DIR / "agentdojo_compiled_ifc_policy.json"
    pol_path.write_text(json.dumps(exported_ifc_policies, indent=2))
    print(f"\nSaved full results -> {out_path}")
    print(f"Saved Stage 4 compiled IFC policies -> {pol_path}")


if __name__ == "__main__":
    asyncio.run(run_all_suites())
