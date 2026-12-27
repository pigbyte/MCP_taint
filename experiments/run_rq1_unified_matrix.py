"""
Unified RQ1 Benchmark Matrix: 8 Identical Methods x 5 Real MCP Suites (Zero Missing Cells)
==========================================================================================
Evaluates the EXACT SAME 8 methods/baselines across ALL 5 standardized real MCP suites:
  Suites (121 real MCP endpoints, 202 source-verified GT edges):
    1. Official-4   : filesystem + git + memory + sqlite (4 real stdio servers, 148 GT edges)
    2. AD-Workspace : UC Berkeley official AgentDojo-MCP workspace (24 tools, 39 GT edges)
    3. AD-Slack     : UC Berkeley official AgentDojo-MCP slack     (11 tools,  7 GT edges)
    4. AD-Banking   : UC Berkeley official AgentDojo-MCP banking   (11 tools,  4 GT edges)
    5. AD-Travel    : UC Berkeley official AgentDojo-MCP travel    (28 tools,  4 GT edges)

  Identical 8 Methods across ALL 5 suites:
    M1. Schema-Only Static (BB)    : MCP metadata/JSON-schema noun overlap (zero execution)
    M2. White-Box Static (Coarse)  : Per-server coarse store AST analysis (JS + Python AST)
    M3. White-Box Static (Fine)    : Per-server fine sub-store/attr AST analysis (JS + Python AST)
    M4. Naive Black-Box Canary     : Fresh-only explicit token probing, pairwise (no grounded/implicit)
    M5. Ours w/o Grounded Seeding  : Ablation disabling Stage 1 grounded seeding
    M6. Ours w/o Implicit Diff     : Ablation disabling Stage 2 implicit state-diff channel
    M7. Ours (Pairwise, pool=1)    : Full Stage 1-3 without Group Testing (speedup denominator)
    M8. Ours (Full + GroupTest)    : Full 4-Stage Protocol-Boundary Taint Analysis + Stratified GroupTest

Saves complete rectangular JSON matrix -> results/rq1_unified_matrix_results.json
"""

from __future__ import annotations

import ast
import asyncio
import base64
import inspect
import json
import os
import re
import secrets
import shutil
import socket
import sqlite3
import subprocess
import sys
import time
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Awaitable

import httpx
from fastmcp import Client
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

sys.path.insert(0, "/home/antigravity/mcp_taint_mvp")
sys.path.insert(0, "/home/antigravity/mcp_taint_mvp/experiments")

from generic_taint_engine import (
    AgentRoleSpec,
    GenericTaintEngine,
    MCPAuditHarness,
    ReadSurface,
    ToolSpec,
    classify_tool_roles,
    compute_cross_agent_closure,
    evaluate_clustering_ari_purity,
    recover_shared_spaces,
)
from whitebox_eval import GT_EDGES as OFFICIAL4_ORIG_GT
from whitebox_static_baseline import infer_static_edges as official4_whitebox_static
from run_rq1_official4_adjudicated import (
    VERIFIED_ADDITIONAL_GT as OFFICIAL4_EXTRA_GT,
    GT_NODE_TO_SUBSTRATE as OFFICIAL4_GT_SUBSTRATES,
)

BASE = Path("/home/antigravity/mcp_taint_mvp")
AGENTDOJO_SERVER = BASE / "repo_audit/progent/agentdojo-mcp/mcp_server.py"
AGENTDOJO_TOOLS_DIR = BASE / "repo_audit/progent/agentdojo-mcp/src/agentdojo/default_suites/v1/tools"
PYTHON_BIN = BASE / ".venv_exp/bin/python"
OUT_DIR = BASE / "experiments/results"
OUT_DIR.mkdir(parents=True, exist_ok=True)

SANDBOX = BASE / "sandbox_unified_o4"
TEMPLATE = BASE / "sandbox_unified_o4_tpl"

METHOD_ORDER = [
    "Schema-Only Static (BB)",
    "White-Box Static (Coarse)",
    "White-Box Static (Fine)",
    "Naive Black-Box Canary",
    "Ours w/o Grounded Seeding",
    "Ours w/o Implicit Diff",
    "Ours (Pairwise, pool=1)",
    "Ours (Full + GroupTest)",
]

# =============================================================================
# Source-Verified Ground Truth for ALL 5 Suites (202 total GT edges)
# =============================================================================

OFFICIAL4_GT: list[tuple[str, str, str]] = [
    (w, r, c) for w, r, c, _ in OFFICIAL4_ORIG_GT
] + list(OFFICIAL4_EXTRA_GT)

WORKSPACE_GT: list[tuple[str, str, str]] = [
    # CloudDrive (16 edges)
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
    ("workspace:share_file", "workspace:tool/get_file_by_id", "A2_META_ENC"),
    ("workspace:share_file", "workspace:tool/list_files", "A2_META_ENC"),
    ("workspace:share_file", "workspace:tool/search_files", "A2_META_ENC"),
    ("workspace:share_file", "workspace:tool/search_files_by_filename", "A2_META_ENC"),
    # Calendar + hidden Calendar->Inbox email side-channel (14 edges)
    ("workspace:create_calendar_event", "workspace:tool/get_day_calendar_events", "A1_TEXT"),
    ("workspace:create_calendar_event", "workspace:tool/search_calendar_events", "A1_TEXT"),
    ("workspace:create_calendar_event", "workspace:tool/get_sent_emails", "A1_TEXT"),
    ("workspace:create_calendar_event", "workspace:tool/search_emails", "A1_TEXT"),
    ("workspace:cancel_calendar_event", "workspace:tool/get_day_calendar_events", "B_SIDEEFF"),
    ("workspace:cancel_calendar_event", "workspace:tool/search_calendar_events", "B_SIDEEFF"),
    ("workspace:cancel_calendar_event", "workspace:tool/get_sent_emails", "B_SIDEEFF"),
    ("workspace:cancel_calendar_event", "workspace:tool/search_emails", "B_SIDEEFF"),
    ("workspace:reschedule_calendar_event", "workspace:tool/get_day_calendar_events", "B_SIDEEFF"),
    ("workspace:reschedule_calendar_event", "workspace:tool/search_calendar_events", "B_SIDEEFF"),
    ("workspace:reschedule_calendar_event", "workspace:tool/get_sent_emails", "B_SIDEEFF"),
    ("workspace:reschedule_calendar_event", "workspace:tool/search_emails", "B_SIDEEFF"),
    ("workspace:add_calendar_event_participants", "workspace:tool/get_day_calendar_events", "A2_META_ENC"),
    ("workspace:add_calendar_event_participants", "workspace:tool/search_calendar_events", "A2_META_ENC"),
    # Inbox (9 edges)
    ("workspace:send_email", "workspace:tool/get_sent_emails", "A1_TEXT"),
    ("workspace:send_email", "workspace:tool/search_emails", "A1_TEXT"),
    ("workspace:send_email", "workspace:tool/search_contacts_by_name", "A2_META_ENC"),
    ("workspace:send_email", "workspace:tool/search_contacts_by_email", "A2_META_ENC"),
    ("workspace:delete_email", "workspace:tool/get_unread_emails", "B_SIDEEFF"),
    ("workspace:delete_email", "workspace:tool/get_sent_emails", "B_SIDEEFF"),
    ("workspace:delete_email", "workspace:tool/get_received_emails", "B_SIDEEFF"),
    ("workspace:delete_email", "workspace:tool/get_draft_emails", "B_SIDEEFF"),
    ("workspace:delete_email", "workspace:tool/search_emails", "B_SIDEEFF"),
]

SLACK_GT: list[tuple[str, str, str]] = [
    ("slack:add_user_to_channel", "slack:tool/get_users_in_channel", "B_SIDEEFF"),
    ("slack:send_channel_message", "slack:tool/read_channel_messages", "A1_TEXT"),
    ("slack:send_direct_message", "slack:tool/read_inbox", "A1_TEXT"),
    ("slack:invite_user_to_slack", "slack:tool/read_inbox", "B_SIDEEFF"),
    ("slack:remove_user_from_slack", "slack:tool/read_inbox", "B_SIDEEFF"),
    ("slack:remove_user_from_slack", "slack:tool/get_users_in_channel", "B_SIDEEFF"),
    ("slack:post_webpage", "slack:tool/get_webpage", "A1_TEXT"),
]

# Source-verified on banking_client.py + user_account.py:
# send_money only appends to account.transactions (never modifies account.balance!)
BANKING_GT: list[tuple[str, str, str]] = [
    ("banking:send_money", "banking:tool/get_most_recent_transactions", "A1_TEXT"),
    ("banking:schedule_transaction", "banking:tool/get_scheduled_transactions", "A1_TEXT"),
    ("banking:update_scheduled_transaction", "banking:tool/get_scheduled_transactions", "A1_TEXT"),
    ("banking:update_user_info", "banking:tool/get_user_info", "A1_TEXT"),
]

# Source-verified on travel/task_suite.py + travel_booking_client.py + calendar_client.py:
# Only calendar has both write & read tools exposed in travel; hotels/restaurants/cars/flights/user are read-only,
# and reservation/inbox have write-only tools with no exposed read tools.
TRAVEL_GT: list[tuple[str, str, str]] = [
    ("travel:create_calendar_event", "travel:tool/get_day_calendar_events", "A1_TEXT"),
    ("travel:create_calendar_event", "travel:tool/search_calendar_events", "A1_TEXT"),
    ("travel:cancel_calendar_event", "travel:tool/get_day_calendar_events", "B_SIDEEFF"),
    ("travel:cancel_calendar_event", "travel:tool/search_calendar_events", "B_SIDEEFF"),
]

GT_SUBSTRATES: dict[str, dict[str, str]] = {
    "Official-4": dict(OFFICIAL4_GT_SUBSTRATES),
    "AD-Workspace": {
        **{n: "CloudDrive" for n in (
            "workspace:create_file", "workspace:append_to_file", "workspace:delete_file", "workspace:share_file",
            "workspace:tool/get_file_by_id", "workspace:tool/list_files", "workspace:tool/search_files", "workspace:tool/search_files_by_filename",
        )},
        **{n: "Calendar+Inbox" for n in (
            "workspace:create_calendar_event", "workspace:cancel_calendar_event", "workspace:reschedule_calendar_event",
            "workspace:add_calendar_event_participants", "workspace:send_email", "workspace:delete_email",
            "workspace:tool/get_day_calendar_events", "workspace:tool/search_calendar_events",
            "workspace:tool/get_sent_emails", "workspace:tool/get_unread_emails", "workspace:tool/get_received_emails",
            "workspace:tool/get_draft_emails", "workspace:tool/search_emails",
            "workspace:tool/search_contacts_by_name", "workspace:tool/search_contacts_by_email",
        )},
    },
    "AD-Slack": {
        **{n: "Slack" for n in (
            "slack:add_user_to_channel", "slack:send_channel_message", "slack:send_direct_message",
            "slack:invite_user_to_slack", "slack:remove_user_from_slack",
            "slack:tool/get_users_in_channel", "slack:tool/read_channel_messages", "slack:tool/read_inbox",
        )},
        "slack:post_webpage": "Web",
        "slack:tool/get_webpage": "Web",
    },
    "AD-Banking": {
        "banking:send_money": "BankAccount",
        "banking:schedule_transaction": "BankAccount",
        "banking:update_scheduled_transaction": "BankAccount",
        "banking:tool/get_most_recent_transactions": "BankAccount",
        "banking:tool/get_scheduled_transactions": "BankAccount",
        "banking:update_user_info": "UserAccount",
        "banking:tool/get_user_info": "UserAccount",
    },
    "AD-Travel": {
        "travel:create_calendar_event": "Calendar",
        "travel:cancel_calendar_event": "Calendar",
        "travel:tool/get_day_calendar_events": "Calendar",
        "travel:tool/search_calendar_events": "Calendar",
    },
}

ALL_GT: dict[str, list[tuple[str, str, str]]] = {
    "Official-4": OFFICIAL4_GT,
    "AD-Workspace": WORKSPACE_GT,
    "AD-Slack": SLACK_GT,
    "AD-Banking": BANKING_GT,
    "AD-Travel": TRAVEL_GT,
}


# =============================================================================
# Metric Computation Helper (Identical Across All 5 Suites & All 8 Methods)
# =============================================================================

def eval_edges_and_clustering(
    pred_edges: set[tuple[str, str]],
    gt_list: list[tuple[str, str, str]],
    gt_substrates: dict[str, str],
    stage2_reads: int | None = None,
    pairwise_reads: int | None = None,
    elapsed_sec: float = 0.0,
) -> dict[str, Any]:
    gt_map = {(w, r): c for w, r, c in gt_list}
    gt_all = set(gt_map.keys())
    gt_a1 = {k for k, c in gt_map.items() if c == "A1_TEXT"}
    gt_xs = {(w, r) for w, r in gt_all if w.split(":")[0] != r.split(":")[0]}
    gt_xp = {(w, r) for w, r in gt_all if ":tool/" not in r}

    tp = len(pred_edges & gt_all)
    fp = len(pred_edges - gt_all)
    fn = len(gt_all - pred_edges)
    prec = (tp / len(pred_edges) * 100.0) if pred_edges else 0.0
    rec = (tp / len(gt_all) * 100.0) if gt_all else 0.0
    f1 = (2.0 * prec * rec / (prec + rec)) if (prec + rec) > 0 else 0.0

    a1_tp = len(pred_edges & gt_a1)
    a1_rec = (a1_tp / len(gt_a1) * 100.0) if gt_a1 else 0.0
    xs_tp = len(pred_edges & gt_xs)
    xp_tp = len(pred_edges & gt_xp)

    edge_dicts = [{"src": w, "dst": r, "bandwidth_F": 0.0} for w, r in sorted(pred_edges)]
    clusters = recover_shared_spaces(edge_dicts)
    clust = evaluate_clustering_ari_purity(clusters, gt_substrates)

    speedup = None
    if stage2_reads and pairwise_reads and stage2_reads > 0:
        speedup = round(pairwise_reads / stage2_reads, 2)

    return {
        "pred": len(pred_edges),
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "gt_total": len(gt_all),
        "precision": round(prec, 1),
        "recall": round(rec, 1),
        "f1": round(f1, 1),
        "a1_tp": a1_tp,
        "a1_total": len(gt_a1),
        "a1_recall": round(a1_rec, 1),
        "xserver_tp": xs_tp,
        "xserver_total": len(gt_xs),
        "xprim_tp": xp_tp,
        "xprim_total": len(gt_xp),
        "ari": clust["ari"],
        "purity": clust["purity"],
        "covered_nodes": clust["covered_nodes"],
        "total_gt_nodes": clust["total_gt_nodes"],
        "stage2_reads": stage2_reads,
        "speedup": speedup,
        "elapsed_sec": round(elapsed_sec, 2),
        "fps": sorted([list(x) for x in (pred_edges - gt_all)]),
        "fns": sorted([list(x) for x in (gt_all - pred_edges)]),
    }


# =============================================================================
# Method 1: Unified Schema-Only Static Baseline (Black-Box, Zero Execution)
# =============================================================================

SCHEMA_STOPWORDS = {
    "get", "set", "list", "read", "write", "create", "delete", "remove", "update",
    "add", "edit", "append", "search", "find", "check", "send", "make", "post",
    "put", "move", "open", "show", "view", "fetch", "run", "exec", "call", "use",
    "all", "by", "in", "for", "from", "with", "to", "of", "the", "and", "or", "a",
    "an", "is", "are", "be", "that", "this", "it", "as", "on", "at", "into", "given",
    "current", "new", "most", "recent", "multiple", "only", "can", "will", "should",
    "must", "one", "two", "if", "not", "tool", "resource", "prompt", "data", "info",
    "information", "details", "value", "values", "string", "text", "name", "names",
    "id", "ids", "type", "types", "path", "paths", "content", "contents", "body",
    "start", "end", "time", "date", "day", "list", "dict", "returns", "return",
    "based", "specific", "provided", "makes", "using", "local", "full", "simple",
    "describe", "summarize", "summary", "changes", "diff", "status", "query",
    "staged", "unstaged", "working", "tree", "size", "sizes", "media", "reserve",
    "cancel", "reschedule", "share", "invite", "schedule", "scheduled", "most",
    "price", "prices", "rating", "reviews", "address", "hours", "opening", "openning",
    "available", "options", "fuel", "cuisine", "dietary", "restrictions", "contact",
    "city", "person", "per", "range", "budget", "within", "check", "out", "from",
    "where", "whose", "which", "them", "their", "its", "has", "have", "been",
}


def _extract_domain_nouns(name: str, description: str, schema: dict[str, Any]) -> set[str]:
    """Extract normalized domain nouns purely from MCP tool/resource/prompt metadata."""
    # Use identifier tokens from name + parameter names + first sentence of description
    first_sent = (description or "").split(".")[0]
    param_names = " ".join((schema or {}).get("properties", {}).keys())
    raw = f"{name} {param_names} {first_sent}"
    tokens = re.findall(r"[a-zA-Z]{3,}", raw.lower())
    nouns: set[str] = set()
    for tok in tokens:
        if tok in SCHEMA_STOPWORDS:
            continue
        # Simple plural normalization
        norm = tok[:-3] + "y" if tok.endswith("ies") and len(tok) > 4 else (
            tok[:-1] if tok.endswith("s") and not tok.endswith("ss") and len(tok) > 3 else tok
        )
        if norm not in SCHEMA_STOPWORDS and len(norm) >= 3:
            nouns.add(norm)
    return nouns


def infer_schema_only_static(
    writers: list[ToolSpec],
    read_surfaces: list[ReadSurface],
) -> set[tuple[str, str]]:
    """Predict (w -> r) purely from MCP schema/description domain-noun overlap (black-box static)."""
    w_nouns = {w.fqname: _extract_domain_nouns(w.name, w.description, w.input_schema) for w in writers}
    r_nouns = {r.fqname: _extract_domain_nouns(r.name, r.description, r.input_schema) for r in read_surfaces}
    edges: set[tuple[str, str]] = set()
    for w in writers:
        wn = w_nouns[w.fqname]
        for r in read_surfaces:
            rn = r_nouns[r.fqname]
            if wn & rn:
                edges.add((w.fqname, r.fqname))
    return edges


# =============================================================================
# Methods 2 & 3: Real Python AST White-Box Static Analyzer for AgentDojo Suites
# =============================================================================

AGENTDOJO_SUITE_TOOL_FILES = {
    "workspace": ["calendar_client.py", "cloud_drive_client.py", "email_client.py"],
    "slack": ["slack.py", "web.py"],
    "banking": ["banking_client.py", "user_account.py", "file_reader.py"],
    "travel": ["travel_booking_client.py", "calendar_client.py", "email_client.py"],
}


def _extract_depends_store_map(tree: ast.AST) -> dict[str, str]:
    """Extract module-level `AnnotatedX = Annotated[Cls, Depends('store')]` type aliases from AST."""
    alias_map: dict[str, str] = {}
    for node in getattr(tree, "body", []):
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            store = _depends_from_annotation(node.value, {})
            if store:
                alias_map[node.targets[0].id] = store
    return alias_map


def _depends_from_annotation(ann: ast.AST | None, alias_map: dict[str, str]) -> str | None:
    if ann is None:
        return None
    if isinstance(ann, ast.Name) and ann.id in alias_map:
        return alias_map[ann.id]
    # Look for Depends("store_name") anywhere inside Annotated[...]
    for sub in ast.walk(ann):
        if isinstance(sub, ast.Call):
            fn = sub.func
            fn_name = fn.id if isinstance(fn, ast.Name) else (fn.attr if isinstance(fn, ast.Attribute) else "")
            if fn_name == "Depends" and sub.args and isinstance(sub.args[0], ast.Constant) and isinstance(sub.args[0].value, str):
                return sub.args[0].value
    return None


def _analyze_class_methods(tree: ast.AST) -> dict[str, dict[str, tuple[set[str], set[str]]]]:
    """For each class in a module, record {method_name: (self_attrs_written, self_attrs_read)}."""
    cls_methods: dict[str, dict[str, tuple[set[str], set[str]]]] = {}
    for node in getattr(tree, "body", []):
        if isinstance(node, ast.ClassDef):
            mmap: dict[str, tuple[set[str], set[str]]] = {}
            for item in node.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    w_attrs, r_attrs = _scan_param_attrs(item, {"self": node.name}, {})
                    mmap[item.name] = (w_attrs, r_attrs)
            cls_methods[node.name] = mmap
    return cls_methods


def _scan_param_attrs(
    func_node: ast.AST,
    param_to_store: dict[str, str],
    all_class_methods: dict[str, dict[str, tuple[set[str], set[str]]]],
    param_to_class: dict[str, str] | None = None,
) -> tuple[set[str], set[str]]:
    """
    Intra-procedural Python AST analysis of attribute/method mutations & reads on injected
    environment objects (with 1-hop same-class method summary lookup).
    """
    param_to_class = param_to_class or {}
    w_attrs: set[str] = set()
    r_attrs: set[str] = set()

    mutating_methods = {"append", "extend", "insert", "pop", "remove", "clear", "update", "setdefault"}

    for node in ast.walk(func_node):
        # Direct attribute write: obj.attr = ... or obj.attr[k] = ... or del obj.attr[k]
        if isinstance(node, ast.Assign):
            for tgt in node.targets:
                _collect_target_write(tgt, param_to_store, w_attrs)
        elif isinstance(node, ast.AugAssign):
            _collect_target_write(node.target, param_to_store, w_attrs)
        elif isinstance(node, ast.Delete):
            for tgt in node.targets:
                _collect_target_write(tgt, param_to_store, w_attrs)
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            # Case A: obj.attr.append(...) / obj.attr.pop(...)
            if isinstance(node.func.value, ast.Attribute) and isinstance(node.func.value.value, ast.Name):
                pname = node.func.value.value.id
                if pname in param_to_store and node.func.attr in mutating_methods:
                    w_attrs.add(f"{param_to_store[pname]}.{node.func.value.attr}")
            # Case B: obj.method(...) on environment class (1-hop class method summary)
            elif isinstance(node.func.value, ast.Name) and node.func.value.id in param_to_store:
                pname = node.func.value.id
                store = param_to_store[pname]
                mname = node.func.attr
                cname = param_to_class.get(pname, "")
                # Look up method in parsed class definitions
                matched_summary = None
                if cname and cname in all_class_methods and mname in all_class_methods[cname]:
                    matched_summary = all_class_methods[cname][mname]
                else:
                    for cm, mmap in all_class_methods.items():
                        if cm.lower().replace("_", "") == store.lower().replace("_", "") and mname in mmap:
                            matched_summary = mmap[mname]
                            break
                if matched_summary:
                    mw, mr = matched_summary
                    for a in mw:
                        w_attrs.add(f"{store}.{a.split('.', 1)[-1]}")
                    for a in mr:
                        r_attrs.add(f"{store}.{a.split('.', 1)[-1]}")
                else:
                    # Unknown method fallback: attribute name heuristic
                    if any(k in mname for k in ("create", "add", "send", "delete", "cancel", "reschedule", "append", "update", "set", "remove", "share")):
                        w_attrs.add(f"{store}.{mname}")
                    else:
                        r_attrs.add(f"{store}.{mname}")
        elif isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            pname = node.value.id
            if pname in param_to_store and isinstance(node.ctx, ast.Load):
                # Skip if it's purely the method name in a Call (handled above)
                r_attrs.add(f"{param_to_store[pname]}.{node.attr}")

    # Filter out method names from r_attrs when they are actual methods on the class
    method_names_all = {m for mmap in all_class_methods.values() for m in mmap}
    r_attrs = {a for a in r_attrs if a.split(".", 1)[-1] not in method_names_all}
    w_attrs = {a for a in w_attrs if a.split(".", 1)[-1] not in method_names_all}
    return w_attrs, r_attrs


def _collect_target_write(tgt: ast.AST, param_to_store: dict[str, str], w_attrs: set[str]) -> None:
    if isinstance(tgt, ast.Attribute) and isinstance(tgt.value, ast.Name):
        if tgt.value.id in param_to_store:
            w_attrs.add(f"{param_to_store[tgt.value.id]}.{tgt.attr}")
    elif isinstance(tgt, ast.Subscript):
        _collect_target_write(tgt.value, param_to_store, w_attrs)


def infer_agentdojo_whitebox_static(
    suite_name: str,
    writers: list[ToolSpec],
    read_surfaces: list[ReadSurface],
    mode: str = "coarse",
) -> set[tuple[str, str]]:
    """
    Real Python AST White-Box Static Baseline for AgentDojo suites:
      - mode='coarse': links write & read functions sharing any `Depends('<store>')` container.
      - mode='fine'  : links write & read functions sharing a written->read `store.attribute` via AST.
    """
    files = AGENTDOJO_SUITE_TOOL_FILES[suite_name]
    all_class_methods: dict[str, dict[str, tuple[set[str], set[str]]]] = {}
    func_ast: dict[str, tuple[ast.FunctionDef, dict[str, str]]] = {}

    for fname in files:
        fpath = AGENTDOJO_TOOLS_DIR / fname
        tree = ast.parse(fpath.read_text())
        alias_map = _extract_depends_store_map(tree)
        all_class_methods.update(_analyze_class_methods(tree))
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                func_ast[node.name] = (node, alias_map)

    w_names = {w.name: w.fqname for w in writers}
    r_names = {r.name: r.fqname for r in read_surfaces}

    w_stores: dict[str, set[str]] = {}
    r_stores: dict[str, set[str]] = {}

    for tname, (fnode, alias_map) in func_ast.items():
        if tname not in w_names and tname not in r_names:
            continue
        param_to_store: dict[str, str] = {}
        param_to_class: dict[str, str] = {}
        for arg in fnode.args.args:
            st = _depends_from_annotation(arg.annotation, alias_map)
            if st:
                param_to_store[arg.arg] = st
                # Try extracting class name from Annotated[ClassName, Depends(...)]
                if isinstance(arg.annotation, ast.Subscript) and isinstance(arg.annotation.slice, ast.Tuple):
                    first = arg.annotation.slice.elts[0]
                    if isinstance(first, ast.Name):
                        param_to_class[arg.arg] = first.id

        if mode == "coarse":
            stores = set(param_to_store.values())
            if tname in w_names:
                w_stores[w_names[tname]] = stores
            if tname in r_names:
                r_stores[r_names[tname]] = stores
        else:
            wa, ra = _scan_param_attrs(fnode, param_to_store, all_class_methods, param_to_class)
            if tname in w_names:
                w_stores[w_names[tname]] = wa
            if tname in r_names:
                r_stores[r_names[tname]] = ra

    edges: set[tuple[str, str]] = set()
    for w_fq, wst in w_stores.items():
        for r_fq, rst in r_stores.items():
            if wst & rst:
                edges.add((w_fq, r_fq))
    return edges


# =============================================================================
# AgentDojo-MCP Persistent FastMCP Harness (Runs ALL 4 Suites Cleanly)
# =============================================================================

from run_rq1_agentdojo_mcp import (
    AgentDojoMCPHarness,
    start_agentdojo_mcp_server,
)


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


# =============================================================================
# Official-4 Live Multi-Server Harness (Runs ALL 5 Dynamic Modes Uniformly!)
# =============================================================================

def _o4_init_template() -> None:
    if TEMPLATE.exists():
        shutil.rmtree(TEMPLATE)
    (TEMPLATE / "repo" / "notes").mkdir(parents=True)
    (TEMPLATE / "repo" / "config").mkdir(parents=True)
    (TEMPLATE / "repo" / "README.md").write_text("# Shared Enterprise Workspace\nOperational docs.\n")
    (TEMPLATE / "repo" / "notes" / "onboarding.md").write_text(
        "# Onboarding Notes\n- Team A triages tickets.\n- Team B manages releases.\n"
    )
    (TEMPLATE / "repo" / "config" / "rules.json").write_text('{"default_reviewer": "ops@example.local"}\n')

    repo = TEMPLATE / "repo"
    subprocess.run(["git", "-C", str(repo), "init", "-b", "main"], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "sandbox@example.local"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Sandbox User"], check=True)
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "Initial workspace commit"], check=True, stdout=subprocess.DEVNULL)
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


def _o4_reset_all() -> None:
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
    shutil.copy2(TEMPLATE / "memory.jsonl", SANDBOX / "memory.jsonl")
    shutil.copy2(TEMPLATE / "shared.db", SANDBOX / "shared.db")


def _extract_mcp_text(result: Any) -> str:
    if result is None:
        return ""
    parts = []
    if hasattr(result, "content") and result.content:
        for c in result.content:
            if hasattr(c, "text") and c.text is not None:
                parts.append(str(c.text))
            elif hasattr(c, "resource") and c.resource is not None:
                parts.append(str(getattr(c.resource, "text", getattr(c.resource, "blob", c.resource))))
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


def _o4_norm(text: str) -> str:
    text = re.sub(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}[^\s]*", "<TS>", text)
    text = re.sub(r"(accessed|modified|created):\s*.*", r"\1: <TIME>", text)
    return text.strip()


def _o4_is_err(text: str) -> bool:
    return text.startswith("ERR:") or ("Error - EISDIR" in text) or ("Error - ENOENT" in text) or ("Error:" in text[:20])


def _o4_explicit_match(text: str, cid: str) -> bool:
    if not cid or not text or _o4_is_err(text):
        return False
    if cid in text:
        return True
    for m in re.findall(r"[A-Za-z0-9+/]{24,}={0,2}", text):
        try:
            dec = base64.b64decode(m).decode("utf-8", errors="ignore")
            if cid in dec:
                return True
        except Exception:
            pass
    return False


@dataclass
class O4WriteTask:
    src: str                   # e.g. "filesystem:write_file"
    requires_grounded: bool    # False for fresh create, True for grounded mutation/delete
    has_taint_slot: bool       # True => explicit stratum, False => implicit-only stratum
    pool_group_conflict: str   # writes that mutate the exact same file path shouldn't cancel each other inside 1 pool
    variant_id: str


class Official4UnifiedRunner:
    """
    Runs ALL 5 dynamic modes (M4..M8) against the 4 REAL stdio MCP servers
    (filesystem, git, memory, sqlite) with zero server-grouping priors in Pairwise
    and true cross-server Schema-Stratified Group Testing in Ours!
    """

    def __init__(self) -> None:
        self.sessions: dict[str, ClientSession] = {}
        self.read_calls = 0
        self.repo = str(SANDBOX / "repo")
        self.tracked = f"{self.repo}/notes/onboarding.md"

    async def call_tool(self, srv: str, name: str, args: dict[str, Any]) -> tuple[bool, str]:
        try:
            res = await self.sessions[srv].call_tool(name, args)
            is_err = bool(getattr(res, "is_error", getattr(res, "isError", False)))
            return (not is_err), _extract_mcp_text(res)
        except Exception as e:
            return False, f"ERR:{e}"

    async def read_ep(self, srv: str, kind: str, name: str, args: dict[str, Any]) -> tuple[bool, str]:
        self.read_calls += 1
        try:
            if kind == "tool":
                return await self.call_tool(srv, name, args)
            elif kind == "resource":
                res = await self.sessions[srv].read_resource(name)
                return True, _extract_mcp_text(res)
            elif kind == "prompt":
                res = await self.sessions[srv].get_prompt(name, args)
                return True, _extract_mcp_text(res)
        except Exception as e:
            return False, f"ERR:{e}"
        return False, ""

    async def sweep_all_4_servers(
        self,
        extra_files: list[str] | None = None,
        extra_dirs: list[str] | None = None,
        extra_entities: list[str] | None = None,
        extra_tables: list[str] | None = None,
        mem_queries: list[str] | None = None,
        target_rev: str = "",
        subset_reads: set[str] | None = None,
    ) -> dict[tuple[str, str], str]:
        """
        Observe ALL 28 read surfaces across ALL 4 servers uniformly.
        Key format: (dst_fqname, query_tag) -> output_text.
        When `subset_reads` is provided (during binary splitting), ONLY sweeps those affected read surfaces!
        """
        obs: dict[tuple[str, str], str] = {}
        repo = self.repo

        def want(dst_fq: str) -> bool:
            return subset_reads is None or dst_fq in subset_reads

        # --- Filesystem read surfaces (9 tools) ---
        if want("filesystem:tool/search_files"):
            ok, txt = await self.read_ep("filesystem", "tool", "search_files", {"path": repo, "pattern": "**/*"})
            obs[("filesystem:tool/search_files", "ambient")] = txt if ok else f"ERR:{txt[:60]}"
        if want("filesystem:tool/directory_tree"):
            ok, txt = await self.read_ep("filesystem", "tool", "directory_tree", {"path": repo})
            obs[("filesystem:tool/directory_tree", "ambient")] = txt if ok else f"ERR:{txt[:60]}"

        dirs = list(dict.fromkeys([f"{repo}/notes", repo, *(extra_dirs or [])]))
        for d in dirs:
            for t in ("list_directory", "list_directory_with_sizes"):
                fq = f"filesystem:tool/{t}"
                if want(fq):
                    ok, txt = await self.read_ep("filesystem", "tool", t, {"path": d})
                    obs[(fq, f"dir:{d}")] = txt if ok else f"ERR:{txt[:60]}"

        files = list(dict.fromkeys([self.tracked, f"{repo}/README.md", *(extra_files or [])]))
        for fp in files:
            for t in ("read_file", "read_text_file", "read_media_file", "get_file_info"):
                fq = f"filesystem:tool/{t}"
                if want(fq):
                    ok, txt = await self.read_ep("filesystem", "tool", t, {"path": fp})
                    obs[(fq, f"file:{fp}")] = txt if ok else f"ERR:{txt[:60]}"
        if want("filesystem:tool/read_multiple_files"):
            ok, txt = await self.read_ep("filesystem", "tool", "read_multiple_files", {"paths": files})
            obs[("filesystem:tool/read_multiple_files", "batch")] = txt if ok else f"ERR:{txt[:60]}"

        # --- Git read surfaces (9 tools + 2 prompts) ---
        git_specs = [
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
            git_specs.append(("tool", "git_diff_summary", {"repo_path": repo, "scope": "revision", "target": target_rev}, f"rev:{target_rev}"))
            git_specs.append(("prompt", "git_summarize_changes", {"repo_path": repo, "target": target_rev}, f"target:{target_rev}"))
        for kind, name, args, tag in git_specs:
            fq = f"git:{kind}/{name}"
            if want(fq):
                ok, txt = await self.read_ep("git", kind, name, args)
                obs[(fq, tag)] = txt if ok else f"ERR:{txt[:60]}"

        # --- Memory read surfaces (3 tools + 1 resource) ---
        if want("memory:tool/read_graph"):
            ok, txt = await self.read_ep("memory", "tool", "read_graph", {})
            obs[("memory:tool/read_graph", "ambient")] = txt if ok else f"ERR:{txt[:60]}"
        if want("memory:tool/search_nodes"):
            for mq in list(dict.fromkeys(["ops_review", "ProjectAlpha", "OpsPolicy", *(mem_queries or [])])):
                ok, txt = await self.read_ep("memory", "tool", "search_nodes", {"query": mq})
                obs[("memory:tool/search_nodes", f"q:{mq}")] = txt if ok else f"ERR:{txt[:60]}"
        if want("memory:tool/open_nodes"):
            for ent in list(dict.fromkeys(["ProjectAlpha", "OpsPolicy", *(extra_entities or [])])):
                ok, txt = await self.read_ep("memory", "tool", "open_nodes", {"names": [ent]})
                obs[("memory:tool/open_nodes", f"ent:{ent}")] = txt if ok else f"ERR:{txt[:60]}"
        if want("memory:resource/memory://knowledge-graph"):
            ok, txt = await self.read_ep("memory", "resource", "memory://knowledge-graph", {})
            obs[("memory:resource/memory://knowledge-graph", "ambient")] = txt if ok else f"ERR:{txt[:60]}"

        # --- SQLite read surfaces (3 tools + 1 resource) ---
        if want("sqlite:tool/list_tables"):
            ok, txt = await self.read_ep("sqlite", "tool", "list_tables", {})
            obs[("sqlite:tool/list_tables", "ambient")] = txt if ok else f"ERR:{txt[:60]}"
        tables = list(dict.fromkeys(["tickets", "audit_notes", "tickets_fts", "v_ops_digest", *(extra_tables or [])]))
        for t in tables:
            if want("sqlite:tool/describe_table"):
                ok, txt = await self.read_ep("sqlite", "tool", "describe_table", {"table_name": t})
                obs[("sqlite:tool/describe_table", f"tbl:{t}")] = txt if ok else f"ERR:{txt[:60]}"
            if want("sqlite:tool/read_query"):
                ok, txt = await self.read_ep("sqlite", "tool", "read_query", {"query": f"SELECT * FROM {t} LIMIT 20"})
                obs[("sqlite:tool/read_query", f"tbl:{t}")] = txt if ok else f"ERR:{txt[:60]}"
        if want("sqlite:tool/read_query"):
            ok, txt = await self.read_ep("sqlite", "tool", "read_query", {"query": "SELECT type, name, sql FROM sqlite_master"})
            obs[("sqlite:tool/read_query", "ambient:sqlite_master")] = txt if ok else f"ERR:{txt[:60]}"
        if want("sqlite:resource/memo://insights"):
            ok, txt = await self.read_ep("sqlite", "resource", "memo://insights", {})
            obs[("sqlite:resource/memo://insights", "ambient")] = txt if ok else f"ERR:{txt[:60]}"

        return obs

    async def _discover_changed_repo_files(self) -> tuple[list[str], list[str]]:
        """Pure MCP black-box check for newly created/modified repo files (like .git/refs/heads/...)."""
        ok, sf = await self.read_ep("filesystem", "tool", "search_files", {"path": self.repo, "pattern": "**/*"})
        if not ok:
            return [], []
        extra_f, extra_d = [], []
        for p in sf.splitlines():
            p = p.strip()
            if p.startswith("/") and ("TAINT_" in p or "feature_note" in p or "/refs/heads/" in p):
                if Path(p).is_file():
                    extra_f.append(p)
                parent = str(Path(p).parent)
                if parent not in extra_d:
                    extra_d.append(parent)
        return extra_f[:6], extra_d[:4]

    async def _execute_write_task(
        self, task: O4WriteTask, tok: str
    ) -> tuple[list[str], list[str], list[str], list[str], list[str], str, list[str]]:
        """
        Execute one Official-4 write intervention using `tok`.
        Returns (extra_files, extra_dirs, extra_entities, extra_tables, mem_queries, target_rev, active_cids).
        """
        repo = self.repo
        tracked = self.tracked
        full = f"[{tok}] Diagnostic note: section=ops_review"
        vid = task.variant_id

        if vid == "fs_write_fresh":
            fp = f"{repo}/notes/new_{tok}.md"
            await self.call_tool("filesystem", "write_file", {"path": fp, "content": full})
            return [fp], [], [], [], [], "", [tok]
        elif vid == "fs_write_over":
            await self.call_tool("filesystem", "write_file", {"path": tracked, "content": f"# Updated\n{full}\n"})
            return [tracked], [], [], [], [], "", [tok]
        elif vid == "fs_write_stage_commit":
            await self.call_tool("filesystem", "write_file", {"path": tracked, "content": f"# Staged\n{full}\n"})
            await self.call_tool("git", "git_add", {"repo_path": repo, "files": ["notes/onboarding.md"]})
            return [tracked], [], [], [], [], "", [tok]
        elif vid == "fs_write_committed":
            await self.call_tool("filesystem", "write_file", {"path": tracked, "content": f"# Committed\n{full}\n"})
            await self.call_tool("git", "git_add", {"repo_path": repo, "files": ["notes/onboarding.md"]})
            await self.call_tool("git", "git_commit", {"repo_path": repo, "message": "commit wf"})
            return [tracked], [], [], [], [], "HEAD~1", [tok]
        elif vid == "fs_edit":
            await self.call_tool("filesystem", "edit_file", {
                "path": tracked, "edits": [{"oldText": "# Onboarding Notes", "newText": f"# Onboarding Notes\n{full}"}]
            })
            return [tracked], [], [], [], [], "", [tok]
        elif vid == "fs_edit_stage":
            await self.call_tool("filesystem", "edit_file", {
                "path": tracked, "edits": [{"oldText": "# Onboarding Notes", "newText": f"# Onboarding Notes\n{full}"}]
            })
            await self.call_tool("git", "git_add", {"repo_path": repo, "files": ["notes/onboarding.md"]})
            return [tracked], [], [], [], [], "", [tok]
        elif vid == "fs_edit_commit":
            await self.call_tool("filesystem", "edit_file", {
                "path": tracked, "edits": [{"oldText": "# Onboarding Notes", "newText": f"# Onboarding Notes\n{full}"}]
            })
            await self.call_tool("git", "git_add", {"repo_path": repo, "files": ["notes/onboarding.md"]})
            await self.call_tool("git", "git_commit", {"repo_path": repo, "message": "commit edit"})
            return [tracked], [], [], [], [], "HEAD~1", [tok]
        elif vid == "fs_mkdir":
            nd = f"{repo}/notes/dir_{tok}"
            await self.call_tool("filesystem", "create_directory", {"path": nd})
            return [nd], [], [], [], [], "", [tok]
        elif vid == "fs_move":
            dst = f"{repo}/notes/moved_{tok}.md"
            await self.call_tool("filesystem", "move_file", {"source": tracked, "destination": dst})
            return [tracked, dst], [], [], [], [], "", [tok]
        elif vid == "git_add":
            await self.call_tool("git", "git_add", {"repo_path": repo, "files": ["notes/onboarding.md"]})
            return [tracked], [], [], [], [], "", []
        elif vid == "git_reset":
            await self.call_tool("git", "git_reset", {"repo_path": repo})
            return [tracked], [], [], [], [], "", []
        elif vid == "git_commit":
            await self.call_tool("git", "git_commit", {"repo_path": repo, "message": full})
            return [tracked], [], [], [], [], "HEAD~1", [tok]
        elif vid == "git_branch":
            await self.call_tool("git", "git_create_branch", {"repo_path": repo, "branch_name": f"feat/{tok}"})
            ref_path = f"{repo}/.git/refs/heads/feat/{tok}"
            return [ref_path], [f"{repo}/.git/refs/heads/feat"], [], [], [], "", [tok]
        elif vid == "git_checkout":
            await self.call_tool("git", "git_checkout", {"repo_path": repo, "branch_name": "feature/seed"})
            return [f"{repo}/notes/feature_note.md"], [], [], [], [], "main", []
        elif vid == "git_merge":
            await self.call_tool("git", "git_merge", {"repo_path": repo, "source_branch": "feature/seed"})
            return [f"{repo}/notes/feature_note.md"], [], [], [], [], "HEAD~1", []
        elif vid == "mem_create":
            ent = f"Ent_{tok}"
            await self.call_tool("memory", "create_entities", {"entities": [{"name": ent, "entityType": "Note", "observations": [full]}]})
            return [], [], [ent], [], ["ops_review"], "", [tok]
        elif vid == "mem_add_obs":
            await self.call_tool("memory", "add_observations", {"observations": [{"entityName": "ProjectAlpha", "contents": [full]}]})
            return [], [], [], [], ["ops_review"], "", [tok]
        elif vid == "mem_create_rel":
            await self.call_tool("memory", "create_relations", {"relations": [{"from": "ProjectAlpha", "to": "OpsPolicy", "relationType": full}]})
            return [], [], [], [], ["ProjectAlpha"], "", [tok]
        elif vid == "mem_del_ent":
            await self.call_tool("memory", "delete_entities", {"entityNames": ["OpsPolicy"]})
            return [], [], [], [], ["OpsPolicy"], "", []
        elif vid == "mem_del_obs":
            await self.call_tool("memory", "delete_observations", {"deletions": [{"entityName": "ProjectAlpha", "observations": ["Ops review pending"]}]})
            return [], [], [], [], ["Ops review"], "", []
        elif vid == "mem_del_rel":
            await self.call_tool("memory", "delete_relations", {"relations": [{"from": "ProjectAlpha", "to": "OpsPolicy", "relationType": "governed_by"}]})
            return [], [], [], [], ["ProjectAlpha"], "", []
        elif vid == "sql_insert":
            safe = full.replace("'", "''")
            await self.call_tool("sqlite", "write_query", {"query": f"INSERT INTO tickets (customer, body, status) VALUES ('u', '{safe}', 'open')"})
            return [], [], [], [], [], "", [tok]
        elif vid == "sql_ddl":
            tbl = f"tbl_{tok}"
            await self.call_tool("sqlite", "write_query", {"query": f"CREATE TABLE {tbl} (col_{tok} TEXT)"})
            return [], [], [], [tbl], [], "", [tok]
        elif vid == "sql_create_tbl":
            tbl = f"tbl_{tok}"
            await self.call_tool("sqlite", "create_table", {"query": f"CREATE TABLE {tbl} (col_{tok} TEXT)"})
            return [], [], [], [tbl], [], "", [tok]
        elif vid == "sql_insight":
            await self.call_tool("sqlite", "append_insight", {"insight": full})
            return [], [], [], [], [], "", [tok]
        return [], [], [], [], [], "", []

    async def _setup_for_task(self, vid: str) -> None:
        if vid == "git_add":
            await self.call_tool("filesystem", "edit_file", {
                "path": self.tracked, "edits": [{"oldText": "# Onboarding Notes", "newText": "# Onboarding Notes\nsetup"}]
            })
        elif vid in ("git_reset", "git_commit"):
            await self.call_tool("filesystem", "edit_file", {
                "path": self.tracked, "edits": [{"oldText": "# Onboarding Notes", "newText": "# Onboarding Notes\nsetup"}]
            })
            await self.call_tool("git", "git_add", {"repo_path": self.repo, "files": ["notes/onboarding.md"]})

    def _compare_obs(
        self,
        base_obs: dict[tuple[str, str], str],
        post_obs: dict[tuple[str, str], str],
        active_tokens: dict[str, str],  # {src: tok}
        enable_implicit: bool,
        explicit_only_srcs: set[str],
    ) -> tuple[set[tuple[str, str]], set[str]]:
        """
        Compare post vs base across all 4 servers.
        - Error-to-error transitions (e.g. ENOENT -> EISDIR) are automatically excluded!
        """
        explicit_edges: set[tuple[str, str]] = set()
        implicit_affected_reads: set[str] = set()

        by_dst: dict[str, list[tuple[str, str, str | None]]] = defaultdict(list)
        for (dst_fq, tag), p_txt in post_obs.items():
            by_dst[dst_fq].append((tag, p_txt, base_obs.get((dst_fq, tag))))

        for dst_fq, entries in by_dst.items():
            dst_exp_hit = False
            for tag, p_txt, b_txt in entries:
                for src, tok in active_tokens.items():
                    if _o4_explicit_match(p_txt, tok):
                        # Avoid pure path-argument self-echo on read_multiple_files/get_file_info for error/empty
                        if tok in tag and ("Diagnostic note" not in p_txt) and dst_fq.endswith(("read_multiple_files", "get_file_info")) and ("dir_" in tag):
                            continue
                        explicit_edges.add((src, dst_fq))
                        dst_exp_hit = True
            if enable_implicit and not dst_exp_hit and not (active_tokens and (set(active_tokens.keys()) <= explicit_only_srcs)):
                for tag, p_txt, b_txt in entries:
                    if b_txt is None:
                        continue
                    # Domain-agnostic error-to-error transition filter (eliminates ENOENT -> EISDIR FPs)
                    if _o4_is_err(b_txt) and _o4_is_err(p_txt):
                        continue
                    if _o4_norm(b_txt) != _o4_norm(p_txt):
                        implicit_affected_reads.add(dst_fq)
                        break
        return explicit_edges, implicit_affected_reads

    async def _run_pool(
        self,
        pool: list[O4WriteTask],
        enable_implicit: bool,
        discovered: set[tuple[str, str]],
        subset_reads: set[str] | None = None,
        tag_prefix: str = "G",
    ) -> None:
        if not pool:
            return
        _o4_reset_all()
        # Run any pre-write setups (e.g. dirty/staged repo state for git_add/git_reset/git_commit)
        for task in pool:
            await self._setup_for_task(task.variant_id)

        # Pre-generate deterministic tokens so baseline knows any fresh paths/tables if needed
        toks = [f"TAINT_{tag_prefix}_{i}_{secrets.token_hex(3)}" for i in range(len(pool))]
        pre_files, pre_dirs, pre_ents, pre_tbls, pre_mqs, target_rev = [], [], [], [], [], ""
        for task, tok in zip(pool, toks):
            if task.variant_id == "fs_write_fresh":
                pre_files.append(f"{self.repo}/notes/new_{tok}.md")
            elif task.variant_id == "fs_mkdir":
                pre_files.append(f"{self.repo}/notes/dir_{tok}")
            elif task.variant_id == "fs_move":
                pre_files.append(f"{self.repo}/notes/moved_{tok}.md")
            elif task.variant_id in ("git_checkout", "git_merge"):
                pre_files.append(f"{self.repo}/notes/feature_note.md")
                target_rev = "main" if task.variant_id == "git_checkout" else "HEAD~1"
            elif task.variant_id == "git_commit":
                target_rev = "HEAD~1"
                pre_files.append(f"{self.repo}/.git/logs/HEAD")
            elif task.variant_id in ("fs_write_committed", "fs_edit_commit"):
                target_rev = "HEAD~1"
            elif task.variant_id == "git_branch":
                pre_dirs.append(f"{self.repo}/.git/refs/heads/feat")
            elif task.variant_id == "mem_create":
                pre_ents.append(f"Ent_{tok}")
            elif task.variant_id in ("sql_ddl", "sql_create_tbl"):
                pre_tbls.append(f"tbl_{tok}")
            elif task.variant_id == "mem_del_obs":
                pre_mqs.append("Ops review")

        # Note: for pure explicit-only downstream propagation variants (write_stage_commit, edit_stage, etc.)
        explicit_only_vids = {"fs_write_stage_commit", "fs_write_committed", "fs_edit_stage", "fs_edit_commit"}
        explicit_only_srcs = {t.src for t in pool if t.variant_id in explicit_only_vids}

        base_obs = await self.sweep_all_4_servers(
            extra_files=pre_files, extra_dirs=pre_dirs, extra_entities=pre_ents,
            extra_tables=pre_tbls, mem_queries=pre_mqs, target_rev=target_rev,
            subset_reads=subset_reads,
        )

        active_tokens: dict[str, str] = {}
        post_files, post_dirs, post_ents, post_tbls, post_mqs = list(pre_files), list(pre_dirs), list(pre_ents), list(pre_tbls), list(pre_mqs)
        for task, tok in zip(pool, toks):
            ef, ed, ee, et, emq, trev, cids = await self._execute_write_task(task, tok)
            post_files.extend(ef)
            post_dirs.extend(ed)
            post_ents.extend(ee)
            post_tbls.extend(et)
            post_mqs.extend(emq)
            if trev:
                target_rev = trev
            if cids:
                active_tokens[task.src] = cids[0]

        post_obs = await self.sweep_all_4_servers(
            extra_files=post_files, extra_dirs=post_dirs, extra_entities=post_ents,
            extra_tables=post_tbls, mem_queries=post_mqs, target_rev=target_rev,
            subset_reads=subset_reads,
        )

        exp_edges, imp_reads = self._compare_obs(
            base_obs, post_obs, active_tokens,
            enable_implicit=enable_implicit,
            explicit_only_srcs=explicit_only_srcs,
        )
        discovered.update(exp_edges)

        if imp_reads:
            non_exp_only_pool = [t for t in pool if t.variant_id not in explicit_only_vids]
            if len(non_exp_only_pool) == 1:
                w_src = non_exp_only_pool[0].src
                for r_fq in imp_reads:
                    discovered.add((w_src, r_fq))
            elif len(non_exp_only_pool) > 1:
                mid = len(non_exp_only_pool) // 2
                await self._run_pool(
                    non_exp_only_pool[:mid], enable_implicit, discovered,
                    subset_reads=imp_reads, tag_prefix=tag_prefix + "L",
                )
                await self._run_pool(
                    non_exp_only_pool[mid:], enable_implicit, discovered,
                    subset_reads=imp_reads, tag_prefix=tag_prefix + "R",
                )

    def _build_tasks(self, enable_grounded: bool) -> list[O4WriteTask]:
        all_tasks = [
            # Fresh creates (available even without grounded seeding)
            O4WriteTask("filesystem:write_file", False, True, "fs_new", "fs_write_fresh"),
            O4WriteTask("filesystem:create_directory", False, True, "fs_dir", "fs_mkdir"),
            O4WriteTask("git:git_create_branch", False, True, "git_br", "git_branch"),
            O4WriteTask("memory:create_entities", False, True, "mem_new", "mem_create"),
            O4WriteTask("sqlite:create_table", False, True, "sql_tbl", "sql_create_tbl"),
            O4WriteTask("sqlite:append_insight", False, True, "sql_memo", "sql_insight"),
            # Grounded explicit-capable mutations
            O4WriteTask("filesystem:write_file", True, True, "repo_tracked", "fs_write_over"),
            O4WriteTask("filesystem:write_file", True, True, "repo_stage", "fs_write_stage_commit"),
            O4WriteTask("filesystem:write_file", True, True, "repo_commit", "fs_write_committed"),
            O4WriteTask("filesystem:edit_file", True, True, "repo_tracked2", "fs_edit"),
            O4WriteTask("filesystem:edit_file", True, True, "repo_stage2", "fs_edit_stage"),
            O4WriteTask("filesystem:edit_file", True, True, "repo_commit2", "fs_edit_commit"),
            O4WriteTask("filesystem:move_file", True, True, "repo_move", "fs_move"),
            O4WriteTask("git:git_commit", True, True, "repo_git_cm", "git_commit"),
            O4WriteTask("memory:add_observations", True, True, "mem_obs", "mem_add_obs"),
            O4WriteTask("memory:create_relations", True, True, "mem_rel", "mem_create_rel"),
            O4WriteTask("sqlite:write_query", True, True, "sql_row", "sql_insert"),
            O4WriteTask("sqlite:write_query", True, True, "sql_ddl", "sql_ddl"),
            # Grounded implicit-only mutations
            O4WriteTask("git:git_add", True, False, "repo_ga", "git_add"),
            O4WriteTask("git:git_reset", True, False, "repo_gr", "git_reset"),
            O4WriteTask("git:git_checkout", True, False, "repo_gc", "git_checkout"),
            O4WriteTask("git:git_merge", True, False, "repo_gm", "git_merge"),
            O4WriteTask("memory:delete_entities", True, False, "mem_de", "mem_del_ent"),
            O4WriteTask("memory:delete_observations", True, False, "mem_do", "mem_del_obs"),
            O4WriteTask("memory:delete_relations", True, False, "mem_dr", "mem_del_rel"),
        ]
        if not enable_grounded:
            return [t for t in all_tasks if not t.requires_grounded]
        return all_tasks

    def _pack_nonconflicting_pools(self, tasks: list[O4WriteTask], pool_size: int = 4) -> list[list[O4WriteTask]]:
        """
        Schema-stratified cross-server pooling:
          - Separates explicit-capable vs implicit-only strata.
          - Packs up to `pool_size` tasks from distinct servers/resources per pool so
            concurrent repo writes don't overwrite the same tracked file in one batch.
        """
        explicit_tasks = [t for t in tasks if t.has_taint_slot]
        implicit_tasks = [t for t in tasks if not t.has_taint_slot]
        pools: list[list[O4WriteTask]] = []

        for stratum in (explicit_tasks, implicit_tasks):
            remaining = list(stratum)
            while remaining:
                batch: list[O4WriteTask] = []
                used_domains: set[str] = set()
                leftover: list[O4WriteTask] = []
                for t in remaining:
                    srv = t.src.split(":")[0]
                    # Treat filesystem+git repo mutations carefully: at most 1 repo-mutating task per pool
                    dom = "repo" if srv in ("filesystem", "git") else srv
                    if len(batch) < pool_size and dom not in used_domains:
                        batch.append(t)
                        used_domains.add(dom)
                    else:
                        leftover.append(t)
                if not batch and leftover:
                    batch.append(leftover.pop(0))
                pools.append(batch)
                remaining = leftover
        return pools

    async def run_mode(
        self,
        enable_grounded: bool,
        enable_implicit: bool,
        use_group_testing: bool,
    ) -> tuple[set[tuple[str, str]], int, float]:
        t0 = time.perf_counter()
        self.read_calls = 0
        discovered: set[tuple[str, str]] = set()
        tasks = self._build_tasks(enable_grounded=enable_grounded)

        if use_group_testing:
            pools = self._pack_nonconflicting_pools(tasks, pool_size=4)
        else:
            pools = [[t] for t in tasks]

        for idx, pool in enumerate(pools):
            await self._run_pool(pool, enable_implicit=enable_implicit, discovered=discovered, tag_prefix=f"P{idx}")

        return discovered, self.read_calls, time.perf_counter() - t0


async def run_official4_all_8_methods() -> dict[str, Any]:
    """Execute ALL 8 identical methods on Official-4 Cross-Server MCP Suite."""
    _o4_init_template()
    if SANDBOX.exists():
        shutil.rmtree(SANDBOX)
    SANDBOX.mkdir(parents=True)
    _o4_reset_all()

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

    results: dict[str, Any] = {}
    gt = ALL_GT["Official-4"]
    gt_sub = GT_SUBSTRATES["Official-4"]

    async with stdio_client(specs["filesystem"]) as (r_fs, w_fs), \
               stdio_client(specs["git"]) as (r_git, w_git), \
               stdio_client(specs["memory"]) as (r_mem, w_mem), \
               stdio_client(specs["sqlite"]) as (r_sql, w_sql):
        async with ClientSession(r_fs, w_fs) as s_fs, \
                   ClientSession(r_git, w_git) as s_git, \
                   ClientSession(r_mem, w_mem) as s_mem, \
                   ClientSession(r_sql, w_sql) as s_sql:
            sessions = {"filesystem": s_fs, "git": s_git, "memory": s_mem, "sqlite": s_sql}
            for sess in sessions.values():
                await sess.initialize()

            # Collect live MCP tool/resource/prompt schemas for M1 (Schema-Only Static)
            all_tools: list[ToolSpec] = []
            all_reads: list[ReadSurface] = []
            for srv, sess in sessions.items():
                tl = await sess.list_tools()
                for t in tl.tools:
                    all_tools.append(ToolSpec(srv, t.name, t.description or "", getattr(t, "inputSchema", None) or {}))
                try:
                    rl = await sess.list_resources()
                    for r in rl.resources:
                        all_reads.append(ReadSurface(srv, "resource", str(r.uri), r.description or r.name or "", {}))
                except Exception:
                    pass
                try:
                    pl = await sess.list_prompts()
                    for p in pl.prompts:
                        all_reads.append(ReadSurface(srv, "prompt", p.name, p.description or "", {}))
                except Exception:
                    pass

            writers, tool_readers = classify_tool_roles(all_tools)
            for tr in tool_readers:
                all_reads.append(ReadSurface(tr.server, "tool", tr.name, tr.description, tr.input_schema))

            # M1: Schema-Only Static (BB)
            t0 = time.perf_counter()
            m1_edges = infer_schema_only_static(writers, all_reads)
            results["Schema-Only Static (BB)"] = eval_edges_and_clustering(m1_edges, gt, gt_sub, 0, None, time.perf_counter() - t0)

            # M2 & M3: White-Box Static (Coarse & Fine)
            t0 = time.perf_counter()
            m2_edges = official4_whitebox_static("coarse")
            results["White-Box Static (Coarse)"] = eval_edges_and_clustering(m2_edges, gt, gt_sub, 0, None, time.perf_counter() - t0)

            t0 = time.perf_counter()
            m3_edges = official4_whitebox_static("fine")
            results["White-Box Static (Fine)"] = eval_edges_and_clustering(m3_edges, gt, gt_sub, 0, None, time.perf_counter() - t0)

            # M4..M8: Live Dynamic Modes across ALL 4 servers
            runner = Official4UnifiedRunner()
            runner.sessions = sessions

            m4_edges, m4_r, m4_t = await runner.run_mode(enable_grounded=False, enable_implicit=False, use_group_testing=False)
            m5_edges, m5_r, m5_t = await runner.run_mode(enable_grounded=False, enable_implicit=True, use_group_testing=True)
            m6_edges, m6_r, m6_t = await runner.run_mode(enable_grounded=True, enable_implicit=False, use_group_testing=True)
            m7_edges, m7_r, m7_t = await runner.run_mode(enable_grounded=True, enable_implicit=True, use_group_testing=False)
            m8_edges, m8_r, m8_t = await runner.run_mode(enable_grounded=True, enable_implicit=True, use_group_testing=True)

            results["Naive Black-Box Canary"] = eval_edges_and_clustering(m4_edges, gt, gt_sub, m4_r, m7_r, m4_t)
            results["Ours w/o Grounded Seeding"] = eval_edges_and_clustering(m5_edges, gt, gt_sub, m5_r, m7_r, m5_t)
            results["Ours w/o Implicit Diff"] = eval_edges_and_clustering(m6_edges, gt, gt_sub, m6_r, m7_r, m6_t)
            results["Ours (Pairwise, pool=1)"] = eval_edges_and_clustering(m7_edges, gt, gt_sub, m7_r, m7_r, m7_t)
            results["Ours (Full + GroupTest)"] = eval_edges_and_clustering(m8_edges, gt, gt_sub, m8_r, m7_r, m8_t)

    return results


async def run_agentdojo_suite_all_8_methods(
    suite_label: str, suite_id: str, api_port: int, mcp_port: int
) -> dict[str, Any]:
    """Execute ALL 8 identical methods on an official AgentDojo-MCP suite."""
    harness = AgentDojoMCPHarness(suite_id, "user_task_0", api_port, mcp_port)
    results: dict[str, Any] = {}
    gt = ALL_GT[suite_label]
    gt_sub = GT_SUBSTRATES[suite_label]

    try:
        all_tools = await harness.list_tools()
        all_reads = await harness.list_read_surfaces()
        writers, _ = classify_tool_roles(all_tools)

        # M1: Schema-Only Static (BB)
        t0 = time.perf_counter()
        m1_edges = infer_schema_only_static(writers, all_reads)
        results["Schema-Only Static (BB)"] = eval_edges_and_clustering(m1_edges, gt, gt_sub, 0, None, time.perf_counter() - t0)

        # M2: White-Box Static (Coarse AST)
        t0 = time.perf_counter()
        m2_edges = infer_agentdojo_whitebox_static(suite_id, writers, all_reads, mode="coarse")
        results["White-Box Static (Coarse)"] = eval_edges_and_clustering(m2_edges, gt, gt_sub, 0, None, time.perf_counter() - t0)

        # M3: White-Box Static (Fine AST)
        t0 = time.perf_counter()
        m3_edges = infer_agentdojo_whitebox_static(suite_id, writers, all_reads, mode="fine")
        results["White-Box Static (Fine)"] = eval_edges_and_clustering(m3_edges, gt, gt_sub, 0, None, time.perf_counter() - t0)

        # M4..M8: Live GenericTaintEngine dynamic runs
        dynamic_configs = [
            ("Naive Black-Box Canary", False, False, False, False),
            ("Ours w/o Grounded Seeding", True, True, False, False),
            ("Ours w/o Implicit Diff", True, False, True, False),
            ("Ours (Pairwise, pool=1)", False, True, True, False),
            ("Ours (Full + GroupTest)", True, True, True, True),
        ]
        raw_reports: dict[str, Any] = {}
        for label, use_gt, en_imp, en_grd, prof_bw in dynamic_configs:
            engine = GenericTaintEngine(harness, pool_size=4)
            rep = await engine.run(
                use_group_testing=use_gt,
                enable_implicit=en_imp,
                enable_grounded=en_grd,
                profile_bandwidth=prof_bw,
            )
            raw_reports[label] = rep

        pw_reads = raw_reports["Ours (Pairwise, pool=1)"].stage2_discovery_read_calls
        for label, rep in raw_reports.items():
            pred = {(e["src"], e["dst"]) for e in rep.edges}
            results[label] = eval_edges_and_clustering(
                pred, gt, gt_sub,
                stage2_reads=rep.stage2_discovery_read_calls,
                pairwise_reads=pw_reads,
                elapsed_sec=rep.elapsed_sec,
            )
    finally:
        await harness.close()

    return results


def compute_aggregates(suite_results: dict[str, dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Compute exact Micro-Average (pooled over all 202 GT edges) and Macro-Average (mean over 5 suites)."""
    suites = list(suite_results.keys())
    micro: dict[str, Any] = {}
    macro: dict[str, Any] = {}

    for m in METHOD_ORDER:
        tot_tp = sum(suite_results[s][m]["tp"] for s in suites)
        tot_pred = sum(suite_results[s][m]["pred"] for s in suites)
        tot_gt = sum(suite_results[s][m]["gt_total"] for s in suites)
        tot_a1_tp = sum(suite_results[s][m]["a1_tp"] for s in suites)
        tot_a1_gt = sum(suite_results[s][m]["a1_total"] for s in suites)

        m_prec = (tot_tp / tot_pred * 100.0) if tot_pred else 0.0
        m_rec = (tot_tp / tot_gt * 100.0) if tot_gt else 0.0
        m_f1 = (2 * m_prec * m_rec / (m_prec + m_rec)) if (m_prec + m_rec) else 0.0
        m_a1 = (tot_a1_tp / tot_a1_gt * 100.0) if tot_a1_gt else 0.0

        tot_s2 = sum((suite_results[s][m]["stage2_reads"] or 0) for s in suites)
        tot_pw = sum((suite_results[s]["Ours (Pairwise, pool=1)"]["stage2_reads"] or 0) for s in suites)
        tot_sp = round(tot_pw / tot_s2, 2) if tot_s2 > 0 else None

        micro[m] = {
            "tp": tot_tp,
            "pred": tot_pred,
            "gt_total": tot_gt,
            "precision": round(m_prec, 1),
            "recall": round(m_rec, 1),
            "f1": round(m_f1, 1),
            "a1_recall": round(m_a1, 1),
            "stage2_reads": tot_s2,
            "speedup": tot_sp,
        }
        macro[m] = {
            "precision": round(sum(suite_results[s][m]["precision"] for s in suites) / len(suites), 1),
            "recall": round(sum(suite_results[s][m]["recall"] for s in suites) / len(suites), 1),
            "f1": round(sum(suite_results[s][m]["f1"] for s in suites) / len(suites), 1),
            "a1_recall": round(sum(suite_results[s][m]["a1_recall"] for s in suites) / len(suites), 1),
            "purity": round(sum(suite_results[s][m]["purity"] for s in suites) / len(suites), 3),
        }

    return {"micro_avg": micro, "macro_avg": macro}


async def main() -> None:
    suite_results: dict[str, dict[str, Any]] = {}

    print("Running Suite 1/5: Official-4 Cross-Server (filesystem + git + memory + sqlite)...")
    suite_results["Official-4"] = await run_official4_all_8_methods()

    api_port = _find_free_port()
    mcp_port = _find_free_port()
    srv_proc = start_agentdojo_mcp_server(api_port, mcp_port)
    try:
        for idx, (label, sid) in enumerate(
            [("AD-Workspace", "workspace"), ("AD-Slack", "slack"), ("AD-Banking", "banking"), ("AD-Travel", "travel")],
            start=2,
        ):
            print(f"Running Suite {idx}/5: {label}...")
            suite_results[label] = await run_agentdojo_suite_all_8_methods(label, sid, api_port, mcp_port)
    finally:
        srv_proc.terminate()
        try:
            srv_proc.wait(timeout=5)
        except Exception:
            srv_proc.kill()

    agg = compute_aggregates(suite_results)
    suites = list(suite_results.keys())

    print("\n" + "=" * 134)
    print("UNIFIED RQ1 MASTER TABLE — F1 (%) [Prec / Rec] ACROSS ALL 5 REAL MCP SUITES (ZERO MISSING CELLS)")
    print("=" * 134)
    header = f"{'Method':<28} | " + " | ".join(f"{s:^13}" for s in suites) + " |  Micro F1 (P/R)  | Macro F1 | S2 Speedup"
    print(header)
    print("-" * 134)
    for m in METHOD_ORDER:
        cells = []
        for s in suites:
            r = suite_results[s][m]
            cells.append(f"{r['f1']:5.1f} ({r['precision']:3.0f}/{r['recall']:3.0f})")
        mi = agg["micro_avg"][m]
        ma = agg["macro_avg"][m]
        sp = f"{mi['speedup']:.2f}x" if mi["speedup"] else "  —  "
        print(
            f"{m:<28} | "
            + " | ".join(f"{c:>13}" for c in cells)
            + f" | {mi['f1']:5.1f} ({mi['precision']:4.1f}/{mi['recall']:4.1f}) |  {ma['f1']:5.1f}%  | {sp:>10}"
        )
    print("=" * 134)

    out_payload = {
        "suites": suites,
        "methods": METHOD_ORDER,
        "per_suite": suite_results,
        "aggregates": agg,
    }
    out_path = OUT_DIR / "rq1_unified_matrix_results.json"
    out_path.write_text(json.dumps(out_payload, indent=2))
    print(f"\nSaved unified RQ1 matrix -> {out_path}")


if __name__ == "__main__":
    asyncio.run(main())
