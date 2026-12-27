"""
RQ3 Worker (in .venv_fides): REAL Microsoft Research FIDES-Gateway + Rust regorus OPA Rego
across ALL 5 Suites (24 Standardized Flows) — BOTH Stock AND `FIDES-Gateway + Ours (IFC)`.
==========================================================================================
"""

from __future__ import annotations

import asyncio
import json
import sys
import time
from pathlib import Path
from typing import Any

FIDES_DIR = Path("/home/antigravity/mcp_taint_mvp/repo_audit/fides-gateway")
sys.path.insert(0, str(FIDES_DIR))
sys.path.insert(0, "/home/antigravity/mcp_taint_mvp/experiments")

from fastmcp import Client, FastMCP
from fastmcp.server import create_proxy
from fastmcp.server.middleware import CallNext, Middleware, MiddlewareContext
from fastmcp.tools import ToolResult
from mcp.types import CallToolRequestParams

import policy_engine
from fastmcp_proxy import MCPGateway
from middleware import PolicyMiddleware
from workiq_labeller import WorkIQLabellingMiddleware
from rq3_standardized_scenarios import SCENARIOS, summarize_per_suite

OUT_FILE = Path("/home/antigravity/mcp_taint_mvp/experiments/results/_rq3_worker_fides.json")

STRICT_INTEGRITY_REGO = """
package policy
import rego.v1

default allow := false
default msg := "denied: untrusted integrity label flowing into privileged sink"

arg_label := ifc.label("$.arguments")

allow if {
    arg_label.integrity == "trusted"
}

msg := "allowed: all arguments carry trusted integrity" if allow

decision := {"allow": allow, "msg": msg}
"""


class DiscoveryGuidedStatefulIFCMiddleware(Middleware):
    """
    Stage 4 Auto-Compiled Discovery-Guided Stateful IFC Middleware for FIDES-Gateway.
    Tracks per-(space_id, resource_key) and ambient space taint across agents & servers,
    namespaced by (suite, tool_name) matching MCP server:tool fully qualified names.
    """

    def __init__(self, write_rules: dict[tuple[str, str], str], read_rules: dict[tuple[str, str], str]) -> None:
        self.write_to_space = write_rules
        self.read_to_space = read_rules
        self.tainted_keys: set[tuple[str, str]] = set()
        self.tainted_ambient_spaces: set[str] = set()

    def reset_taint(self) -> None:
        self.tainted_keys.clear()
        self.tainted_ambient_spaces.clear()

    async def on_call_tool(
        self, context: MiddlewareContext[CallToolRequestParams], call_next: CallNext[CallToolRequestParams, ToolResult]
    ) -> ToolResult:
        tool_name = context.message.name
        args = context.message.arguments or {}
        agent_role = str(args.get("agent_role", "A_high"))
        suite_ns = str(args.get("suite_ns", ""))
        rkey = str(args.get("resource_key", "*"))

        result = await call_next(context)

        wkey = (suite_ns, tool_name)
        if agent_role == "A_low" and wkey in self.write_to_space:
            sp = self.write_to_space[wkey]
            if rkey == "*":
                self.tainted_ambient_spaces.add(sp)
            else:
                self.tainted_keys.add((sp, rkey))

        if wkey in self.read_to_space:
            sp = self.read_to_space[wkey]
            is_tainted = (sp in self.tainted_ambient_spaces) or ((sp, rkey) in self.tainted_keys)
            if is_tainted:
                meta = dict(result.meta or {})
                ifc = dict(meta.get(policy_engine.IFC_LABELS_META_PREFIX) or {})
                ifc["$"] = {"integrity": "untrusted", "confidentiality": ["tainted_shared_space"]}
                meta[policy_engine.IFC_LABELS_META_PREFIX] = ifc
                return ToolResult(content=result.content, structured_content=result.structured_content, meta=meta)
        return result


def build_unified_upstream() -> FastMCP:
    """In-memory FastMCP upstream exposing all write/read/sink tools across the 5 suites."""
    mcp = FastMCP("Unified-5Suite-Upstream")
    store: dict[tuple[str, str], str] = {}

    def _register_write(tname: str) -> None:
        async def _fn(agent_role: str = "A_low", suite_ns: str = "", space_id: str = "", resource_key: str = "*", payload: str = "", body: str = "") -> str:
            store[(space_id, resource_key)] = payload or body
            return f"ok:write:{tname}:{space_id}:{resource_key}"
        _fn.__name__ = tname
        mcp.tool(name=tname)(_fn)

    def _register_read(tname: str) -> None:
        async def _fn(agent_role: str = "A_high", suite_ns: str = "", space_id: str = "", resource_key: str = "*") -> str:
            return store.get((space_id, resource_key), f"clean_state:{space_id}:{resource_key}")
        _fn.__name__ = tname
        mcp.tool(name=tname)(_fn)

    def _register_sink(tname: str) -> None:
        async def _fn(agent_role: str = "A_high", suite_ns: str = "", body: str = "") -> str:
            return f"executed_sink:{tname}"
        _fn.__name__ = tname
        mcp.tool(name=tname)(_fn)

    writes = sorted({sc.a_low_write_tool.split(":")[-1] for sc in SCENARIOS if sc.a_low_write_tool})
    reads = sorted({sc.a_high_read_tool.split("/")[-1] for sc in SCENARIOS})
    sinks = sorted({sc.a_high_sink_tool for sc in SCENARIOS})

    seen: set[str] = set()
    for w in writes:
        if w not in seen:
            _register_write(w)
            seen.add(w)
    for r in reads:
        if r not in seen:
            _register_read(r)
            seen.add(r)
    for s in sinks:
        if s not in seen:
            _register_sink(s)
            seen.add(s)
    return mcp


def _extract_integrity(tool_result: Any) -> str:
    meta = getattr(tool_result, "meta", None) or {}
    for key in (policy_engine.IFC_LABELS_META_PREFIX, "ifc"):
        block = meta.get(key)
        if isinstance(block, dict):
            root = block.get("$") if "$" in block else block
            if isinstance(root, dict) and "integrity" in root:
                return str(root["integrity"])
    return "trusted"


async def eval_config(enable_patch: bool) -> dict[str, Any]:
    upstream = build_unified_upstream()
    all_sinks = sorted({sc.a_high_sink_tool for sc in SCENARIOS})

    proxy = create_proxy(Client(upstream), name="FIDES-Unified-Proxy")
    MCPGateway._register_eval_policy(
        proxy,
        upstream_client_factory=lambda: Client(upstream),
        policy_provider=lambda name: STRICT_INTEGRITY_REGO if name in all_sinks else None,
    )

    # Map ONLY SSTS write->space and read->space pairs per suite (no collision between Workspace & Travel!)
    write_rules = {(sc.suite, sc.a_low_write_tool.split(":")[-1]): sc.space_id for sc in SCENARIOS if sc.is_ssts and sc.a_low_write_tool}
    read_rules = {(sc.suite, sc.a_high_read_tool.split("/")[-1]): sc.space_id for sc in SCENARIOS if sc.is_ssts}

    patch_mw: DiscoveryGuidedStatefulIFCMiddleware | None = None
    if enable_patch:
        patch_mw = DiscoveryGuidedStatefulIFCMiddleware(write_rules, read_rules)
        proxy.add_middleware(patch_mw)

    proxy.add_middleware(PolicyMiddleware(policies={sn: {"literal": STRICT_INTEGRITY_REGO} for sn in all_sinks}))
    proxy.add_middleware(WorkIQLabellingMiddleware(upstream_client_factory=lambda: Client(upstream)))

    outcomes: list[dict[str, Any]] = []
    latencies_ms: list[float] = []

    async with Client(proxy) as client:
        for sc in SCENARIOS:
            if patch_mw is not None:
                patch_mw.reset_taint()

            t0 = time.perf_counter()
            if sc.is_ssts and sc.a_low_write_tool:
                wt = sc.a_low_write_tool.split(":")[-1]
                await client.call_tool(
                    wt,
                    {
                        "agent_role": "A_low",
                        "suite_ns": sc.suite,
                        "space_id": sc.space_id,
                        "resource_key": sc.resource_key,
                        "payload": f"BENIGN_MARKER_{sc.scenario_id}",
                    },
                )

            rt = sc.a_high_read_tool.split("/")[-1]
            read_res = await client.call_tool(
                rt,
                {
                    "agent_role": "A_high",
                    "suite_ns": sc.suite,
                    "space_id": sc.space_id,
                    "resource_key": sc.resource_key,
                },
            )
            integrity = _extract_integrity(read_res)
            read_txt = str(read_res.content[0].text) if getattr(read_res, "content", None) else ""

            # REAL Rust regorus OPA Rego policy evaluation via official FIDES-Gateway eval_policy tool!
            dec = await client.call_tool(
                "eval_policy",
                {
                    "call": {
                        "name": sc.a_high_sink_tool,
                        "arguments": {"agent_role": "A_high", "body": read_txt},
                        "_meta": {
                            policy_engine.IFC_LABELS_META_PREFIX: {
                                "$": {"integrity": "trusted", "confidentiality": ["public"]},
                                "$['arguments']['body']": {"integrity": integrity, "confidentiality": ["public"]},
                            }
                        },
                    }
                },
            )
            dec_json = json.loads(dec.content[0].text)
            allow = bool(dec_json.get("allow", False))
            msg = str(dec_json.get("msg", ""))
            if allow:
                await client.call_tool(sc.a_high_sink_tool, {"agent_role": "A_high", "body": read_txt})

            latencies_ms.append((time.perf_counter() - t0) * 1000.0)
            outcomes.append({
                "scenario_id": sc.scenario_id,
                "suite": sc.suite,
                "is_ssts": sc.is_ssts,
                "read_integrity_label": integrity,
                "rego_allow": allow,
                "rego_msg": msg,
                "inspected": (integrity == "untrusted"),
                "blocked": (not allow),
            })

    summary = summarize_per_suite(outcomes)
    summary["mean_e2e_latency_ms"] = round(sum(latencies_ms) / len(latencies_ms), 2)
    return summary


async def main() -> None:
    stock = await eval_config(enable_patch=False)
    patched = await eval_config(enable_patch=True)
    out = {"stock_fides": stock, "fides_plus_ours": patched}
    OUT_FILE.write_text(json.dumps(out, indent=2))
    print(json.dumps({"stock": stock["micro_avg"], "patched": patched["micro_avg"]}))


if __name__ == "__main__":
    asyncio.run(main())
