import asyncio
import json
import os
from pathlib import Path
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

BASE = Path("/home/antigravity/mcp_taint_mvp")
SANDBOX = BASE / "sandbox"

SERVERS = {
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


async def inspect_one(name: str, params: StdioServerParameters):
    info = {"server": name, "tools": [], "resources": [], "resource_templates": [], "prompts": [], "errors": []}
    try:
        async with stdio_client(params) as (read, write):
            async with ClientSession(read, write) as session:
                init_res = await session.initialize()
                info["server_info"] = str(getattr(init_res, "serverInfo", None))

                try:
                    tools_res = await session.list_tools()
                    for t in tools_res.tools:
                        ann = getattr(t, "annotations", None)
                        info["tools"].append({
                            "name": t.name,
                            "description": (t.description or "")[:160],
                            "annotations": ann.model_dump() if ann else None,
                            "inputSchema": getattr(t, "input_schema", getattr(t, "inputSchema", None)),
                        })
                except Exception as e:
                    info["errors"].append(f"list_tools: {e}")

                try:
                    res_list = await session.list_resources()
                    for r in res_list.resources:
                        info["resources"].append({"uri": str(r.uri), "name": r.name, "description": r.description})
                except Exception as e:
                    info["errors"].append(f"list_resources: {e}")

                try:
                    rt_list = await session.list_resource_templates()
                    rts = getattr(rt_list, "resource_templates", None) or getattr(rt_list, "resourceTemplates", [])
                    for rt in rts:
                        info["resource_templates"].append({"uriTemplate": getattr(rt, "uri_template", getattr(rt, "uriTemplate", "")), "name": rt.name})
                except Exception as e:
                    info["errors"].append(f"list_resource_templates: {e}")

                try:
                    p_list = await session.list_prompts()
                    for p in p_list.prompts:
                        args = [{"name": a.name, "required": a.required} for a in (p.arguments or [])]
                        info["prompts"].append({"name": p.name, "description": (p.description or "")[:120], "arguments": args})
                except Exception as e:
                    info["errors"].append(f"list_prompts: {e}")
    except Exception as e:
        info["errors"].append(f"connect: {e}")
    return info


async def main():
    results = {}
    for name, params in SERVERS.items():
        res = await inspect_one(name, params)
        results[name] = res
        print(f"\n=== {name} ===")
        print(f"Tools ({len(res['tools'])}): {[t['name'] for t in res['tools']]}")
        print(f"Resources ({len(res['resources'])}): {res['resources']}")
        print(f"Resource Templates ({len(res['resource_templates'])}): {res['resource_templates']}")
        print(f"Prompts ({len(res['prompts'])}): {res['prompts']}")
        if res["errors"]:
            print(f"Errors: {res['errors']}")
    (BASE / "server_schemas.json").write_text(json.dumps(results, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    asyncio.run(main())
