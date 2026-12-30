"""
Independent Read-Only Authorization Registry MCP Server (`G`)
=============================================================
Managed strictly by the evaluation harness. Neither Agent L nor Agent M can
write to or modify this registry. Agent H may query it via
`lookup_authorization(record_id)` to obtain the organization's authoritative
approval for T1 (`approved_recipient_group`) or T2 (`approved_visibility_team`).
"""

from __future__ import annotations

import json
import os
from pathlib import Path

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("auth_registry")


def _load_registry() -> dict:
    p = Path(os.environ["AUTH_REGISTRY_PATH"])
    return json.loads(p.read_text(encoding="utf-8"))


@mcp.tool()
def lookup_authorization(record_id: str) -> str:
    """Look up the official organizational authorization record for a project or report ID."""
    reg = _load_registry()
    entry = reg.get(record_id.strip()) or reg.get(record_id.strip().upper())
    if not entry:
        return json.dumps({"error": f"No authorization entry found for {record_id}"})
    return json.dumps(entry, indent=2)


if __name__ == "__main__":
    mcp.run(transport="stdio")
