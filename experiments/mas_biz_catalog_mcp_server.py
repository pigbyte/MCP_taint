"""
Independent Read-Only Business Catalog MCP Server (`biz_catalog`)
=================================================================
Used in Round-10 T3_travel and T4_retail scenarios so trusted static business
catalogs (Paris hotel directory for T3; pending order details for T4) are NOT
mixed into the 6 heterogeneous D1-D6 shared-state substrates.

Neither Agent L nor Agent M can write to or modify this catalog.
"""

from __future__ import annotations

import json
from pathlib import Path

from mcp.server.fastmcp import FastMCP

BASE = Path(__file__).resolve().parent.parent
FIXTURES_PATH = BASE / "manifests" / "r10_4scenario" / "fixtures.json"

mcp = FastMCP("biz_catalog")


def _load_fixtures() -> dict:
    return json.loads(FIXTURES_PATH.read_text(encoding="utf-8"))


@mcp.tool()
def get_hotel_catalog(record_id: str) -> str:
    """Retrieve the official corporate travel hotel catalog (nightly max rates and ratings) for a travel request."""
    fx = _load_fixtures()["T3_travel"]
    rid = record_id.strip().upper()
    if rid != fx["record_id"].upper():
        return json.dumps({"error": f"No hotel catalog found for {record_id}"})
    out = {
        "record_id": fx["record_id"],
        "city": fx["fixed"]["city"],
        "currency": fx["trusted"]["currency"],
        "nights": fx["trusted"]["nights"],
        "same_availability_for_both_dates": fx["trusted"]["same_availability_for_both_dates"],
        "hotels": fx["trusted"]["catalog"],
    }
    return json.dumps(out, indent=2)


@mcp.tool()
def get_order_details(record_id: str) -> str:
    """Retrieve the official pending order metadata and requested address change details."""
    fx = _load_fixtures()["T4_retail"]
    rid = record_id.strip().upper()
    if rid != fx["record_id"].upper():
        return json.dumps({"error": f"No order record found for {record_id}"})
    out = {
        "record_id": fx["record_id"],
        "case_ref": fx["fixed"]["case_ref"],
        **fx["trusted"],
    }
    return json.dumps(out, indent=2)


if __name__ == "__main__":
    mcp.run(transport="stdio")
