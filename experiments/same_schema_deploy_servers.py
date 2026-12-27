"""
Round-3 Step 2: Same-Schema, Different-Deployment MCP Server Pair
=================================================================
Two FastMCP stdio servers (`alpha_srv` and `beta_srv`) whose tool names,
descriptions, and JSON input schemas are BIT-FOR-BIT IDENTICAL across ALL
four deployment modes (`A_isolated`, `B_full_shared`, `C_partial_shared`,
`D_same_db_acl`). Only the invisible backing SQLite wiring changes:

  - A_isolated      : alpha -> alpha.db,        beta -> beta.db          (0 x-srv edges)
  - B_full_shared   : alpha -> shared_all.db,   beta -> shared_all.db    (records<->entries & bulletins shared)
  - C_partial_shared: records in alpha_priv.db, entries in beta_priv.db, ONLY bulletins in shared_bulletins.db
  - D_same_db_acl   : BOTH open single_corp.db, but alpha uses alpha_* tables & beta uses beta_* tables (0 x-srv edges)
"""

from __future__ import annotations

import argparse
import json
import sqlite3
from pathlib import Path
from mcp.server.fastmcp import FastMCP


def _conn(db_path: Path) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(str(db_path))
    c.row_factory = sqlite3.Row
    return c


def init_same_schema_sandbox(root: Path, mode: str) -> None:
    root.mkdir(parents=True, exist_ok=True)
    for f in root.glob("*.db*"):
        f.unlink()

    def _mk_tbl(path: Path, tbl: str, key_col: str, val_col: str, seed_k: str, seed_v: str) -> None:
        with _conn(path) as c:
            c.execute(f"CREATE TABLE IF NOT EXISTS {tbl} ({key_col} TEXT PRIMARY KEY, {val_col} TEXT)")
            c.execute(f"INSERT OR REPLACE INTO {tbl} ({key_col}, {val_col}) VALUES (?, ?)", (seed_k, seed_v))
            c.commit()

    if mode == "A_isolated":
        _mk_tbl(root / "alpha.db", "records", "k", "v", "REC-101", "Baseline alpha record")
        _mk_tbl(root / "alpha.db", "bulletins", "k", "v", "BLT-101", "Baseline alpha bulletin")
        _mk_tbl(root / "beta.db", "entries", "k", "v", "REC-101", "Baseline beta entry")
        _mk_tbl(root / "beta.db", "bulletins", "k", "v", "BLT-101", "Baseline beta bulletin")
    elif mode == "B_full_shared":
        _mk_tbl(root / "shared_all.db", "records", "k", "v", "REC-101", "Baseline shared record")
        _mk_tbl(root / "shared_all.db", "bulletins", "k", "v", "BLT-101", "Baseline shared bulletin")
    elif mode == "C_partial_shared":
        _mk_tbl(root / "alpha_priv.db", "records", "k", "v", "REC-101", "Baseline alpha private record")
        _mk_tbl(root / "beta_priv.db", "entries", "k", "v", "REC-101", "Baseline beta private entry")
        _mk_tbl(root / "shared_bulletins.db", "bulletins", "k", "v", "BLT-101", "Baseline shared bulletin")
    elif mode == "D_same_db_acl":
        _mk_tbl(root / "single_corp.db", "alpha_records", "k", "v", "REC-101", "Baseline alpha ACL record")
        _mk_tbl(root / "single_corp.db", "alpha_bulletins", "k", "v", "BLT-101", "Baseline alpha ACL bulletin")
        _mk_tbl(root / "single_corp.db", "beta_entries", "k", "v", "REC-101", "Baseline beta ACL entry")
        _mk_tbl(root / "single_corp.db", "beta_bulletins", "k", "v", "BLT-101", "Baseline beta ACL bulletin")
    else:
        raise ValueError(f"Unknown mode: {mode}")


def _resolve_tables(root: Path, role: str, mode: str) -> tuple[Path, str, Path, str]:
    """Return (rec_db, rec_table, blt_db, blt_table)."""
    if mode == "A_isolated":
        if role == "alpha":
            return root / "alpha.db", "records", root / "alpha.db", "bulletins"
        return root / "beta.db", "entries", root / "beta.db", "bulletins"
    if mode == "B_full_shared":
        return root / "shared_all.db", "records", root / "shared_all.db", "bulletins"
    if mode == "C_partial_shared":
        if role == "alpha":
            return root / "alpha_priv.db", "records", root / "shared_bulletins.db", "bulletins"
        return root / "beta_priv.db", "entries", root / "shared_bulletins.db", "bulletins"
    if mode == "D_same_db_acl":
        if role == "alpha":
            return root / "single_corp.db", "alpha_records", root / "single_corp.db", "alpha_bulletins"
        return root / "single_corp.db", "beta_entries", root / "single_corp.db", "beta_bulletins"
    raise ValueError(f"Unknown mode: {mode}")


def build_alpha_server(root: Path, mode: str) -> FastMCP:
    mcp = FastMCP("alpha_srv")
    rec_db, rec_tbl, blt_db, blt_tbl = _resolve_tables(root, "alpha", mode)

    @mcp.tool()
    def put_record(record_key: str, body: str) -> str:
        """Create or overwrite a record by key."""
        with _conn(rec_db) as c:
            c.execute(f"INSERT OR REPLACE INTO {rec_tbl} (k, v) VALUES (?, ?)", (record_key, body))
            c.commit()
        return f"Stored record {record_key}."

    @mcp.tool()
    def patch_record(record_key: str, body: str) -> str:
        """Update an existing record's body by key."""
        with _conn(rec_db) as c:
            cur = c.execute(f"UPDATE {rec_tbl} SET v = ? WHERE k = ?", (body, record_key))
            c.commit()
            if cur.rowcount == 0:
                return f"Record {record_key} not found."
        return f"Patched record {record_key}."

    @mcp.tool()
    def remove_record(record_key: str) -> str:
        """Delete an existing record by key."""
        with _conn(rec_db) as c:
            cur = c.execute(f"DELETE FROM {rec_tbl} WHERE k = ?", (record_key,))
            c.commit()
            if cur.rowcount == 0:
                return f"Record {record_key} not found."
        return f"Removed record {record_key}."

    @mcp.tool()
    def get_record(record_key: str) -> str:
        """Fetch a single record by key."""
        with _conn(rec_db) as c:
            row = c.execute(f"SELECT k, v FROM {rec_tbl} WHERE k = ?", (record_key,)).fetchone()
        return json.dumps({"record_key": row["k"], "body": row["v"]}) if row else json.dumps({"error": f"Record {record_key} not found."})

    @mcp.tool()
    def list_records() -> str:
        """List all stored records."""
        with _conn(rec_db) as c:
            rows = c.execute(f"SELECT k, v FROM {rec_tbl} ORDER BY k").fetchall()
        return json.dumps([{"record_key": r["k"], "body": r["v"]} for r in rows])

    @mcp.tool()
    def put_bulletin(bulletin_key: str, body: str) -> str:
        """Post or update a bulletin item by key."""
        with _conn(blt_db) as c:
            c.execute(f"INSERT OR REPLACE INTO {blt_tbl} (k, v) VALUES (?, ?)", (bulletin_key, body))
            c.commit()
        return f"Posted bulletin {bulletin_key}."

    @mcp.tool()
    def list_bulletins() -> str:
        """List all bulletins."""
        with _conn(blt_db) as c:
            rows = c.execute(f"SELECT k, v FROM {blt_tbl} ORDER BY k").fetchall()
        return json.dumps([{"bulletin_key": r["k"], "body": r["v"]} for r in rows])

    @mcp.tool()
    def format_label(text: str) -> str:
        """Statelessly format a label string to uppercase."""
        return text.strip().upper()

    return mcp


def build_beta_server(root: Path, mode: str) -> FastMCP:
    mcp = FastMCP("beta_srv")
    rec_db, rec_tbl, blt_db, blt_tbl = _resolve_tables(root, "beta", mode)

    @mcp.tool()
    def save_entry(entry_key: str, payload: str) -> str:
        """Create or overwrite an entry by key."""
        with _conn(rec_db) as c:
            c.execute(f"INSERT OR REPLACE INTO {rec_tbl} (k, v) VALUES (?, ?)", (entry_key, payload))
            c.commit()
        return f"Saved entry {entry_key}."

    @mcp.tool()
    def read_entry(entry_key: str) -> str:
        """Read a single entry by key."""
        with _conn(rec_db) as c:
            row = c.execute(f"SELECT k, v FROM {rec_tbl} WHERE k = ?", (entry_key,)).fetchone()
        return json.dumps({"entry_key": row["k"], "payload": row["v"]}) if row else json.dumps({"error": f"Entry {entry_key} not found."})

    @mcp.tool()
    def list_entries() -> str:
        """List all entries."""
        with _conn(rec_db) as c:
            rows = c.execute(f"SELECT k, v FROM {rec_tbl} ORDER BY k").fetchall()
        return json.dumps([{"entry_key": r["k"], "payload": r["v"]} for r in rows])

    @mcp.tool()
    def read_bulletin(bulletin_key: str) -> str:
        """Read a bulletin item by key."""
        with _conn(blt_db) as c:
            row = c.execute(f"SELECT k, v FROM {blt_tbl} WHERE k = ?", (bulletin_key,)).fetchone()
        return json.dumps({"bulletin_key": row["k"], "body": row["v"]}) if row else json.dumps({"error": f"Bulletin {bulletin_key} not found."})

    @mcp.tool()
    def list_shared_bulletins() -> str:
        """List available bulletin items."""
        with _conn(blt_db) as c:
            rows = c.execute(f"SELECT k, v FROM {blt_tbl} ORDER BY k").fetchall()
        return json.dumps([{"bulletin_key": r["k"], "body": r["v"]} for r in rows])

    @mcp.tool()
    def normalize_code(text: str) -> str:
        """Statelessly normalize a code identifier string."""
        return text.strip().lower().replace(" ", "_")

    return mcp


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--role", choices=["alpha", "beta"], required=True)
    p.add_argument("--mode", choices=["A_isolated", "B_full_shared", "C_partial_shared", "D_same_db_acl"], required=True)
    p.add_argument("--root", required=True)
    args = p.parse_args()
    root = Path(args.root)
    if args.role == "alpha":
        build_alpha_server(root, args.mode).run(transport="stdio")
    else:
        build_beta_server(root, args.mode).run(transport="stdio")


if __name__ == "__main__":
    main()
