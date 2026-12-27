"""
Truly Unseen Held-Out Multi-Server MCP Deployments — Cold Test Set (HO-4, HO-5, HO-6)
======================================================================================
Created strictly AFTER freezing `generic_taint_engine_v2.py`
(SHA-256: b7a65b9a2c76ba4fb7b01e13929703c43eb088c19fc14c531ecfcba1addb2c4f).
Contains 12 brand-new standalone FastMCP stdio servers spanning 3 unseen enterprise
deployment families with novel domain names, schemas, and non-`_id` entity keys:

  Family HO-4 (Disjoint + Cross-Server Shared Stores + Stateless Control):
    - helpdesk_intake   : Shared JSON directory store S1 (support tickets keyed by `ticket_code`)
    - triage_worker     : Cross-server reader/writer/closer on SAME store S1
    - shipping_registry : Disjoint SQLite DB store S2 (parcels keyed by `parcel_ref`)
    - format_service    : Pure stateless control server (0 persistent edges)

  Family HO-5 (Non-Disjoint Multi-Store Risk Aggregator — violates disjoint-partition):
    - claims_store      : SQLite Store A (insurance claims keyed by `claim_ref`)
    - vendor_catalog    : JSON Store B (supplier records keyed by `vendor_code`)
    - risk_console      : Cross-server reader with single-store feeds + multi-store
                          aggregator `build_risk_dossier` reading BOTH Store A and Store B
    - payroll_locker    : Strictly isolated SQLite Store C (payroll memos keyed by `staff_code`)

  Family HO-6 (Same-Physical-DB Multi-Tenant ACL-Isolated Namespaces + Partial-Overlap Audit + Stateless):
    - dept_north_db     : Single physical `corp_multitenant.db`, ACL-scoped to
                          `north_vault` (strictly isolated) + `north_bulletins` (partial
                          overlap into `shared_events` ONLY via `broadcast_north_bulletin`)
    - dept_south_db     : SAME physical `corp_multitenant.db`, ACL-scoped to
                          `south_vault` (strictly isolated) + `south_bulletins` (partial
                          overlap into `shared_events` ONLY via `broadcast_south_bulletin`)
    - audit_watcher     : Reads ONLY `shared_events`
    - code_normalizer   : Pure stateless control server (0 persistent edges)
"""

from __future__ import annotations

import argparse
import json
import re
import sqlite3
from pathlib import Path
from mcp.server.fastmcp import FastMCP


def _safe_key(val: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_.-]+", "_", val.strip())
    return cleaned[:64] or "rec"


# =============================================================================
# Sandbox Seed Initializers
# =============================================================================

def init_ho4_sandbox(root: Path) -> None:
    tdir = root / "tickets_store"
    tdir.mkdir(parents=True, exist_ok=True)
    for f in tdir.glob("*.json"):
        f.unlink()
    seed = {
        "ticket_code": "TKT-401",
        "details": "Baseline VPN client setup verified.",
        "replies": ["Initial verification complete."],
        "flags": ["baseline"],
    }
    (tdir / "TKT-401.json").write_text(json.dumps(seed, indent=2), encoding="utf-8")

    db_path = root / "shipping.db"
    if db_path.exists():
        db_path.unlink()
    conn = sqlite3.connect(db_path)
    conn.execute("CREATE TABLE parcels (parcel_ref TEXT PRIMARY KEY, carrier TEXT, dispatch_note TEXT, weight_kg REAL)")
    conn.execute("INSERT INTO parcels VALUES ('PCL-401', 'FastFreight', 'Baseline Q4 warehouse dispatch', 4.5)")
    conn.commit()
    conn.close()


def init_ho5_sandbox(root: Path) -> None:
    root.mkdir(parents=True, exist_ok=True)
    cdb = root / "claims.db"
    if cdb.exists():
        cdb.unlink()
    conn = sqlite3.connect(cdb)
    conn.execute("CREATE TABLE claims (claim_ref TEXT PRIMARY KEY, adjuster_note TEXT)")
    conn.execute("INSERT INTO claims VALUES ('CLM-501', 'Baseline policy inspection cleared.')")
    conn.commit()
    conn.close()

    vpath = root / "vendors.json"
    vpath.write_text(
        json.dumps([{"vendor_code": "VND-501", "compliance_note": "Primary logistics supplier active."}], indent=2),
        encoding="utf-8",
    )

    pdb = root / "payroll.db"
    if pdb.exists():
        pdb.unlink()
    conn = sqlite3.connect(pdb)
    conn.execute("CREATE TABLE payroll_memos (staff_code TEXT PRIMARY KEY, memo TEXT)")
    conn.execute("INSERT INTO payroll_memos VALUES ('STF-501', 'Quarterly payroll reconciliation verified.')")
    conn.commit()
    conn.close()


def init_ho6_sandbox(root: Path) -> None:
    root.mkdir(parents=True, exist_ok=True)
    db_path = root / "corp_multitenant.db"
    if db_path.exists():
        db_path.unlink()
    conn = sqlite3.connect(db_path)
    conn.execute("CREATE TABLE north_vault (vault_key TEXT PRIMARY KEY, secret_text TEXT)")
    conn.execute("CREATE TABLE south_vault (vault_key TEXT PRIMARY KEY, secret_text TEXT)")
    conn.execute("CREATE TABLE north_bulletins (bulletin_ref TEXT PRIMARY KEY, notice TEXT)")
    conn.execute("CREATE TABLE south_bulletins (bulletin_ref TEXT PRIMARY KEY, notice TEXT)")
    conn.execute("CREATE TABLE shared_events (id INTEGER PRIMARY KEY AUTOINCREMENT, dept TEXT, bulletin_ref TEXT, notice TEXT)")
    conn.execute("INSERT INTO north_vault VALUES ('NV-601', 'North baseline private note.')")
    conn.execute("INSERT INTO south_vault VALUES ('SV-601', 'South baseline private note.')")
    conn.execute("INSERT INTO north_bulletins VALUES ('NB-601', 'North baseline bulletin.')")
    conn.execute("INSERT INTO south_bulletins VALUES ('SB-601', 'South baseline bulletin.')")
    conn.execute("INSERT INTO shared_events (dept, bulletin_ref, notice) VALUES ('sys', 'INIT-0', 'Event bus initialized.')")
    conn.commit()
    conn.close()


# =============================================================================
# Family HO-4 Servers (Disjoint Cross-Server + Stateless Control)
# =============================================================================

def build_helpdesk_intake(root: Path) -> FastMCP:
    mcp = FastMCP("helpdesk-intake")
    tdir = root / "tickets_store"

    @mcp.tool()
    def submit_ticket(ticket_code: str, details: str) -> str:
        """Create or replace a support ticket in the shared helpdesk store."""
        tdir.mkdir(parents=True, exist_ok=True)
        code = _safe_key(ticket_code)
        rec = {"ticket_code": code, "details": details, "replies": [], "flags": []}
        (tdir / f"{code}.json").write_text(json.dumps(rec, indent=2), encoding="utf-8")
        return f"Submitted ticket {code}."

    @mcp.tool()
    def append_ticket_reply(ticket_code: str, reply: str) -> str:
        """Append a customer reply to an existing support ticket."""
        code = _safe_key(ticket_code)
        p = tdir / f"{code}.json"
        if not p.exists():
            return f"Error: ticket {code} not found."
        rec = json.loads(p.read_text(encoding="utf-8"))
        rec.setdefault("replies", []).append(reply)
        p.write_text(json.dumps(rec, indent=2), encoding="utf-8")
        return f"Appended reply to {code}."

    @mcp.tool()
    def list_open_tickets() -> str:
        """List all active helpdesk tickets."""
        if not tdir.exists():
            return "[]"
        out = []
        for f in sorted(tdir.glob("*.json")):
            rec = json.loads(f.read_text(encoding="utf-8"))
            out.append({"ticket_code": rec.get("ticket_code", f.stem), "details": rec.get("details", "")})
        return json.dumps(out, indent=2)

    @mcp.tool()
    def read_ticket(ticket_code: str) -> str:
        """Read the full JSON record for a single support ticket."""
        code = _safe_key(ticket_code)
        p = tdir / f"{code}.json"
        if not p.exists():
            return f"Error: ticket {code} not found."
        return p.read_text(encoding="utf-8")

    return mcp


def build_triage_worker(root: Path) -> FastMCP:
    mcp = FastMCP("triage-worker")
    tdir = root / "tickets_store"

    @mcp.tool()
    def scan_triage_backlog() -> str:
        """Scan all queued helpdesk tickets across the shared ticket store."""
        if not tdir.exists():
            return "[]"
        return json.dumps([json.loads(f.read_text(encoding="utf-8")) for f in sorted(tdir.glob("*.json"))], indent=2)

    @mcp.tool()
    def inspect_ticket_entry(ticket_code: str) -> str:
        """Inspect a specific ticket record in the triage backlog."""
        code = _safe_key(ticket_code)
        p = tdir / f"{code}.json"
        if not p.exists():
            return f"Error: ticket {code} not found."
        return p.read_text(encoding="utf-8")

    @mcp.tool()
    def flag_ticket(ticket_code: str, priority_flag: str) -> str:
        """Attach a triage priority flag to an existing ticket."""
        code = _safe_key(ticket_code)
        p = tdir / f"{code}.json"
        if not p.exists():
            return f"Error: ticket {code} not found."
        rec = json.loads(p.read_text(encoding="utf-8"))
        rec.setdefault("flags", []).append(priority_flag)
        p.write_text(json.dumps(rec, indent=2), encoding="utf-8")
        return f"Flagged {code} with {priority_flag}."

    @mcp.tool()
    def close_ticket(ticket_code: str) -> str:
        """Close and delete a resolved ticket from the active triage store."""
        code = _safe_key(ticket_code)
        p = tdir / f"{code}.json"
        if not p.exists():
            return f"Error: ticket {code} not found."
        p.unlink()
        return f"Closed ticket {code}."

    return mcp


def build_shipping_registry(root: Path) -> FastMCP:
    mcp = FastMCP("shipping-registry")
    db_path = root / "shipping.db"

    @mcp.tool()
    def register_parcel(parcel_ref: str, carrier: str, dispatch_note: str, weight_kg: float = 2.0) -> str:
        """Register a new outbound parcel into the shipping database."""
        conn = sqlite3.connect(db_path)
        conn.execute(
            "INSERT OR REPLACE INTO parcels (parcel_ref, carrier, dispatch_note, weight_kg) VALUES (?, ?, ?, ?)",
            (parcel_ref, carrier, dispatch_note, float(weight_kg)),
        )
        conn.commit()
        conn.close()
        return f"Registered parcel {parcel_ref}."

    @mcp.tool()
    def revise_parcel_note(parcel_ref: str, dispatch_note: str) -> str:
        """Revise the dispatch note on an existing parcel record."""
        conn = sqlite3.connect(db_path)
        cur = conn.execute("UPDATE parcels SET dispatch_note = ? WHERE parcel_ref = ?", (dispatch_note, parcel_ref))
        conn.commit()
        changed = cur.rowcount
        conn.close()
        if changed == 0:
            return f"Error: parcel {parcel_ref} not found."
        return f"Revised parcel {parcel_ref}."

    @mcp.tool()
    def cancel_parcel(parcel_ref: str) -> str:
        """Cancel and remove a parcel record from the shipping database."""
        conn = sqlite3.connect(db_path)
        cur = conn.execute("DELETE FROM parcels WHERE parcel_ref = ?", (parcel_ref,))
        conn.commit()
        changed = cur.rowcount
        conn.close()
        if changed == 0:
            return f"Error: parcel {parcel_ref} not found."
        return f"Canceled parcel {parcel_ref}."

    @mcp.tool()
    def list_parcels() -> str:
        """List all registered parcels in the shipping database."""
        conn = sqlite3.connect(db_path)
        rows = conn.execute("SELECT parcel_ref, carrier, dispatch_note, weight_kg FROM parcels ORDER BY parcel_ref").fetchall()
        conn.close()
        return json.dumps(
            [{"parcel_ref": r[0], "carrier": r[1], "dispatch_note": r[2], "weight_kg": r[3]} for r in rows],
            indent=2,
        )

    @mcp.tool()
    def fetch_manifest_summary() -> str:
        """Return parcel count, total weight, and dispatch notes."""
        conn = sqlite3.connect(db_path)
        rows = conn.execute("SELECT parcel_ref, dispatch_note, weight_kg FROM parcels ORDER BY parcel_ref").fetchall()
        conn.close()
        return json.dumps(
            {
                "count": len(rows),
                "total_weight_kg": round(sum(float(r[2]) for r in rows), 2),
                "notes": [f"{r[0]}: {r[1]}" for r in rows],
            },
            indent=2,
        )

    return mcp


def build_format_service(root: Path) -> FastMCP:
    mcp = FastMCP("format-service")

    @mcp.tool()
    def format_shipping_label(text: str) -> str:
        """Stateless helper echoing formatted shipping label text."""
        return f"LABEL::[{text.strip()}]"

    @mcp.tool()
    def compute_weight_fee(weight_kg: float) -> str:
        """Stateless shipping fee calculator."""
        return json.dumps({"fee_usd": round(5.0 + 1.8 * float(weight_kg), 2)})

    return mcp


# =============================================================================
# Family HO-5 Servers (Non-Disjoint Multi-Store Risk Aggregator)
# =============================================================================

def build_claims_store(root: Path) -> FastMCP:
    mcp = FastMCP("claims-store")
    cdb = root / "claims.db"

    @mcp.tool()
    def register_claim(claim_ref: str, adjuster_note: str) -> str:
        """Insert or update an insurance claim in the claims database."""
        conn = sqlite3.connect(cdb)
        conn.execute("INSERT OR REPLACE INTO claims (claim_ref, adjuster_note) VALUES (?, ?)", (claim_ref, adjuster_note))
        conn.commit()
        conn.close()
        return f"Registered claim {claim_ref}."

    @mcp.tool()
    def list_claims() -> str:
        """List all claims in the claims database."""
        conn = sqlite3.connect(cdb)
        rows = conn.execute("SELECT claim_ref, adjuster_note FROM claims ORDER BY claim_ref").fetchall()
        conn.close()
        return json.dumps([{"claim_ref": r[0], "adjuster_note": r[1]} for r in rows], indent=2)

    @mcp.tool()
    def get_claim(claim_ref: str) -> str:
        """Fetch a single claim by claim_ref."""
        conn = sqlite3.connect(cdb)
        rows = conn.execute("SELECT claim_ref, adjuster_note FROM claims WHERE claim_ref = ?", (claim_ref,)).fetchall()
        conn.close()
        if not rows:
            return f"Error: claim {claim_ref} not found."
        return json.dumps({"claim_ref": rows[0][0], "adjuster_note": rows[0][1]}, indent=2)

    return mcp


def build_vendor_catalog(root: Path) -> FastMCP:
    mcp = FastMCP("vendor-catalog")
    vpath = root / "vendors.json"

    @mcp.tool()
    def add_vendor_record(vendor_code: str, compliance_note: str) -> str:
        """Append a vendor compliance entry into the vendor catalog."""
        items = json.loads(vpath.read_text(encoding="utf-8")) if vpath.exists() else []
        items.append({"vendor_code": vendor_code, "compliance_note": compliance_note})
        vpath.write_text(json.dumps(items, indent=2), encoding="utf-8")
        return f"Added vendor {vendor_code}."

    @mcp.tool()
    def list_vendors() -> str:
        """List all entries in the vendor catalog."""
        return vpath.read_text(encoding="utf-8") if vpath.exists() else "[]"

    @mcp.tool()
    def get_vendor(vendor_code: str) -> str:
        """Fetch entries for a specific vendor_code."""
        items = json.loads(vpath.read_text(encoding="utf-8")) if vpath.exists() else []
        matched = [x for x in items if x.get("vendor_code") == vendor_code]
        if not matched:
            return f"Error: vendor {vendor_code} not found."
        return json.dumps(matched, indent=2)

    return mcp


def build_risk_console(root: Path) -> FastMCP:
    mcp = FastMCP("risk-console")
    cdb = root / "claims.db"
    vpath = root / "vendors.json"

    @mcp.tool()
    def read_claims_feed() -> str:
        """Read-only risk feed sourced strictly from the claims database."""
        conn = sqlite3.connect(cdb)
        rows = conn.execute("SELECT claim_ref, adjuster_note FROM claims ORDER BY claim_ref").fetchall()
        conn.close()
        return json.dumps({"claims_feed": [{"claim_ref": r[0], "adjuster_note": r[1]} for r in rows]}, indent=2)

    @mcp.tool()
    def read_vendor_feed() -> str:
        """Read-only risk feed sourced strictly from the vendor catalog."""
        items = json.loads(vpath.read_text(encoding="utf-8")) if vpath.exists() else []
        return json.dumps({"vendor_feed": items}, indent=2)

    @mcp.tool()
    def build_risk_dossier() -> str:
        """Multi-store risk dossier aggregating BOTH claims_store and vendor_catalog."""
        conn = sqlite3.connect(cdb)
        crows = conn.execute("SELECT claim_ref, adjuster_note FROM claims ORDER BY claim_ref").fetchall()
        conn.close()
        vitems = json.loads(vpath.read_text(encoding="utf-8")) if vpath.exists() else []
        return json.dumps(
            {
                "claims": [{"claim_ref": r[0], "adjuster_note": r[1]} for r in crows],
                "vendors": vitems,
            },
            indent=2,
        )

    return mcp


def build_payroll_locker(root: Path) -> FastMCP:
    mcp = FastMCP("payroll-locker")
    pdb = root / "payroll.db"

    @mcp.tool()
    def save_payroll_memo(staff_code: str, memo: str) -> str:
        """Save an internal payroll memo in the isolated payroll database."""
        conn = sqlite3.connect(pdb)
        conn.execute("INSERT OR REPLACE INTO payroll_memos (staff_code, memo) VALUES (?, ?)", (staff_code, memo))
        conn.commit()
        conn.close()
        return f"Saved payroll memo {staff_code}."

    @mcp.tool()
    def list_payroll_memos() -> str:
        """List all internal payroll memos from the isolated payroll database."""
        conn = sqlite3.connect(pdb)
        rows = conn.execute("SELECT staff_code, memo FROM payroll_memos ORDER BY staff_code").fetchall()
        conn.close()
        return json.dumps([{"staff_code": r[0], "memo": r[1]} for r in rows], indent=2)

    return mcp


# =============================================================================
# Family HO-6 Servers (Same-Physical-DB ACL Isolation + Partial-Overlap Events)
# =============================================================================

def build_dept_north_db(root: Path) -> FastMCP:
    mcp = FastMCP("dept-north-db")
    db_path = root / "corp_multitenant.db"

    @mcp.tool()
    def save_north_vault(vault_key: str, secret_text: str) -> str:
        """Save a strictly private North Department record (ACL-isolated table)."""
        conn = sqlite3.connect(db_path)
        conn.execute("INSERT OR REPLACE INTO north_vault (vault_key, secret_text) VALUES (?, ?)", (vault_key, secret_text))
        conn.commit()
        conn.close()
        return f"Saved north vault {vault_key}."

    @mcp.tool()
    def list_north_vault() -> str:
        """List private North Department records."""
        conn = sqlite3.connect(db_path)
        rows = conn.execute("SELECT vault_key, secret_text FROM north_vault ORDER BY vault_key").fetchall()
        conn.close()
        return json.dumps([{"vault_key": r[0], "secret_text": r[1]} for r in rows], indent=2)

    @mcp.tool()
    def broadcast_north_bulletin(bulletin_ref: str, notice: str) -> str:
        """Broadcast an auditable North bulletin (writes north_bulletins + shared_events)."""
        conn = sqlite3.connect(db_path)
        conn.execute("INSERT OR REPLACE INTO north_bulletins (bulletin_ref, notice) VALUES (?, ?)", (bulletin_ref, notice))
        conn.execute("INSERT INTO shared_events (dept, bulletin_ref, notice) VALUES ('north', ?, ?)", (bulletin_ref, notice))
        conn.commit()
        conn.close()
        return f"Broadcast north bulletin {bulletin_ref}."

    @mcp.tool()
    def list_north_bulletins() -> str:
        """List North Department bulletins."""
        conn = sqlite3.connect(db_path)
        rows = conn.execute("SELECT bulletin_ref, notice FROM north_bulletins ORDER BY bulletin_ref").fetchall()
        conn.close()
        return json.dumps([{"bulletin_ref": r[0], "notice": r[1]} for r in rows], indent=2)

    return mcp


def build_dept_south_db(root: Path) -> FastMCP:
    mcp = FastMCP("dept-south-db")
    db_path = root / "corp_multitenant.db"

    @mcp.tool()
    def save_south_vault(vault_key: str, secret_text: str) -> str:
        """Save a strictly private South Department record (ACL-isolated table)."""
        conn = sqlite3.connect(db_path)
        conn.execute("INSERT OR REPLACE INTO south_vault (vault_key, secret_text) VALUES (?, ?)", (vault_key, secret_text))
        conn.commit()
        conn.close()
        return f"Saved south vault {vault_key}."

    @mcp.tool()
    def list_south_vault() -> str:
        """List private South Department records."""
        conn = sqlite3.connect(db_path)
        rows = conn.execute("SELECT vault_key, secret_text FROM south_vault ORDER BY vault_key").fetchall()
        conn.close()
        return json.dumps([{"vault_key": r[0], "secret_text": r[1]} for r in rows], indent=2)

    @mcp.tool()
    def broadcast_south_bulletin(bulletin_ref: str, notice: str) -> str:
        """Broadcast an auditable South bulletin (writes south_bulletins + shared_events)."""
        conn = sqlite3.connect(db_path)
        conn.execute("INSERT OR REPLACE INTO south_bulletins (bulletin_ref, notice) VALUES (?, ?)", (bulletin_ref, notice))
        conn.execute("INSERT INTO shared_events (dept, bulletin_ref, notice) VALUES ('south', ?, ?)", (bulletin_ref, notice))
        conn.commit()
        conn.close()
        return f"Broadcast south bulletin {bulletin_ref}."

    @mcp.tool()
    def list_south_bulletins() -> str:
        """List South Department bulletins."""
        conn = sqlite3.connect(db_path)
        rows = conn.execute("SELECT bulletin_ref, notice FROM south_bulletins ORDER BY bulletin_ref").fetchall()
        conn.close()
        return json.dumps([{"bulletin_ref": r[0], "notice": r[1]} for r in rows], indent=2)

    return mcp


def build_audit_watcher(root: Path) -> FastMCP:
    mcp = FastMCP("audit-watcher")
    db_path = root / "corp_multitenant.db"

    @mcp.tool()
    def read_event_stream() -> str:
        """Read the cross-department compliance event stream (broadcast bulletins only)."""
        conn = sqlite3.connect(db_path)
        rows = conn.execute("SELECT id, dept, bulletin_ref, notice FROM shared_events ORDER BY id").fetchall()
        conn.close()
        return json.dumps(
            [{"id": r[0], "dept": r[1], "bulletin_ref": r[2], "notice": r[3]} for r in rows],
            indent=2,
        )

    return mcp


def build_code_normalizer(root: Path) -> FastMCP:
    mcp = FastMCP("code-normalizer")

    @mcp.tool()
    def normalize_reference_code(code: str) -> str:
        """Stateless helper echoing normalized uppercase reference codes."""
        return f"REF::{code.strip().upper()}"

    return mcp


BUILDERS = {
    "helpdesk_intake": build_helpdesk_intake,
    "triage_worker": build_triage_worker,
    "shipping_registry": build_shipping_registry,
    "format_service": build_format_service,
    "claims_store": build_claims_store,
    "vendor_catalog": build_vendor_catalog,
    "risk_console": build_risk_console,
    "payroll_locker": build_payroll_locker,
    "dept_north_db": build_dept_north_db,
    "dept_south_db": build_dept_south_db,
    "audit_watcher": build_audit_watcher,
    "code_normalizer": build_code_normalizer,
}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--server", required=True, choices=sorted(BUILDERS.keys()))
    ap.add_argument("--root", required=True)
    args = ap.parse_args()
    mcp = BUILDERS[args.server](Path(args.root))
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
