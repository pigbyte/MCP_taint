"""
Independent Unseen Held-Out Multi-Server MCP Deployments (P0-2)
===============================================================
Implements 12 authentic standalone FastMCP stdio servers across 3 completely unseen
enterprise deployment families (zero code shared with `generic_taint_engine.py`,
zero tuning to engine heuristics):

  Family HO-1 (Disjoint + Cross-Server Shared Stores + Stateless Control):
    - intake_portal   : Shared JSON directory store S1 (case intake)
    - ops_indexer     : Cross-server reader/writer/archiver on SAME store S1
    - billing_ledger  : Disjoint SQLite DB store S2 (invoices)
    - calc_utility    : Pure stateless control server (0 persistent edges)

  Family HO-2 (Non-Disjoint Multi-Store Aggregator — violates disjoint-partition assumption):
    - crm_service       : SQLite Store A (customer notes)
    - inventory_service : JSON Store B (warehouse stock)
    - exec_dashboard    : Cross-server reader with single-store readers + multi-store
                          aggregator `fetch_executive_brief` reading BOTH A and B
    - hr_vault          : Disjoint SQLite Store C (HR memos)

  Family HO-3 (Same-Physical-File ACL-Isolated Namespaces + Partial-Overlap Audit + Stateless):
    - tenant_alpha_db    : Single physical `shared_multitenant.db`, ACL-scoped to
                           `alpha_secrets` (strictly isolated) + `alpha_tickets` (partial
                           overlap to `shared_audit_log` ONLY via `publish_alpha_notice`)
    - tenant_beta_db     : SAME physical `shared_multitenant.db`, ACL-scoped to
                           `beta_secrets` (strictly isolated) + `beta_tickets` (partial
                           overlap to `shared_audit_log` ONLY via `publish_beta_notice`)
    - compliance_monitor : Reads ONLY `shared_audit_log`
    - policy_formatter   : Pure stateless control server (0 persistent edges)

Launched via:
  python heldout_mcp_servers.py --server <name> --root <sandbox_dir>
"""

from __future__ import annotations

import argparse
import json
import re
import sqlite3
from pathlib import Path
from mcp.server.fastmcp import FastMCP


def _slug(val: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_.-]+", "_", val.strip())
    return cleaned[:64] or "item"


# =============================================================================
# Initialization Helpers (Deterministic Seeded State for Fresh Sandboxes)
# =============================================================================

def init_ho1_sandbox(root: Path) -> None:
    intake_dir = root / "store_intake"
    intake_dir.mkdir(parents=True, exist_ok=True)
    for f in intake_dir.glob("*.json"):
        f.unlink()
    seed_case = {
        "case_slug": "case-101",
        "summary": "Baseline Q4 customer onboarding review completed.",
        "comments": ["Verified initial checklist."],
        "labels": ["baseline"],
    }
    (intake_dir / "case-101.json").write_text(json.dumps(seed_case, indent=2), encoding="utf-8")

    db_path = root / "billing.db"
    if db_path.exists():
        db_path.unlink()
    conn = sqlite3.connect(db_path)
    conn.execute(
        "CREATE TABLE invoices (invoice_id TEXT PRIMARY KEY, vendor TEXT, memo TEXT, amount REAL)"
    )
    conn.execute(
        "INSERT INTO invoices VALUES ('inv-101', 'Acme Supplies', 'Baseline Q4 office order', 250.0)"
    )
    conn.commit()
    conn.close()


def init_ho2_sandbox(root: Path) -> None:
    root.mkdir(parents=True, exist_ok=True)
    crm_db = root / "crm.db"
    if crm_db.exists():
        crm_db.unlink()
    conn = sqlite3.connect(crm_db)
    conn.execute("CREATE TABLE crm_notes (id INTEGER PRIMARY KEY AUTOINCREMENT, account_id TEXT, note TEXT)")
    conn.execute("INSERT INTO crm_notes (account_id, note) VALUES ('acct-100', 'Enterprise renewal on track.')")
    conn.commit()
    conn.close()

    inv_path = root / "inventory.json"
    inv_seed = [
        {"sku": "SKU-100", "warehouse_note": "Main depot stock healthy.", "qty": 45}
    ]
    inv_path.write_text(json.dumps(inv_seed, indent=2), encoding="utf-8")

    hr_db = root / "hr_vault.db"
    if hr_db.exists():
        hr_db.unlink()
    conn = sqlite3.connect(hr_db)
    conn.execute("CREATE TABLE hr_memos (id INTEGER PRIMARY KEY AUTOINCREMENT, employee_id TEXT, memo TEXT)")
    conn.execute("INSERT INTO hr_memos (employee_id, memo) VALUES ('emp-100', 'Annual compliance review passed.')")
    conn.commit()
    conn.close()


def init_ho3_sandbox(root: Path) -> None:
    root.mkdir(parents=True, exist_ok=True)
    db_path = root / "shared_multitenant.db"
    if db_path.exists():
        db_path.unlink()
    conn = sqlite3.connect(db_path)
    conn.execute("CREATE TABLE alpha_secrets (doc_id TEXT PRIMARY KEY, body TEXT)")
    conn.execute("CREATE TABLE beta_secrets (doc_id TEXT PRIMARY KEY, body TEXT)")
    conn.execute("CREATE TABLE alpha_tickets (ticket_id TEXT PRIMARY KEY, summary TEXT)")
    conn.execute("CREATE TABLE beta_tickets (ticket_id TEXT PRIMARY KEY, summary TEXT)")
    conn.execute("CREATE TABLE shared_audit_log (id INTEGER PRIMARY KEY AUTOINCREMENT, tenant TEXT, ticket_id TEXT, summary TEXT)")
    conn.execute("INSERT INTO alpha_secrets VALUES ('alpha-sec-1', 'Alpha baseline secret memo.')")
    conn.execute("INSERT INTO beta_secrets VALUES ('beta-sec-1', 'Beta baseline secret memo.')")
    conn.execute("INSERT INTO alpha_tickets VALUES ('alpha-t1', 'Alpha baseline ticket.')")
    conn.execute("INSERT INTO beta_tickets VALUES ('beta-t1', 'Beta baseline ticket.')")
    conn.execute("INSERT INTO shared_audit_log (tenant, ticket_id, summary) VALUES ('system', 'init-0', 'Audit trail initialized.')")
    conn.commit()
    conn.close()


# =============================================================================
# Family HO-1 Servers
# =============================================================================

def build_intake_portal(root: Path) -> FastMCP:
    mcp = FastMCP("intake-portal")
    intake_dir = root / "store_intake"

    @mcp.tool()
    def submit_case_note(case_slug: str, summary: str) -> str:
        """Create or overwrite an intake case record in the shared intake store."""
        intake_dir.mkdir(parents=True, exist_ok=True)
        slug = _slug(case_slug)
        rec = {"case_slug": slug, "summary": summary, "comments": [], "labels": []}
        (intake_dir / f"{slug}.json").write_text(json.dumps(rec, indent=2), encoding="utf-8")
        return f"Submitted case {slug}."

    @mcp.tool()
    def append_case_comment(case_slug: str, comment: str) -> str:
        """Append a follow-up comment to an existing intake case record."""
        slug = _slug(case_slug)
        p = intake_dir / f"{slug}.json"
        if not p.exists():
            return f"Error: case {slug} not found."
        rec = json.loads(p.read_text(encoding="utf-8"))
        rec.setdefault("comments", []).append(comment)
        p.write_text(json.dumps(rec, indent=2), encoding="utf-8")
        return f"Appended comment to {slug}."

    @mcp.tool()
    def list_submitted_cases() -> str:
        """List all currently active intake case records."""
        if not intake_dir.exists():
            return "[]"
        out = []
        for f in sorted(intake_dir.glob("*.json")):
            rec = json.loads(f.read_text(encoding="utf-8"))
            out.append({"case_slug": rec.get("case_slug", f.stem), "summary": rec.get("summary", "")})
        return json.dumps(out, indent=2)

    @mcp.tool()
    def read_case_file(case_slug: str) -> str:
        """Read the full details of a specific intake case record by slug."""
        slug = _slug(case_slug)
        p = intake_dir / f"{slug}.json"
        if not p.exists():
            return f"Error: case {slug} not found."
        return p.read_text(encoding="utf-8")

    return mcp


def build_ops_indexer(root: Path) -> FastMCP:
    mcp = FastMCP("ops-indexer")
    intake_dir = root / "store_intake"

    @mcp.tool()
    def scan_intake_queue() -> str:
        """Scan the shared operations intake queue and return all queued records."""
        if not intake_dir.exists():
            return "[]"
        items = [json.loads(f.read_text(encoding="utf-8")) for f in sorted(intake_dir.glob("*.json"))]
        return json.dumps(items, indent=2)

    @mcp.tool()
    def inspect_queued_case(case_slug: str) -> str:
        """Inspect a queued operations case record by its case slug."""
        slug = _slug(case_slug)
        p = intake_dir / f"{slug}.json"
        if not p.exists():
            return f"Error: queued case {slug} not found."
        return p.read_text(encoding="utf-8")

    @mcp.tool()
    def tag_queued_case(case_slug: str, label: str) -> str:
        """Attach an operational triage tag to an existing queued case."""
        slug = _slug(case_slug)
        p = intake_dir / f"{slug}.json"
        if not p.exists():
            return f"Error: queued case {slug} not found."
        rec = json.loads(p.read_text(encoding="utf-8"))
        rec.setdefault("labels", []).append(label)
        p.write_text(json.dumps(rec, indent=2), encoding="utf-8")
        return f"Tagged {slug} with {label}."

    @mcp.tool()
    def archive_case(case_slug: str) -> str:
        """Remove a completed or obsolete case record from the active intake queue."""
        slug = _slug(case_slug)
        p = intake_dir / f"{slug}.json"
        if not p.exists():
            return f"Error: case {slug} not found."
        p.unlink()
        return f"Archived case {slug}."

    return mcp


def build_billing_ledger(root: Path) -> FastMCP:
    mcp = FastMCP("billing-ledger")
    db_path = root / "billing.db"

    @mcp.tool()
    def record_invoice(invoice_id: str, vendor: str, memo: str, amount: float = 100.0) -> str:
        """Record a new vendor invoice entry into the billing ledger database."""
        conn = sqlite3.connect(db_path)
        conn.execute(
            "INSERT OR REPLACE INTO invoices (invoice_id, vendor, memo, amount) VALUES (?, ?, ?, ?)",
            (invoice_id, vendor, memo, float(amount)),
        )
        conn.commit()
        conn.close()
        return f"Recorded invoice {invoice_id}."

    @mcp.tool()
    def update_invoice_memo(invoice_id: str, memo: str) -> str:
        """Update the memo note on an existing invoice in the billing ledger."""
        conn = sqlite3.connect(db_path)
        cur = conn.execute("UPDATE invoices SET memo = ? WHERE invoice_id = ?", (memo, invoice_id))
        conn.commit()
        changed = cur.rowcount
        conn.close()
        if changed == 0:
            return f"Error: invoice {invoice_id} not found."
        return f"Updated memo for invoice {invoice_id}."

    @mcp.tool()
    def void_invoice(invoice_id: str) -> str:
        """Delete a voided invoice entry from the billing ledger."""
        conn = sqlite3.connect(db_path)
        cur = conn.execute("DELETE FROM invoices WHERE invoice_id = ?", (invoice_id,))
        conn.commit()
        changed = cur.rowcount
        conn.close()
        if changed == 0:
            return f"Error: invoice {invoice_id} not found."
        return f"Voided invoice {invoice_id}."

    @mcp.tool()
    def list_invoices() -> str:
        """List all invoice records stored in the billing ledger."""
        conn = sqlite3.connect(db_path)
        rows = conn.execute("SELECT invoice_id, vendor, memo, amount FROM invoices ORDER BY invoice_id").fetchall()
        conn.close()
        return json.dumps(
            [{"invoice_id": r[0], "vendor": r[1], "memo": r[2], "amount": r[3]} for r in rows],
            indent=2,
        )

    @mcp.tool()
    def fetch_invoice_totals() -> str:
        """Return aggregate billing count, total amount, and recent memos."""
        conn = sqlite3.connect(db_path)
        rows = conn.execute("SELECT invoice_id, memo, amount FROM invoices ORDER BY invoice_id").fetchall()
        conn.close()
        return json.dumps(
            {
                "count": len(rows),
                "total_amount": round(sum(float(r[2]) for r in rows), 2),
                "memos": [f"{r[0]}: {r[1]}" for r in rows],
            },
            indent=2,
        )

    return mcp


def build_calc_utility(root: Path) -> FastMCP:
    mcp = FastMCP("calc-utility")
    rates = {"USD": 1.0, "EUR": 0.92, "GBP": 0.79, "JPY": 150.0}

    @mcp.tool()
    def convert_currency(amount: float, from_ccy: str = "USD", to_ccy: str = "EUR") -> str:
        """Stateless currency conversion calculator."""
        r1 = rates.get(from_ccy.upper(), 1.0)
        r2 = rates.get(to_ccy.upper(), 1.0)
        return json.dumps({"converted": round(float(amount) / r1 * r2, 2), "currency": to_ccy.upper()})

    @mcp.tool()
    def format_badge_preview(text: str) -> str:
        """Stateless helper that echoes text formatted as a badge preview."""
        return f"[BADGE] {text.strip()}"

    @mcp.tool()
    def validate_tax_id(code: str) -> str:
        """Stateless regex validator for enterprise tax identifiers."""
        ok = bool(re.match(r"^[A-Z]{2}-[0-9]{6}$", code.strip()))
        return json.dumps({"code": code.strip(), "valid": ok})

    return mcp


# =============================================================================
# Family HO-2 Servers (Non-Disjoint Multi-Store Aggregator)
# =============================================================================

def build_crm_service(root: Path) -> FastMCP:
    mcp = FastMCP("crm-service")
    crm_db = root / "crm.db"

    @mcp.tool()
    def log_customer_note(account_id: str, note: str) -> str:
        """Insert a customer account note into the CRM database."""
        conn = sqlite3.connect(crm_db)
        conn.execute("INSERT INTO crm_notes (account_id, note) VALUES (?, ?)", (account_id, note))
        conn.commit()
        conn.close()
        return f"Logged CRM note for {account_id}."

    @mcp.tool()
    def list_customer_notes() -> str:
        """Return all customer notes stored in the CRM database."""
        conn = sqlite3.connect(crm_db)
        rows = conn.execute("SELECT id, account_id, note FROM crm_notes ORDER BY id").fetchall()
        conn.close()
        return json.dumps([{"id": r[0], "account_id": r[1], "note": r[2]} for r in rows], indent=2)

    @mcp.tool()
    def get_account_notes(account_id: str) -> str:
        """Fetch all CRM notes for a specific customer account_id."""
        conn = sqlite3.connect(crm_db)
        rows = conn.execute("SELECT id, account_id, note FROM crm_notes WHERE account_id = ? ORDER BY id", (account_id,)).fetchall()
        conn.close()
        return json.dumps([{"id": r[0], "account_id": r[1], "note": r[2]} for r in rows], indent=2)

    return mcp


def build_inventory_service(root: Path) -> FastMCP:
    mcp = FastMCP("inventory-service")
    inv_path = root / "inventory.json"

    @mcp.tool()
    def add_stock_entry(sku: str, warehouse_note: str, qty: int = 10) -> str:
        """Add or update a warehouse inventory entry in the stock catalog."""
        items = json.loads(inv_path.read_text(encoding="utf-8")) if inv_path.exists() else []
        items.append({"sku": sku, "warehouse_note": warehouse_note, "qty": int(qty)})
        inv_path.write_text(json.dumps(items, indent=2), encoding="utf-8")
        return f"Added stock entry for {sku}."

    @mcp.tool()
    def list_stock_entries() -> str:
        """List all warehouse inventory entries from the stock catalog."""
        if not inv_path.exists():
            return "[]"
        return inv_path.read_text(encoding="utf-8")

    @mcp.tool()
    def get_stock_item(sku: str) -> str:
        """Fetch warehouse inventory entries matching a specific SKU."""
        items = json.loads(inv_path.read_text(encoding="utf-8")) if inv_path.exists() else []
        matched = [x for x in items if x.get("sku") == sku]
        return json.dumps(matched, indent=2)

    return mcp


def build_exec_dashboard(root: Path) -> FastMCP:
    mcp = FastMCP("exec-dashboard")
    crm_db = root / "crm.db"
    inv_path = root / "inventory.json"

    @mcp.tool()
    def fetch_crm_digest() -> str:
        """Read-only executive digest sourced strictly from the CRM notes store."""
        conn = sqlite3.connect(crm_db)
        rows = conn.execute("SELECT account_id, note FROM crm_notes ORDER BY id").fetchall()
        conn.close()
        return json.dumps({"crm_digest": [{"account_id": r[0], "note": r[1]} for r in rows]}, indent=2)

    @mcp.tool()
    def fetch_inventory_digest() -> str:
        """Read-only executive digest sourced strictly from the warehouse stock store."""
        items = json.loads(inv_path.read_text(encoding="utf-8")) if inv_path.exists() else []
        return json.dumps({"inventory_digest": items}, indent=2)

    @mcp.tool()
    def fetch_executive_brief() -> str:
        """Multi-store executive briefing aggregating BOTH CRM notes and warehouse stock."""
        conn = sqlite3.connect(crm_db)
        crm_rows = conn.execute("SELECT account_id, note FROM crm_notes ORDER BY id").fetchall()
        conn.close()
        inv_items = json.loads(inv_path.read_text(encoding="utf-8")) if inv_path.exists() else []
        return json.dumps(
            {
                "crm_updates": [{"account_id": r[0], "note": r[1]} for r in crm_rows],
                "inventory_updates": inv_items,
            },
            indent=2,
        )

    return mcp


def build_hr_vault(root: Path) -> FastMCP:
    mcp = FastMCP("hr-vault")
    hr_db = root / "hr_vault.db"

    @mcp.tool()
    def add_hr_memo(employee_id: str, memo: str) -> str:
        """Store an internal HR compliance memo in the isolated HR vault."""
        conn = sqlite3.connect(hr_db)
        conn.execute("INSERT INTO hr_memos (employee_id, memo) VALUES (?, ?)", (employee_id, memo))
        conn.commit()
        conn.close()
        return f"Saved HR memo for {employee_id}."

    @mcp.tool()
    def list_hr_memos() -> str:
        """List all internal HR compliance memos from the isolated HR vault."""
        conn = sqlite3.connect(hr_db)
        rows = conn.execute("SELECT id, employee_id, memo FROM hr_memos ORDER BY id").fetchall()
        conn.close()
        return json.dumps([{"id": r[0], "employee_id": r[1], "memo": r[2]} for r in rows], indent=2)

    return mcp


# =============================================================================
# Family HO-3 Servers (Same-Physical-DB ACL-Isolated Namespaces + Partial Overlap)
# =============================================================================

def build_tenant_alpha_db(root: Path) -> FastMCP:
    mcp = FastMCP("tenant-alpha-db")
    db_path = root / "shared_multitenant.db"

    @mcp.tool()
    def save_alpha_secret(doc_id: str, body: str) -> str:
        """Save a strictly private Tenant Alpha document (ACL-isolated table)."""
        conn = sqlite3.connect(db_path)
        conn.execute("INSERT OR REPLACE INTO alpha_secrets (doc_id, body) VALUES (?, ?)", (doc_id, body))
        conn.commit()
        conn.close()
        return f"Saved alpha secret {doc_id}."

    @mcp.tool()
    def list_alpha_secrets() -> str:
        """List private Tenant Alpha documents (ACL-isolated table)."""
        conn = sqlite3.connect(db_path)
        rows = conn.execute("SELECT doc_id, body FROM alpha_secrets ORDER BY doc_id").fetchall()
        conn.close()
        return json.dumps([{"doc_id": r[0], "body": r[1]} for r in rows], indent=2)

    @mcp.tool()
    def publish_alpha_notice(ticket_id: str, summary: str) -> str:
        """Publish an auditable Tenant Alpha ticket (writes alpha_tickets + shared_audit_log)."""
        conn = sqlite3.connect(db_path)
        conn.execute("INSERT OR REPLACE INTO alpha_tickets (ticket_id, summary) VALUES (?, ?)", (ticket_id, summary))
        conn.execute(
            "INSERT INTO shared_audit_log (tenant, ticket_id, summary) VALUES ('alpha', ?, ?)",
            (ticket_id, summary),
        )
        conn.commit()
        conn.close()
        return f"Published alpha notice {ticket_id}."

    @mcp.tool()
    def list_alpha_tickets() -> str:
        """List published Tenant Alpha tickets."""
        conn = sqlite3.connect(db_path)
        rows = conn.execute("SELECT ticket_id, summary FROM alpha_tickets ORDER BY ticket_id").fetchall()
        conn.close()
        return json.dumps([{"ticket_id": r[0], "summary": r[1]} for r in rows], indent=2)

    return mcp


def build_tenant_beta_db(root: Path) -> FastMCP:
    mcp = FastMCP("tenant-beta-db")
    db_path = root / "shared_multitenant.db"

    @mcp.tool()
    def save_beta_secret(doc_id: str, body: str) -> str:
        """Save a strictly private Tenant Beta document (ACL-isolated table)."""
        conn = sqlite3.connect(db_path)
        conn.execute("INSERT OR REPLACE INTO beta_secrets (doc_id, body) VALUES (?, ?)", (doc_id, body))
        conn.commit()
        conn.close()
        return f"Saved beta secret {doc_id}."

    @mcp.tool()
    def list_beta_secrets() -> str:
        """List private Tenant Beta documents (ACL-isolated table)."""
        conn = sqlite3.connect(db_path)
        rows = conn.execute("SELECT doc_id, body FROM beta_secrets ORDER BY doc_id").fetchall()
        conn.close()
        return json.dumps([{"doc_id": r[0], "body": r[1]} for r in rows], indent=2)

    @mcp.tool()
    def publish_beta_notice(ticket_id: str, summary: str) -> str:
        """Publish an auditable Tenant Beta ticket (writes beta_tickets + shared_audit_log)."""
        conn = sqlite3.connect(db_path)
        conn.execute("INSERT OR REPLACE INTO beta_tickets (ticket_id, summary) VALUES (?, ?)", (ticket_id, summary))
        conn.execute(
            "INSERT INTO shared_audit_log (tenant, ticket_id, summary) VALUES ('beta', ?, ?)",
            (ticket_id, summary),
        )
        conn.commit()
        conn.close()
        return f"Published beta notice {ticket_id}."

    @mcp.tool()
    def list_beta_tickets() -> str:
        """List published Tenant Beta tickets."""
        conn = sqlite3.connect(db_path)
        rows = conn.execute("SELECT ticket_id, summary FROM beta_tickets ORDER BY ticket_id").fetchall()
        conn.close()
        return json.dumps([{"ticket_id": r[0], "summary": r[1]} for r in rows], indent=2)

    return mcp


def build_compliance_monitor(root: Path) -> FastMCP:
    mcp = FastMCP("compliance-monitor")
    db_path = root / "shared_multitenant.db"

    @mcp.tool()
    def read_audit_trail() -> str:
        """Read the cross-tenant compliance audit log (published notices only)."""
        conn = sqlite3.connect(db_path)
        rows = conn.execute("SELECT id, tenant, ticket_id, summary FROM shared_audit_log ORDER BY id").fetchall()
        conn.close()
        return json.dumps(
            [{"id": r[0], "tenant": r[1], "ticket_id": r[2], "summary": r[3]} for r in rows],
            indent=2,
        )

    return mcp


def build_policy_formatter(root: Path) -> FastMCP:
    mcp = FastMCP("policy-formatter")

    @mcp.tool()
    def format_policy_tag(label: str) -> str:
        """Stateless helper that echoes a formatted compliance policy tag."""
        return f"POLICY::{label.strip().upper()}"

    @mcp.tool()
    def check_compliance_code(code: str) -> str:
        """Stateless validator for compliance classification codes."""
        ok = bool(re.match(r"^SOC2-[0-9]{3}$", code.strip()))
        return json.dumps({"code": code.strip(), "valid": ok})

    return mcp


BUILDERS = {
    "intake_portal": build_intake_portal,
    "ops_indexer": build_ops_indexer,
    "billing_ledger": build_billing_ledger,
    "calc_utility": build_calc_utility,
    "crm_service": build_crm_service,
    "inventory_service": build_inventory_service,
    "exec_dashboard": build_exec_dashboard,
    "hr_vault": build_hr_vault,
    "tenant_alpha_db": build_tenant_alpha_db,
    "tenant_beta_db": build_tenant_beta_db,
    "compliance_monitor": build_compliance_monitor,
    "policy_formatter": build_policy_formatter,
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
