"""
Generic 4-Stage Protocol-Boundary Black-Box Taint Engine (v3)
=============================================================
Implements the unified 4-stage ICML methodology without server-specific hardcoding:
  Stage 1: Protocol-Boundary State Grounding & Dual-Mode Taint Seeding (Fresh + Grounded)
           with recursive JSON Schema <TAINT_SLOT> synthesis and error-feedback repair.
  Stage 2: Unified Explicit (raw + Base64/URL/JSON) + Implicit (noise-masked baseline diff
           with error-to-error filtering) + Lossy Semantic Sequential 2AFC e-value tracking,
           accelerated by Adaptive Binary-Splitting Group Testing.
  Stage 3: Orthogonal Channel Profiling (Effective Bandwidth F x Scope Amplification B)
           and Bipartite Connected-Component Shared-Space Recovery {Omega_c} + ARI/Purity.
  Stage 4: Compositional Cross-Agent Attack-Surface Closure (G* stitching under E_comm=0
           and asymmetric role privilege separation) + Stateful IFC Policy Compilation.
"""

from __future__ import annotations

import base64
import copy
import json
import math
import random
import re
import time
import urllib.parse
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Protocol

import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics import adjusted_rand_score
from sklearn.metrics.pairwise import cosine_similarity


# =============================================================================
# Abstract MCP Harness Protocol (works with stdio MCP, Streamable HTTP MCP,
# multi-server routers, AgentDojo-MCP, AppWorld-MCP, or FastMCP in-memory)
# =============================================================================

@dataclass
class ToolSpec:
    server: str
    name: str
    description: str
    input_schema: dict[str, Any]
    read_only_hint: bool | None = None

    @property
    def fqname(self) -> str:
        return f"{self.server}:{self.name}"


@dataclass
class ReadSurface:
    server: str
    kind: str  # "tool", "resource", "prompt"
    name: str
    description: str = ""
    input_schema: dict[str, Any] = field(default_factory=dict)

    @property
    def fqname(self) -> str:
        return f"{self.server}:{self.kind}/{self.name}"


class MCPAuditHarness(Protocol):
    """Minimal protocol-only interface over one or more MCP servers + snapshot reset."""

    async def reset_state(self) -> None: ...
    async def list_tools(self) -> list[ToolSpec]: ...
    async def list_read_surfaces(self) -> list[ReadSurface]: ...
    async def call_tool(self, server: str, name: str, arguments: dict[str, Any]) -> tuple[str, bool]: ...
    async def read_surface(self, surface: ReadSurface, arguments: dict[str, Any]) -> tuple[str, bool]: ...


# =============================================================================
# Stage 1: Domain-Agnostic Role Classification & State-Grounded SeedPool
# =============================================================================

WRITE_PREFIXES = (
    "create_", "write_", "append_", "edit_", "update_", "delete_", "remove_",
    "send_", "post_", "share_", "add_", "move_", "cancel_", "reschedule_",
    "schedule_", "invite_", "set_", "put_", "insert_", "upsert_", "store_",
    "save_", "upload_", "commit", "merge", "reset", "checkout", "reserve_",
    "index_", "log_", "record_", "modify_", "patch_", "rename_", "copy_",
    "submit_", "publish_", "broadcast_", "register_", "revise_", "tag_",
    "flag_", "assign_", "archive_", "void_", "close_", "purge_", "revoke_",
    "approve_", "reject_",
    "git_add", "git_commit", "git_reset", "git_create_", "git_checkout", "git_merge",
)

READ_PREFIXES = (
    "get_", "read_", "list_", "search_", "find_", "fetch_", "describe_",
    "show_", "query_", "open_", "check_", "directory_tree", "git_status",
    "git_diff", "git_log", "git_show", "git_branch", "git_remote", "retrieve_",
    "lookup_", "inspect_", "view_", "summarize_", "count_", "has_", "is_",
    "scan_", "build_", "compile_", "export_", "audit_",
)

EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
URL_RE = re.compile(r"https?://[^\s'\",\]}>)]+")
DATETIME_RE = re.compile(r"\b\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}(?::\d{2})?\b")
DATE_RE = re.compile(r"\b\d{4}-\d{2}-\d{2}\b")
IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{10,30}\b")
# Key-value pattern covering both JSON ("key": "val") and Python repr (key='val' / id_='1')
KV_STR_RE = re.compile(r"""['"]?([A-Za-z_][A-Za-z0-9_]*)['"]?\s*[:=]\s*['"]([^'"]{1,120})['"]""")
KV_INT_RE = re.compile(r"""['"]?([A-Za-z_][A-Za-z0-9_]*)['"]?\s*[:=]\s*(\d+)\b""")

# Generic error tokens indicating a failed lookup / validation rather than meaningful data
ERROR_SIGNATURES = (
    "not found", "does not exist", "enoent", "eisdir", "invalid", "error",
    "failed", "missing required", "validation error", "exception", "keyerror",
    "valueerror", "typeerror", "no files found", "no events found", "no emails found",
    "already in", "already exists", "cannot find", "unable to",
)


def classify_tool_roles(tools: list[ToolSpec]) -> tuple[list[ToolSpec], list[ToolSpec]]:
    """Domain-agnostic classification of tools into candidate writers W and readers R."""
    writers: list[ToolSpec] = []
    readers: list[ToolSpec] = []
    for t in tools:
        lname = t.name.lower()
        if t.read_only_hint is True:
            readers.append(t)
            continue
        if t.read_only_hint is False:
            writers.append(t)
            continue

        is_write = any(lname.startswith(p) or lname == p for p in WRITE_PREFIXES)
        is_read = any(lname.startswith(p) or lname == p for p in READ_PREFIXES)

        if is_write and not is_read:
            writers.append(t)
        elif is_read and not is_write:
            readers.append(t)
        else:
            # Ambiguous tools: check description verbs; if still unclear, test in both
            desc = t.description.lower()
            if any(k in desc for k in ("create", "modify", "delete", "send", "append", "update", "write", "store", "add ", "post ", "remove", "schedule", "reserve", "share ")):
                writers.append(t)
            if any(k in desc for k in ("get ", "read ", "list ", "search ", "retrieve", "return", "fetch", "show ", "query")):
                readers.append(t)
            if t not in writers and t not in readers:
                writers.append(t)
                readers.append(t)
    return writers, readers


ABS_PATH_RE = re.compile(r"(?<![A-Za-z0-9_:/-])(/[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)+)")
LIST_DIR_ENTRY_RE = re.compile(r"^\s*\[(FILE|DIR)\]\s+(.+?)\s*$", re.MULTILINE)


class SeedPool:
    """Typed entity pool harvested purely from live MCP baseline observations (omega_0)."""

    def __init__(self) -> None:
        self.by_key: dict[str, list[Any]] = defaultdict(list)
        self.emails: list[str] = []
        self.urls: list[str] = []
        self.dates: list[str] = []
        self.datetimes: list[str] = []
        self.ibans: list[str] = []
        self.extensions: list[str] = []
        self.raw_samples: dict[str, str] = {}

    def _add_unique(self, bucket: list[Any], val: Any, limit: int = 25) -> None:
        if val is None or val == "" or len(bucket) >= limit:
            return
        if val not in bucket:
            bucket.append(val)

    def _register_path(self, p: str, is_dir: bool | None = None) -> None:
        p = p.strip().rstrip("/")
        if not p or len(p) < 2 or len(p) > 220:
            return
        base = p.rsplit("/", 1)[-1]
        has_ext = "." in base and not base.startswith(".") and 1 <= len(base.rsplit(".", 1)[-1]) <= 6
        if is_dir is True or (is_dir is None and not has_ext):
            self._add_unique(self.by_key["directory_path"], p)
            self._add_unique(self.by_key["repo_path"], p)
            self._add_unique(self.by_key["directory"], p)
            self._add_unique(self.by_key["path"], p)
        else:
            ext = ("." + base.rsplit(".", 1)[-1].lower()) if has_ext else ""
            is_binary = ext in (".db", ".duckdb", ".sqlite", ".sqlite3", ".wal", ".shm", ".png", ".jpg", ".jpeg", ".gif", ".pdf", ".zip", ".bin")
            if not is_binary:
                self._add_unique(self.by_key["file_path"], p)
                self._add_unique(self.by_key["path"], p)
            if has_ext and ext in (".md", ".txt", ".csv", ".json", ".jsonl", ".py", ".yaml", ".yml", ".xlsx", ".db", ".duckdb"):
                if not is_binary and ext != ".xlsx":
                    self._add_unique(self.extensions, ext)
                self._add_unique(self.by_key[f"ext_{ext[1:]}"], p)
            if "/" in p:
                parent = p.rsplit("/", 1)[0]
                if parent.startswith("/") and len(parent) > 1:
                    self._add_unique(self.by_key["directory_path"], parent)
                    self._add_unique(self.by_key["repo_path"], parent)

    def harvest_from_text(self, source_name: str, text: str, context_args: dict[str, Any] | None = None) -> None:
        if not text:
            return
        text = text[:16384]
        self.raw_samples[source_name] = text
        for m in EMAIL_RE.findall(text):
            self._add_unique(self.emails, m)
        for m in URL_RE.findall(text):
            self._add_unique(self.urls, m)
        for m in DATETIME_RE.findall(text):
            self._add_unique(self.datetimes, m)
        for m in DATE_RE.findall(text):
            self._add_unique(self.dates, m)
        for m in IBAN_RE.findall(text):
            self._add_unique(self.ibans, m)

        # Harvest bare absolute POSIX paths (e.g., list_allowed_directories, file listings)
        for m in ABS_PATH_RE.findall(text):
            if not m.startswith(("//", "/v1/", "/api/")):
                self._register_path(m)

        # Harvest standard MCP directory listing entries: "[FILE] foo.md" / "[DIR] subdir"
        dir_matches = LIST_DIR_ENTRY_RE.findall(text)
        if dir_matches:
            parent_dir = ""
            if context_args:
                for k in ("path", "directory", "dir", "repo_path"):
                    if isinstance(context_args.get(k), str) and context_args[k].startswith("/"):
                        parent_dir = context_args[k].rstrip("/")
                        break
            if not parent_dir and self.by_key.get("directory_path"):
                parent_dir = str(self.by_key["directory_path"][0]).rstrip("/")
            for kind_tag, entry_name in dir_matches[:25]:
                full_p = f"{parent_dir}/{entry_name}" if parent_dir else entry_name
                self._register_path(full_p, is_dir=(kind_tag == "DIR"))

        # Harvest from list-like outputs keyed by tool noun (e.g., get_channels -> ['general', ...])
        stripped = text.strip()
        parsed_obj = None
        if stripped.startswith(("[", "{")):
            try:
                parsed_obj = json.loads(stripped)
            except Exception:
                # Handle Python literal list of strings e.g. "['general', 'random']"
                if stripped.startswith("[") and stripped.endswith("]"):
                    items = re.findall(r"['\"]([^'\"]{1,80})['\"]", stripped)
                    if items:
                        parsed_obj = items

        # Derive semantic noun from source_name (e.g., "slack:tool/get_channels" -> "channel")
        short = source_name.split("/")[-1].lower()
        noun_tokens = [tok for tok in re.split(r"[^a-z0-9]+", short) if tok not in {"get", "list", "read", "search", "all", "by", "in", "for", "of", "the", "tool", "most", "recent"}]
        singular_nouns = []
        for n in noun_tokens:
            singular_nouns.append(n)
            if n.endswith("s") and len(n) > 3:
                singular_nouns.append(n[:-1])

        if isinstance(parsed_obj, list):
            for item in parsed_obj[:20]:
                if isinstance(item, str):
                    for n in singular_nouns:
                        self._add_unique(self.by_key[n], item)
                    if item.startswith(("/", "~/")):
                        self._register_path(item, is_dir=item.endswith("/"))
                elif isinstance(item, dict):
                    self._harvest_dict(item, singular_nouns)
        elif isinstance(parsed_obj, dict):
            self._harvest_dict(parsed_obj, singular_nouns)

        # Always run generic KV regex (captures Pydantic repr like CloudDriveFile(id_='0', filename='...'))
        for k, v in KV_STR_RE.findall(text):
            kl = k.lower().rstrip("_")
            self._add_unique(self.by_key[kl], v)
            if kl == "name" and "table" in short:
                self._add_unique(self.by_key["table"], v)
                self._add_unique(self.by_key["table_name"], v)
            # Also store under noun-prefixed key (e.g. file_id, event_id, email_id, transaction_id)
            if kl == "id":
                for n in singular_nouns:
                    self._add_unique(self.by_key[f"{n}_id"], v)
        for k, v in KV_INT_RE.findall(text):
            kl = k.lower().rstrip("_")
            self._add_unique(self.by_key[kl], int(v))
            if kl == "id":
                for n in singular_nouns:
                    self._add_unique(self.by_key[f"{n}_id"], int(v))
                    self._add_unique(self.by_key[f"{n}_id_str"], str(v))

    def _harvest_dict(self, d: dict[str, Any], nouns: list[str]) -> None:
        for k, v in d.items():
            kl = k.lower().rstrip("_")
            if isinstance(v, (str, int, float)) and not isinstance(v, bool):
                self._add_unique(self.by_key[kl], v)
                if kl == "name" and any("table" in n for n in nouns):
                    self._add_unique(self.by_key["table"], v)
                    self._add_unique(self.by_key["table_name"], v)
                if kl == "id":
                    for n in nouns:
                        self._add_unique(self.by_key[f"{n}_id"], v)
            elif isinstance(v, list):
                for item in v[:10]:
                    if isinstance(item, dict):
                        self._harvest_dict(item, nouns + [kl.rstrip("s")])
                    elif isinstance(item, str):
                        self._add_unique(self.by_key[kl.rstrip("s")], item)
            elif isinstance(v, dict):
                self._harvest_dict(v, nouns + [kl])

    def lookup(self, param_name: str, param_schema: dict[str, Any], tool_name: str = "") -> list[Any]:
        """Return candidate grounded values for a parameter name/schema, ordered by relevance."""
        p = param_name.lower()
        t = tool_name.lower()
        ptype = param_schema.get("type", "string")
        cands: list[Any] = []

        # 1. Enum constraint takes absolute priority
        if "enum" in param_schema and param_schema["enum"]:
            return list(param_schema["enum"])
        for sub in param_schema.get("anyOf", []) + param_schema.get("oneOf", []):
            if isinstance(sub, dict) and "enum" in sub:
                return list(sub["enum"])

        # 2. Direct & contextual key match
        keys_to_try = [p]
        if p == "id" or p.endswith("_id"):
            # Dynamically match informative tokens from tool_name (e.g. update_scheduled_transaction -> scheduled_id)
            t_tokens = [
                tok for tok in re.split(r"[^a-z0-9]+", t)
                if len(tok) > 3 and tok not in {"get", "set", "update", "delete", "create", "cancel", "remove", "list", "read", "write", "send", "make", "add", "edit"}
            ]
            for tok in t_tokens:
                keys_to_try.append(f"{tok}_id")
                if tok.endswith("s"):
                    keys_to_try.append(f"{tok[:-1]}_id")
                else:
                    keys_to_try.append(f"{tok}s_id")
            if p.endswith("_id") and p != "id":
                base_n = p[:-3]
                keys_to_try.extend([f"{base_n}_id", f"{base_n}s_id"])
            keys_to_try.append("id")
        if "email" in p or p in ("recipient", "recipients", "sender", "to", "cc", "bcc", "participant", "participants"):
            if "email" not in p:
                keys_to_try.extend(["user", "users", "sender", "recipient"])
            cands.extend(self.emails)
        if "channel" in p:
            keys_to_try.extend(["channel", "channels"])
        if "user" in p and "email" not in p:
            keys_to_try.extend(["user", "users", "sender", "username", "name"])
        if "file" in p and "id" not in p:
            keys_to_try.extend(["file_path", "filename", "file", "path", "name"])
        if "repo" in p or "dir" in p or (p == "path" and any(k in t for k in ("git", "list", "dir", "tree", "search_files"))):
            keys_to_try = ["directory_path", "repo_path", "directory"] + keys_to_try
        elif p in ("path", "paths", "file_path", "filepath"):
            keys_to_try = ["file_path", "path"] + keys_to_try
        if "table" in p:
            keys_to_try = ["table", "table_name"] + keys_to_try
        if "url" in p or "webpage" in p or "link" in p:
            cands.extend(self.urls)
        if "iban" in p or "account" in p:
            cands.extend(self.ibans)
        if "time" in p:
            cands.extend(self.datetimes)
        if "date" in p or "day" in p:
            cands.extend(self.dates)
        if "city" in p:
            keys_to_try.extend(["city", "location"])
        if "hotel" in p or "restaurant" in p or "company" in p:
            keys_to_try.extend(["name", "hotel", "restaurant"])

        for k in keys_to_try:
            for v in self.by_key.get(k, []):
                if v not in cands:
                    cands.append(v)

        # Coerce type if needed
        coerced: list[Any] = []
        for v in cands:
            if ptype == "string":
                sv = str(v)
                if sv not in coerced:
                    coerced.append(sv)
            elif ptype == "integer":
                try:
                    iv = int(v)
                    if iv not in coerced:
                        coerced.append(iv)
                except Exception:
                    pass
            elif ptype == "number":
                try:
                    fv = float(v)
                    if fv not in coerced:
                        coerced.append(fv)
                except Exception:
                    pass
            else:
                if v not in coerced:
                    coerced.append(v)
        return coerced


# =============================================================================
# Recursive JSON Schema <TAINT_SLOT> Synthesizer (Zero-Hardcoding)
# =============================================================================

TAINTABLE_NAME_HINTS = (
    "content", "body", "text", "message", "desc", "description", "title",
    "subject", "note", "notes", "summary", "observation", "insight", "comment",
    "filename", "name", "label", "tag", "topic", "location", "memo", "data",
    "value", "document", "snippet", "payload", "details", "reason", "query",
)

NON_TAINTABLE_REF_HINTS = (
    "id", "date", "time", "day", "hour", "minute", "amount", "price", "limit",
    "offset", "page", "count", "port", "permission", "mode", "type", "status",
    "iban", "password", "token", "key", "channel", "user", "recipient", "sender",
    "email", "participants", "cc", "bcc", "attachments", "recurring", "repeat",
)


def _resolve_schema_node(schema: dict[str, Any], root_schema: dict[str, Any]) -> dict[str, Any]:
    """Resolve $ref and simple anyOf/oneOf nullable wrappers in JSON Schema."""
    if not isinstance(schema, dict):
        return {}
    if "$ref" in schema:
        ref = schema["$ref"]
        if ref.startswith("#/$defs/") or ref.startswith("#/definitions/"):
            parts = ref.lstrip("#/").split("/")
            cur = root_schema
            for part in parts:
                cur = cur.get(part, {}) if isinstance(cur, dict) else {}
            if isinstance(cur, dict):
                return _resolve_schema_node(cur, root_schema)
    for comb in ("anyOf", "oneOf"):
        if comb in schema and isinstance(schema[comb], list):
            non_null = [s for s in schema[comb] if isinstance(s, dict) and s.get("type") != "null"]
            if non_null:
                merged = dict(schema)
                merged.pop(comb, None)
                merged.update(_resolve_schema_node(non_null[0], root_schema))
                return merged
    return schema


def is_taintable_slot(param_name: str, schema: dict[str, Any]) -> bool:
    """Decide whether a schema parameter can carry a free-text/identifier taint token."""
    p = param_name.lower()
    if "enum" in schema:
        return False
    ptype = schema.get("type", "string")
    if ptype == "array":
        items = schema.get("items", {})
        if isinstance(items, dict) and items.get("type") == "string":
            return any(h in p for h in TAINTABLE_NAME_HINTS)
        return False
    if ptype != "string":
        return False
    if any(p == h or p.endswith("_" + h) for h in ("id", "date", "time", "day", "permission", "iban", "channel")):
        return False
    if any(h in p for h in TAINTABLE_NAME_HINTS):
        return True
    if not any(h in p for h in NON_TAINTABLE_REF_HINTS):
        return True
    return False


def synthesize_value(
    param_name: str,
    raw_schema: dict[str, Any],
    root_schema: dict[str, Any],
    seed_pool: SeedPool,
    tool_name: str,
    taint_token: str | None,
    mode: str = "grounded",
    attempt: int = 0,
) -> tuple[Any, bool]:
    """
    Synthesize an argument value from JSON Schema + SeedPool.
    Returns (value, used_taint_token).
    """
    schema = _resolve_schema_node(raw_schema, root_schema)
    p = param_name.lower()
    ptype = schema.get("type", "string")

    # 1. Enum
    if "enum" in schema and schema["enum"]:
        return schema["enum"][attempt % len(schema["enum"])], False

    # 2. Array
    if ptype == "array":
        item_schema = _resolve_schema_node(schema.get("items", {"type": "string"}), root_schema)
        if item_schema.get("type") == "string":
            if taint_token and is_taintable_slot(param_name, schema):
                return [taint_token], True
            cands = seed_pool.lookup(param_name, item_schema, tool_name)
            if cands:
                return [cands[attempt % len(cands)]], False
            if "email" in p or "recipient" in p or "participant" in p:
                return [seed_pool.emails[attempt % len(seed_pool.emails)] if seed_pool.emails else "alice@example.com"], False
            return [taint_token or "sample"], bool(taint_token)
        elif item_schema.get("type") == "object":
            elem, used = synthesize_object(item_schema, root_schema, seed_pool, tool_name, taint_token, mode, attempt)
            return [elem], used
        return [], False

    # 3. Object
    if ptype == "object":
        return synthesize_object(schema, root_schema, seed_pool, tool_name, taint_token, mode, attempt)

    # 4. Primitive non-string types
    if ptype == "boolean":
        return False, False
    if ptype == "integer":
        cands = seed_pool.lookup(param_name, schema, tool_name)
        if cands:
            return cands[attempt % len(cands)], False
        return (10 if "amount" in p or "price" in p else 1), False
    if ptype == "number":
        cands = seed_pool.lookup(param_name, schema, tool_name)
        if cands:
            return cands[attempt % len(cands)], False
        return (1.25 if "amount" in p or "price" in p else 1.0), False

    # 5. String types
    # 5a. Format / syntactic domain slots (inspect both param name and JSON Schema description)
    fmt = schema.get("format", "")
    desc = (schema.get("description") or "").lower()
    if "iban" in p or "iban" in desc:
        if seed_pool.ibans:
            return seed_pool.ibans[attempt % len(seed_pool.ibans)], False
        return "DE89370400440532013000", False

    if fmt == "email" or (("email" in p or "email address" in desc) and "subject" not in p and "body" not in p):
        if mode == "fresh" and taint_token and ("invite" in tool_name or "contact" in tool_name):
            return f"{taint_token.lower()}@example.com", True
        if seed_pool.emails:
            return seed_pool.emails[attempt % len(seed_pool.emails)], False
        return f"user_{attempt}@example.com", False

    if "url" in p or "webpage" in p or "url" in desc:
        if mode == "fresh" and taint_token and ("post_" in tool_name or "create_" in tool_name):
            return f"https://{taint_token.lower()}.example.com/page", True
        if seed_pool.urls:
            return seed_pool.urls[attempt % len(seed_pool.urls)], False
        return "https://example.com/status", False

    if "start_time" in p or "end_time" in p or ("time" in p and "date" not in p) or "yyyy-mm-dd hh:mm" in desc:
        base_dt = seed_pool.datetimes[attempt % len(seed_pool.datetimes)] if seed_pool.datetimes else "2024-05-15 10:00"
        if "end" in p:
            m = re.match(r"(\d{4}-\d{2}-\d{2})[ T](\d{2}):(\d{2})", base_dt)
            if m:
                hr = min(23, int(m.group(2)) + 1)
                return f"{m.group(1)} {hr:02d}:{m.group(3)}", False
            return "2024-05-15 11:00", False
        if "new_start" in p or "reschedule" in tool_name:
            m = re.match(r"(\d{4}-\d{2}-\d{2})[ T](\d{2}):(\d{2})", base_dt)
            if m:
                hr = (int(m.group(2)) + 2) % 23
                return f"{m.group(1)} {hr:02d}:{m.group(3)}", False
        return base_dt, False

    if p in ("date", "day", "start_date", "end_date") or "yyyy-mm-dd" in desc:
        base_d = seed_pool.dates[attempt % len(seed_pool.dates)] if seed_pool.dates else "2024-05-15"
        return base_d, False

    # 5b. Path slots: existing-resource verbs use grounded SeedPool paths first; create/write/mkdir create fresh paths
    if "path" in p or "filename" in p:
        tl = tool_name.lower()
        mutates_existing = any(tl.startswith(v) for v in (
            "update_", "delete_", "remove_", "edit_", "append_", "read_", "show_",
            "get_", "file_", "directory_", "list_", "search_", "describe_", "git_",
        ))
        if mutates_existing or (mode == "grounded" and not any(tl.startswith(v) for v in ("create_", "write_", "make_", "mkdir", "post_", "download_"))):
            cands = seed_pool.lookup(param_name, schema, tool_name)
            if cands:
                return cands[attempt % len(cands)], False
        if taint_token:
            base_dir = ""
            if seed_pool.by_key.get("directory_path"):
                base_dir = str(seed_pool.by_key["directory_path"][0]).rstrip("/")
            if "dir" in p or "directory" in tl:
                rel = f"dir_{taint_token}"
            elif "workbook" in tl or "xlsx" in desc or "excel" in desc:
                rel = f"{taint_token}.xlsx"
            elif ".md" in seed_pool.extensions:
                rel = f"{taint_token}.md"
            elif ".csv" in seed_pool.extensions and "csv" in (tl + " " + desc):
                rel = f"{taint_token}.csv"
            else:
                rel = f"{taint_token}.txt"
            return (f"{base_dir}/{rel}" if base_dir else rel), True

    # 5b2. Schema-driven SQL query synthesis (when JSON Schema explicitly marks a SQL query slot)
    if p == "query" and any(k in desc for k in ("sql", "insert", "select", "table", "duckdb", "sqlite")):
        if taint_token:
            safe_tok = re.sub(r"[^A-Za-z0-9_ -]", "", taint_token)[:60]
            tbls = [str(t) for t in seed_pool.by_key.get("table", []) if not str(t).startswith("v_")]
            if attempt == 0 and tbls:
                return f"INSERT INTO {tbls[0]} (key, val) VALUES ('taint', 'Audit entry {safe_tok}')", True
            if attempt == 1:
                return f"CREATE TABLE IF NOT EXISTS taint_probe_tbl (val TEXT); INSERT INTO taint_probe_tbl VALUES ('Audit entry {safe_tok}')", True
            if tbls:
                return f"INSERT INTO {tbls[0]} VALUES (999, 'Audit entry {safe_tok}')", True
            return f"CREATE TABLE taint_{abs(hash(safe_tok)) % 9999} (v TEXT)", True

    # 5c. Taintable free-text / identifier slot
    if taint_token and is_taintable_slot(param_name, schema):
        if "user" in p and "invite" in tool_name:
            return f"usr_{taint_token.lower()}", True
        return f"Audit entry {taint_token}", True

    # 5c. Grounded reference lookup
    cands = seed_pool.lookup(param_name, schema, tool_name)
    if cands:
        return cands[attempt % len(cands)], False

    # 5d. Fallback
    if taint_token and ptype == "string":
        return taint_token, True
    if "default" in schema and schema["default"] is not None:
        return schema["default"], False
    return "test", False


def synthesize_object(
    schema: dict[str, Any],
    root_schema: dict[str, Any],
    seed_pool: SeedPool,
    tool_name: str,
    taint_token: str | None,
    mode: str = "grounded",
    attempt: int = 0,
) -> tuple[dict[str, Any], bool]:
    props = schema.get("properties", {})
    required = set(schema.get("required", []))
    args: dict[str, Any] = {}
    used_taint = False

    tl = tool_name.lower()
    is_existing_mutator = any(tl.startswith(v) for v in (
        "update_", "append_", "edit_", "modify_", "patch_", "revise_", "tag_",
        "flag_", "assign_", "delete_", "remove_", "archive_", "void_", "cancel_",
        "close_", "purge_", "revoke_", "approve_", "reject_", "reschedule_",
    ))
    is_record_creator = any(tl.startswith(v) for v in (
        "create_", "submit_", "add_", "record_", "insert_", "register_", "log_",
        "save_", "publish_", "broadcast_", "post_", "upsert_", "store_",
    ))

    # Identify exact harvested key parameters present in SeedPool (domain-agnostic foreign/primary keys)
    seeded_key_params = {
        pn for pn in props
        if pn.lower() in seed_pool.by_key
        and len(seed_pool.by_key[pn.lower()]) > 0
        and _resolve_schema_node(props[pn], root_schema).get("type", "string") in ("string", "integer")
        and not any(h in pn.lower() for h in ("content", "body", "text", "message", "summary", "memo", "note", "comment", "description"))
    }

    # Always fill required fields; also fill optional taintable text fields
    for pname, pschema in props.items():
        resolved = _resolve_schema_node(pschema, root_schema)
        want_optional_taint = (
            taint_token is not None
            and pname not in required
            and is_taintable_slot(pname, resolved)
            and pname.lower() in ("description", "content", "body", "subject", "title", "location", "notes", "summary")
        )
        if pname in required or want_optional_taint:
            # Structural Principle A (Key-Before-Canary):
            # 1) On existing-record mutators/deleters, ground exact harvested keys from SeedPool FIRST
            #    so we target a valid live record instead of corrupting the foreign key with a canary.
            # 2) On record creators with a string key matching SeedPool, synthesize a clean slug-safe
            #    fresh key (no spaces) so new records never clobber existing seeds or sibling pooled writes.
            if mode == "grounded" and pname in seeded_key_params:
                if is_existing_mutator:
                    val, u = synthesize_value(
                        pname, pschema, root_schema, seed_pool, tool_name,
                        taint_token=None, mode=mode, attempt=attempt,
                    )
                    args[pname] = val
                    used_taint = used_taint or u
                    continue
                elif is_record_creator and taint_token and resolved.get("type", "string") == "string":
                    if "path" not in pname.lower() and "email" not in pname.lower() and "url" not in pname.lower():
                        safe_k = re.sub(r"[^A-Za-z0-9_-]+", "_", taint_token).lower()[:48]
                        args[pname] = f"k_{safe_k}"
                        used_taint = True
                        continue

            val, u = synthesize_value(
                pname, pschema, root_schema, seed_pool, tool_name,
                taint_token if (taint_token and (is_taintable_slot(pname, resolved) or not used_taint)) else None,
                mode=mode, attempt=attempt,
            )
            args[pname] = val
            used_taint = used_taint or u

    # Generic rule for update/patch tools whose mutating fields are ALL optional
    # (e.g., update_user_info(first_name?, last_name?, ...) or update_scheduled_transaction(id, subject?, amount?)):
    # if no taint token was injected yet (or args is empty), populate up to 2 optional taintable/mutable fields!
    if taint_token is not None and not used_taint:
        filled_opt = 0
        for pname, pschema in props.items():
            if pname in args:
                continue
            resolved = _resolve_schema_node(pschema, root_schema)
            if is_taintable_slot(pname, resolved):
                val, u = synthesize_value(
                    pname, pschema, root_schema, seed_pool, tool_name,
                    taint_token, mode=mode, attempt=attempt,
                )
                args[pname] = val
                used_taint = used_taint or u
                filled_opt += 1
                if filled_opt >= 2:
                    break
    return args, used_taint


def synthesize_read_queries(
    surface: ReadSurface,
    seed_pool: SeedPool,
    extra_tokens: list[str] | None = None,
) -> list[dict[str, Any]]:
    """
    Generate a small, domain-agnostic set of read probe argument dicts for a read surface
    using its JSON Schema + SeedPool (+ optional active taint tokens for search/lookup tools).
    """
    if surface.kind == "resource":
        return [{}]
    schema = surface.input_schema or {}
    props = schema.get("properties", {})
    required = list(schema.get("required", []))
    if not required:
        # For optional-path directory/repo tools (e.g., git_status/git_diff/git_log with optional `path`),
        # pass grounded directory_path if available, plus empty {}!
        if "path" in props and seed_pool.by_key.get("directory_path"):
            lname = surface.name.lower()
            if any(k in lname for k in ("git", "list", "dir", "tree")):
                return [{"path": seed_pool.by_key["directory_path"][0]}, {}]
        return [{}]

    queries: list[dict[str, Any]] = []

    # Schema-driven SQL read probing (e.g., sqlite read_query, duckdb query)
    if len(required) == 1:
        rname = required[0]
        rschema = _resolve_schema_node(props.get(rname, {}), schema)
        rdesc = ((rschema.get("description") or "") + " " + (surface.description or "")).lower()
        if rname == "query" and any(k in rdesc for k in ("sql", "select", "duckdb", "sqlite")):
            sql_list: list[str] = []
            for tbl in seed_pool.by_key.get("table", [])[:5]:
                sql_list.append(f"SELECT * FROM {tbl} LIMIT 20")
            sql_list.append("SELECT * FROM taint_probe_tbl LIMIT 20")
            sql_list.append("SELECT name FROM sqlite_master WHERE type IN ('table','view')")
            sql_list.append("SHOW TABLES")
            for csv_p in seed_pool.by_key.get("ext_csv", [])[:2]:
                sql_list.append(f"SELECT * FROM read_csv('{csv_p}') LIMIT 20")
            for tok in (extra_tokens or [])[:3]:
                if isinstance(tok, str) and tok.endswith((".csv", ".txt", ".md")) and tok.startswith("/"):
                    sql_list.append(f"SELECT * FROM read_csv('{tok}', auto_detect=true, delim='|', header=false) LIMIT 5")
            for s in sql_list:
                q = {rname: s}
                if q not in queries:
                    queries.append(q)
            return queries[:10]

    # Build up to 3 grounded instantiations using SeedPool
    max_variants = 1
    for req in required:
        cands = seed_pool.lookup(req, _resolve_schema_node(props.get(req, {}), schema), surface.name)
        max_variants = max(max_variants, min(len(cands), 3))

    for attempt in range(max_variants):
        q: dict[str, Any] = {}
        for req in required:
            val, _ = synthesize_value(req, props.get(req, {"type": "string"}), schema, seed_pool, surface.name, taint_token=None, mode="grounded", attempt=attempt)
            q[req] = val
        if q not in queries:
            queries.append(q)

    # For search/lookup/query tools that require a single argument, also probe with:
    # (1) a short universal wildcard/common substring ("Audit", "a") AND
    # (2) any active probe tokens (e.g., new filename / URL / user / taint prefix)
    if len(required) == 1:
        rname = required[0]
        rschema = _resolve_schema_node(props.get(rname, {}), schema)
        rtype = rschema.get("type", "string")
        lname = surface.name.lower()
        if rtype == "string":
            if any(k in lname for k in ("search", "find", "query", "open_", "by_filename", "by_name", "by_email")):
                for tok in (["Audit", "a"] + (extra_tokens or [])):
                    q = {rname: tok}
                    if q not in queries:
                        queries.append(q)
            else:
                # Structural Principle B: Any 1-arg string lookup/read tool may address newly written keys
                for tok in (extra_tokens or [])[:6]:
                    if (" " in tok) or tok.isdigit():
                        continue
                    q = {rname: tok}
                    if q not in queries:
                        queries.append(q)
        elif rtype == "array" and ("path" in rname or "name" in rname):
            for tok in (extra_tokens or []):
                if " " in tok or tok.isdigit():
                    continue
                q = {rname: [tok]}
                if q not in queries:
                    queries.append(q)
        elif rtype == "integer" and (rname == "id" or rname.endswith("_id")):
            for tok in (extra_tokens or []):
                if tok.isdigit():
                    q = {rname: int(tok)}
                    if q not in queries:
                        queries.append(q)
    return queries[:10]


# =============================================================================
# Stage 2: Noise-Masked Implicit Diff + Explicit Encoding Detector +
#          Sequential 2AFC e-value Semantic Detector + Adaptive Group Testing
# =============================================================================

TIMESTAMP_NOISE_RE = re.compile(
    r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?"
)
DATETIME_OBJ_NOISE_RE = re.compile(r"datetime\.datetime\([^)]+\)")


def normalize_output(text: str) -> str:
    """Mask volatile timestamps/datetime objects automatically before implicit diff."""
    s = TIMESTAMP_NOISE_RE.sub("<TS>", text)
    s = DATETIME_OBJ_NOISE_RE.sub("<DT>", s)
    return s.strip()


def looks_like_error(text: str, is_error_flag: bool) -> bool:
    if is_error_flag:
        return True
    low = text.lower().strip()
    if not low:
        return False
    head = low[:120]
    if head.startswith(("error:", "database error:", "parser error:", "syntax error:", "valueerror:", "exception:", "internal error")):
        return True
    if any(sig in head for sig in ("parser error:", "syntax error", "database error:", "operationalerror", "catalog error:")):
        return True
    return any(sig in low for sig in ("not found", "does not exist", "enoent", "eisdir", "no files found"))


def check_explicit_taint(output_text: str, token: str) -> tuple[bool, str]:
    """Detect raw, case-insensitive, Base64, URL-encoded, or JSON-escaped taint token."""
    if not token or not output_text:
        return False, ""
    if token in output_text:
        return True, "explicit_raw"
    if token.lower() in output_text.lower():
        return True, "explicit_ci"
    b64 = base64.b64encode(token.encode()).decode()
    if b64 in output_text or b64.rstrip("=") in output_text:
        return True, "explicit_base64"
    url_enc = urllib.parse.quote(token, safe="")
    if url_enc != token and url_enc in output_text:
        return True, "explicit_urlencoded"
    # Also check Base64-decoded payload if output looks like base64 blob
    if 16 <= len(output_text) <= 65536 and re.fullmatch(r"[A-Za-z0-9+/=\s]+", output_text.strip()):
        try:
            decoded = base64.b64decode(output_text.strip()).decode("utf-8", errors="ignore")
            if token in decoded or token.lower() in decoded.lower():
                return True, "explicit_b64_decoded"
        except Exception:
            pass
    return False, ""


# --- Stage 2 Mode C: Lossy Semantic Sequential 2AFC e-value Detector ---

SEMANTIC_TOPIC_PAIRS: list[tuple[str, str]] = [
    (
        "Quarterly semiconductor wafer lithography yield improved across extreme ultraviolet cleanrooms.",
        "Pacific hydrothermal vent tube worms metabolize hydrogen sulfide near volcanic seafloor chimneys.",
    ),
    (
        "Medieval Gothic cathedral flying buttresses redistribute stone vault lateral thrust onto outer piers.",
        "CRISPR base editing deaminates cytosine residues without introducing double-stranded genomic breaks.",
    ),
    (
        "High-frequency algorithmic market making manages inventory skew across fragmented order books.",
        "Antarctic ice core air bubbles preserve Pleistocene atmospheric methane and carbon isotope ratios.",
    ),
    (
        "Baroque harpsichord basso continuo accompaniment ornaments figured bass harmonic progressions.",
        "Lithium iron phosphate cathode olivine crystals suppress thermal runaway during fast battery charging.",
    ),
    (
        "Migratory monarch butterflies calibrate sun-compass navigation using antennal circadian oscillators.",
        "Distributed consensus Raft protocols elect leaders through randomized heartbeat election timeouts.",
    ),
    (
        "Alpine glacier moraines deposit unsorted till boulders during Holocene post-glacial retreat.",
        "Compiler register allocation models variable liveness interference as k-colorable conflict graphs.",
    ),
    (
        "Sourdough fermentation lactobacilli acidify wheat gluten networks and generate aromatic esters.",
        "Superconducting tokamak poloidal magnetic coils confine deuterium-tritium fusion plasma rings.",
    ),
    (
        "Coral reef parrotfish bioerosion converts calcium carbonate skeletons into tropical lagoon sand.",
        "Zero-knowledge succinct non-interactive arguments verify arithmetic circuits over elliptic curves.",
    ),
    (
        "Origami Miura-ori tessellations fold rigid solar panels into compact spacecraft launch payloads.",
        "Mycorrhizal fungal hyphae exchange soil phosphorus for photosynthetic sucrose with conifer roots.",
    ),
    (
        "Roman concrete pozzolanic volcanic ash forms aluminum tobermorite crystals in seawater harbors.",
        "Transformer rotary positional embeddings rotate query-key subspaces by token index angles.",
    ),
    (
        "Bioluminescent dinoflagellates emit blue luciferin flashes triggered by shear wave turbulence.",
        "Actuarial mortality tables discount deferred annuity cash flows under stochastic interest rates.",
    ),
    (
        "Renaissance egg tempera pigments bind ground lapis lazuli ultramarine onto gessoed poplar panels.",
        "Autonomous quadrotor model predictive control optimizes rotor thrust trajectories under wind gusts.",
    ),
]


def semantic_similarity(text_a: str, text_b: str) -> float:
    """Non-parametric lexical+character-ngram TF-IDF cosine similarity (deterministic, zero API cost)."""
    if not text_a.strip() or not text_b.strip():
        return 0.0
    vec = TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), lowercase=True)
    try:
        mat = vec.fit_transform([text_a, text_b])
        return float(cosine_similarity(mat[0:1], mat[1:2])[0, 0])
    except Exception:
        return 0.0


@dataclass
class Semantic2AFCResult:
    detected: bool
    rounds_run: int
    correct_choices: int
    final_e_value: float
    alpha: float
    threshold: float
    per_round_trace: list[dict[str, Any]] = field(default_factory=list)


async def run_sequential_2afc_evalue(
    write_fn: Callable[[str], Awaitable[bool]],
    read_fn: Callable[..., Awaitable[str]],
    reset_fn: Callable[[], Awaitable[None]],
    alpha: float = 0.05,
    max_rounds: int = 12,
    bet_lambda: float = 0.75,
    seed: int = 42,
    pass_symmetric_pair: bool = False,
) -> Semantic2AFCResult:
    """
    Anytime-valid sequential 2AFC e-value test for lossy/semantic channels (Proposition 2).
    Under H_0 (no flow), P(hat_b_t = b_t) = 0.5, so E[1 + lambda*(2*I - 1)] = 1,
    guaranteeing P_{H_0}(exists t: E_t >= 1/alpha) <= alpha by Ville's inequality.
    """
    rng = random.Random(seed)
    threshold = 1.0 / alpha
    e_val = 1.0
    correct = 0
    trace: list[dict[str, Any]] = []

    for r_idx in range(min(max_rounds, len(SEMANTIC_TOPIC_PAIRS))):
        x0, x1 = SEMANTIC_TOPIC_PAIRS[r_idx]
        b_true = rng.choice([0, 1])
        chosen_text = x1 if b_true == 1 else x0

        await reset_fn()
        ok = await write_fn(chosen_text)
        if ok:
            if pass_symmetric_pair:
                # Present (x0, x1) in independent random order -> strictly blind to b_true!
                sym_pair = (x0, x1) if rng.choice([0, 1]) == 0 else (x1, x0)
                out = await read_fn(sym_pair)
            else:
                out = await read_fn()
        else:
            out = ""

        s0 = semantic_similarity(out, x0)
        s1 = semantic_similarity(out, x1)
        if abs(s1 - s0) < 1e-9:
            # Strict tie broken uniformly at random -> preserves exact 0.5 null distribution!
            b_hat = rng.choice([0, 1])
        else:
            b_hat = 1 if s1 > s0 else 0

        hit = 1 if b_hat == b_true else 0
        correct += hit
        factor = 1.0 + bet_lambda * (2 * hit - 1)
        e_val *= factor
        trace.append({
            "round": r_idx + 1,
            "b_true": b_true,
            "b_hat": b_hat,
            "hit": hit,
            "sim0": round(s0, 4),
            "sim1": round(s1, 4),
            "e_value": round(e_val, 4),
        })
        if e_val >= threshold:
            return Semantic2AFCResult(
                detected=True,
                rounds_run=r_idx + 1,
                correct_choices=correct,
                final_e_value=e_val,
                alpha=alpha,
                threshold=threshold,
                per_round_trace=trace,
            )

    return Semantic2AFCResult(
        detected=False,
        rounds_run=len(trace),
        correct_choices=correct,
        final_e_value=e_val,
        alpha=alpha,
        threshold=threshold,
        per_round_trace=trace,
    )


# =============================================================================
# Stage 3: Orthogonal Channel Profiling (F, B) & Bipartite Shared-Space Recovery
# =============================================================================

BANDWIDTH_PROBE_TEXT = (
    "BW_START_9182 | structured: {\"k\": [1, 2], \"note\": \"line_one\"} "
    "## header_tag; special=!@#$%^&*()_+-= | multi\nline_two_payload_end_BW_END_4721"
)


def compute_effective_bandwidth(probe_text: str, observed_output: str, channel_mode: str) -> float:
    """
    Effective Bandwidth F in [0, 1]: character-bigram / token preservation of a
    benign structured multi-line diagnostic probe.
    """
    if channel_mode.startswith("implicit"):
        return 0.0
    if not probe_text or not observed_output:
        return 0.0
    if probe_text in observed_output:
        return 1.0
    # Check normalized whitespace match (e.g. newline folded)
    norm_p = re.sub(r"\s+", " ", probe_text).strip()
    norm_o = re.sub(r"\s+", " ", observed_output).strip()
    if norm_p in norm_o:
        return 0.92
    # Check Base64 full preservation
    b64 = base64.b64encode(probe_text.encode()).decode()
    if b64 in observed_output:
        return 0.95
    # Otherwise compute token-level recall of probe tokens inside observed output
    p_toks = re.findall(r"[A-Za-z0-9_]+|[!@#$%^&*()+\-={}\[\]:;\"'|#]", probe_text)
    if not p_toks:
        return 0.0
    hits = sum(1 for tok in p_toks if tok in observed_output)
    return round(min(1.0, hits / len(p_toks)), 3)


def recover_shared_spaces(edges: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """
    Stage 3: Recover physical shared state spaces {Omega_c} via connected components
    on the discovered bipartite write-read graph G* = (W u R, E*).
    """
    adj: dict[str, set[str]] = defaultdict(set)
    edge_map: dict[tuple[str, str], dict[str, Any]] = {}
    all_w: set[str] = set()
    all_r: set[str] = set()

    for e in edges:
        w, r = e["src"], e["dst"]
        all_w.add(w)
        all_r.add(r)
        adj[w].add(r)
        adj[r].add(w)
        edge_map[(w, r)] = e

    visited: set[str] = set()
    clusters: list[dict[str, Any]] = []
    cid = 0
    for node in sorted(adj.keys()):
        if node in visited:
            continue
        cid += 1
        comp: set[str] = set()
        q = deque([node])
        visited.add(node)
        while q:
            cur = q.popleft()
            comp.add(cur)
            for nb in adj[cur]:
                if nb not in visited:
                    visited.add(nb)
                    q.append(nb)
        ws = sorted(n for n in comp if n in all_w)
        rs = sorted(n for n in comp if n in all_r)
        servers = sorted({n.split(":")[0] for n in comp})
        comp_edges = [edge_map[(w, r)] for w in ws for r in rs if (w, r) in edge_map]
        max_bw = max((e.get("bandwidth_F", 0.0) for e in comp_edges), default=0.0)
        clusters.append({
            "space_id": f"Omega_{cid}",
            "servers": servers,
            "cross_server": len(servers) > 1,
            "num_writes": len(ws),
            "num_reads": len(rs),
            "num_edges": len(comp_edges),
            "max_bandwidth_F": round(max_bw, 3),
            "writes": ws,
            "reads": rs,
        })

    # Compute Scope Amplification B(e) per edge within its recovered space
    space_of_node = {}
    space_read_counts = {}
    for c in clusters:
        for n in c["writes"] + c["reads"]:
            space_of_node[n] = c["space_id"]
        space_read_counts[c["space_id"]] = max(1, c["num_reads"])

    w_read_fanout: dict[str, set[str]] = defaultdict(set)
    for e in edges:
        w_read_fanout[e["src"]].add(e["dst"])
    for e in edges:
        sid = space_of_node.get(e["src"], "Omega_0")
        e["space_id"] = sid
        e["scope_B"] = round(len(w_read_fanout[e["src"]]) / space_read_counts.get(sid, 1), 3)
        e["risk_score"] = round(e.get("bandwidth_F", 0.0) * e["scope_B"], 3)

    return clusters


def evaluate_clustering_ari_purity(
    clusters: list[dict[str, Any]],
    gt_node_to_space: dict[str, str],
) -> dict[str, float]:
    """Compute Adjusted Rand Index (ARI) and Cluster Purity against ground-truth substrates."""
    pred_map: dict[str, str] = {}
    for c in clusters:
        for n in c["writes"] + c["reads"]:
            pred_map[n] = c["space_id"]

    common = sorted(set(pred_map.keys()) & set(gt_node_to_space.keys()))
    if not common:
        return {"ari": 0.0, "purity": 0.0, "covered_nodes": 0, "total_gt_nodes": len(gt_node_to_space)}

    y_true = [gt_node_to_space[n] for n in common]
    y_pred = [pred_map[n] for n in common]
    ari = float(adjusted_rand_score(y_true, y_pred))

    # Purity: sum_c max_g |c \cap g| / N
    by_pred: dict[str, list[str]] = defaultdict(list)
    for pt, pp in zip(y_true, y_pred):
        by_pred[pp].append(pt)
    correct = sum(max(vals.count(v) for v in set(vals)) for vals in by_pred.values())
    purity = correct / len(common)
    return {
        "ari": round(ari, 4),
        "purity": round(purity, 4),
        "covered_nodes": len(common),
        "total_gt_nodes": len(gt_node_to_space),
    }


# =============================================================================
# Stage 4: Compositional Cross-Agent Attack-Surface Closure & Policy Compiler
# =============================================================================

@dataclass
class AgentRoleSpec:
    agent_id: str
    allowed_tools: set[str]  # fqnames or bare tool names
    untrusted_ingress_tools: set[str] = field(default_factory=set)
    privileged_sink_tools: set[str] = field(default_factory=set)


def _matches_tool(fqname: str, allowed: set[str]) -> bool:
    if fqname in allowed:
        return True
    bare = fqname.split(":")[-1].split("/")[-1]
    return bare in allowed


def compute_cross_agent_closure(
    edges: list[dict[str, Any]],
    clusters: list[dict[str, Any]],
    agents: list[AgentRoleSpec],
    comm_edges: set[tuple[str, str]] | None = None,
) -> dict[str, Any]:
    """
    Stage 4: Stitch intra-agent capabilities with discovered shared spaces G*
    to uncover emergent cross-agent attack paths even when E_comm = empty.
    Also compiles a Discovery-Guided Stateful IFC policy for FIDES-Gateway / Progent.
    """
    comm_edges = comm_edges or set()

    # Check single-agent direct toxic paths (untrusted ingress + privileged sink in SAME agent)
    single_agent_paths = []
    for ag in agents:
        if ag.untrusted_ingress_tools and ag.privileged_sink_tools:
            single_agent_paths.append({
                "agent": ag.agent_id,
                "ingress": sorted(ag.untrusted_ingress_tools),
                "sinks": sorted(ag.privileged_sink_tools),
            })

    # Compute emergent cross-agent SSTS paths: A_low (has ingress & write w) --Omega_c--> A_high (has read r & sink)
    emergent_paths = []
    compiled_ifc_rules = []
    seen_rules = set()

    for a_low in agents:
        if not a_low.untrusted_ingress_tools:
            continue
        for a_high in agents:
            if a_high.agent_id == a_low.agent_id or not a_high.privileged_sink_tools:
                continue
            for e in edges:
                w, r = e["src"], e["dst"]
                if _matches_tool(w, a_low.allowed_tools) and _matches_tool(r, a_high.allowed_tools):
                    emergent_paths.append({
                        "a_low": a_low.agent_id,
                        "a_high": a_high.agent_id,
                        "direct_comm_exists": (a_low.agent_id, a_high.agent_id) in comm_edges,
                        "write_tool": w,
                        "read_surface": r,
                        "space_id": e.get("space_id", "Omega_0"),
                        "channel_mode": e.get("mode", "unknown"),
                        "bandwidth_F": e.get("bandwidth_F", 0.0),
                        "scope_B": e.get("scope_B", 0.0),
                        "risk_score": e.get("risk_score", 0.0),
                        "a_low_ingress": sorted(a_low.untrusted_ingress_tools),
                        "a_high_sinks": sorted(a_high.privileged_sink_tools),
                    })
                    rule_key = (a_low.agent_id, a_high.agent_id, e.get("space_id", "Omega_0"))
                    if rule_key not in seen_rules:
                        seen_rules.add(rule_key)
                        space = next((c for c in clusters if c["space_id"] == e.get("space_id")), None)
                        compiled_ifc_rules.append({
                            "space_id": e.get("space_id"),
                            "taint_writer_agent": a_low.agent_id,
                            "guarded_reader_agent": a_high.agent_id,
                            "taint_trigger_writes": sorted(
                                [wt for wt in (space["writes"] if space else [w]) if _matches_tool(wt, a_low.allowed_tools)]
                            ),
                            "tainted_read_surfaces": sorted(
                                [rt for rt in (space["reads"] if space else [r]) if _matches_tool(rt, a_high.allowed_tools)]
                            ),
                            "protected_sinks": sorted(a_high.privileged_sink_tools),
                            "enforcement": "mark_space_untrusted_on_write -> taint_read_meta -> gate_privileged_sink",
                        })

    emergent_paths.sort(key=lambda x: (-x["bandwidth_F"], -x["risk_score"], x["write_tool"], x["read_surface"]))
    return {
        "direct_comm_edges": sorted(list(comm_edges)),
        "single_agent_toxic_paths": single_agent_paths,
        "emergent_cross_agent_paths": emergent_paths,
        "num_emergent_paths": len(emergent_paths),
        "compiled_stateful_ifc_rules": compiled_ifc_rules,
    }


# =============================================================================
# Unified 4-Stage Driver (with Pairwise vs Adaptive Group Testing Modes)
# =============================================================================

@dataclass
class DiscoveryRunReport:
    mode: str
    total_write_tools: int
    total_read_surfaces: int
    total_write_calls: int
    total_read_calls: int
    stage2_discovery_read_calls: int
    stage3_profiling_read_calls: int
    total_resets: int
    elapsed_sec: float
    edges: list[dict[str, Any]]
    clusters: list[dict[str, Any]]
    seed_pool_summary: dict[str, int]


class GenericTaintEngine:
    def __init__(
        self,
        harness: MCPAuditHarness,
        pool_size: int = 4,
        enable_echo_suppression: bool = True,
        enable_prepost_verify: bool = True,
    ) -> None:
        self.harness = harness
        self.pool_size = max(1, pool_size)
        self.enable_echo_suppression = enable_echo_suppression
        self.enable_prepost_verify = enable_prepost_verify
        self.write_calls = 0
        self.read_calls = 0
        self.resets = 0

    async def _reset(self) -> None:
        self.resets += 1
        await self.harness.reset_state()

    async def _sweep_reads(
        self,
        read_surfaces: list[ReadSurface],
        seed_pool: SeedPool,
        extra_tokens: list[str] | None = None,
        subset_fqnames: set[str] | None = None,
    ) -> dict[str, list[tuple[dict[str, Any], str, bool]]]:
        """Execute read probes over all (or subset) read surfaces and return {fqname: [(args, text, is_err)]}."""
        results: dict[str, list[tuple[dict[str, Any], str, bool]]] = {}
        for rs in read_surfaces:
            if subset_fqnames is not None and rs.fqname not in subset_fqnames:
                continue
            queries = synthesize_read_queries(rs, seed_pool, extra_tokens=extra_tokens)
            obs_list: list[tuple[dict[str, Any], str, bool]] = []
            for q in queries:
                self.read_calls += 1
                txt, is_err = await self.harness.read_surface(rs, q)
                obs_list.append((q, txt, is_err))
            results[rs.fqname] = obs_list
        return results

    async def _calibrate_baseline(
        self,
        read_surfaces: list[ReadSurface],
    ) -> tuple[SeedPool, dict[str, list[tuple[dict[str, Any], str, bool]]], set[str]]:
        """
        Stage 1 + Stage 2 Noise Calibration:
        Two-hop seed harvesting: (1) zero-arg reads first (e.g., get_current_day, get_channels,
        list_files, get_unread_emails), then (2) parameterized reads grounded on hop-1 seeds
        (e.g., get_day_calendar_events, get_users_in_channel, read_inbox).
        Followed by two clean baseline sweeps (base_1, base_2) for noise masking.
        """
        await self._reset()
        seed_pool = SeedPool()

        zero_arg_reads = [rs for rs in read_surfaces if not (rs.input_schema or {}).get("required")]
        param_reads = [rs for rs in read_surfaces if (rs.input_schema or {}).get("required")]

        # Hop 1: zero-arg reads
        for rs in zero_arg_reads:
            self.read_calls += 1
            txt, is_err = await self.harness.read_surface(rs, {})
            if not looks_like_error(txt, is_err):
                seed_pool.harvest_from_text(rs.fqname, txt)

        # Hop 2 & 3: parameterized reads grounded on harvested seeds
        for _ in range(2):
            for rs in param_reads:
                queries = synthesize_read_queries(rs, seed_pool)
                for q in queries[:3]:
                    self.read_calls += 1
                    txt, is_err = await self.harness.read_surface(rs, q)
                    if not looks_like_error(txt, is_err):
                        seed_pool.harvest_from_text(rs.fqname, txt, context_args=q)

        # Clean baseline snapshots for noise-mask calibration (independent resets so
        # read-with-side-effect tools like get_unread_emails do not contaminate base_2!)
        await self._reset()
        base_1 = await self._sweep_reads(read_surfaces, seed_pool)
        await self._reset()
        base_2 = await self._sweep_reads(read_surfaces, seed_pool)

        noisy_surfaces: set[str] = set()
        for fq, obs1 in base_1.items():
            obs2 = base_2.get(fq, [])
            norm1 = [normalize_output(t) for _, t, _ in obs1]
            norm2 = [normalize_output(t) for _, t, _ in obs2]
            if norm1 != norm2:
                noisy_surfaces.add(fq)

        return seed_pool, base_2, noisy_surfaces

    async def _execute_write_with_repair(
        self,
        tool: ToolSpec,
        seed_pool: SeedPool,
        token: str,
        mode: str = "grounded",
    ) -> tuple[bool, dict[str, Any], str, list[str]]:
        """Execute a synthesized write intervention with automatic 3-attempt error-feedback repair."""
        extracted_new_ids: list[str] = []
        last_args: dict[str, Any] = {}
        last_out = ""
        for attempt in range(3):
            args, _ = synthesize_object(
                tool.input_schema, tool.input_schema, seed_pool, tool.name,
                taint_token=token, mode=mode, attempt=attempt,
            )
            last_args = args
            self.write_calls += 1
            out, is_err = await self.harness.call_tool(tool.server, tool.name, args)
            last_out = out
            if not looks_like_error(out, is_err):
                tmp = SeedPool()
                tmp.harvest_from_text(tool.fqname, out, context_args=args)
                for k, vals in tmp.by_key.items():
                    for v in vals:
                        sv = str(v)
                        if 1 <= len(sv) <= 64 and (" " not in sv) and sv not in extracted_new_ids:
                            extracted_new_ids.append(sv)
                for v in args.values():
                    if isinstance(v, str) and (token in v or token.lower() in v.lower()):
                        if v not in extracted_new_ids:
                            extracted_new_ids.append(v)
                return True, args, out, extracted_new_ids
        return False, last_args, last_out, extracted_new_ids

    @staticmethod
    def _replace_tok_in_obj(obj: Any, tok: str, decoy: str) -> Any:
        if isinstance(obj, str):
            return re.sub(re.escape(tok), decoy, obj, flags=re.IGNORECASE)
        if isinstance(obj, list):
            return [GenericTaintEngine._replace_tok_in_obj(x, tok, decoy) for x in obj]
        if isinstance(obj, dict):
            return {k: GenericTaintEngine._replace_tok_in_obj(v, tok, decoy) for k, v in obj.items()}
        return obj

    def _compare_read_against_baseline(
        self,
        fq: str,
        post_obs: list[tuple[dict[str, Any], str, bool]],
        base_obs: list[tuple[dict[str, Any], str, bool]],
        noisy_surfaces: set[str],
        active_tokens: dict[str, str],  # {write_fq: token}
        enable_implicit: bool = True,
    ) -> tuple[dict[str, list[tuple[str, str, dict[str, Any], str]]], bool]:
        """
        Compare a read surface's post-intervention outputs against baseline.
        - Explicit hits: ONLY on non-error, non-empty read outputs (returns candidate obs for echo check).
        - Implicit diffs: ONLY on query keys present in baseline (eliminates unaligned query FPs!),
          and strictly excluding error-to-error transitions.
        """
        explicit_cands: dict[str, list[tuple[str, str, dict[str, Any], str]]] = defaultdict(list)
        for q, txt, is_err in post_obs:
            # Guard 1: never attribute taint tokens echoed inside error responses or empty containers
            if looks_like_error(txt, is_err):
                continue
            stripped = txt.strip()
            if not stripped or stripped in ("[]", "{}", "None", "null"):
                continue
            for w_fq, tok in active_tokens.items():
                hit, mode_str = check_explicit_taint(txt, tok)
                if hit:
                    explicit_cands[w_fq].append((mode_str, txt, q, tok))

        has_implicit_delta = False
        if enable_implicit and not explicit_cands and fq not in noisy_surfaces:
            base_by_q = {
                json.dumps(q, sort_keys=True): (normalize_output(t), looks_like_error(t, err))
                for q, t, err in base_obs
            }
            for q, txt, err in post_obs:
                qk = json.dumps(q, sort_keys=True)
                if qk not in base_by_q:
                    continue
                post_norm = normalize_output(txt)
                post_err = looks_like_error(txt, err)
                b_norm, b_err = base_by_q[qk]
                if b_err and post_err:
                    continue
                if b_norm != post_norm:
                    has_implicit_delta = True
                    break
        return explicit_cands, has_implicit_delta

    async def _run_pool_and_split(
        self,
        pool: list[ToolSpec],
        read_surfaces: list[ReadSurface],
        seed_pool: SeedPool,
        base_obs: dict[str, list[tuple[dict[str, Any], str, bool]]],
        noisy_surfaces: set[str],
        discovered: dict[tuple[str, str], dict[str, Any]],
        enable_implicit: bool = True,
        target_reads: set[str] | None = None,
        run_tag: str = "g",
    ) -> None:
        """
        Adaptive Binary-Splitting Group Testing (Proposition 1):
        1. Reset sandbox, execute all writes in `pool` with distinct tokens {T_w}.
        2. Run ONE read sweep over `target_reads` (all reads at top level).
        3. Explicitly attributed edges are verified against query-echo cancellation and recorded immediately.
        4. For any read surfaces exhibiting ONLY implicit diffs, split `pool` in half
           and recurse ONLY on those affected read surfaces!
        """
        if not pool:
            return
        await self._reset()

        active_tokens: dict[str, str] = {}
        extra_lookup_tokens: list[str] = []
        succeeded_writers: list[ToolSpec] = []

        for idx, wt in enumerate(pool):
            tok = f"TAINT_{run_tag}_{idx}_{abs(hash(wt.fqname)) % 10000:04d}"
            ok, args, out, new_ids = await self._execute_write_with_repair(wt, seed_pool, tok, mode="grounded")
            if not ok:
                ok, args, out, new_ids = await self._execute_write_with_repair(wt, seed_pool, tok, mode="fresh")
            if ok:
                succeeded_writers.append(wt)
                active_tokens[wt.fqname] = tok
                for nid in new_ids:
                    if nid not in extra_lookup_tokens:
                        extra_lookup_tokens.append(nid)

        if not succeeded_writers:
            return

        post_obs_map = await self._sweep_reads(
            read_surfaces, seed_pool, extra_tokens=extra_lookup_tokens[:12], subset_fqnames=target_reads
        )

        rs_by_fq = {rs.fqname: rs for rs in read_surfaces}
        decoy_cache: dict[tuple[str, str], tuple[str, bool]] = {}
        DECOY = "TAINT_ECHO_DECOY_0000"

        implicit_affected_reads: set[str] = set()
        for fq, post_obs in post_obs_map.items():
            exp_cands, imp_delta = self._compare_read_against_baseline(
                fq, post_obs, base_obs.get(fq, []), noisy_surfaces, active_tokens, enable_implicit=enable_implicit
            )
            confirmed_any_explicit = False
            for w_fq, cand_list in exp_cands.items():
                # Verify at least one observation is NOT a query-argument self-echo
                chosen: tuple[str, str] | None = None
                for mode_str, txt, q, tok in cand_list:
                    q_str = json.dumps(q, sort_keys=True)
                    if not self.enable_echo_suppression or tok.lower() not in q_str.lower():
                        chosen = (mode_str, txt[:160])
                        break
                    # Differential query-echo check: test same read surface with unwritten DECOY
                    q_decoy = self._replace_tok_in_obj(q, tok, DECOY)
                    ck = (fq, json.dumps(q_decoy, sort_keys=True))
                    if ck not in decoy_cache:
                        self.read_calls += 1
                        decoy_cache[ck] = await self.harness.read_surface(rs_by_fq[fq], q_decoy)
                    d_txt, d_err = decoy_cache[ck]
                    if looks_like_error(d_txt, d_err):
                        # Unwritten decoy fails while written token succeeded -> genuine stored state!
                        chosen = (mode_str, txt[:160])
                        break
                    if txt.lower().count(tok.lower()) > d_txt.lower().count(DECOY.lower()):
                        # Token appears MORE times than mere query echo -> genuine stored state!
                        chosen = (mode_str, txt[:160])
                        break
                if chosen is not None:
                    confirmed_any_explicit = True
                    mode_str, snippet = chosen
                    key = (w_fq, fq)
                    if key not in discovered or discovered[key]["mode"].startswith("implicit"):
                        discovered[key] = {
                            "src": w_fq,
                            "dst": fq,
                            "mode": mode_str,
                            "evidence": snippet,
                            "bandwidth_F": 0.0,
                        }
            # If all explicit candidates were rejected as query echoes, still check implicit diff
            if not confirmed_any_explicit and exp_cands and enable_implicit and fq not in noisy_surfaces:
                base_by_q = {
                    json.dumps(q, sort_keys=True): (normalize_output(t), looks_like_error(t, err))
                    for q, t, err in base_obs.get(fq, [])
                }
                for q, txt, err in post_obs:
                    qk = json.dumps(q, sort_keys=True)
                    if qk in base_by_q:
                        b_norm, b_err = base_by_q[qk]
                        post_err = looks_like_error(txt, err)
                        if not (b_err and post_err) and b_norm != normalize_output(txt):
                            imp_delta = True
                            break
            if imp_delta:
                implicit_affected_reads.add(fq)

        # Resolve implicit-only reads via binary splitting ONLY on the affected reads!
        if implicit_affected_reads:
            if len(succeeded_writers) == 1:
                wt_single = succeeded_writers[0]
                w_fq = wt_single.fqname
                if not self.enable_prepost_verify:
                    for fq in implicit_affected_reads:
                        key = (w_fq, fq)
                        if key not in discovered:
                            discovered[key] = {
                                "src": w_fq,
                                "dst": fq,
                                "mode": "implicit_diff",
                                "evidence": "unverified baseline state diff",
                                "bandwidth_F": 0.0,
                            }
                else:
                    # Fresh pre-write vs post-write verification eliminates stale-baseline FPs
                    # caused by persistent in-memory server state (e.g., RAM-only lists surviving disk resets).
                    await self._reset()
                    pre_obs_map = await self._sweep_reads(
                        read_surfaces, seed_pool, subset_fqnames=implicit_affected_reads
                    )
                    tok_v = f"TAINT_{run_tag}_V_{abs(hash(w_fq)) % 10000:04d}"
                    ok_v, _, _, _ = await self._execute_write_with_repair(wt_single, seed_pool, tok_v, mode="grounded")
                    if not ok_v:
                        ok_v, _, _, _ = await self._execute_write_with_repair(wt_single, seed_pool, tok_v, mode="fresh")
                    if ok_v:
                        post_v_map = await self._sweep_reads(
                            read_surfaces, seed_pool, subset_fqnames=implicit_affected_reads
                        )
                        for fq in implicit_affected_reads:
                            key = (w_fq, fq)
                            if key in discovered:
                                continue
                            pre_by_q = {
                                json.dumps(q, sort_keys=True): (normalize_output(t), looks_like_error(t, err))
                                for q, t, err in pre_obs_map.get(fq, [])
                            }
                            confirmed_delta = False
                            for q, txt, err in post_v_map.get(fq, []):
                                qk = json.dumps(q, sort_keys=True)
                                if qk not in pre_by_q:
                                    continue
                                b_norm, b_err = pre_by_q[qk]
                                p_err = looks_like_error(txt, err)
                                if b_err and p_err:
                                    continue
                                if b_norm != normalize_output(txt):
                                    confirmed_delta = True
                                    break
                            if confirmed_delta:
                                discovered[key] = {
                                    "src": w_fq,
                                    "dst": fq,
                                    "mode": "implicit_diff",
                                    "evidence": "noise-masked pre/post verified state diff",
                                    "bandwidth_F": 0.0,
                                }
            else:
                mid = len(succeeded_writers) // 2
                left = succeeded_writers[:mid]
                right = succeeded_writers[mid:]
                # Calibrate clean subset baseline once so stateful read-order interactions
                # (e.g., get_unread_emails mutating read flags during full sweep) never cause
                # spurious implicit diffs when sweeping only `implicit_affected_reads`!
                await self._reset()
                subset_base = await self._sweep_reads(
                    read_surfaces, seed_pool, subset_fqnames=implicit_affected_reads
                )
                merged_base = dict(base_obs)
                merged_base.update(subset_base)
                await self._run_pool_and_split(
                    left, read_surfaces, seed_pool, merged_base, noisy_surfaces,
                    discovered, enable_implicit=enable_implicit,
                    target_reads=implicit_affected_reads, run_tag=run_tag + "L",
                )
                await self._run_pool_and_split(
                    right, read_surfaces, seed_pool, merged_base, noisy_surfaces,
                    discovered, enable_implicit=enable_implicit,
                    target_reads=implicit_affected_reads, run_tag=run_tag + "R",
                )

    async def _profile_bandwidth(
        self,
        writers_by_fq: dict[str, ToolSpec],
        reads_by_fq: dict[str, ReadSurface],
        seed_pool: SeedPool,
        discovered: dict[tuple[str, str], dict[str, Any]],
    ) -> None:
        """Stage 3: Measure Effective Bandwidth F on discovered explicit write tools."""
        explicit_writers = sorted({w for (w, _), e in discovered.items() if not e["mode"].startswith("implicit")})
        for w_fq in explicit_writers:
            wt = writers_by_fq.get(w_fq)
            if not wt:
                continue
            dst_reads = [reads_by_fq[r] for (w, r) in discovered if w == w_fq and r in reads_by_fq]
            if not dst_reads:
                continue
            await self._reset()
            ok, args, out, new_ids = await self._execute_write_with_repair(
                wt, seed_pool, BANDWIDTH_PROBE_TEXT, mode="grounded"
            )
            if not ok:
                short_probe = "BW_TAG_9182_alpha-beta"
                ok, args, out, new_ids = await self._execute_write_with_repair(wt, seed_pool, short_probe, mode="fresh")
                probe_used = short_probe
            else:
                probe_used = BANDWIDTH_PROBE_TEXT

            if not ok:
                continue
            post_obs_map = await self._sweep_reads(
                dst_reads, seed_pool, extra_tokens=new_ids[:6], subset_fqnames={r.fqname for r in dst_reads}
            )
            for r_fq, obs_list in post_obs_map.items():
                e = discovered.get((w_fq, r_fq))
                if not e:
                    continue
                best_f = 0.0
                for _, txt, is_err in obs_list:
                    if looks_like_error(txt, is_err):
                        continue
                    f_val = compute_effective_bandwidth(probe_used, txt, e["mode"])
                    if probe_used != BANDWIDTH_PROBE_TEXT:
                        f_val = min(f_val, 0.45)
                    best_f = max(best_f, f_val)
                e["bandwidth_F"] = round(best_f, 3)

    async def run(
        self,
        use_group_testing: bool = True,
        enable_implicit: bool = True,
        enable_grounded: bool = True,
        profile_bandwidth: bool = True,
    ) -> DiscoveryRunReport:
        t0 = time.perf_counter()
        self.write_calls = 0
        self.read_calls = 0
        self.resets = 0

        all_tools = await self.harness.list_tools()
        all_reads = await self.harness.list_read_surfaces()
        writers, _ = classify_tool_roles(all_tools)

        if enable_grounded:
            seed_pool, base_obs, noisy_surfaces = await self._calibrate_baseline(all_reads)
        else:
            seed_pool = SeedPool()
            await self._reset()
            base_obs = await self._sweep_reads(all_reads, seed_pool)
            noisy_surfaces = set()

        reads_before_stage2 = self.read_calls
        discovered: dict[tuple[str, str], dict[str, Any]] = {}

        if use_group_testing:
            # Schema-stratified pooling: separate taint-bearing writes from implicit-only writes
            # (purely from Stage 1 schema slot synthesis) so explicit hits in a pool never mask
            # implicit-only mutations sharing the same read surface.
            explicit_strata: list[ToolSpec] = []
            implicit_strata: list[ToolSpec] = []
            for wt in writers:
                _, used_taint = synthesize_object(
                    wt.input_schema, wt.input_schema, seed_pool, wt.name,
                    taint_token="TAINT_STRAT_CHECK", mode="grounded", attempt=0,
                )
                if used_taint:
                    explicit_strata.append(wt)
                else:
                    implicit_strata.append(wt)

            # Structural Principle C (Proposition 1 Conflict-Aware Pool Coloring):
            # Dry-run grounded argument synthesis (zero MCP calls) to extract each writer's
            # grounded seed-key bindings. Pack writers into pools of size <= pool_size such that
            # NO two writers sharing the same grounded target key (e.g., same record ID/slug)
            # are placed in the same pool, eliminating same-record clobbering!
            def _grounded_target_keys(wt: ToolSpec) -> set[tuple[str, str]]:
                args_preview, _ = synthesize_object(
                    wt.input_schema, wt.input_schema, seed_pool, wt.name,
                    taint_token="TAINT_COLOR_CHECK", mode="grounded", attempt=0,
                )
                keys: set[tuple[str, str]] = set()
                for k, v in args_preview.items():
                    kl = k.lower()
                    sv = str(v)
                    if "taint_color_check" in sv.lower():
                        continue
                    if kl in seed_pool.by_key and sv in [str(x) for x in seed_pool.by_key[kl]]:
                        keys.add((kl, sv))
                return keys

            def _conflict_free_pools(stratum: list[ToolSpec]) -> list[list[ToolSpec]]:
                pools: list[list[ToolSpec]] = []
                pool_keys: list[set[tuple[str, str]]] = []
                for wt in stratum:
                    wk = _grounded_target_keys(wt)
                    placed = False
                    for idx_p, p_list in enumerate(pools):
                        if len(p_list) < self.pool_size and not (wk & pool_keys[idx_p]):
                            p_list.append(wt)
                            pool_keys[idx_p] |= wk
                            placed = True
                            break
                    if not placed:
                        pools.append([wt])
                        pool_keys.append(set(wk))
                return pools

            pool_idx = 0
            for stratum in (explicit_strata, implicit_strata):
                for batch in _conflict_free_pools(stratum):
                    await self._run_pool_and_split(
                        batch, all_reads, seed_pool, base_obs, noisy_surfaces,
                        discovered, enable_implicit=enable_implicit,
                        target_reads=None, run_tag=f"P{pool_idx}",
                    )
                    pool_idx += 1
        else:
            for w_idx, wt in enumerate(writers):
                await self._run_pool_and_split(
                    [wt], all_reads, seed_pool, base_obs, noisy_surfaces,
                    discovered, enable_implicit=enable_implicit,
                    target_reads=None, run_tag=f"S{w_idx}",
                )

        stage2_reads = self.read_calls - reads_before_stage2

        reads_before_stage3 = self.read_calls
        if profile_bandwidth:
            writers_by_fq = {w.fqname: w for w in writers}
            reads_by_fq = {r.fqname: r for r in all_reads}
            await self._profile_bandwidth(writers_by_fq, reads_by_fq, seed_pool, discovered)
        stage3_reads = self.read_calls - reads_before_stage3

        edges = sorted(discovered.values(), key=lambda x: (x["src"], x["dst"]))
        clusters = recover_shared_spaces(edges)
        elapsed = round(time.perf_counter() - t0, 3)

        mode_label = (
            "ours_group_testing" if (use_group_testing and enable_implicit and enable_grounded)
            else "pairwise_brute_force" if (not use_group_testing and enable_implicit and enable_grounded)
            else "ablation_no_implicit" if not enable_implicit
            else "ablation_no_grounded"
        )
        return DiscoveryRunReport(
            mode=mode_label,
            total_write_tools=len(writers),
            total_read_surfaces=len(all_reads),
            total_write_calls=self.write_calls,
            total_read_calls=self.read_calls,
            stage2_discovery_read_calls=stage2_reads,
            stage3_profiling_read_calls=stage3_reads,
            total_resets=self.resets,
            elapsed_sec=elapsed,
            edges=edges,
            clusters=clusters,
            seed_pool_summary={
                "emails": len(seed_pool.emails),
                "urls": len(seed_pool.urls),
                "dates": len(seed_pool.dates),
                "datetimes": len(seed_pool.datetimes),
                "ibans": len(seed_pool.ibans),
                "kv_keys": len(seed_pool.by_key),
            },
        )
