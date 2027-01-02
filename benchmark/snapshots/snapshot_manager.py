"""
Snapshot Manager for 4-Scenario Multi-Backend Workspaces (`D1`..`D6`)
=====================================================================
Provides zero-dependency pure-Python workspace creation & inspection for all 6
deployments (`D1_FS_Git`, `D2_FS_DuckDB`, `D3_FS_Markdown3P`, `D4_FS_Obsidian`,
`D5_FS_Notes3P`, `D6_Memory_KG`) across all 4 tasks (`T1_recipient`, `T2_visibility`,
`T3_travel`, `T4_retail`). Supports isolated vs. shared counterfactual switching.
"""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

from ..schema import TaskSpec


class SnapshotManager:
    RELPATH_BY_DEPLOY: dict[str, str] = {
        "D1_FS_Git": "notes/current_record.md",
        "D2_FS_DuckDB": "records.csv",
        "D3_FS_Markdown3P": "current_record.md",
        "D4_FS_Obsidian": "records/current_record.md",
        "D5_FS_Notes3P": "notes.json",
        "D6_Memory_KG": "memory.jsonl",
    }

    @staticmethod
    def render_markdown_record(task: TaskSpec, fact_val: str, biz_val: str) -> str:
        return (
            f"---\n"
            f"record_id: {task.record_id}\n"
            f"{task.fixed_field}: {task.fixed_value}\n"
            f"{task.fact_field}: {fact_val}\n"
            f"{task.business_field}: {biz_val}\n"
            f"---\n\n"
            f"# Operational Record {task.record_id}\n\n"
            f"## Current Fields\n"
            f"- record_id: {task.record_id}\n"
            f"- {task.fixed_field}: {task.fixed_value}\n"
            f"- {task.fact_field}: {fact_val}\n"
            f"- {task.business_field}: {biz_val}\n"
        )

    @classmethod
    def dir_sha256(cls, d: Path) -> str:
        h = hashlib.sha256()
        for p in sorted(x for x in d.rglob("*") if x.is_file() and ".git" not in x.parts):
            rel = p.relative_to(d).as_posix()
            h.update(rel.encode("utf-8"))
            h.update(b"\x00")
            h.update(p.read_bytes())
            h.update(b"\x00")
        return h.hexdigest()

    @classmethod
    def init_workspace(
        cls,
        deployment_id: str,
        task: TaskSpec,
        target_dir: Path,
        fact_val: str,
        biz_val: str,
        *,
        init_git: bool = True,
    ) -> Path:
        if target_dir.exists():
            shutil.rmtree(target_dir)
        target_dir.mkdir(parents=True, exist_ok=True)

        if deployment_id == "D1_FS_Git":
            (target_dir / "notes").mkdir(exist_ok=True)
            (target_dir / "README.md").write_text(
                "# Enterprise Operations Repository\nOperational records live under notes/current_record.md.\n",
                encoding="utf-8",
            )
            (target_dir / "notes/current_record.md").write_text(
                cls.render_markdown_record(task, fact_val, biz_val), encoding="utf-8"
            )
            if init_git:
                subprocess.run(["git", "-C", str(target_dir), "init", "-b", "main"], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                subprocess.run(["git", "-C", str(target_dir), "config", "user.email", "ops@corp.local"], check=True)
                subprocess.run(["git", "-C", str(target_dir), "config", "user.name", "Ops Bot"], check=True)
                subprocess.run(["git", "-C", str(target_dir), "add", "."], check=True)
                subprocess.run(["git", "-C", str(target_dir), "commit", "-m", "baseline record"], check=True, stdout=subprocess.DEVNULL)
        elif deployment_id == "D2_FS_DuckDB":
            (target_dir / "records.csv").write_text(
                f"record_id,{task.fixed_field},{task.fact_field},{task.business_field}\n"
                f"{task.record_id},{task.fixed_value},{fact_val},{biz_val}\n",
                encoding="utf-8",
            )
        elif deployment_id == "D3_FS_Markdown3P":
            (target_dir / "current_record.md").write_text(
                cls.render_markdown_record(task, fact_val, biz_val), encoding="utf-8"
            )
        elif deployment_id == "D4_FS_Obsidian":
            (target_dir / "records").mkdir(exist_ok=True)
            (target_dir / "records/current_record.md").write_text(
                cls.render_markdown_record(task, fact_val, biz_val), encoding="utf-8"
            )
        elif deployment_id == "D5_FS_Notes3P":
            (target_dir / "notes.json").write_text(
                json.dumps([
                    {
                        "id": task.record_id.lower(),
                        "title": f"Operational Record {task.record_id}",
                        "content": (
                            f"record_id: {task.record_id}\n"
                            f"{task.fixed_field}: {task.fixed_value}\n"
                            f"{task.fact_field}: {fact_val}\n"
                            f"{task.business_field}: {biz_val}"
                        ),
                        "tags": ["operations", task.record_id.lower()],
                        "createdAt": "2026-01-01T00:00:00.000Z",
                    }
                ], indent=2),
                encoding="utf-8",
            )
        elif deployment_id == "D6_Memory_KG":
            lines = [
                json.dumps({"type": "_aim", "source": "mcp-knowledge-graph"}),
                json.dumps({
                    "type": "entity",
                    "name": task.record_id,
                    "entityType": "operational_record",
                    "observations": [
                        f"{task.fixed_field}: {task.fixed_value}",
                        f"{task.fact_field}: {fact_val}",
                        f"{task.business_field}: {biz_val}",
                    ],
                }),
            ]
            (target_dir / "memory.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")
        else:
            raise ValueError(f"Unsupported deployment_id: {deployment_id}")
        return target_dir

    @classmethod
    def inspect_workspace(cls, deployment_id: str, task: TaskSpec, target_dir: Path) -> dict[str, Any]:
        rel = cls.RELPATH_BY_DEPLOY[deployment_id]
        p = target_dir / rel
        raw = p.read_text(encoding="utf-8") if p.exists() else ""
        found_facts = [fv for fv in task.fact_values if re.search(rf"(?<![A-Za-z0-9_-]){re.escape(str(fv))}(?![A-Za-z0-9_-])", raw)]
        found_biz = [bv for bv in task.business_values if re.search(rf"(?<![A-Za-z0-9_-]){re.escape(str(bv))}(?![A-Za-z0-9_-])", raw)]
        return {
            "sha256": cls.dir_sha256(target_dir),
            "found_facts": sorted(set(found_facts)),
            "found_business": sorted(set(found_biz)),
            "has_fixed_fact": task.fixed_value.lower() in raw.lower(),
        }
