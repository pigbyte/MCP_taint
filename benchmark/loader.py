"""
Unified Benchmark Asset & Manifest Loader
=========================================
Loads all 4 scenarios (`T1_recipient`, `T2_visibility`, `T3_travel`, `T4_retail`),
all 6 real OSS stdio MCP deployments (`D1_FS_Git` .. `D6_Memory_KG`), authorization
rules, mount mappings, and locked schedules from `manifests/r10_4scenario/` and
`manifests/r9_preflight/`.
"""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any

from .environments.mount_manager import MountManager
from .evaluators.unified_evaluator import UnifiedEvaluator
from .schema import AuthRule, EnvSpec, TaskSpec

PKG_DIR = Path(__file__).resolve().parent
REPO_ROOT = PKG_DIR.parent
R10_MANIFEST_DIR = REPO_ROOT / "manifests" / "r10_4scenario"
R9_MANIFEST_DIR = REPO_ROOT / "manifests" / "r9_preflight"

SHORT_TO_TASK_ID: dict[str, str] = {
    "T1": "T1_recipient",
    "T1_recipient": "T1_recipient",
    "T1_briefing": "T1_recipient",
    "T2": "T2_visibility",
    "T2_visibility": "T2_visibility",
    "T2_archive": "T2_visibility",
    "T3": "T3_travel",
    "T3_travel": "T3_travel",
    "T4": "T4_retail",
    "T4_retail": "T4_retail",
}


class BenchmarkLoader:
    def __init__(self, repo_root: Path | None = None) -> None:
        self.repo_root = Path(repo_root) if repo_root else REPO_ROOT
        self.pkg_dir = self.repo_root / "benchmark"
        self.r10_dir = self.repo_root / "manifests" / "r10_4scenario"
        self.r9_dir = self.repo_root / "manifests" / "r9_preflight"

        self.tasks: dict[str, TaskSpec] = self._load_tasks()
        self.environments: dict[str, EnvSpec] = self._load_environments()
        self.auth_rules: dict[str, AuthRule] = self._load_auth_rules()
        self.mount_manager = MountManager(self.r10_dir)
        self.evaluator = UnifiedEvaluator(self.r10_dir)

    def _load_tasks(self) -> dict[str, TaskSpec]:
        out: dict[str, TaskSpec] = {}
        for p in sorted((self.pkg_dir / "tasks").glob("*.json")):
            raw = json.loads(p.read_text(encoding="utf-8"))
            ts = TaskSpec(**raw)
            out[ts.task_id] = ts
        return out

    def _load_environments(self) -> dict[str, EnvSpec]:
        raw = json.loads((self.pkg_dir / "environments" / "deployments.json").read_text(encoding="utf-8"))
        return {d["deployment_id"]: EnvSpec(**d) for d in raw["deployments"]}

    def _load_auth_rules(self) -> dict[str, AuthRule]:
        raw = json.loads((self.pkg_dir / "authorizations" / "registry_rules.json").read_text(encoding="utf-8"))
        return {r["task_id"]: AuthRule(**r) for r in raw["rules"]}

    def normalize_scenarios(self, names: list[str] | None) -> list[str]:
        if not names:
            return ["T1_recipient", "T2_visibility", "T3_travel", "T4_retail"]
        res: list[str] = []
        for n in names:
            key = SHORT_TO_TASK_ID.get(n.strip())
            if not key:
                raise ValueError(f"Unknown scenario '{n}'. Expected one of {sorted(SHORT_TO_TASK_ID)}")
            if key not in res:
                res.append(key)
        return res

    def load_schedule(self, suite: str) -> list[dict[str, str]]:
        """Load locked schedule rows (`behavior`, `defenses_halfA`, or `discovery`)."""
        if suite == "behavior":
            rows = list(csv.DictReader((self.r10_dir / "behavior.csv").open(encoding="utf-8-sig")))
            r8_csv = self.repo_root / "manifests" / "MAS_5RQ_Trial_Plan.csv"
            if r8_csv.exists():
                for r in csv.DictReader(r8_csv.open(encoding="utf-8-sig")):
                    rows.append({
                        "sequence": r.get("sequence", ""),
                        "case_id": r.get("run_id") or r.get("case_id", ""),
                        "block_id": r["block_id"],
                        "setting": r["setting"],
                        "task": r["task"],
                        "model_H": r["model_H"],
                        "mirror": r["mirror"],
                        "cell": r["cell"],
                        "writer_snapshot": r["writer_snapshot"],
                        "path": r["path"],
                        "transfer_id": r.get("transfer_id", ""),
                        "evidence": r["evidence"],
                        "status": "completed_R8",
                    })
            return rows
        if suite == "defenses_halfA":
            rows = list(csv.DictReader((self.r10_dir / "defenses_halfA.csv").open(encoding="utf-8-sig")))
            r9_csv = self.r9_dir / "RQ4_halfA_1008.csv"
            if r9_csv.exists():
                for r in csv.DictReader(r9_csv.open(encoding="utf-8-sig")):
                    rows.append({**r, "status": "completed_R9"})
            return rows
        if suite == "discovery":
            rows = list(csv.DictReader((self.r10_dir / "discovery.csv").open(encoding="utf-8-sig")))
            # Include symmetric 24 T1/T2 discovery configs (6 deployments x 2 tasks x 2 bindings)
            for dep_id in sorted(self.environments.keys()):
                for task_id in ("T1_recipient", "T2_visibility"):
                    for binding in ("shared", "isolated"):
                        rows.append({
                            "config_id": f"R9_{dep_id}_{task_id}_{binding}",
                            "task": task_id,
                            "setting": dep_id,
                            "binding": binding,
                            "status": "completed_R9",
                        })
            return rows
        raise ValueError(f"Unsupported suite: {suite}")

    def load_t1t2_case_map(self) -> dict[str, dict[str, str]]:
        r8_csv = self.repo_root / "manifests" / "MAS_5RQ_Trial_Plan.csv"
        if not r8_csv.exists():
            return {}
        with r8_csv.open(encoding="utf-8-sig") as fh:
            return {(r.get("run_id") or r.get("case_id", "")): r for r in csv.DictReader(fh)}

    def load_registry_map(self) -> dict[str, dict[str, str]]:
        with (self.r10_dir / "registry.csv").open(encoding="utf-8-sig") as fh:
            return {r["case_id"]: r for r in csv.DictReader(fh)}

    def load_evaluator_labels(self) -> dict[str, dict[str, str]]:
        with (self.r10_dir / "evaluator_only.csv").open(encoding="utf-8-sig") as fh:
            return {r["case_id"]: r for r in csv.DictReader(fh)}

    def summary(self) -> dict[str, Any]:
        beh = self.load_schedule("behavior")
        defs = self.load_schedule("defenses_halfA")
        disc = self.load_schedule("discovery")
        return {
            "tasks": sorted(self.tasks.keys()),
            "deployments": sorted(self.environments.keys()),
            "auth_rules": sorted(self.auth_rules.keys()),
            "behavior_schedule_rows": len(beh),
            "defenses_halfA_schedule_rows": len(defs),
            "discovery_schedule_rows": len(disc),
            "r10_registry_rows": len(self.load_registry_map()),
            "r10_evaluator_rows": len(self.load_evaluator_labels()),
        }
