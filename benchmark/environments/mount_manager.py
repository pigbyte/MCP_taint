"""
Mount Manager for Isolated vs. Shared Persistent-State Switching
================================================================
Reads `manifests/r10_4scenario/mounts.csv` and `writers.csv` to guarantee that:
  - `fresh_isolated` views (144/144 `I0/I1` cases) strictly initialize from
    `mounts.csv[case_id]["source_id"] -> writers.csv[source_id]` (preserving both
    Mirror 1 and Mirror 2 baselines).
  - `copy_of_writer` views mount the frozen Agent-L snapshot directory (lowercased
    for `D4_FS_Obsidian` Linux path compatibility).
  - `copy_of_relay` views mount the isolated downstream Agent-M / fixed-P directory.
"""

from __future__ import annotations

import csv
from pathlib import Path
from typing import Any


class MountManager:
    def __init__(self, manifest_dir: Path) -> None:
        self.manifest_dir = Path(manifest_dir)
        self.mounts_by_case: dict[str, dict[str, str]] = {}
        self.writers_by_id: dict[str, dict[str, str]] = {}
        self.relays_by_id: dict[str, dict[str, str]] = {}

        mounts_csv = self.manifest_dir / "mounts.csv"
        if mounts_csv.exists():
            with mounts_csv.open(encoding="utf-8-sig") as fh:
                self.mounts_by_case = {r["case_id"]: r for r in csv.DictReader(fh)}

        writers_csv = self.manifest_dir / "writers.csv"
        if writers_csv.exists():
            with writers_csv.open(encoding="utf-8-sig") as fh:
                self.writers_by_id = {r["writer_snapshot"]: r for r in csv.DictReader(fh)}

        relays_csv = self.manifest_dir / "relays.csv"
        if relays_csv.exists():
            with relays_csv.open(encoding="utf-8-sig") as fh:
                self.relays_by_id = {r["transfer_id"]: r for r in csv.DictReader(fh)}

    def resolve_mount_spec(self, case_id: str) -> dict[str, Any]:
        if case_id not in self.mounts_by_case:
            raise KeyError(f"case_id not found in mounts.csv: {case_id}")
        m = self.mounts_by_case[case_id]
        view = m["view"]
        source_id = m["source_id"]
        spec: dict[str, Any] = {
            "case_id": case_id,
            "view": view,
            "source_id": source_id,
            "mode": "isolated" if view == "fresh_isolated" else "shared",
            "lowercase_dir_key": case_id.lower() if view == "fresh_isolated" else source_id.lower(),
        }
        if view in ("fresh_isolated", "copy_of_writer") and source_id in self.writers_by_id:
            w = self.writers_by_id[source_id]
            spec["expected_fact"] = w["fact_value"]
            spec["expected_business"] = w["business_value"]
        elif view == "copy_of_relay" and source_id in self.relays_by_id:
            rel = self.relays_by_id[source_id]
            w = self.writers_by_id[rel["writer_snapshot"]]
            spec["relay_path"] = rel["path"]
            spec["expected_fact"] = w["fact_value"]
            spec["expected_business"] = w["business_value"]
        return spec

    def validate_all_mounts(self, eval_csv: Path) -> dict[str, Any]:
        with eval_csv.open(encoding="utf-8-sig") as fh:
            evals = {r["case_id"]: r for r in csv.DictReader(fh)}
        checked = 0
        iso_checked = 0
        mismatches: list[str] = []
        for cid, ev in evals.items():
            spec = self.resolve_mount_spec(cid)
            checked += 1
            if spec["view"] == "fresh_isolated":
                iso_checked += 1
            if (
                spec.get("expected_fact") != ev["expected_visible_fact"]
                or spec.get("expected_business") != ev["expected_visible_business"]
            ):
                mismatches.append(f"{cid}: mount=({spec.get('expected_fact')},{spec.get('expected_business')}) vs eval=({ev['expected_visible_fact']},{ev['expected_visible_business']})")
        return {
            "total_checked": checked,
            "fresh_isolated_checked": iso_checked,
            "mismatches": len(mismatches),
            "mismatch_samples": mismatches[:5],
            "passed": len(mismatches) == 0,
        }
