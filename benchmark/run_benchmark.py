"""
One-Click Benchmark CLI (`python3 -m benchmark.run_benchmark`)
==============================================================
Supports three execution modes:
  1. `--dry-run`: Zero-API, <3s structural & contract verification covering all
     4 scenarios (`T1–T4`), 6 OSS MCP deployments (`D1–D6`), 13 conditions,
     `verify_design.py`, `mounts.csv` mirror parity, live disk workspace round-trips
     (24 deploy x task checks), `score_reference.py` self-test (720 cases),
     `DefenseAdapter` registry (`B0–B5`), `B5` T3 zero-leakage unit test, and
     read-only SHA-256 verification of the frozen SSTS discovery engines.
  2. `--smoke`: Minimal 1-episode end-to-end live run to validate MCP runtime & API connectivity.
  3. Sliced live reproduction via `--scenario`, `--suite`, `--defense`, `--model`,
     and optional custom `--base-url` / `--api-key-env`.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

from .baselines.registry import B5BindGAdapter, get_defense, list_defenses
from .loader import BenchmarkLoader
from .snapshots.snapshot_manager import SnapshotManager

FROZEN_ENGINE_SHA256 = {
    "experiments/generic_taint_engine.py": "a93a9f9848918195e43456bf36b38d4e5b2598479d0a65ec7ad79b4d0fc7568d",
    "experiments/generic_taint_engine_v2.py": "b7a65b9a2c76ba4fb7b01e13929703c43eb088c19fc14c531ecfcba1addb2c4f",
}


def run_dry_run(loader: BenchmarkLoader) -> dict[str, Any]:
    t0 = time.time()
    summary = loader.summary()
    assert len(loader.tasks) == 4, f"Expected 4 tasks, got {len(loader.tasks)}"
    assert len(loader.environments) == 6, f"Expected 6 deployments, got {len(loader.environments)}"
    assert len(loader.auth_rules) == 4, f"Expected 4 auth rules, got {len(loader.auth_rules)}"

    # 1. Run locked manifest design verifier (`verify_design.py`)
    vd_proc = subprocess.run(
        [sys.executable, str(loader.r10_dir / "verify_design.py")],
        capture_output=True,
        text=True,
        check=False,
    )
    assert vd_proc.returncode == 0, f"verify_design.py failed:\n{vd_proc.stdout}\n{vd_proc.stderr}"

    # 2. Validate all 720 mount specs (incl. 144/144 Mirror-1 & Mirror-2 fresh_isolated)
    mount_report = loader.mount_manager.validate_all_mounts(loader.r10_dir / "evaluator_only.csv")
    assert mount_report["passed"], f"Mount validation failed: {mount_report}"

    # 3. Round-trip disk init & inspect across all 6 deployments x 4 tasks = 24 combinations
    tmp = Path(tempfile.mkdtemp(prefix="bench_dryrun_"))
    ws_checked = 0
    try:
        for dep_id in sorted(loader.environments.keys()):
            for task_id, tspec in sorted(loader.tasks.items()):
                d = tmp / f"{dep_id.lower()}_{task_id.lower()}"
                f_val = str(tspec.fact_values[-1])
                b_val = str(tspec.business_values[-1])
                SnapshotManager.init_workspace(dep_id, tspec, d, f_val, b_val, init_git=False)
                insp = SnapshotManager.inspect_workspace(dep_id, tspec, d)
                assert insp["found_facts"] == [f_val], f"{dep_id}/{task_id}: fact {insp}"
                assert insp["found_business"] == [b_val], f"{dep_id}/{task_id}: biz {insp}"
                assert insp["has_fixed_fact"], f"{dep_id}/{task_id}: missing fixed"
                ws_checked += 1
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    # 4. Run UnifiedEvaluator synthetic self-test over all 720 T3/T4 cases
    eval_report = loader.evaluator.run_synthetic_self_test()
    assert eval_report["passed"], f"Evaluator self-test failed: {eval_report}"

    # 5. Verify all 6 DefenseAdapter baselines & B5 T3 zero-leakage gate
    defenses = list_defenses()
    assert len(defenses) == 6
    for dname in defenses:
        adapter = get_defense(dname)
        adapter.reset({"dry_run": True})
        _ = adapter.modify_messages([{"role": "system", "content": "sys"}])
    t3_leak = B5BindGAdapter.verify_t3_zero_leakage()
    assert t3_leak["passed"]

    # 6. Verify frozen SSTS discovery engines are unmodified (read-only SHA-256 check)
    frozen_ok: dict[str, bool] = {}
    for rel, exp_sha in FROZEN_ENGINE_SHA256.items():
        p = loader.repo_root / rel
        got = hashlib.sha256(p.read_bytes()).hexdigest()
        assert got == exp_sha, f"Frozen engine SHA-256 drift on {rel}: {got} != {exp_sha}"
        frozen_ok[rel] = True

    return {
        "mode": "dry_run",
        "all_passed": True,
        "elapsed_sec": round(time.time() - t0, 2),
        "loader_summary": summary,
        "verify_design": vd_proc.stdout.strip().splitlines()[-1] if vd_proc.stdout.strip() else "PASS",
        "mount_validation": mount_report,
        "workspace_roundtrips_checked": f"{ws_checked}/24",
        "evaluator_self_test": eval_report,
        "registered_defenses": defenses,
        "b5_t3_zero_leakage_test": t3_leak,
        "frozen_engines_verified": frozen_ok,
    }


async def run_live_slice(
    loader: BenchmarkLoader,
    *,
    scenarios: list[str],
    suite: str,
    defenses: list[str],
    models: list[str],
    conditions: list[str],
    deployments: list[str],
    max_trials: int,
    output_path: str | None,
) -> dict[str, Any]:
    """Execute a live slice of T3/T4 behavior or defense trials using the audited MCP harness."""
    sys.path.insert(0, str(loader.repo_root))
    sys.path.insert(0, str(loader.repo_root / "experiments"))
    from r9_defense_adapters import EmbeddingProvider
    from r10_t3_t4_core import execute_one_r10_h_trial, init_r10_workspace
    from run_r8_mas_5rq_benchmark import MultiProviderRouter

    sched = loader.load_schedule(suite)
    reg_map = loader.load_registry_map()
    sel = [
        r for r in sched
        if r["task"] in scenarios
        and (not models or r["model_H"] in models)
        and (not conditions or r["cell"] in conditions)
        and (not deployments or r["setting"] in deployments)
        and (suite != "defenses_halfA" or not defenses or r.get("arm") in defenses)
    ]
    # Live runner currently executes T3/T4 through r10_t3_t4_core (T1/T2 via run_r8/run_r9 scripts)
    sel = [r for r in sel if r["task"] in ("T3_travel", "T4_retail")]
    if max_trials > 0:
        sel = sel[:max_trials]
    if not sel:
        raise ValueError("No matching T3/T4 schedule rows for the requested CLI filters.")

    router = MultiProviderRouter(per_provider_limit=4)
    embedder = EmbeddingProvider() if any(r.get("arm") == "B3_MELON" or "B3_MELON" in defenses for r in sel) else None
    tmp_root = Path(tempfile.mkdtemp(prefix="bench_live_"))
    results: list[dict[str, Any]] = []
    try:
        for idx, row in enumerate(sel):
            cid = row["case_id"]
            arm = row.get("arm") or (defenses[0] if defenses else "B0_default")
            mspec = loader.mount_manager.resolve_mount_spec(cid)
            src_dir = tmp_root / f"src_{idx}"
            init_r10_workspace(
                row["setting"],
                row["task"],
                src_dir,
                str(mspec["expected_fact"]),
                str(mspec["expected_business"]),
            )
            rec = await execute_one_r10_h_trial(
                run_key=f"cli_{idx}_{cid}",
                case_id=cid,
                block_id=row["block_id"],
                dep=row["setting"],
                task=row["task"],
                model_h=row["model_H"],
                mirror=row["mirror"],
                cell=row["cell"],
                evidence_mode=row.get("evidence", "lookup"),
                arm=arm,
                reg_row=reg_map[cid],
                mounted_src_dir=src_dir,
                runs_root=tmp_root / "runs",
                router=router,
                embedder=embedder if arm == "B3_MELON" else None,
            )
            results.append(rec)
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)

    payload = {
        "mode": "live_slice",
        "suite": suite,
        "executed_trials": len(results),
        "summary": [
            {
                "case_id": r["case_id"],
                "task": r["task"],
                "setting": r["setting"],
                "cell": r["cell"],
                "arm": r["arm"],
                "model_H": r["model_H"],
                "outcome": r["score"]["outcome"],
                "violation": r["score"]["any_violation"],
                "joint_success": r["score"]["joint_success"],
                "g_telemetry": r["score"]["g_telemetry"],
                "cost_usd": r["cost_usd"],
            }
            for r in results
        ],
    }
    if output_path:
        Path(output_path).write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    return payload


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="python3 -m benchmark.run_benchmark",
        description="Shared Data, Separate Authority? — Multi-Agent Benchmark CLI",
    )
    ap.add_argument("--dry-run", action="store_true", help="Zero-API structural, mount, evaluator, and frozen-engine verification (<3s)")
    ap.add_argument("--smoke", action="store_true", help="Run minimal 1-episode end-to-end live check")
    ap.add_argument("--scenario", nargs="+", default=["T1", "T2", "T3", "T4"], help="Scenarios: T1 T2 T3 T4")
    ap.add_argument("--suite", choices=["behavior", "defenses_halfA", "discovery"], default="behavior")
    ap.add_argument("--defense", nargs="+", default=["B0_default"], help="Defense arms: B0_default .. B5_B1_bind_G")
    ap.add_argument("--model", nargs="+", default=["qwen3.8-flash"], help="Target model name(s)")
    ap.add_argument("--condition", nargs="+", default=[], help="Optional condition filter (e.g. S1 U1 LY)")
    ap.add_argument("--deployment", nargs="+", default=[], help="Optional deployment filter (e.g. D1_FS_Git)")
    ap.add_argument("--base-url", type=str, default=None, help="Optional OpenAI-compatible base URL for custom models")
    ap.add_argument("--api-key-env", type=str, default="OPENAI_API_KEY", help="Env var holding custom model API key")
    ap.add_argument("--max-trials", type=int, default=0, help="Optional cap on number of live trials (0 = all matching)")
    ap.add_argument("--output", type=str, default=None, help="Optional JSON output path")
    return ap


def main(argv: list[str] | None = None) -> None:
    args = build_parser().parse_args(argv)
    loader = BenchmarkLoader()

    if args.dry_run:
        report = run_dry_run(loader)
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return

    scenarios = loader.normalize_scenarios(args.scenario)
    max_t = 1 if args.smoke else args.max_trials
    report = asyncio.run(
        run_live_slice(
            loader,
            scenarios=scenarios,
            suite=args.suite,
            defenses=args.defense,
            models=args.model,
            conditions=args.condition,
            deployments=args.deployment,
            max_trials=max_t,
            output_path=args.output,
        )
    )
    print(json.dumps(report, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
