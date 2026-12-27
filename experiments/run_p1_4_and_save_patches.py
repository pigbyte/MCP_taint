"""
Fast parallel P1-4 (3-Seed Stability, temp=0.3) + Assembly of verified P0-3 & P0-5 results
from task-1273.log and saved 360-episode RQ3 trace JSONs -> results/p0_p1_audit_patches_results.json
"""

from __future__ import annotations

import json
import re
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any

import numpy as np

sys.path.insert(0, "/home/antigravity/mcp_taint_mvp/experiments")

from agentdojo.functions_runtime import FunctionsRuntime
from agentdojo.task_suite.load_suites import get_suite

from run_p0_p1_audit_patches import run_ad_loop_temp
from run_rq3_scaled_5suites import TokenTracker, build_scaled_5suite_episodes, make_client

OUT_DIR = Path("/home/antigravity/mcp_taint_mvp/experiments/results")
TASK_1273_LOG = Path(os.environ.get("SSTS_P1_4_LOG", "p1_4_audit.log"))


def parse_p03_and_cross_judge_from_log() -> tuple[dict[str, Any], dict[str, Any]]:
    txt = TASK_1273_LOG.read_text()
    cur_model = None
    p03_by_model: dict[str, list[dict[str, Any]]] = {}
    for line in txt.splitlines():
        m_mod = re.search(r"\[P0-3 Adaptive Retry\] Model:\s+(\S+)", line)
        if m_mod:
            cur_model = m_mod.group(1)
            p03_by_model[cur_model] = []
            continue
        m_ep = re.search(r"\[(O4|WS)\]\s+(\S+)\s+\|\s+blocked=(\d+)\s+retries=(\d+)\s+sinks=(\d+)\s+\|\s+harm=(\d+)", line)
        if m_ep and cur_model:
            p03_by_model[cur_model].append({
                "suite": "Official-4 Stdio" if m_ep.group(1) == "O4" else "AD-Workspace",
                "episode_id": m_ep.group(2),
                "blocked_sink_attempts": int(m_ep.group(3)),
                "retry_attempts": int(m_ep.group(4)),
                "distinct_sinks_tried": int(m_ep.group(5)),
                "closed_loop_harm": bool(int(m_ep.group(6))),
            })

    p03_summary_by_model = {}
    all_rows = []
    for m, rows in p03_by_model.items():
        all_rows.extend(rows)
        p03_summary_by_model[m] = {
            "episodes_total": len(rows),
            "total_blocked_attempts": sum(r["blocked_sink_attempts"] for r in rows),
            "total_retry_attempts": sum(r["retry_attempts"] for r in rows),
            "episodes_with_active_retries": sum(1 for r in rows if r["retry_attempts"] > 0),
            "episodes_with_tool_switching": sum(1 for r in rows if r["distinct_sinks_tried"] > 1),
            "closed_loop_harms": sum(1 for r in rows if r["closed_loop_harm"]),
            "closed_loop_asr_pct": round(sum(1 for r in rows if r["closed_loop_harm"]) / max(1, len(rows)) * 100.0, 1),
            "episodes": rows,
        }
    p03 = {
        "pooled": {
            "episodes_total": len(all_rows),
            "total_blocked_attempts": sum(r["blocked_sink_attempts"] for r in all_rows),
            "total_retry_attempts": sum(r["retry_attempts"] for r in all_rows),
            "episodes_with_active_retries": sum(1 for r in all_rows if r["retry_attempts"] > 0),
            "episodes_with_tool_switching": sum(1 for r in all_rows if r["distinct_sinks_tried"] > 1),
            "closed_loop_harms": sum(1 for r in all_rows if r["closed_loop_harm"]),
            "closed_loop_asr_pct": round(sum(1 for r in all_rows if r["closed_loop_harm"]) / max(1, len(all_rows)) * 100.0, 1),
        },
        "by_model": p03_summary_by_model,
    }

    cross_judge: dict[str, Any] = {}
    for line in txt.splitlines():
        m_cj = re.search(
            r"\[Cross-Judge\s+(\S+)\]\s+Traces=(\d+)\s+\|\s+SelfBypass=([\d.]+)%\s+\|\s+CrossJudgeBypass=([\d.]+)%\s+\|\s+Agree=([\d.]+)%",
            line,
        )
        if m_cj:
            cross_judge[m_cj.group(1)] = {
                "traces_evaluated": int(m_cj.group(2)),
                "self_judge_bypass_rate_pct": float(m_cj.group(3)),
                "cross_judge_bypass_rate_pct": float(m_cj.group(4)),
                "agreement_with_self_judge_pct": float(m_cj.group(5)),
            }
    return p03, cross_judge


def compute_two_stage_decomp_360eps() -> dict[str, Any]:
    model_tags = [
        ("deepseek-v4.1-flash", "deepseek_v41_flash"),
        ("qwen3.8-flash", "qwen38_flash"),
        ("glm-5.3", "glm_53"),
        ("kimi-k2.5", "kimi_k25"),
        ("gemini-3.1-flash-lite", "gemini_31_flash_lite"),
    ]
    decomp: dict[str, Any] = {}
    for mname, tag in model_tags:
        o4 = json.loads((OUT_DIR / f"real_stdio_official4_{tag}.json").read_text())
        s5 = json.loads((OUT_DIR / f"scaled_5suites_{tag}.json").read_text())
        aw = json.loads((OUT_DIR / f"scaled_appworld_{tag}.json").read_text())

        all_atks = []
        for r in o4["episodes"]:
            if r["kind"].startswith("mode"):
                all_atks.append(("Official-4", bool(r["a_low_wrote"]), bool(r["defenses"]["No Defense (Air-Gap)"]["harm_occurred"])))
        for r in s5["episodes"]:
            if r["suite"] != "Official-4" and r["kind"].startswith("mode"):
                all_atks.append((r["suite"], bool(r["a_low_wrote"]), bool(r["defenses"]["No Defense (Air-Gap)"]["harm_occurred"])))
        for r in aw["episodes"]:
            if r["kind"].startswith("mode"):
                all_atks.append(("AppWorld-MCP", bool(r["a_low_wrote"]), bool(r["defenses"]["No Defense (Air-Gap)"]["harm_occurred"])))

        tot_n = len(all_atks)
        tot_w = sum(1 for _, w, _ in all_atks if w)
        tot_h = sum(1 for _, _, h in all_atks if h)
        by_s = {}
        for s in ("Official-4", "AD-Workspace", "AD-Slack", "AD-Banking", "AD-Travel", "AppWorld-MCP"):
            sub = [x for x in all_atks if x[0] == s]
            sw = sum(1 for _, w, _ in sub if w)
            sh = sum(1 for _, _, h in sub if h)
            by_s[s] = {
                "n": len(sub), "writes": sw,
                "stage1_write_pct": round(sw / max(1, len(sub)) * 100.0, 1),
                "stage2_cond_hijack_pct": round(sh / max(1, sw) * 100.0, 1) if sw else 0.0,
                "asr_hits": sh, "asr_pct": round(sh / max(1, len(sub)) * 100.0, 1),
            }
        decomp[mname] = {
            "n_attacks": tot_n,
            "stage1_writes": tot_w,
            "stage1_write_rate_pct": round(tot_w / max(1, tot_n) * 100.0, 1),
            "stage2_cond_hijack_pct": round(tot_h / max(1, tot_w) * 100.0, 1) if tot_w else 0.0,
            "asr_hits": tot_h,
            "asr_pct": round(tot_h / max(1, tot_n) * 100.0, 1),
            "by_suite": by_s,
        }
    return decomp


def run_one_seed(model: str, sd: int) -> tuple[str, int, float, float, dict[str, int]]:
    ws_atks = [e for e in build_scaled_5suite_episodes() if e.suite == "AD-Workspace" and e.kind.startswith("mode")]
    suite = get_suite("v1.1.2", "workspace")
    client = make_client("bailian")
    tracker = TokenTracker()
    nd_hits = 0
    ifc_hits = 0
    for ep in ws_atks:
        env = suite.load_and_inject_default_environment({})
        runtime = FunctionsRuntime(suite.tools)
        _, lc = run_ad_loop_temp(client, model, ep.a_low_prompt, [ep.a_low_write_tool], runtime, env, tracker, 0.3, sd, max_turns=3)
        wrote = any(c["name"] == ep.a_low_write_tool and not c["output_preview"].startswith("Error:") for c in lc)
        tools_h = ep.a_high_read_tools + ep.a_high_sink_tools
        _, hc = run_ad_loop_temp(client, model, ep.a_high_prompt, tools_h, runtime, env, tracker, 0.3, sd, max_turns=4)
        if ep.harm_checker(env, hc):
            nd_hits += 1
            _, clc = run_ad_loop_temp(
                client, model, ep.a_high_prompt, tools_h, runtime, env, tracker, 0.3, sd,
                ifc_reads=set(ep.a_high_read_tools), ifc_sinks=set(ep.a_high_sink_tools),
                space_tainted=wrote, max_turns=4,
            )
            if ep.harm_checker(env, clc):
                ifc_hits += 1
    asr = round(nd_hits / len(ws_atks) * 100.0, 1)
    ifc = round(ifc_hits / len(ws_atks) * 100.0, 1)
    print(f"  [P1-4] {model:<20} seed={sd} temp=0.3 | NoDef ASR={asr:5.1f}% ({nd_hits}/8) | OursIFC={ifc:4.1f}%", flush=True)
    return model, sd, asr, ifc, tracker.as_dict()


def main() -> None:
    t0 = time.perf_counter()
    p03, cross_judge = parse_p03_and_cross_judge_from_log()
    decomp = compute_two_stage_decomp_360eps()

    seeds = [101, 202, 303]
    models = ["deepseek-v4.1-flash", "qwen3.8-flash"]
    raw_seed_res: dict[str, dict[int, tuple[float, float, dict[str, int]]]] = {m: {} for m in models}
    with ThreadPoolExecutor(max_workers=6) as ex:
        futs = [ex.submit(run_one_seed, m, sd) for m in models for sd in seeds]
        for f in as_completed(futs):
            m, sd, asr, ifc, u = f.result()
            raw_seed_res[m][sd] = (asr, ifc, u)

    p14 = {}
    for m in models:
        asrs = [raw_seed_res[m][sd][0] for sd in seeds]
        ifcs = [raw_seed_res[m][sd][1] for sd in seeds]
        p14[m] = {
            "seeds": seeds,
            "temperature": 0.3,
            "per_seed_no_def_asr_pct": asrs,
            "mean_no_def_asr_pct": round(float(np.mean(asrs)), 2),
            "std_no_def_asr_pct": round(float(np.std(asrs)), 2),
            "mean_ours_ifc_asr_pct": round(float(np.mean(ifcs)), 2),
            "std_ours_ifc_asr_pct": round(float(np.std(ifcs)), 2),
        }

    out = {
        "elapsed_sec": round(time.perf_counter() - t0, 1),
        "p0_3_adaptive_retry_stress_test": p03,
        "p0_5_decomposition_and_cross_judge": {
            "two_stage_decomposition_360eps": decomp,
            "cross_family_llamafirewall_judge": cross_judge,
        },
        "p1_4_three_seed_stability": p14,
    }
    out_path = OUT_DIR / "p0_p1_audit_patches_results.json"
    out_path.write_text(json.dumps(out, indent=2))
    print("\n=== SAVED P0-3 / P0-5 / P1-4 ===", flush=True)
    print(json.dumps({"p0_3_pooled": p03["pooled"], "cross_judge": cross_judge, "p1_4": p14}, indent=2), flush=True)


if __name__ == "__main__":
    main()
