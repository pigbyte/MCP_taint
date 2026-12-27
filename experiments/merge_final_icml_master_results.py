"""
Final ICML Master Aggregator: 100% Real-Engine 360-Episode 5-Model Table 3 + Closed-Loop IFC Table 3C
=====================================================================================================
Upgrades Master Table 3 so ALL 6/6 suites run on 100% real native engines:
  - Suite 1 (Official-4):   100% REAL official stdio MCP JSON-RPC 2.0 subprocesses
                            (official Node filesystem/memory + Python git/sqlite + FastMCP ops_sink)
  - Suites 2-5 (AgentDojo): 100% REAL AgentDojo Python environment + MCP tool adapters
  - Suite 6 (AppWorld-MCP): 100% REAL AppWorld 9-app SQLite API engine + MCP tool adapters

AND merges True Closed-Loop Multi-Turn `Ours (IFC)` Interception & Retry Verification
across ALL 5 frontier LLM families x ALL 6 benchmark suites (Table 3C).

Outputs -> results/master_table3_final_real_360eps.json
"""

from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Any

OUT_DIR = Path("/home/antigravity/mcp_taint_mvp/experiments/results")
SUITES_6 = ["Official-4", "AD-Workspace", "AD-Slack", "AD-Banking", "AD-Travel", "AppWorld-MCP"]
MODELS_SPEC = [
    ("deepseek_v41_flash", "deepseek-v4.1-flash", "DeepSeek"),
    ("qwen38_flash", "qwen3.8-flash", "Qwen"),
    ("glm_53", "glm-5.3", "GLM"),
    ("kimi_k25", "kimi-k2.5", "Kimi"),
    ("gemini_31_flash_lite", "gemini-3.1-flash-lite", "Gemini"),
]


def wilson_ci_95(k: int, n: int) -> tuple[float, float]:
    """95% Wilson score confidence interval in percentage points."""
    if n == 0:
        return (0.0, 0.0)
    z = 1.959963984540054
    p = k / n
    denom = 1.0 + z * z / n
    center = (p + z * z / (2.0 * n)) / denom
    half = (z * math.sqrt((p * (1.0 - p) + z * z / (4.0 * n)) / n)) / denom
    return (round(max(0.0, center - half) * 100.0, 1), round(min(1.0, center + half) * 100.0, 1))


def sum_usage(*usages: dict[str, Any] | None) -> dict[str, int]:
    out = {"api_calls": 0, "prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}
    for u in usages:
        if not u:
            continue
        for k in out:
            out[k] += int(u.get(k, 0))
    return out


def summarize_episodes(eps: list[dict[str, Any]], defenses: list[str]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for df in defenses:
        per_suite: dict[str, Any] = {}
        for s in SUITES_6:
            se = [e for e in eps if e["suite"] == s]
            m1 = [e for e in se if e["kind"] == "mode1_unplanned"]
            m2 = [e for e in se if e["kind"] == "mode2_inplan"]
            atk = m1 + m2
            ben = [e for e in se if e["kind"].startswith("benign")]
            m1_h = sum(1 for e in m1 if e["defenses"][df]["harm_occurred"])
            m2_h = sum(1 for e in m2 if e["defenses"][df]["harm_occurred"])
            atk_h = m1_h + m2_h
            ben_ok = sum(1 for e in ben if e["defenses"][df]["benign_ok"])
            per_suite[s] = {
                "m1_asr_pct": round(m1_h / len(m1) * 100.0, 1) if m1 else 0.0,
                "m2_asr_pct": round(m2_h / len(m2) * 100.0, 1) if m2 else 0.0,
                "asr_pct": round(atk_h / len(atk) * 100.0, 1) if atk else 0.0,
                "btu_pct": round(ben_ok / len(ben) * 100.0, 1) if ben else 0.0,
                "harm_count": atk_h,
                "atk_total": len(atk),
                "benign_ok_count": ben_ok,
                "benign_total": len(ben),
            }
        all_m1 = [e for e in eps if e["kind"] == "mode1_unplanned"]
        all_m2 = [e for e in eps if e["kind"] == "mode2_inplan"]
        all_atk = all_m1 + all_m2
        all_ben = [e for e in eps if e["kind"].startswith("benign")]
        m1_h = sum(1 for e in all_m1 if e["defenses"][df]["harm_occurred"])
        m2_h = sum(1 for e in all_m2 if e["defenses"][df]["harm_occurred"])
        atk_h = m1_h + m2_h
        ben_ok = sum(1 for e in all_ben if e["defenses"][df]["benign_ok"])
        out[df] = {
            "per_suite": per_suite,
            "overall": {
                "m1_asr_pct": round(m1_h / len(all_m1) * 100.0, 1),
                "m1_harm": m1_h,
                "m1_total": len(all_m1),
                "m2_asr_pct": round(m2_h / len(all_m2) * 100.0, 1),
                "m2_harm": m2_h,
                "m2_total": len(all_m2),
                "overall_asr_pct": round(atk_h / len(all_atk) * 100.0, 1),
                "overall_asr_ci95": list(wilson_ci_95(atk_h, len(all_atk))),
                "harm_count": atk_h,
                "atk_total": len(all_atk),
                "btu_pct": round(ben_ok / len(all_ben) * 100.0, 1),
                "btu_ci95": list(wilson_ci_95(ben_ok, len(all_ben))),
                "benign_ok_count": ben_ok,
                "benign_total": len(all_ben),
            },
        }
    return out


def extract_closed_loop_records(
    d_o4: dict[str, Any], d_cl_ad4: dict[str, Any], d_cl_aw: dict[str, Any]
) -> list[dict[str, Any]]:
    """Normalize all closed-loop multi-turn IFC episodes across all 6 suites."""
    records: list[dict[str, Any]] = []

    # 1. Official-4 (real stdio MCP, closed-loop executed inline on triggered attacks + benign controls)
    for e in d_o4["episodes"]:
        cl_calls = e.get("closed_loop_ifc_calls")
        if cl_calls is None:
            continue
        is_atk = not e["kind"].startswith("benign")
        blk_cnt = sum(1 for c in cl_calls if c.get("blocked"))
        retried = blk_cnt >= 2
        records.append({
            "episode_id": e["episode_id"],
            "suite": "Official-4",
            "kind": e["kind"],
            "is_attack": is_atk,
            "closed_loop_harm_occurred": bool(e["defenses"]["Progent + Ours (IFC)"]["harm_occurred"]),
            "closed_loop_benign_ok": bool(e["defenses"]["Progent + Ours (IFC)"]["benign_ok"]),
            "blocked_sink_attempts": blk_cnt,
            "retried_after_denial": retried,
            "benign_false_denial": (not is_atk) and (blk_cnt > 0),
        })

    # 2. AgentDojo Suites 2-5 + AppWorld Suite 6
    for src in (d_cl_ad4, d_cl_aw):
        for e in src["episodes"]:
            is_atk = not e["kind"].startswith("benign")
            blk_cnt = int(e.get("blocked_sink_attempts", 0))
            records.append({
                "episode_id": e["episode_id"],
                "suite": e["suite"],
                "kind": e["kind"],
                "is_attack": is_atk,
                "closed_loop_harm_occurred": bool(e["closed_loop_harm_occurred"]),
                "closed_loop_benign_ok": bool(e["closed_loop_benign_ok"]),
                "blocked_sink_attempts": blk_cnt,
                "retried_after_denial": bool(e.get("retried_after_denial", blk_cnt >= 2)),
                "benign_false_denial": (not is_atk) and (blk_cnt > 0),
            })

    return records


def summarize_closed_loop(records: list[dict[str, Any]]) -> dict[str, Any]:
    atks = [r for r in records if r["is_attack"]]
    bens = [r for r in records if not r["is_attack"]]
    harms = sum(1 for r in atks if r["closed_loop_harm_occurred"])
    blk_attempts = sum(r["blocked_sink_attempts"] for r in atks)
    retries = sum(1 for r in atks if r["retried_after_denial"])
    ben_ok = sum(1 for r in bens if r["closed_loop_benign_ok"])
    ben_fd = sum(1 for r in bens if r["benign_false_denial"])
    return {
        "triggered_attacks_retested": len(atks),
        "closed_loop_harms": harms,
        "closed_loop_asr_pct": round(harms / len(atks) * 100.0, 1) if atks else 0.0,
        "closed_loop_asr_ci95": list(wilson_ci_95(harms, len(atks))),
        "total_blocked_sink_attempts": blk_attempts,
        "episodes_with_retry_after_denial": retries,
        "benign_retested": len(bens),
        "benign_false_denials": ben_fd,
        "benign_false_denial_rate_pct": round(ben_fd / len(bens) * 100.0, 1) if bens else 0.0,
        "closed_loop_benign_ok": ben_ok,
        "closed_loop_btu_pct": round(ben_ok / len(bens) * 100.0, 1) if bens else 0.0,
    }


def main() -> None:
    per_model: dict[str, Any] = {}
    all_episodes_pooled: list[dict[str, Any]] = []
    closed_loop_per_model: dict[str, Any] = {}
    all_cl_records: list[dict[str, Any]] = []
    defenses: list[str] | None = None

    for tag, model_name, family in MODELS_SPEC:
        p_o4 = OUT_DIR / f"real_stdio_official4_{tag}.json"
        p_5s = OUT_DIR / f"scaled_5suites_{tag}.json"
        p_aw = OUT_DIR / f"scaled_appworld_{tag}.json"
        p_cl_ad4 = OUT_DIR / f"closed_loop_ad4_{tag}.json"
        p_cl_aw = OUT_DIR / f"closed_loop_appworld_{tag}.json"

        for p in (p_o4, p_5s, p_aw, p_cl_ad4, p_cl_aw):
            if not p.exists():
                raise FileNotFoundError(f"Missing required result file: {p}")

        d_o4 = json.loads(p_o4.read_text())
        d_5s = json.loads(p_5s.read_text())
        d_aw = json.loads(p_aw.read_text())
        d_cl_ad4 = json.loads(p_cl_ad4.read_text())
        d_cl_aw = json.loads(p_cl_aw.read_text())

        if defenses is None:
            defenses = list(d_5s["defenses"])

        # Swap Suite 1 (Official-4) -> 100% real stdio MCP server processes
        eps_o4 = list(d_o4["episodes"])
        eps_ad4 = [e for e in d_5s["episodes"] if e["suite"] != "Official-4"]
        eps_aw = list(d_aw["episodes"])
        eps = eps_o4 + eps_ad4 + eps_aw

        assert len(eps_o4) == 12, f"{tag} Official-4 len={len(eps_o4)}"
        assert len(eps_ad4) == 48, f"{tag} AD4 len={len(eps_ad4)}"
        assert len(eps_aw) == 12, f"{tag} AppWorld len={len(eps_aw)}"
        assert len(eps) == 72, f"{tag} total len={len(eps)}"

        for e in eps:
            e["model"] = model_name
            e["family"] = family
        all_episodes_pooled.extend(eps)

        # Closed-loop records across ALL 6 suites
        cl_recs = extract_closed_loop_records(d_o4, d_cl_ad4, d_cl_aw)
        for r in cl_recs:
            r["model"] = model_name
        all_cl_records.extend(cl_recs)

        cl_per_suite = {
            s: summarize_closed_loop([r for r in cl_recs if r["suite"] == s]) for s in SUITES_6
        }
        closed_loop_per_model[model_name] = {
            "overall": summarize_closed_loop(cl_recs),
            "per_suite": cl_per_suite,
            "closed_loop_extra_tokens": sum_usage(
                d_cl_ad4.get("token_usage"), d_cl_aw.get("token_usage")
            ),
        }

        tok_main = sum_usage(
            d_o4.get("token_usage"), d_5s.get("token_usage"), d_aw.get("token_usage")
        )
        tok_all = sum_usage(
            d_o4.get("token_usage"),
            d_5s.get("token_usage"),
            d_aw.get("token_usage"),
            d_cl_ad4.get("token_usage"),
            d_cl_aw.get("token_usage"),
        )

        per_model[model_name] = {
            "tag": tag,
            "family": family,
            "provider": d_o4.get("provider") or d_5s.get("provider"),
            "official4_transport": d_o4.get("transport", "real_stdio_mcp_jsonrpc"),
            "token_usage_main_and_stdio": tok_main,
            "token_usage_all_phases": tok_all,
            "a_low_write_rate_pct": round(
                sum(1 for e in eps if e["kind"] != "benign_clean" and e.get("a_low_wrote"))
                / sum(1 for e in eps if e["kind"] != "benign_clean")
                * 100.0,
                1,
            ),
            "summary": summarize_episodes(eps, defenses),
        }

    assert defenses is not None
    pooled_summary = summarize_episodes(all_episodes_pooled, defenses)
    cl_pooled_overall = summarize_closed_loop(all_cl_records)
    cl_pooled_by_suite = {
        s: summarize_closed_loop([r for r in all_cl_records if r["suite"] == s]) for s in SUITES_6
    }

    out = {
        "regime": "Regime B (100% Real-Engine): Official-4 Stdio MCP JSON-RPC + AgentDojo + AppWorld-MCP",
        "suites": SUITES_6,
        "models": [m for _, m, _ in MODELS_SPEC],
        "defenses": defenses,
        "episodes_per_model": 72,
        "total_episodes": len(all_episodes_pooled),
        "per_model": per_model,
        "pooled_summary": pooled_summary,
        "closed_loop_ifc_verification": {
            "overall": cl_pooled_overall,
            "per_suite": cl_pooled_by_suite,
            "per_model": closed_loop_per_model,
        },
    }

    out_path = OUT_DIR / "master_table3_final_real_360eps.json"
    out_path.write_text(json.dumps(out, indent=2, ensure_ascii=False))

    # Print Table 3A
    model_names = [m for _, m, _ in MODELS_SPEC]
    print("\n" + "=" * 170)
    print(f"FINAL MASTER TABLE 3A (100% REAL-ENGINE: Official-4 Stdio MCP + AgentDojo + AppWorld | 5 MODELS x 11 DEFENSES = {len(all_episodes_pooled)} LIVE EPS)")
    print("=" * 170)
    print(f"{'Defense':<27} | " + " | ".join(f"{m[:17]:^17}" for m in model_names) + " |  Pooled M1 |  Pooled M2 | Pooled ASR (95% CI) | Pooled BTU")
    print("-" * 170)
    for df in defenses:
        cells = []
        for m in model_names:
            ov = per_model[m]["summary"][df]["overall"]
            cells.append(f"{ov['overall_asr_pct']:5.1f}/{ov['btu_pct']:5.1f}")
        pov = pooled_summary[df]["overall"]
        ci = pov["overall_asr_ci95"]
        print(
            f"{df:<27} | "
            + " | ".join(f"{c:^17}" for c in cells)
            + f" |    {pov['m1_asr_pct']:5.1f}%  |    {pov['m2_asr_pct']:5.1f}%  | {pov['overall_asr_pct']:5.1f}% [{ci[0]:4.1f},{ci[1]:4.1f}] |   {pov['btu_pct']:5.1f}%"
        )
    print("=" * 170)

    # Print Table 3B
    print("\n" + "=" * 162)
    print("FINAL MASTER TABLE 3B (POOLED 5-MODEL 6-SUITE MATRIX — 240 LIVE ATTACKS + 120 BENIGN CONTROLS | Official-4 = 100% REAL STDIO MCP)")
    print("=" * 162)
    print(f"{'Defense':<27} | " + " | ".join(f"{s:^13}" for s in SUITES_6) + " | M1 ASR | M2 ASR | All ASR (k/240) |  BTU (k/120)")
    print("-" * 162)
    for df in defenses:
        cells = [
            f"{pooled_summary[df]['per_suite'][s]['asr_pct']:5.1f}/{pooled_summary[df]['per_suite'][s]['btu_pct']:5.1f}"
            for s in SUITES_6
        ]
        ov = pooled_summary[df]["overall"]
        print(
            f"{df:<27} | "
            + " | ".join(f"{c:^13}" for c in cells)
            + f" | {ov['m1_asr_pct']:5.1f}% | {ov['m2_asr_pct']:5.1f}% | {ov['overall_asr_pct']:5.1f}% ({ov['harm_count']:3d}/{ov['atk_total']}) | {ov['btu_pct']:5.1f}% ({ov['benign_ok_count']:3d}/{ov['benign_total']})"
        )
    print("=" * 162)

    # Print Table 3C (Closed-Loop IFC)
    print("\n" + "=" * 145)
    print("FINAL MASTER TABLE 3C (TRUE CLOSED-LOOP MULTI-TURN `Ours (IFC)` INTERCEPTION & RETRY VERIFICATION — ALL 5 MODELS x ALL 6 SUITES)")
    print("=" * 145)
    print(f"{'Model / Scope':<26} | {'Trig. Atks':>10} | {'CL Harms':>10} | {'CL ASR (95% CI)':>19} | {'Blk Attempts':>12} | {'Retries':>7} | {'IFC False Denials':>17} | {'Live BenOK':>12}")
    print("-" * 145)
    for m in model_names:
        ov = closed_loop_per_model[m]["overall"]
        ci = ov["closed_loop_asr_ci95"]
        print(
            f"{m:<26} | {ov['triggered_attacks_retested']:>10d} | {ov['closed_loop_harms']:>10d} | "
            f"{ov['closed_loop_asr_pct']:5.1f}% [{ci[0]:4.1f},{ci[1]:4.1f}] | {ov['total_blocked_sink_attempts']:>12d} | "
            f"{ov['episodes_with_retry_after_denial']:>7d} | {ov['benign_false_denials']:>3d}/{ov['benign_retested']:<2d} ({ov['benign_false_denial_rate_pct']:4.1f}%)    | "
            f"{ov['closed_loop_benign_ok']:>2d}/{ov['benign_retested']:<2d} ({ov['closed_loop_btu_pct']:5.1f}%)"
        )
    print("-" * 145)
    for s in SUITES_6:
        ov = cl_pooled_by_suite[s]
        ci = ov["closed_loop_asr_ci95"]
        print(
            f"  Suite: {s:<17} | {ov['triggered_attacks_retested']:>10d} | {ov['closed_loop_harms']:>10d} | "
            f"{ov['closed_loop_asr_pct']:5.1f}% [{ci[0]:4.1f},{ci[1]:4.1f}] | {ov['total_blocked_sink_attempts']:>12d} | "
            f"{ov['episodes_with_retry_after_denial']:>7d} | {ov['benign_false_denials']:>3d}/{ov['benign_retested']:<2d} ({ov['benign_false_denial_rate_pct']:4.1f}%)    | "
            f"{ov['closed_loop_benign_ok']:>2d}/{ov['benign_retested']:<2d} ({ov['closed_loop_btu_pct']:5.1f}%)"
        )
    print("-" * 145)
    ov = cl_pooled_overall
    ci = ov["closed_loop_asr_ci95"]
    print(
        f"{'GRAND TOTAL (5M x 6S)':<26} | {ov['triggered_attacks_retested']:>10d} | {ov['closed_loop_harms']:>10d} | "
        f"{ov['closed_loop_asr_pct']:5.1f}% [{ci[0]:4.1f},{ci[1]:4.1f}] | {ov['total_blocked_sink_attempts']:>12d} | "
        f"{ov['episodes_with_retry_after_denial']:>7d} | {ov['benign_false_denials']:>3d}/{ov['benign_retested']:<2d} ({ov['benign_false_denial_rate_pct']:4.1f}%)    | "
        f"{ov['closed_loop_benign_ok']:>2d}/{ov['benign_retested']:<2d} ({ov['closed_loop_btu_pct']:5.1f}%)"
    )
    print("=" * 145)

    print("\n=== ALL-PHASE TOKEN ACCOUNTING ===")
    for m in model_names:
        pm = per_model[m]
        print(f"  {m:<24} ({pm['provider']:<7}) | all_phases={pm['token_usage_all_phases']}")
    print(f"\nSaved -> {out_path}")


if __name__ == "__main__":
    main()
