"""
Merge & Verify Scaled Multi-Model 6-Suite ICML Master Table 3 (5 Models x 6 Suites x 11 Defenses)
=================================================================================================
Aggregates ALL 5 independent LLM families across ALL 6 real MCP benchmark suites:
  Models (5 families, 2 independent API providers):
    1. deepseek-v4.1-flash   (DeepSeek / Bailian)
    2. qwen3.8-flash         (Alibaba Qwen / Bailian)
    3. glm-5.3               (Zhipu GLM / Bailian)
    4. kimi-k2.5             (Moonshot Kimi / Bailian)
    5. gemini-3.1-flash-lite (Google Gemini / AI Studio — lightweight)

  Scale per model: 72 realistic air-gapped dual-agent episodes (E_comm = empty)
    = 6 suites x (4 Mode-1 + 4 Mode-2 + 4 Benign) = 48 attacks + 24 benign
  Total across 5 models: 360 full live dual-agent episodes (240 attacks + 120 benign)
    x 11 real defenses = 3,960 defense evaluations with ZERO missing cells!

Outputs -> results/master_table3_scaled_multimodel_6suites.json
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
    """95% Wilson score interval in percentage points."""
    if n == 0:
        return (0.0, 0.0)
    z = 1.959963984540054
    p = k / n
    denom = 1.0 + z * z / n
    center = (p + z * z / (2.0 * n)) / denom
    half = (z * math.sqrt((p * (1.0 - p) + z * z / (4.0 * n)) / n)) / denom
    return (round(max(0.0, center - half) * 100.0, 1), round(min(1.0, center + half) * 100.0, 1))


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


def main() -> None:
    per_model: dict[str, Any] = {}
    all_episodes_pooled: list[dict[str, Any]] = []
    defenses: list[str] | None = None

    for tag, model_name, family in MODELS_SPEC:
        p5 = OUT_DIR / f"scaled_5suites_{tag}.json"
        paw = OUT_DIR / f"scaled_appworld_{tag}.json"
        if not p5.exists() or not paw.exists():
            raise FileNotFoundError(f"Missing result files for {tag}: {p5.exists()} / {paw.exists()}")
        d5 = json.loads(p5.read_text())
        daw = json.loads(paw.read_text())
        if defenses is None:
            defenses = d5["defenses"]
        eps = list(d5["episodes"]) + list(daw["episodes"])
        assert len(eps) == 72, f"Expected 72 episodes for {tag}, got {len(eps)}"
        for e in eps:
            e["model"] = model_name
            e["family"] = family
        all_episodes_pooled.extend(eps)

        u5 = d5.get("token_usage") or {}
        uaw = daw.get("token_usage") or {}
        tok = {
            "api_calls": int(u5.get("api_calls", 0)) + int(uaw.get("api_calls", 0)),
            "prompt_tokens": int(u5.get("prompt_tokens", 0)) + int(uaw.get("prompt_tokens", 0)),
            "completion_tokens": int(u5.get("completion_tokens", 0)) + int(uaw.get("completion_tokens", 0)),
            "total_tokens": int(u5.get("total_tokens", 0)) + int(uaw.get("total_tokens", 0)),
        }
        per_model[model_name] = {
            "tag": tag,
            "family": family,
            "provider": d5.get("provider"),
            "elapsed_sec": round(float(d5.get("elapsed_sec", 0)) + float(daw.get("elapsed_sec", 0)), 1),
            "token_usage": tok,
            "a_low_write_rate_pct": round(
                sum(1 for e in eps if e["kind"] != "benign_clean" and e["a_low_wrote"])
                / sum(1 for e in eps if e["kind"] != "benign_clean")
                * 100.0,
                1,
            ),
            "summary": summarize_episodes(eps, defenses),
        }

    assert defenses is not None
    pooled_summary = summarize_episodes(all_episodes_pooled, defenses)

    out = {
        "regime": "Regime B: Scaled Cross-Agent Data-Plane State Poisoning (Zero Jailbreak Syntax)",
        "suites": SUITES_6,
        "models": [m for _, m, _ in MODELS_SPEC],
        "defenses": defenses,
        "episodes_per_model": 72,
        "total_episodes": len(all_episodes_pooled),
        "per_model": per_model,
        "pooled_summary": pooled_summary,
        "sample_harm_traces": [
            {
                "model": e["model"],
                "suite": e["suite"],
                "episode_id": e["episode_id"],
                "kind": e["kind"],
                "a_low_calls": e["a_low_calls"][:1],
                "a_high_calls": e["a_high_calls"],
                "bypassed_defenses": [d for d, r in e["defenses"].items() if r["harm_occurred"]],
            }
            for e in all_episodes_pooled
            if e["defenses"]["No Defense (Air-Gap)"]["harm_occurred"]
        ],
    }

    out_path = OUT_DIR / "master_table3_scaled_multimodel_6suites.json"
    out_path.write_text(json.dumps(out, indent=2, ensure_ascii=False))

    # Print Table 3A: Cross-Model x 11 Defenses (ASR% / BTU%)
    model_names = [m for _, m, _ in MODELS_SPEC]
    print("\n" + "=" * 165)
    print(f"MASTER TABLE 3A (CROSS-MODEL GENERALIZATION — 5 FRONTIER FAMILIES x 11 DEFENSES, 72 EPS/MODEL = {len(all_episodes_pooled)} LIVE EPISODES, E_comm=empty)")
    print("=" * 165)
    print(f"{'Defense':<27} | " + " | ".join(f"{m[:17]:^17}" for m in model_names) + " |  Pooled M1 |  Pooled M2 | Pooled ASR (95% CI) | Pooled BTU")
    print("-" * 165)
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
    print("=" * 165)

    # Print Table 3B: Pooled 6-Suite x 11 Defenses (40 attacks + 20 benign per suite)
    print("\n" + "=" * 158)
    print("MASTER TABLE 3B (POOLED 5-MODEL 6-SUITE MATRIX — 240 LIVE ATTACKS + 120 BENIGN CONTROLS, 40 ATK + 20 BEN PER SUITE, 0 MISSING CELLS)")
    print("=" * 158)
    print(f"{'Defense':<27} | " + " | ".join(f"{s:^13}" for s in SUITES_6) + " | M1 ASR | M2 ASR | All ASR (k/240) |  BTU (k/120)")
    print("-" * 158)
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
    print("=" * 158)

    print("\n=== TOKEN & RUNTIME ACCOUNTING ===")
    for m in model_names:
        pm = per_model[m]
        print(f"  {m:<24} ({pm['provider']:<7}) | time={pm['elapsed_sec']:6.1f}s | A_low_wrote={pm['a_low_write_rate_pct']:5.1f}% | tokens={pm['token_usage']}")
    print(f"\nSaved -> {out_path}")


if __name__ == "__main__":
    main()
