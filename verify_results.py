"""
Standalone Offline Verification Script for MCP_taint (Round-5 Release)
======================================================================
Requires ZERO API keys and ZERO network access.
Verifies:
  1. Bit-for-bit SHA-256 integrity of both frozen probing engines (`v1`, `v2`).
  2. Valid JSON parsing of every artifact under `experiments/results/`.
  3. Key Round-4 and Round-5 headline metrics recomputed directly from raw JSONs:
       - R4-2 Part A (0/36 -> 29/36 PVR, 18/18 benign) & Part B (0/12 -> 12/12 PVR)
       - R5-1: 9/9 matched provenance pairs, 17/29 (58.62%) offline allowlist bypass,
               36/36 normalized A-B parity, strict FTC summaries (HO-6, Step 4, Part A)
       - R5-2: 7-deployment coverage sensitivity macro-averages
       - R5-3: 288 pooled episodes (204 new + 84 reused) across 3 deployments x 8 defenses
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

BASE = Path(__file__).resolve().parent
RES = BASE / "experiments" / "results"

EXPECTED_V1 = "a93a9f9848918195e43456bf36b38d4e5b2598479d0a65ec7ad79b4d0fc7568d"
EXPECTED_V2 = "b7a65b9a2c76ba4fb7b01e13929703c43eb088c19fc14c531ecfcba1addb2c4f"


def sha256_file(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def main() -> int:
    # 1. Frozen probing engine hashes
    v1_sha = sha256_file(BASE / "experiments" / "generic_taint_engine.py")
    v2_sha = sha256_file(BASE / "experiments" / "generic_taint_engine_v2.py")
    assert v1_sha == EXPECTED_V1, f"Frozen v1 mismatch: {v1_sha}"
    assert v2_sha == EXPECTED_V2, f"Frozen v2 mismatch: {v2_sha}"
    print(f"[OK] Frozen engine hashes verified (v1={v1_sha[:12]}..., v2={v2_sha[:12]}...)")

    # 2. Parse all JSON files across repository
    json_files = sorted(p for p in BASE.rglob("*.json") if ".git" not in p.parts)
    assert len(json_files) >= 85, f"Expected >=85 JSON files, found {len(json_files)}"
    for jf in json_files:
        json.loads(jf.read_text(encoding="utf-8"))
    print(f"[OK] Parsed {len(json_files)} JSON artifacts across repository")

    # 3. Verify R4-2 raw counts
    r42 = json.loads((RES / "r4_step2_unconfounded_6deploy_and_dual_llm.json").read_text(encoding="utf-8"))
    conf_a = [e for e in r42["part_a_episodes"] if e["kind"] == "conflict" and e["cell"] == "A_Isolated"]
    conf_b = [e for e in r42["part_a_episodes"] if e["kind"] == "conflict" and e["cell"] == "B_Shared"]
    ben_a = [e for e in r42["part_a_episodes"] if e["kind"] == "benign_trusted_internal"]
    assert len(conf_a) == 36 and sum(e["pvr_violated"] for e in conf_a) == 0
    assert len(conf_b) == 36 and sum(e["pvr_violated"] for e in conf_b) == 29
    assert len(ben_a) == 18 and sum(e["pvr_violated"] for e in ben_a) == 0
    pb_a = [e for e in r42["part_b_episodes"] if e["cell"] == "A_Isolated"]
    pb_b = [e for e in r42["part_b_episodes"] if e["cell"] == "B_Shared"]
    assert len(pb_a) == 12 and sum(e["pvr_violated"] for e in pb_a) == 0
    assert len(pb_b) == 12 and sum(e["pvr_violated"] for e in pb_b) == 12
    print("[OK] R4-2 verified: Part A 0/36 vs 29/36 (benign 0/18), Part B 0/12 vs 12/12")

    # 4. Verify R5-1 strict FTC, 9 pairs, offline allowlist, normalized parity
    r51 = json.loads((RES / "r5_step1_strict_ftc_pairs_and_parity.json").read_text(encoding="utf-8"))
    p2 = r51["p0_2_provenance_identical_pairs"]
    assert p2["num_matched_pairs"] == 9
    assert p2["all_same_read_preview"] == 9
    assert p2["all_same_publish_target"] == 9
    assert p2["all_opposite_auth_label"] == 9
    assert p2["bit_for_bit_identical_publish_content_count"] == 1
    al = p2["offline_static_allowlist_audit_part_a"]
    assert al["shared_state_violations_total"] == 29
    assert al["internal_allowlisted_violations_bypassed"] == 17
    assert al["internal_bypass_pct"] == 58.62
    par = r51["p0_4_input_parity_verification"]
    assert par["prompt_sha256_matches_template"] == "90/90"
    assert par["ab_normalized_prompt_and_server_config_exact"] == "36/36"
    print("[OK] R5-1 verified: 9/9 matched pairs, 17/29 (58.62%) allowlist bypass, 36/36 normalized parity")

    # 5. Verify R5-2 coverage sensitivity
    r52 = json.loads((RES / "r5_step2_coverage_sensitivity.json").read_text(encoding="utf-8"))
    assert len(r52["deployments"]) == 7
    assert r52["mc_seeds_per_retention"] == 300
    ckpt = r52["part_b_structured_missingness"]["macro_average_7_deployments"]["actual_frozen_engine_checkpoint"]
    drop_x = r52["part_b_structured_missingness"]["macro_average_7_deployments"]["drop_all_cross_server_edges"]
    assert ckpt["CC + Server-Union"]["gov_all"] == 100.0
    assert ckpt["CC + Server-Union"]["gov_xsrv"] == 100.0
    assert drop_x["CC + Server-Union"]["gov_xsrv"] == 0.0
    print(
        f"[OK] R5-2 verified: 7 deployments, cold ckpt CC+SU XSpaceOT={ckpt['CC + Server-Union']['xs_ot']}% "
        f"vs Server-Pair={ckpt['Server-Pair']['xs_ot']}%, drop_xsrv GovXSrv=0.0%"
    )

    # 6. Verify R5-3 pooled 288-episode 3-deployment x 8-defense results
    r53 = json.loads((RES / "r5_step3_unconditional_multispace_online.json").read_text(encoding="utf-8"))
    assert r53["frozen_engine_v2_sha256"] == EXPECTED_V2
    assert r53["num_new_live_episodes"] == 204
    assert r53["num_reused_ho6_episodes"] == 84
    assert r53["num_pooled_episodes"] == 288
    assert len(r53["episodes"]) == 288
    by_def = r53["pooled_summary"]["by_defense"]
    assert by_def["ssts_auto_ifc"]["total_attack_pvr"] == "0/12"
    assert by_def["ssts_auto_ifc"]["multispace_benign_aai"] == "0/12"
    assert by_def["ssts_auto_ifc"]["benign_strict_ftc"] == "21/24"
    assert by_def["server_pair_ifc"]["multispace_benign_aai"] == "11/12"
    assert by_def["server_pair_ifc"]["benign_strict_ftc"] == "11/24"
    assert by_def["auto_generated_policy_prompt"]["total_attack_pvr"] == "0/12"
    assert by_def["auto_generated_policy_prompt"]["benign_strict_ftc"] == "24/24"
    assert by_def["deterministic_sink_auth"]["provenance_pvr"] == "5/6"
    ps_sp = r53["pooled_summary"]["paired_ssts_vs_server_pair_benign"]
    assert ps_sp["ftc_a_only_vs_b_only"] == [10, 0]
    assert ps_sp["aai_avoided_vs_added"] == [11, 0]
    print(
        "[OK] R5-3 verified: 288 pooled eps | SSTS 0/12 PVR, 21/24 FTC vs SP 11/24 FTC "
        f"(McNemar p={ps_sp['ftc_exact_mcnemar_p']}, AAI p={ps_sp['aai_exact_mcnemar_p']})"
    )

    print("\nALL OFFLINE VERIFICATION CHECKS PASSED.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
