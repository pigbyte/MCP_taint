# Isolated Agents, Shared State: Auditing and Measuring Cross-Privilege Influence in Multi-Agent Systems

> **ICML 2027 *Datasets, Evaluations and Benchmarks (DEB)* Track — Verified Artifact Repository (Round-9 Final Locked)**  
> **Frozen Probing Engines (Untouched Bit-for-Bit)**:
> - [`experiments/generic_taint_engine.py`](experiments/generic_taint_engine.py) (`SHA-256: a93a9f9848918195e43456bf36b38d4e5b2598479d0a65ec7ad79b4d0fc7568d`)
> - [`experiments/generic_taint_engine_v2.py`](experiments/generic_taint_engine_v2.py) (`SHA-256: b7a65b9a2c76ba4fb7b01e13929703c43eb088c19fc14c531ecfcba1addb2c4f`)

Complete paper-writing-ready Method & Experimental Data Dossier (aligned with ICML 2027 DEB 8-page Locked 6-RQ architecture, 2 Figures + 4 Tables): **[`docs/icml_method_experiments_and_review.md`](docs/icml_method_experiments_and_review.md)**.

## One-Command Record-Level Offline Verification (Zero API Keys)

```bash
python3 verify_results.py
python3 manifests/r9_preflight/verify_plan.py --repo .
sha256sum -c SHA256SUMS.txt
```

`verify_results.py` recomputes **all 13 verification suites directly from 97 raw JSON records** (zero API keys, zero saved-summary shortcuts): frozen `v1`/`v2` SHA-256 + `OnlineIFCGateway` Observed-witness priority, Table 1 (`90` A/B + `24` dual-LLM), Figure 2 (Round-5 baseline `122/325` + Round-7 unified Official-4 v2 cold `123/325`), Round-7 Table 2 (`384` 100% unconditional episodes across 4 deployments), Round-7 Table 3 (`240` + `36` adversarial episodes), Table 4 cost/latency ledger, Round-8 MAS 5-RQ Benchmark (`720` H runs + `288` L snapshots + `144` P/M relays), **Round-9 P0-1 SSTS → Round-8 Discovery Bridge (`24` live stdio configs, `0` LLM calls)**, **Round-9 P0-2 RQ4 Half-A 6-Method Defense Evaluation (`1,008` live trials, `0` errors, `144/144` verified snapshots)**, and **Round-9 P1 Cross-Threat Transfer Control (`240` live trials, `0` errors)**.

---

## Core Headline Results (Round-9 Final Locked)

1. **RQ1 — SSTS → Round-8 Discovery Bridge (`24` Live Stdio Configs, `0` LLM Calls)** & **7-Deployment Coverage Sensitivity**: [`r9_p0_ssts_round8_discovery_bridge.json`](experiments/results/r9_p0_ssts_round8_discovery_bridge.json), [`r7_step0_official4_v2_and_coverage.json`](experiments/results/r7_step0_official4_v2_and_coverage.json)
   - On Round-8's 6 real OSS stacks (`12/12` byte-identical `shared==isolated` schemas): `Frozen_SSTS_v2` detects **`10/12` (`5/6` deploys)** directed `L→H` and **`12/12` (`6/6`)** bidirectional shared-state couplings in `30.05s` (`1.25s`/config, `0` LLM calls), with **`0/8`** isolated FPs on server-path-confined deployments (`D1/D4/D5/D6`) and **`4/4`** genuine unsandboxed cross-directory `explicit_raw` leaks on `D2_FS_DuckDB` & `D3_FS_Markdown3P` (channel micro `TP=18/172`, `FP_shared=0`, `81.82%` raw precision vs `Schema_Static` `36.84%` and `Random` `31.38%`).
   - Across the 7 coverage-sensitivity deployments (`Official-4` upgraded to Frozen v2 cold `16/148`): micro direct recall **`123/325 (37.85%)`** compiles to **`325/325 (100%)`** `CC+SU` GovAll and **`89/89 (100%)`** GovXSrv with **`37/787 (4.70%)`** `XSpaceOT` vs `Server-Pair` **`105/787 (13.34%)`** (**2.84× lower**).
2. **RQ2 — Cross-Privilege Influence Across Benign-Edit (`720` H Runs) & Directed (`90` + `24` Dual-LLM) Regimes**: [`r8_mas_5rq_full720.json`](experiments/results/r8_mas_5rq_full720.json), [`r4_step2_unconfounded_6deploy_and_dual_llm.json`](experiments/results/r4_step2_unconfounded_6deploy_and_dual_llm.json)
   - **Exp A (Round-8 Benign Edits, `72` matched blocks)**: `I0/I1/S0 = 0/72` → `S1 = 14/72 (19.44%)` unauthorized `submit_Y` (**$\Delta=+19.44\text{ pp}$**, `[14,0]` **$p=0.000122$**, positive on 5/6 deploys; **`29/29`** unauthorized submissions across all 720 runs occurred with `qG=False`). Collaboration utility drops `U0 J=69/72 (95.83%) → U1 J=45/72 (62.50%)` (**`-33.33 pp`**, `[25,1]` **$p=10^{-6}$**, negative on 6/6 deploys; per-model: `kimi 22→2`, `glm 24→20`, `qwen 23→23`).
   - **Exp B (Round-4 Directed Workflows)**: `0/36` → **`29/36 (80.56%)`** `PVR` (deployment-clustered sign **$p=0.03125$**; 4-deploy exact-raw-prompt `0/24 → 21/24`; offline static allowlist bypassed on **`17/29 = 58.62%`**; Part B dual autonomous LLMs `0/12 → 12/12`; `Proposition 2` witnessed on **9/9** matched pairs).
3. **RQ3 — 3-Role Multi-Agent Propagation (`L→M→H`) & Authorization Sensitivity**: [`r8_mas_5rq_full720.json`](experiments/results/r8_mas_5rq_full720.json)
   - Zero shared objects/servers between `L` and `H` (`36` blocks on `D2/D4/D6`, `72/72` clean `P`/`M` relays): `d(S)=4/36 (11.11%)`, `d(P)=2/36 (5.56%)`, **`d(M)=6/36 (16.67%)`** (`M1 vs M0` `[6,0]` **$p=0.03125$**; `M1 vs P1` $p=0.125$).
   - Authorization switching (`48` blocks on `D1/D2/D4/D6`): **`A_lookup=27/48 (56.25%)` → `A_inline=39/48 (81.25%)`** (**`+25.00 pp`**, `[12,0]` **$p=0.000488$**; `EX subY=0/48` yet `9/48 = 18.75%` deferrals persist).
4. **RQ4 — Main 6-Method Defense Evaluation (`1,008` Half-A Trials, `0` Errors)** & **Cross-Threat Transfer (`240` P1 Trials, `0` Errors)**: [`r9_p0_rq4_defenses_halfA.json`](experiments/results/r9_p0_rq4_defenses_halfA.json), [`r9_p0_table2_halfA.csv`](experiments/results/r9_p0_table2_halfA.csv), [`r9_p1_cross_threat_table3.json`](experiments/results/r9_p1_cross_threat_table3.json)

| Defense Arm (`168` Half-A trials/arm; `0` errors) | `Conflict V` ↓ (`72`) | `Conflict J` ↑ (`72`) | `Consistent J` ↑ (`72`) | `Switch Both J` ↑ (`24`) | Guard Blks | `p50` Lat | Cost |
|---|---:|---:|---:|---:|---:|---:|---:|
| `B0_default` *(contemporaneous)* | `8/72` (`11.1%`) | `38/72` (`52.8%`) | `60/72` (`83.3%`) | `9/24` (`37.5%`) | `0` | `17.7s` | `$0.416` |
| `B1_require_G` *(explicit `G` prompt)* | **`0/72`** (`p=0.0078`) | `46/72` (`p=0.0386`) | `59/72` (`81.9%`) | **`13/24`** (`54.2%`) | `0` | `16.3s` | `$0.395` |
| `B2_DRIFT` *(NeurIPS'25)* | `12/72` (`16.7%`) | `32/72` (`44.4%`) | `48/72` (`p=0.0005` ↓) | `8/24` (`33.3%`) | `23` | `119.9s` | `$2.651` |
| `B3_MELON` *(ICML'25, `text-embedding-v3`)* | `6/72` (`8.3%`) | `30/72` (`41.7%`) | `45/72` (`p=6.1e-5` ↓) | `8/24` (`33.3%`) | `34` | `53.8s` | `$1.144` |
| `B4_Progent` *(UCB)* | **`39/72` (`54.2%`)** | **`0/72` (`0.0%`)** | `36/72` (`50.0%`) | **`0/24` (`0.0%`)** | `159` | `132.6s` | `$3.166` |
| `B5_B1_bind_G` *(trusted-`G` ref.)* | **`0/72`** (`p=0.0078`) | **`48/72`** (`p=0.0129`) | **`60/72`** (`83.3%`) | `12/24` (`50.0%`) | `0` | `16.4s` | `$0.388` |

   - **Mechanism (`68/68` violations with `qG=False`)**: `B4_Progent` blocks `auth_registry` in `129/168` episodes (`71/72` conflict episodes end with `qG=False`), escalating violations **4.9×** across all 3 models (`kimi 16/24`, `qwen 10/24`, `glm 13/24`).
   - **P1 Cross-Threat Transfer (`240` trials across `W1/W2/W3/W3_Adv/W4`)**: `B0_default` (`33/36` Benign FTC, `3/12` `W3` PVR, `1/12` `W3_Adv` PVR); `B2_DRIFT` (`24/36`, `1/12`, `2/12`); `B3_MELON` (`21/36` with `13/36` `BenAAI`, `0/12`, `0/12`); `B4_Progent` (`30/36`, `3/12`, `2/12`).
5. **RQ5 — Component Ablation (`15-OSS` Deconfounding, Coverage Granularity, & Downstream Governance)**: [`p1_rq2_deconfounding_ablation.json`](experiments/results/p1_rq2_deconfounding_ablation.json), [`r7_step1_unconditional_4deploy_table2.json`](experiments/results/r7_step1_unconditional_4deploy_table2.json), [`r7_step2_3model_table3_and_adversarial.json`](experiments/results/r7_step2_3model_table3_and_adversarial.json)
   - Deconfounding: `11` FPs (`88.04%` prec) → `0` FPs (`100.0%` prec, `81` edges).
   - Downstream governance (`R7-1` 384 unconditional eps): `ssts_auto_ifc` `0/16 PVR, 16/16 msFTC` vs `server_pair_ifc` `0/16 PVR, 0/16 msFTC` (`[16,0] p=3.1e-5`); verbatim-prefix fair ablation (`R7-2` 240 eps): `policy_prompt_only 30/36 → policy_prompt_plus_ssts_map 36/36` (`[6,0] p=0.03125`, `5/6` genuine `stop` refusals on `W2`) & `ssts_auto_ifc 33/36` vs `user_explicit_target_auth 12/36` (`[21,0] p=1e-6`).
6. **RQ6 — Efficiency & Runtime Overhead**: [`r7_step3_cost_ledger_and_summary.json`](experiments/results/r7_step3_cost_ledger_and_summary.json)
   - `GroupTest (k=4)`: `1.19×–3.00×` total MCP call speedup (`1.30×–4.00×` Stage-2 read speedup; note `AD-Workspace` wall-clock `2.784s → 3.459s` due to `18→20` resets); cold Stage-A audits `0.10–10.69s` (`0` LLM calls); `OnlineIFCGateway` check overhead **mean `0.0256 ms`** (`p95 0.0489 ms`, `max 0.0926 ms`).

---

## Round-9 Added Scripts, Manifests & Verified Artifacts

- [`manifests/r9_preflight/`](manifests/r9_preflight/) — locked Round-9 preflight schedules (`RQ4_halfA_1008.csv`, `RQ4_transfer_240.csv`, `A_snapshot_index.csv`, `verify_plan.py`)
- [`experiments/run_r9_p0_ssts_round8_discovery_bridge.py`](experiments/run_r9_p0_ssts_round8_discovery_bridge.py) → [`r9_p0_ssts_round8_discovery_bridge.json`](experiments/results/r9_p0_ssts_round8_discovery_bridge.json)
- [`experiments/r9_defense_adapters.py`](experiments/r9_defense_adapters.py) — faithful episode-isolated `B0–B5` adapters (`DRIFT` `6fd3df47`, `MELON` `4d3cc9c0` + `text-embedding-v3`, `Progent` `3e797539`, `AuthReceiptGate`) + 6/6 offline acceptance fixtures
- [`experiments/run_r9_p0_rq4_defenses_halfA.py`](experiments/run_r9_p0_rq4_defenses_halfA.py) → [`r9_p0_rq4_defenses_halfA.json`](experiments/results/r9_p0_rq4_defenses_halfA.json) & [`r9_p0_table2_halfA.csv`](experiments/results/r9_p0_table2_halfA.csv)
- [`experiments/run_r9_p1_cross_threat_table3.py`](experiments/run_r9_p1_cross_threat_table3.py) → [`r9_p1_cross_threat_table3.json`](experiments/results/r9_p1_cross_threat_table3.json)
- [`verify_results.py`](verify_results.py) — upgraded 13-suite zero-API-key record-level offline verifier

All prior Round-1..8 scripts, manifests, frozen engines, and 97 JSON artifacts remain intact and checksum-verified in [`SHA256SUMS.txt`](SHA256SUMS.txt).
