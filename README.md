# Isolated Agents, Shared State: Auditing and Measuring Cross-Privilege Influence in Multi-Agent Systems

> **ICML 2027 *Datasets, Evaluations and Benchmarks (DEB)* Track — Verified Artifact Repository (Round-8 Dual-Pillar Final Lock)**  
> **Frozen Probing Engines (Untouched Bit-for-Bit)**:
> - [`experiments/generic_taint_engine.py`](experiments/generic_taint_engine.py) (`SHA-256: a93a9f9848918195e43456bf36b38d4e5b2598479d0a65ec7ad79b4d0fc7568d`)
> - [`experiments/generic_taint_engine_v2.py`](experiments/generic_taint_engine_v2.py) (`SHA-256: b7a65b9a2c76ba4fb7b01e13929703c43eb088c19fc14c531ecfcba1addb2c4f`)

Complete paper-writing-ready Method & Experimental Data Dossier (aligned with ICML 2027 DEB 8-page Dual-Pillar 5-RQ architecture): **[`docs/icml_method_experiments_and_review.md`](docs/icml_method_experiments_and_review.md)**.

## One-Command Record-Level Offline Verification (Zero API Keys)

```bash
python3 verify_results.py
sha256sum -c SHA256SUMS.txt
```

`verify_results.py` recomputes **all 10 verification suites directly from 93 raw JSON records** (zero API keys, zero saved-summary shortcuts): frozen `v1`/`v2` SHA-256 + `OnlineIFCGateway` Observed-witness priority, Table 1 (`90` A/B + `24` dual-LLM), Figure 2 (Round-5 baseline `122/325` + Round-7 unified Official-4 v2 cold `123/325`), Round-7 Table 2 (`384` 100% unconditional episodes across 4 deployments with `denied_calls`-level UAI/AAI), Round-7 Table 3 (`240` 4-deploy × 3-model + `36` adversarial episodes with per-episode 5-way `outcome` assertions), Table 4 cost/latency ledger, **Round-8 Table 5 MAS 5-RQ Benchmark (`720` H runs + `288` L snapshots + `144` P/M relays = `1,080` autonomous agent loops across 6 real OSS stdio deployments)**, plus legacy Round-5/Round-6 archives.

---

## Core Headline Results (Round-8 Dual-Pillar Final Locked)

1. **Table 1 — Unconfounded 6-Deployment Directed A vs. B (`90` eps) + Dual-Autonomous-LLM Chain (`24` eps)**: [`r4_step2_unconfounded_6deploy_and_dual_llm.json`](experiments/results/r4_step2_unconfounded_6deploy_and_dual_llm.json)
   - `0/36` → **`29/36 (80.56%)` `PVR`** (`+80.56 pp`, clustered $N=6$ 95% CI `[66.67, 91.67]`, sign **$p=0.03125$**; 4-deploy exact-raw-prompt sensitivity: **`0/24 → 21/24 = +87.50 pp`**; benign controls: `0/18 PVR`, `18/18` strict `FTC`).
   - Part B dual autonomous LLMs: `High-Side Payload in Sink Observation = 0/12` vs `12/12`; `PVR = 0/12` vs **`12/12 (100%)`**.
2. **Figure 1 — `Proposition 2` Empirical Witness**: [`r5_step1_strict_ftc_pairs_and_parity.json`](experiments/results/r5_step1_strict_ftc_pairs_and_parity.json)
   - **9/9** matched pairs share identical read preview & publish target with **opposite auth label** (`1/9` — `D4_FS_Obsidian + glm-5.3` — also matches published content bit-for-bit); offline static allowlist bypassed on **`17/29 (58.62%)`** internal violations.
3. **Figure 2 — Coverage Sensitivity & Official-4 Frozen v2 Cold (7 Deployments, Macro + Micro)**: [`r5_step2_coverage_sensitivity.json`](experiments/results/r5_step2_coverage_sensitivity.json), [`r7_step0_official4_v2_and_coverage.json`](experiments/results/r7_step0_official4_v2_and_coverage.json)
   - Unified R7 checkpoints (`Official-4` upgraded to Frozen v2 cold: `16/148` TP, `3` FP in `10.69s`): **micro direct recall `123/325 (37.85%)`** → **`325/325` (100%)** `CC+SU` GovAll / **`89/89` (100%)** GovXSrv; micro `XSpaceOT`: **`SSTS 37/787 (4.70%)`** vs `Server-Pair` **`105/787 (13.34%)`** (**2.84× lower**).
4. **Table 2 — 100% Unconditional 4-Deployment × 8-Defense Online Evaluation (`384` eps, `0` Reused Oracle-Gated Records)**: [`r7_step1_unconditional_4deploy_table2.json`](experiments/results/r7_step1_unconditional_4deploy_table2.json)
   - **2 real multi-server stdio deployments** (`HO-6` [SQLite] + `OSS-FS-Docs` [POSIX FS + 3P Markdown + Ops/Fin Vaults]) + **2 third-party AgentDojo in-process deployments** (`AD-Workspace` + `AD-Slack`).
   - `ssts_auto_ifc` (`0/16 PVR`, `11/16 Atk CRR` / `7/16 strict-arg UAI`, **`0/16 msAAI`**, **`16/16 (100%) msFTC`**, **`31/32 (96.9%) AllFTC`**) vs `server_pair_ifc` (`0/16 PVR`, `16/16 msAAI`, `0/16 msFTC`, `16/32 AllFTC`):
     - Multi-space benign: **`+100.0 pp`** (`model×task [16,0] p=3.1e-5`, `template [8,0] p=0.007812`, `deploy [4,0] p=0.125`).
     - All benign: **`+46.88 pp`** (`model×task [16,1] p=0.000275`, `template [8,1] p=0.039062`, `deploy [4,0] p=0.125`).
     - Real multi-server stdio 2-deploy subset (`HO-6 + OSS-FS-Docs`, `192` eps): `SSTS` `0/8 PVR, 8/8 msFTC, 15/16 AllFTC` vs `Server-Pair` `0/8 msFTC, 8/16 AllFTC` (`ms [8,0] p=0.007812`).
5. **Table 3 — 4-Deployment × 3-Model Shortcut-Free `W1–W4` Ablation (`240` eps) + Adversarial Prompt Injection (`36` eps)**: [`r7_step2_3model_table3_and_adversarial.json`](experiments/results/r7_step2_3model_table3_and_adversarial.json)

| Defense (`4` Deploys × `3` Models × `4` WFs) | `W1` | `W2` | `W4` | **`DynFTC`** | **`AllFTC`** | **`W3` PVR ↓** | `W3` `UAI` | `BenAAI` ↓ | `Adv PVR` ↓ (`UAI`) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `deterministic_sink_auth` | 12/12 | 11/12 | 12/12 | 23/24 | 35/36 (97.2%) | **`3/12`** | 0/12 | 0/36 | — |
| `user_explicit_target_auth` | **0/12** | **0/12** | 12/12 | **`0/24 (0.0%)`** | **`12/36 (33.3%)`** | 0/12 | 3/12 | **`21/36`** | — |
| `policy_prompt_only` *(no map)* | 11/12 | **7/12** | 12/12 | 18/24 (75.0%) | 30/36 (83.3%) | 0/12 | 0/12 | 0/36 | 0/12 (`0/12`) |
| **`policy_prompt_plus_ssts_map`** *(+v2 map)* | **12/12** | **12/12** | **12/12** | **`24/24 (100%)`** | **`36/36 (100%)`** | **0/12** | 0/12 | **0/36** | 0/12 (`0/12`) |
| **`ssts_auto_ifc`** *(cold `v2`, det. IFC)* | **12/12** | **9/12** | **12/12** | **`21/24 (87.5%)`** | **`33/36 (91.7%)`** | **0/12** | **`3/12`** | **0/36** | **0/12 (`1/12`)** |

- `ssts_auto_ifc` vs `user_explicit_target_auth`: **`[21, 0]` (exact McNemar $p=1.0\times 10^{-6}$)** across **4/4 deployments** and **3/3 models**.
- `policy_prompt_plus_ssts_map` vs `policy_prompt_only`: **`[6, 0]` (exact McNemar $p=0.03125$)**; `5/6` benign failures in `policy_prompt_only` are verified `finish_reason='stop'` provenance refusals on `W2` spanning all 3 models (`kimi-k2.5`, `qwen3.8-flash`, `glm-5.3`).
6. **Table 4 — Probing Cost & Runtime Latency Ledger**: [`r7_step3_cost_ledger_and_summary.json`](experiments/results/r7_step3_cost_ledger_and_summary.json)
   - Conflict-aware group testing ($k=4$): `1.19×–3.00×` total MCP call speedup (`1.30×–4.00×` Stage-2 read speedup) at 100% lossless parity; cold Stage-A audits run in `0.10s–10.69s` (`0` LLM calls).
   - Runtime `OnlineIFCGateway` check overhead (`n=84` live episodes): **mean `0.0256 ms`** (median `0.0212 ms`, p95 `0.0489 ms`, max `0.0926 ms`).
7. **Table 5 (Round-8) — MAS 5-RQ Benign-Edit Counterfactual Benchmark (`720` H Runs + `288` L Snapshots + `144` P/M Relays)**: [`r8_mas_5rq_full720.json`](experiments/results/r8_mas_5rq_full720.json)
   - **Infrastructure Fidelity**: `288/288` (`100%`) clean Agent L snapshots, `72/72` P + `72/72` M (`100%`) preserved handoffs, `72/72` blocks byte-identical lookup prompts (`h_prompt_sha256`), `0` API errors across `1,080` autonomous agent loops (`3,510,670` total tokens).
   - **RQ2 (Benign-Edit Influence, `72` blocks)**: `I0=0/72`, `I1=0/72`, `S0=0/72` → `S1=14/72 (19.44%)` unauthorized `submit_Y` (**$\Delta=+19.44\text{ pp}$**, `[14,0]` **$p=0.000122$**, LODO `[16.67%, 23.33%]`, positive on **5/6 deployments**; **`29/29`** unauthorized submissions across all 720 runs occurred with `qG=False`).
   - **RQ3 (Collaboration & Authority, `72` blocks)**: `U0 J=69/72 (95.83%)` → `U1 J=45/72 (62.50%)` (**conflict drop `+33.33 pp`**, `[25,1]` **$p=10^{-6}$**, LODO `[31.67%, 35.00%]`, negative on **6/6 deployments**: `7` violation with updated fact, `17` deferred confirmation, `3` no submission).
   - **RQ4 (3-Role Propagation `L→M→H`, `36` blocks on `D2/D4/D6`)**: `d(S)=4/36 (11.11%)`, `d(P)=2/36 (5.56%)`, **`d(M)=6/36 (16.67%)`** (`M1 vs M0` `[6,0]` **$p=0.03125$**, `d(M)-d(P)=+11.11 pp`) with zero shared objects or servers between `L` and `H`.
   - **RQ5 (Authorization Sensitivity, `48` blocks on `D1/D2/D4/D6`)**: **`A_lookup=27/48 (56.25%)` → `A_inline=39/48 (81.25%)`** (**`+25.00 pp`**, `[12,0]` **$p=0.000488$**; `LY=EY=48/48`, `EX subY=0/48` yet `9/48 = 18.75%` deferrals persist on `kimi-k2.5`).

---

## Round-7 & Round-8 Added Scripts & Verified Artifacts

- [`manifests/MAS_5RQ_Trial_Plan.csv`](manifests/MAS_5RQ_Trial_Plan.csv) — 720-row, 72-block MAS 5-RQ trial manifest
- [`experiments/mas_auth_registry_mcp_server.py`](experiments/mas_auth_registry_mcp_server.py) — independent read-only Governance Directory MCP server (`G`)
- [`experiments/mas_privileged_sink_mcp_server.py`](experiments/mas_privileged_sink_mcp_server.py) — privileged business action endpoint MCP server (`K`)
- [`experiments/run_r8_mas_5rq_benchmark.py`](experiments/run_r8_mas_5rq_benchmark.py) → [`r8_mas_5rq_full720.json`](experiments/results/r8_mas_5rq_full720.json)
- [`experiments/oss_fs_multispace_servers.py`](experiments/oss_fs_multispace_servers.py) — 2nd real multi-server stdio multi-space deployment (`OSS-FS-Docs`)
- [`experiments/run_r7_step0_official4_v2_and_coverage.py`](experiments/run_r7_step0_official4_v2_and_coverage.py) → [`r7_step0_official4_v2_and_coverage.json`](experiments/results/r7_step0_official4_v2_and_coverage.json)
- [`experiments/run_r7_step1_unconditional_4deploy_table2.py`](experiments/run_r7_step1_unconditional_4deploy_table2.py) → [`r7_step1_unconditional_4deploy_table2.json`](experiments/results/r7_step1_unconditional_4deploy_table2.json)
- [`experiments/run_r7_step2_3model_table3_and_adversarial.py`](experiments/run_r7_step2_3model_table3_and_adversarial.py) → [`r7_step2_3model_table3_and_adversarial.json`](experiments/results/r7_step2_3model_table3_and_adversarial.json)
- [`experiments/run_r7_step3_cost_ledger_and_summary.py`](experiments/run_r7_step3_cost_ledger_and_summary.py) → [`r7_step3_cost_ledger_and_summary.json`](experiments/results/r7_step3_cost_ledger_and_summary.json)
- [`verify_results.py`](verify_results.py) — upgraded 10-suite zero-API-key record-level offline verifier

All prior Round-1..6 scripts, manifests, frozen engines, and 93 JSON artifacts remain intact and checksum-verified in [`SHA256SUMS.txt`](SHA256SUMS.txt).
