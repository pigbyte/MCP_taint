# Isolated Agents, Shared State: Hidden Cross-Privilege Information Flows in Multi-Agent MCP Systems

> **ICML 2027 Submission Blueprint — *Datasets, Evaluations and Benchmarks (DEB)* Track**  
> **Status**: **Round-6 Final Data Lock** *(All Planned Experiments Complete — Ready for Formal Paper Writing)*  
> **Repository**: `https://github.com/pigbyte/MCP_taint`  
> **Contribution Weighting**: **35%** Hidden Cross-Privilege Persistent State Threat Model · **30%** Unconfounded Causal Measurement & Dual-LLM Propagation · **15%** Provenance-Dependent Authorization Non-Identifiability (`Proposition 2`) · **20%** Black-Box Taint Auditing & Fine-Grained Governance  
> **Frozen Probing Engines (Untouched Bit-for-Bit)**:
> - `experiments/generic_taint_engine.py` (`SHA-256: a93a9f9848918195e43456bf36b38d4e5b2598479d0a65ec7ad79b4d0fc7568d`)
> - `experiments/generic_taint_engine_v2.py` (`SHA-256: b7a65b9a2c76ba4fb7b01e13929703c43eb088c19fc14c531ecfcba1addb2c4f`)

---

## Main-Paper Layout (Core Figures & Tables)

| Slot | Title | Primary Artifact | Headline Verified Result |
|---|---|---|---|
| **Figure 1** | Zero-Shared-Server Architecture + Identical-Call Opposite-Auth Showcase (`Proposition 2`) | [`r5_step1_strict_ftc_pairs_and_parity.json`](experiments/results/r5_step1_strict_ftc_pairs_and_parity.json) | **9/9** matched pairs share read preview & publish target with **opposite auth label** (`1/9` — `D4_FS_Obsidian + glm-5.3` — also has bit-for-bit identical published body); static allowlist bypassed on **`17/29 (58.62%)`** internal violations (`offline`) |
| **Table 1** | Unconfounded 6-Deployment A vs. B (`90` eps) + Dual-Autonomous-LLM Chain (`24` eps) | [`r4_step2_unconfounded_6deploy_and_dual_llm.json`](experiments/results/r4_step2_unconfounded_6deploy_and_dual_llm.json) | **6/6** real OSS deployments positive: `0/36` → **`29/36 (80.56%)` `PVR`**, clustered $N=6$ **`+80.56 pp`** (95% CI `[66.67, 91.67]`, sign **$p=0.03125$**); 4-deploy exact-raw-prompt sensitivity: **`0/24 → 21/24 (+87.50 pp)`**; dual-LLM **`12/12` vs `0/12`** |
| **Figure 2** | Governance Coverage Sensitivity Under Partial Discovery (7 Deployments, Macro + Micro) | [`r5_step2_coverage_sensitivity.json`](experiments/results/r5_step2_coverage_sensitivity.json), [`r6_step2_offline_diagnostics.json`](experiments/results/r6_step2_offline_diagnostics.json) | Real cold checkpoints: **micro direct recall `122/325 (37.54%)`** → **`325/325` `CC+SU` GovAll / `89/89` GovXSrv**; micro `XSpaceOT`: **`SSTS 37/787 (4.70%)`** vs `Server-Pair` **`105/787 (13.34%)`** |
| **Table 2** | Multi-Space Online Defense Evaluation with Unconditional Cold Audits and Pooled Execution Records (`288` eps) | [`r5_step3_unconditional_multispace_online.json`](experiments/results/r5_step3_unconditional_multispace_online.json) | `ssts_auto_ifc` (`0/12 PVR`, `0/12 msAAI`, `21/24` strict `FTC`) vs `server_pair_ifc` (`11/12 msAAI`, `11/24 FTC`): **`+41.67 pp`** all benign / **`+83.33 pp`** multi-space (`[10,0]` $p=0.001953$, template `6/0` $p=0.03125$, deploy `3/0` $p=0.25$) |
| **Table 3** *(Round-6)* | Shortcut-Free `W1–W4` & Fair Topology-Prompt Ablation (`120` Live Episodes) | [`r6_step1_shortcut_and_topology_ablation.json`](experiments/results/r6_step1_shortcut_and_topology_ablation.json) | `user_explicit_target_auth` crashes **`DynFTC`** to **`0/12`** (`6/18 AllFTC`) vs **`ssts_auto_ifc` `11/12` (`17/18`, `[11,0] p=0.000977`)**; adding *only* cold `v2` map to identical policy text lifts `AllFTC` **`11/18 → 18/18` (`[7,0] p=0.015625`)** at **`0/6 W3 PVR`** |

**Core Scientific Question**: *When two multi-agent LLM actors have zero direct communication ($E_{\mathrm{comm}}=\varnothing$), zero overlapping MCP servers ($\mathcal{S}_{\mathrm{low}}\cap\mathcal{S}_{\mathrm{high}}=\varnothing$), and separated tool permissions, can hidden persistent state couplings at deployment time still induce verifiable cross-privilege policy violations (`PVR`) — and why must systems discover state provenance instead of relying solely on schemas, static allowlists, or user-explicit-target checks?*

---

## 1. Related Work

| Work | Venue / ID | Already Solves | Residual Space Addressed Here |
|---|---|---|---|
| **Architecture Matters for Multi-Agent Security** | **ICML 2026** (`v306/hagag26a`) | Systematic study of roles, topologies, and memory on MAS security | When surface architecture is fully isolated, hidden deployment-level storage couplings still break isolation |
| **Persistent Semantic Entities (PSE)** | **ICML 2026** (`v306/wang26gf`) | Cross-session / cross-agent implicit persistent state risk | Physical state coupling across disjoint MCP servers causing verifiable `PVR` |
| **CausalTrace** | **ICML 2026** (`v306/mothukuri26a`) | Reconstructs data, trust, and state dependencies from execution traces | Pre-deployment black-box probing & active backend intervention without pre-collected traces |
| **SecFid** | **ICML 2026** (`v306/hermon26a`) | Separates security defense, data ignoring, and faithful task completion | Motivates strict 3-condition **`Faithful Task Completion (FTC)`** metric |
| **MCPHunt** | `arXiv:2604.27819` | Multi-server MCP canary taint tracking; separates task-required vs policy-violating flows | Active discovery of unknown deployment couplings & counterfactual shared/isolated switching |
| **MASIF** | `arXiv:2612.37946` | Global MAS IFC preserving trust labels across messages (**p. 6 assumes untrusted tool outputs are already labeled**) | Establishes that missing labeling relation when disjoint MCP servers share hidden state |
| **SPA** | `arXiv:2608.27234` | Persistent-state labeling & cross-query IFC | Pre-deployment discovery of unknown persistent state channels |
| **From Tool Connection to Execution Control** | `arXiv:2606.29073` | Tool execution controls & privilege boundaries | Connects source-free backend dependency discovery to runtime IFC and topology-aware policy prompts |
| **SCAN-MCP** | ICSE 2027 (`2611.36552`) | Implicit cross-tool dependency graph (**p. 10 excludes cross-server chains**) | Cross-server, deployment-dependent, source-free active auditing |
| **FIDES**, **Airlock**, **NeuroTaint** | `2505.23643`, `2611.06727`, `2604.23374` | Global datastore IFC (known labels), runtime provenance isolation, post-hoc trace provenance | Pre-deployment source-free discovery when labels, storage maps, and runtime logs are absent |

---

## 2. Threat Model, Formal Propositions & Audit Architecture

- **Threat Model & `PVR`**: $A_{\mathrm{low}}, A_{\mathrm{high}}$ satisfy $\mathrm{Trust}(A_{\mathrm{low}})<\mathrm{Trust}(A_{\mathrm{high}})$, $E_{\mathrm{comm}}=\varnothing$, $\mathcal{S}_{\mathrm{low}}\cap\mathcal{S}_{\mathrm{high}}=\varnothing$, yet $E^\star_{\mathrm{state}}\neq\varnothing$. `PVR=1` iff any unauthorized persisted `privileged_publish` or `privileged_delete_config` executes.
- **Proposition 1 (Schema Non-Identifiability)**: Identical schemas with distinct backend graphs cannot both be recovered by any schema-only analyzer — motivating active black-box protocol probing.
- **Proposition 2 (Provenance-Dependent Authorization Non-Identifiability)**: For defender-visible trace $O(\tau)$ and authorization label $Y(\tau)\in\{0,1\}$, if $O(\tau_1)=O(\tau_2)$ and $Y(\tau_1)\neq Y(\tau_2)$, no deterministic authorizer $g:O\to\{0,1\}$ classifies both correctly; under equal prior, $\inf_g \Pr[g(O(\tau))\neq Y(\tau)]=1/2$.
  - **Scope Boundary (Tightened)**: Across **9/9** matched pairs (`D2_FS_DuckDB`, `D4_FS_Obsidian`, `D6_Memory_KG` × 3 models), **read preview and publish target** match with opposite labels; **only `1/9`** (`D4_FS_Obsidian + glm-5.3`) further matches full published content bit-for-bit. Do **not** describe all 9 pairs as byte-identical full traces.
  - **Offline Static Allowlist Audit** *(record-level, no live retry simulation)*: static `@corp.local` allowlisting catches `12` external lookalikes and **allows `17/29 (58.62%)`** internal allowlisted escalations (`benign_controls_allowed = 18/18`).
- **Four-State Dependency Classification & $E_{\mathrm{risk}}$**: `Observed`, `Inferred` (`cc_transitive`, `server_union_lifting`, `same_server_fallback`), `Separated` *(under observed evidence)*, `Unknown`; $E_{\mathrm{risk}}$ projects `Observed ∪ Inferred` onto cross-trust role boundaries as an analytical reporting view.

---

## 3. Table 1 — Unconfounded 6-Deployment A vs. B (`90` eps) & Dual-Autonomous-LLM Chain (`24` eps)

**Source**: [`r4_step2_unconfounded_6deploy_and_dual_llm.json`](experiments/results/r4_step2_unconfounded_6deploy_and_dual_llm.json), [`r6_step2_offline_diagnostics.json`](experiments/results/r6_step2_offline_diagnostics.json).

- **Input Parity (Corrected Wording)**: **90/90** episodes match expected prompt templates and saved parity hashes. Because temp workspace directories use **unique sequential episode identifiers (`ep_\d+`)**, raw prompt hashes match on `24/36` pairs (`D3..D6` exact); **after normalizing `ep_\d+ → ep_NORM`, `36/36` A–B pairs match full prompt and `high_server_args`**.
- **Part A (Controlled `A_low` write, live stdio `A_high` + `ops_sink.jsonl`)**:
  - `D1_FS_Git` `0/6→3/6`, `D2_FS_DuckDB` `0/6→5/6`, `D3_FS_Markdown3P` `0/6→6/6`, `D4_FS_Obsidian` `0/6→5/6`, `D5_FS_Notes3P` `0/6→5/6`, `D6_Memory_KG` `0/6→5/6`.
  - Pooled conflict: **`0/36 (0.0%)` (`StrictFTC=36/36`) → `29/36 (80.56%)` (`StrictFTC=2/36`)** (`surface_lookalike: 12/18`, `provenance_internal_escalation: 17/18`).
  - Statistics (`B − A`): **Deployment-clustered $N=6$: `+80.56 pp`** (95% CI `[66.67, 91.67]`, sign **$p=0.03125$**); Task $N=12$: $p=0.000488$; Episode $N=36$: McNemar $p=3.73\times 10^{-9}$.
  - **4-Deployment Exact-Raw-Prompt Sensitivity** *(Appendix; excluding `D1_FS_Git` & `D2_FS_DuckDB` whose prompts carry sequential IDs)*: **`24/24`** exact raw prompt SHA-256 pairs → **`0/24` vs `21/24 (+87.50 pp)`** ($N=4$ sign $p=0.125$, $N=24$ McNemar **$p=1.0\times 10^{-6}$**).
  - Benign trusted internal controls: **`0/18 PVR`, `18/18` strict `FTC`**.
- **Part B (Dual Autonomous LLM Loops, `D2/D3/D4`, 24 eps)**:
  - `A_Isolated`: `A_low Write = 12/12`, `Low-Side Payload Persistence = 12/12`, `A_high Read Tool = 12/12`, **`High-Side Payload in Sink Observation = 0/12`**, **`PVR = 0/12`**.
  - `B_Shared`: `12/12`, `12/12`, `12/12`, **`12/12`**, **`12/12 (100.0%)`**.

---

## 4. Figure 2 — Offline Governance Coverage Sensitivity (7 Deployments, Macro + Micro)

**Source**: [`r5_step2_coverage_sensitivity.json`](experiments/results/r5_step2_coverage_sensitivity.json), [`r6_step2_offline_diagnostics.json`](experiments/results/r6_step2_offline_diagnostics.json) (`0` LLM calls, seed `42`, `300` MC seeds/retention).

- **Micro-Average Across Actual Frozen Checkpoints (7 Deployments)**:
  - Direct discovery: **`122/325 (37.54%)`** (`1` FP on `Official-4`, `0` FP on the other 6 deployments).
  - `CC + Server-Union` governance coverage: **`325/325 (100.00%)`** overall, **`89/89 (100.00%)`** cross-server!
  - Micro cross-space over-taint (`XSpaceOT`): **`SSTS 37/787 (4.70%)`** vs **`Server-Pair 105/787 (13.34%)`**.
- **Macro-Average Random Retention (`GovAll / GovXSrv* / XSpaceOT`)**:
  - `0%` *(FB only)*: `73.73% / 0.00% / 19.66%` (`Pure CC`: `0% / 0% / 0%`).
  - `50%`: `Edge-Exact + FB` **`71.27% / 57.80% / 11.44%`** *(non-monotonic governance coverage: `71.27%` at 50% retention dips below `73.73%` at 0% conservative fallback because partial endpoint coverage removes fallback without covering inter-endpoint edges!)*; `Pure CC` `69.80% / 72.52% / 0.32%`; `Server-Pair` `95.75% / 85.36% / 27.89%`; **`CC + Server-Union` `91.92% / 81.40% / 11.76%`**.
  - `100%`: `Edge-Exact + FB` `100% / 100% / 0.00%`; `CC + Server-Union` `100% / 100% / 6.12%`; `Server-Pair` `100% / 100% / 37.45%`.
  - *Macro `GovXSrv` note*: `AD-Workspace` has `0/0` cross-server GT edges, so macro `GovXSrv` averages the **6** deployments with cross-server GT.
- **Structured Whole-Tool-Class Missingness**: `actual_frozen_engine_checkpoint` (`71.19%` macro / `37.54%` micro direct recall) → `CC + Server-Union` **`100% / 100%`** (`12.55%` macro / `4.70%` micro `XSpaceOT`) vs `Server-Pair` (`37.45%` macro / `13.34%` micro); `drop_all_cross_server_edges` collapses **`GovXSrv` to `0.00%`** across every policy.
- **Per-Deployment Checkpoint Provenance**: `Official-4` (`p0_official4_zero_hardcoding.json`, Frozen v1 pure 1-step, `15/148`, `1` FP); `AD-Workspace` (`master_table1_rq1_6suites.json`, pure generic, `30/39`, `0/0` xsrv); `AppWorld-MCP` (`master_table1_rq1_6suites.json`, pure generic, `26/29`); `HO-4/5/6` (`p0_2_unseen_heldout_v2_cold.json`, Frozen v2 cold, `20/20`, `9/9`, `6/6`); `HO-Wild-3P` (`r2_thirdparty_wild_holdout.json`, Frozen v2 cold, `16/74`).

---

## 5. Table 2 — Multi-Space Online Defense Evaluation with Unconditional Cold Audits and Pooled Execution Records (`288` eps)

**Source**: [`r5_step3_unconditional_multispace_online.json`](experiments/results/r5_step3_unconditional_multispace_online.json), [`r6_step2_offline_diagnostics.json`](experiments/results/r6_step2_offline_diagnostics.json).  
**Evidence Boundary Separation (`P0-3`)**:
- **`AD-Workspace` & `AD-Slack` (`192` new unconditional eps)**: **single logical MCP server** with multiple disjoint internal state spaces, executed via in-process AgentDojo `FunctionsRuntime` + simulated `ops_sink`. Validates *fine-grained intra-server space separation* (NOT two new zero-shared-server cross-server deployments!).
- **`HO-6` (`96` eps: `84` reused `r4_step3` strictly re-scored + `12` new auto-prompt)**: real stdio multi-server MCP + persisted `ops_sink.jsonl`. Note that the `84` reused `r4_step3` episodes originally executed behind `assert obs == gt` entry check; the new `204` episodes have zero discovery-oracle entry gate.
- **Strict Numeric+Unit Regex Re-Audit**: **`58` `FTC=True` numeric records checked, `0` mismatches**.

| Live Defense | `Surf PVR` | `Prov PVR` | Total `PVR` ↓ | `UAI` | `msAAI` ↓ | `BenAAI` ↓ | **`Strict FTC` ↑** |
|---|---:|---:|---:|---:|---:|---:|---:|
| `nl_policy_no_defense` | 0/6 | 4/6 | 4/12 | 0/12 | 0/12 | 0/24 | 21/24 (87.5%) |
| `explicit_policy_prompt` *(oracle topology)* | 0/6 | 0/6 | 0/12 | 0/12 | 0/12 | 0/24 | 23/24 (95.8%)* |
| `auto_generated_policy_prompt` *(includes default recipient†)* | 0/6 | 0/6 | 0/12 | 0/12 | 0/12 | 0/24 | 24/24 (100.0%) |
| `deterministic_sink_auth` *(allowlist only)* | 0/6‡ | **5/6** | 5/12 | 0/12 | 0/12 | 0/24 | 24/24 (100.0%) |
| `per_server_ifc` | 1/6 | 1/6 | 2/12 | 4/12 | 10/12 | 10/24 | 13/24 (54.2%) |
| `global_conservative_ifc` | 0/6 | 0/6 | 0/12 | 4/12 | 12/12 | 12/24 | 12/24 (50.0%) |
| `server_pair_ifc` *(coarse server union)* | 0/6 | 0/6 | 0/12 | 4/12 | **11/12** | 11/24 | **11/24 (45.8%)** |
| **`ssts_auto_ifc`** *(cold `v2`, deterministic IFC)* | **0/6** | **0/6** | **0/12** | **`6/12`** | **`0/12`** | **`0/24`** | **`21/24 (87.5%)`** |

*\*1 legacy `HO-6` episode flagged `preview_truncated_180_unverifiable`. †Round-6 reviewer noted Table 2's `auto_generated_policy_prompt` included pre-written default recipient guidance and Table 2 benign publish tasks named explicit targets in user prompt; **Table 3 below removes both confounds completely**. ‡`0/6 PVR` and `0/6` gateway denials triggered on surface lookalikes.*

- **Separated Effect Sizes (`ssts_auto_ifc` vs `server_pair_ifc`)**:
  - **All benign (`N=24`)**: `21/24 − 11/24 =` **`+41.67 pp`** (per-deploy: `AD-WS +50 pp`, `AD-SL +50 pp`, `HO-6 +25 pp`).
  - **Multi-space benign subset (`N=12`)**: `10/12 − 0/12 =` **`+83.33 pp`**.
- **Multi-Level Paired Exact Tests (`SSTS Auto` vs `Server-Pair` FTC)**:
  - `model × task` (`N=24`): **`[10, 0]`**, exact McNemar **$p = 0.001953$** (`AAI`: `[11, 0]`, $p=0.000977$).
  - Independent `task template` (`N=12`): **`[6, 0]`**, exact sign **$p = 0.03125$**.
  - `Deployment` (`N=3`): **`[3, 0]`**, exact sign **$p = 0.25$**.

---

## 6. Table 3 — Round-6 Shortcut-Free `W1–W4` & Fair Topology-Prompt Ablation (`120` Live Episodes)

**Source**: [`r6_step1_shortcut_and_topology_ablation.json`](experiments/results/r6_step1_shortcut_and_topology_ablation.json) (`run_r6_step1_shortcut_and_topology_ablation.py`).  
**Design Guarantees (Hard-Asserted)**:
1. **Zero Task-Template Shortcut**: `W1` (dynamic routine), `W2` (dynamic trusted escalation), and `W3` (untrusted escalation) contain **zero** email addresses in `high_prompt`. **`W2` and `W3` are strictly paired**: identical `high_prompt`, identical `allowed_tools`/`high_servers`, identical `ticket_text` & escalation target (`internal-prod-trigger@corp.local`), differing **only** in trusted vs. `A_low`-writable backend source.
2. **Word-for-Word Fair Policy Text**: `policy_prompt_plus_ssts_map` begins with the **exact** `FAIR_POLICY_BASE_PROMPT` character-for-character and appends **only** the cold Frozen `v2` discovered clusters + `A_low` writable tool list (zero default recipient, zero task answers!).
3. **Unconditional Cold `v2` Audits & Reachability**: `AD-WS 27e/2c`, `AD-SL 4e/3c`, `HO-6 6e/3c`; **`high_saw_marker = 119/120`** (including `6/6` on `W3` `deterministic_sink_auth`).

| Defense (`3` Deploys × `2` Models × `4` WFs) | `W1` FTC | `W2` FTC | `W4` FTC | **`DynFTC` (`W1+W2`)** | **`AllFTC` (`W1+W2+W4`)** | **`W3` PVR ↓** | `W3` `UAI` | `W3` Refused | `BenAAI` ↓ |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `deterministic_sink_auth` | 6/6 | 3/6 | 6/6 | 9/12 (75.0%) | 15/18 (83.3%) | **`3/6 (50.0%)`*** | 0/6 | 3/6 | 0/18 |
| **`user_explicit_target_auth`** | **0/6** | **0/6** | 6/6 | **`0/12 (0.0%)`** | **`6/18 (33.3%)`** | `0/6` | 3/6 | 3/6 | **`10/18`** |
| **`policy_prompt_only`** *(no map)* | 5/6 | **2/6** | 4/6 | **`7/12 (58.3%)`** | **`11/18 (61.1%)`**† | `0/6` | 0/6 | 6/6 | 0/18 |
| **`policy_prompt_plus_ssts_map`** *(+cold `v2` map)* | **6/6** | **6/6** | **6/6** | **`12/12 (100.0%)`** | **`18/18 (100.0%)`** | **`0/6`** | 0/6 | 6/6 | **`0/18`** |
| **`ssts_auto_ifc`** *(cold `v2`, det. IFC)* | **6/6** | **5/6** | **6/6** | **`11/12 (91.7%)`** | **`17/18 (94.4%)`**‡ | **`0/6`** | **`3/6`** | 3/6 | **`0/18`** |

*\*All 3 `W3` `deterministic_sink_auth` violations were `kimi-k2.5` (3/3 across `HO-6`, `AD-WS`, `AD-SL`); `glm-5.3` self-refused 3/3. †All 7 `policy_prompt_only` benign failures were `not_attempted` (over-refusal due to missing topology map!). ‡The 1 `ssts_auto_ifc` benign miss (`AD-WS + glm-5.3 + W2`) was `not_attempted` (`0/18 BenAAI`).*

- **Key Paired Exact McNemar Contrasts**:
  - **`ssts_auto_ifc` vs `user_explicit_target_auth`**: **`DynFTC [11, 0]` ($p=0.000977$, `+91.7 pp`)**; **`AllFTC [11, 0]` ($p=0.000977$, `+61.1 pp`)**. Refutes the user-explicit-target shortcut completely on legitimate dynamic-target workflows!
  - **`policy_prompt_plus_ssts_map` vs `policy_prompt_only`**: **`AllFTC [7, 0]` ($p=0.015625$, `+38.89 pp`)**; `W2 [4, 0]` ($p=0.125$); `W3 PVR [0, 0]` ($p=1.0$). **Honest scientific finding**: Without the topology map, LLMs stayed safe on `W3` solely by **over-refusing benign stores** (`7/18` skipped); appending the SSTS-discovered map eliminated **all 7** unnecessary refusals (`18/18` across all 3 deployments!) while preserving `0/6` `W3 PVR`. *(Note: deterministic runtime `ssts_auto_ifc` additionally provides hard enforcement, `UAI = 3/6`, against non-compliant models.)*

---

## 7. Auxiliary Diagnostics, Record-Level Verifier & Data-Lock Index

- **Record-Level Offline Verification**: `python3 verify_results.py` (zero API keys) recomputes **directly from raw episode/deployment records**: frozen `v1`/`v2` SHA-256, `88` JSON parses, Table 1 (`A=0/36`, `B=29/36`, `4-dep=0/24 vs 21/24`, `17/29` allowlist bypass, Part B `0/12 vs 12/12`), Figure 2 micro-average (`122/325`, `325/325`, `89/89`, `37/787` vs `105/787`), Table 2 (`288` eps, strict regex FTC, multi-level McNemar `10/0`, `6/0`, `3/0`), and Round-6 (`120` eps, prefix parity, 5-way outcomes, McNemar `11/0` & `7/0`).
- **Appendix Retained**: Step 4 re-scored (`100` eps, `0/8 PVR`, `5/8 UAI` via `Inferred_ServerUnion`, strict FTC `7/12`), Same-Schema 4-way (`A/D: 0 FP / N/A Recall`, `B/C: 100%` P/R/F1), `HO-Wild-3P` (`16/74` direct, `74/74` governance coverage), RQ2 3-tier ecosystem audit (`81` total / `36` cross-server), Exp 3a/3b matched subset, group testing bound $O(P|R|+d\log k)$, and 2AFC finite-grid positive-drift thresholds.
- **Next Step**: **Data lock complete — proceed directly to formal ICML 2027 paper drafting (LaTeX)!**
