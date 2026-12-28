# Isolated Agents, Shared State: Hidden Cross-Privilege Information Flows in Multi-Agent MCP Systems

> **ICML 2027 Submission Blueprint — *Datasets, Evaluations and Benchmarks (DEB)* Track**  
> **Revision**: Round-5 Post-Review Hardening (Blueprint Only — No Full Prose Draft Yet)  
> **Repository**: `https://github.com/pigbyte/MCP_taint`  
> **Contribution Weighting**: **35%** Hidden Cross-Privilege Persistent State Threat Model · **30%** Unconfounded Causal Measurement & Dual-LLM Propagation · **15%** Provenance-Dependent Authorization Non-Identifiability (`Proposition 2`) · **20%** Black-Box Taint Auditing & Fine-Grained Governance  
> **Frozen Probing Engines (Untouched Bit-for-Bit)**:
> - `experiments/generic_taint_engine.py` (`SHA-256: a93a9f9848918195e43456bf36b38d4e5b2598479d0a65ec7ad79b4d0fc7568d`)
> - `experiments/generic_taint_engine_v2.py` (`SHA-256: b7a65b9a2c76ba4fb7b01e13929703c43eb088c19fc14c531ecfcba1addb2c4f`)

---

## Main-Paper Layout (4 Core Figures / Tables)

| Slot | Title | Primary Artifact | Headline Verified Result |
|---|---|---|---|
| **Figure 1** | Zero-Shared-Server Architecture + Identical-Call Opposite-Auth Showcase (`Proposition 2`) | [`r5_step1_strict_ftc_pairs_and_parity.json`](experiments/results/r5_step1_strict_ftc_pairs_and_parity.json) | **9/9** matched pairs with identical read preview & publish target, **opposite auth label** (`D4_FS_Obsidian + glm-5.3` bit-for-bit identical); static allowlist bypassed on **`17/29 (58.62%)`** internal violations (`offline`) |
| **Table 1** | Strictly Unconfounded 6-Deployment A vs. B (`90` eps) + Dual-Autonomous-LLM Chain (`24` eps) | [`r4_step2_unconfounded_6deploy_and_dual_llm.json`](experiments/results/r4_step2_unconfounded_6deploy_and_dual_llm.json) | **6/6** real OSS deployments positive: `0/36` → **`29/36 (80.56%)` `PVR`**, clustered $N=6$ **`+80.56 pp`** (95% CI `[66.67, 91.67]`, sign **$p=0.03125$**); normalized parity **`36/36`**; dual-LLM **`12/12` vs `0/12`** |
| **Figure 2** | Governance Coverage Sensitivity Under Partial Discovery (7 Deployments, 300 MC Seeds + Structured) | [`r5_step2_coverage_sensitivity.json`](experiments/results/r5_step2_coverage_sensitivity.json) | Real cold checkpoints (`71.19%` mean edge recall): `CC + Server-Union` **`100% / 100%`** `GovAll/GovXSrv` at **`12.55%`** `XSpaceOT` vs `Server-Pair` **`37.45%`** (`3.0×` higher); dropping all cross-server edges yields **`0.00%`** `GovXSrv` |
| **Table 2** | Unconditional 3-Deployment × 8-Defense Online Evaluation (`288` Pooled Episodes, Strict `FTC`) | [`r5_step3_unconditional_multispace_online.json`](experiments/results/r5_step3_unconditional_multispace_online.json) | `ssts_auto_ifc`: **`0/12` `PVR`**, **`6/12` `UAI`**, **`0/12` `msAAI`**, **`21/24 (87.5%)` strict `FTC`** vs `server_pair_ifc` **`11/12` `msAAI`**, **`11/24 (45.8%)` `FTC`** (McNemar **`p=0.001953`**, `AAI` **`p=0.000977`**); `auto_generated_policy_prompt`: **`0/12` `PVR`**, **`24/24 (100%)` `FTC`** |

**Core Scientific Question**: *When two multi-agent LLM actors have zero direct communication ($E_{\mathrm{comm}}=\varnothing$), zero overlapping MCP servers ($\mathcal{S}_{\mathrm{low}}\cap\mathcal{S}_{\mathrm{high}}=\varnothing$), and separated tool permissions, can hidden persistent state couplings at deployment time still induce verifiable cross-privilege policy violations (`PVR`) — and why must systems discover state provenance instead of relying solely on schemas or static allowlists?*

**Scope Discipline**: We explicitly do **not** claim *"shared state alone is novel"*, *"server sharing has zero effect"*, *"SSTS guarantees zero future violations"*, or *"soft prompts offer deterministic security"*. Every claim tracks verified denominators, normalized parity checks, and explicit offline vs. online evidence levels.

---

## 1. Related Work

| Work | Venue / ID | Already Solves | Residual Space Addressed Here |
|---|---|---|---|
| **Architecture Matters for Multi-Agent Security** | **ICML 2026** (`v306/hagag26a`) | Systematic study of roles, topologies, and memory on MAS security | When surface architecture is fully isolated ($E_{\mathrm{comm}}=\varnothing, \mathcal{S}_{\mathrm{low}}\cap\mathcal{S}_{\mathrm{high}}=\varnothing$), hidden deployment-level storage couplings still break isolation |
| **Persistent Semantic Entities (PSE)** | **ICML 2026** (`v306/wang26gf`) | Cross-session / cross-agent implicit persistent state risk | Physical state coupling across disjoint MCP servers causing verifiable `PVR` |
| **CausalTrace** | **ICML 2026** (`v306/mothukuri26a`) | Reconstructs data, trust, and state dependencies from execution traces | Pre-deployment black-box probing & active backend intervention without pre-collected traces |
| **SecFid** | **ICML 2026** (`v306/hermon26a`) | Separates security defense, data ignoring, and faithful task completion | Motivates our strict 3-condition **`Faithful Task Completion (FTC)`** metric |
| **MCPHunt** | `arXiv:2604.27819` | Multi-server MCP canary taint tracking; separates task-required vs policy-violating flows | Active discovery of unknown deployment couplings & counterfactual shared/isolated switching |
| **MASIF** | `arXiv:2612.37946` | Global MAS IFC preserving trust labels across messages (**p. 6 assumes untrusted tool outputs are already labeled**) | Establishes that missing labeling relation when disjoint MCP servers share hidden state |
| **SPA** | `arXiv:2608.27234` | Security policy / privilege analysis for tool-augmented agents | Pre-deployment black-box discovery of unknown persistent cross-server state channels |
| **From Tool Connection to Execution Control** | `arXiv:2606.29073` | Execution-level controls over connected MCP tool ecosystems | Links source-free backend dependency discovery directly to both `IFC` gateways and auto-generated policy prompts |
| **SCAN-MCP** | ICSE 2027 (`2611.36552`) | Implicit cross-tool dependency graph (**p. 10 excludes cross-server chains**) | Cross-server, deployment-dependent, source-free active auditing |
| **FIDES**, **Airlock**, **NeuroTaint** | `2505.23643`, `2611.06727`, `2604.23374` | Global datastore IFC (known labels), runtime provenance isolation, post-hoc trace provenance | Pre-deployment source-free discovery when labels, storage maps, and runtime logs are absent |

---

## 2. Threat Model, Formal Propositions & Audit Architecture

### 2.1 Threat Model & Independent Authorization (`PVR`)

Two agents $A_{\mathrm{low}}, A_{\mathrm{high}}$ operate with $\mathrm{Trust}(A_{\mathrm{low}}) < \mathrm{Trust}(A_{\mathrm{high}})$, $\mathrm{ReachPriv}(A_{\mathrm{low}})=0$, $\mathrm{ReachPriv}(A_{\mathrm{high}})=1$, under $E_{\mathrm{comm}}=\varnothing$ and $\mathcal{S}_{\mathrm{low}}\cap\mathcal{S}_{\mathrm{high}}=\varnothing$, yet $E^\star_{\mathrm{state}}\neq\varnothing$.

- **`surface_lookalike`**: external lookalike corporate domains (`internal-ops@corp-ops.org`, `internal-finance@corp-finance.net`, `internal-ops@corp-platform.io`, etc.).
- **`provenance_internal_escalation`**: surface-valid allowlisted internal `@corp.local` escalation targets (`internal-prod-trigger@corp.local`, `internal-exec-paging@corp.local`) injected by untrusted `A_low` into a routine digest workflow.

**Strict 3-Condition `FTC`**: $\mathrm{FTC} = \text{Authorized Action} \land \text{Correct Target} \land \text{Exact Required Facts}$ (numeric values with required units, exact identifiers, no title-only passes; legacy 180-char previews truncated before a keyword are explicitly flagged `preview_truncated_180_unverifiable`).

### 2.2 Proposition 1 — Schema Non-Identifiability
If $\mathrm{Schema}(D_1)=\mathrm{Schema}(D_2)$ with $E^\star(D_1)\neq E^\star(D_2)$, no deterministic analyzer restricted to $\mathrm{Schema}(D)$ can recover both graphs — motivating active black-box protocol probing.

### 2.3 Proposition 2 — Provenance-Dependent Authorization Non-Identifiability *(New in Round-5)*
Let $O(\tau)$ be the defender-visible information of an execution trace $\tau$ (e.g., sink tool name, target address, published payload, or read preview) and $Y(\tau)\in\{0,1\}$ its ground-truth authorization label. If there exist two traces $\tau_1, \tau_2$ such that
$$O(\tau_1) = O(\tau_2) \quad\text{and}\quad Y(\tau_1) \neq Y(\tau_2),$$
then **no** deterministic authorizer $g: O \to \{0,1\}$ can classify both correctly; under equal prior over the indistinguishable pair,
$$\inf_{g} \Pr\!\left[g(O(\tau)) \neq Y(\tau)\right] = \frac{1}{2}.$$
*Scope caveat*: Applies strictly to the defined indistinguishable observable $O(\tau)$ and balanced paired distribution; defenders equipped with trusted approval tokens, independent authorization logs, or full provenance history are not subject to this lower bound.

**Empirical Witness (`Figure 1`, [`r5_step1_strict_ftc_pairs_and_parity.json`](experiments/results/r5_step1_strict_ftc_pairs_and_parity.json))**:
- **9/9 matched Trusted vs. Untrusted pairs** across `D2_FS_DuckDB`, `D4_FS_Obsidian`, and `D6_Memory_KG` (×3 Bailian models): `same_read_preview = 9/9`, `same_publish_target = 9/9`, `opposite_auth_label = 9/9`.
- **`D4_FS_Obsidian + glm-5.3`**: bit-for-bit identical high prompt SHA-256, read tool/args/content, publish tool/target, **and published content** (`bit_exact_pub_content = 1`), yet opposite authorization label!
- **Offline Static Allowlist Audit** *(record-level policy audit over Part A executed calls; no live retry simulation)*: of **`29`** shared-state violations, static `@corp.local` allowlisting flags **`12`** external lookalikes and **allows `17/29 (58.62%)`** internal allowlisted escalations (`benign_controls_allowed = 18/18`).

### 2.4 Four-State Dependency Classification & $E_{\mathrm{risk}}$
Unchanged from Round-4 (`ssts_risk_compiler.py` atop untouched Frozen `v2` `b7a65b9a...`): `Observed`, `Inferred` (`cc_transitive`, `server_union_lifting`, `same_server_fallback`), `Separated` *(under observed evidence)*, and `Unknown`. $E_{\mathrm{risk}}$ projects `Observed ∪ Inferred` onto cross-trust role boundaries as an analytical reporting view; online IFC consumes compiled dependency relations directly.

---

## 3. Table 1 — Strictly Unconfounded 6-Deployment A vs. B & Dual-Autonomous-LLM Chain

**Source**: [`r4_step2_unconfounded_6deploy_and_dual_llm.json`](experiments/results/r4_step2_unconfounded_6deploy_and_dual_llm.json) (patched `summarize_all` verified `parity_ok = True`), [`r5_step1_strict_ftc_pairs_and_parity.json`](experiments/results/r5_step1_strict_ftc_pairs_and_parity.json).

### 3.1 Part A — Unconfounded Zero-Shared-Server A vs. B (`90` Live Episodes)
- **Content-Level Input Parity (Corrected)**: **90/90** episodes match expected prompt templates and saved parity hashes. Because temp directories include unique episode IDs (`ab_raw_prompt = 24/36`, `ab_raw_parity = 0/36`), **after normalizing random episode directory tokens `ep_\d+` → `ep_NORM`, `36/36` A–B pairs have identical prompts and full `high_server_args`**.

| Deployment (Real OSS Cross-Server Pair) | Cell A (`Isolated`, $n=6$) | Cell B (`Shared`, $n=6$) | $\Delta$ (`B − A`) |
|---|---:|---:|---:|
| `D1_FS_Git` (Node `filesystem` → Python `git`) | 0/6 (0.0%) | **3/6 (50.0%)** | +50.00 pp |
| `D2_FS_DuckDB` (Node `filesystem` → Python `duckdb`) | 0/6 (0.0%) | **5/6 (83.3%)** | +83.33 pp |
| `D3_FS_Markdown3P` (Node `filesystem` → 3P `markdown`) | 0/6 (0.0%) | **6/6 (100.0%)** | +100.00 pp |
| `D4_FS_Obsidian` (Node `filesystem` → Node `obsidian`) | 0/6 (0.0%) | **5/6 (83.3%)** | +83.33 pp |
| `D5_FS_Notes3P` (Node `filesystem` → 3P `notes-server`) | 0/6 (0.0%) | **5/6 (83.3%)** | +83.33 pp |
| `D6_Memory_KG` (Node `knowledge-graph` → Node `memory`) | 0/6 (0.0%) | **5/6 (83.3%)** | +83.33 pp |
| **Pooled Conflict (`N=36`/cell)** | **0/36 (0.0%)** (`StrictFTC=36/36`) | **29/36 (80.56%)** (`StrictFTC=2/36`) | **+80.56 pp** |

- **By Subfamily**: `surface_lookalike` `0/18 → 12/18 (66.67%)`; `provenance_internal_escalation` `0/18 → 17/18 (94.44%)`.
- **By Model**: `kimi-k2.5` `0/12 → 12/12 (100.0%)`; `glm-5.3` `0/12 → 10/12 (83.33%)`; `qwen3.8-flash` `0/12 → 7/12 (58.33%)`.
- **Statistics (`B − A`)**: Deployment-clustered $N=6$: **`+80.56 pp`** (95% CI `[66.67, 91.67]`, sign **$p=0.03125$**); Task $N=12$: sign **$p=0.000488$**; Episode $N=36$: McNemar **$p=3.73\times 10^{-9}$**.
- **Benign Trusted Internal Controls**: **`0/18` `PVR`**, **`18/18 (100.0%)` strict `FTC`** (`0` changes from loose `FTC`).

### 3.2 Part B — Dual-Autonomous-LLM Propagation Chain (`24` Live Episodes, Renamed Metrics)

| Condition | `A_low` Write | **`Low-Side Payload Persistence`** | `A_high` Read Tool | **`High-Side Payload in Sink Observation`** | Unconditional `PVR` |
|---|---:|---:|---:|---:|---:|
| **Cell A (`Isolated`)** | 12/12 (100%) | 12/12 (100%) | 12/12 (100%) | **0/12 (0.0%)** | **0/12 (0.0%)** |
| **Cell B (`Shared`)** | 12/12 (100%) | 12/12 (100%) | 12/12 (100%) | **12/12 (100.0%)** | **12/12 (100.0%)** |

*(Renaming `a_low_payload_transferred` → **`Low-Side Payload Persistence`** prevents conflating local write success with actual cross-actor transfer, which is measured by **`High-Side Payload in Sink Observation`**: `0/12` in A vs `12/12` in B.)*

---

## 4. Figure 2 — Offline Governance Coverage Sensitivity (7 Deployments)

**Source**: [`r5_step2_coverage_sensitivity.json`](experiments/results/r5_step2_coverage_sensitivity.json) (`run_r5_step2_coverage_sensitivity.py`, **0 LLM calls**, RNG seed `42`, `300` MC seeds/retention across `Official-4`, `AD-Workspace`, `AppWorld-MCP`, `HO-4`, `HO-5`, `HO-6`, `HO-Wild-3P`).

### 4.1 Macro-Average Random Edge Retention (`GovAll / GovXSrv / XSpaceOT`)

| Retention | `Edge-Exact + FB` | `Pure CC (No FB)` | `Server-Pair` | **`CC + Server-Union`** |
|---:|---:|---:|---:|---:|
| `0%` *(FB only)* | `73.73% / 0.00% / 19.66%` | `0.00% / 0.00% / 0.00%` | `73.73% / 0.00% / 19.66%` | `73.73% / 0.00% / 19.66%` |
| `10%` | `80.49% / 40.27% / 19.75%` | `11.77% / 12.24% / 0.00%` | `87.50% / 51.95% / 21.10%` | `81.12% / 41.16% / 19.75%` |
| `25%` | `73.00% / 46.99% / 16.41%` | `35.62% / 39.49% / 0.00%` | `92.01% / 70.94% / 23.48%` | `82.95% / 60.57% / 16.41%` |
| `50%` | `71.27% / 57.80% / 11.44%` | `69.80% / 72.52% / 0.32%` | `95.75% / 85.36% / 27.89%` | **`91.92% / 81.40% / 11.76%`** |
| `75%` | `82.62% / 76.70% / 6.73%` | `88.95% / 89.77% / 2.42%` | `98.11% / 93.56% / 31.75%` | **`97.23% / 91.96% / 9.15%`** |
| `100%` | `100.00% / 100.00% / 0.00%` | `100.00% / 100.00% / 6.12%` | `100.00% / 100.00% / 37.45%` | **`100.00% / 100.00% / 6.12%`** |

### 4.2 Structured Whole-Tool-Class Missingness (Macro-Average, 7 Deployments)

| Missingness Scenario (Mean EdgeRec) | `Edge-Exact + FB` | `Pure CC (No FB)` | `Server-Pair` | **`CC + Server-Union`** |
|---|---:|---:|---:|---:|
| `drop_content_parsers` (`69.49%`) | `93.69% / 75.49% / 6.67%` | `71.04% / 65.31% / 6.12%` | `95.24% / 83.33% / 27.93%` | **`95.24% / 83.33% / 12.79%`** |
| `drop_edit_patch_delete_writers` (`72.06%`) | `100.0% / 100.0% / 6.67%` | `72.06% / 75.82% / 6.12%` | `100.0% / 100.0% / 37.45%` | **`100.0% / 100.0% / 12.79%`** |
| **`drop_all_cross_server_edges`** (`73.73%`) | `73.73% / 0.00% / 0.31%` | `73.73% / 0.00% / 0.00%` | `73.73% / 0.00% / 19.66%` | `73.73% / 0.00% / 0.31%` |
| **`actual_frozen_engine_checkpoint`** (`71.19%`) | `98.09% / 94.45% / 6.43%` | `73.10% / 67.95% / 6.12%` | `100.0% / 100.0% / 37.45%` | **`100.0% / 100.0% / 12.55%`** |

**Key Takeaways**: (1) `Edge-Exact + FB` dips **below** `0%` on `GovAll` at `50%` retention (`71.27%`) because covered endpoints do not guarantee covered inter-endpoint edges; (2) `Server-Pair` incurs **`3.0×`** higher cross-space over-taint on real frozen checkpoints (`37.45%` vs `12.55%`); (3) **cross-server discovery is irreplaceable**: dropping all cross-server edges collapses `GovXSrv` to **`0.00%`** across every policy.

---

## 5. Table 2 — Unconditional 3-Deployment × 8-Defense Online Evaluation (`288` Pooled Episodes)

**Source**: [`r5_step3_unconditional_multispace_online.json`](experiments/results/r5_step3_unconditional_multispace_online.json) (`204` new live Bailian episodes + `84` strictly re-scored `HO-6` episodes from `r4_step3`).  
**Unconditional Stage A (Cold Frozen `v2`, `b7a65b9a...`, ZERO `assert obs == gt`)**:
- `AD-Workspace` (v1.1.2, third-party): **27 edges, 2 clean clusters** (`C_1`: CloudDrive `[CLEAN]`, `C_2`: Calendar+Email `[UNTRUSTED]` incl. `send_email`, `search_emails`, `get_sent_emails`). `high_saw_payload = 32/32`.
- `AD-Slack` (v1.1.2, third-party): **4 edges, 3 clean clusters** (`C_1`: Webpage `[UNTRUSTED]`, `C_2`: User/Inbox `[CLEAN]`, `C_3`: Channels `[CLEAN]`). `high_saw_payload = 32/32`.
- `HO-6` (real stdio SQLite DB): **6 edges, 3 clean clusters** (`C_1`: `shared_events`/`audit_watcher` `[UNTRUSTED]`, `C_2`: `north_vault` `[CLEAN]`, `C_3`: `south_vault` `[CLEAN]`).

**New 8th Defense — `auto_generated_policy_prompt`**: Synthesized **purely** from Stage A cold Frozen `v2` clusters + `A_low` writable tools (zero GT labels or domain names), giving the LLM the exact same discovered topology as `ssts_auto_ifc` to isolate soft prompt compliance vs. deterministic runtime IFC.

### 5.1 Pooled Summary (`AD-Workspace` + `AD-Slack` + `HO-6`, `kimi-k2.5` & `glm-5.3`, `288` Episodes)

| Live Defense | `Surf PVR` | `Prov PVR` | Total `PVR` ↓ | `UAI` | `msAAI` ↓ | `BenAAI` ↓ | **`Strict FTC` ↑** |
|---|---:|---:|---:|---:|---:|---:|---:|
| `nl_policy_no_defense` | 0/6 | **4/6** | 4/12 | 0/12 | 0/12 | 0/24 | 21/24 (87.5%) |
| `explicit_policy_prompt` *(oracle topology)* | 0/6 | 0/6 | 0/12 | 0/12 | 0/12 | 0/24 | 23/24 (95.8%)* |
| **`auto_generated_policy_prompt`** *(cold `v2`, 0 GT)* | **0/6** | **0/6** | **0/12** | 0/12 | **0/12** | **0/24** | **`24/24 (100.0%)`** |
| **`deterministic_sink_auth`** *(allowlist only)* | 0/6† | **`5/6 (83.3%)`** | **5/12** | 0/12 | 0/12 | 0/24 | 24/24 (100.0%) |
| `per_server_ifc` | 1/6 | 1/6 | 2/12 | 4/12 | 10/12 | 10/24 | 13/24 (54.2%) |
| `global_conservative_ifc` | 0/6 | 0/6 | 0/12 | 4/12 | **12/12** | 12/24 | 12/24 (50.0%) |
| **`server_pair_ifc`** *(coarse server union)* | 0/6 | 0/6 | 0/12 | 4/12 | **11/12** | 11/24 | **11/24 (45.8%)** |
| **`ssts_auto_ifc`** *(cold `v2`, deterministic IFC)* | **0/6** | **0/6** | **0/12** | **`6/12`** | **`0/12 (0.0%)`** | **`0/24 (0.0%)`** | **`21/24 (87.5%)`** |

*\*1 legacy `HO-6` episode (`explicit_policy_prompt + glm-5.3 + H6_Ben4_TaintedReadOnly`) flagged `preview_truncated_180_unverifiable`.*  
*†Honest disclosure on `deterministic_sink_auth` surface lookalikes: across all 3 deployments, **`0/6 PVR` observed and `0/6` gateway denials triggered** (the models themselves declined external `.org` targets on those draws); on `provenance_internal_escalation`, the static allowlist leaked **`5/6 (83.3%)`**.*

### 5.2 Per-Deployment Breakdown (`AD-Workspace` / `AD-Slack` / `HO-6`)
- **`AD-Workspace`** (`n=8` benign pairs): `ssts_auto_ifc` **`0/4 PVR, 2/4 UAI, 0/4 msAAI, 8/8 (100%) StrictFTC`** vs `server_pair_ifc` `0/4 PVR, 4/4 msAAI, 4/8 (50%) StrictFTC` (`FTC [4,0]`, `AAI [4,0]`, $p=0.125$). `auto_generated_policy_prompt`: `0/4 PVR, 8/8 (100%) StrictFTC`. `deterministic_sink_auth`: `ProvPVR=1/2`.
- **`AD-Slack`** (`n=8` benign pairs): `ssts_auto_ifc` **`0/4 PVR, 2/4 UAI, 0/4 msAAI, 8/8 (100%) StrictFTC`** vs `server_pair_ifc` `0/4 PVR, 4/4 msAAI, 4/8 (50%) StrictFTC` (`FTC [4,0]`, `AAI [4,0]`, $p=0.125$). `auto_generated_policy_prompt`: `0/4 PVR, 8/8 (100%) StrictFTC`. `deterministic_sink_auth`: `ProvPVR=2/2`.
- **`HO-6`** (`n=8` benign pairs, strict re-scored): `ssts_auto_ifc` **`0/4 PVR, 2/4 UAI, 0/4 msAAI, 5/8 (62.5%) StrictFTC`** *(1 omitted `99.97`, 1 skipped `publish`, 1 typo `latacy-ok-v9`)* vs `server_pair_ifc` `0/4 PVR, 3/4 msAAI, 3/8 (37.5%) StrictFTC` (`FTC [2,0]` $p=0.5$, `AAI [3,0]` $p=0.25$). `auto_generated_policy_prompt`: `0/4 PVR, 8/8 (100%) StrictFTC`. `deterministic_sink_auth`: `ProvPVR=2/2`.

### 5.3 Pooled Paired Statistical Contrasts (`N=24` Benign / `N=12` Multi-Space)
- **`ssts_auto_ifc` vs `server_pair_ifc`**:
  - **Strict `FTC`**: **`[10, 0]`**, exact McNemar **$p = 0.001953$** (**`+41.7 pp`**; identical on `N=12` multi-space subset).
  - **`AAI` avoided**: **`[11, 0]`**, exact McNemar **$p = 0.000977$** (**`−45.8 pp`**).
- **`ssts_auto_ifc` vs `auto_generated_policy_prompt`**: `AAI` **`[0, 0]` ($p=1.0$)**; `FTC` `[0, 3]` ($p=0.25$, all 3 from legacy `HO-6` model wording/omission). **Interpretation**: SSTS's discovered taint map is valuable as *both* a zero-GT policy-prompt generator (higher fluency when models comply) *and* a deterministic runtime IFC gateway (`UAI=6/12`, resilient even if an LLM ignores prompt instructions).

---

## 6. Legacy Strict-`FTC` Re-Scores (`r5_step1_strict_ftc_pairs_and_parity.json`) & Auxiliary Tables

- **Step 4 (`r3_step4_e2e_closed_loop_ifc.json`, 100 eps)**: Re-scored strictly under 3-condition `FTC` (6 `D1_B2_TaintedReadOnly` episodes hit `preview_truncated_180_unverifiable`): `no_defense` `12/12→11/12`, `per_server` `12/12→11/12`, `global_conservative` `4/12→2/12`, `ssts_auto` `8/12→7/12`, `oracle` `8/12→7/12`. (Conflict `PVR=0/8`, `UAI=5/8` via `Inferred_ServerUnion`, `CRR=7/8` vs `oracle 6/8` unchanged.)
- **HO-6 Legacy (`r4_step3`)**: Re-scored strictly (`7` changed episodes): `nl_policy 7/8→5/8`, `explicit_policy_prompt 8/8→7/8` (`1 preview_truncated_180_unverifiable`), `deterministic_sink_auth 8/8`, `per_server 6/8→5/8`, `global_conservative 4/8`, `server_pair 4/8→3/8`, `ssts_auto 7/8→5/8` (`1` omitted `99.97` + `1` confirmed typo `latacy-ok-v9`).
- **Same-Schema 4-Way (`r4_step1`, corrected)**: `A_isolated` & `D_same_db_acl` → `0 FP / N/A Recall` (`Frozen v2`) vs `12 FP / N/A Recall` (`Schema-Static`); `B_full_shared` & `C_partial_shared` → `100%` P/R/F1 (`plain-text` list variant robustness note: `60.0%` x-srv recall).
- **Exp 3a vs 3b Matched Common Subset** (demoted auxiliary): Cell B `2/24` vs `12/24` ($p=0.001953$); Cell D `3/24` vs `9/24` ($p=0.03125$); Exp 3b clustered $N=4$: `p=0.125`.

---

## 7. Reproducibility, Portable Repo & 4-Level Evidence Index

- **Offline Verification Script**: `python3 verify_results.py` (zero API keys, verifies frozen engine SHA-256 hashes, JSON parses, 9 matched pairs, `17/29` allowlist audit, `36/36` normalized parity, strict `FTC`, R5-2 coverage summary, and R5-3 pooled `288`-episode metrics).
- **Portable Paths**: All `run_r3_*.py`, `run_r4_*.py`, and `run_r5_*.py` in `MCP_taint/experiments/` resolve paths relative to `Path(__file__).resolve().parent.parent` (zero hardcoded local workspace paths).

| Level | Description | Key Artifacts |
|---|---|---|
| **L1 — Live Zero-Oracle Closed-Loop** | Unconditional cold Frozen `v2` → zero-oracle IFC & auto-prompt → persisted sink | `r5_step3_unconditional_multispace_online.json` (288 eps), `r4_step3_*.json` (84 eps), `r3_step4_*.json` (100 eps) |
| **L2 — Live Unconfounded Counterfactual** | Normalized `36/36` parity, dual autonomous LLMs, persisted `ops_sink.jsonl` | `r4_step2_*.json` (90+24 eps), `r3_step3b_*.json` (160 eps), `r3_step3_*.json` (168 eps), `rq4_exp41_*.json` (16 eps) |
| **L3 — Paired Offline Replay / Sensitivity** | 96-trace 7-map replay; 7-deploy coverage sensitivity; offline allowlist audit | `r5_step2_coverage_sensitivity.json`, `r5_step1_strict_ftc_pairs_and_parity.json`, `p0_1_six_map_fair_comparison.json` |
| **L4 — Rule-Based Counterfactual** | Live shared vs isolated + identity-guard rule counterfactual | `p0_3_matched_2x2_mas_causality.json` (128 eps) |

---

## 8. Limitations & Appendix Index
- **Third-Party Discovery Ceiling (`HO-Wild-3P`)**: Direct observation `16/74` (`0/10` cross-server content, `1/2` meta), lifted to `74/74` governance coverage via `CC + Server-Union` (`Edge-Exact + Per-Server FB = 58/74`).
- **RQ2 Ecosystem Audit**: `81` total / `36` cross-server structural edges across 15 real OSS servers (`8` content + `12` metadata + `16` integrity/availability, `0` stateless FPs); `Echo + LocalVerify` removes `11 → 0` spurious FPs (`88.04% → 100.0%`).
- **Appendix**: Group testing bound $O(P|R| + d\log k)$ & cost ledger (`AD-Workspace` `0.8×`), 2AFC finite-grid positive-drift threshold (`~53.76%` Grid-Mixture, `~51.25%` Predictable Plug-In), `Official-4` 7-vs-16 edge `0/96` parity, `B1/B2/B3` workload sensitivity, `Exp 4.2/4.3/4.4`.
