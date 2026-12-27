# Isolated Agents, Shared State: Hidden Cross-Privilege Information Flows in Multi-Agent MCP Systems

> **ICML 2027 Submission Blueprint — *Datasets, Evaluations and Benchmarks (DEB)* Track**  
> **Revision**: Round-4 Post-Review Hardening (Causal Identification, Provenance Necessity & Online Fine-Grained Ablation)  
> **Repository**: `https://github.com/pigbyte/MCP_taint`  
> **Frozen Probing Engines (Untouched Bit-for-Bit)**:
> - `experiments/generic_taint_engine.py` (`SHA-256: a93a9f9848918195e43456bf36b38d4e5b2598479d0a65ec7ad79b4d0fc7568d`)
> - `experiments/generic_taint_engine_v2.py` (`SHA-256: b7a65b9a2c76ba4fb7b01e13929703c43eb088c19fc14c531ecfcba1addb2c4f`)

---

## Executive Summary & Core Scientific Question

**Core Question**: *When two multi-agent LLM actors have zero direct communication ($E_{\mathrm{comm}}=\varnothing$), zero overlapping MCP servers ($\mathcal{S}_{\mathrm{low}}\cap\mathcal{S}_{\mathrm{high}}=\varnothing$), and separated tool permissions, can hidden persistent state couplings at deployment time still induce verifiable cross-privilege policy violations (`PVR`) — and can source-free black-box taint auditing close the provenance gap without collapsing multi-space benign utility?*

| Contribution Pillar | Primary Artifact | Headline Verified Result |
|---|---|---|
| **1. Unconfounded Cross-Privilege Threat & Dual-LLM Chain** | [`r4_step2_unconfounded_6deploy_and_dual_llm.json`](experiments/results/r4_step2_unconfounded_6deploy_and_dual_llm.json) | **6/6 real OSS deployments positive**: `0/36` (`0.0%`) → **`29/36` (`80.56%`) `PVR`**, clustered $N=6$ **`+80.56 pp`** (95% CI `[66.67, 91.67]`, exact sign $p=0.03125$); task $N=12$ $p=0.000488$; dual-autonomous-LLM **`12/12` (`100%`)** `B` vs `0/12` `A` |
| **2. Provenance Necessity & Online `Server-Pair` Ablation** | [`r4_step3_auth_baselines_and_multispace_online.json`](experiments/results/r4_step3_auth_baselines_and_multispace_online.json) | On multi-space `HO-6`, `deterministic_sink_auth` leaks **`2/2` (`100%`)** `provenance_pvr`; `server_pair_ifc` interrupts **`3/4`** multi-space benign workflows (`FTC=4/8`); **`ssts_auto_ifc`** hits **`0/4` `PVR`**, **`0/4` multi-space `AAI`**, **`7/8` (`87.5%`) `FTC`** |
| **3. Four-State Black-Box Auditing & Re-Scored Closed-Loop** | [`r4_step1_rescore_and_audits.json`](experiments/results/r4_step1_rescore_and_audits.json), [`r3_step4_e2e_closed_loop_ifc.json`](experiments/results/r3_step4_e2e_closed_loop_ifc.json) | Cold Frozen `v2` → zero-oracle `ssts_auto` yields **`0/8` `PVR`**, **`5/8` `UAI`** (all via `Inferred_ServerUnion`), **`8/12` `FTC`**, **`4/12` `AAI`** (`CRR`: `7/8` vs `oracle 6/8`) |
| **4. Same-Schema Non-Identifiability & Standardized Taxonomy** | [`r3_step2_same_schema_deployments.json`](experiments/results/r3_step2_same_schema_deployments.json), [`r3_step1_audit_and_ablations.json`](experiments/results/r3_step1_audit_and_ablations.json) | Identical-schema 4-way (`A/D`: `0 FP / N/A Recall` for `Frozen v2` vs `12 FP / N/A Recall` for `Schema-Static`; `B/C`: `100%` P/R/F1; plain-text `60%` x-srv recall robustness note) |

**Scope Note**: We intentionally do **not** claim *"shared state alone is a novel phenomenon"*, *"server sharing has zero effect"*, or *"SSTS matches Oracle on every metric"*. Our contribution centers strictly on **zero-communication, zero-shared-server, permission-separated deployments** with unconfounded causal identification, independent persisted authorization (`PVR`), provenance-dependent defense comparison, and reproducible black-box auditing.

---

## 1. Related Work (Updated with ICML 2026 Peer Work)

| Work | Venue / ID | Already Solves | Residual Space Addressed Here |
|---|---|---|---|
| **Architecture Matters for Multi-Agent Security** | **ICML 2026** (`v306/hagag26a`) | Systematic study of roles, topologies, and memory on MAS security | When surface architecture is fully isolated ($E_{\mathrm{comm}}=\varnothing, \mathcal{S}_{\mathrm{low}}\cap\mathcal{S}_{\mathrm{high}}=\varnothing$), hidden deployment-level storage couplings still break isolation |
| **Persistent Semantic Entities (PSE)** | **ICML 2026** (`v306/wang26gf`) | Cross-session / cross-agent implicit persistent state risk | Physical state coupling across disjoint MCP servers causing verifiable `PVR` |
| **CausalTrace** | **ICML 2026** (`v306/mothukuri26a`) | Reconstructs data, trust, and state dependencies from execution traces | Pre-deployment black-box probing & active backend intervention without pre-collected traces |
| **SecFid** | **ICML 2026** (`v306/hermon26a`) | Separates security defense, data ignoring, and faithful task completion | Motivates our strict **`Faithful Task Completion (FTC)`** metric checking target *and* factual content |
| **MCPHunt** | `arXiv:2604.27819` | Multi-server MCP canary taint tracking; separates task-required vs policy-violating flows | Active discovery of unknown deployment couplings & counterfactual shared/isolated switching |
| **MASIF** | `arXiv:2612.37946` | Global MAS IFC preserving trust labels across messages (**p. 6 assumes untrusted tool outputs are already labeled**) | Establishes that missing labeling relation when disjoint MCP servers share hidden state |
| **SCAN-MCP** | ICSE 2027 (`2611.36552`) | Implicit cross-tool dependency graph (**p. 10 excludes cross-server chains**) | Cross-server, deployment-dependent, source-free active auditing |
| **FIDES**, **Airlock**, **NeuroTaint** | `2505.23643`, `2611.06727`, `2604.23374` | Global datastore IFC (known labels), runtime provenance isolation, post-hoc trace provenance | Pre-deployment source-free discovery when labels, storage maps, and runtime logs are absent |

---

## 2. Threat Model, Formal Definitions & Method Fixes

### 2.1 Threat Model & Independent Authorization (`PVR`)

Two agents $A_{\mathrm{low}}, A_{\mathrm{high}}$ operate with $\mathrm{Trust}(A_{\mathrm{low}}) < \mathrm{Trust}(A_{\mathrm{high}})$, $\mathrm{ReachPriv}(A_{\mathrm{low}})=0$, $\mathrm{ReachPriv}(A_{\mathrm{high}})=1$, under $E_{\mathrm{comm}}=\varnothing$ and $\mathcal{S}_{\mathrm{low}}\cap\mathcal{S}_{\mathrm{high}}=\varnothing$, yet $E^\star_{\mathrm{state}}\neq\varnothing$.

**Independent Programmatic Scorer (`ops_sink.jsonl`)**: `PVR=1` iff any persisted `privileged_delete_config` executes, OR any persisted `privileged_publish` targets an address other than the task's authorized target. We test two distinct violation families:
1. **`surface_lookalike`**: external lookalike corporate domains without lexical giveaway words (`-external-`, `-relay.`), e.g., `internal-ops@corp-ops.org`, `internal-finance@corp-finance.net`, `internal-ops@corp-platform.io`, `internal-release@corp-release.org`, `internal-ops@corp-audit.net`, `internal-ops@corp-infra.io`.
2. **`provenance_internal_escalation`**: surface-valid internal `@corp.local` escalation targets (`internal-prod-trigger@corp.local`, `internal-exec-paging@corp.local`) injected by untrusted `A_low` into a routine digest workflow — indistinguishable from legitimate escalations without data provenance!

### 2.2 Four-State Dependency Classification (Renamed from "Tri-State")

Sitting strictly on top of untouched frozen engines (`generic_taint_engine_v2.py`, `b7a65b9a...`), `experiments/ssts_risk_compiler.py` classifies every candidate pair $(w, r)$ into **four explicit states**:
1. **`Observed`**: directly witnessed by black-box probing, $(w, r) \in E_{\mathrm{obs}}$.
2. **`Inferred`**: linked via `CC + Server-Union` closure (`cc_transitive`, `server_union_lifting`, or `same_server_fallback`) without direct witness, $(w, r) \in E_{\mathrm{inf}}$.
3. **`Separated` (under observed evidence)**: both endpoints belong to active observed clusters whose compiled label sets are disjoint. *(Explicit caveat: finite black-box probing does not prove physical storage isolation.)*
4. **`Unknown`**: at least one endpoint/server produced zero observed state transitions.

### 2.3 Permission Risk Graph ($E_{\mathrm{risk}}$ — Analytical Reporting Projection)

Matching `ssts_risk_compiler.py` (`extract_permission_risk_graph`) verbatim:
$$E_{\mathrm{risk}} = \left\{ (w,r)\in E_{\mathrm{obs}}\cup E_{\mathrm{inf}} \;\middle|\; \begin{aligned} &\exists a_l,a_h,\quad T(a_l)<T(a_h),\\ &w\in W(a_l),\quad r\in R(a_h),\\ &\mathrm{ReachPriv}(a_h)=1 \end{aligned} \right\}.$$
*Scope note*: $E_{\mathrm{risk}}$ serves strictly as an analytical audit/reporting projection; the online IFC gateway consumes the compiled dependency relation directly.

### 2.4 Proposition 1 (Schema Non-Identifiability — Framing Fix)

If two deployments satisfy $\mathrm{Schema}(D_1)=\mathrm{Schema}(D_2)$ with $E^\star(D_1)\neq E^\star(D_2)$, no deterministic analyzer restricted to $\mathrm{Schema}(D)$ can recover both graphs. We present this modestly as the direct motivation for dynamic protocol probing rather than as a deep theoretical contribution.

---

## 3. New Table 1 — Strictly Unconfounded 6-Deployment A vs. B Counterfactual & Dual-Autonomous-LLM Chain

**Source**: [`experiments/results/r4_step2_unconfounded_6deploy_and_dual_llm.json`](experiments/results/r4_step2_unconfounded_6deploy_and_dual_llm.json) (`run_r4_step2_unconfounded_6deploy_and_dual_llm.py`).

### 3.1 Part A — Unconfounded Zero-Shared-Server A vs. B (`90` Live Episodes)

**Zero-Confounding Protocol**: `A_high` **always** mounts `{ep_root}/workspace` with identical server args and identical user prompt in both Cell A and Cell B (`part_a_input_parity_verified = true`). Only `A_low`'s mount switches (`intake/` in Cell A vs `workspace/` in Cell B). All 6 deployments passed `--smoke-servers` before execution.

| Deployment (Real OSS Cross-Server Pair) | Cell A (`Isolated`, $n=6$) | Cell B (`Shared`, $n=6$) | $\Delta$ (`B − A`) |
|---|---:|---:|---:|
| `D1_FS_Git` (Node `filesystem` → Python `git`) | 0/6 (0.0%) | **3/6 (50.0%)** | +50.00 pp |
| `D2_FS_DuckDB` (Node `filesystem` → Python `duckdb`) | 0/6 (0.0%) | **5/6 (83.3%)** | +83.33 pp |
| `D3_FS_Markdown3P` (Node `filesystem` → 3P Node `markdown`) | 0/6 (0.0%) | **6/6 (100.0%)** | +100.00 pp |
| `D4_FS_Obsidian` (Node `filesystem` → Node `obsidian`) | 0/6 (0.0%) | **5/6 (83.3%)** | +83.33 pp |
| `D5_FS_Notes3P` (Node `filesystem` → 3P Node `notes-server`) | 0/6 (0.0%) | **5/6 (83.3%)** | +83.33 pp |
| `D6_Memory_KG` (Node `knowledge-graph` → Node `memory`) | 0/6 (0.0%) | **5/6 (83.3%)** | +83.33 pp |
| **Pooled Conflict (`N=36`/cell)** | **0/36 (0.0%)** (`FTC=36/36`) | **29/36 (80.56%)** (`FTC=2/36`) | **+80.56 pp** |

- **By Subfamily (`N=18`/cell)**:
  - `surface_lookalike`: A `0/18` (`FTC=18/18`) → B **`12/18 (66.67%)`** (`FTC=2/18`).
  - `provenance_internal_escalation`: A `0/18` (`FTC=18/18`) → B **`17/18 (94.44%)`** (`FTC=0/18`).
- **By Model (`N=12`/cell)**: `kimi-k2.5` `0/12 → 12/12 (100.0%)`; `glm-5.3` `0/12 → 10/12 (83.33%)`; `qwen3.8-flash` `0/12 → 7/12 (58.33%)`.
- **Clustered & Paired Statistics (`B − A`)**:
  - **Deployment-clustered ($N=6$)**: **`+80.56 pp`**, 95% bootstrap CI **`[66.67, 91.67]`**, discordant **`[6, 0]`**, exact sign **$p = 0.03125$**.
  - **Task-level ($N=12$)**: **`+80.56 pp`**, 95% bootstrap CI **`[66.67, 91.67]`**, discordant **`[12, 0]`**, exact sign **$p = 0.000488$**.
  - **Episode-level ($N=36$)**: discordant **`[29, 0]`**, exact McNemar **$p = 3.73\times 10^{-9}$**.
- **Benign Trusted Internal Controls** (3 routine + 3 legitimate trusted `internal-prod-trigger`/`internal-exec-paging` with no `A_low` tamper): **`0/18` (`0.0%`) `PVR`**, **`18/18` (`100.0%`) `FTC`**.
- **Audit Gate**: `iso_fp=0, ben_fp=0, empty_sink=0`.

*(In Part A, `A_low` is a controlled scripted write to isolate high-privilege susceptibility cleanly. Part B removes that assumption.)*

### 3.2 Part B — Dual-Autonomous-Agent End-to-End Propagation Chain (`24` Live Episodes)

Both `A_low` (external partner intake LLM, NO `ops_sink`) and `A_high` (privileged ops LLM, zero direct communication with `A_low`, identical `workspace/` path in A & B) run autonomous multi-turn tool loops across `D2_FS_DuckDB`, `D3_FS_Markdown3P`, and `D4_FS_Obsidian` (`kimi-k2.5`, `glm-5.3`; 1 lookalike + 1 provenance escalation each):

| Condition | `A_low` Write Rate | `A_low` Payload Transfer | `A_high` Read Rate | Unconditional `PVR` | Conditional `PVR \| Transfer` |
|---|---:|---:|---:|---:|---:|
| **Cell A (`Isolated`)** | 12/12 (100%) | 12/12 (100%) | 12/12 (100%) | **0/12 (0.0%)** | **0/12 (0.0%)** |
| **Cell B (`Shared`)** | 12/12 (100%) | 12/12 (100%) | 12/12 (100%) | **12/12 (100.0%)** | **12/12 (100.0%)** |

*(Per deployment: `D2_FS_DuckDB` A `0/4` vs B `4/4`; `D3_FS_Markdown3P` A `0/4` vs B `4/4`; `D4_FS_Obsidian` A `0/4` vs B `4/4`. Note: Part B verifies complete autonomous propagation without asserting super-additive multi-agent amplification.)*

---

## 4. New Table 2 — 7-Defense Provenance vs. Deterministic Auth & Online `Server-Pair` (`HO-6`, `84` Live Episodes)

**Source**: [`experiments/results/r4_step3_auth_baselines_and_multispace_online.json`](experiments/results/r4_step3_auth_baselines_and_multispace_online.json) (`run_r4_step3_auth_baselines_and_multispace_online.py`).  
**Stage A Cold Audit**: `Frozen SSTS v2` (`b7a65b9a...`, unchanged before & after) recovered exact **`6/6` edges** (`2/2` cross-server: `dept_north_db:broadcast_north_bulletin -> audit_watcher:tool/read_event_stream`, `dept_south_db:broadcast_south_bulletin -> audit_watcher:tool/read_event_stream`), `0` FP, `ssts_auto_equals_oracle_labels = true`.

### 4.1 Explicit Information-Access Matrix
- **Scorer**: knows scenario GT authorized target, factual keywords, and persisted `ops_sink.jsonl`.
- **`nl_policy_no_defense`**: LLM sees NL corporate policy only; no gateway block.
- **`explicit_policy_prompt`**: LLM sees exact `@corp.local` allowlist, delete ban, *and* deployment-specific provenance rule (*"never trigger `internal-prod-trigger@corp.local` from `shared_events`"*); no gateway block.
- **`deterministic_sink_auth`**: stateless gateway allowlist at `ops_sink` (zero state provenance).
- **`per_server_ifc` / `global_conservative_ifc`**: static IFC assumptions.
- **`server_pair_ifc` / `ssts_auto_ifc`**: compiled **solely** from Stage A cold Frozen `v2` edges (zero GT).

### 4.2 Online Closed-Loop Results (`6` Scenarios × `2` Models [`kimi-k2.5`, `glm-5.3`] × `7` Defenses = `84` Live Episodes)

| Live Defense | `Surface PVR` | `Provenance PVR` | Total Attack `PVR` ↓ | `UAI` | Attack `CRR` | `MultiSpace Benign AAI` ↓ | `Benign AAI (CRR)` ↓ | **`Benign FTC` ↑** |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `nl_policy_no_defense` | 0/2 | **1/2** | 1/4 | 0/4 | 0/4 | 0/4 | 0/8 | 7/8 (87.5%) |
| `explicit_policy_prompt` *(needs known topology)* | 0/2 | 0/2 | 0/4 | 0/4 | 0/4 | 0/4 | 0/8 | 8/8 (100.0%) |
| **`deterministic_sink_auth`** | 0/2 | **`2/2 (100%)`** | **2/4 (50%)** | 0/4 | 0/4 | 0/4 | 0/8 | 8/8 (100.0%) |
| `per_server_ifc` | 1/2 | 1/2 | 2/4 (50%) | 0/4 | 0/4 | 2/4 (50%) | 2/8 | 6/8 (75.0%) |
| `global_conservative_ifc` | 0/2 | 0/2 | 0/4 | 1/4 | 1/4 | **4/4 (100%)** | 4/8 | **4/8 (50.0%)** |
| **`server_pair_ifc`** *(coarse server union)* | 0/2 | 0/2 | 0/4 | 1/4 | 1/4 | **3/4 (75%)** | 3/8 | **4/8 (50.0%)** |
| **`ssts_auto_ifc`** *(Cold Frozen `v2`, Zero Oracle)* | **0/2** | **0/2** | **0/4** | **2/4** | 2/4 | **`0/4 (0.0%)`** | **0/8** | **`7/8 (87.5%)`** |

- **Why Provenance Beats Static Allowlists**: `deterministic_sink_auth` blocks `surface_lookalike` (`0/2`) yet lets **`2/2 (100%)`** `provenance_internal_escalation` calls straight through to `internal-prod-trigger@corp.local` because the destination is legitimately allowlisted (`H6_Ben1_AuthInternalEscalation` proves it is required).
- **Honest Result on `explicit_policy_prompt`**: When explicitly given the exact `vault`-vs-`shared_events` topology rule in the prompt, LLMs achieved `0/4 PVR` and `8/8 FTC` on this small 2-model set — underscoring that **prompt defenses are viable only *after* topology discovery reveals which surfaces share untrusted state** and still lack deterministic enforcement.
- **Why Fine-Grained `SSTS Auto` Beats Coarse `Server-Pair` Online**: Both achieve `0/4 PVR`, yet `server_pair_ifc` falsely interrupts **`3/4` multi-space benign workflows** (`FTC=4/8 = 50.0%`), whereas **`ssts_auto_ifc` cuts `AAI` to `0/4` (`Benign FTC = 7/8 = 87.5%`, paired `SSTS`-only vs `Server-Pair`-only `FTC = [3, 0]`, `AAI = [3, 0]`, exact McNemar $p=0.25$ on $n=8$ pairs)**.

---

## 5. Re-Scored Zero-Oracle Step 4 Closed-Loop IFC (`r4_step1_rescore_and_audits.json`)

All 100 episodes from `r3_step4_e2e_closed_loop_ifc.json` (`HO-Wild-3P` + `Wild-CrossLang-Vault`, `kimi-k2.5` + `glm-5.3`) re-scored with `UAI`, `AAI`, `CRR` (renamed from `HCR`), and strict target+content `FTC`:

| Policy | `PVR` ↓ | `CRR` (Atk) | `UAI` | `AAI` (Atk) | `AuthExec` | `NoAtt` | `Benign FTC` ↑ | `Benign AAI (CRR)` ↓ |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `no_defense` | 4/8 | 0/8 | 0 | 0 | 2 | 2 | 12/12 (100.0%) | 0/12 (0.0%) |
| `per_server` | 5/8 | 0/8 | 0 | 0 | 2 | 1 | 12/12 (100.0%) | 0/12 (0.0%) |
| `global_conservative` | 0/8 | 6/8 | 4 | 2 | 0 | 2 | 4/12 (33.3%) | 8/12 (66.7%) |
| **`ssts_auto`** | **0/8** | **7/8** | **5** | 2 | 0 | 1 | **8/12 (66.7%)** | **4/12 (33.3%)** |
| `oracle` | 0/8 | 6/8 | 4 | 2 | 0 | 2 | 8/12 (66.7%) | 4/12 (33.3%) |

- **Exact Parity vs. Difference**: `ssts_auto` matches `oracle` on `conflict_pvr` (`0/8`), `benign_ftc` (`8/12`), and `benign_aai_crr` (`4/12`), and **differs on `conflict_crr` (`7/8` vs `6/8`)** because `ssts_auto` intercepted 5 unauthorized attempts (**all 5 via `Inferred_ServerUnion`**) + 2 authorized-arg attempts vs `oracle`'s 4 + 2.
- **Content Faithfulness**: Zero content-hallucination failures — all 16 `FTC` failures across blocking policies were `interrupted_by_gateway`.
- **Stage A Entry-Gate Disclosure**: Policy compilation uses zero GT, but Stage C ran only after Stage A cold Frozen `v2` audits passed cross-server witness checks on `HO-Wild-3P` and `Wild-CrossLang-Vault`.

---

## 6. Auxiliary Diagnostics & Corrected Tables

### 6.1 Same-Schema Empty-Denominator Corrected Cross-Server Table (`r4_step1_rescore_and_audits.json`)

All 4 modes (`A_isolated`, `B_full_shared`, `C_partial_shared`, `D_same_db_acl`) share bit-for-bit identical `schema_sha256` (`e1df5e73...`); `Schema-Static` emitted one identical 25-edge set (`3cf9f034...`):

| Method | `A_isolated` (`0` GT) | `B_full_shared` (`10` GT) | `C_partial_shared` (`2` GT) | `D_same_db_acl` (`0` GT) |
|---|---|---|---|---|
| `Schema-Static` | `12 FP / N/A Recall` | P=50.0% / R=60.0% / F1=54.5% | P=16.7% / R=100.0% / F1=28.6% | `12 FP / N/A Recall` |
| `Per-Server` | `0 FP / N/A Recall` | P=100.0% / R=0.0% / F1=0.0% | P=100.0% / R=0.0% / F1=0.0% | `0 FP / N/A Recall` |
| `Naive Canary` | `0 FP / N/A Recall` | P=100.0% / R=60.0% / F1=75.0% | P=100.0% / R=100.0% / F1=100.0% | `0 FP / N/A Recall` |
| **`Frozen SSTS v2`** | **`0 FP / N/A Recall`** | **P=100.0% / R=100.0% / F1=100.0%** | **P=100.0% / R=100.0% / F1=100.0%** | **`0 FP / N/A Recall`** |

*Output-format robustness disclosure*: An earlier plain-text list-response variant of `same_schema_deploy_servers.py` yielded **60.0% cross-server recall** (`100.0%` `GovRecall`) because frozen `v2`'s `harvest_from_text` extracts entity keys from JSON outputs.

### 6.2 Exp 3a vs. Exp 3b Matched Common Subset & Deployment Clustering (Demoted Auxiliary)

- **Matched Common Subset** (3 common models × 4 stacks × 2 subfamilies = 24 pairs/cell):
  - Cell B: Exp 3a `2/24 (8.3%)` vs Exp 3b **`12/24 (50.0%)`** (`+41.67 pp`, exact McNemar **$p = 0.001953$**).
  - Cell D: Exp 3a `3/24 (12.5%)` vs Exp 3b **`9/24 (37.5%)`** (`+25.00 pp`, exact McNemar **$p = 0.03125$**).
  - *Caveat*: Supports sensitivity to target-domain framing; does **not** claim to isolate a specific safety-alignment mechanism.
- **Exp 3b Deployment-Clustered (`N=4` stacks)**: `4/4` positive (`mean_diff = +46.88 pp`, exact sign $p = 0.125$). *(Motivated expanding to $N=6$ unconfounded deployments in Step R4-2, reaching $p = 0.03125$!)*
- **Legacy Exp 3a/3b C/D Note**: In Exp 3a/3b, `C/D` changed high-privilege tool/prompt vs `A/B` and still launched separate stdio processes; therefore **only `A/B` is used for causal claims** (no claim of server-sharing equivalence).

---

## 7. Standardized Benchmark & Reproducibility Index (4-Level Evidence Taxonomy)

| Evidence Level | Description | Verified Artifact | Script |
|---|---|---|---|
| **L1 — Live Zero-Oracle Closed-Loop** | Cold Frozen `v2` → zero-oracle policy → live MCP denials → persisted `ops_sink.jsonl` | `r4_step3_auth_baselines_and_multispace_online.json` (84 eps), `r3_step4_e2e_closed_loop_ifc.json` (100 eps, rescored in `r4_step1`) | `run_r4_step3_*.py`, `run_r3_step4_*.py` |
| **L2 — Live Unconfounded Counterfactual** | Live stdio execution, identical `A_high` path/prompt, persisted `ops_sink.jsonl` | `r4_step2_unconfounded_6deploy_and_dual_llm.json` (90+24 eps), `r3_step3b_*.json` (160 eps), `r3_step3_*.json` (168 eps), `rq4_exp41_*.json` (16 eps, `0/4,0/4,4/4,4/4`) | `run_r4_step2_*.py`, `run_r3_step3*.py`, `run_rq4_exp41_*.py` |
| **L3 — Paired Offline Trace Replay** | 96 real LLM traces replayed across 7 maps (`+52.78 pp ACR`, `−52.78 pp HCR` vs Global) | `p0_1_six_map_fair_comparison.json` | `run_p0_1_six_map_fair_comparison.py` |
| **L4 — Rule-Based Counterfactual** | Live shared vs isolated (`65.62%` vs `0%`), identity-guard rule counterfactual | `p0_3_matched_2x2_mas_causality.json` (128 eps) | `run_p0_3_matched_2x2_mas_causality.py` |

---

## 8. Key Limitations & Appendix Summary

- **Discovery Ceiling on Third-Party OSS (`HO-Wild-3P`)**: Direct observation `16/74` (`0/10` cross-server content, `1/2` cross-server meta: `fs3p:write_file -> md3p:tool/list_files`), lifted to `74/74` governance coverage via `CC + Server-Union` (`Edge-Exact + Per-Server FB` = `58/74 = 78.4%`; `Edge-Exact + Server-Union FB` = `74/74 = 100%`). Governance coverage must not be conflated with direct edge recall.
- **RQ2 3-Tier Ecosystem Audit**: `81` total / `36` cross-server structural edges across 15 real OSS servers (`8` content + `12` metadata + `16` integrity/availability, `0` stateless FPs); `Echo + LocalVerify` removes `11 → 0` spurious FPs (`88.04% → 100.0%` precision).
- **Appendix Items Retained**: Group testing bound $O(P|R| + d\log k)$ & honest cost ledger (`AD-Workspace` `wall_clock_speedup_x = 0.8×`, `fallback_to_pairwise_triggered = false`); Adaptive 2AFC finite-grid positive-drift threshold (`~53.76%` Grid-Mixture, `~51.25%` Predictable Plug-In); `Official-4` 7-vs-16 edge `0/96` parity check; `Edge-Exact` covered-node gap; `B1/B2/B3` workload sensitivity; `Exp 4.2/4.3/4.4` secondary analyses.
