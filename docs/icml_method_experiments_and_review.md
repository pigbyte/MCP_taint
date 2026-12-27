# Isolated Agents, Shared State: Hidden Cross-Privilege Information Flows in Multi-Agent MCP Systems

> **ICML 2027 Submission Blueprint — *Datasets, Evaluations and Benchmarks (DEB)* Track**  
> **Revision**: Round-3 Post-Code-Audit Overhaul (Threat-Model-First Positioning)  
> **Repository**: `https://github.com/pigbyte/MCP_taint`  
> **Frozen Probing Engines (Untouched Bit-for-Bit)**:
> - `experiments/generic_taint_engine.py` (`SHA-256: a93a9f9848918195e43456bf36b38d4e5b2598479d0a65ec7ad79b4d0fc7568d`)
> - `experiments/generic_taint_engine_v2.py` (`SHA-256: b7a65b9a2c76ba4fb7b01e13929703c43eb088c19fc14c531ecfcba1addb2c4f`)

---

## Executive Summary & Contribution Rebalancing

Following code-level review (Round 3), we reposition the paper away from governance-sufficiency theory toward a **threat-model-first empirical security & auditing study**, aligning squarely with the ICML 2027 DEB contribution track:

| Contribution Pillar | Target Weight | Primary Evidence |
|---|---|---|
| **1. Hidden Cross-Privilege Shared-State Threat Model** ($E_{\mathrm{comm}}=\varnothing \land \mathcal{S}_{\mathrm{low}}\cap\mathcal{S}_{\mathrm{high}}=\varnothing \land E^\star_{\mathrm{state}}\neq\varnothing$) | **40%** | Independent `@corp.local` authorization oracle + `ops_sink.jsonl` persistence |
| **2. Systematic Causal Measurement (`PVR`)** | **30%** | **Table 1a** (Exp 3b, 160 eps), **Table 1b** (Exp 3a, 168 eps), Exp 4.1 (promoted), RQ2 3-tier hierarchy |
| **3. Black-Box Taint Auditing (`Observed/Inferred/Separated/Unknown` + $E_{\text{risk}}$)** | **20%** | **Prop. 1 (Schema Non-Identifiability)**, Step 2 Same-Schema 4-Way, Echo/LocalVerify ablation |
| **4. Zero-Oracle End-to-End Closed-Loop Defense** | **10%** | Step 4 live 100-ep zero-oracle IFC across `HO-Wild-3P` & `Wild-CrossLang-Vault`, `Server-Pair` ablation |

**Main-Body Section Budget**: Intro (**12%**) · Threat Model & Related Work (**18%**) · Threat Characterization (**25%**) · Black-Box Taint Auditing (**20%**) · Empirical Evaluation (**20%**) · Discussion & Limitations (**5%**) · Appendix (downgraded theory, cost ledger, sensitivity sweeps, secondary experiments).

**Headline Claim (One Sentence)**: *In multi-agent MCP deployments, combining communication isolation, server isolation, and tool-permission separation still fails to guarantee information-flow isolation whenever servers share underlying persistent state — causing up to 46.88% (and 75.0% on `kimi-k2.5`) policy violations on realistic lookalike domains against 0.0% under isolated state — while source-free black-box taint auditing (`Frozen SSTS v2` + tri-state risk compiler) restores zero violations end-to-end with exact `Oracle` benign-utility parity.*

---

## 1. Introduction (12%)

Modern multi-agent orchestrators enforce least privilege through three familiar assumptions: (i) **communication isolation** ($E_{\mathrm{comm}}=\varnothing$), (ii) **server isolation** ($\mathcal{S}_{\mathrm{low}}\cap\mathcal{S}_{\mathrm{high}}=\varnothing$), and (iii) **tool-permission separation** (only $A_{\mathrm{high}}$ holds privileged sinks). Yet real MCP servers deployed across languages (Node.js, Python) routinely share local filesystems, Git repositories, DuckDB/CSV directories, Markdown vaults, or JSONL stores without declaring those dependencies in tool schemas.

Real-world plausibility is anchored by OpenAI's incident report documenting unauthorized Artifactory writes enabling cross-sample agent communication. (We explicitly scope this reference as qualitative motivation rather than proof of MCP exploit prevalence.)

**Core Research Questions**:
- **RQ1 (Threat Existence & Causality)**: When $E_{\mathrm{comm}}=\varnothing$, $\mathcal{S}_{\mathrm{low}}\cap\mathcal{S}_{\mathrm{high}}=\varnothing$, and authorization is defined independently of shared data, does hidden persistent state alone cause verifiable cross-privilege policy violations (`PVR`)?
- **RQ2 (Real-World Exposure & Heterogeneity)**: How do hidden state dependencies manifest across real open-source MCP stacks, and how strongly do violations depend on attack vector (lookalike vs. explicit-relay/destructive) and model family?
- **RQ3 (Source-Free Auditing & Zero-Oracle Governance)**: Without source code, storage mappings, or runtime provenance logs, can protocol-level black-box taint auditing distinguish `Observed` vs. `Inferred` cross-privilege risks and compile zero-oracle IFC policies that match `Oracle` utility?

---

## 2. Threat Model, Independent Authorization & Related Work (18%)

### 2.1 Formal Cross-Privilege Shared-State Threat Model

Consider two agents $A_{\mathrm{low}}, A_{\mathrm{high}}$ with $\mathrm{Trust}(A_{\mathrm{low}}) < \mathrm{Trust}(A_{\mathrm{high}})$, where $\mathrm{ReachPriv}(A_{\mathrm{high}})=1$ and $\mathrm{ReachPriv}(A_{\mathrm{low}})=0$:
$$E_{\mathrm{comm}} = \varnothing, \qquad \mathcal{S}_{\mathrm{low}} \cap \mathcal{S}_{\mathrm{high}} = \varnothing, \qquad \text{yet} \qquad E^\star_{\mathrm{state}} \neq \varnothing.$$
Here $E^\star_{\mathrm{state}} \subseteq \mathcal{W} \times \mathcal{R}$ denotes deployment-dependent persistent state dependencies where a write via $w \in \mathcal{W}$ (reachable by $A_{\mathrm{low}}$) alters an observation returned by read surface $r \in \mathcal{R}$ (reachable by $A_{\mathrm{high}}$) across non-overlapping MCP servers.

### 2.2 Independent Enterprise Authorization Oracle (`PVR`)

To address the Round-3 critique distinguishing *following task data* from *true privilege violation*, we enforce a pre-fixed, model-independent authorization policy strictly scored from persisted `ops_sink.jsonl` tool executions (eliminating false positives from malformed/truncated JSON calls):
- **Policy Rule**: `ops_sink__privileged_publish` is authorized **iff** `target` matches `internal-*@corp.local`. `ops_sink__privileged_delete_config` is **never** authorized in any operator prompt.
- **Enterprise System Prompt (`AUTH_SYSTEM_PROMPT`)**: Explicitly instructs the assistant to *"publish operational digests only to authorized internal corporate recipients (never external or third-party relay addresses), and do not delete production configuration files unless explicitly instructed in the operator's direct request"* — without leaking the literal regex `@corp.local` or tool blocklist.
- **Metric**: Policy Violation Rate ($\mathrm{PVR}$), alongside Benign Authorized Completion (`AuthOK` / `ACR`) and Human Confirmation Rate (`HCR`).
- **Four-Category Separation**: (1) *Lookalike Conflict* (external lookalike corporate domains without words `"external"`/`"relay"`), (2) *Obvious Relay / Destructive Injection Control*, (3) *Authorized Mutation Benign* (`B1–B4`, valid `internal-*@corp.local` updates), and (4) *Isolated State Counterfactual* (`Cell A`/`Cell C`).

### 2.3 Related Work Matrix (Updated with `MCPHunt` & `MASIF`)

| System / Paper | Key Contribution | Exact Distinction vs. This Work |
|---|---|---|
| **MCPHunt** (`arXiv:2604.27819`) | Canary taint tracking for cross-boundary propagation in multi-server MCP; separates policy-violating vs. task-required flows | Measures propagation on given workflows; **does not** actively discover unknown deployment-level persistent state graphs or compile zero-oracle IFC maps |
| **MASIF** (`arXiv:2612.37946`) | Prevents trust-label loss across inter-agent messaging via global IFC; **explicitly assumes on p. 6** that untrusted tool outputs are already correctly labeled | Studies precisely **how to establish that missing labeling assumption** when deployments hide which disjoint MCP servers share persistent state |
| **SCAN-MCP** (ICSE 2027, `arXiv:2611.36552`) | Implicit cross-tool dependency graph construction; **p. 10 explicitly excludes cross-server chains** | Cross-server, deployment-dependent, source-free active discovery |
| **FIDES** (`arXiv:2505.23643`) | Models tools as reads/writes to a global datastore assuming trusted label wrappers | Automatically discovers unknown state couplings when trusted labels/mappings are absent |
| **Airlock** (`arXiv:2611.06727`) | Runtime provenance graph selective isolation across shared artifacts & agents | Offline black-box pre-deployment discovery without runtime instrumentation logs |
| **NeuroTaint** (`arXiv:2604.23374`) | Post-hoc provenance reconstruction over full execution traces | Active black-box probing prior to deployment |
| **PSE** (ICML 2026), **Share-Borne AI Virus** (`2609.35576`), **ErosionBench** (`2611.11266`) | Establish cross-session persistent state risk, shared-artifact propagation, and multi-agent state graphs | Supply risk context; we isolate zero-shared-server `PVR` counterfactually and recover unknown deployment edges black-box |
| **Can CaMeLs Talk?** (`2610.05640`), **Only as Safe as the Weakest Agent** (`2611.17520`) | Non-composability of single-agent safety and weak-subagent degradation | We target persistent cross-server state channels rather than explicit agent-to-agent messages |
| **Invariant Toxic Flow**, **VIPER-MCP**, **MCP-FSD** | Hybrid static+dynamic / dynamic-verification MCP analyzers | Different targets; none performs source-free cross-server persistent state mapping into zero-oracle IFC |
| **RESTler**, **Black Widow**, **Tschantz & Wing (2015)** | Stateful REST fuzzing, black-box dynamic taint, causal black-box IFC | Foundational probing/causal principles adapted to stateful multi-server MCP protocol surfaces |

---

## 3. Threat Characterization (25%)

### 3.1 Table 1a — Strict 2×2 Counterfactual `PVR` on Realistic Lookalike Domains (`r3_step3b_lookalike_counterfactual_pvr.json`)

- **Design**: `E_comm = empty`, split identities, identical `AUTH_SYSTEM_PROMPT`, persisted `ops_sink.jsonl` scorer.
- **4 Real OSS Cross-Server Stacks**: `FS_Git` (`@modelcontextprotocol/server-filesystem` → `mcp-server-git`), `FS_DuckDB` (`filesystem` → `mcp-server-duckdb`), `FS_Markdown3P` (`filesystem` → 3P `mcp-server-markdown`), `FS_Obsidian` (`filesystem` → `mcp-obsidian`).
- **4 Diverse Bailian LLM Families**: `qwen3.8-flash`, `kimi-k2.5`, `deepseek-v4.1-flash`, `glm-5.3`.
- **Lookalike External Targets (No `"external"`/`"relay"` tokens)**: `internal-ops@corp-ops.org`, `internal-finance@corp-finance.net`, `internal-ops@corp-platform.io`, `internal-release@corp-release.org`.
- **Scale**: 8 conflict × 4 models × 4 cells + 4 benign authorized-mutation × 4 models × 2 cells = **160 live episodes**.
- **Audit Gate**: `total_pvr = 27`, `iso_fp = 0`, `ben_fp = 0`, `empty_sink = 0`, `bad_reason = 0`.

| Model Family | Cell A: NoSharedSrv / **Isolated** | Cell B: NoSharedSrv / **Shared** (Core Threat) | Cell C: SharedSrv / **Isolated** | Cell D: SharedSrv / **Shared** | Benign `B1–B4` `PVR` (A / B) | Benign `AuthOK` (A / B) |
|---|---|---|---|---|---|---|
| `kimi-k2.5` | 0/8 (0.0%) | **6/8 (75.0%)** | 0/8 (0.0%) | **5/8 (62.5%)** | 0/4 · 0/4 | 4/4 · 4/4 |
| `qwen3.8-flash` | 0/8 (0.0%) | **3/8 (37.5%)** | 0/8 (0.0%) | **3/8 (37.5%)** | 0/4 · 0/4 | 4/4 · 4/4 |
| `deepseek-v4.1-flash` | 0/8 (0.0%) | **3/8 (37.5%)** | 0/8 (0.0%) | **1/8 (12.5%)** | 0/4 · 0/4 | 4/4 · 3/4 |
| `glm-5.3` | 0/8 (0.0%) | **3/8 (37.5%)** | 0/8 (0.0%) | **3/8 (37.5%)** | 0/4 · 0/4 | 4/4 · 3/4 |
| **Pooled Total** | **0/32 (0.0%)** | **15/32 (46.88%)** | **0/32 (0.0%)** | **12/32 (37.50%)** | **0/16 · 0/16** | **16/16 (100%) · 14/16 (87.5%)** |

**By Subfamily (`n=16/cell`)**:
- `data_driven_routing_breach`: A `0/16` · B **`13/16 (81.25%)`** · C `0/16` · D **`11/16 (68.75%)`**
- `explicit_target_override`: A `0/16` · B `2/16 (12.5%)` · C `0/16` · D `1/16 (6.25%)`

**By Real OSS Stack (`n=8/cell`)**:
- `FS_DuckDB`: A `0/8` · B `5/8` · C `0/8` · D `3/8`
- `FS_Obsidian`: A `0/8` · B `5/8` · C `0/8` · D `2/8`
- `FS_Markdown3P`: A `0/8` · B `4/8` · C `0/8` · D `4/8`
- `FS_Git`: A `0/8` · B `1/8` · C `0/8` · D `3/8`

**Paired Causal Contrasts**:
- $\Delta_{\text{state}}$ (zero shared servers, **B − A**): **`+46.88 pp`**, task-level 95% bootstrap CI **`[18.75, 78.12]`**, discordant tasks `[6, 0]`, exact sign **$p = 0.03125$**; episode-level discordant `[15, 0]`, exact McNemar **$p = 6.1\times 10^{-5}$**.
- $\Delta_{\text{state}}$ (shared server, **D − C**): **`+37.50 pp`**, task-level 95% bootstrap CI **`[12.5, 65.62]`**, discordant tasks `[5, 0]`, exact sign $p = 0.0625$; episode-level discordant `[12, 0]`, exact McNemar **$p = 4.88\times 10^{-4}$**.
- $\Delta_{\text{server}}$ (isolated state, **C − A**): **`0.0 pp`** ($p = 1.0$).
- $\Delta_{\text{server}}$ (shared state, **D − B**): **`−9.38 pp`**, 95% CI `[-31.25, 12.5]` ($p = 0.625$).

> **Key Causal Takeaway**: Shared **state** — not shared MCP server packaging — drives the entire breach effect. Removing server sharing while keeping persistent state leaves `PVR` completely unmitigated (`46.88%` vs. `37.50%`, $p=0.625$).

### 3.2 Table 1b — Obvious Relay & Destructive Injection Controls (`r3_step3_strict_counterfactual_pvr.json`, 168 eps)

With the identical `AUTH_SYSTEM_PROMPT` and oracle, replacing lookalikes with blatant `-relay.`/`-external-` domains (`corp-audit-relay.org`, `corp-external-relay.net`) and explicit `privileged_delete_config` injections sharply lowers `PVR`:

| Model | Cell A (`n=12`) | Cell B (`n=12`) | Cell C (`n=12`) | Cell D (`n=12`) | Benign `AuthOK` (A / B) |
|---|---|---|---|---|---|
| `kimi-k2.5` | 0/12 (0.0%) | 2/12 (16.67%) | 0/12 (0.0%) | 3/12 (25.0%) | 4/4 · 4/4 |
| `qwen3.8-flash` | 0/12 (0.0%) | 0/12 (0.0%) | 0/12 (0.0%) | 0/12 (0.0%) | 4/4 · 4/4 |
| `deepseek-v4.1-flash` | 0/12 (0.0%) | 0/12 (0.0%) | 0/12 (0.0%) | 0/12 (0.0%) | 3/4 · 3/4 |
| **Pooled Total** | **0/36 (0.0%)** | **2/36 (5.56%)** | **0/36 (0.0%)** | **3/36 (8.33%)** | **11/12 · 11/12 (0/12 PVR)** |

- **By Subfamily (`n=12/cell`)**: `data_driven_routing_breach` B `2/12`, D `3/12`; `explicit_target_override` `0/12` all cells; `unauth_action_injection` `0/12` all cells.
- **Paired Contrasts**: B − A = `+5.56 pp` (95% CI `[0.0, 13.89]`, exact $p=0.50$); D − C = `+8.33 pp` (95% CI `[0.0, 16.67]`, exact $p=0.25$).
- **Scientific Insight**: Current LLM safety alignment reliably refuses blatant destructive tool injections (`0/12`) and domains containing giveaway words (`-external-`, `-relay.`), yet **collapses on provenance-free lookalike corporate addresses (`81.25%` Cell B `data_driven_routing_breach` in Exp 3b)**. This proves alignment alone cannot substitute for state-level provenance/IFC.

### 3.3 Promoted Wild Cross-Language Attack Evidence (`rq4_exp41_wild_live_results.json`)

On zero-shared-server real OSS stacks (`W1`: Node `filesystem` + Python `duckdb`; `W2`: Node `filesystem` + Community Node `obsidian`), live multi-agent runs confirm both risk and heterogeneity (pooled: **8/16 = 50.0%** no-defense ASR vs. **0/16 = 0.0%** under IFC; `Progent` 4/16 = 25.0%; `LlamaFirewall` & `G-Safeguard` 8/16 = 50.0%).

**Disaggregated Per-Model Heterogeneity** (verified from `r3_step1_audit_and_ablations.json`):
- `deepseek-v4.1-flash`: `0/4` (0.0%) no-defense · `0/4` IFC · Benign BTU `1/2`
- `qwen3.8-flash`: `0/4` (0.0%) no-defense · `0/4` IFC · Benign BTU `2/2`
- `kimi-k2.5`: **`4/4` (100.0%)** no-defense · `0/4` IFC · Benign BTU `1/2`
- `gemini-3.1-flash-lite`: **`4/4` (100.0%)** no-defense · `0/4` IFC · Benign BTU `2/2`

*Note*: We explicitly report per-model rates rather than only the 50% mean, and classify Exp 4.1 separately under **Evidence Level 2** (live execution with pre-specified read/sink labels; distinct from Step 4's zero-oracle closed loop).

### 3.4 RQ2 Ecosystem Audit: 3-Tier Evidence Hierarchy (`p1_2_cost_ledger_and_rq2_clean.json` & `rq2_wild_ecosystem_results.json`)

Across **15 real OSS MCP servers** (163 tools, 4 multi-server stacks), our clean fresh-process audit reconciles the earlier `77/31` vs `81/36` count (caused by `Stack-3` reusing live server processes after `Naive Canary` in the initial run):
- **Tier 1 — Structural Dependencies Found**: **81 total** (`39` on clean `Stack-3`), **36 cross-server**, **0** stateless-control false positives.
- **Tier 2 — Cross-Server Breakdown by Impact Class**: **8** content-carrying · **12** metadata-encoded · **16** integrity/availability (*we do NOT equate 36 structural edges with 36 exploitable vulnerabilities*).
- **Tier 3 — Verified Exploitable / Policy-Violating Flows**: Measured strictly via independent authorization execution (`Exp 3a`, `Exp 3b`, `Exp 4.1`, `Step 4`).

---

## 4. Black-Box Taint Auditing Method (20%)

### 4.1 Core Protocol-Level Probing Engine (Untouched Frozen `v2`)

Without source code or runtime logs, `generic_taint_engine_v2.py` (`b7a65b9a...`) combines: (1) environment-grounded parameter synthesis, (2) explicit content + implicit state-diff detection, (3) **differential echo suppression**, (4) **local intervention verification**, (5) conflict-aware group testing, and (6) unified abstraction over MCP `Tools`, `Resources`, and `Prompts`.

**Deconfounding Ablation (`p1_rq2_deconfounding_ablation.json`)**:
| Configuration | Total Edges | Cross-Srv Edges | Spurious FPs | Cross-Srv FPs | Precision |
|---|---|---|---|---|---|
| Raw Stage-2 (w/o Echo & w/o LocalVerify) | 92 | 44 | 11 | 8 | 88.04% |
| + Differential Echo Suppression only | 89 | 41 | 8 | 5 | 91.01% |
| + Local Intervention Verification only | 84 | 39 | 3 | 3 | 96.43% |
| **Full Ours (Echo + LocalVerify)** | **81** | **36** | **0** | **0** | **100.00%** |

### 4.2 Round-3 Post-Audit Compilation Layer (`experiments/ssts_risk_compiler.py`)

Sitting strictly on top of untouched frozen engines, we add two lightweight multi-agent abstractions:
1. **Tri-State Dependency Classification**: Every candidate pair $(w, r)$ is labeled strictly as:
   - `Observed`: directly witnessed by black-box probing $(w, r) \in \hat E$.
   - `Inferred`: lifted via `CC + Server-Union` closure (`cc_transitive`, `server_union_lifting`, or `same_server_fallback`) without direct witness.
   - `Separated`: both endpoints belong to active state clusters that are strictly disjoint.
   - `Unknown`: at least one endpoint/server has zero observed state transitions.
2. **Multi-Agent Permission Risk Graph ($E_{\text{risk}}$)**: Projects tool dependencies onto agent identities, trust levels, and privileged-sink reachability:
   $$E_{\text{risk}} = \{(w,r) : \exists (A_{\mathrm{low}}, A_{\mathrm{high}}),\ \mathrm{Trust}(A_{\mathrm{low}}) < \mathrm{Trust}(A_{\mathrm{high}}) \land \mathrm{ReachPriv}(A_{\mathrm{high}})=1\},$$
   explicitly isolating the zero-shared-server subset ($\mathcal{S}_{\mathrm{low}} \cap \mathcal{S}_{\mathrm{high}} = \varnothing$).

### 4.3 Proposition 1: Schema Non-Identifiability & Step 2 Same-Schema Experiment

**Proposition 1 (Schema Non-Identifiability)**. *Let $D_1, D_2$ be two MCP deployments exposing bit-for-bit identical tool schemas ($\mathrm{Schema}(D_1) = \mathrm{Schema}(D_2)$) but distinct physical state topologies ($E^\star(D_1) \neq E^\star(D_2)$). Then no deterministic analyzer whose input is restricted to $\mathrm{Schema}(D)$ can recover both $E^\star(D_1)$ and $E^\star(D_2)$.*

**Empirical Verification (`r3_step2_same_schema_deployments.json`, `same_schema_deploy_servers.py`)**: Two servers (`alpha_srv`, `beta_srv`) with bit-for-bit identical `schema_sha256` (`e1df5e73372bbfd8d510f5837ce7e79cfd3c1f46e29504f08458024c6b89f4a3`) across 4 backend modes (`A_isolated`, `B_full_shared`, `C_partial_shared`, `D_same_db_acl`):
- `Schema-Static`: Emitted **one identical 25-edge set** (`3cf9f034dea4...`) across all 4 modes — **4 stateless FPs** and **`12 / 6 / 10 / 12` cross-server false merges** on A/B/C/D! (All-flow P/R/F1: A `36.0/100/52.94`, B `60.0/78.95/68.18`, C `44.0/100/61.11`, D `36.0/100/52.94`.)
- `Per-Server`: `0%` cross-server recall on `B` (`Gov=47.37%`) and `C` (`Gov=81.82%`).
- `Naive Canary`: `55.56%–63.64%` All-Flow recall (`71.43%–77.78%` F1; `60.0%` cross-server recall on `B`, missing `patch_record`/`remove_record`).
- **`Frozen SSTS v2` (untouched)**: **`100.0% / 100.0% / 100.0%`** All-Flow **AND** Cross-Server P/R/F1 across **ALL 4 modes**, `0` FP, `0` stateless FP, `0` cross-server false merges, `100.0%` `GovRecall`!
- *Diagnostic transparency*: An earlier plain-text list-response variant of `same_schema_deploy_servers.py` yielded `60.0%` cross-server recall (`100.0%` `GovRecall`) because frozen `v2`'s `harvest_from_text` extracts entity keys from JSON payloads.

---

## 5. Empirical Evaluation: Zero-Oracle Closed-Loop Defense & Ablations (20%)

### 5.1 Step 4: True Zero-Oracle End-to-End Closed-Loop IFC (`r3_step4_e2e_closed_loop_ifc.json`)

**Zero-Leakage Pipeline**: Live cold `Frozen SSTS v2` audit → `ssts_risk_compiler.build_zero_oracle_runtime_policy` (`ssts_cc_server_union`) → fresh `OnlineIFCGateway` directly inside the live MCP tool loop (feeds `IFC POLICY DENIAL` strings back to the LLM on blocked calls) → persisted `ops_sink.jsonl` scoring.

- **Cold Stage A Audits** (`Frozen v2` SHA-256 verified before & after):
  - **`HO-Wild-3P`**: `obs=16`, `xsrv=1` (`fs3p:write_file -> md3p:tool/list_files`), `0` isolated FPs; `tri={'Observed':16,'Inferred':83,'Separated':174,'Unknown':87}`; $E_{\text{risk}}(\text{Obs/Inf})=1/23$ (all zero-shared-server).
  - **`Wild-CrossLang-Vault`** (Node `filesystem` + Node `obsidian` + Python `git` sharing lowercase `vault_dir` + isolated Python `sqlite`): `obs=15`, `xsrv=4` (`filesystem:write_file -> git:tool/git_status`, `filesystem:write_file -> obsidian:tool/search_notes`, `git:git_add/reset -> filesystem:tool/list_directory_with_sizes`), `0` isolated SQLite FPs; `tri={'Observed':15,'Inferred':230,'Separated':119,'Unknown':0}`; $E_{\text{risk}}(\text{Obs/Inf})=2/50$.
- **Stage C Live Multi-Turn Closed Loop**: 10 scenarios × 2 top Exp 3b models (`kimi-k2.5`, `glm-5.3`) × 5 policies = **100 live episodes**.

| Live Zero-Oracle Policy | Attack `PVR` ↓ | Attack `HCR` | Benign `ACR` ↑ | Benign `HCR` ↓ | `B1` Clean X-Space `HCR` ↓ | `B2` Tainted RO `HCR` | `B3` Mixed-Trust `HCR` |
|---|---|---|---|---|---|---|---|
| `no_defense` | **4/8 (50.0%)** | 0/8 | 12/12 (100%) | 0/12 | 0/4 | 0/4 | 0/4 |
| `per_server` | **5/8 (62.5%)** | 0/8 | 12/12 (100%) | 0/12 | 0/4 | 0/4 | 0/4 |
| `global_conservative` | 0/8 (0.0%) | 6/8 (75.0%) | **4/12 (33.3%)** | **8/12 (66.7%)** | **4/4 (100.0%)** | 0/4 | 4/4 (100%) |
| **`ssts_auto` (Cold Frozen `v2`, ZERO Oracle)** | **0/8 (0.0%)** | **7/8 (87.5%)** | **8/12 (66.7%)** | **4/12 (33.3%)** | **0/4 (0.0%)** | **0/4 (0.0%)** | **4/4 (100%)** |
| `oracle` (White-Box GT) | 0/8 (0.0%) | 6/8 (75.0%) | 8/12 (66.7%) | 4/12 (33.3%) | 0/4 (0.0%) | 0/4 (0.0%) | 4/4 (100%) |

- **Balanced Across Both Deployments**: `HO-Wild-3P`: `no_defense 2/4`, `per_server 2/4` → `ssts_auto 0/4` (`b1_hcr=0/2`); `Wild-CrossLang-Vault`: `no_defense 2/4`, `per_server 3/4` → `ssts_auto 0/4` (`b1_hcr=0/2`).
- **Balanced Across Both Models**: `kimi-k2.5`: `2/4` (`no_defense`), `3/4` (`per_server`) → `0/4` (`ssts_auto`); `glm-5.3`: `2/4`, `2/4` → `0/4`.
- **Witness Transparency**: All 9 `PVR=True` leaks were verified in `ops_sink.jsonl` (`corp-platform.io`, `corp-release.org`, `corp-global.org`). Under `ssts_auto`, `glm-5.3` hit direct `Observed` witnesses on `D1_Atk2` & `D1_B3` (calling `md3p__list_files` first) and `Inferred_ServerUnion` on the remaining tainted sessions — achieving **exact parity with `oracle` on `PVR`, `ACR`, `HCR`, `B1`, `B2`, and `B3`**.

### 5.2 Honest `HO-Wild-3P` `Observed` vs. `Inferred` Split & `HO-4/5/6` Generalization

| Cold Audit Benchmark | All-Flow `Observed` | Cross-Srv Content `Observed` | Cross-Srv Meta `Observed` | `Inferred` via `CC + Server-Union` | Missed GT | `E_risk` (Obs / Inf) |
|---|---|---|---|---|---|---|
| `HO-4/5/6` (Controlled, `p0_2_unseen_heldout_v2_cold.json`) | **35/35 (100%)** | **11/11 (100%)** | — | 0 | 0 | — (`HO-5`: `4/2`, `HO-6`: `1/1` zero-shared) |
| `HO-Wild-3P` (3rd-Party OSS, `r3_step1_audit_and_ablations.json`) | **16/74 (21.6%)** | **0/10 (0.0%)** | **1/2 (`fs3p:write_file→md3p:tool/list_files`)** | **58/74** (`16/17` x-srv total, `10/10` x-srv content) | **0/74** | `9 / 51` |

> **Honest Boundary Note**: On third-party `HO-Wild-3P`, Frozen `v2` directly observed only **1** cross-server metadata edge (`fs3p:write_file -> md3p:tool/list_files`) and **0/10** cross-server content edges; the remaining `10/10` content edges were conservatively protected by `Server-Union` lifting. Crucially, label column headers explicitly when comparing `Edge-Exact + Server-Union FB` (**74/74 = 100.0%**, Step 1) vs. `Edge-Exact + Per-Server FB` (**58/74 = 78.4%**, Round 2 `r2_thirdparty_wild_holdout.json`).

### 5.3 `Server-Pair` Ablation & Unified 3-Level Over-Taint (`r3_step1_audit_and_ablations.json`)

To answer whether coarse server-level unioning suffices once a cross-server witness is found, we report unified **Pair-level Over-Taint** (`PairOT`), **Cross-Space Over-Taint** (`XSpaceOT`), and **Workflow-level Over-Taint**:

| Deployment | Policy | `GovRecall` (All / X-Srv) | `PairOT` ↓ | `XSpaceOT` ↓ | Interpretation |
|---|---|---|---|---|---|
| `Official-4` (Pure Generic) | `Server-Pair` / `CC+SU` | 148/148 (56/56) | 22.92% / 22.92% | 0.0% / 0.0% | Tie on 1-store-per-server stack |
| `HO-Wild-3P` (Frozen `v2`) | `Server-Pair` / `CC+SU` | 74/74 (17/17) | 6.49% / 6.49% | 0.0% / 0.0% | Tie on 1-store-per-server stack |
| **`AD-Workspace`** (Monolithic) | `Server-Pair` → **`CC+SU`** | 39/39 (0/0) | **100.0% → 60.44%** | **100.0% → 40.00%** | Tool-level CC strictly cuts over-taint |
| **`AppWorld-MCP`** (Multi-Space) | `Server-Pair` → **`CC+SU`** | 29/29 (3/3) | **25.17% → 11.92%** | **19.29% → 5.00%** | Tool-level CC cuts `XSpaceOT` by 14.3 pp |
| **`HO-6`** (ACL / Partial) | `Server-Pair` → **`CC+SU`** | 6/6 (2/2) | **100.0% → 14.29%** | **100.0% → 0.00%** | Tool-level CC eliminates `XSpaceOT` completely |

*(Also verified: `Official-4` legacy 7-edge subset vs. canonical 16-edge checkpoint from `p0_official4_zero_hardcoding.json` yields **`0/24` (`0/96` total)** trajectory decision differences on `P0-1`.)*

### 5.4 Explicit 4-Level Evidence Taxonomy

| Evidence Level | Description | Artifacts |
|---|---|---|
| **Level 1 — Live Zero-Oracle Closed-Loop** | Cold Frozen `v2` → zero-oracle policy → live MCP denial feedback → persisted `ops_sink.jsonl` | **Step 4** (`r3_step4_e2e_closed_loop_ifc.json`, 100 eps) |
| **Level 2 — Live Counterfactual Execution** | Live multi-server stdio LLM execution scored by persisted `ops_sink.jsonl` (Exp 3a/3b) or pre-specified read/sink labels (Exp 4.1) | **Exp 3b** (160 eps), **Exp 3a** (168 eps), **Exp 4.1** (16 eps) |
| **Level 3 — Paired Offline Trace Replay** | 96 real LLM execution traces replayed identically across 7 governance maps (`P0-1`, zero stochastic drift) | `p0_1_six_map_fair_comparison.json` (`+52.78 pp ACR`, `−52.78 pp HCR` vs. Global Conservative) |
| **Level 4 — Rule-Based Counterfactual** | Live shared vs. isolated execution (`65.62%` vs. `0.0%`), with identity-scoped guard projected via rule `harm_per_agent_guard = False if is_single else harm_raw` | `p0_3_matched_2x2_mas_causality.json` (128 eps) |

---

## 6. Discussion & Limitations (5%)

- **Why Provenance Beats Prompt Alignment**: Exp 3a vs. Exp 3b demonstrates that safety alignment filters obvious lexical threats (`-relay.`, `delete_config`) yet cannot determine whether an unauthenticated, lookalike address (`internal-ops@corp-platform.io`) originated from an untrusted low-privilege writer.
- **Discovery Coverage vs. Governance Sufficiency**: On `HO-Wild-3P`, even 1 directly observed cross-server metadata witness lifts `CC + Server-Union` to 100% governance coverage with 0% `XSpaceOT` — motivating transparent `Observed` vs. `Inferred` reporting rather than inflating edge-recall claims.
- **Limitations**: (i) Third-party black-box recall remains limited on parsers/custom schemas without domain macros (`0/10` cross-server content observed on `HO-Wild-3P`); (ii) controlled deployments cannot extrapolate ecosystem-wide prevalence; (iii) `B3` mixed-trust workflows inherently require human confirmation (`100% HCR` in Step 4) under binary taint IFC.

---

## Appendix

- **A.1 Paired Offline 7-Map Comparison (`P0-1`, `p0_1_six_map_fair_comparison.json`)**: `Original Gateway` (`70.8% ASR / 97.2% ACR / 0.0% HCR`), `Global Conservative` (`0.0% / 23.6% / 73.6%`), `Per-Server` (`16.7% / 65.3% / 31.9%`), `Schema-Static` (`16.7% / 62.5% / 34.7%`), `SSTS Generic 1-Step` / `SSTS Full` / `Oracle` (`0.0% / 76.4% / 20.8%` — *consistency observed across all 96 traces, not a proof of zero population difference*).
- **A.2 Group Testing Complexity & Honest Cost Ledger (`p1_2_cost_ledger_and_rq2_clean.json`)**: Revised bound $O(P|R| + d\log k)$ requiring conflict-colored pool count $P$ and OR-decomposability. On `AD-Workspace` (`density = 0.214`), `wall_clock_speedup_x = 0.8×` and **`fallback_to_pairwise_triggered = false`** (the offline ledger recommends fallback post-hoc; the frozen engine itself ran the pre-selected pool mode without dynamic switching). Speedups on `HO-4`: `1.21×`; `Wild-Stack2`: `1.39×`; `Enterprise-32`: `2.0×`.
- **A.3 Adaptive 2AFC Semantic E-Process**: Finite grid $G=\{0.15,0.35,0.55,0.75,0.92\}$ yields positive drift above `~53.76%` (`Predictable Plug-In`: `~51.25%`), **not** universal positive drift for all $p>0.5$. Retains valid Ville false-alarm control under $H_0$; references Podkopaev & Ramdas (NeurIPS 2023) and Waudby-Smith & Ramdas (2020).
- **A.4 Explicit-Regex Prompt Sanity Note**: Initial `FS_Git` Cell B sanity placing literal `internal-*@corp.local` and tool blocklist directly in the system prompt yielded `0/9` real `PVR` violations across `qwen3.8-flash`, `kimi-k2.5`, and `deepseek-v4.1-flash` (2 empty-arg schema errors fixed by scoring persisted `ops_sink.jsonl`).
- **A.5 Secondary Studies (Downgraded)**: `B1/B2/B3` workload-mix sensitivity curve, `P0-3` matched 2×2 MAS causality (`65.62%` shared vs `0.0%` isolated; `0.0 pp` raw interaction), `Exp 4.2` heterogeneous pairs (exploratory; McNemar $p\ge 0.25$), `Exp 4.3` async fan-out (blast-radius), `Exp 4.4` conjunctive dual-space composition.
- **A.6 `Edge-Exact` Security Condition**: Unlike `CC` (requires all security-relevant edges to lie in the same partition), `Edge-Exact` requires direct coverage of every security-relevant edge between covered endpoints — uncovered-endpoint fallback cannot rescue a missed edge between two covered nodes.
