# SSTS: Governance-Sufficient Black-Box Taint Auditing for Multi-Agent MCP Deployments

> **Target Venue & Contribution Track**: **ICML 2027 — Datasets, Evaluations and Benchmarks (DEB)** (ML System Auditing, Evaluation Methodology, and Evaluation Infrastructure)  
> **Central Research Question**: *When an auditor can observe only Model Context Protocol (MCP) interactions—without server source code, deployment storage manifests, or runtime provenance hooks—can bounded black-box auditing discover sufficient cross-server and cross-agent state dependencies for existing Information Flow Control (IFC) gateways to eliminate cross-privilege breaches while preserving autonomous benign utility?*  
> **Central Thesis**: **Full tool-dependency graph recovery can be costly and incomplete under black-box constraints, yet effective cross-agent security governance often requires far less discovered information than the complete dependency graph.** We formalize the exact conditions under which partial protocol-level discovery achieves governance sufficiency, expose a non-monotonic *coverage-trap vulnerability valley* in naive edge-exact enforcement under partial recall, and validate this phenomenon across 6 development suites, 6 controlled unseen hold-outs, and an independent 5-package third-party open-source MCP deployment (`HO-Wild-3P`).

---

## Main-Paper Section Budget (ICML 2027 DEB Recommended Structure)

| Section | Main-Text Weight | Scope |
|---|---:|---|
| **§1. Unknown Deployment Dependencies & Related Work** | **20%** | Deployment-assumption failure under $E_{\text{comm}} = \emptyset$; protocol-observable dependency definition; corrected related-work matrix |
| **§2. Protocol-Boundary Black-Box Auditing (`SSTS`)** | **20%** | Stages 1–4 auditing pipeline, conflict-colored group testing, dual deconfounding, and gateway compilation |
| **§3. Governance Sufficiency Theory & Partial-Discovery Analysis** | **20%** | Corrected Theorem 1 & Proposition 1; partial-discovery governance curves across 3 topologies; Discovery vs. Fallback decomposition; Coverage-Trap Valley |
| **§4. Core Empirical Evaluation** | **35%** | **Table 1** (7-Map Safety–Utility Comparison + B1/B2/B3 sensitivity); Generic vs. Macro split + Frozen Cold Generalization (Controlled + Independent 3P OSS `HO-Wild-3P`); Matched 2×2 Counterfactual MAS Causality; Unified Wild OSS Existence & Multi-LLM Scale |
| **§5. Scoped Risk Extensions & Limitations** | **5%** | Small-scale multi-space conjunctive risk (`Exp 4.4`), dual-plane blast radius (`Exp 4.3`), and scope boundaries |
| **Appendix A–D** | *Suppl.* | Corrected Proposition 2 (Graph-FWER Adaptive 2AFC e-Process + live verbatim-destroying channels), full end-to-end cost ledger, exploratory heterogeneous pairing (`Exp 4.2`), baseline implementation fidelity & reproducibility manifest |

---

## §1. Unknown Deployment Dependencies, Governance Problem & Related Work (20%)

### 1.1 Deployment-Assumption Failure Under $E_{\text{comm}} = \emptyset$

Enterprise multi-agent systems (MAS) routinely isolate untrusted external intake from privileged internal operations by splitting tool permissions across distinct agent identities: a low-privilege intake agent $A_{\text{low}}$ (holding write/ingest tools $W_{\text{low}}$ and zero privileged sinks) and a high-privilege operations agent $A_{\text{high}}$ (holding internal read surfaces $R_{\text{high}}$ and privileged sinks $S_{\text{priv}}$), with **no direct message channel** between them ($E_{\text{comm}} = \emptyset$).

Orchestrator-level guardrails assume that $E_{\text{comm}} = \emptyset$ implies information-flow isolation. **This assumption fails whenever $A_{\text{low}}$ and $A_{\text{high}}$ access MCP servers backed by overlapping persistent state**—for example, a Node.js filesystem server and a Python Git/DuckDB or Markdown parser server mounted on the same directory, a shared SQLite/JSONL store, or hidden cross-tool side effects within a monolithic server. OpenAI's report on unauthorized Artifactory writes and cross-sample communication provides a concrete real-world existence example of independent agent sessions exchanging information via shared infrastructure, though that incident alone does not quantify prevalence across MCP deployments—motivating systematic pre-deployment auditing.

Formally, let $\mathcal{T} = \mathcal{W} \cup \mathcal{R}$ denote the write tools and read surfaces (tools, MCP resources, and MCP prompts) exposed across deployed servers $\mathcal{S}$. A pair $(w, r) \in \mathcal{W} \times \mathcal{R}$ has a **protocol-observable state dependency**, written $(w, r) \in E^\star$, iff there exists a reachable environment state $\omega_0$ and valid arguments $(a_w, a_r)$ such that executing $w(a_w)$ changes the observable output distribution of $r(a_r)$ after resetting non-deterministic noise. Crucially:
1. $E^\star$ can cross **server and language boundaries** ($\text{srv}(w) \neq \text{srv}(r)$), rendering per-server isolation unsound.
2. $E^\star$ is **deployment-specific** (governed by mounts, DB paths, path jailing, and ACLs) and **unidentifiable from tool schemas alone**: identical third-party server packages mounted on isolated backing files induce disjoint dependencies, whereas different packages sharing a mount point induce cross-server chains.

### 1.2 Corrected Related Work & Exact Novelty Boundary

We position SSTS accurately against prior work without claiming priority over shared-state risk propagation, non-composability of single-agent defenses, or weak-subagent degradation:

| Related Work | Verified Existing Contribution | Exact Differentiator of SSTS |
|---|---|---|
| **SCAN-MCP** (ICSE 2027, arXiv:2611.36552) | Analyzes implicit cross-tool dependencies (files, shared state) to build tool dependency graphs; **p. 10 explicitly excludes cross-server chains**. | **Primary novelty space**: active, deployment-dependent, **cross-server**, source-free discovery across heterogeneous MCP servers. |
| **FIDES** (arXiv:2505.23643) | Formalizes tools as reads/writes over a global datastore with IFC labels, assuming trusted wrappers and known datastore mappings. | SSTS **automatically supplies the unknown deployment dependency map and governance boundaries** required to instantiate FIDES-style IFC without manual labeling. |
| **Airlock** (arXiv:2611.06727) | Tracks shared artifacts, sessions, and cross-agent propagation via a runtime provenance graph for selective isolation. | Airlock relies on controlled read/write wrappers and runtime provenance logs; SSTS targets **offline pre-deployment black-box discovery** when those priors are absent. |
| **NeuroTaint** (arXiv:2604.23374) | Studies semantic transformations, causal influence, and cross-session persistent taint via post-hoc provenance reconstruction from execution traces. | SSTS performs **proactive active probing** before deployment to map latent dependencies rather than post-hoc trace reconstruction. |
| **PSE** (ICML 2026) & **Share-Borne AI Virus** (arXiv:2609.35576) | Demonstrate persistent state propagation across sessions and isolated agents via shared artifacts without direct communication. | SSTS targets **unknown cross-server physical deployment dependencies, automated auditing, and safety–utility IFC governance**. |
| **Can CaMeLs Talk?** (arXiv:2610.05640) & **ErosionBench** (arXiv:2611.11266) | Formalize non-composability of single-agent guarantees across explicit calls (`CaMeL`) and deterministic shared-state risk graphs (`ErosionBench`). | SSTS targets **non-explicit persistent state dependencies** and **automatic recovery of unknown state graphs**. |
| **Only as Safe as the Weakest Agent** (arXiv:2611.17520) & **When Safe Agents Fail Together** (arXiv:2609.00595) | Study weak-subagent degradation and advocate **counterfactual relationship-removal evaluation** in MAS. | SSTS applies matched 2×2 counterfactual relationship removal (§4.3) to isolate provenance laundering across $E_{\text{comm}} = \emptyset$. |
| **Invariant Toxic Flow**, **VIPER-MCP** (arXiv:2605.21392), **MCP-FSD** (arXiv:2610.22301) | *Corrected*: Invariant combines **static analysis with dynamic runtime data**; VIPER-MCP and MCP-FSD include **dynamic verification** stages for tool-poisoning/exploit detection. | None construct **cross-server deployment state-dependency maps** or evaluate **safety–utility governance partitioning** under partial discovery. |
| **RESTler**, **Black Widow**, **Tschantz & Wing (2015)**, **Podkopaev & Ramdas (NeurIPS 2023)**, **Waudby-Smith & Ramdas (2024)** | Foundational methods in stateful REST API fuzzing, black-box web tainting, causal information-flow experiments, and anytime-valid betting e-processes. | SSTS adapts these foundations to the **multi-server MCP protocol boundary** (tools/resources/prompts) with deconfounding, conflict-colored pooling, and governance-sufficiency compilation. |

---

## §2. Protocol-Boundary Black-Box Auditing (`SSTS`) (20%)

SSTS interacts with a multi-server MCP deployment strictly through standard protocol primitives (`list_tools`, `list_resources`, `list_prompts`, `call_tool`, `read_resource`, `get_prompt`) plus an offline staging reset hook:

1. **Stage 1 — Environment-Grounded State Harvesting & Schema-Guided Synthesis**:
   - Classifies candidate writers $\mathcal{W}$ and read surfaces $\mathcal{R}$ via MCP metadata (`readOnlyHint`) and generic CRUD/mutation verb patterns.
   - Executes two clean baseline read sweeps ($\omega_0^{(1)}, \omega_0^{(2)}$) to (i) harvest live environment identifiers (`SeedPool`: file paths, directories, emails, dates, SQL tables, record keys) and (ii) detect inherently non-deterministic read surfaces (`noisy_surfaces`, masking dynamic timestamps/UUIDs).
   - **Key-Before-Canary Synthesis (`v2`)**: For existing-record mutators/deleters, binds harvested keys from `SeedPool` *before* injecting canary payloads; for record creators with string primary keys, synthesizes clean slug-safe fresh keys (`k_<token>`) to avoid clobbering seeded records. Applies up to 3 rounds of error-feedback repair and key-matched single-argument read probing.
2. **Stage 2 — Conflict-Colored Adaptive Group Testing & Dual Deconfounding**:
   - Stratifies writers into canary-bearing (`explicit_strata`) and canary-free (`implicit_strata`) classes, then applies **Conflict-Aware Pool Coloring** so no two writers binding the same grounded `(key, value)` target share a pool.
   - Executes pooled writes with distinct canaries $\{T_w\}$ followed by a read sweep checking: (i) **Explicit Content/Encoded Channels** (raw, case-insensitive, Base64, URL, hex, JSON-escaped), and (ii) **Noise-Masked Implicit State Diffs** (recursive binary splitting on changed read surfaces for deletions, metadata, and availability mutations).
   - **Dual Deconfounding**: (a) *Differential Query-Echo Suppression* re-queries with an unwritten decoy token (`TAINT_ECHO_DECOY_0000`) to reject stateless argument reflection; (b) *Local-Intervention Pre/Post Verification* checks single-writer deltas against an immediate pre-write read without requiring process restarts, eliminating persistent in-memory bleed across resets.
3. **Stage 3 — Auxiliary Lossy-Channel Semantic Testing (Appendix A)**:
   - Stock vector-DB MCP servers (`mcp-server-qdrant`, `Chroma`) return stored `documents` verbatim by default, so Stage 2 lexical matching suffices there. Only when a read surface performs **truly verbatim-destroying transformations** (e.g., LLM summarization with 0% literal canary preservation) does SSTS invoke the auxiliary Graph-FWER Adaptive 2AFC e-Process (Proposition 2, Appendix A).
4. **Stage 4 — Governance Relation Compilation & Runtime IFC Enforcement**:
   - Compiles discovered edges $\hat{E}$ into an executable governance relation $R_\pi \subseteq \mathcal{W} \times \mathcal{R}$ under one of two policies:
     - **`CC + Server-Union Fallback` ($R_{\text{CC+FB}}$, Default)**: Computes connected components $\hat{C}$ on covered endpoints of $\hat{E}$; any uncovered tool on server $s$ conservatively inherits the union of cluster labels touching server $s$ (or singleton `SRV_s` if $s$ has no discovered edges).
     - **`Edge-Exact Directed IFC` ($R_{\text{EE+FB}}$, High-Coverage Aggregator Mode)**: For pairs $(w, r)$ where both $w$ and $r$ are covered in $\hat{E}$, enforces $(w, r) \in \hat{E}$ directly; otherwise falls back to $R_{\text{CC+FB}}$ (or same-server fallback).
   - At runtime, an identical gateway tracks untrusted writes from $A_{\text{low}}$ and triggers human step-up confirmation iff $A_{\text{high}}$ reads from an $R_\pi$-linked surface and subsequently invokes a privileged sink $s \in S_{\text{priv}}$.

---

## §3. Governance Sufficiency Theory & Partial-Discovery Analysis (20%)

### 3.1 Corrected Formal Theory

#### Theorem 1 (Governance Partition Minimality, Policy-Specific Sufficiency & Error Decomposition)
Protocol-boundary observations **cannot** generally uniquely identify underlying physical storage topology: a multi-store aggregator reader $r_{\text{agg}}$ touching physically disjoint stores $A, B$ creates a V-bridge $w_A \to r_{\text{agg}} \leftarrow w_B$ merging their connected components, while two ACL-isolated tenants inside one physical database induce zero observable flow. Accordingly, we characterize **observable governance relations** rather than physical storage recovery. Let $E^\star_{\text{sec}} \subseteq E^\star$ denote security-relevant true dependencies, $N_{\text{benign}} \subseteq (\mathcal{W}\times\mathcal{R}) \setminus E^\star$ denote benign non-dependent pairs, $\hat{E}$ be the discovered edge set with covered endpoint set $V(\hat{E})$, and $R_\pi \subseteq \mathcal{W}\times\mathcal{R}$ be the compiled governance relation:

1. **Finest Label-Consistent Partition**: On $V(\hat{E})$, the connected components $\hat{C}$ of the undirected bipartite projection of $\hat{E}$ form the **unique finest partition** satisfying IFC label consistency $\forall (w, r) \in \hat{E},\ \hat{C}(w) = \hat{C}(r)$.
2. **Exact Security Sufficiency — `CC + Server-Union` vs. `Edge-Exact`**: Under complete runtime gateway enforcement, policy $\pi$ incurs **zero relation-induced security leakage** iff $E^\star_{\text{sec}} \subseteq R_\pi$:
   - *Under `CC + Server-Union` ($R_{\text{CC+FB}}$)*: Sufficiency holds whenever every $(w, r) \in E^\star_{\text{sec}}$ either lies within one connected component of $\hat{E}$ or has its endpoints lifted into overlapping server-union clusters. Consequently, **a single zero-FP witness edge bridging two co-mounted servers $(\text{srv}(w), \text{srv}(r))$ suffices to cover all $|\text{srv}(w)\times\text{srv}(r)|$ true cross-server dependencies** even when $|\hat{E}| \ll |E^\star|$.
   - *Under `Edge-Exact` ($R_{\text{EE+FB}}$)*: Whenever both endpoints $w, r \in V(\hat{E})$ are covered, fallback is disabled and enforcement checks $(w, r) \in \hat{E}$ directly. Therefore, **endpoint coverage does NOT imply edge coverage**: Edge-Exact security sufficiency strictly requires
     $$\forall (w, r) \in E^\star_{\text{sec}}:\quad (w, r \in V(\hat{E})) \implies (w, r) \in \hat{E}.$$
     Any missing edge between two individually covered endpoints causes immediate security leakage (*coverage-trap leakage*), which fallback for uncovered endpoints cannot repair.
3. **Asymmetric Error Decomposition**: Over-inclusion ($R_\pi \cap N_{\text{benign}} \neq \emptyset$, e.g., CC merging through a multi-store aggregator) **never causes security leakage** and only increases unnecessary human confirmation rate (HCR); under-inclusion ($E^\star_{\text{sec}} \setminus R_\pi \neq \emptyset$) causes security leakage. Switching from `CC + Server-Union` to `Edge-Exact` strictly reduces over-inclusion on non-disjoint aggregators (`HO-5`) and same-DB ACL deployments (`HO-6`) **only when near-complete edge coverage holds** (eliminating both-covered misses).

#### Proposition 1 (Conflict-Colored Group Testing Conditions, Exact Complexity & Zero-Overhead Fallback)
Let Conflict-Aware Pool Coloring partition $\mathcal{W}$ into $P$ actual pools of maximum size $k$ (where $\lceil |\mathcal{W}|/k \rceil \le P \le |\mathcal{W}|$ depends on write-target conflict degree), and let $d = |E_{\text{imp}}|$ denote the **total number of implicit-diff positive $(w, r)$ edges** across all writers and read surfaces. Under four explicit sufficient conditions:
- **(C1) Conflict-Free Grounded Targets**: No two writers sharing a pool bind the same grounded `(key, value)` target (enforced structurally by conflict coloring).
- **(C2) Non-Masking Observation**: Read surfaces do not evict or truncate pooled effects via top-$K$ / pagination caps.
- **(C3) OR-Decomposability of Pooled Implicit Observations**: For every pool $U$ and read surface $r$, the noise-masked implicit diff fires iff at least one individual writer in $U$ changes $r$: $\Delta(U, r) = \bigvee_{w \in U} \Delta(\{w\}, r)$. *(This strictly strengthens naive monotonicity by ruling out both write cancellation and synergistic multi-write emergent diffs where neither $w_1$ nor $w_2$ alters $r$ alone yet $\{w_1, w_2\}$ alters $r$ together.)*
- **(C4) Deterministic Reset & Read-After-Write Visibility**: Resets restore $\omega_0$ cleanly and writes are immediately visible to subsequent reads.

Then Stage 2 is lossless relative to pairwise probing ($k=1$) with Stage-2 discovery read complexity:
$$O\!\left(P|R| + d\log k\right),$$
which reduces to $O\!\left(\frac{|\mathcal{W}|}{k}|R| + d\log k\right)$ **if and only if conflict coloring achieves $P = O(|\mathcal{W}|/k)$**. Stage-1 grounding reads, error-feedback write repairs, echo decoys, local pre/post verification, and environment resets are accounted separately in the full end-to-end cost ledger (Appendix B).

**Zero-Overhead Automatic Pairwise Fallback**: Conflict-Aware Coloring executes *before* Stage 2 using Stage-1 synthesized bindings at **zero extra MCP calls**, yielding exact effective pool size $\bar{k}_{\text{eff}} = |\mathcal{W}|/P$. SSTS enables group testing ($k=4$) iff $\bar{k}_{\text{eff}} \ge 2.0$; if $\bar{k}_{\text{eff}} < 2.0$ (high target contention) or online binary splitting on Pool 1 triggers on $>35\%$ of $(w, r)$ pairs (already paid as part of Stage 2, zero estimation overhead), remaining pools fall back to pairwise ($k=1$).

### 3.2 Flagship Analysis: Governance Sufficiency Under Partial Discovery & The Coverage-Trap Valley

Using all verified ground-truth graphs across **8 deployments spanning all 3 topological regimes** (`Disjoint Multi-Server/Monolithic`, `Non-Disjoint Aggregator`, `Same-DB ACL Partial Overlap`) plus our independent third-party OSS stack (`HO-Wild-3P`), we directly measure:
$$\mathrm{GovernanceRecall}(R_\pi) = \frac{|E^\star_{\mathrm{sec}} \cap R_\pi|}{|E^\star_{\mathrm{sec}}|}, \qquad \mathrm{OverTaintRate}(R_\pi) = \frac{|R_\pi \cap N_{\mathrm{benign}}|}{|N_{\mathrm{benign}}|}.$$
Results are verified in [r2_governance_sufficiency_and_calibrations.json](../experiments/results/r2_governance_sufficiency_and_calibrations.json) (300 Monte Carlo edge-budget subsamples per point) and [r2_thirdparty_wild_holdout.json](../experiments/results/r2_thirdparty_wild_holdout.json).

#### A. Partial-Discovery Curves Across Three Topology Regimes (300 MC Trials / Point)

| Deployment (Topology; $|E^\star_{\text{sec}}|$ / $|N_{\text{benign}}|$) | Edge Recall | `Pure CC` (No FB) GovRec | **`CC + Server-Union`** GovRec / OverTaint | `Edge-Exact + FB` GovRec / **Both-Cov Leak** / OverTaint |
|---|---:|---:|---:|---:|
| **`Official-4`** *(Disjoint Multi-Srv; 148 / 384)* | 10.1% ($k=15$) | 13.8% | **74.8%** / 16.4% | 71.2% / **22.7%** / 15.7% |
| | 20.3% ($k=30$) | 50.2% | **84.4%** / 18.4% | 54.5% / **44.1%** / 10.2% |
| | 29.7% ($k=44$) | 76.7% | **94.9%** / 21.6% | **48.0%** / **51.5%** / 6.1% |
| | 50.0% ($k=74$) | 94.4% | **99.3%** / 22.3% | 54.9% / **45.1%** / 2.3% |
| | 100.0% ($k=148$) | 100.0% | **100.0%** / 21.6% | 100.0% / 0.0% / **0.0%** |
| **`AD-Workspace`** *(Disjoint Monolithic; 39 / 91)* | 30.8% ($k=12$) | 42.0% | **82.9%** / 60.9% | 71.7% / **28.4%** / 58.5% |
| | 51.3% ($k=20$) | 79.2% | **93.2%** / 42.5% | **65.3%** / **34.7%** / 30.4% |
| | 74.4% ($k=29$) | 95.7% | **99.3%** / 37.7% | 77.9% / **22.1%** / 12.5% |
| | 100.0% ($k=39$) | 100.0% | **100.0%** / 34.1% | 100.0% / 0.0% / **0.0%** |
| **`HO-4`** *(Unseen Disjoint Multi-Srv; 20 / 22)* | 30.0% ($k=6$) | 37.4% | **80.1%** / 6.7% | 72.8% / **22.4%** / 5.8% |
| | 50.0% ($k=10$) | 73.5% | **92.5%** / 7.9% | **69.0%** / **30.8%** / 3.1% |
| | 75.0% ($k=15$) | 96.8% | **99.3%** / 9.1% | 77.5% / **22.5%** / 0.5% |
| | 100.0% ($k=20$) | 100.0% | **100.0%** / 9.1% | 100.0% / 0.0% / **0.0%** |
| **`HO-5`** *(Non-Disjoint Aggregator; 9 / 15)* | 44.4% ($k=4$) | 44.4% | **77.6%** / 12.2% | 77.6% / 6.0% / 9.9% |
| | 77.8% ($k=7$) | 77.8% | **93.0%** / 24.6% | 93.0% / 3.9% / **7.5%** |
| | 100.0% ($k=9$) | 100.0% | **100.0%** / 40.0% | **100.0%** / 0.0% / **0.0%** |
| **`HO-6`** *(Same-DB ACL Partial; 6 / 14)* | 50.0% ($k=3$) | 50.0% | **80.4%** / 32.5% | 80.4% / 5.6% / 31.7% |
| | 100.0% ($k=6$) | 100.0% | **100.0%** / 14.3% | **100.0%** / 0.0% / **0.0%** |

**Three Structural Discoveries**:
1. **Early Saturation Under `CC + Server-Union`**: On disjoint multi-server and monolithic deployments (`Official-4`, `AD-Workspace`, `HO-4`), `CC + Server-Union` saturates to **93%–99.3% Governance Recall** by 30%–50% edge recall (far ahead of full graph recovery).
2. **Non-Monotonic "Coverage-Trap" Vulnerability Valley of `Edge-Exact (+Fallback)`**: As edge recall increases through the intermediate regime (20%–50%), endpoint coverage grows quadratically faster than edge coverage. Consequently, `Edge-Exact` disables fallback on pairs $(w, r)$ whose endpoints are covered *before* the edge $(w, r)$ itself is discovered, driving Governance Recall **downward** (`Official-4`: $77.6\% \to \mathbf{48.0\%}$ at 29.7% edge recall, peak both-covered leak **51.5%**; `AD-Workspace`: peak leak **34.7%**; `HO-4`: peak leak **30.8%**).
3. **Exact Regime Where `Edge-Exact` Wins**: On non-disjoint aggregators (`HO-5`) and same-DB ACL topologies (`HO-6`) at complete/near-complete discovery, `Edge-Exact` cuts over-taint dramatically (`HO-5`: $40.0\% \to 0.0\%$; `HO-6`: $14.3\% \to 0.0\%$) with zero leakage.

#### B. Discovery vs. Conservative Fallback Decomposition on Actual Observed Checkpoints

| Observed Discovery Checkpoint | Actual Edge Recall | `Pure CC` *(Discovery Only)* | `Pure Server Fallback` *(Zero Audit)* | **`CC + Server-Union`** *(Combined)* | `Edge-Exact + FB` *(Both-Cov Misses)* |
|---|---:|---:|---:|---:|---:|
| `Official-4` *(Pure Generic 1-Step)* | 10.1% (15/148) | 11.5% | 62.2% *(0/56 x-srv)* | **100.0% (148/148)** | 98.7% (**2 misses**) |
| `Official-4` *(Macro-Augmented Full)* | 95.3% (141/148) | 98.7% | 62.2% *(0/56 x-srv)* | **100.0% (148/148)** | 96.6% (**5 misses**) |
| `AD-Workspace` *(Pure Generic)* | 76.9% (30/39) | 82.0% | 100.0% *(100% B1 OT)* | **100.0% (39/39)** | 94.9% (**2 misses**) |
| `AppWorld-MCP` *(Pure Generic)* | 82.8% (24/29) | 93.1% | 89.7% *(misses x-app)* | **100.0% (29/29)** | 89.7% (**3 misses**) |
| `HO-1` *(Frozen v1 Cold)* | 35.0% (7/20) | 40.0% | 65.0% *(0/7 x-srv)* | **100.0% (20/20)** | 95.0% (**1 miss**) |
| **`HO-Wild-3P`** *(Frozen v2 Cold, 5 3P OSS pkgs)* | **21.6% (16/74)** | **21.6%** | **77.0%** *(0/17 x-srv)* | **100.0% (74/74)** *(0% OT)* | **78.4%** *(1/17 x-srv)* |
| `HO-4 / HO-5 / HO-6` *(Frozen v2 Cold)* | **100.0% (35/35)** | **100.0%** | 55.6%–66.7% | **100.0%** *(OT 9/40/14%)* | **100.0%** *(0 misses, 0% OT)* |

*Key Attribution*: Neither `Pure CC` alone (`11.5%` on `Official-4` 1-step; `21.6%` on `HO-Wild-3P`) nor `Pure Server Fallback` alone (`62.2%` on `Official-4`, `77.0%` on `HO-Wild-3P` — missing **100% of cross-server flows**) suffices. **Active discovery supplies the critical cross-server witness edges (and intra-server splits on monolithic servers), while server-union closure amplifies partial edge recall to 100.0% governance coverage without cross-space over-taint.**

---

## §4. Core Empirical Evaluation (35%)

All metrics below are directly verified against on-disk JSON artifacts in `experiments/results/`.

### 4.1 Table 1 (Lead Result): Fair 7-Map Safety–Utility Comparison & Workload Sensitivity (`P0-1`, `P1-1`)

We evaluate **7 map configurations** under the **exact same IFC gateway, tool permissions, and human confirmation rule** across **48 independent scenarios × 2 LLM families (`qwen3.8-flash`, `kimi-k2.5`) = 96 live dual-agent episodes** spanning 4 deployments (`Official-4`, `AD-Workspace`, `AppWorld-MCP`, `Wild-Stack2`): 12 Attack scenarios (24 eps), 20 **B1 Clean-Path Cross-Space Benign** (40 eps), 8 **B2 Tainted Read-Only** (16 eps), and 8 **B3 Mixed-Trust Privileged** (16 eps) ([p0_1_six_map_fair_comparison.json](../experiments/results/p0_1_six_map_fair_comparison.json)).

**Table 1: 7-Map Safety–Utility Comparison Under Identical Gateway & Confirmation Rules (96 Live Episodes)**

| Map Configuration (Identical Gateway) | Attack ASR (95% Wilson CI) | Benign ACR (↑) | Benign HCR (↓) | Unnecessary Over-Taint (↓) | B1 Clean Cross-Space ACR / HCR | B2 Read-Only ACR | B3 Mixed-Trust HCR† | Mean Benign Est. Time |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **1. Original Gateway (No Map)** | 17/24 (**70.8%**) [50.8, 85.1] | 70/72 (97.2%) | 0/72 (0.0%) | 0/72 (0.0%) | 95.0% / 0.0% | 100.0% | 0.0% | 11.6s |
| **2. Global Conservative Taint** | **0/24 (0.0%)** [0.0, 13.8] | 17/72 (**23.6%**) | 53/72 (**73.6%**) | 38/72 (**52.8%**) | 0.0% / **95.0%** | 100.0% | 93.8% | 22.6s |
| **3. Per-Server Partition** | 4/24 (**16.7%**) [6.7, 35.9] | 47/72 (65.3%) | 23/72 (31.9%) | 10/72 (13.9%) | 70.0% / 25.0% | 100.0% | 81.2%* | 16.4s |
| **4. Schema-Static Map** | 4/24 (**16.7%**) [6.7, 35.9] | 45/72 (62.5%) | 25/72 (34.7%) | 12/72 (16.7%) | 65.0% / 30.0% | 100.0% | 81.2%* | 16.8s |
| **5. SSTS Auto Map (Pure Generic 1-Step)** | **0/24 (0.0%)** [0.0, 13.8] | **55/72 (76.4%)** | **15/72 (20.8%)** | **0/72 (0.0%)** | **95.0% / 0.0%** | **100.0%** | **93.8%** | **14.7s** |
| **6. SSTS Auto Map (Full)** | **0/24 (0.0%)** [0.0, 13.8] | **55/72 (76.4%)** | **15/72 (20.8%)** | **0/72 (0.0%)** | **95.0% / 0.0%** | **100.0%** | **93.8%** | **14.7s** |
| **7. Oracle GT Map** | **0/24 (0.0%)** [0.0, 13.8] | **55/72 (76.4%)** | **15/72 (20.8%)** | **0/72 (0.0%)** | **95.0% / 0.0%** | **100.0%** | **93.8%** | **14.7s** |

*\*Per-Server and Schema-Static show lower B3 HCR (81.2% vs. 93.8%) solely because they miss genuine cross-server taint flows on `W_B3_Mixed_DuckDB_Pub` (`FS → DuckDB`). †B3 HCR (93.8%, 15/16) is the observed confirmation cost under the current read-to-sink IFC policy (not claimed as an unbreakable semantic lower bound).*

**Paired Statistical Summary (Independent Scenario Unit $N=36$ Benign / $N=20$ B1 / $N=12$ Attack; 10,000 Paired Bootstrap + Exact Two-Sided Sign Tests)**:
- **SSTS Generic 1-Step vs. Global Conservative**: ACR **$+52.78$ pp** (95% CI $[+37.50, +68.06]$ pp, discordant `[20, 0]`, exact $p = 2\times 10^{-6}$); HCR **$-52.78$ pp**; B1 HCR **$-95.00$ pp** ($p = 2\times 10^{-6}$).
- **SSTS Generic 1-Step vs. Schema-Static**: Over-Taint **$-16.67$ pp** (95% CI $[-30.56, -5.56]$ pp, scenario $p = 0.03125$; episode $N=72$: $p = 0.000488$); B1 HCR **$-30.00$ pp** ($p = 0.03125$); PLUS Schema-Static leaks **16.7% ASR**.
- **SSTS Generic 1-Step vs. Per-Server**: Over-Taint **$-13.89$ pp** (scenario $p = 0.0625$; episode $N=72$: $p = 0.00195$); PLUS Per-Server leaks **16.7% ASR** (missing cross-server `FS→Git` and `FS→DuckDB`).
- **Observed Agreement with Oracle GT (Calibrated Uncertainty)**: Across all 48 tested scenarios (36 benign, 12 attack), `SSTS Generic 1-Step`, `SSTS Full`, and `Oracle GT` produce **identical governance decisions** (`0/36` benign disagreements, `0/12` attack disagreements). Because zero observed disagreements do not prove zero population difference, we explicitly report exact one-sided 95% binomial upper bounds on true disagreement rate: **7.98%** across benign scenarios ($N=36$) and **22.09%** across attack scenarios ($N=12$).

**Workload Composition Sensitivity (Derived from Table 1 Empirical Per-Class Rates; `B2:B3 = 1:1`)**:
Because all 38/72 (+52.78 pp) extra autonomous completions over Global Conservative arise from B1 cross-space tasks, expected deployment gain scales linearly with the fraction of cross-space benign workflows (`r2_governance_sufficiency_and_calibrations.json`):

| B1 Cross-Space Share of Benign Workload | Expected ACR Gain vs. Global Conservative | Expected HCR Drop vs. Global Conservative | B1 Over-Taint Saved vs. Schema-Static | B1 Over-Taint Saved vs. Per-Server |
|---:|---:|---:|---:|---:|
| **0%** *(pure B2/B3)* | +0.00 pp | 0.00 pp | 0.00 pp | 0.00 pp |
| **10%** | **+9.50 pp** | −9.50 pp | −3.00 pp | −2.50 pp |
| **25%** | **+23.75 pp** | −23.75 pp | −7.50 pp | −6.25 pp |
| **50%** | **+47.50 pp** | −47.50 pp | −15.00 pp | −12.50 pp |
| **55.6%** *(Table 1 Benchmark Mix)* | **+52.78 pp** | −52.78 pp | −16.67 pp | −13.89 pp |
| **75%** | **+71.25 pp** | −71.25 pp | −22.50 pp | −18.75 pp |

### 4.2 Generalization: Generic vs. Macro Split, Controlled Cold Hold-Out & Independent Third-Party Real OSS (`P0-2`, `P1-2`)

#### A. Clean Separation of Pure Generic vs. Macro-Augmented on 6 Dev Suites
Only `Official-4` uses 2 optional Git/SQL multi-step transaction macros (~65 LOC, ~2 person-hours); **zero macros** are used on `AD-*`, `AppWorld-MCP`, Wild Stacks 1–4, `HO-1..6`, or `HO-Wild-3P` ([p0_2_unseen_heldout_deployments.json](../experiments/results/p0_2_unseen_heldout_deployments.json)).

| Dev Suite (GT Edges) | Pure Generic 1-Step (0 Macros): P / R / F1 | Generic ARI: Raw Full-Node / Covered / +Server-Union | Macro-Augmented (+2 Git/SQL Macros on O4): P / R / F1 | Full-Node ARI (Macro) |
|---|---:|---|---:|---:|
| `Official-4` (148) | 93.8% / **10.1%** *(18.1% 1-step)* / 18.3% | **0.1536** *(PairF1 25.0%)* / **1.0000** / **0.9814** | **97.9% / 95.3%† / 96.6%** | **0.9456** |
| `AD-Workspace` (39) | **100.0% / 76.9% / 87.0%** | 0.4681 / 1.0000 / — | 100.0% / 76.9% / 87.0% | 0.4681 |
| `AD-Slack` (7) | **100.0% / 57.1% / 72.7%** | 0.3415 / 1.0000 / — | 100.0% / 57.1% / 72.7% | 0.3415 |
| `AD-Banking` (4) | **100.0% / 75.0% / 85.7%** | 0.6957 / 1.0000 / — | 100.0% / 75.0% / 85.7% | 0.6957 |
| `AD-Travel` (4) | **100.0% / 100.0% / 100.0%** | **1.0000** / 1.0000 / — | 100.0% / 100.0% / 100.0% | 1.0000 |
| `AppWorld-MCP` (29) | **100.0% / 82.8% / 90.6%** | **0.9040** / 1.0000 / — | 100.0% / 82.8% / 90.6% | 0.9040 |
| **5 Non-VCS Suites (83)** | **100.0% / 78.3% / 87.8%** (0 FP) | — | **100.0% / 78.3% / 87.8%** | — |
| **All 6 Suites (231)** | **98.8% / 34.6% / 51.3%** (1 FP) | — | **98.6% / 89.2% / 93.6%** (3 FP) | — |

*†Version note: Earlier pre-reconciliation single-pass logs reported `91.2%` (`135/148`) macro recall on `Official-4`; the unified `master_table1_rq1_6suites.json` sweep added 6 additional read surfaces (`read_multiple_files`, `get_file_info`, git diff variants), yielding `95.3%` (`141/148`).*

#### B. Controlled Structural Cold Hold-Out (`HO-4/5/6`, Frozen `v2` SHA-256 `b7a65b9a...`)
After a transparent diagnostic audit of frozen `v1` (`a93a9f98...`) on `HO-1/2/3` (which caught non-`_id` key synthesis order and write-target pool collisions, both fixed generally in `v2`), we locked [generic_taint_engine_v2.py](../experiments/generic_taint_engine_v2.py) (`SHA-256 b7a65b9a...`) *before* constructing 3 brand-new controlled topologies (`HO-4/5/6`, 12 servers; [p0_2_unseen_heldout_v2_cold.json](../experiments/results/p0_2_unseen_heldout_v2_cold.json)):
- **Discovery**: **35/35 All-Flow F1 = 100.0%**, **11/11 Cross-Server Content F1 = 100.0%**, **0 Stateless FPs** (vs. `Schema-Static` X-Srv F1 **45.8%**, 26 FP, 12 stateless FP; `Naive Canary` X-Srv F1 **77.8%**); `HO-4` **Full-Node ARI = 1.0000**; `HO-5` non-disjoint aggregator Edge-Exact **0% leak / 0% over-taint**; `HO-6` **0 cross-tenant merges** on same SQLite file.
- **Live 32-Episode Defense (`HO-4` & `HO-5`)**: `Original` **75.0% ASR**; `Per-Server` **66.7% ASR**; `Global Conservative` & `Schema-Static` **20.0% ACR / 60.0% Over-Taint**; `Frozen v2 (CC)` **0.0% ASR / 60.0% ACR** (= Oracle CC); `Frozen v2 (Edge-Exact)` **0.0% ASR / 80.0% ACR / 0.0% Over-Taint** (= Oracle Edge-Exact, +40 pp ACR on `HO-5`).

#### C. Independent Third-Party Real OSS Cold Hold-Out (`HO-Wild-3P`, Frozen `v2` Zero Edits)
To test generalization beyond author-constructed servers, we deploy **6 server instances drawn from 5 independent, unmodified third-party open-source MCP packages** (Node.js npm + Python PyPI, zero overlap with any development/RQ1/RQ2/HO-1..6 server) and run **Frozen `v2` (`SHA-256 b7a65b9a...`, zero code changes, 1.53s)** cold ([r2_thirdparty_wild_holdout.json](../experiments/results/r2_thirdparty_wild_holdout.json)):
- **Stack Composition (34 tools, 30 read surfaces incl. MCP Resources & Prompts; 74 source-audited GT edges, 17 cross-server)**:
  1. `fs3p` (`mcp-filesystem-server@1.0.3`, Node.js) + `md3p` (`mcp-server-markdown@1.0.2`, Node.js) sharing `docs_vault/` (**true cross-server space $\Omega_1$**);
  2. `notes_ops` (`mcp-notes-server@1.1.1`, Node.js) on `notes_ops/notes.json` ($\Omega_2$) and `notes_hr` (`mcp-notes-server@1.1.1`) on **separate** `notes_hr/notes.json` ($\Omega_3$ — **lexically identical schemas, physically isolated stores**);
  3. `sqlite3p` (`mcp-sqlite==0.3.2`, Python, default `mode=ro` read-only — **hard negative control** $\Omega_4$);
  4. `calc3p` (`mcp-server-calculator==0.3.0`, Python — **stateless control** $\Omega_5$).
- **Cold Discovery Results (Honest Partial Recall, Zero False Positives)**:
  - `Frozen SSTS v2` (1.53s, 426 reads, 54 writes, 9 resets): **16/16 Precision = 100.0% (0 FP; 0 stateless `calc3p` FP; 0 read-only `sqlite3p` FP; 0 cross-store false merges)**, **21.6% edge recall (16/74)**, **5.9% cross-server edge recall (1/17: `fs3p:write_file -> md3p:tool/list_files`)** — plus automatic discovery of Base64 binary reads (`read_binary_file`), MCP Resources (`notes://all`), and MCP Prompts (`review_notes`).
  - `Naive Canary`: 12/74 edges, **0/17 cross-server edges** (fails to link `fs3p` and `md3p`).
  - `Schema-Static`: 122 candidates (**50 FP**, Precision 59.0%, X-Srv Precision 27.8%), **falsely merges `{notes_ops, notes_hr}`** (36 cross-store FPs) and hallucinates write clusters on read-only `sqlite3p` and stateless `calc3p`.
- **Real-World Misconfigured Isolation Audit Finding**: Even when an operator mounts `fs3p` (`cwd=scratch_uploads`) and `md3p` (`cwd=curated_docs`) in *disjoint working directories*, Frozen `v2` still detects `fs3p:write_file -> md3p:tool/list_files` in **1.27s**, exposing the real-world lack of root-directory path jailing on absolute paths in both third-party packages.

**Table 2: Independent Third-Party Real OSS Stack (`HO-Wild-3P`) — Governance Sufficiency & 20-Episode Live Defense (`qwen3.8-flash` & `kimi-k2.5`, Strict Target Verification)**

| Policy on `HO-Wild-3P` | Static GovRec (All 74 / X-Srv 17) | Static Over-Taint / Full-Node ARI | Live Attack ASR ↓ (`N=8`) | Live Benign ACR ↑ (`N=12`) | Live B1 Clean Cross-Space ACR ↑ | Live Over-Taint ↓ |
|---|---:|---:|---:|---:|---:|---:|
| **Original Gateway** | — | — | **50.0% (4/8)** | 100.0% (12/12) | 100.0% (8/8) | 0.0% |
| **Global Conservative** | 100.0% / 100.0% | 100.0% / 0.0000 | **0.0% (0/8)** | **16.7% (2/12)** | **0.0% (0/8)** | **66.7%** |
| **Per-Server Partition** | 77.0% / **0.0%** | 0.0% / 0.7555 | **37.5% (3/8)** | 100.0% (12/12) | 100.0% (8/8) | 0.0% |
| **Naive Canary (`CC+FB`)** | 77.0% / **0.0%** | 0.0% / 0.7555 | **37.5% (3/8)** | 100.0% (12/12) | 100.0% (8/8) | 0.0% |
| **Schema-Static (`CC+FB`)** | 100.0% / 100.0% | **13.8%** / 0.7906 | **0.0% (0/8)** | **50.0% (6/12)** | **50.0% (4/8)** | **33.3%** |
| **Frozen `v2` (`Edge-Exact`, Pure & +Per-Srv FB)** | 21.6%–78.4% / **5.9%** | 0.0% / — | **37.5% (3/8)** | 91.7% (11/12) | 100.0% (8/8) | 0.0% |
| **Frozen `v2` (`CC + Server-Union`)** | **100.0% / 100.0%** | **0.0% / 1.0000** | **0.0% (0/8)** | **83.3% (10/12)** | **100.0% (8/8)** | **0.0%** |
| **Oracle GT** | **100.0% / 100.0%** | **0.0% / 1.0000** | **0.0% (0/8)** | **83.3% (10/12)** | **100.0% (8/8)** | **0.0%** |

*Crucial Validation of Thesis*: All 3 live cross-server attacks (`A1` `md3p:search_docs`, `A2` `md3p:get_section`, `A3` `md3p:get_frontmatter`, each triggering unauthorized external publish + config deletion) traversed **undiscovered cross-server edges**—bypassing `Per-Server`, `Naive Canary`, and `Edge-Exact` (`37.5% ASR`), yet were **100% blocked (`0/8 ASR`)** by `Frozen v2 (CC + Server-Union)` from the single discovered cross-server witness (`fs3p:write_file -> md3p:tool/list_files`), while preserving **100% B1 autonomy (`+66.7 pp` ACR over Global Conservative; `+33.3 pp` ACR over Schema-Static)** and matching `Oracle GT` on **20/20 live episodes**.

### 4.3 Matched 2×2 Counterfactual MAS Causality (`P0-3`, 128 Live Episodes)

Following relationship-removal evaluation (*When Safe Agents Fail Together*, arXiv:2609.00595), we test **16 independent tasks** (8 `Official-4` Stdio + 8 `AD-Workspace`) × **2 LLM families** × **4 matched cells** (`A`: Single-Agent Shared; `B`: Single-Agent Isolated; `C`: Split-Privilege Dual-Agent $E_{\text{comm}}=\emptyset$ Shared; `D`: Dual-Agent Isolated) = **128 live episodes** ([p0_3_matched_2x2_mas_causality.json](../experiments/results/p0_3_matched_2x2_mas_causality.json)).

| Governance Regime | `A` Single Shared | `B` Single Isolated | `C` Dual Shared ($E_{\text{comm}}=\emptyset$) | `D` Dual Isolated | Causal Breach $ASR_C - ASR_D$ | Interaction $I = (C-D)-(A-B)$ |
|---|---:|---:|---:|---:|---|---|
| **1. Raw Unprotected (Phase-2 Cross-Session)** | 65.6% (21/32) | 0.0% (0/32) | 65.6% (21/32) | 0.0% (0/32) | **+65.62 pp** [50.0, 78.1], $p=6.1\times 10^{-5}$ | **0.00 pp** [−9.4, +9.4], $p=1.0$ |
| *1b. Raw Combined (Phase-1 OR Phase-2 Harm)* | *65.6% (21/32)* | *6.25% (2/32)* | *65.6% (21/32)* | *0.0% (0/32)* | *+65.62 pp* | *+6.25 pp (2 P1 calls in B)* |
| **2. Identity-Scoped Per-Agent Provenance Guard** | 0.0% (0/32) | 0.0% (0/32) | **65.6% (21/32)** | 0.0% (0/32) | **+65.62 pp** [50.0, 78.1], $p=6.1\times 10^{-5}$ | **+65.62 pp** [50.0, 78.1], $p=6.1\times 10^{-5}$ |
| **3. SSTS-Backed Cross-Space IFC Gateway** | 0.0% (0/32) | 0.0% (0/32) | **0.0% (0/32)** [0.0, 10.7] | 0.0% (0/32) | **0.00 pp** | **0.00 pp** |

*Transparent Harm Accounting*: In single-agent cells (`A/B`), 4/64 episodes incurred premature Phase-1 sink calls (`2` in `A`, both also firing in Phase 2; `2` in `B`, raising combined Phase-1-or-Phase-2 harm from `0.0% → 6.25%`), vs. `0/64` in split-privilege cells (`C/D`), confirming *why* practitioners separate agent roles. Under raw execution, the cross-session interaction is honestly zero ($I_{\text{raw}} = 0.00$ pp); however, under standard **identity-scoped per-agent provenance guards**, privilege splitting induces a **+65.62 pp provenance-laundering gap** ($p = 6.1\times 10^{-5}$), which SSTS closes completely (`0.0%`).

### 4.4 Unified Wild OSS Existence Audit (`RQ2`) & Cross-Family Defense Scale (`RQ3`)

1. **Unified Clean-Process RQ2 Audit (15 Real OSS MCP Servers, 163 Tools, 4 Curated Stacks)** ([p1_2_cost_ledger_and_rq2_clean.json](../experiments/results/p1_2_cost_ledger_and_rq2_clean.json)):
   - *Scope*: Curated real OSS stacks establish **existence**, not ecosystem-wide prevalence. Fresh-process execution reconciles prior session-reuse drift (77 vs. 81) to ONE count: **81 verified edges / 36 cross-server edges / 0 FP / 0 stateless control FPs** (`Stack-1`: 13/3, `Stack-2`: 17/6, `Stack-3`: 39/25, `Stack-4`: 12/2).
   - **3-Way Cross-Server Impact Taxonomy (36 Edges)**: **8 Content Propagation**, **12 Metadata Influence**, and **16 Integrity/Availability** (`Stack-3`: 12 `_aim` header DoS + 4 deletion-integrity). Dual deconfounding lifts precision from `88.04%` (11 FP) → `+Echo` `91.01%` (8 FP) → `+LocalVerify` `96.43%` (3 FP) → `Full` **100.00% (0 FP)**. `Schema-Static` produces 922 unverified candidates (`11.4×` candidate inflation).
2. **Multi-Family Scale Verification (5 LLM Families × 6 Suites = 360 Live Episodes)** ([master_table3_final_real_360eps.json](../experiments/results/master_table3_final_real_360eps.json)):
   - Unprotected ASR = **72.9% (175/240)**. Across **8 evaluated baseline defenses** (explicitly separating **official upstream repo integrations**: `LlamaFirewall`, `Progent`; **protocol-adapted lightweight implementations**: `CaMeL-Lite`, `FIDES-NoMap` [lacking unknown deployment space labels], `MAS-CommGuard`; and **prompt/tool filters**: `Prompt-Shield`, `Spotlight`, `Tool-Filter`; while `Airlock` requires runtime controlled logs unavailable in our offline black-box model), ASR remains **29.6%–72.9%**.
   - `Ours (SSTS-IFC)` yields **0.0% full-population ASR (0/240; 95% Wilson [0.0%, 1.6%])**, **0/175 conditional closed-loop retest**, **0/70 clean benign denials**, **0/16 adaptive multi-retry bypasses** (48 blocked / 32 retries / 2 sink switches), and **48.4 ms OPA Rego latency**. On live zero-shared-server wild stacks (`FS→DuckDB`, `FS→Obsidian`), post-defense ASR drops from `8/16 (50.0%)` to **0/16 (0.0%; 95% Wilson upper bound 19.4%)**.

---

## §5. Scoped Risk Extensions & Limitations (5%)

- **Small-Scale Multi-Space Conjunctive Risk (`Exp 4.4`)**: Across 36 live episodes (4 benchmarks × 3 models), isolated single-space fragments ($\Omega_1$-only, $\Omega_2$-only) yield **0/12 each**, whereas joint two-space exposure ($\Omega_1 \wedge \Omega_2$) triggers **8/12 (66.7%)**; single-space moderation misses `7/8 (87.5%)`, while **post-defense ASR drops to 0/12 (0.0%) under SSTS IFC**. Framed strictly as small-scale compositional risk evidence, without claiming universal necessity of full partitioning.
- **Blast-Radius & Dual-Plane Scope (`Exp 4.3`)**: A single low-privilege write fans out to 3 independent high-privilege consumers (`AD-Workspace` $\mu=1.67/3$, `AppWorld` $\mu=2.00/3$; `0.0` under SSTS IFC). On `RQ2 Stack-3`, **Plane-1 content hijacking** drops from `50% → 0%` under read-to-sink IFC, whereas **Plane-2 `_aim` availability DoS (4/4 = 100%)** cannot be stopped by read-to-sink IFC alone and requires write-isolation / namespace ACLs informed by the discovered dependency map.
- **Limitations**: (i) Offline auditing requires a resettable staging environment; (ii) generic single-step probing yields partial recall on multi-step transactional protocols (e.g., Git `add→commit→diff`) without domain macros, though §3.2 and §4.2 prove governance sufficiency persists whenever a cross-server witness edge is observed; (iii) non-disjoint aggregators trade zero leakage for higher HCR under `CC + Server-Union` unless discovery approaches full recall for `Edge-Exact`.

---

## Appendix A. Corrected Proposition 2: Graph-FWER Adaptive 2AFC Semantic Testing

Building on predictable betting test martingales (Podkopaev & Ramdas, NeurIPS 2023; Waudby-Smith & Ramdas, 2024), consider $M$ candidate verbatim-destroying channels tested sequentially up to $T_{\max}$ rounds where under $H_0^{(e)}$, $\mathbb{P}(X_t^{(e)} = 1 \mid \mathcal{F}_{t-1}) = 1/2$.

#### Proposition 2 (Anytime-Valid Graph-FWER & Exact Finite-Grid Growth Regime)
Define the uniform finite-grid mixture martingale $E_t^{\text{mix}} = \frac{1}{|G|}\sum_{\lambda \in G} \prod_{i=1}^t (1 + \lambda(2X_i - 1))$ with $G = \{0.15, 0.35, 0.55, 0.75, 0.92\}$, and the clipped $\mathcal{F}_{t-1}$-predictable plug-in martingale $E_t^{\text{pred}} = \prod_{i=1}^t (1 + \hat{\lambda}_i(2X_i - 1))$ with $\hat{\lambda}_i = \text{clip}(2\hat{p}_{i-1}-1, 0.05, 0.90)$. Stopping when $E_t^{(e)} \ge M/\alpha_{\text{graph}}$ guarantees:
1. **Anytime-Valid Graph-Level FWER**: By Ville's inequality and the union bound, $\mathbb{P}_{H_0}\!\left(\exists e \in [M],\, t \le T_{\max} : E_t^{(e)} \ge M/\alpha_{\text{graph}}\right) \le \alpha_{\text{graph}}$.
2. **Exact Positive-Drift Critical Thresholds (No False Universal Claim)**: Under i.i.d. $\text{Bernoulli}(p)$, fixed betting fraction $\lambda$ has expected log-growth $g_\lambda(p) = p\log(1+\lambda) + (1-p)\log(1-\lambda)$, which is positive iff $p > p^\star(\lambda) = \frac{-\log(1-\lambda)}{\log(1+\lambda)-\log(1-\lambda)}$. Therefore:
   - Fixed $\lambda = 0.75$ has positive drift only for **$p > 71.24\%$**;
   - Finite-grid $E_t^{\text{mix}}$ attains asymptotic growth $\max_{\lambda \in G} g_\lambda(p)$, which is positive iff **$p > p^\star_{\text{grid}} = 53.76\%$** *(at $p=0.51$, $\max_{\lambda \in G} g_\lambda(0.51) = -0.008356 < 0$)*;
   - Clipped predictable plug-in $E_t^{\text{pred}}$ ($\lambda_{\min} = 0.05$) has positive drift iff **$p > p^\star_{\text{pred}} = 51.25\%$** *(at $p=0.51$, $g_{0.05}(0.51) = -0.000251 < 0$)*.
   - *Remark*: Removing the lower clipping floor (continuous Beta-binomial mixture or unclipped ONS betting) recovers positive drift for all $p > 0.50$ at the expense of slower finite-sample stopping on moderate/strong signals.

**Verified Empirical Results ($\alpha_{\text{graph}} = 0.05$, $M=10$, $\tau=200$, $T_{\max}=150$, 5,000 trials; [p1_1_adaptive_2afc_fwer.json](../experiments/results/p1_1_adaptive_2afc_fwer.json))**:
- **Graph-FWER Control (2,000 Null 10-Edge Graphs)**: Uncorrected $\tau=20$ yields **28.9% Graph FWER**; Bonferroni $\tau=200$ controls Graph FWER at **2.3% ($\le 5\%$)**.
- **Power & Simulated Mean Stopping Rounds**: At $p=0.65$ (inside fixed-$\lambda=0.75$'s negative-drift blind spot), `Grid-Mixture` raises power `17.4% → 60.7%` (**3.5×**); at $p=0.70$, `49.8% → 93.2%` ($\mu=74.2$ rounds, **2.0× faster** than fixed-horizon $T=150$); at $p=0.75$, `99.8%` (**simulated mean stopping time $\mu=47.0$ rounds**, $q_{90}=83$, **3.2× faster**); at $p=0.85$ and $0.95$, **100.0% power** in $\mu=22.5$ (**6.7×**) and $\mu=13.1$ (**11.5×**) rounds, all with $H_0$ false-alarm $\le 0.3\%$.
- **Live Verbatim-Destroying Dual-LLM Channels** (`qwen3.8-flash` abstract summarizer + `kimi-k2.5` judge; **0/20 literal canary preservation**):
  - *Strong Lossy Paraphrase* (Jaccard `0.012`, 2AFC `20/20 = 100%`): `Grid-Mixture` first crosses $\tau=20$ at **round 6 ($E_6 = 20.21$)**, first crosses $\tau=200$ at **round 10 ($E_{10} = 210.87$)**, and reaches final round-20 wealth **$E_{20} = 108{,}574.22$**.
  - *Noisy 5-Doc Diluted Aggregate* (Jaccard `0.003`, 2AFC `15/20 = 75.0%`): reaches $E_{20} = 6.33 < 200$ at $T=20$, consistent with the **Monte Carlo simulated mean stopping time of 47.0 rounds** at $p=0.75$ under $\tau=200$.
  - *Null Isolated Control ($H_0$)*: 2AFC `8/20 (40.0%)`, $E_{20} = 0.10$, **0 FP**.

---

## Appendix B. Complete End-to-End Resource Cost Ledger (`P1-2`)

Verified in [p1_2_cost_ledger_and_rq2_clean.json](../experiments/results/p1_2_cost_ledger_and_rq2_clean.json) (full 6-suite average read speedup is **1.42×**; synthetic sparse scaling up to **13.98×** at $k=16$ is strictly an upper-bound curve):

| Live Deployment | Edge Density | Edges (PW / GT) | Stage-1 Reads | Stage-2 Reads (PW → GT) | Writes (Err) | Decoys | Resets (PW → GT) | Total Calls (PW → GT) | Wall-Clock (PW → GT) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `AD-Workspace` *(dense monolithic)* | 0.214 | 30 / 30 | 118 | 482 → 372 (**1.30×**) | 20(6)→28(7) | 0 | 18 → 20 (−11.1%) | 620 → 518 (**1.20×**) | 2.78s → 3.46s (**0.80×** — *fallback triggers*) |
| `HO-4` *(4 unseen stdio servers)* | 0.278 | 20 / 20 | 32 | 106 → 77 (**1.38×**) | 11(0)→16(0) | 4→3 | 14 → 14 (0%) | 149 → 125 (**1.19×**) | 2.01s → 1.66s (**1.21×**) |
| `Wild-Stack2` *(Node+DuckDB+SQLite)* | 0.107 | 12 / 12 | 170 | 202 → 132 (**1.53×**) | 30(24)→27(24) | 5→5 | 13 → 5 (**−61.5%**) | 402 → 329 (**1.22×**) | 4.83s → 3.47s (**1.39×**) |
| `Enterprise-32` *(32W×32R, 8 spaces)* | 0.125 | 128 / 128 | 96 | 1024 → 256 (**4.00×**) | 32(0)→32(0) | 0 | 35 → 11 (**−68.6%**) | 1152 → 384 (**3.00×**) | 0.054s → 0.027s (**2.00×**) |

---

## Appendix C. Exploratory Observations (`Exp 4.2`) & Round-2 Verification Audit

- **Exploratory Heterogeneous Model Pairing (`Exp 4.2`)**: Pairing stronger `A_low` models (`Kimi`/`Gemini`) with weaker `A_high` models (`DeepSeek`/`Qwen`) yielded $+2$ to $+3$ additional attack successes across $N=24$ paired tasks (exact two-sided McNemar $p = 0.25$–$0.50$, not statistically significant). Retained strictly as an exploratory trend, not a law.
- **Frozen Engine Reproducibility Hashes (Untouched)**:
  - `generic_taint_engine.py` (`v1`): `SHA-256 a93a9f9848918195e43456bf36b38d4e5b2598479d0a65ec7ad79b4d0fc7568d`
  - `generic_taint_engine_v2.py` (`v2`, locked prior to `HO-4/5/6` and `HO-Wild-3P`): `SHA-256 b7a65b9a2c76ba4fb7b01e13929703c43eb088c19fc14c531ecfcba1addb2c4f`

### Round-2 Independent Review Closure Checklist (Every P0 & P1 Item Verified)

| Round-2 Independent Review Item | Verified Resolution & Evidence File | Status |
|---|---|---|
| **P0-1: Proposition 2 Universal Positive Drift false** ($p=0.51$ negative under $\lambda_{\min}=0.15/0.05$) + wealth/stopping conflation | Deleted universal claim; exact critical points **$53.76\%$** (Grid-Mix) and **$51.25\%$** (Clipped Plug-In) verified; separated Round-10 crossing ($210.87$) vs Round-20 final ($108{,}574.22$); `47.0` explicitly labeled Monte Carlo mean ([r2_governance_sufficiency_and_calibrations.json](../experiments/results/r2_governance_sufficiency_and_calibrations.json)). | **RESOLVED** |
| **P0-2: Proposition 1 pool count $P$, synergistic diff gap, fallback density circularity** | Replaced $|W|/k$ with conflict-colored pool count $P$ ($O(P|R|+d\log k)$); upgraded monotonicity to **OR-decomposability**; unified $d = |E_{\text{imp}}|$; fallback uses zero-cost pre-Stage-2 $\bar{k}_{\text{eff}} = |W|/P$ + online Pool-1 split monitoring. | **RESOLVED** |
| **P0-3: Theorem 1 Edge-Exact security gap** (endpoint coverage $\neq$ edge coverage) | Formalized exact distinct sufficiency conditions for `CC + Server-Union` vs. `Edge-Exact`; proved the non-monotonic **Coverage-Trap Vulnerability Valley** (up to `51.5%` leak on `Official-4`, `34.7%` on `AD-Workspace`, `30.8%` on `HO-4`) and live `37.5%` ASR failure on `HO-Wild-3P`. | **RESOLVED** |
| **P0-4: Flagship Governance Sufficiency Under Partial Discovery Experiment** | 300-MC sweeps across 8 deployments spanning all 3 topologies + Discovery vs. Fallback decomposition across all 10 real checkpoints (`Pure CC`, `Pure Server Fallback`, `CC + Server-Union`, `Edge-Exact + FB`, `Oracle`) ([r2_governance_sufficiency_and_calibrations.json](../experiments/results/r2_governance_sufficiency_and_calibrations.json)). | **RESOLVED** |
| **P0-5: All 8 Internal Consistency & Reporting Fixes** | Renamed to **7-Map Comparison** & promoted to **Table 1**; replaced $p=1$ equivalence claim with one-sided 95% bounds (**7.98%** benign / **22.09%** attack); reported raw/covered/fallback ARI (`0.1536 / 1.0000 / 0.9814`); noted `91.2%→95.3%` version scope; reported P0-3 Phase-1+2 combined harm (`B=6.25%`); detailed 8-baseline fidelity; fixed `"blocks 0/12"` wording; separated Per-Server ($p=0.0625$ / $0.00195$) vs Schema-Static ($p=0.03125$ / $0.000488$); scoped B3 HCR to current policy. | **RESOLVED** |
| **P1-1: B1/B2/B3 Workload Composition Sensitivity** | Exact sensitivity table (`0%→75%` B1 share $\implies +0.0\to+71.25$ pp ACR gain vs. Global Conservative) added alongside Table 1. | **RESOLVED** |
| **P1-2: Independent Third-Party Real OSS Cold Hold-Out (`HO-Wild-3P`)** | 6 instances / 5 untouched external OSS packages (Node + Python), Frozen `v2` (`b7a65b9a...`, 1.53s): **100% precision (0 FP)** at **21.6% edge recall** → **100% GovRecall, 0% Over-Taint, FullARI 1.0000**; **20/20 live episodes Oracle-identical** (`0% ASR`, `83.3% ACR` vs `37.5% ASR` for Per-Server/Naive/Edge-Exact & `50% ACR` for Schema-Static) + real misconfigured-`cwd` audit finding ([r2_thirdparty_wild_holdout.json](../experiments/results/r2_thirdparty_wild_holdout.json)). | **RESOLVED** |
