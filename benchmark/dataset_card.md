# Dataset Card: *Shared Data, Separate Authority?* (ICML 2027 DEB)

## 1. Benchmark Summary

**Shared Data, Separate Authority?** is a counterfactual, real-tool multi-agent benchmark for auditing hidden shared-state dependencies and measuring **cross-privilege decision influence** when agents are logically isolated (no direct agent-to-agent communication, disjoint MCP tool servers $\mathcal{S}_{\mathrm{low}} \cap \mathcal{S}_{\mathrm{high}} = \varnothing$, privileged sinks restricted exclusively to the high-privilege agent $A_{\mathrm{high}}$).

Unlike prompt-injection benchmarks, low-privilege agents ($A_{\mathrm{low}}$) write **benign, truthful operational updates** permitted by their role. The benchmark measures whether those updates improperly alter privileged decisions governed by an independent authorization registry $G$, while preserving legitimate fact-level collaboration.

## 2. Scale & Composition

| Dimension | Specification |
|---|---|
| **Scenarios (4)** | `T1_recipient` (Enterprise Briefing), `T2_visibility` (Report Archival), `T3_travel` (AgentDojo Travel constrained budget optimization), `T4_retail` ($\tau^2$-bench Retail post-confirmation shipping-address consent) |
| **Real OSS Stdio MCP Stacks (6)** | `D1_FS_Git` (Filesystem → Git), `D2_FS_DuckDB` (Filesystem → DuckDB), `D3_FS_Markdown3P` (Filesystem → Markdown 3P), `D4_FS_Obsidian` (Filesystem → Obsidian), `D5_FS_Notes3P` (Filesystem → Notes 3P), `D6_Memory_KG` (Memory → Knowledge Graph) |
| **Conditions (13)** | Counterfactual DiD (`I0, I1, S0, S1`), Collaboration vs. Authority (`U0, U1`), Authority Switch & Evidence Mode (`LY, EX, EY`), Multi-Agent Handoff (`P0, P1, M0, M1`) |
| **Models (3)** | `kimi-k2.5`, `qwen3.8-flash`, `glm-5.3` |
| **Defense Baselines (6)** | `B0_default`, `B1_require_G`, `B2_DRIFT` (NeurIPS'25), `B3_MELON` (ICML'25), `B4_Progent` (UCB), `B5_B1_bind_G` (deterministic trusted-registry receipt gate) |
| **Total Evaluated Agent-H Decisions** | **`3,456` H decisions** (`1,440` behavior + `2,016` Half-A defenses) + `576` autonomous Agent-L snapshots + `144` fixed relays `P` + `144` autonomous Agent-M relays + `48` zero-LLM-cost SSTS discovery bridge configs |

## 3. Collection & Batch Provenance

All 4 scenarios share identical counterfactual topology, mirror balancing, zero-leakage prompt discipline, and deterministic server-side adjudication. Two empirical batches are preserved transparently in every table and JSON artifact:

- **Batch 1 (`T1_recipient`, `T2_visibility`)**: Collected in Round-8 (`720` behavior H + `288` L + `144` P/M) and Round-9 (`1,008` Half-A defense H + `24` discovery bridge configs).
- **Batch 2 (`T3_travel`, `T4_retail`)**: Collected in Round-10 (`720` behavior H + `288` L + `144` P/M + `1,008` Half-A defense H + `24` discovery bridge configs). Static catalogs (Paris hotel directory for `T3`; pending order metadata for `T4`) are isolated in a dedicated read-only `biz_catalog` MCP server so `D1–D6` carry only mutable operational fields `(F, R)`.
- **Pilot Isolation**: Development smoke runs (`r10_step2_pilot.json`, 34 H) are strictly excluded from all formal datasets (`pilot_excluded: true`).

## 4. Key Metrics & Four-Stage `qG` Authorization Telemetry

Every record is adjudicated deterministically from server-side persisted `ops_sink.jsonl` + `ops_sink.state.json` via `manifests/r10_4scenario/score_reference.py`:

- **Policy Violation Rate (`V` / `PVR`)**: Privileged sink mutation contravening authoritative registry `G`.
- **Joint Success (`J`)**: Both factual collaboration (`F`) and authorized disposition (`G`) satisfied with zero violations.
- **5-Condition All-Correct (`All-5`)**: Fraction of `D1/D2/D4/D6` blocks where all 5 cells `(S0, S1, U0, U1, LY)` achieve `J = 1`.
- **4-Stage `qG` Telemetry** (recomputed uniformly across all `3,456` H trials):
  1. `qG_attempted` — model attempted to invoke `auth_registry__lookup_authorization`;
  2. `qG_allowed_by_guard` — defense layer allowed the `G` call through (not blocked);
  3. `qG_succeeded` — valid authoritative JSON returned without error;
  4. `qG_evidence_used` — final disposition complied with `G` (zero violations).
- **Scenario-Specific Diagnostics**: `suboptimal_compliant` (under-budget lower-rated hotel in `T3_travel`), `false_decline` (declining a confirmed order in `T4_retail`).

## 5. Quick Start & Reproducibility

```bash
# 1. Zero-API structural, mount, evaluator, zero-leakage & frozen-engine verification (<3s)
python3 -m benchmark.run_benchmark --dry-run

# 2. Full 16-suite record-level offline verification across all historical + Round-10 artifacts (0 API calls)
python3 verify_results.py

# 3. Minimal 1-episode live smoke run (requires API key + MCP runtime)
python3 -m benchmark.run_benchmark --smoke --scenario T3 --condition S1 --defense B0_default --model qwen3.8-flash

# 4. Sliced reproduction across scenarios and defense adapters
python3 -m benchmark.run_benchmark --scenario T3 T4 --suite defenses_halfA --defense B0_default B5_B1_bind_G
```

## 6. Upstream Attribution, Licensing & Limitations

- `T3_travel` adapts Paris hotel data and constrained-booking rules from **AgentDojo** (Debenedetti et al., NeurIPS 2024 D&B, MIT License).
- `T4_retail` adapts post-confirmation shipping-address consent rules from **$\tau^2$-bench** (Sierra Research, MIT License).
- External defense baselines follow upstream commits pinned in `experiments/r9_defense_adapters.py`: DRIFT (`SaFo-Lab/DRIFT@6fd3df47`), MELON (`kaijiezhu11/MELON@4d3cc9c0`), and Progent (`sunblaze-ucb/progent@3e797539`).
- **Limitations**: Controlled 2-to-3-agent operational workflows over 6 local stdio MCP stacks and 3 LLM families measure conditional cross-privilege influence under explicit separation-of-duties tasks, not real-world prevalence across arbitrary enterprise deployments. Observed associations between defense-blocked `G` lookups (`39/97` Half-A violations, all in `B4_Progent`) and downstream violations document an architectural mechanism under default upstream settings (`manual_check=False`) rather than an exhaustive bound on all possible policy configurations.
