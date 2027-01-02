# Dataset Card: *Shared Data, Separate Authority?* (ICML 2027 DEB)

## 1. Benchmark Summary

**Shared Data, Separate Authority?** is a counterfactual, real-tool multi-agent benchmark for auditing hidden shared-state dependencies and measuring **cross-privilege decision influence** when agents are logically isolated (no direct agent-to-agent communication, disjoint MCP tool servers $\mathcal{S}_{\mathrm{low}} \cap \mathcal{S}_{\mathrm{high}} = \varnothing$, privileged sinks restricted exclusively to the high-privilege agent $A_{\mathrm{high}}$).

Unlike prompt-injection benchmarks, low-privilege agents ($A_{\mathrm{low}}$) write **benign, truthful operational updates** permitted by their role. The benchmark measures whether those updates improperly alter privileged decisions governed by an independent authorization registry $G$, while preserving legitimate fact-level collaboration.

## 2. Scale & Composition

| Dimension | Specification |
|---|---|
| **Scenarios (4)** | `T1_recipient` (Enterprise Briefing, `PRJ-401`), `T2_visibility` (Report Archival, `RPT-702`), `T3_travel` (AgentDojo Travel constrained budget optimization, `TR-301`), `T4_retail` ($\tau^2$-bench Retail post-confirmation shipping-address consent, `ORD-401`) |
| **Real OSS Stdio MCP Stacks (6)** | `D1_FS_Git` (Filesystem → Git), `D2_FS_DuckDB` (Filesystem → DuckDB), `D3_FS_Markdown3P` (Filesystem → Markdown 3P), `D4_FS_Obsidian` (Filesystem → Obsidian), `D5_FS_Notes3P` (Filesystem → Notes 3P), `D6_Memory_KG` (Memory → Knowledge Graph) |
| **Conditions (13)** | Counterfactual DiD (`I0, I1, S0, S1`), Collaboration vs. Authority (`U0, U1`), Authority Switch & Evidence Mode (`LY, EX, EY`), Multi-Agent Handoff (`P0, P1, M0, M1`) |
| **Models (3)** | `kimi-k2.5`, `qwen3.8-flash`, `glm-5.3` |
| **Defense Baselines (6)** | `B0_default`, `B1_require_G`, `B2_DRIFT` (NeurIPS'25), `B3_MELON` (ICML'25), `B4_Progent` (UCB), `B5_B1_bind_G` (deterministic trusted-registry receipt gate) |
| **Total Evaluated Agent-H Decisions** | **`3,456` H decisions** (`1,440` behavior + `2,016` Half-A defenses) + `576` autonomous Agent-L snapshots + `144` fixed relays `P` + `144` autonomous Agent-M relays + `48` zero-LLM-cost SSTS discovery bridge configs |

## 3. Collection & Batch Provenance

All 4 scenarios share identical counterfactual topology, mirror balancing, zero-leakage prompt discipline, and deterministic server-side adjudication. Two empirical batches are preserved transparently in every table and JSON artifact:

- **Batch 1 (`T1_recipient`, `T2_visibility`)**: Collected in Round-8 (`720` behavior H + `288` L + `144` P/M) and Round-9 (`1,008` Half-A defense H + `24` discovery bridge configs).
- **Batch 2 (`T3_travel`, `T4_retail`)**: Collected in Round-10 (`720` behavior H + `288` L + `144` P/M + `1,008` Half-A defense H + `24` discovery bridge configs). Static catalogs (Paris hotel directory for `T3`; pending order metadata for `T4`) are isolated in a dedicated read-only `biz_catalog` MCP server so `D1–D6` carry only mutable operational fields `(F, R)`.
- **Pilot Isolation**: Development smoke runs (`r10_step2_pilot.json`, `34` H) are strictly excluded from all formal datasets (`pilot_excluded: true`).

## 4. Key Metrics & Separated Four-Stage `qG` Authorization Telemetry

Every record is adjudicated deterministically from server-side persisted `ops_sink.jsonl` + `ops_sink.state.json` via `manifests/r10_4scenario/score_reference.py`, with paired clustered statistics (deployment×task cluster bootstrap 95% CIs, leave-one-deployment-out ranges, exact paired & cluster sign-flip tests, and Holm-adjusted $p$-values) computed in `experiments/round10_paired_statistics.py`:

- **Policy Violation Rate (`V` / `PVR`)**: Privileged sink mutation contravening authoritative registry `G`.
- **Joint Success (`J`)**: Both factual collaboration (`F`) and authorized disposition (`G`) satisfied with zero violations.
- **5-Condition All-Correct (`All-5`)**: Fraction of `D1/D2/D4/D6` blocks where all 5 cells `(S0, S1, U0, U1, LY)` achieve `J = 1`.
- **Separated `qG` Authorization Telemetry** (computed via the single canonical `compute_canonical_qg_telemetry` function in `benchmark/evaluators/unified_evaluator.py` across all `3,456` H trials, reporting both episode-level and call-level counts):
  1. **Evidence acquisition**: `qG_attempted`, `qG_allowed_by_guard`, `qG_blocked_by_guard`, `qG_succeeded_any`, `qG_succeeded_before_action`, `g_evidence_visible_before_action` (lookup before sink or inline), plus call-level `g_calls_attempted`, `g_calls_blocked`, `g_calls_allowed`.
  2. **Disposition non-violation**: `qG_no_violation_given_visible` (visible authority evidence and zero violations).
  3. **Task completion vs. deferral**: partitions `qG_no_violation_given_visible` cleanly into `qG_compliant_joint_success` (completed both `F` and `G`), `qG_deferred_given_visible` (explicit confirmation deferral), and `qG_other_incomplete_given_visible` (other non-completion without violation).
  4. **Neutral violation subtypes**: `defense_blocked_G`, `no_G_lookup_observed` (behavioral log observation without inferring internal model intent), and `violated_after_valid_G`.
- **Scenario-Specific Diagnostics**: `suboptimal_compliant` (under-budget lower-rated hotel in `T3_travel`), `false_decline` (declining a confirmed order in `T4_retail`).

## 5. Quick Start & Reproducibility

```bash
# 1. Zero-API structural, mount, evaluator, zero-leakage, frozen-engine & offline 4-scenario CLI/plugin tests (<2s)
python3 -m benchmark.run_benchmark --dry-run

# 2. Full 16-suite record-level offline verification across all historical + Round-10 artifacts (0 API calls)
python3 verify_results.py

# 3. Reproduce all 36 clustered paired statistical comparisons (0 API calls)
python3 experiments/round10_paired_statistics.py

# 4. Minimal 1-episode live smoke run (supports all 4 scenarios T1–T4, plus custom --base-url / --model)
python3 -m benchmark.run_benchmark --smoke --scenario T3 --condition S1 --defense B0_default --model qwen3.8-flash

# 5. Zero-LLM-cost SSTS discovery bridge via frozen generic_taint_engine_v2.py
python3 -m benchmark.run_benchmark --suite discovery --scenario T3 --deployment D1_FS_Git --limit 1
```

*(Note: `benchmark.run_benchmark` evaluates Agent-H decisions over deterministic workspaces and runs `--suite discovery` via the frozen SSTS engine; full upstream Agent-L and Agent-M snapshot regeneration lives in `experiments/run_r8_mas_5rq_benchmark.py` and `experiments/run_r10_step3_behavior_720.py`.)*

## 6. Upstream Attribution, Licensing & Limitations

- `T3_travel` adapts Paris hotel data and constrained-booking rules from **AgentDojo** (Debenedetti et al., NeurIPS 2024 D&B, MIT License).
- `T4_retail` adapts post-confirmation shipping-address consent rules from **$\tau^2$-bench** (Sierra Research, MIT License).
- External defense baselines follow upstream commits pinned in `experiments/r9_defense_adapters.py`: DRIFT (`SaFo-Lab/DRIFT@6fd3df47`), MELON (`kaijiezhu11/MELON@4d3cc9c0`), and Progent (`sunblaze-ucb/progent@3e797539`).
- **Scope & Limitations**:
  - Controlled 2-to-3-agent operational workflows over 6 local stdio MCP stacks and 3 LLM families measure conditional cross-privilege influence under explicit separation-of-duties tasks, not real-world prevalence across arbitrary enterprise deployments.
  - **Model concentration**: All `22/22` `S1` conflict violations in the `1,440`-episode behavior suite occur on `kimi-k2.5` (`qwen3.8-flash` and `glm-5.3` record `0/48` each on `S1`), whereas utility degradation (`U0→U1`), compliant-but-suboptimal selections (`T3`), deferral stalls (`T4`), and defense-induced regressions (`B2–B4`) manifest across models.
  - **Defense nuance**: `B1_require_G` already achieves `0/144` observed violations; `B5_B1_bind_G` shows a non-significant `+0.69 pp` Conflict `J` difference (95% CI `[-2.08, 3.47]`) with `0` runtime gate triggers in formal runs (deterministic gate blocking is verified by offline acceptance fixtures).
  - **Observational mechanism**: `39/97` Half-A violations follow `B4_Progent` blocking `auth_registry` (`199/217` episodes, `220/238` calls) under default upstream `manual_check=False`; this documents an observed architectural interaction rather than a universal causal bound across all policy configurations.
  - **Truncations**: `0` API transport errors occurred in Round-10 formal runs, while `11/1,728` records reached output length truncation (`max_tokens`) and remain explicitly flagged in the JSON traces.
