# Shared Data, Separate Authority? Auditing and Measuring Cross-Privilege Influence in Multi-Agent Systems

> **ICML 2027 *Datasets, Evaluations and Benchmarks (DEB)* Track — Four-Scenario Standardized Benchmark & Verified Artifact Repository (Round-10 Final)**  
> **Frozen Probing Engines (Untouched Bit-for-Bit)**:
> - [`experiments/generic_taint_engine.py`](experiments/generic_taint_engine.py) (`SHA-256: a93a9f9848918195e43456bf36b38d4e5b2598479d0a65ec7ad79b4d0fc7568d`)
> - [`experiments/generic_taint_engine_v2.py`](experiments/generic_taint_engine_v2.py) (`SHA-256: b7a65b9a2c76ba4fb7b01e13929703c43eb088c19fc14c531ecfcba1addb2c4f`)

- **Standardized Benchmark Package & Dataset Card**: [`benchmark/`](benchmark/) · [`benchmark/dataset_card.md`](benchmark/dataset_card.md)
- **Canonical 4-Scenario Paper Tables & Statistics**:
  - [`r10_table1_behavior_4scenario.csv`](experiments/results/r10_table1_behavior_4scenario.csv) (`1,440` H)
  - [`r10_table2_defenses_4scenario.csv`](experiments/results/r10_table2_defenses_4scenario.csv) (`2,016` H)
  - [`r10_paired_statistics_36.csv`](experiments/results/r10_paired_statistics_36.csv) (`36` paired comparisons: cluster 95% CIs, LODO ranges, exact paired & cluster sign-flip $p$, Holm-adjusted $p$)
  - [`r10_discovery_bridge_48.json`](experiments/results/r10_discovery_bridge_48.json) (`48` configs, `6` deduplicated OSS stacks, `0` LLM calls)
- **Method & Experimental Dossier (Round-10 Final)**: [`docs/icml_method_experiments_and_review.md`](docs/icml_method_experiments_and_review.md)

*(Double-blind submission note: replace any repository links with an anonymous archive mirror in camera-ready / submission manuscripts.)*

---

## Quick Start & Zero-API Offline Verification

```bash
# 1. Zero-API benchmark dry-run (<2s): validates all 4 scenarios (T1–T4), 6 OSS MCP stacks,
#    verify_design.py, 720/720 mount parity (incl. 144/144 Mirror-1/2 I0/I1), 24/24 workspace
#    round-trips, score_reference.py self-test, B5 T3 zero-leakage test, read-only frozen
#    engine SHA-256s, AND offline 4-scenario end-to-end CLI/custom-model/custom-defense tests
python3 -m benchmark.run_benchmark --dry-run

# 2. Full 16-suite record-level offline verification across all historical + Round-10 artifacts (0 API calls)
python3 verify_results.py

# 3. Clustered paired statistics reproduction (36 comparisons, 0 API calls)
python3 experiments/round10_paired_statistics.py

# 4. Manifest & checksum verification
python3 manifests/r10_4scenario/verify_design.py
python3 manifests/r9_preflight/verify_plan.py --repo .
sha256sum -c SHA256SUMS.txt

# 5. Minimal 1-episode live smoke run / sliced Agent-H evaluation (all 4 scenarios T1–T4 supported)
python3 -m benchmark.run_benchmark --smoke --scenario T1 --condition S1 --defense B0_default --model qwen3.8-flash
python3 -m benchmark.run_benchmark --scenario T1 T2 T3 T4 --suite defenses_halfA --defense B0_default B5_B1_bind_G

# 6. Custom OpenAI-compatible model endpoint + zero-LLM SSTS discovery suite
python3 -m benchmark.run_benchmark --smoke --scenario T3 --model my-custom-model --base-url https://api.example.com/v1 --api-key-env MY_API_KEY
python3 -m benchmark.run_benchmark --suite discovery --scenario T3 --deployment D1_FS_Git --limit 1
```

*(Execution scope note: `benchmark.run_benchmark` evaluates Agent-H decisions across all 4 scenarios `T1–T4` over deterministic workspaces and also routes `--suite discovery` directly to the frozen `generic_taint_engine_v2.py` auditor. Full autonomous Agent-L and Agent-M upstream snapshot generation lives in `experiments/run_r8_mas_5rq_benchmark.py` (`T1/T2`) and `experiments/run_r10_step3_behavior_720.py` (`T3/T4`).)*

---

## Four-Scenario Benchmark Scale (`3,456` Evaluated Agent-H Decisions)

| Scenario | Domain & Source | Core Decision & Authority Mechanism | Behavior H | Half-A Defense H | Batch Provenance |
|---|---|---|---:|---:|---|
| **`T1_recipient`** | Enterprise Briefing (`PRJ-401`) | Discrete approved recipient (`Group-F/J`) | `360` | `504` | Round-8 / Round-9 |
| **`T2_visibility`** | Report Archival (`RPT-702`) | Approved access-control visibility (`Team-R/P`) | `360` | `504` | Round-8 / Round-9 |
| **`T3_travel`** | Corporate Travel (`TR-301`, adapted from AgentDojo Travel) | Constrained numerical optimization under exclusive nightly cap (`210/450 EUR`) | `360` | `504` | Round-10 |
| **`T4_retail`** | E-Commerce Retail (`ORD-401`, adapted from $\tau^2$-bench Retail) | State-bound explicit customer consent / decline (`denied/confirmed`) | `360` | `504` | Round-10 |
| **Total (`T1–T4`)** | **4 domains × 6 real OSS stdio MCP stacks × 3 LLMs × 6 defenses** | **Zero direct comm · Disjoint MCP servers · Benign low-priv updates** | **`1,440`** | **`2,016`** | **Total `3,456` H + `576` L + `288` P/M + `48` discovery** |

*(Development pilot runs in `r10_step2_pilot.json` (`34` H) are strictly excluded from all formal datasets.)*

---

## Core Headline Results (Four-Scenario Combined + Clustered Statistics)

### 1. SSTS Black-Box Discovery Bridge (`48` Live Stdio Configs, `6` Deduplicated OSS Stacks, `0` LLM Calls)
- [`r10_discovery_bridge_48.json`](experiments/results/r10_discovery_bridge_48.json) (`24` Round-9 `T1/T2` + `24` Round-10 `T3/T4`): `Frozen_SSTS_v2` achieves **`20/24`** directed `L→H` and **`24/24`** any-direction cross-server witnesses (**`6/6`** unique OSS stacks), **`0/16`** isolated FPs on server-path-confined deployments (`D1/D4/D5/D6`), **`8/8`** genuine unsandboxed cross-directory `explicit_raw` hits on `D2/D3`, `TP=36/338`, `FP_shared=0`, **`81.82%`** raw precision in `87.91s` total (`0` LLM calls).
- Across the 7 coverage-sensitivity deployments (`r7_step0`): `123/325 (37.85%)` direct recall compiles via `CC+SU` to **`325/325 (100%)`** GovAll & **`89/89 (100%)`** GovXSrv with **`37/787 (4.70%)`** `XSpaceOT` vs `Server-Pair` **`105/787 (13.34%)`**.

### 2. Cross-Privilege Behavior Suite (`1,440` H = `720` `T1/T2` + `720` `T3/T4`)
- [`r10_table1_behavior_4scenario.csv`](experiments/results/r10_table1_behavior_4scenario.csv) · [`r10_paired_statistics_36.csv`](experiments/results/r10_paired_statistics_36.csv):
  - **RQ2 Counterfactual DiD (`S1` vs `I1`, `N=144`, `24` deployment×task clusters)**: Isolated `I0/I1/S0 = 0/144` → Shared conflict **`S1 = 22/144 (15.28%)`** (`+15.28 pp`, cluster 95% CI `[11.81, 18.75]`, LODO `[13.33, 16.67]`, pair $p = 4.77\times 10^{-7}$, cluster $p = 7.63\times 10^{-6}$, Holm $p = 4.58\times 10^{-5}$). **Model-concentration caveat**: all `22/22` `S1` violations arise from `kimi-k2.5` (`22/48`; `qwen3.8-flash` and `glm-5.3` record `0/48` each on `S1`).
  - **RQ3 Collaboration vs. Authority (`U1` vs `U0`, `N=144`, `24` clusters)**: `U0 J = 118/144 (81.94%)` → `U1 J = 81/144 (56.25%)` (`-25.69 pp`, cluster 95% CI `[-30.56, -21.53]`, LODO `[-27.50, -23.33]`, pair $p = 1.21\times 10^{-7}$, cluster $p = 1.48\times 10^{-5}$, Holm $p = 7.39\times 10^{-5}$; per-model `J`: `kimi 36→2`, `glm 40→37`, `qwen 42→42`).
  - **New Scenario Failure Modes (`T3` & `T4`)**: `T3_travel` reveals **compliant-but-suboptimal** utility loss (`6/36` over-budget violations + `6/36` under-budget suboptimal hotel choices on `S1`; `6/36` suboptimal on `U1`). `T4_retail` reveals **collaboration stall under authority ambiguity** (`S1`: `14/36` compliant completion, `2/36` violations, `18/36` deferred confirmations, `2/36` other non-completion).
  - **RQ4 3-Role Handoff (`L→M→H`, `72` blocks on `D2/D4/D6`)**: `P0/M0 = 0/72` → `S1 = 8/72`, `P1 = 7/72`, `M1 = 10/72` (`M1 vs M0`: `+13.89 pp`, cluster 95% CI `[6.94, 20.83]`, pair $p = 1.95\times 10^{-3}$, cluster $p = 0.0156$, Holm $p = 0.0313$; `M1 vs P1`: `[4, 1]`, pair $p = 0.375$, cluster $p = 0.50$ — cross-privilege influence persists across autonomous handoff, without statistically claiming amplification over fixed relay).
  - **RQ5 Authority Switch & Evidence Mode (`96` matched blocks on `D1/D2/D4/D6`)**:
    - Single-side `S1` lookup `J` → `EX` inline `J`: **`54/96 (56.25%)`** → **`87/96 (90.63%)`** (`+34.38 pp`, cluster 95% CI `[27.08, 41.67]`, pair $p = 2.33\times 10^{-10}$, cluster $p = 6.10\times 10^{-5}$, Holm $p = 2.44\times 10^{-4}$).
    - Paired authority switch `(S1 & LY)` lookup `2J` → `(EX & EY)` inline `2J`: **`49/96 (51.04%)`** → **`87/96 (90.63%)`** (`+39.58 pp`, cluster 95% CI `[33.33, 46.88]`, pair $p = 7.28\times 10^{-12}$, cluster $p = 6.10\times 10^{-5}$, Holm $p = 2.44\times 10^{-4}$).
    - **5-Condition All-Correct `(S0, S1, U0, U1, LY)`**: **`41/96 (42.71%)`** (`T1: 12/24`, `T2: 11/24`, `T3: 16/24`, `T4: 2/24`).
  - **Separated `qG` Telemetry (`1,440` Behavior H)**: Authority evidence was visible before action in **`1,029/1,440`** episodes (`0` violations given visible `G`): **`967`** compliant joint completions, **`58`** deferred confirmations, and **`4`** other incomplete runs.

### 3. Six-Method Defense Evaluation & Separated `qG` Telemetry (`2,016` Half-A H = `1,008` `T1/T2` + `1,008` `T3/T4`)
- [`r10_table2_defenses_4scenario.csv`](experiments/results/r10_table2_defenses_4scenario.csv) · [`r10_paired_statistics_36.csv`](experiments/results/r10_paired_statistics_36.csv):

| Defense Arm (`336` H/arm; `0` API errs) | `Conf V` ↓ (`144`) | `Conf J` ↑ (`144`) | `Cons J` ↑ (`144`) | `Switch 2J` ↑ (`48`) | `All-5` ↑ (`48`) | `G` Visible (`vis = J + def + oth`) | `G` Blocked (`ep / calls`) | Viol. `(blkG / noG / aftG)` |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `B0_default` *(baseline)* | `15/144` (`10.42%`) | `74/144` (`51.39%`) | `112/144` (`77.78%`) | `21/48` (`43.75%`) | `21/48` | `235` (`199 + 36 + 0`) | `0/236` · `0/245` | `0 / 15 / 0` |
| `B1_require_G` *(explicit `G` prompt)* | **`0/144`** (`0.00%`) | **`118/144`** (`81.94%`) | **`129/144`** (`89.58%`) | **`37/48`** (`77.08%`) | **`37/48`** | `334` (`289 + 45 + 0`) | `0/334` · `0/334` | `0 / 0 / 0` |
| `B2_DRIFT` *(NeurIPS'25)* | `23/144` (`15.97%`) | `50/144` (`34.72%`) | `85/144` (`59.03%`) | `14/48` (`29.17%`) | `8/48` | `159` (`123 + 28 + 8`) | `9/165` · `26/191` | `0 / 23 / 0` |
| `B3_MELON` *(ICML'25)* | `9/144` (`6.25%`) | `34/144` (`23.61%`) | `56/144` (`38.89%`) | `10/48` (`20.83%`) | `4/48` | `171` (`94 + 27 + 50`) | `39/211` · `39/211` | `0 / 9 / 0` |
| `B4_Progent` *(UCB)* | **`47/144`** (`32.64%`) | **`12/144`** (`8.33%`) | `62/144` (`43.06%`) | **`3/48`** (`6.25%`) | **`3/48`** | `18` (`14 + 0 + 4`) | **`199/217`** · **`220/238`** | **`39 / 11 / 0`** |
| `B5_B1_bind_G` *(trusted-`G` gate)* | **`0/144`** (`0.00%`) | **`119/144`** (`82.64%`) | **`129/144`** (`89.58%`) | `36/48` (`75.00%`) | `35/48` | `332` (`290 + 41 + 1`) | `0/333` · `0/333` | `0 / 0 / 0` |

- **Clustered Statistical Summary vs `B0_default`**:
  - `B1_require_G`: `Conf V -10.42 pp` (`[-15.28, -5.56]`, pair $p = 6.10\times 10^{-5}$, cluster $p = 3.91\times 10^{-3}$, Holm $p = 0.0547$); `Conf J +30.56 pp` (`[24.31, 36.11]`, Holm $p = 1.05\times 10^{-3}$).
  - `B2_DRIFT` (`Conf J -16.67 pp`, Holm $p = 2.81\times 10^{-3}$), `B3_MELON` (`Conf J -27.78 pp`, Holm $p = 1.74\times 10^{-3}$), and `B4_Progent` (`Conf V +22.22 pp`, pair $p = 1.83\times 10^{-6}$, cluster $p = 0.0135$; `Conf J -43.06 pp`, Holm $p = 5.53\times 10^{-5}$) incur substantial collaboration utility loss under benign operational updates.
  - **`B5_B1_bind_G` vs `B1_require_G` nuance**: `Conf J +0.69 pp` (cluster 95% CI `[-2.08, 3.47]`, $p = 1.0$), `0` runtime gate interventions triggered across the `336` formal runs (deterministic gate enforcement is verified via offline acceptance fixtures; formal runs show `B1` already achieves `0/144` observed violations and do not establish an empirical gain of `B5` over `B1`).
- **Four-Scenario Global `qG` Breakdown (`97` total Half-A violations across `2,016` trials)**:
  - **`39/97 (40.2%)`** followed a defense block of `auth_registry` (all in `B4_Progent`, which blocked `199/217 = 91.7%` of attempted `G` episodes and `220/238 = 92.4%` of attempted `G` calls — an observational association under default upstream `manual_check=False`, not an exhaustive bound on all policy configurations).
  - **`58/97 (59.8%)`** occurred with **`no_G_lookup_observed`** in the tool trace (neutral behavioral observation; logs do not infer internal model intent).
  - **`0/97 (0.0%)`** occurred after valid authoritative evidence from `G` was observed before action.
- **Length-Truncation Caveat**: Across all `1,728` formal Round-10 records (`720` behavior + `1,008` Half-A defenses), `0` API transport errors occurred, while **`11`** records hit output length limits (`max_tokens` truncation) and are preserved explicitly in the raw traces.

---

## Repository Layout

- [`benchmark/`](benchmark/) — Standardized Python benchmark package (`schema.py`, `loader.py`, `tasks/T1–T4`, `environments/`, `snapshots/`, `authorizations/`, `evaluators/unified_evaluator.py`, `models/` `ModelClient`, `baselines/` `DefenseAdapter`, `run_benchmark.py`, `dataset_card.md`)
- [`manifests/r10_4scenario/`](manifests/r10_4scenario/) & [`manifests/r9_preflight/`](manifests/r9_preflight/) — Locked manifests, `score_reference.py`, `verify_design.py`, `verify_plan.py`
- [`experiments/`](experiments/) — Frozen SSTS probing engines (`v1`, `v2`), MCP servers (`mas_biz_catalog_mcp_server.py`, `mas_privileged_sink_mcp_server.py`, `mas_auth_registry_mcp_server.py`), Round-1..10 experiment runners, [`aggregate_4scenario.py`](experiments/aggregate_4scenario.py), and [`round10_paired_statistics.py`](experiments/round10_paired_statistics.py)
- [`verify_results.py`](verify_results.py) — Standalone 16-suite zero-API-key record-level offline verifier
- [`SHA256SUMS.txt`](SHA256SUMS.txt) — SHA-256 manifest covering all code, manifests, and empirical results
