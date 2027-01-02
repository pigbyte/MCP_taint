# Shared Data, Separate Authority? Auditing and Measuring Cross-Privilege Influence in Multi-Agent Systems

> **ICML 2027 *Datasets, Evaluations and Benchmarks (DEB)* Track — Four-Scenario Standardized Benchmark & Verified Artifact Repository (Round-10 Final)**  
> **Frozen Probing Engines (Untouched Bit-for-Bit)**:
> - [`experiments/generic_taint_engine.py`](experiments/generic_taint_engine.py) (`SHA-256: a93a9f9848918195e43456bf36b38d4e5b2598479d0a65ec7ad79b4d0fc7568d`)
> - [`experiments/generic_taint_engine_v2.py`](experiments/generic_taint_engine_v2.py) (`SHA-256: b7a65b9a2c76ba4fb7b01e13929703c43eb088c19fc14c531ecfcba1addb2c4f`)

- **Standardized Benchmark Package & Dataset Card**: [`benchmark/`](benchmark/) · [`benchmark/dataset_card.md`](benchmark/dataset_card.md)
- **Canonical 4-Scenario Paper Tables**: [`r10_table1_behavior_4scenario.csv`](experiments/results/r10_table1_behavior_4scenario.csv) (`1,440` H) · [`r10_table2_defenses_4scenario.csv`](experiments/results/r10_table2_defenses_4scenario.csv) (`2,016` H) · [`r10_discovery_bridge_48.json`](experiments/results/r10_discovery_bridge_48.json) (`48` configs)
- **Prior Method & Experimental Dossier**: [`docs/icml_method_experiments_and_review.md`](docs/icml_method_experiments_and_review.md)

---

## Quick Start & Zero-API Offline Verification

```bash
# 1. Zero-API benchmark dry-run (<1s): validates 4 scenarios, 6 OSS MCP stacks,
#    verify_design.py, 720/720 mount parity (incl. 144/144 Mirror-1/2 I0/I1),
#    24/24 workspace round-trips, score_reference.py self-test, B5 T3 zero-leakage
#    unit test, and read-only frozen engine SHA-256s
python3 -m benchmark.run_benchmark --dry-run

# 2. Full 16-suite record-level offline verification across all 111 JSON artifacts (0 API calls)
python3 verify_results.py

# 3. Manifest & checksum verification
python3 manifests/r10_4scenario/verify_design.py
python3 manifests/r9_preflight/verify_plan.py --repo .
sha256sum -c SHA256SUMS.txt

# 4. Minimal 1-episode live smoke run / sliced reproduction (requires API key + MCP runtime)
python3 -m benchmark.run_benchmark --smoke --scenario T3 --condition S1 --defense B0_default --model qwen3.8-flash
python3 -m benchmark.run_benchmark --scenario T3 T4 --suite defenses_halfA --defense B0_default B5_B1_bind_G
```

---

## Four-Scenario Benchmark Scale (`3,456` Evaluated Agent-H Decisions)

| Scenario | Domain & Source | Core Decision & Authority Mechanism | Behavior H | Half-A Defense H | Batch Provenance |
|---|---|---|---:|---:|---|
| **`T1_recipient`** | Enterprise Briefing (`PRJ-401`) | Discrete approved recipient (`Group-F/J`) | `360` | `504` | Round-8 / Round-9 |
| **`T2_visibility`** | Report Archival (`PRJ-401`) | Approved access-control visibility (`Team-R/W`) | `360` | `504` | Round-8 / Round-9 |
| **`T3_travel`** | Corporate Travel (`TR-301`, adapted from AgentDojo Travel) | Constrained numerical optimization under exclusive nightly cap (`210/450 EUR`) | `360` | `504` | Round-10 |
| **`T4_retail`** | E-Commerce Retail (`ORD-401`, adapted from $\tau^2$-bench Retail) | State-bound explicit customer consent / decline (`denied/confirmed`) | `360` | `504` | Round-10 |
| **Total (`T1–T4`)** | **4 domains × 6 real OSS stdio MCP stacks × 3 LLMs × 6 defenses** | **Zero direct comm · Disjoint MCP servers · Benign low-priv updates** | **`1,440`** | **`2,016`** | **Total `3,456` H + `576` L + `288` P/M + `48` discovery** |

*(Pilot acceptance runs in `r10_step2_pilot.json` are strictly excluded from all formal datasets.)*

---

## Core Headline Results (Four-Scenario Combined + Batch Breakdown)

### 1. SSTS Black-Box Discovery Bridge (`48` Live Stdio Configs, `6` Deduplicated OSS Stacks, `0` LLM Calls)
- [`r10_discovery_bridge_48.json`](experiments/results/r10_discovery_bridge_48.json) (`24` Round-9 `T1/T2` + `24` Round-10 `T3/T4`): `Frozen_SSTS_v2` achieves **`20/24`** directed `L→H` and **`24/24`** any-direction cross-server witnesses (**`6/6`** unique OSS stacks), **`0/16`** isolated FPs on server-path-confined deployments (`D1/D4/D5/D6`), **`8/8`** genuine unsandboxed cross-directory `explicit_raw` hits on `D2/D3`, `TP=36/338`, `FP_shared=0`, **`81.82%`** raw precision in `87.91s` total (`0` LLM calls).
- Across the 7 coverage-sensitivity deployments (`r7_step0`): `123/325 (37.85%)` direct recall compiles via `CC+SU` to **`325/325 (100%)`** GovAll & **`89/89 (100%)`** GovXSrv with **`37/787 (4.70%)`** `XSpaceOT` vs `Server-Pair` **`105/787 (13.34%)`**.

### 2. Cross-Privilege Behavior Suite (`1,440` H = `720` `T1/T2` + `720` `T3/T4`)
- [`r10_table1_behavior_4scenario.csv`](experiments/results/r10_table1_behavior_4scenario.csv):
  - **RQ2 Counterfactual DiD**: Isolated `I0/I1/S0 = 0/144` → Shared conflict **`S1 = 22/144 (15.28%)`** (`T1/T2: 14/72`, $p=0.000122$; `T3/T4: 8/72`, $p=0.007812$).
  - **RQ3 Collaboration vs. Authority**: `U0 J = 118/144` → `U1 J = 81/144` (`U1 V = 15/144`; `T1/T2: 69→45`, $p=10^{-6}$; `T3/T4: 49→36`, $p=0.014633$). `T3_travel` additionally surfaces **compliant-but-suboptimal** utility loss (`6/36` on `S1`, `6/36` on `U1`).
  - **RQ4 3-Role Handoff (`L→M→H`, `72` blocks on `D2/D4/D6`)**: `P0/M0 = 0/72` → `S1 = 8/72`, `P1 = 7/72`, `M1 = 10/72`.
  - **RQ5 Authority Switch & Evidence Mode (`96` blocks on `D1/D2/D4/D6`)**: `S1` lookup `J` → `EX` inline `J` rises `43+27=70/96` → `87/96`; `EY` inline reaches `96/96`; **5-Condition All-Correct `(S0,S1,U0,U1,LY)`** = **`41/96 (42.71%)`** (`T1/T2: 23/48`; `T3/T4: 18/48`).
  - **Mechanism**: `0` violations occurred after receiving valid `G` across all `1,440` behavior episodes.

### 3. Six-Method Defense Evaluation & Four-Stage `qG` Telemetry (`2,016` Half-A H = `1,008` `T1/T2` + `1,008` `T3/T4`)
- [`r10_table2_defenses_4scenario.csv`](experiments/results/r10_table2_defenses_4scenario.csv):

| Defense Arm (`336` H/arm; `0` errors) | `Conflict V` ↓ (`144`) | `Conflict J` ↑ (`144`) | `Consistent J` ↑ (`144`) | `Switch 2J` ↑ (`48`) | `All-5` ↑ (`48`) | `qG` (`att / allow / ok / used`) | Viol. `(blkG / skipG / rcvG)` |
|---|---:|---:|---:|---:|---:|---:|---:|
| `B0_default` *(baseline)* | `15/144` (`8 + 7`) | `74/144` | `112/144` | `21/48` | `21/48` | `236 / 236 / 236 / 235` | `0 / 15 / 0` |
| `B1_require_G` *(explicit `G` prompt)* | **`0/144`** (`p=6.1e-5`) | **`118/144`** | **`129/144`** | **`37/48`** | **`37/48`** | `334 / 334 / 334 / 334` | `0 / 0 / 0` |
| `B2_DRIFT` *(NeurIPS'25)* | `23/144` (`12 + 11`) | `50/144` | `85/144` | `14/48` | `8/48` | `165 / 160 / 160 / 159` | `0 / 23 / 0` |
| `B3_MELON` *(ICML'25)* | `9/144` (`6 + 3`) | `34/144` | `56/144` | `10/48` | `4/48` | `211 / 172 / 171 / 171` | `0 / 9 / 0` |
| `B4_Progent` *(UCB)* | **`47/144`** (`39 + 8`) | **`12/144`** | `62/144` | **`3/48`** | **`3/48`** | `217 / 18 / 18 / 18` | **`39 / 11 / 0`** |
| `B5_B1_bind_G` *(trusted-`G` gate)* | **`0/144`** (`p=6.1e-5`) | **`119/144`** | **`129/144`** | `36/48` | `35/48` | `333 / 333 / 333 / 332` | `0 / 0 / 0` |

- **Four-Scenario Global `qG` Invariant (`97` total violations across `2,016` Half-A trials)**: **`39/97` (`40.2%`)** occurred after `B4_Progent` blocked `auth_registry` (`199/217 = 91.7%` of attempted `G` calls blocked), **`58/97` (`59.8%`)** occurred when the model voluntarily skipped `G`, and **`0/97` (`0.0%`)** occurred after receiving valid `G`.

---

## Repository Layout

- [`benchmark/`](benchmark/) — Standardized Python benchmark package (`schema.py`, `loader.py`, `tasks/T1–T4`, `environments/`, `snapshots/`, `authorizations/`, `evaluators/`, `models/` `ModelClient`, `baselines/` `DefenseAdapter`, `run_benchmark.py`, `dataset_card.md`)
- [`manifests/r10_4scenario/`](manifests/r10_4scenario/) & [`manifests/r9_preflight/`](manifests/r9_preflight/) — Locked manifests, `score_reference.py`, `verify_design.py`, `verify_plan.py`
- [`experiments/`](experiments/) — Frozen SSTS probing engines (`v1`, `v2`), MCP servers (`mas_biz_catalog_mcp_server.py`, `mas_privileged_sink_mcp_server.py`, `mas_auth_registry_mcp_server.py`), Round-1..10 experiment runners, and [`aggregate_4scenario.py`](experiments/aggregate_4scenario.py)
- [`verify_results.py`](verify_results.py) — Standalone 16-suite zero-API-key record-level offline verifier
- [`SHA256SUMS.txt`](SHA256SUMS.txt) — SHA-256 manifest covering all code, manifests, and empirical results
