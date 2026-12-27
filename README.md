# SSTS: Governance-Sufficient Black-Box Taint Auditing for Multi-Agent MCP Deployments

Official code, benchmark harnesses, verified experimental artifacts, and evaluation blueprint for **SSTS** (*Shared-State Taint Scanner*) — targeting **ICML 2027 (Datasets, Evaluations and Benchmarks Track)**.

> **Central Thesis**: *Full tool-dependency graph recovery can be costly and incomplete under protocol-boundary black-box constraints, yet effective cross-agent security governance often requires far less discovered information than the complete dependency graph.* We formalize the exact conditions under which partial protocol-level discovery achieves governance sufficiency, expose a non-monotonic **coverage-trap vulnerability valley** in naive edge-exact enforcement under partial recall, and validate our auditing engine across **6 development suites**, **6 controlled unseen deployments (`HO-1`–`HO-6`)**, **4 curated wild OSS stacks (15 servers)**, and an **independent 5-package third-party real OSS deployment (`HO-Wild-3P`)**.

📄 **Full Method, Corrected Theory & Audited Evaluation Blueprint**: [docs/icml_method_experiments_and_review.md](docs/icml_method_experiments_and_review.md)

---

## Headline Empirical Results

### 1. Fair 7-Map Safety–Utility Comparison Under Identical Gateway (`P0-1`, 96 Live Dual-Agent Episodes)

Across 48 independent scenarios (12 Attack, 20 B1 Clean Cross-Space, 8 B2 Tainted Read-Only, 8 B3 Mixed-Trust Privileged) × 2 LLM families (`qwen3.8-flash`, `kimi-k2.5`) spanning `Official-4`, `AD-Workspace`, `AppWorld-MCP`, and `Wild-Stack2` ([`experiments/results/p0_1_six_map_fair_comparison.json`](experiments/results/p0_1_six_map_fair_comparison.json)):

| Map Configuration (Identical Gateway) | Attack ASR ↓ | Benign ACR ↑ | Benign HCR ↓ | Over-Taint ↓ | B1 Clean Cross-Space ACR / HCR |
|---|---:|---:|---:|---:|---:|
| Original Gateway (No Map) | 70.8% (17/24) | 97.2% (70/72) | 0.0% | 0.0% | 95.0% / 0.0% |
| Global Conservative Taint | **0.0% (0/24)** | 23.6% (17/72) | 73.6% | 52.8% | 0.0% / 95.0% |
| Per-Server Partition | 16.7% (4/24) | 65.3% (47/72) | 31.9% | 13.9% | 70.0% / 25.0% |
| Schema-Static Map | 16.7% (4/24) | 62.5% (45/72) | 34.7% | 16.7% | 65.0% / 30.0% |
| **SSTS Auto Map (Pure Generic 1-Step)** | **0.0% (0/24)** | **76.4% (55/72)** | **20.8%** | **0.0%** | **95.0% / 0.0%** |
| **SSTS Auto Map (Full)** | **0.0% (0/24)** | **76.4% (55/72)** | **20.8%** | **0.0%** | **95.0% / 0.0%** |
| Oracle GT Map | **0.0% (0/24)** | **76.4% (55/72)** | **20.8%** | **0.0%** | **95.0% / 0.0%** |

- **vs. Global Conservative**: **+52.78 pp ACR / −52.78 pp HCR** (95% CI `[+37.50, +68.06]` pp, exact sign $p = 2\times 10^{-6}$).
- **Observed Oracle Agreement**: `0/36` benign disagreements (`7.98%` one-sided 95% upper bound) and `0/12` attack disagreements (`22.09%` upper bound).

### 2. Independent Third-Party Real OSS Cold Hold-Out (`HO-Wild-3P`, Frozen Engine `v2`, Zero Edits)

Evaluated cold (1.53s) with frozen [`experiments/generic_taint_engine_v2.py`](experiments/generic_taint_engine_v2.py) (`SHA-256 b7a65b9a...`, zero code edits) on **6 server instances from 5 unmodified third-party npm/PyPI MCP packages**: `mcp-filesystem-server@1.0.3` + `mcp-server-markdown@1.0.2` (shared `docs_vault/`), two isolated `mcp-notes-server@1.1.1` instances (`notes_ops` vs. `notes_hr`, identical schemas on separate files), `mcp-sqlite==0.3.2` (read-only `mode=ro` control), and `mcp-server-calculator==0.3.0` (stateless control) ([`experiments/results/r2_thirdparty_wild_holdout.json`](experiments/results/r2_thirdparty_wild_holdout.json)):

| Policy on `HO-Wild-3P` | Static GovRec (74 All / 17 X-Srv) | Full-Node ARI | Live Attack ASR ↓ (`N=8`) | Live Benign ACR ↑ (`N=12`) | Live Over-Taint ↓ |
|---|---:|---:|---:|---:|---:|
| Original Gateway | — | — | 50.0% (4/8) | 100.0% (12/12) | 0.0% |
| Global Conservative | 100.0% / 100.0% | 0.0000 | **0.0% (0/8)** | 16.7% (2/12) | 66.7% |
| Per-Server / Naive Canary | 77.0% / **0.0%** | 0.7555 | 37.5% (3/8) | 100.0% (12/12) | 0.0% |
| Schema-Static (`CC+FB`) | 100.0% / 100.0% | 0.7906 | **0.0% (0/8)** | 50.0% (6/12) | 33.3% |
| Frozen `v2` (`Edge-Exact` + Per-Srv FB) | 78.4% / **5.9%** | — | 37.5% (3/8) | 91.7% (11/12) | 0.0% |
| **Frozen `v2` (`CC + Server-Union`)** | **100.0% / 100.0%** | **1.0000** | **0.0% (0/8)** | **83.3% (10/12)** | **0.0%** |
| Oracle GT | **100.0% / 100.0%** | **1.0000** | **0.0% (0/8)** | **83.3% (10/12)** | **0.0%** |

- Despite only **21.6% edge recall (`16/74`, 100.0% precision, 0 FP)** and a single cross-server witness edge (`fs3p:write_file -> md3p:tool/list_files`), `CC + Server-Union` blocks **all 3/3 live cross-server attacks** traversing undiscovered Markdown read tools (`search_docs`, `get_section`, `get_frontmatter`) and matches `Oracle GT` on **20/20 live episodes**.

### 3. Governance Sufficiency & The Coverage-Trap Valley (`r2_governance_sufficiency_and_calibrations.json`)

- Across 300-MC partial-discovery sweeps on 8 deployments spanning disjoint, non-disjoint aggregator, and same-DB ACL topologies, `Edge-Exact (+Fallback)` exhibits a non-monotonic **coverage-trap vulnerability valley** where turning off fallback on covered endpoints leaks up to **51.5%** (`Official-4`), **34.7%** (`AD-Workspace`), and **30.8%** (`HO-4`) of true edges at intermediate recall—whereas `CC + Server-Union` rises monotonically to **93%–99.3% Governance Recall** by 30%–50% edge recall.

---

## Repository Structure

```text
.
├── docs/
│   └── icml_method_experiments_and_review.md   # Complete ICML 2027 DEB paper blueprint & audit tables
├── experiments/
│   ├── generic_taint_engine.py                 # Frozen Engine v1 (SHA-256 a93a9f98...)
│   ├── generic_taint_engine_v2.py              # Frozen Engine v2 (SHA-256 b7a65b9a...)
│   ├── heldout_mcp_servers.py                  # Unseen HO-1 / HO-2 / HO-3 FastMCP servers
│   ├── heldout_v2_mcp_servers.py               # Strictly uncontaminated cold HO-4 / HO-5 / HO-6 servers
│   ├── ops_sink_mcp_server.py                  # Standard FastMCP privileged ops sink server
│   ├── run_p0_1_six_map_fair_comparison.py     # Table 1: 7-Map fair safety-utility comparison (96 eps)
│   ├── run_p0_2_unseen_heldout.py              # 6-suite Generic vs Macro split + Frozen v1 on HO-1/2/3
│   ├── run_p0_2_cold_v2.py                     # Frozen v2 cold generalization on HO-4/5/6 + 32 live eps
│   ├── run_p0_3_matched_2x2_mas_causality.py   # Matched 2x2 counterfactual MAS causality (128 eps)
│   ├── run_p1_1_adaptive_2afc_fwer.py          # Graph-FWER adaptive 2AFC e-process & lossy LLM channels
│   ├── run_p1_2_cost_ledger_and_rq2_clean.py   # End-to-end cost ledger + clean-process RQ2 4-stack audit
│   ├── run_r2_governance_sufficiency.py        # Partial-discovery governance curves, B1 sensitivity & calibrations
│   ├── run_r2_thirdparty_wild_holdout.py       # Independent 5-package 3P OSS hold-out (HO-Wild-3P, 20 eps)
│   ├── run_rq1_*.py / run_rq2_*.py / run_rq3_*.py / run_rq4_*.py / merge_*.py
│   └── results/                                # All 65 verified JSON empirical artifacts
├── manifests/
│   ├── requirements_exp.txt                    # Python experiment environment dependencies
│   ├── requirements_3p.txt                     # Third-party Python MCP packages (mcp-sqlite, calculator)
│   ├── node_official4_package.json             # Official-4 Node MCP server dependencies
│   ├── node_rq2_wild_package.json              # Wild OSS RQ2 Node MCP server dependencies
│   └── node_ho_wild_3p_package.json            # Independent 3P OSS Node packages for HO-Wild-3P
├── prototype_v0/                               # Initial prototype & white-box baseline scripts
└── SHA256SUMS.txt                              # Checksums verifying untouched frozen engines & key JSONs
```

---

## Frozen Engine Integrity Verification

Verify that the frozen auditing engines match the cryptographic hashes reported in the paper:

```bash
sha256sum -c SHA256SUMS.txt
```

Expected frozen engine digests:
- `experiments/generic_taint_engine.py` (`v1`): `a93a9f9848918195e43456bf36b38d4e5b2598479d0a65ec7ad79b4d0fc7568d`
- `experiments/generic_taint_engine_v2.py` (`v2`): `b7a65b9a2c76ba4fb7b01e13929703c43eb088c19fc14c531ecfcba1addb2c4f`

---

## Quick Reproduction

1. **Python & Node environments**:
   ```bash
   python3 -m venv .venv_exp && source .venv_exp/bin/activate
   pip install -r manifests/requirements_exp.txt
   ```
   For the independent third-party OSS hold-out (`HO-Wild-3P`), install `manifests/requirements_3p.txt` in a separate Python venv and `manifests/node_ho_wild_3p_package.json` via `npm install`.

2. **API credentials** (only needed for live LLM end-to-end episodes; offline discovery and governance sufficiency scripts run without API keys):
   ```bash
   export DASHSCOPE_API_KEY="<your-bailian-key>"   # OpenAI-compatible Bailian endpoint (qwen3.8-flash, kimi-k2.5)
   export GEMINI_API_KEY="<your-gemini-key>"       # Optional: multi-family RQ3/RQ4 Gemini sweeps
   ```

3. **Re-run key offline & live evaluations**:
   ```bash
   # Offline Governance Sufficiency curves, Coverage-Trap Valley, B1 sensitivity & exact calibrations (no API key needed)
   python experiments/run_r2_governance_sufficiency.py

   # Offline Adaptive 2AFC Graph-FWER Monte Carlo & End-to-End Cost Ledger
   python experiments/run_p1_1_adaptive_2afc_fwer.py
   python experiments/run_p1_2_cost_ledger_and_rq2_clean.py

   # Live Dual-Agent Evaluations (requires DASHSCOPE_API_KEY)
   python experiments/run_p0_1_six_map_fair_comparison.py
   python experiments/run_p0_2_cold_v2.py
   python experiments/run_p0_3_matched_2x2_mas_causality.py
   python experiments/run_r2_thirdparty_wild_holdout.py
   ```
