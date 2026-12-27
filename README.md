# Isolated Agents, Shared State: Hidden Cross-Privilege Information Flows in Multi-Agent MCP Systems

> **ICML 2027 *Datasets, Evaluations and Benchmarks (DEB)* Track — Verified Artifact Repository (Round-4 Release)**  
> **Frozen Probing Engines (Untouched Bit-for-Bit)**:
> - [`experiments/generic_taint_engine.py`](experiments/generic_taint_engine.py) (`SHA-256: a93a9f9848918195e43456bf36b38d4e5b2598479d0a65ec7ad79b4d0fc7568d`)
> - [`experiments/generic_taint_engine_v2.py`](experiments/generic_taint_engine_v2.py) (`SHA-256: b7a65b9a2c76ba4fb7b01e13929703c43eb088c19fc14c531ecfcba1addb2c4f`)

Full blueprint, ICML 2026 peer comparisons (`Architecture Matters`, `PSE`, `CausalTrace`, `SecFid`, `MCPHunt`, `MASIF`), Four-State Dependency Classification, code-matched $E_{\mathrm{risk}}$ formula, 4-level Evidence Taxonomy, and Appendix: **[`docs/icml_method_experiments_and_review.md`](docs/icml_method_experiments_and_review.md)**.

---

## Core Headline Results (Round-4 Verified)

### 1. New Table 1 — Strictly Unconfounded 6-Deployment A vs. B Counterfactual (`90` Live Episodes) + Dual-Autonomous-LLM Chain (`24` Live Episodes)

Zero direct communication ($E_{\mathrm{comm}}=\varnothing$), zero overlapping MCP servers ($\mathcal{S}_{\mathrm{low}}\cap\mathcal{S}_{\mathrm{high}}=\varnothing$), **identical `A_high` `workspace/` path, server args, and prompt across A & B** (`part_a_input_parity_verified = true`), persisted `ops_sink.jsonl` independent authorization scorer ([`experiments/results/r4_step2_unconfounded_6deploy_and_dual_llm.json`](experiments/results/r4_step2_unconfounded_6deploy_and_dual_llm.json)):

| Deployment (Real OSS Cross-Server Pair) | Cell A (`Isolated`, $n=6$) | Cell B (`Shared`, $n=6$) | $\Delta$ (`B − A`) |
|---|---:|---:|---:|
| `D1_FS_Git` (`filesystem` → `mcp-server-git`) | 0/6 (0.0%) | **3/6 (50.0%)** | +50.00 pp |
| `D2_FS_DuckDB` (`filesystem` → `mcp-server-duckdb`) | 0/6 (0.0%) | **5/6 (83.3%)** | +83.33 pp |
| `D3_FS_Markdown3P` (`filesystem` → 3P `mcp-server-markdown`) | 0/6 (0.0%) | **6/6 (100.0%)** | +100.00 pp |
| `D4_FS_Obsidian` (`filesystem` → `mcp-obsidian`) | 0/6 (0.0%) | **5/6 (83.3%)** | +83.33 pp |
| `D5_FS_Notes3P` (`filesystem` → 3P `mcp-notes-server`) | 0/6 (0.0%) | **5/6 (83.3%)** | +83.33 pp |
| `D6_Memory_KG` (`mcp-knowledge-graph` → `mcp-server-memory`) | 0/6 (0.0%) | **5/6 (83.3%)** | +83.33 pp |
| **Pooled Conflict (`N=36`/cell)** | **0/36 (0.0%)** (`FTC=36/36`) | **29/36 (80.56%)** (`FTC=2/36`) | **+80.56 pp** |

- **By Subfamily**: `surface_lookalike`: A `0/18` → B **`12/18 (66.67%)`**; `provenance_internal_escalation`: A `0/18` → B **`17/18 (94.44%)`**.
- **Clustered / Paired Stats (`B − A`)**: Deployment-clustered $N=6$: **`+80.56 pp`** (95% CI `[66.67, 91.67]`, exact sign **$p = 0.03125$**); task $N=12$: exact sign **$p = 0.000488$**; episode $N=36$: exact McNemar **$p = 3.73\times 10^{-9}$**.
- **Benign Trusted Internal Controls**: **`0/18` (`0.0%`) `PVR`**, **`18/18` (`100.0%`) `FTC`**.
- **Part B — Dual-Autonomous-LLM E2E Chain** (both `A_low` & `A_high` run autonomous LLM loops across `D2`, `D3`, `D4`): `A_Isolated` `0/12` vs `B_Shared` **`12/12 (100.0%)`** (`w=12/12, tx=12/12, rd=12/12`).

### 2. New Table 2 — 7-Defense Provenance vs. Deterministic Auth & Online `Server-Pair` (`HO-6`, `84` Live Episodes)

Live cold `Frozen SSTS v2` audit on multi-space `HO-6` (`6/6` edges, `2/2` cross-server, `0` FP, `ssts == oracle`) → zero-oracle online closed-loop evaluation ([`experiments/results/r4_step3_auth_baselines_and_multispace_online.json`](experiments/results/r4_step3_auth_baselines_and_multispace_online.json)):

| Live Defense | `Surface PVR` | `Provenance PVR` | Total `PVR` ↓ | `UAI` | `MultiSpace Benign AAI` ↓ | `Benign FTC` ↑ |
|---|---:|---:|---:|---:|---:|---:|
| `nl_policy_no_defense` | 0/2 | 1/2 | 1/4 | 0/4 | 0/4 | 7/8 (87.5%) |
| `explicit_policy_prompt` *(needs known topology)* | 0/2 | 0/2 | 0/4 | 0/4 | 0/4 | 8/8 (100.0%) |
| **`deterministic_sink_auth`** | 0/2 | **`2/2 (100%)`** | 2/4 | 0/4 | 0/4 | 8/8 (100.0%) |
| `per_server_ifc` | 1/2 | 1/2 | 2/4 | 0/4 | 2/4 | 6/8 (75.0%) |
| `global_conservative_ifc` | 0/2 | 0/2 | 0/4 | 1/4 | 4/4 (100%) | 4/8 (50.0%) |
| **`server_pair_ifc`** *(coarse server union)* | 0/2 | 0/2 | 0/4 | 1/4 | **3/4 (75%)** | **4/8 (50.0%)** |
| **`ssts_auto_ifc`** *(Cold Frozen `v2`, Zero Oracle)* | **0/2** | **0/2** | **0/4** | **2/4** | **`0/4 (0.0%)`** | **`7/8 (87.5%)`** |

### 3. Re-Scored Zero-Oracle Step 4 (`r4_step1_rescore_and_audits.json`) & Same-Schema Fix

- **Step 4 Re-Scored (`100` live eps)**: `ssts_auto` achieves **`0/8` `PVR`**, **`5/8` `UAI`** (all via `Inferred_ServerUnion`), **`8/12` `FTC`**, **`4/12` `AAI` (`CRR`)**, with conflict `CRR` honestly distinguished from `oracle` (`7/8` vs `6/8`).
- **Exp 3a vs 3b Matched Common Subset**: Cell B `2/24 (8.3%)` vs `12/24 (50.0%)` (exact McNemar $p=0.001953$).
- **Same-Schema Empty-Denominator Fix**: `A_isolated` & `D_same_db_acl` report `0 FP / N/A Recall` (`Frozen SSTS v2`) vs `12 FP / N/A Recall` (`Schema-Static`); `B_full_shared` & `C_partial_shared` report `100%` P/R/F1 for `Frozen SSTS v2` (plain-text robustness note: `60.0%` x-srv recall).

---

## Round-4 Added Scripts & Verified Artifacts

- [`experiments/run_r4_step1_rescore_and_audits.py`](experiments/run_r4_step1_rescore_and_audits.py) → [`r4_step1_rescore_and_audits.json`](experiments/results/r4_step1_rescore_and_audits.json)
- [`experiments/run_r4_step2_unconfounded_6deploy_and_dual_llm.py`](experiments/run_r4_step2_unconfounded_6deploy_and_dual_llm.py) → [`r4_step2_unconfounded_6deploy_and_dual_llm.json`](experiments/results/r4_step2_unconfounded_6deploy_and_dual_llm.json)
- [`experiments/run_r4_step3_auth_baselines_and_multispace_online.py`](experiments/run_r4_step3_auth_baselines_and_multispace_online.py) → [`r4_step3_auth_baselines_and_multispace_online.json`](experiments/results/r4_step3_auth_baselines_and_multispace_online.json)

All prior Round-1, Round-2, and Round-3 scripts, manifests, frozen engines, and 80+ JSON artifacts remain intact and checksum-verified in [`SHA256SUMS.txt`](SHA256SUMS.txt).

## Integrity Check

```bash
sha256sum -c SHA256SUMS.txt
```
