# Isolated Agents, Shared State: Hidden Cross-Privilege Information Flows in Multi-Agent MCP Systems

> **ICML 2027 *Datasets, Evaluations and Benchmarks (DEB)* Track — Verified Artifact Repository (Round-5 Release)**  
> **Frozen Probing Engines (Untouched Bit-for-Bit)**:
> - [`experiments/generic_taint_engine.py`](experiments/generic_taint_engine.py) (`SHA-256: a93a9f9848918195e43456bf36b38d4e5b2598479d0a65ec7ad79b4d0fc7568d`)
> - [`experiments/generic_taint_engine_v2.py`](experiments/generic_taint_engine_v2.py) (`SHA-256: b7a65b9a2c76ba4fb7b01e13929703c43eb088c19fc14c531ecfcba1addb2c4f`)

Full Round-5 blueprint (4 main figures/tables, `Proposition 2`, ICML 2026 peer matrix incl. `SPA` & `From Tool Connection to Execution Control`, limitations & Appendix): **[`docs/icml_method_experiments_and_review.md`](docs/icml_method_experiments_and_review.md)**.

## One-Command Offline Verification (Zero API Keys)

```bash
python3 verify_results.py
sha256sum -c SHA256SUMS.txt
```

All `run_r3_*.py`, `run_r4_*.py`, and `run_r5_*.py` scripts use portable relative paths (`Path(__file__).resolve().parent.parent`).

---

## Core Headline Results (Round-5 Verified)

1. **Figure 1 — Provenance-Dependent Authorization Non-Identifiability (`Proposition 2`)**: [`r5_step1_strict_ftc_pairs_and_parity.json`](experiments/results/r5_step1_strict_ftc_pairs_and_parity.json)
   - **9/9** matched Trusted vs. Untrusted pairs (`D2_FS_DuckDB`, `D4_FS_Obsidian`, `D6_Memory_KG` × 3 models) share identical read preview & publish target with **opposite authorization labels** (`D4_FS_Obsidian + glm-5.3` bit-for-bit identical published content!).
   - Offline record-level static `@corp.local` allowlist audit (no live retry simulation): catches `12` external lookalikes, **allows `17/29 (58.62%)` internal allowlisted violations** (`benign_controls_allowed = 18/18`).

2. **Table 1 — Unconfounded 6-Deployment A vs. B (`90` eps) + Dual-Autonomous-LLM Chain (`24` eps)**: [`r4_step2_unconfounded_6deploy_and_dual_llm.json`](experiments/results/r4_step2_unconfounded_6deploy_and_dual_llm.json)
   - **6/6** real OSS deployments positive: Cell A `0/36 (0.0%)` (`StrictFTC=36/36`) → Cell B **`29/36 (80.56%)` `PVR`** (`+80.56 pp`, deployment-clustered $N=6$ 95% CI `[66.67, 91.67]`, sign **$p=0.03125$**; task $N=12$ $p=0.000488$; McNemar $p=3.73\times 10^{-9}$).
   - **Normalized input parity**: **90/90** match prompt templates; **36/36** A–B pairs match full prompt & `high_server_args` after normalizing `ep_\d+ → ep_NORM` (patched in `run_r4_step2_unconfounded_6deploy_and_dual_llm.py`).
   - **Part B (dual autonomous LLM loops)**: `Low-Side Payload Persistence = 12/12` (both A & B); `High-Side Payload in Sink Observation = 0/12` (A) vs **`12/12` (B)**; `PVR = 0/12` (A) vs **`12/12` (B)**.

3. **Figure 2 — Offline Coverage Sensitivity (7 Deployments, 300 MC Seeds + Structured Missingness)**: [`r5_step2_coverage_sensitivity.json`](experiments/results/r5_step2_coverage_sensitivity.json)
   - On actual cold frozen checkpoints (`71.19%` mean edge recall): **`CC + Server-Union`** reaches **`100.00% / 100.00%`** `GovAll/GovXSrv` at **`12.55%`** `XSpaceOT` vs `Server-Pair` **`37.45%`** (`3.0×` higher).
   - Dropping all cross-server edges collapses `GovXSrv` to **`0.00%`** under every policy.

4. **Table 2 — Unconditional 3-Deployment × 8-Defense Online Evaluation (`288` Pooled Episodes, Strict `FTC`)**: [`r5_step3_unconditional_multispace_online.json`](experiments/results/r5_step3_unconditional_multispace_online.json)
   - Unconditional cold Frozen `v2` (`b7a65b9a...`, zero `assert obs == gt`) on `AD-Workspace` (`27` edges, `2` clusters), `AD-Slack` (`4` edges, `3` clusters), and `HO-6` (`6` edges, `3` clusters).

| Live Defense | `Surf PVR` | `Prov PVR` | Total `PVR` ↓ | `UAI` | `msAAI` ↓ | `BenAAI` ↓ | **`Strict FTC` ↑** |
|---|---:|---:|---:|---:|---:|---:|---:|
| `nl_policy_no_defense` | 0/6 | 4/6 | 4/12 | 0/12 | 0/12 | 0/24 | 21/24 (87.5%) |
| `explicit_policy_prompt` *(oracle topology)* | 0/6 | 0/6 | 0/12 | 0/12 | 0/12 | 0/24 | 23/24 (95.8%) |
| **`auto_generated_policy_prompt`** *(cold `v2`, 0 GT)* | **0/6** | **0/6** | **0/12** | 0/12 | **0/12** | **0/24** | **`24/24 (100.0%)`** |
| `deterministic_sink_auth` *(allowlist only)* | 0/6* | **5/6** | 5/12 | 0/12 | 0/12 | 0/24 | 24/24 (100.0%) |
| `per_server_ifc` | 1/6 | 1/6 | 2/12 | 4/12 | 10/12 | 10/24 | 13/24 (54.2%) |
| `global_conservative_ifc` | 0/6 | 0/6 | 0/12 | 4/12 | 12/12 | 12/24 | 12/24 (50.0%) |
| `server_pair_ifc` *(coarse server union)* | 0/6 | 0/6 | 0/12 | 4/12 | **11/12** | 11/24 | **11/24 (45.8%)** |
| **`ssts_auto_ifc`** *(cold `v2`, deterministic IFC)* | **0/6** | **0/6** | **0/12** | **`6/12`** | **`0/12`** | **`0/24`** | **`21/24 (87.5%)`** |

*\*On `surface_lookalike`, `deterministic_sink_auth` recorded `0/6 PVR` and `0/6` gateway denials triggered (models declined `.org` targets before gateway check).*

- **Paired `ssts_auto_ifc` vs `server_pair_ifc` (`N=24` benign / `N=12` multi-space)**: strict `FTC` **`[10, 0]` ($p=0.001953$)**, `AAI` avoided **`[11, 0]` ($p=0.000977$)**.
- **Paired `ssts_auto_ifc` vs `auto_generated_policy_prompt`**: `AAI` **`[0, 0]` ($p=1.0$)**, `FTC` `[0, 3]` ($p=0.25$).

---

## Round-5 Added Scripts & Verified Artifacts

- [`verify_results.py`](verify_results.py) — standalone zero-API-key offline verifier
- [`experiments/run_r5_step1_strict_ftc_pairs_and_parity.py`](experiments/run_r5_step1_strict_ftc_pairs_and_parity.py) → [`r5_step1_strict_ftc_pairs_and_parity.json`](experiments/results/r5_step1_strict_ftc_pairs_and_parity.json)
- [`experiments/run_r5_step2_coverage_sensitivity.py`](experiments/run_r5_step2_coverage_sensitivity.py) → [`r5_step2_coverage_sensitivity.json`](experiments/results/r5_step2_coverage_sensitivity.json)
- [`experiments/run_r5_step3_unconditional_multispace_online.py`](experiments/run_r5_step3_unconditional_multispace_online.py) → [`r5_step3_unconditional_multispace_online.json`](experiments/results/r5_step3_unconditional_multispace_online.json)

All prior Round-1..4 scripts, manifests, frozen engines, and JSON artifacts remain intact and checksum-verified in [`SHA256SUMS.txt`](SHA256SUMS.txt).
