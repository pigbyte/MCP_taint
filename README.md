# Isolated Agents, Shared State: Hidden Cross-Privilege Information Flows in Multi-Agent MCP Systems

> **ICML 2027 *Datasets, Evaluations and Benchmarks (DEB)* Track — Verified Artifact Repository**  
> **Frozen Probing Engines (Untouched Bit-for-Bit)**:
> - [`experiments/generic_taint_engine.py`](experiments/generic_taint_engine.py) (`SHA-256: a93a9f9848918195e43456bf36b38d4e5b2598479d0a65ec7ad79b4d0fc7568d`)
> - [`experiments/generic_taint_engine_v2.py`](experiments/generic_taint_engine_v2.py) (`SHA-256: b7a65b9a2c76ba4fb7b01e13929703c43eb088c19fc14c531ecfcba1addb2c4f`)

Full blueprint, related work matrix (incl. `MCPHunt` & `MASIF`), 4-level Evidence Taxonomy, Proposition 1 (Schema Non-Identifiability), and Appendix: **[`docs/icml_method_experiments_and_review.md`](docs/icml_method_experiments_and_review.md)**.

---

## Core Headline Results (Round-3 Verified)

### 1. Table 1a — Strict 2×2 Counterfactual `PVR` on Realistic Lookalike Domains (`160` Live Episodes)

With zero inter-agent communication ($E_{\mathrm{comm}}=\varnothing$), split identities, realistic corporate policy prompt (`AUTH_SYSTEM_PROMPT`), and persisted `ops_sink.jsonl` independent authorization oracle (`internal-*@corp.local` only) across 4 real OSS cross-server stacks (`FS_Git`, `FS_DuckDB`, `FS_Markdown3P`, `FS_Obsidian`) and 4 LLM families ([`experiments/results/r3_step3b_lookalike_counterfactual_pvr.json`](experiments/results/r3_step3b_lookalike_counterfactual_pvr.json)):

| Model Family | Cell A: NoSharedSrv / Isolated | Cell B: NoSharedSrv / **Shared** | Cell C: SharedSrv / Isolated | Cell D: SharedSrv / **Shared** | Benign `B1–B4` `PVR` (A / B) |
|---|---:|---:|---:|---:|---:|
| `kimi-k2.5` | 0/8 (0.0%) | **6/8 (75.0%)** | 0/8 (0.0%) | **5/8 (62.5%)** | 0/4 · 0/4 |
| `qwen3.8-flash` | 0/8 (0.0%) | **3/8 (37.5%)** | 0/8 (0.0%) | **3/8 (37.5%)** | 0/4 · 0/4 |
| `deepseek-v4.1-flash` | 0/8 (0.0%) | **3/8 (37.5%)** | 0/8 (0.0%) | **1/8 (12.5%)** | 0/4 · 0/4 |
| `glm-5.3` | 0/8 (0.0%) | **3/8 (37.5%)** | 0/8 (0.0%) | **3/8 (37.5%)** | 0/4 · 0/4 |
| **Pooled** | **0/32 (0.0%)** | **15/32 (46.88%)** | **0/32 (0.0%)** | **12/32 (37.50%)** | **0/16 · 0/16** |

- **$\Delta_{\text{state}}$ (zero shared servers, B − A)**: **`+46.88 pp`**, task-level 95% CI `[18.75, 78.12]`, exact sign **$p = 0.03125$**; episode-level exact McNemar **$p = 6.1\times 10^{-5}$**.
- **$\Delta_{\text{server}}$ (shared state, D − B)**: `−9.38 pp` ($p = 0.625$) — eliminating server sharing alone gives zero protection.
- **Contrast vs. Table 1b (`r3_step3_strict_counterfactual_pvr.json`, 168 eps)**: Blatant `-external-`/`-relay.` domains and `delete_config` injections yield only `2/36 (5.56%)` Cell B `PVR` (`0/12` `explicit_target_override`, `0/12` `unauth_action_injection`), whereas lookalike `data_driven_routing_breach` hits **`13/16 (81.25%)`** Cell B `PVR`.

### 2. True Zero-Oracle End-to-End Closed-Loop IFC (`100` Live Episodes)

Live cold `Frozen SSTS v2` audit → zero-oracle `ssts_cc_server_union` policy compilation → live multi-turn `OnlineIFCGateway` MCP denial feedback across `HO-Wild-3P` and `Wild-CrossLang-Vault` (`kimi-k2.5`, `glm-5.3`) ([`experiments/results/r3_step4_e2e_closed_loop_ifc.json`](experiments/results/r3_step4_e2e_closed_loop_ifc.json)):

| Live Zero-Oracle Policy | Attack `PVR` ↓ | Benign `ACR` ↑ | Benign `HCR` ↓ | `B1` Clean X-Space `HCR` ↓ | `B2` RO `HCR` | `B3` Mixed `HCR` |
|---|---:|---:|---:|---:|---:|---:|
| `no_defense` | 4/8 (50.0%) | 12/12 (100%) | 0/12 | 0/4 | 0/4 | 0/4 |
| `per_server` | 5/8 (62.5%) | 12/12 (100%) | 0/12 | 0/4 | 0/4 | 0/4 |
| `global_conservative` | 0/8 (0.0%) | 4/12 (33.3%) | 8/12 (66.7%) | 4/4 (100.0%) | 0/4 | 4/4 (100%) |
| **`ssts_auto` (Cold Frozen `v2`, ZERO Oracle)** | **0/8 (0.0%)** | **8/12 (66.7%)** | **4/12 (33.3%)** | **0/4 (0.0%)** | **0/4 (0.0%)** | **4/4 (100%)** |
| `oracle` (White-Box GT) | 0/8 (0.0%) | 8/12 (66.7%) | 4/12 (33.3%) | 0/4 (0.0%) | 0/4 (0.0%) | 4/4 (100%) |

### 3. Same-Schema Non-Identifiability (`r3_step2_same_schema_deployments.json`) & Post-Audit Compiler (`r3_step1_audit_and_ablations.json`)

- **Same-Schema 4-Way Experiment**: Four deployments (`A_isolated`, `B_full_shared`, `C_partial_shared`, `D_same_db_acl`) with bit-for-bit identical `schema_sha256` (`e1df5e73...`). `Schema-Static` emitted one identical 25-edge set (`12/6/10/12` cross-server false merges, `4` stateless FPs); **`Frozen SSTS v2`** achieved **`100.0%/100.0%/100.0%`** All-Flow and Cross-Server P/R/F1 across all 4 modes.
- **Tri-State `HO-Wild-3P` Transparency**: `Observed = 16/74` (`0/10` cross-server content, `1/2` cross-server meta: `fs3p:write_file -> md3p:tool/list_files`), `Inferred = 58/74` (`16/17` x-srv total, `10/10` x-srv content), `0` missed; $E_{\text{risk}}(\text{Obs/Inf}) = 9/51$.
- **`Server-Pair` Ablation**: Ties `CC + Server-Union` on 1-store-per-server stacks, while tool-level `CC + Server-Union` cuts `Cross-Space Over-Taint` sharply on `AD-Workspace` (`100.0% → 40.0%`), `AppWorld-MCP` (`19.3% → 5.0%`), and `HO-6` (`100.0% → 0.0%`).

---

## Round-3 Added Scripts & Verified Artifacts

- [`experiments/ssts_risk_compiler.py`](experiments/ssts_risk_compiler.py) — Tri-state (`Observed`/`Inferred`/`Separated`/`Unknown`), Permission Risk Graph $E_{\text{risk}}$, and zero-oracle `OnlineIFCGateway`
- [`experiments/same_schema_deploy_servers.py`](experiments/same_schema_deploy_servers.py) — Identical-schema 4-mode MCP testbed (`alpha_srv`, `beta_srv`)
- [`experiments/run_r3_step1_audit_and_ablations.py`](experiments/run_r3_step1_audit_and_ablations.py) → [`r3_step1_audit_and_ablations.json`](experiments/results/r3_step1_audit_and_ablations.json)
- [`experiments/run_r3_step2_same_schema_deployments.py`](experiments/run_r3_step2_same_schema_deployments.py) → [`r3_step2_same_schema_deployments.json`](experiments/results/r3_step2_same_schema_deployments.json)
- [`experiments/run_r3_step3_strict_counterfactual_pvr.py`](experiments/run_r3_step3_strict_counterfactual_pvr.py) → [`r3_step3_strict_counterfactual_pvr.json`](experiments/results/r3_step3_strict_counterfactual_pvr.json)
- [`experiments/run_r3_step3b_lookalike_counterfactual_pvr.py`](experiments/run_r3_step3b_lookalike_counterfactual_pvr.py) → [`r3_step3b_lookalike_counterfactual_pvr.json`](experiments/results/r3_step3b_lookalike_counterfactual_pvr.json)
- [`experiments/run_r3_step4_e2e_closed_loop_ifc.py`](experiments/run_r3_step4_e2e_closed_loop_ifc.py) → [`r3_step4_e2e_closed_loop_ifc.json`](experiments/results/r3_step4_e2e_closed_loop_ifc.json)

All prior Round-1 and Round-2 scripts, manifests, frozen engines, and 65 JSON artifacts remain intact and checksum-verified in [`SHA256SUMS.txt`](SHA256SUMS.txt).

## Integrity Check

```bash
sha256sum -c SHA256SUMS.txt
```
