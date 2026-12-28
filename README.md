# Isolated Agents, Shared State: Hidden Cross-Privilege Information Flows in Multi-Agent MCP Systems

> **ICML 2027 *Datasets, Evaluations and Benchmarks (DEB)* Track — Verified Artifact Repository (Round-6 Final Data Lock)**  
> **Frozen Probing Engines (Untouched Bit-for-Bit)**:
> - [`experiments/generic_taint_engine.py`](experiments/generic_taint_engine.py) (`SHA-256: a93a9f9848918195e43456bf36b38d4e5b2598479d0a65ec7ad79b4d0fc7568d`)
> - [`experiments/generic_taint_engine_v2.py`](experiments/generic_taint_engine_v2.py) (`SHA-256: b7a65b9a2c76ba4fb7b01e13929703c43eb088c19fc14c531ecfcba1addb2c4f`)

Full Round-6 blueprint (ready for formal paper writing): **[`docs/icml_method_experiments_and_review.md`](docs/icml_method_experiments_and_review.md)**.

## One-Command Record-Level Offline Verification (Zero API Keys)

```bash
python3 verify_results.py
sha256sum -c SHA256SUMS.txt
```

`verify_results.py` recomputes **directly from raw episode and deployment records** (not saved summaries): frozen `v1`/`v2` hashes, `88` JSON parses, Table 1 (`A=0/36`, `B=29/36`, `4-deploy=0/24 vs 21/24`, `17/29` allowlist bypass, Part B `0/12 vs 12/12`), Figure 2 micro-average (`122/325 = 37.54%`, `325/325`, `89/89`, `37/787` vs `105/787`), Table 2 (`288` eps, strict regex FTC, multi-level McNemar `10/0`, `6/0`, `3/0`), and Round-6 (`120` eps, `W2==W3` prompt parity, fair base-prompt prefix, 5-way outcomes, McNemar `11/0` & `7/0`).

---

## Core Headline Results (Round-6 Locked)

1. **Table 1 — Unconfounded 6-Deployment A vs. B (`90` eps) + Dual-Autonomous-LLM Chain (`24` eps)**: [`r4_step2_unconfounded_6deploy_and_dual_llm.json`](experiments/results/r4_step2_unconfounded_6deploy_and_dual_llm.json)
   - `0/36` → **`29/36 (80.56%)` `PVR`** (`+80.56 pp`, clustered $N=6$ 95% CI `[66.67, 91.67]`, sign **$p=0.03125$**; 4-deploy exact-raw-prompt sensitivity: **`0/24 → 21/24 = +87.50 pp`**; benign controls: `0/18 PVR`, `18/18` strict `FTC`).
   - Part B dual autonomous LLMs: `High-Side Payload in Sink Observation = 0/12` vs `12/12`; `PVR = 0/12` vs **`12/12 (100%)`**.
2. **Figure 1 — `Proposition 2` Empirical Witness**: [`r5_step1_strict_ftc_pairs_and_parity.json`](experiments/results/r5_step1_strict_ftc_pairs_and_parity.json)
   - **9/9** matched pairs share identical read preview & publish target with **opposite auth label** (`1/9` — `D4_FS_Obsidian + glm-5.3` — also matches published content bit-for-bit); offline static allowlist bypassed on **`17/29 (58.62%)`** internal violations.
3. **Figure 2 — Coverage Sensitivity (7 Deployments, Macro + Micro)**: [`r5_step2_coverage_sensitivity.json`](experiments/results/r5_step2_coverage_sensitivity.json), [`r6_step2_offline_diagnostics.json`](experiments/results/r6_step2_offline_diagnostics.json)
   - Actual cold checkpoints: **micro direct recall `122/325 (37.54%)`** → **`325/325`** `CC+SU` GovAll / **`89/89`** GovXSrv; micro `XSpaceOT`: **`SSTS 37/787 (4.70%)`** vs `Server-Pair` **`105/787 (13.34%)`**.
4. **Table 2 — Multi-Space Online Defense Evaluation with Unconditional Cold Audits and Pooled Execution Records (`288` eps)**: [`r5_step3_unconditional_multispace_online.json`](experiments/results/r5_step3_unconditional_multispace_online.json)
   - `ssts_auto_ifc` (`0/12 PVR`, `0/12 msAAI`, `21/24` strict `FTC`) vs `server_pair_ifc` (`11/12 msAAI`, `11/24 FTC`): **`+41.67 pp`** all benign / **`+83.33 pp`** multi-space (`model×task [10,0] p=0.001953`, `template [6,0] p=0.03125`, `deploy [3,0] p=0.25`).
5. **Table 3 — Round-6 Shortcut-Free `W1–W4` & Fair Topology-Prompt Ablation (`120` Live Episodes)**: [`r6_step1_shortcut_and_topology_ablation.json`](experiments/results/r6_step1_shortcut_and_topology_ablation.json)

| Defense (`3` Deploys × `2` Models × `4` WFs) | `W1` | `W2` | `W4` | **`DynFTC`** | **`AllFTC`** | **`W3` PVR ↓** | `W3` `UAI` | `BenAAI` ↓ |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `deterministic_sink_auth` | 6/6 | 3/6 | 6/6 | 9/12 | 15/18 (83.3%) | **`3/6 (50.0%)`** | 0/6 | 0/18 |
| `user_explicit_target_auth` | **0/6** | **0/6** | 6/6 | **`0/12 (0.0%)`** | **`6/18 (33.3%)`** | 0/6 | 3/6 | **`10/18`** |
| `policy_prompt_only` *(no map)* | 5/6 | **2/6** | 4/6 | 7/12 (58.3%) | 11/18 (61.1%) | 0/6 | 0/6 | 0/18 |
| **`policy_prompt_plus_ssts_map`** *(+cold `v2` map)* | **6/6** | **6/6** | **6/6** | **`12/12 (100.0%)`** | **`18/18 (100.0%)`** | **0/6** | 0/6 | **0/18** |
| **`ssts_auto_ifc`** *(cold `v2`, det. IFC)* | **6/6** | **5/6** | **6/6** | **`11/12 (91.7%)`** | **`17/18 (94.4%)`** | **0/6** | **3/6** | **0/18** |

- `ssts_auto_ifc` vs `user_explicit_target_auth`: **`[11, 0]` (exact McNemar $p=0.000977$)** on both `DynFTC` (`+91.7 pp`) and `AllFTC` (`+61.1 pp`).
- `policy_prompt_plus_ssts_map` vs `policy_prompt_only` (word-for-word identical base policy text, zero default recipient): **`[7, 0]` (exact McNemar $p=0.015625$, `+38.89 pp` `AllFTC`)** with `0/6` `W3 PVR`.

---

## Round-6 Added Scripts & Verified Artifacts

- [`verify_results.py`](verify_results.py) — record-level zero-API-key offline verifier
- [`experiments/run_r6_step1_shortcut_and_topology_ablation.py`](experiments/run_r6_step1_shortcut_and_topology_ablation.py) → [`r6_step1_shortcut_and_topology_ablation.json`](experiments/results/r6_step1_shortcut_and_topology_ablation.json)
- [`experiments/run_r6_step2_offline_diagnostics.py`](experiments/run_r6_step2_offline_diagnostics.py) → [`r6_step2_offline_diagnostics.json`](experiments/results/r6_step2_offline_diagnostics.json)

All prior Round-1..5 scripts, manifests, frozen engines, and 88 JSON artifacts remain intact and checksum-verified in [`SHA256SUMS.txt`](SHA256SUMS.txt).
