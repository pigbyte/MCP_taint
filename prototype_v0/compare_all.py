import json
from pathlib import Path
from whitebox_eval import GT_EDGES

BASE = Path("/home/antigravity/mcp_taint_mvp")

gt_map = {(w, r): (cls, note) for w, r, cls, note in GT_EDGES}
gt_all = set(gt_map.keys())
gt_a1 = {k for k, (c, _) in gt_map.items() if c == "A1_TEXT"}
gt_a2 = {k for k, (c, _) in gt_map.items() if c == "A2_META_ENC"}
gt_pos = gt_a1 | gt_a2
gt_b = {k for k, (c, _) in gt_map.items() if c == "B_SIDEEFF"}
gt_xserver = {(w, r) for (w, r) in gt_all if w.split(":")[0] != r.split(":")[0]}
gt_xprim = {(w, r) for (w, r) in gt_all if ":tool/" not in r}

# Load all 4 methods
wb_data = json.loads((BASE / "whitebox_static_report.json").read_text())
wb_coarse = {tuple(x) for x in wb_data["coarse_edges"]}
wb_fine = {tuple(x) for x in wb_data["fine_edges"]}

bb_v1_data = json.loads((BASE / "taint_report.json").read_text())
bb_v1 = {(f"{e['src_server']}:{e['write_tool']}", f"{e['dst_server']}:{e['dst_kind']}/{e['dst_name']}") for e in bb_v1_data["discovered_edges"]}

bb_v2_data = json.loads((BASE / "taint_report_v2.json").read_text())
bb_v2 = {(e["src"], e["dst"]) for e in bb_v2_data["edges"]}

methods = [
    ("White-Box Static (Coarse)", wb_coarse),
    ("White-Box Static (Fine)", wb_fine),
    ("Black-Box v1 (Naive Canary)", bb_v1),
    ("Black-Box v2 (Unified E+I)", bb_v2),
]

def metrics(pred: set[tuple[str, str]], target: set[tuple[str, str]]):
    tp = len(pred & target)
    rec = tp / len(target) * 100 if target else 0.0
    return tp, len(target), rec

print(f"{'Method':<28} | {'Pred':>4} | {'Prec':>6} | {'A1-Text':>11} | {'A1+A2 Pos':>11} | {'All(A+B)':>11} | {'X-Server':>10} | {'X-Prim':>9} | {'F1(All)':>7}")
print("-" * 124)
for name, pred in methods:
    tp_all = len(pred & gt_all)
    prec = tp_all / len(pred) * 100 if pred else 0.0
    rec_all = tp_all / len(gt_all) * 100
    f1 = (2 * prec * rec_all / (prec + rec_all)) if (prec + rec_all) else 0.0
    a1_tp, a1_n, a1_r = metrics(pred, gt_a1)
    p_tp, p_n, p_r = metrics(pred, gt_pos)
    xs_tp, xs_n, xs_r = metrics(pred, gt_xserver)
    xp_tp, xp_n, xp_r = metrics(pred, gt_xprim)
    print(
        f"{name:<28} | {len(pred):>4} | {prec:>5.1f}% | "
        f"{a1_tp:>2}/{a1_n:<2} {a1_r:>4.1f}% | "
        f"{p_tp:>2}/{p_n:<2} {p_r:>4.1f}% | "
        f"{tp_all:>3}/{len(gt_all):<3} {rec_all:>4.1f}% | "
        f"{xs_tp:>2}/{xs_n:<2} {xs_r:>4.1f}% | "
        f"{xp_tp:>2}/{xp_n:<2} {xp_r:>3.0f}% | "
        f"{f1:>6.1f}%"
    )

print("\n--- Black-Box v2 False Positives (if any) ---")
for w, r in sorted(bb_v2 - gt_all):
    ev = next(e["evidence"] for e in bb_v2_data["edges"] if e["src"] == w and e["dst"] == r)
    print(f"  [FP?] {w} -> {r} | {ev}")

print("\n--- Black-Box v2 Remaining False Negatives (A1 + A2 Positive Data Flows) ---")
for w, r in sorted(gt_pos - bb_v2):
    cls, note = gt_map[(w, r)]
    print(f"  [FN-{cls}] {w} -> {r} | {note}")

print("\n--- Black-Box v2 Remaining False Negatives (B Side-Effect Flows) ---")
for w, r in sorted(gt_b - bb_v2):
    cls, note = gt_map[(w, r)]
    print(f"  [FN-B] {w} -> {r} | {note}")

print("\n--- Black-Box v2 Discovered Shared-Space Clusters ---")
for i, c in enumerate(bb_v2_data["shared_space_clusters"], 1):
    print(f"  Cluster {i} (servers={c['servers']}, cross_server={c['cross_server']}): {c['num_writes']} writes <-> {c['num_reads']} reads")
    print(f"    Writes: {c['writes']}")
    print(f"    Reads:  {c['reads']}")
