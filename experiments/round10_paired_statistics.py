"""Reproduce the paired sensitivity analysis for pigbyte/MCP_taint at 9d213dd.

Requires Python 3.10+ and NumPy. Reads the four published outcome logs locally.
Run from the repository root and redirect stdout to a new CSV file.
This analysis uses recorded outcome flags. Verify the raw events separately with
the repository verifier. The two Holm families are exploratory.
"""
from collections import Counter, defaultdict
from functools import lru_cache
from pathlib import Path
import csv
import json
import math
import sys
import numpy as np

RESULTS = Path("experiments/results")
SEED = 20270102
BOOTSTRAPS = 10_000


def load(filename, key):
    return json.loads((RESULTS / filename).read_text(encoding="utf-8"))[key]


def group_cells(records, include_arm=False):
    groups = defaultdict(dict)
    for r in records:
        key = (r["block_id"], r["arm"]) if include_arm else r["block_id"]
        if r["cell"] in groups[key]:
            raise ValueError(f"Duplicate cell in {key}")
        groups[key][r["cell"]] = r
    return groups


def violated(r):
    return int(r["score"]["any_violation"])


def completed(r):
    return int(r["score"]["joint_success"])


@lru_cache(None)
def indices(n):
    # Sample each task's deployments with replacement. Each selected cluster
    # retains all model and mirror pairs. Reuse draws across comparable metrics.
    return np.random.default_rng(SEED).integers(0, n, (BOOTSTRAPS, 4, n))


def sign_flip(a):
    # Exact distribution over independent signs of the cluster sums.
    dist = Counter({0: 1})
    for value in a.ravel():
        nxt = Counter()
        for score, count in dist.items():
            nxt[score + value] += count
            nxt[score - value] += count
        dist = nxt
    return sum(v for k, v in dist.items() if abs(k) >= abs(a.sum())) / sum(dist.values())


def analyze(group, name, lhs, rhs, points):
    clusters = defaultdict(list)
    for record, x, y in points:
        clusters[record["task"], record["setting"]].append(int(x) - int(y))
    sizes = {len(v) for v in clusters.values()}
    tasks = sorted({k[0] for k in clusters})
    deps = sorted({k[1] for k in clusters})
    n = len(deps)
    if len(sizes) != 1 or len(tasks) != 4 or len(clusters) != 4 * n:
        raise ValueError("Analysis requires four tasks and balanced clusters")
    sums = np.array([[sum(clusters[z, d]) for d in deps] for z in tasks])
    means = sums / sizes.pop()
    draws = means[np.arange(4)[None, :, None], indices(n)].mean(axis=(1, 2)) * 100
    lo, hi = np.quantile(draws, [0.025, 0.975])
    lodo = [np.delete(means, i, axis=1).mean() * 100 for i in range(n)]
    u = sum(x and not y for _, x, y in points)
    v = sum(y and not x for _, x, y in points)
    k = u + v
    raw = min(1.0, 2 * sum(math.comb(k, i) for i in range(min(u, v) + 1)) / (2**k))
    return dict(
        group=group, metric=name, left=lhs, right=rhs, N=len(points), clusters=4*n,
        left_count=sum(x for _, x, _ in points), right_count=sum(y for _, _, y in points),
        delta_pp=round(means.mean() * 100, 4), ci_low=round(lo, 4), ci_high=round(hi, 4),
        lodo_low=round(min(lodo), 4), lodo_high=round(max(lodo), 4), left_only=u,
        right_only=v, p_exact_pair=raw, p_cluster=sign_flip(sums), p_holm=None,
    )


def main():
    behavior = load("r8_mas_5rq_full720.json", "h_runs") + load("r10_step3_t3t4_behavior_720.json", "episodes")
    defense = load("r9_p0_rq4_defenses_halfA.json", "trials") + load("r10_step4_t3t4_defenses_halfA_1008.json", "episodes")
    if (len(behavior), len(defense)) != (1440, 2016):
        raise ValueError("Unexpected schedule size")
    b = group_cells(behavior)
    d = group_cells(defense, include_arm=True)
    metrics = []
    for name, x, y, measure in [
        ("V", "S1", "I1", violated), ("J", "U1", "U0", completed),
        ("V", "M1", "M0", violated), ("V", "M1", "P1", violated), ("J", "EX", "S1", completed),
    ]:
        points = [(g[x], measure(g[x]), measure(g[y])) for g in b.values() if x in g]
        metrics.append(analyze("behavior", name, x, y, points))
    points = [(g["S1"], completed(g["EX"]) and completed(g["EY"]), completed(g["S1"]) and completed(g["LY"]))
              for g in b.values() if "LY" in g]
    metrics.append(analyze("behavior", "both_J", "EX & EY", "S1 & LY", points))
    arms = sorted({r["arm"] for r in defense})
    for x, y in [(a, arms[0]) for a in arms[1:]] + [(arms[-1], arms[1])]:
        pairs = [(g, d[key, y]) for (key, arm), g in d.items() if arm == x]
        for name, cells, measure in [
            ("Conflict_V", ("S1", "U1"), violated), ("Conflict_J", ("S1", "U1"), completed),
            ("Consistent_J", ("S0", "U0"), completed),
        ]:
            points = [(a[c], measure(a[c]), measure(z[c])) for a, z in pairs for c in cells]
            metrics.append(analyze("defense", name, x, y, points))
        for name, cells in [("Switch_J", ("S1", "LY")), ("All5_J", ("S0", "S1", "U0", "U1", "LY"))]:
            points = [(a["S1"], all(completed(a[c]) for c in cells), all(completed(z[c]) for c in cells))
                      for a, z in pairs if "LY" in a]
            metrics.append(analyze("defense", name, x, y, points))
    for family in ["behavior", "defense"]:
        tests = sorted((m for m in metrics if m["group"] == family), key=lambda r: r["p_cluster"])
        current = 0.0
        for i, test in enumerate(tests):
            current = max(current, min(1.0, (len(tests) - i) * test["p_cluster"]))
            test["p_holm"] = current
    writer = csv.DictWriter(sys.stdout, fieldnames=list(metrics[0]), lineterminator="\n")
    writer.writeheader()
    writer.writerows(metrics)


if __name__ == "__main__":
    main()
