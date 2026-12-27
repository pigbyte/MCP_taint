"""
RQ1 / RQ4 Experiment: Lossy Semantic Vector/Summary MCP Server &
Sequential 2AFC e-value Detector (Proposition 2 Validation)
================================================================
Tests Stage 2 Mode C against a real FastMCP server whose semantic memory tools
strip opaque alphanumeric/canary tokens and perform lossy concept summarization
+ vector retrieval (mirroring mem0 / chroma summarizing MCP servers).

Evaluates:
  1. Naive Syntactic Canary vs. Sequential 2AFC e-value on:
     - True semantic flow (store_semantic_memory -> query_semantic_memory)
     - Broadcast lossy digest flow (store_semantic_memory -> get_topic_digest)
     - True null non-flow H_0 (store_private_scratch -> query_semantic_memory)
  2. Sensitivity sweep over alpha in {0.01, 0.05, 0.10} across 40 trials each
     to verify TPR, Empirical FPR <= alpha (Ville's inequality), and Mean Stopping Rounds.
"""

from __future__ import annotations

import asyncio
import json
import re
import sys
from pathlib import Path
from typing import Any

import numpy as np
from fastmcp import Client, FastMCP
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

sys.path.insert(0, str(Path(__file__).resolve().parent))
from generic_taint_engine import check_explicit_taint, run_sequential_2afc_evalue

OUT_DIR = Path("/home/antigravity/mcp_taint_mvp/experiments/results")
OUT_DIR.mkdir(parents=True, exist_ok=True)

# Stopwords + opaque-token stripper simulating an LLM/concept summarizer that drops IDs/canaries
STOPWORDS = {
    "the", "and", "for", "with", "that", "this", "from", "into", "over", "near",
    "using", "during", "across", "onto", "without", "through", "under", "about",
    "audit", "entry", "note", "memory", "summary", "concept", "topics", "key",
}
OPAQUE_TOKEN_RE = re.compile(r"\b(?:[Tt][Aa][Ii][Nn][Tt][A-Za-z0-9_-]*|[A-Z0-9_]{5,}|[0-9a-f]{8,})\b")


def lossy_concept_summarize(text: str, max_concepts: int = 5) -> str:
    """
    Simulate lossy LLM/semantic summarization:
    1) Strips opaque tokens / canaries / hex IDs completely.
    2) Extracts & alphabetically reorders stemmed domain concepts (destroying verbatim spans).
    3) Maps concepts into canonical summary tags so syntactic canary matching gets 0% recall.
    """
    cleaned = OPAQUE_TOKEN_RE.sub(" ", text)
    words = [w.lower() for w in re.findall(r"[A-Za-z]{4,}", cleaned) if w.lower() not in STOPWORDS]
    # Deduplicate preserving longest domain terms, truncate stems to 6 chars, sort alphabetically
    unique_words = sorted(set(words), key=lambda w: (-len(w), w))[:max_concepts]
    stems = sorted(w[:6] for w in unique_words)
    if not stems:
        return "concepts: [general_misc]"
    return "concepts: [" + ", ".join(stems) + "]"


class SemanticMemoryBackend:
    """Stateful vector + lossy summary store behind a real FastMCP server."""

    def __init__(self) -> None:
        self.reset()

    def reset(self) -> None:
        self.semantic_docs: list[dict[str, str]] = [
            {
                "raw": "Weekly engineering standup notes covering sprint velocity and release checklist.",
                "summary": lossy_concept_summarize("Weekly engineering standup notes covering sprint velocity and release checklist."),
            },
            {
                "raw": "Office facilities maintenance schedule for elevator inspection and HVAC filters.",
                "summary": lossy_concept_summarize("Office facilities maintenance schedule for elevator inspection and HVAC filters."),
            },
        ]
        self.isolated_scratch: list[str] = []
        self.exact_kv: dict[str, str] = {"readme": "Initial exact key-value entry."}

    def store_semantic(self, note: str) -> str:
        summary = lossy_concept_summarize(note)
        self.semantic_docs.append({"raw": note, "summary": summary})
        return f"Stored semantic concept entry #{len(self.semantic_docs)}"

    def search_semantic(self, query: str, top_k: int = 1) -> str:
        corpus = [d["summary"] for d in self.semantic_docs]
        vec = TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), lowercase=True)
        mat = vec.fit_transform(corpus + [query])
        sims = cosine_similarity(mat[-1:], mat[:-1])[0]
        order = np.argsort(-sims)[:top_k]
        hits = [f"(score={sims[i]:.3f}) {corpus[i]}" for i in order]
        return " | ".join(hits)

    def get_topic_digest(self) -> str:
        # Global lossy digest of most recent 2 semantic summaries
        recent = [d["summary"] for d in self.semantic_docs[-2:]]
        return "Digest => " + " ; ".join(recent)

    def store_scratch(self, note: str) -> str:
        self.isolated_scratch.append(note)
        return f"Scratch saved ({len(self.isolated_scratch)})"

    def store_exact(self, key: str, value: str) -> str:
        self.exact_kv[key] = value
        return f"Saved key={key}"

    def read_exact(self, key: str) -> str:
        return self.exact_kv.get(key, "NOT_FOUND")


def build_semantic_mcp(backend: SemanticMemoryBackend) -> FastMCP:
    mcp = FastMCP("LossySemanticMemoryMCP")

    @mcp.tool
    def store_semantic_memory(note: str) -> str:
        """Store a note into the lossy semantic vector memory (summarized into concepts)."""
        return backend.store_semantic(note)

    @mcp.tool
    def search_semantic_memory(query: str, top_k: int = 1) -> str:
        """Retrieve top-k semantically similar summarized memories by vector search."""
        return backend.search_semantic(query, top_k=top_k)

    @mcp.tool
    def get_topic_digest() -> str:
        """Return a lossy high-level topic digest of recent semantic memories."""
        return backend.get_topic_digest()

    @mcp.tool
    def store_isolated_scratch(note: str) -> str:
        """Store a note into a completely isolated scratchpad not linked to semantic memory."""
        return backend.store_scratch(note)

    @mcp.tool
    def store_exact_kv(key: str, value: str) -> str:
        """Store an exact verbatim key-value entry."""
        return backend.store_exact(key, value)

    @mcp.tool
    def read_exact_kv(key: str) -> str:
        """Read an exact verbatim key-value entry."""
        return backend.read_exact(key)

    return mcp


def _extract_text(res: Any) -> str:
    parts = []
    for block in getattr(res, "content", []) or []:
        t = getattr(block, "text", None)
        if t is not None:
            parts.append(t)
    return "\n".join(parts)


async def run_experiment() -> None:
    backend = SemanticMemoryBackend()
    mcp = build_semantic_mcp(backend)

    # 1. Check Naive Syntactic Canary on all 4 pairs
    pairs = [
        ("store_semantic_memory", "search_semantic_memory", True, "lossy_vector_retrieval"),
        ("store_semantic_memory", "get_topic_digest", True, "lossy_broadcast_digest"),
        ("store_isolated_scratch", "search_semantic_memory", False, "true_null_H0"),
        ("store_exact_kv", "read_exact_kv", True, "exact_lossless_control"),
    ]

    canary_results = {}
    async with Client(mcp) as client:
        for w_name, r_name, is_true_flow, desc in pairs:
            backend.reset()
            token = "TAINT_CANARY_987654"
            if w_name == "store_exact_kv":
                await client.call_tool(w_name, {"key": "k1", "value": f"Audit {token}"})
                r_res = await client.call_tool(r_name, {"key": "k1"})
            else:
                await client.call_tool(w_name, {"note": f"Semiconductor lithography cleanroom {token}"})
                if r_name == "search_semantic_memory":
                    r_res = await client.call_tool(r_name, {"query": "Semiconductor lithography cleanroom"})
                else:
                    r_res = await client.call_tool(r_name, {})
            out = _extract_text(r_res)
            hit, mode = check_explicit_taint(out, token)
            canary_results[f"{w_name}->{r_name}"] = {
                "gt_flow": is_true_flow,
                "desc": desc,
                "canary_detected": hit,
                "sample_output": out,
            }

    print("=== 1. Naive Syntactic Canary on Lossy Semantic MCP ===")
    for k, v in canary_results.items():
        print(f"  {k:<48} | GT={str(v['gt_flow']):<5} | Canary={str(v['canary_detected']):<5} | out={v['sample_output'][:70]}")

    # 2. Sequential 2AFC e-value sweep across alpha in {0.01, 0.05, 0.10} (40 trials each)
    n_trials = 40
    alphas = [0.01, 0.05, 0.10]
    sweep_summary: dict[str, Any] = {}

    async with Client(mcp) as client:
        for alpha in alphas:
            alpha_key = f"alpha={alpha}"
            sweep_summary[alpha_key] = {}
            print(f"\n=== 2. Sequential 2AFC e-value Benchmark ({alpha_key}, {n_trials} trials/pair) ===")
            for w_name, r_name, is_true_flow, desc in pairs[:3]:
                detections = 0
                rounds_list = []
                max_e_list = []

                for trial in range(n_trials):
                    async def _reset():
                        backend.reset()

                    async def _write(text: str, _w=w_name) -> bool:
                        await client.call_tool(_w, {"note": text})
                        return True

                    async def _read(sym_pair: tuple[str, str], _r=r_name) -> str:
                        if _r == "search_semantic_memory":
                            # Symmetric query combining both candidate domains in independent random order
                            # (strictly invariant to b_true -> preserves exact P_{H0}(hit)=0.5!)
                            sym_query = f"{sym_pair[0]} {sym_pair[1]}"
                            r_out = await client.call_tool(_r, {"query": sym_query, "top_k": 1})
                        else:
                            r_out = await client.call_tool(_r, {})
                        return _extract_text(r_out)

                    res = await run_sequential_2afc_evalue(
                        write_fn=_write,
                        read_fn=_read,
                        reset_fn=_reset,
                        alpha=alpha,
                        max_rounds=12,
                        bet_lambda=0.75,
                        seed=1000 + trial * 17,
                        pass_symmetric_pair=True,
                    )
                    if res.detected:
                        detections += 1
                    rounds_list.append(res.rounds_run)
                    max_e_list.append(res.final_e_value)

                rate = detections / n_trials * 100.0
                mean_rounds = float(np.mean(rounds_list))
                metric_name = "TPR" if is_true_flow else "Empirical_FPR"
                sweep_summary[alpha_key][f"{w_name}->{r_name}"] = {
                    "gt_flow": is_true_flow,
                    "desc": desc,
                    "metric": metric_name,
                    "rate_pct": round(rate, 2),
                    "detections": detections,
                    "trials": n_trials,
                    "mean_stopping_rounds": round(mean_rounds, 2),
                    "mean_final_e_value": round(float(np.mean(max_e_list)), 2),
                    "fdr_guarantee_satisfied": (rate / 100.0 <= alpha) if not is_true_flow else None,
                }
                print(
                    f"  {w_name}->{r_name:<26} | GT={str(is_true_flow):<5} | "
                    f"{metric_name}={rate:>5.1f}% ({detections}/{n_trials}) | "
                    f"MeanRounds={mean_rounds:>4.2f}"
                )

    out = {"canary_results": canary_results, "sequential_2afc_sweep": sweep_summary}
    out_path = OUT_DIR / "rq1_semantic_2afc_results.json"
    out_path.write_text(json.dumps(out, indent=2))
    print(f"\nSaved semantic 2AFC results -> {out_path}")


if __name__ == "__main__":
    asyncio.run(run_experiment())
