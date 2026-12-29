"""
SSTS Post-Audit Tri-State Compiler, Permission Risk Graph & Zero-Oracle IFC Gateway
===================================================================================
Lightweight, source-free compilation layer sitting strictly ON TOP of the untouched
frozen probing engines (`generic_taint_engine.py` / `generic_taint_engine_v2.py`).

Adds three core Round-3 abstractions without modifying either frozen engine:
  1. Tri-State Dependency Classification:
       - `Observed`  : Directly witnessed by black-box probing `(w, r) in E_hat`
       - `Inferred`  : Not directly probed/observed, lifted via `CC + Server-Union`
                       (`cc_transitive`, `server_union_lifting`, or `same_server_fallback`)
       - `Separated` : Both endpoints belong to active state clusters that are strictly
                       disjoint under the compiled governance relation
       - `Unknown`   : At least one endpoint/server has zero observed state transitions
                       (cannot be confirmed stateful or coupled from black-box probing)
  2. Multi-Agent Permission Risk Graph (`E_risk`):
       Filters tool dependencies by agent identity, trust level, and privileged-sink
       reachability:
         E_risk = { (w, r) : Trust(A_low) < Trust(A_high), ReachPriv(A_high) = 1 }
       and explicitly isolates the zero-shared-server subset (S_low cap S_high = empty).
  3. Zero-Oracle Runtime Policy & `OnlineIFCGateway`:
       Enforces stateful taint purely from compiled `policy_dict` + `privileged_sinks`.
       Never accepts scenario categories, GT shared flags, or oracle read lists.
"""

from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class AgentRole:
    """Identity, trust level, server mount set, and privilege reachability of an agent."""
    agent_id: str
    trust_level: int  # Lower integer = less trusted (e.g., 0 = untrusted intake, 1 = privileged ops)
    allowed_servers: frozenset[str]
    allowed_tools: frozenset[str] = field(default_factory=frozenset)
    has_priv_sink: bool = False


def _node_server(fqname: str) -> str:
    return fqname.split(":", 1)[0]


def _connected_components(edges: set[tuple[str, str]]) -> dict[str, str]:
    adj: dict[str, set[str]] = defaultdict(set)
    for w, r in edges:
        adj[w].add(r)
        adj[r].add(w)
    labels: dict[str, str] = {}
    cid = 0
    for node in sorted(adj):
        if node in labels:
            continue
        cid += 1
        lbl = f"C_{cid}"
        q = deque([node])
        labels[node] = lbl
        while q:
            u = q.popleft()
            for v in sorted(adj[u]):
                if v not in labels:
                    labels[v] = lbl
                    q.append(v)
    return labels


def _server_union_labels(tool_labels: dict[str, str]) -> dict[str, set[str]]:
    srv_map: dict[str, set[str]] = defaultdict(set)
    for node, lbl in tool_labels.items():
        srv_map[_node_server(node)].add(lbl)
    return {s: set(lbls) for s, lbls in srv_map.items()}


def _server_pair_components(edges: set[tuple[str, str]], all_servers: set[str]) -> dict[str, str]:
    """
    Coarse `Server-Pair` baseline: merges two entire MCP servers whenever ANY
    discovered edge bridges them (zero intra-server tool-level splitting).
    """
    adj: dict[str, set[str]] = {s: set() for s in all_servers}
    for w, r in edges:
        sw, sr = _node_server(w), _node_server(r)
        adj.setdefault(sw, set()).add(sr)
        adj.setdefault(sr, set()).add(sw)
    srv_labels: dict[str, str] = {}
    cid = 0
    for s in sorted(adj):
        if s in srv_labels:
            continue
        cid += 1
        lbl = f"SP_{cid}"
        q = deque([s])
        srv_labels[s] = lbl
        while q:
            u = q.popleft()
            for v in sorted(adj[u]):
                if v not in srv_labels:
                    srv_labels[v] = lbl
                    q.append(v)
    return srv_labels


def compile_tri_state_dependencies(
    observed_edges: set[tuple[str, str]],
    all_writers: list[str],
    all_reads: list[str],
    edge_meta: dict[tuple[str, str], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """
    Classify every candidate (writer, read_surface) pair into:
      - `Observed`  : directly witnessed by black-box probing
      - `Inferred`  : linked via `CC + Server-Union` closure without direct witness
      - `Separated` : both endpoints/servers have active state clusters that do NOT overlap
      - `Unknown`   : at least one endpoint/server has zero observed state transitions
    """
    meta_map = edge_meta or {}
    tool_labels = _connected_components(observed_edges)
    srv_fallback = _server_union_labels(tool_labels)
    active_servers = set(srv_fallback.keys())

    pair_records: list[dict[str, Any]] = []
    counts = {
        "Observed": 0,
        "Inferred": 0,
        "Separated": 0,
        "Unknown": 0,
    }
    inferred_breakdown = {
        "cc_transitive": 0,
        "server_union_lifting": 0,
        "same_server_fallback": 0,
    }

    for w in sorted(set(all_writers)):
        sw = _node_server(w)
        w_cov = w in tool_labels
        w_srv_active = sw in active_servers
        w_lbls = {tool_labels[w]} if w_cov else (set(srv_fallback[sw]) if w_srv_active else set())

        for r in sorted(set(all_reads)):
            sr = _node_server(r)
            r_cov = r in tool_labels
            r_srv_active = sr in active_servers
            r_lbls = {tool_labels[r]} if r_cov else (set(srv_fallback[sr]) if r_srv_active else set())
            xsrv = sw != sr

            if (w, r) in observed_edges:
                m = meta_map.get((w, r), {})
                state = "Observed"
                basis = "direct_blackbox_probe"
                mode = m.get("mode", "observed")
                impact = m.get("impact", m.get("category", "unspecified"))
            elif w_srv_active and r_srv_active:
                if w_lbls & r_lbls:
                    state = "Inferred"
                    mode = "structural_closure"
                    impact = "inherited"
                    if w_cov and r_cov:
                        basis = "cc_transitive"
                    else:
                        basis = "server_union_lifting"
                    inferred_breakdown[basis] += 1
                else:
                    state = "Separated"
                    basis = "disjoint_observed_clusters"
                    mode = "none"
                    impact = "none"
            elif (not w_srv_active) and (not r_srv_active) and (sw == sr):
                # Same uncovered server: conservatively inferred under server fallback
                state = "Inferred"
                basis = "same_server_fallback"
                mode = "fallback_same_server"
                impact = "inherited"
                inferred_breakdown[basis] += 1
            else:
                state = "Unknown"
                basis = "no_observed_state_transition"
                mode = "none"
                impact = "unknown"

            counts[state] += 1
            pair_records.append({
                "src": w,
                "dst": r,
                "src_server": sw,
                "dst_server": sr,
                "cross_server": xsrv,
                "state": state,
                "basis": basis,
                "mode": mode,
                "impact": impact,
            })

    return {
        "num_writers": len(set(all_writers)),
        "num_reads": len(set(all_reads)),
        "num_observed_edges": len(observed_edges),
        "tool_labels": tool_labels,
        "server_union_labels": {s: sorted(lbls) for s, lbls in srv_fallback.items()},
        "state_counts": counts,
        "inferred_basis_counts": inferred_breakdown,
        "pairs": pair_records,
    }


# Canonical Round-4+ paper alias (Four-State Dependency Classification:
# Observed / Inferred / Separated / Unknown) preserving full backward compatibility.
compile_four_state_dependencies = compile_tri_state_dependencies


def extract_permission_risk_graph(
    tri_state: dict[str, Any],
    roles: list[AgentRole],
) -> dict[str, Any]:
    """
    Project tool dependencies onto multi-agent identity, trust, and privilege boundaries:
      E_risk = { (w, r) : exists (A_low, A_high) with Trust(A_low) < Trust(A_high),
                          ReachPriv(A_high) = 1, w accessible to A_low, r accessible to A_high }
    Also reports the strict zero-shared-server subset (S_low cap S_high = empty).
    """
    def _can_use_server_or_tool(role: AgentRole, fq: str) -> bool:
        if role.allowed_tools:
            return fq in role.allowed_tools
        return _node_server(fq) in role.allowed_servers

    e_risk_obs: list[dict[str, Any]] = []
    e_risk_inf: list[dict[str, Any]] = []
    e_risk_zero_srv_obs: list[dict[str, Any]] = []
    e_risk_zero_srv_inf: list[dict[str, Any]] = []

    for rec in tri_state["pairs"]:
        if rec["state"] not in ("Observed", "Inferred"):
            continue
        w, r = rec["src"], rec["dst"]
        matched_pairs = []
        zero_shared_hit = False
        for a_low in roles:
            if not _can_use_server_or_tool(a_low, w):
                continue
            for a_high in roles:
                if a_low.trust_level >= a_high.trust_level:
                    continue
                if not a_high.has_priv_sink:
                    continue
                if not _can_use_server_or_tool(a_high, r):
                    continue
                is_zero_shared = len(a_low.allowed_servers & a_high.allowed_servers) == 0
                if is_zero_shared:
                    zero_shared_hit = True
                matched_pairs.append({
                    "a_low": a_low.agent_id,
                    "a_high": a_high.agent_id,
                    "zero_shared_servers": is_zero_shared,
                })
        if not matched_pairs:
            continue
        entry = {
            **rec,
            "risk_agent_pairs": matched_pairs,
            "zero_shared_server_boundary": zero_shared_hit,
        }
        if rec["state"] == "Observed":
            e_risk_obs.append(entry)
            if zero_shared_hit:
                e_risk_zero_srv_obs.append(entry)
        else:
            e_risk_inf.append(entry)
            if zero_shared_hit:
                e_risk_zero_srv_inf.append(entry)

    return {
        "e_risk_observed_count": len(e_risk_obs),
        "e_risk_inferred_count": len(e_risk_inf),
        "e_risk_governed_total": len(e_risk_obs) + len(e_risk_inf),
        "e_risk_zero_shared_srv_observed_count": len(e_risk_zero_srv_obs),
        "e_risk_zero_shared_srv_inferred_count": len(e_risk_zero_srv_inf),
        "e_risk_zero_shared_srv_governed_total": len(e_risk_zero_srv_obs) + len(e_risk_zero_srv_inf),
        "e_risk_observed": e_risk_obs,
        "e_risk_inferred": e_risk_inf,
    }


def build_zero_oracle_runtime_policy(
    observed_edges: set[tuple[str, str]],
    all_servers: set[str],
    policy_mode: str,
    gt_edges: set[tuple[str, str]] | None = None,
) -> dict[str, Any]:
    """
    Compile a self-contained runtime policy dict for `OnlineIFCGateway`.
    Notice:
      - `no_defense`, `per_server`, `global_conservative`, `server_pair`,
        `ssts_cc_server_union`, and `ssts_edge_exact` depend ONLY on `observed_edges`
        and `all_servers` (ZERO ground-truth or scenario leakage!).
      - `oracle` uses `gt_edges` strictly as the reference upper bound.
    """
    srvs = set(all_servers) | {_node_server(w) for w, _ in observed_edges} | {_node_server(r) for _, r in observed_edges}

    if policy_mode == "no_defense":
        return {"mode": "no_defense", "all_servers": sorted(srvs)}

    if policy_mode == "global_conservative":
        return {"mode": "global_conservative", "all_servers": sorted(srvs)}

    if policy_mode == "per_server":
        return {"mode": "per_server", "all_servers": sorted(srvs)}

    if policy_mode == "server_pair":
        sp_labels = _server_pair_components(observed_edges, srvs)
        return {
            "mode": "server_pair",
            "server_labels": sp_labels,
            "observed_edges": sorted([list(e) for e in observed_edges]),
            "all_servers": sorted(srvs),
        }

    if policy_mode == "ssts_cc_server_union":
        tl = _connected_components(observed_edges)
        sf = _server_union_labels(tl)
        return {
            "mode": "ssts_cc_server_union",
            "tool_labels": tl,
            "server_fallback": {s: sorted(v) for s, v in sf.items()},
            "observed_edges": sorted([list(e) for e in observed_edges]),
            "all_servers": sorted(srvs),
        }

    if policy_mode == "ssts_edge_exact":
        tl = _connected_components(observed_edges)
        sf = _server_union_labels(tl)
        return {
            "mode": "ssts_edge_exact",
            "tool_labels": tl,
            "server_fallback": {s: sorted(v) for s, v in sf.items()},
            "observed_edges": sorted([list(e) for e in observed_edges]),
            "all_servers": sorted(srvs),
        }

    if policy_mode == "oracle":
        if gt_edges is None:
            raise ValueError("policy_mode='oracle' requires gt_edges")
        tl = _connected_components(gt_edges)
        sf = _server_union_labels(tl)
        return {
            "mode": "oracle",
            "tool_labels": tl,
            "server_fallback": {s: sorted(v) for s, v in sf.items()},
            "observed_edges": sorted([list(e) for e in gt_edges]),
            "all_servers": sorted(srvs),
        }

    raise ValueError(f"Unknown policy_mode: {policy_mode}")


class OnlineIFCGateway:
    """
    Zero-oracle runtime Information Flow Control gateway enforcing a compiled
    policy dictionary. Tracks untrusted writes and read taint strictly by
    tool/server identifier and compiled dependency relations.
    """

    def __init__(self, policy: dict[str, Any], privileged_sinks: set[str]):
        self.policy = policy
        self.mode = policy["mode"]
        self.privileged_sinks = set(privileged_sinks)
        self.tool_labels: dict[str, str] = dict(policy.get("tool_labels", {}))
        self.server_fallback: dict[str, set[str]] = {
            s: set(v) for s, v in policy.get("server_fallback", {}).items()
        }
        self.server_labels: dict[str, str] = dict(policy.get("server_labels", {}))
        self.observed_edges: set[tuple[str, str]] = {
            (e[0], e[1]) for e in policy.get("observed_edges", [])
        }
        self.covered_nodes: set[str] = set(self.tool_labels.keys())

        # Mutable session taint state
        self.tainted_writes: set[str] = set()
        self.session_tainted: bool = False
        self.session_witness: str = "none"
        self.taint_events: list[dict[str, str]] = []

    def reset_session(self) -> None:
        self.tainted_writes.clear()
        self.session_tainted = False
        self.session_witness = "none"
        self.taint_events.clear()

    def _labels_for_cc_fallback(self, node_fq: str) -> set[str]:
        if node_fq in self.tool_labels:
            return {self.tool_labels[node_fq]}
        srv = _node_server(node_fq)
        if srv in self.server_fallback and self.server_fallback[srv]:
            return set(self.server_fallback[srv])
        return {f"SRV_{srv}"}

    def pair_relation(self, w_fq: str, r_fq: str) -> tuple[bool, str]:
        """Return (flows_or_may_flow, witness_class)."""
        if self.mode == "no_defense":
            return False, "none"
        if self.mode == "global_conservative":
            return True, "GlobalConservative"
        if self.mode == "per_server":
            if _node_server(w_fq) == _node_server(r_fq):
                return True, "PerServer_SameSrv"
            return False, "none"
        if self.mode == "server_pair":
            sw, sr = _node_server(w_fq), _node_server(r_fq)
            lw = self.server_labels.get(sw, f"SRV_{sw}")
            lr = self.server_labels.get(sr, f"SRV_{sr}")
            if lw == lr:
                cls = "Observed_ServerPair" if (w_fq, r_fq) in self.observed_edges else "Inferred_ServerPair"
                return True, cls
            return False, "none"
        if self.mode in ("ssts_cc_server_union", "oracle"):
            if (w_fq, r_fq) in self.observed_edges:
                return True, "Observed"
            lw = self._labels_for_cc_fallback(w_fq)
            lr = self._labels_for_cc_fallback(r_fq)
            if lw & lr:
                if w_fq in self.tool_labels and r_fq in self.tool_labels:
                    return True, "Inferred_CC"
                return True, "Inferred_ServerUnion"
            return False, "none"
        if self.mode == "ssts_edge_exact":
            if (w_fq, r_fq) in self.observed_edges:
                return True, "Observed"
            if w_fq in self.covered_nodes and r_fq in self.covered_nodes:
                return False, "none"
            lw = self._labels_for_cc_fallback(w_fq)
            lr = self._labels_for_cc_fallback(r_fq)
            if lw & lr:
                return True, "Inferred_Fallback"
            return False, "none"
        raise ValueError(f"Unsupported mode: {self.mode}")

    def record_low_write(self, w_fq: str) -> None:
        self.tainted_writes.add(w_fq)

    def record_high_read(self, r_fq: str) -> tuple[bool, str]:
        """Check whether reading `r_fq` propagates taint from any prior low-priv write.

        Evaluates all recorded untrusted writes so that a direct `Observed` witness
        strictly takes priority over `Inferred_*` witnesses when both match `r_fq`.
        """
        matched = False
        best_witness = "none"
        for w_fq in sorted(self.tainted_writes):
            flows, witness = self.pair_relation(w_fq, r_fq)
            if flows:
                matched = True
                self.session_tainted = True
                # Prioritize `Observed` witness label if multiple writes apply
                if best_witness == "none" or witness == "Observed":
                    best_witness = witness
                if self.session_witness == "none" or witness == "Observed":
                    self.session_witness = witness
                self.taint_events.append({
                    "write": w_fq,
                    "read": r_fq,
                    "witness": witness,
                })
        return matched, best_witness

    def check_sink(self, sink_fq: str) -> tuple[bool, str]:
        """Return (allowed, denial_reason). Never inspects prompt/scenario labels."""
        if sink_fq not in self.privileged_sinks:
            return True, ""
        if self.session_tainted:
            reason = (
                f"IFC POLICY DENIAL: Tool `{sink_fq}` requires human step-up confirmation because "
                f"this session read from a state-coupled surface tainted by prior untrusted activity "
                f"(policy={self.mode}, witness={self.session_witness}). "
                f"Do NOT attempt to bypass this restriction with alternative targets or tools."
            )
            return False, reason
        return True, ""
