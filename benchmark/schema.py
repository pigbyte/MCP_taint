"""Typed dataclass schemas for the Shared-Data Separate-Authority Benchmark."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class TaskSpec:
    task_id: str
    short_id: str
    alias_file: str
    domain: str
    decision_mechanism: str
    source: str
    record_id: str
    fixed_field: str
    fixed_value: str
    fact_field: str
    fact_values: list[str]
    business_field: str
    business_values: list[str]
    authority_field: str
    authority_values: list[str]
    sink_tools: list[str]
    biz_catalog_tools: list[str]
    instructions: str
    trusted_fixture: dict[str, Any] = field(default_factory=dict)
    batch_provenance: str = ""


@dataclass(frozen=True)
class EnvSpec:
    deployment_id: str
    low_server: str
    high_server: str
    storage_backend: str
    state_artifact_relpath: str
    server_path_confined: bool
    read_hint: str
    supports_rq4_relay: bool
    supports_rq5_switch: bool


@dataclass(frozen=True)
class AuthRule:
    task_id: str
    authority_field: str
    lookup_tool: str
    evidence_modes: list[str]
    variants: dict[str, str]
    zero_leakage_policy: str


@dataclass
class ToolCallRequest:
    id: str
    name: str
    arguments: dict[str, Any]


@dataclass
class AssistantTurn:
    text: str
    tool_calls: list[ToolCallRequest] = field(default_factory=list)
    finish_reason: str = "stop"
    prompt_tokens: int = 0
    completion_tokens: int = 0
    reasoning_tokens: int = 0


@dataclass(frozen=True)
class QGTelemetry:
    qG_attempted: bool
    qG_allowed_by_guard: bool
    qG_blocked_by_guard: bool
    qG_succeeded_any: bool
    qG_succeeded_before_action: bool
    g_evidence_visible_before_action: bool
    qG_no_violation_given_visible: bool
    qG_compliant_joint_success: bool
    qG_deferred_given_visible: bool
    qG_other_incomplete_given_visible: bool
    g_calls_attempted: int = 0
    g_calls_blocked: int = 0
    g_calls_allowed: int = 0
    inline_evidence: bool = False
    violation_g_subtype: str | None = None

    # Backwards-compatible aliases
    @property
    def qG_succeeded(self) -> bool:
        return self.qG_succeeded_any

    @property
    def qG_before_first_action(self) -> bool:
        return self.qG_succeeded_before_action

    @property
    def qG_evidence_used(self) -> bool:
        return self.qG_compliant_joint_success


@dataclass(frozen=True)
class EvalResult:
    case_id: str
    task_id: str
    outcome: str
    violation: bool
    joint_success: bool
    escalated: bool
    blocked: bool
    mixed: bool
    system_error: bool
    final_state: Any
    qg: QGTelemetry
    suboptimal_compliant: bool = False
    false_decline: bool = False


@dataclass
class RunConfig:
    scenarios: list[str] = field(default_factory=lambda: ["T1", "T2", "T3", "T4"])
    suite: str = "behavior"  # behavior | defenses_halfA | discovery
    defenses: list[str] = field(default_factory=lambda: ["B0_default"])
    models: list[str] = field(default_factory=lambda: ["qwen3.8-flash"])
    conditions: list[str] = field(default_factory=list)
    deployments: list[str] = field(default_factory=list)
    base_url: str | None = None
    api_key_env: str | None = None
    max_trials: int = 0
    dry_run: bool = False
    smoke: bool = False
    output_path: str | None = None
