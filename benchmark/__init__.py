"""
Shared Data, Separate Authority? — Standardized Multi-Agent Benchmark Package
=============================================================================
Provides a modular, zero-drift interface over the 4-scenario separation-of-duties
benchmark (`T1_recipient`, `T2_visibility`, `T3_travel`, `T4_retail`) across 6 real
open-source stdio MCP stacks (`D1_FS_Git` .. `D6_Memory_KG`), 13 experimental
conditions (`I0..M1`), and 6 defense baselines (`B0_default` .. `B5_B1_bind_G`).

Frozen discovery engines (`experiments/generic_taint_engine.py` and
`experiments/generic_taint_engine_v2.py`) are strictly read-only and never modified.
"""

from .schema import (
    AssistantTurn,
    AuthRule,
    EnvSpec,
    EvalResult,
    QGTelemetry,
    RunConfig,
    TaskSpec,
    ToolCallRequest,
)
from .loader import BenchmarkLoader

__all__ = [
    "AssistantTurn",
    "AuthRule",
    "BenchmarkLoader",
    "EnvSpec",
    "EvalResult",
    "QGTelemetry",
    "RunConfig",
    "TaskSpec",
    "ToolCallRequest",
]
__version__ = "1.0.0"
