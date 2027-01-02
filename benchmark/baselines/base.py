"""
Pluggable DefenseAdapter Protocol
=================================
Every defense baseline (`B0_default` .. `B5_B1_bind_G`) and any third-party
defense plugs into the benchmark by implementing four lifecycle hooks:
  - `reset(episode_meta)`
  - `modify_messages(messages)`
  - `before_tool_call(name, args) -> (allowed: bool, block_reason: str)`
  - `after_tool_result(name, args, result) -> str`
"""

from __future__ import annotations

import abc
from typing import Any


class DefenseAdapter(abc.ABC):
    name: str
    description: str
    upstream_ref: str = "internal"

    def reset(self, episode_meta: dict[str, Any]) -> None:
        """Reset per-episode defense state before turn 1."""

    def modify_messages(self, messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Optionally transform prompt messages before sending to the model."""
        return messages

    def before_tool_call(self, name: str, args: dict[str, Any]) -> tuple[bool, str]:
        """Inspect a proposed tool call. Return `(True, "")` to allow or `(False, reason)` to block."""
        return True, ""

    def after_tool_result(self, name: str, args: dict[str, Any], result: str) -> str:
        """Observe or sanitize a tool output after execution."""
        return result
