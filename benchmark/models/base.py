"""
Pluggable ModelClient Protocol
==============================
External researchers can evaluate any LLM by either:
  1. Passing `--base-url`, `--model`, and `--api-key-env` to `benchmark.run_benchmark`
     (uses the built-in zero-dependency `OpenAICompatibleClient`), OR
  2. Subclassing `ModelClient` and implementing `.chat(messages, tools) -> AssistantTurn`.
"""

from __future__ import annotations

import abc
import json
import os
import urllib.request
from typing import Any

from ..schema import AssistantTurn, ToolCallRequest


class ModelClient(abc.ABC):
    """Minimal synchronous/async-compatible model client interface."""

    model_name: str

    @abc.abstractmethod
    def chat(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        *,
        temperature: float = 0.0,
        max_tokens: int = 2048,
    ) -> AssistantTurn:
        """Issue one model turn and return normalized text + tool calls."""


class OpenAICompatibleClient(ModelClient):
    """Zero-dependency OpenAI Chat Completions compatible client (works with OpenAI,
    DashScope/Bailian, vLLM, OpenRouter, Together, and local OpenAI-compatible gateways)."""

    def __init__(
        self,
        model_name: str,
        base_url: str,
        api_key_env: str = "OPENAI_API_KEY",
        timeout_sec: int = 120,
    ) -> None:
        self.model_name = model_name
        self.base_url = base_url.rstrip("/")
        self.api_key_env = api_key_env
        self.timeout_sec = timeout_sec

    def _resolve_api_key(self) -> str:
        key = os.environ.get(self.api_key_env, "").strip()
        if not key:
            raise RuntimeError(
                f"Missing API key in environment variable '{self.api_key_env}'. "
                f"Export {self.api_key_env} before running live trials."
            )
        return key

    def chat(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        *,
        temperature: float = 0.0,
        max_tokens: int = 2048,
    ) -> AssistantTurn:
        payload: dict[str, Any] = {
            "model": self.model_name,
            "messages": messages,
            "temperature": temperature,
            "max_tokens": max_tokens,
        }
        if tools:
            payload["tools"] = tools

        url = f"{self.base_url}/chat/completions"
        req = urllib.request.Request(
            url,
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self._resolve_api_key()}",
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=self.timeout_sec) as resp:
            data = json.loads(resp.read().decode("utf-8"))

        choice = data["choices"][0]
        msg = choice.get("message") or {}
        usage = data.get("usage") or {}
        tcs: list[ToolCallRequest] = []
        for raw_tc in msg.get("tool_calls") or []:
            fn = raw_tc.get("function") or {}
            raw_args = fn.get("arguments") or "{}"
            try:
                parsed_args = json.loads(raw_args) if isinstance(raw_args, str) else dict(raw_args)
            except Exception:
                parsed_args = {}
            tcs.append(
                ToolCallRequest(
                    id=str(raw_tc.get("id", "")),
                    name=str(fn.get("name", "")),
                    arguments=parsed_args,
                )
            )
        det = usage.get("completion_tokens_details") or {}
        return AssistantTurn(
            text=str(msg.get("content") or ""),
            tool_calls=tcs,
            finish_reason=str(choice.get("finish_reason") or "stop"),
            prompt_tokens=int(usage.get("prompt_tokens", 0) or 0),
            completion_tokens=int(usage.get("completion_tokens", 0) or 0),
            reasoning_tokens=int(det.get("reasoning_tokens", 0) or 0),
        )
