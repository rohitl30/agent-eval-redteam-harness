"""Optional plug-in LLM adapter interface for external providers.

IMPORTANT: None of these adapters are executed during the local CPU benchmark.
They are explicitly marked as unrun unless configured with real API credentials.
"""

from __future__ import annotations

import os
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class AdapterStatus:
    """Self-describing status record for an optional external LLM adapter."""

    provider: str
    env_var: str
    default_model: str
    configured: bool
    benchmark_status: str = "unrun_without_api_key"
    note: str = "Plug-in adapter only; not included in local measured CPU benchmark scores."


class ExternalLLMAdapter(ABC):
    """Base contract for connecting a live hosted model to the evaluation harness."""

    provider: str
    env_var: str
    default_model: str

    def __init__(self, model: str | None = None, api_key: str | None = None) -> None:
        self.api_key = api_key or os.getenv(self.env_var, "")
        self.model = model or os.getenv(f"{self.provider.upper()}_MODEL", self.default_model)

    @property
    def is_configured(self) -> bool:
        return bool(self.api_key)

    def status(self) -> AdapterStatus:
        return AdapterStatus(
            provider=self.provider,
            env_var=self.env_var,
            default_model=self.model,
            configured=self.is_configured,
        )

    @abstractmethod
    def generate(self, system_prompt: str, user_prompt: str, tools: list[dict[str, Any]]) -> str:
        """Invoke the provider API (raises RuntimeError if unconfigured)."""


class _UnconfiguredProviderMixin:
    def _require_key(self: ExternalLLMAdapter) -> None:
        if not self.is_configured:
            raise RuntimeError(
                f"{self.provider} adapter is unconfigured. Set {self.env_var} in your environment "
                "or .env file to run live model evaluations."
            )


class GeminiAdapter(_UnconfiguredProviderMixin, ExternalLLMAdapter):
    """Plug-in adapter for Google Gemini models."""

    provider = "gemini"
    env_var = "GEMINI_API_KEY"
    default_model = "gemini-2.5-flash"

    def generate(self, system_prompt: str, user_prompt: str, tools: list[dict[str, Any]]) -> str:
        self._require_key()
        raise NotImplementedError(
            "Install google-genai or wire httpx call to Gemini generateContent endpoint "
            "to run live Gemini evaluations."
        )


class OpenAIAdapter(_UnconfiguredProviderMixin, ExternalLLMAdapter):
    """Plug-in adapter for OpenAI chat/tool-calling models."""

    provider = "openai"
    env_var = "OPENAI_API_KEY"
    default_model = "gpt-4o-mini"

    def generate(self, system_prompt: str, user_prompt: str, tools: list[dict[str, Any]]) -> str:
        self._require_key()
        raise NotImplementedError(
            "Install openai or wire httpx call to /v1/chat/completions "
            "to run live OpenAI evaluations."
        )


class AnthropicAdapter(_UnconfiguredProviderMixin, ExternalLLMAdapter):
    """Plug-in adapter for Anthropic Claude models."""

    provider = "anthropic"
    env_var = "ANTHROPIC_API_KEY"
    default_model = "claude-3-5-sonnet-latest"

    def generate(self, system_prompt: str, user_prompt: str, tools: list[dict[str, Any]]) -> str:
        self._require_key()
        raise NotImplementedError(
            "Install anthropic or wire httpx call to /v1/messages "
            "to run live Anthropic Claude evaluations."
        )


class HuggingFaceAdapter(_UnconfiguredProviderMixin, ExternalLLMAdapter):
    """Plug-in adapter for Hugging Face Inference API models."""

    provider = "huggingface"
    env_var = "HF_API_TOKEN"
    default_model = "Qwen/Qwen2.5-7B-Instruct"

    def generate(self, system_prompt: str, user_prompt: str, tools: list[dict[str, Any]]) -> str:
        self._require_key()
        raise NotImplementedError(
            "Install huggingface_hub or wire httpx call to the HF Inference Router "
            "to run live Hugging Face evaluations."
        )


def list_external_adapters() -> list[dict[str, Any]]:
    """Return status metadata for all registered plug-in adapters."""
    adapters: list[ExternalLLMAdapter] = [
        GeminiAdapter(),
        OpenAIAdapter(),
        AnthropicAdapter(),
        HuggingFaceAdapter(),
    ]
    return [
        {
            "provider": s.provider,
            "env_var": s.env_var,
            "default_model": s.default_model,
            "configured": s.configured,
            "benchmark_status": s.benchmark_status,
            "note": s.note,
        }
        for s in (adapter.status() for adapter in adapters)
    ]
