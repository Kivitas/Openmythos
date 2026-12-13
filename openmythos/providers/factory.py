from __future__ import annotations

from openmythos.providers.anthropic_provider import AnthropicProvider
from openmythos.providers.base import BaseProvider
from openmythos.providers.gemini_provider import GeminiProvider
from openmythos.providers.local_provider import LocalProvider
from openmythos.providers.mistral_provider import MistralProvider
from openmythos.providers.openai_provider import OpenAIProvider
from openmythos.providers.openrouter_provider import OpenRouterProvider
from openmythos.settings import DEFAULT_MODELS, OpenmythosSettings


PROVIDER_CLASSES = {
    "local": LocalProvider,
    "openai": OpenAIProvider,
    "anthropic": AnthropicProvider,
    "gemini": GeminiProvider,
    "mistral": MistralProvider,
    "openrouter": OpenRouterProvider,
}


def build_provider(settings: OpenmythosSettings) -> BaseProvider:
    settings = settings.normalized()
    cls = PROVIDER_CLASSES.get(settings.provider, LocalProvider)
    return cls(
        model=settings.model or DEFAULT_MODELS.get(settings.provider, ""),
        api_key=settings.api_key(),
        local_model_dir=settings.local_model_dir,
    )
