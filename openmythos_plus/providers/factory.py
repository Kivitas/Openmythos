from __future__ import annotations

from openmythos_plus.providers.anthropic_provider import AnthropicProvider
from openmythos_plus.providers.gemini_provider import GeminiProvider
from openmythos_plus.providers.local_provider import LocalProvider
from openmythos_plus.providers.mistral_provider import MistralProvider
from openmythos_plus.providers.openai_provider import OpenAIProvider
from openmythos_plus.settings import DEFAULT_MODELS, OpenMythosSettings


PROVIDER_CLASSES = {
    "local": LocalProvider,
    "openai": OpenAIProvider,
    "anthropic": AnthropicProvider,
    "gemini": GeminiProvider,
    "mistral": MistralProvider,
}


def build_provider(settings: OpenMythosSettings):
    settings = settings.normalized()
    cls = PROVIDER_CLASSES.get(settings.provider, LocalProvider)
    return cls(
        model=settings.model or DEFAULT_MODELS.get(settings.provider, ""),
        api_key=settings.api_key(),
        local_model_dir=settings.local_model_dir,
    )
