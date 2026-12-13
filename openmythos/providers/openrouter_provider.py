from __future__ import annotations

from openmythos.providers.base import ProviderResponse, object_fields, object_items
from openmythos.providers.chat_completion import ChatCompletionProvider
from openmythos.providers.http import get_json, post_json


_BASE_URL = "https://openrouter.ai/api/v1"


def fetch_openrouter_models() -> tuple[str, ...]:
    """Return current OpenRouter text chat model IDs, newest first."""
    data = get_json(f"{_BASE_URL}/models")
    models = {}
    for entry in object_items(data.get("data")):
        model_id = entry.get("id")
        if not isinstance(model_id, str) or not model_id.strip():
            continue
        endpoints = entry.get("endpoints")
        if isinstance(endpoints, list) and "/api/v1/chat/completions" not in endpoints:
            continue
        architecture = object_fields(entry.get("architecture"))
        inputs = architecture.get("input_modalities")
        outputs = architecture.get("output_modalities")
        if not (isinstance(inputs, list) and "text" in inputs):
            continue
        if not (isinstance(outputs, list) and "text" in outputs):
            continue
        created = entry.get("created")
        models[model_id] = created if type(created) is int else 0
    if not models:
        raise RuntimeError("OpenRouter returned no text chat models.")
    return tuple(sorted(models, key=lambda model_id: (-models[model_id], model_id)))


class OpenRouterProvider(ChatCompletionProvider):
    name = "openrouter"

    def generate(
        self, prompt: str, max_tokens: int = 800, temperature: float = 0.2
    ) -> ProviderResponse:
        if not self.api_key:
            raise ValueError("OpenRouter API key is required")
        data = post_json(
            f"{_BASE_URL}/chat/completions",
            {
                "Authorization": f"Bearer {self.api_key}",
                "Content-Type": "application/json",
            },
            {
                "model": self.model,
                "messages": [{"role": "user", "content": prompt}],
                "max_tokens": max_tokens,
                "temperature": temperature,
            },
        )
        model = data.get("model")
        return self._chat_response(data, model=model if isinstance(model, str) else None)
