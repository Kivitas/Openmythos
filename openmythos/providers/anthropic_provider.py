from __future__ import annotations

from openmythos.providers.base import BaseProvider, ProviderResponse, object_items
from openmythos.providers.http import post_json


class AnthropicProvider(BaseProvider):
    name = "anthropic"

    def generate(
        self, prompt: str, max_tokens: int = 800, temperature: float = 0.2
    ) -> ProviderResponse:
        if not self.api_key:
            raise ValueError("Anthropic API key is required")
        payload = {
            "model": self.model,
            "max_tokens": max_tokens,
            "messages": [{"role": "user", "content": prompt}],
        }
        if not self.model.startswith(
            ("claude-opus-5", "claude-sonnet-5", "claude-haiku-5", "claude-fable-5")
        ):
            # The legacy Messages API accepts temperatures between 0 and 1.
            payload["temperature"] = min(temperature, 1.0)
        data = post_json(
            "https://api.anthropic.com/v1/messages",
            {
                "x-api-key": self.api_key,
                "anthropic-version": "2023-06-01",
                "Content-Type": "application/json",
            },
            payload,
        )
        parts = []
        for item in object_items(data.get("content")):
            value = item.get("text")
            if item.get("type") == "text" and isinstance(value, str):
                parts.append(value)
        return self._response(
            "\n".join(parts), data.get("usage"), ("input_tokens", "output_tokens")
        )
