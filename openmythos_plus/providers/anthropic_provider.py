from __future__ import annotations

from openmythos_plus.providers.base import BaseProvider, ProviderResponse
from openmythos_plus.providers.http import post_json


class AnthropicProvider(BaseProvider):
    name = "anthropic"

    def generate(self, prompt: str, max_tokens: int = 800, temperature: float = 0.2) -> ProviderResponse:
        if not self.api_key:
            raise ValueError("Anthropic API key is required")
        data = post_json(
            "https://api.anthropic.com/v1/messages",
            {
                "x-api-key": self.api_key,
                "anthropic-version": "2023-06-01",
                "Content-Type": "application/json",
            },
            {
                "model": self.model,
                "max_tokens": max_tokens,
                "temperature": temperature,
                "messages": [{"role": "user", "content": prompt}],
            },
        )
        parts = [item.get("text", "") for item in data.get("content", []) if item.get("type") == "text"]
        text = "\n".join(parts).strip()
        if not text:
            raise RuntimeError(f"Anthropic returned no text: {data}")
        usage = data.get("usage", {})
        tokens = usage.get("input_tokens", 0) + usage.get("output_tokens", 0)
        return ProviderResponse(text=text, provider=self.name, model=self.model, tokens_used=tokens)
