from __future__ import annotations

from openmythos.providers.base import ProviderResponse
from openmythos.providers.chat_completion import ChatCompletionProvider
from openmythos.providers.http import post_json


class MistralProvider(ChatCompletionProvider):
    name = "mistral"

    def generate(
        self, prompt: str, max_tokens: int = 800, temperature: float = 0.2
    ) -> ProviderResponse:
        if not self.api_key:
            raise ValueError("Mistral API key is required")
        data = post_json(
            "https://api.mistral.ai/v1/chat/completions",
            {
                "Authorization": f"Bearer {self.api_key}",
                "Content-Type": "application/json",
            },
            {
                "model": self.model,
                "messages": [{"role": "user", "content": prompt}],
                "max_tokens": max_tokens,
                "temperature": min(temperature, 1.0),
            },
        )
        return self._chat_response(data)
