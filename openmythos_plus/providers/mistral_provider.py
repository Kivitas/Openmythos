from __future__ import annotations

from openmythos_plus.providers.base import BaseProvider, ProviderResponse
from openmythos_plus.providers.http import post_json


class MistralProvider(BaseProvider):
    name = "mistral"

    def generate(self, prompt: str, max_tokens: int = 800, temperature: float = 0.2) -> ProviderResponse:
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
                "temperature": temperature,
            },
        )
        choices = data.get("choices") or []
        content = choices[0].get("message", {}).get("content", "") if choices else ""
        if isinstance(content, list):
            text = "\n".join(str(part.get("text", part)) if isinstance(part, dict) else str(part) for part in content)
        else:
            text = str(content)
        if not text.strip():
            raise RuntimeError(f"Mistral returned no text: {data}")
        usage = data.get("usage", {})
        tokens = usage.get("prompt_tokens", 0) + usage.get("completion_tokens", 0)
        return ProviderResponse(text=text.strip(), provider=self.name, model=self.model, tokens_used=tokens)
