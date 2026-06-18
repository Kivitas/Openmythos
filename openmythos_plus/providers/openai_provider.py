from __future__ import annotations

from openmythos_plus.providers.base import BaseProvider, ProviderResponse
from openmythos_plus.providers.http import post_json


class OpenAIProvider(BaseProvider):
    name = "openai"

    def generate(self, prompt: str, max_tokens: int = 800, temperature: float = 0.2) -> ProviderResponse:
        if not self.api_key:
            raise ValueError("OpenAI API key is required")
        data = post_json(
            "https://api.openai.com/v1/responses",
            {
                "Authorization": f"Bearer {self.api_key}",
                "Content-Type": "application/json",
            },
            {
                "model": self.model,
                "input": prompt,
                "max_output_tokens": max_tokens,
                "temperature": temperature,
            },
        )
        text = data.get("output_text") or self._extract_text(data)
        if not str(text).strip():
            raise RuntimeError(f"OpenAI returned no text: {data}")
        usage = data.get("usage", {})
        tokens = usage.get("input_tokens", 0) + usage.get("output_tokens", 0)
        return ProviderResponse(text=text.strip(), provider=self.name, model=self.model, tokens_used=tokens)

    def _extract_text(self, data: dict) -> str:
        parts = []
        for item in data.get("output", []):
            for content in item.get("content", []):
                if content.get("type") in {"output_text", "text"}:
                    parts.append(content.get("text", ""))
        return "\n".join(parts)
