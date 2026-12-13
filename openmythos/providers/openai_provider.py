from __future__ import annotations

from openmythos.providers.base import BaseProvider, ProviderResponse, object_items
from openmythos.providers.http import post_json


class OpenAIProvider(BaseProvider):
    name = "openai"

    def generate(
        self, prompt: str, max_tokens: int = 800, temperature: float = 0.2
    ) -> ProviderResponse:
        if not self.api_key:
            raise ValueError("OpenAI API key is required")
        payload = {
            "model": self.model,
            "input": prompt,
            "max_output_tokens": max_tokens,
        }
        # GPT-6 needs reasoning tokens from the same budget as the answer.
        if self.model.startswith("gpt-6"):
            payload["reasoning"] = {"effort": "low"}
        elif not self.model.startswith(("gpt-5", "o1", "o3", "o4")):
            payload["temperature"] = temperature
        data = post_json(
            "https://api.openai.com/v1/responses",
            {
                "Authorization": f"Bearer {self.api_key}",
                "Content-Type": "application/json",
            },
            payload,
        )
        text = data.get("output_text")
        if not isinstance(text, str) or not text.strip():
            parts = []
            for item in object_items(data.get("output")):
                for content in object_items(item.get("content")):
                    value = content.get("text")
                    if content.get("type") in ("output_text", "text") and isinstance(
                        value, str
                    ):
                        parts.append(value)
            text = "\n".join(parts)
        if not text.strip() and data.get("status") == "incomplete":
            reason = data.get("incomplete_details")
            if isinstance(reason, dict) and reason.get("reason") == "max_output_tokens":
                raise RuntimeError(
                    "OpenAI reached the output token limit. Increase Max tokens in Settings."
                )
        return self._response(text, data.get("usage"), ("input_tokens", "output_tokens"))
