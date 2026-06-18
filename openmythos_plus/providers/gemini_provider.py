from __future__ import annotations

from urllib.parse import quote, urlencode

from openmythos_plus.providers.base import BaseProvider, ProviderResponse
from openmythos_plus.providers.http import post_json


class GeminiProvider(BaseProvider):
    name = "gemini"
    fallbacks = ("gemini-2.5-flash", "gemini-2.5-flash-lite", "gemini-2.0-flash", "gemini-1.5-flash")

    def generate(self, prompt: str, max_tokens: int = 800, temperature: float = 0.2) -> ProviderResponse:
        if not self.api_key:
            raise ValueError("Gemini API key is required")
        errors = []
        for model in self._models_to_try():
            try:
                return self._generate_with_model(model, prompt, max_tokens, temperature)
            except RuntimeError as exc:
                message = str(exc)
                errors.append(f"{model}: {message}")
                lowered = message.lower()
                if not any(term in lowered for term in ("not found", "not supported", "404")):
                    raise
        raise RuntimeError("Gemini request failed for all model fallbacks: " + " | ".join(errors))

    def _models_to_try(self) -> list[str]:
        selected = self._normalize_model(self.model)
        values = [selected] if selected else []
        for model in self.fallbacks:
            if model not in values:
                values.append(model)
        return values

    def _normalize_model(self, model: str) -> str:
        value = str(model or "").strip()
        if value.startswith("models/"):
            value = value.split("/", 1)[1]
        return value

    def _generate_with_model(self, model: str, prompt: str, max_tokens: int, temperature: float) -> ProviderResponse:
        encoded_model = quote(model, safe="")
        query = urlencode({"key": self.api_key})
        data = post_json(
            f"https://generativelanguage.googleapis.com/v1beta/models/{encoded_model}:generateContent?{query}",
            {
                "x-goog-api-key": self.api_key,
                "Content-Type": "application/json",
            },
            {
                "contents": [{"parts": [{"text": prompt}]}],
                "generationConfig": {
                    "maxOutputTokens": max_tokens,
                    "temperature": temperature,
                },
            },
        )
        parts = []
        for candidate in data.get("candidates", []):
            for part in candidate.get("content", {}).get("parts", []):
                parts.append(part.get("text", ""))
        text = "\n".join(parts).strip()
        if not text:
            reason = data.get("promptFeedback") or data.get("candidates") or data
            raise RuntimeError(f"Gemini returned no text: {reason}")
        usage = data.get("usageMetadata", {})
        tokens = usage.get("promptTokenCount", 0) + usage.get("candidatesTokenCount", 0)
        return ProviderResponse(text=text, provider=self.name, model=model, tokens_used=tokens)
