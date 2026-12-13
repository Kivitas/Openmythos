from __future__ import annotations

from urllib.parse import quote

from openmythos.providers.base import (
    BaseProvider,
    ProviderResponse,
    object_fields,
    object_items,
)
from openmythos.providers.http import ProviderHTTPError, post_json
from openmythos.settings import MODEL_OPTIONS


class GeminiProvider(BaseProvider):
    name = "gemini"
    fallbacks = MODEL_OPTIONS[name]

    def generate(
        self, prompt: str, max_tokens: int = 800, temperature: float = 0.2
    ) -> ProviderResponse:
        if not self.api_key:
            raise ValueError("Gemini API key is required")

        for model in self._models_to_try():
            try:
                return self._generate_with_model(model, prompt, max_tokens, temperature)
            except ProviderHTTPError as exc:
                if exc.status != 404:
                    raise
        raise RuntimeError("The requested Gemini model and its fallbacks are unavailable.")

    def _models_to_try(self) -> tuple[str, ...]:
        selected = self.model.removeprefix("models/").strip()
        models = (selected, *self.fallbacks) if selected else self.fallbacks
        return tuple(dict.fromkeys(models))

    def _generate_with_model(
        self, model: str, prompt: str, max_tokens: int, temperature: float
    ) -> ProviderResponse:
        encoded_model = quote(model, safe="")
        generation_config = {"maxOutputTokens": max_tokens}
        if model.startswith("gemini-4"):
            generation_config["thinkingConfig"] = {"thinkingLevel": "LOW"}
        else:
            generation_config["temperature"] = temperature
        data = post_json(
            f"https://generativelanguage.googleapis.com/v1beta/models/{encoded_model}:generateContent",
            {
                "x-goog-api-key": self.api_key,
                "Content-Type": "application/json",
            },
            {
                "contents": [{"parts": [{"text": prompt}]}],
                "generationConfig": generation_config,
            },
        )
        parts = []
        for candidate in object_items(data.get("candidates")):
            content = object_fields(candidate.get("content"))
            for part in object_items(content.get("parts")):
                value = part.get("text")
                if isinstance(value, str) and not part.get("thought"):
                    parts.append(value)
        return self._response(
            "\n".join(parts),
            data.get("usageMetadata"),
            ("promptTokenCount", "candidatesTokenCount"),
            model=model,
        )
