from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass


@dataclass
class ProviderResponse:
    text: str
    provider: str
    model: str
    tokens_used: int = 0
    cached: bool = False


def object_items(value: object) -> Iterator[dict]:
    if isinstance(value, list):
        yield from (item for item in value if isinstance(item, dict))


def object_fields(value: object) -> dict:
    return value if isinstance(value, dict) else {}


class BaseProvider:
    name = "base"

    def __init__(
        self, model: str, api_key: str = "", local_model_dir: str = "models/mistral"
    ):
        self.model = str(model or "").strip()
        self.api_key = str(api_key or "").strip()
        self.local_model_dir = str(local_model_dir or "").strip()

    def generate(
        self, prompt: str, max_tokens: int = 800, temperature: float = 0.2
    ) -> ProviderResponse:
        raise NotImplementedError

    def _response(
        self,
        text: str,
        usage: object,
        token_fields: tuple[str, ...],
        *,
        model: str | None = None,
    ) -> ProviderResponse:
        text = text.strip()
        if not text:
            raise RuntimeError(f"The {self.name} model returned no text.")
        usage_data = object_fields(usage)
        tokens = 0
        for field in token_fields:
            value = usage_data.get(field)
            if type(value) is int and value > 0:
                tokens += value
        return ProviderResponse(
            text=text, provider=self.name, model=model or self.model, tokens_used=tokens
        )
