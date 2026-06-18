from __future__ import annotations

from dataclasses import dataclass


@dataclass
class ProviderResponse:
    text: str
    provider: str
    model: str
    tokens_used: int = 0
    cached: bool = False


class BaseProvider:
    name = "base"

    def __init__(self, model: str, api_key: str = "", local_model_dir: str = "models/mistral"):
        self.model = str(model or "").strip()
        self.api_key = str(api_key or "").strip()
        self.local_model_dir = str(local_model_dir or "").strip()

    def generate(self, prompt: str, max_tokens: int = 800, temperature: float = 0.2) -> ProviderResponse:
        raise NotImplementedError
