from __future__ import annotations

from pathlib import Path
from typing import Any

from openmythos.providers.base import BaseProvider, ProviderResponse


class LocalProvider(BaseProvider):
    """Provider that runs a local HuggingFace-compatible model.

    The model and tokenizer are loaded lazily on the first generate() call
    and kept in memory for the lifetime of this provider instance.  This
    avoids the severe performance regression caused by re-loading a 7B model
    from disk on every pipeline cycle.

    Automatically detects and uses the best available compute device:
    CUDA GPU > Intel XPU (Iris Xe / Arc) > NPU > DirectML > CPU.
    """

    name = "local"

    def __init__(self, model: str, api_key: str = "", local_model_dir: str = "models/mistral"):
        super().__init__(model=model, api_key=api_key, local_model_dir=local_model_dir)
        self._loaded_model: Any = None
        self._loaded_dir: str = ""

    def _ensure_loaded(self, resolved: Path) -> None:
        """Load model once; reuse on subsequent calls."""
        dir_str = str(resolved)
        if self._loaded_model is not None and self._loaded_dir == dir_str:
            return
        from mistral_scanner.ai import load_local_mistral
        self._loaded_model = load_local_mistral(resolved)
        self._loaded_dir = dir_str

    def generate(self, prompt: str, max_tokens: int = 800, temperature: float = 0.2) -> ProviderResponse:
        from mistral_scanner.ai import is_local_model_source_ready, resolve_local_model_source
        resolved = resolve_local_model_source(self.local_model_dir)
        if not is_local_model_source_ready(resolved, extract_archives=False):
            raise FileNotFoundError(f"Local model files were not found at {Path(self.local_model_dir).expanduser()}")
        self._ensure_loaded(resolved)
        from mistral_scanner.ai import generate_with_loaded_model
        text = generate_with_loaded_model(
            self._loaded_model, prompt, max_tokens, temperature=temperature
        )
        return ProviderResponse(text=text, provider=self.name, model=self.model)

    def unload(self) -> None:
        """Release the loaded model from memory (call between pipeline runs if needed)."""
        self._loaded_model = None
        self._loaded_dir = ""
