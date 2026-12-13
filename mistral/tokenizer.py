from pathlib import Path

from transformers import AutoTokenizer

from mistral.paths import (
    DEFAULT_LOCAL_MODEL_DIR,
    HF_CACHE_DIR,
    TOKENIZER_MODEL_ID,
    has_tokenizer_files,
    is_local_reference,
    normalize_path,
)

DEFAULT_MODEL_ID = TOKENIZER_MODEL_ID


class MistralTokenizer:

    def __init__(self, model_id: str | Path | None = None, local_files_only: bool | None = None):
        model_ref = model_id
        if model_ref is None:
            model_ref = DEFAULT_LOCAL_MODEL_DIR if has_tokenizer_files(DEFAULT_LOCAL_MODEL_DIR) else DEFAULT_MODEL_ID
        candidate = normalize_path(model_ref)
        is_local = candidate.exists() or is_local_reference(model_ref)
        if is_local and not candidate.is_dir():
            raise FileNotFoundError(f"Mistral tokenizer directory was not found at {candidate}")
        self.tokenizer = AutoTokenizer.from_pretrained(
            str(candidate) if is_local else str(model_ref),
            cache_dir=str(HF_CACHE_DIR) if HF_CACHE_DIR else None,
            local_files_only=is_local if local_files_only is None else local_files_only,
        )
        if self.tokenizer.pad_token is None and self.tokenizer.eos_token is not None:
            self.tokenizer.pad_token = self.tokenizer.eos_token

    @property
    def vocab_size(self) -> int:
        return self.tokenizer.vocab_size

    def encode(self, text: str) -> list[int]:
        return self.tokenizer.encode(text, add_special_tokens=True)

    def decode(self, token_ids: list[int]) -> str:
        return self.tokenizer.decode(token_ids, skip_special_tokens=True)
