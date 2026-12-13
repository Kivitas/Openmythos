from __future__ import annotations

from dataclasses import dataclass
import math
from pathlib import Path
from types import SimpleNamespace
from typing import Optional

import torch
from huggingface_hub import snapshot_download
from transformers import AutoModelForCausalLM, AutoTokenizer

from mistral.paths import (
    DEFAULT_HF_MODEL_ID,
    DEFAULT_LOCAL_MODEL_DIR,
    HF_CACHE_DIR,
    ensure_directory,
    has_huggingface_model_files,
    is_local_reference,
    missing_model_message,
    normalize_path,
)


@dataclass
class HuggingFaceMistral:
    tokenizer: SimpleNamespace
    model: SimpleNamespace
    model_id_or_path: str

    @torch.no_grad()
    def generate(
        self,
        prompt: str,
        max_new_tokens: int = 256,
        temperature: float = 0.7,
        top_p: float = 0.95,
        include_prompt: bool = False,
    ) -> str:
        if not math.isfinite(temperature) or temperature < 0:
            raise ValueError("temperature must be a finite nonnegative number")
        if type(max_new_tokens) is not int or max_new_tokens < 1:
            raise ValueError("max_new_tokens must be a positive integer")
        if not 0 < top_p <= 1:
            raise ValueError("top_p must be greater than 0 and at most 1")
        inputs = self.tokenizer(prompt, return_tensors="pt")
        inputs = {k: v.to(self.model.device) for k, v in inputs.items()}
        prompt_tokens = inputs["input_ids"].shape[-1]
        sampling = {"temperature": temperature, "top_p": top_p} if temperature > 0 else {}
        pad_token_id = self.tokenizer.pad_token_id
        if pad_token_id is None:
            pad_token_id = self.tokenizer.eos_token_id
        output_ids = self.model.generate(
            **inputs,
            max_new_tokens=max_new_tokens,
            do_sample=temperature > 0,
            pad_token_id=pad_token_id,
            **sampling,
        )
        decoded_ids = output_ids[0] if include_prompt else output_ids[0][prompt_tokens:]
        return self.tokenizer.decode(decoded_ids, skip_special_tokens=True).strip()


def download_mistral_weights(
    model_id: str = DEFAULT_HF_MODEL_ID,
    local_dir: str | Path | None = None,
    token: Optional[str] = None,
) -> str:
    destination = ensure_directory(local_dir or DEFAULT_LOCAL_MODEL_DIR)
    return snapshot_download(
        repo_id=model_id,
        local_dir=str(destination),
        token=token,
        cache_dir=str(HF_CACHE_DIR) if HF_CACHE_DIR else None,
    )


def resolve_model_reference(
    model_id_or_path: str | Path | None = None,
    local_files_only: bool | None = None,
) -> tuple[str, bool]:
    if model_id_or_path is None:
        if not has_huggingface_model_files(DEFAULT_LOCAL_MODEL_DIR):
            raise FileNotFoundError(missing_model_message(DEFAULT_LOCAL_MODEL_DIR))
        return (str(DEFAULT_LOCAL_MODEL_DIR), True if local_files_only is None else local_files_only)
    candidate = normalize_path(model_id_or_path)
    if candidate.exists() or is_local_reference(model_id_or_path):
        if not has_huggingface_model_files(candidate):
            raise FileNotFoundError(missing_model_message(candidate))
        return (str(candidate), True if local_files_only is None else local_files_only)
    return (str(model_id_or_path), False if local_files_only is None else local_files_only)


def load_huggingface_mistral(
    model_id_or_path: str | Path | None = None,
    device_map: str | None = "auto",
    torch_dtype: str | torch.dtype = "auto",
    token: Optional[str] = None,
    local_files_only: bool | None = None,
) -> HuggingFaceMistral:
    model_ref, resolved_local_files_only = resolve_model_reference(
        model_id_or_path=model_id_or_path,
        local_files_only=local_files_only,
    )
    tokenizer = AutoTokenizer.from_pretrained(
        model_ref,
        token=token,
        cache_dir=str(HF_CACHE_DIR) if HF_CACHE_DIR else None,
        local_files_only=resolved_local_files_only,
    )
    if tokenizer.pad_token is None and tokenizer.eos_token is not None:
        tokenizer.pad_token = tokenizer.eos_token
    model = AutoModelForCausalLM.from_pretrained(
        model_ref,
        device_map=device_map,
        torch_dtype=torch_dtype,
        token=token,
        cache_dir=str(HF_CACHE_DIR) if HF_CACHE_DIR else None,
        local_files_only=resolved_local_files_only,
    )
    model.eval()
    return HuggingFaceMistral(
        tokenizer=tokenizer,
        model=model,
        model_id_or_path=model_ref,
    )
