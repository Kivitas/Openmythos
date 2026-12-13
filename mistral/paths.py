from __future__ import annotations

import os
from pathlib import Path

PROJECT_ROOT = Path(
    os.environ.get(
        "OPENMYTHOS_PROJECT_ROOT",
        os.environ.get("MISTRAL_PROJECT_ROOT", str(Path(__file__).resolve().parents[1])),
    )
).expanduser()

MODELS_ROOT = Path(
    os.environ.get(
        "OPENMYTHOS_MODELS_ROOT",
        os.environ.get("MISTRAL_MODELS_ROOT", str(PROJECT_ROOT / "models")),
    )
).expanduser()

DEFAULT_LOCAL_MODEL_DIR = Path(
    os.environ.get(
        "OPENMYTHOS_MODEL_DIR",
        os.environ.get("MISTRAL_MODEL_DIR", str(MODELS_ROOT / "mistral")),
    )
).expanduser()

CHECKPOINT_DIR = Path(
    os.environ.get(
        "OPENMYTHOS_CHECKPOINT_DIR",
        os.environ.get("MISTRAL_CHECKPOINT_DIR", str(PROJECT_ROOT / "checkpoints")),
    )
).expanduser()

DEFAULT_HF_MODEL_ID = os.environ.get(
    "MISTRAL_HF_MODEL_ID",
    "mistralai/Mistral-7B-Instruct-v0.3",
)
TOKENIZER_MODEL_ID = os.environ.get("MISTRAL_TOKENIZER_MODEL_ID", DEFAULT_HF_MODEL_ID)
HF_CACHE_DIR: Path | None = None
_hf_raw = (
    os.environ.get("OPENMYTHOS_HF_CACHE_DIR")
    or os.environ.get("MISTRAL_HF_CACHE_DIR")
)
if _hf_raw:
    HF_CACHE_DIR = Path(_hf_raw).expanduser()


def normalize_path(path: str | Path) -> Path:
    return Path(path).expanduser()


def is_local_reference(reference: str | Path) -> bool:
    if isinstance(reference, Path):
        return True
    return reference.startswith(("./", "../", "~", ".\\", "..\\")) or Path(reference).is_absolute()


def ensure_directory(path: str | Path) -> Path:
    resolved = normalize_path(path)
    resolved.mkdir(parents=True, exist_ok=True)
    return resolved


def has_tokenizer_files(path: str | Path) -> bool:
    resolved = normalize_path(path)
    return resolved.is_dir() and any(
        (resolved / name).is_file()
        for name in (
            "tokenizer.json",
            "tokenizer.model",
            "tekken.json",
        )
    )


def has_huggingface_model_files(path: str | Path) -> bool:
    resolved = normalize_path(path)
    if not resolved.is_dir() or not (resolved / "config.json").is_file():
        return False
    has_weights = any(file.is_file() for file in resolved.glob("*.safetensors")) or any(
        file.is_file() for file in resolved.glob("*.bin")
    )
    has_index = any(
        (resolved / name).is_file()
        for name in (
            "model.safetensors.index.json",
            "pytorch_model.bin.index.json",
        )
    )
    return bool(has_weights or has_index)


def missing_model_message(path: str | Path = DEFAULT_LOCAL_MODEL_DIR) -> str:
    resolved = normalize_path(path)
    return (
        f"Mistral model files were not found in {resolved}. "
        "Download the Hugging Face model into that folder or set MISTRAL_MODEL_DIR."
    )
