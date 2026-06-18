from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import torch

from mistral.config_io import config_from_dict, config_to_dict
from mistral.main import Mistral, MistralConfig
from mistral.paths import CHECKPOINT_DIR


def list_checkpoints(checkpoint_dir: str | Path = CHECKPOINT_DIR) -> list[Path]:
    resolved = Path(checkpoint_dir)
    if not resolved.is_dir():
        return []
    return sorted(resolved.glob("step_*.pt"))


def latest_checkpoint(checkpoint_dir: str | Path = CHECKPOINT_DIR) -> Path | None:
    checkpoints = list_checkpoints(checkpoint_dir)
    return checkpoints[-1] if checkpoints else None


def save_model_checkpoint(
    path: str | Path,
    model: torch.nn.Module,
    cfg: MistralConfig,
    step: int,
    optimizer: torch.optim.Optimizer | None = None,
    extra: dict[str, Any] | None = None,
) -> Path:
    resolved = Path(path)
    resolved.parent.mkdir(parents=True, exist_ok=True)
    payload: dict[str, Any] = {
        "step": int(step),
        "model": model.state_dict(),
        "cfg": config_to_dict(cfg),
    }
    if optimizer is not None:
        payload["optimizer"] = optimizer.state_dict()
    if extra:
        payload["extra"] = dict(extra)
    tmp_path = resolved.with_suffix(resolved.suffix + ".tmp")
    torch.save(payload, tmp_path)
    with tmp_path.open("rb+") as handle:
        handle.flush()
        os.fsync(handle.fileno())
    tmp_path.replace(resolved)
    return resolved


def load_checkpoint_payload(
    path: str | Path,
    map_location: str | torch.device = "cpu",
    unsafe_load: bool = False,
) -> tuple[dict[str, Any], MistralConfig]:
    payload = torch.load(Path(path), map_location=map_location, weights_only=not unsafe_load)
    cfg = config_from_dict(payload.get("cfg") or payload.get("config"))
    return payload, cfg


def load_model_checkpoint(
    path: str | Path,
    model: torch.nn.Module | None = None,
    optimizer: torch.optim.Optimizer | None = None,
    map_location: str | torch.device = "cpu",
    strict: bool = True,
    unsafe_load: bool = False,
) -> tuple[dict[str, Any], MistralConfig]:
    payload, cfg = load_checkpoint_payload(path, map_location=map_location, unsafe_load=unsafe_load)
    if model is not None:
        state = payload.get("model") or payload.get("state_dict")
        if state is None:
            raise KeyError(f"No model state found in {path}")
        model.load_state_dict(state, strict=strict)
    if optimizer is not None and payload.get("optimizer") is not None:
        optimizer.load_state_dict(payload["optimizer"])
    return payload, cfg


def build_model_from_checkpoint(
    path: str | Path,
    map_location: str | torch.device = "cpu",
    strict: bool = True,
    unsafe_load: bool = False,
) -> tuple[Mistral, MistralConfig, dict[str, Any]]:
    payload, cfg = load_checkpoint_payload(path, map_location=map_location, unsafe_load=unsafe_load)
    model = Mistral(cfg)
    state = payload.get("model") or payload.get("state_dict")
    if state is None:
        raise KeyError(f"No model state found in {path}")
    model.load_state_dict(state, strict=strict)
    return model, cfg, payload
