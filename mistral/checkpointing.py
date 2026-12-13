from __future__ import annotations

import os
import re
from collections.abc import Mapping
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Any

import torch

from mistral.config_io import config_from_dict, config_to_dict
from mistral.main import Mistral, MistralConfig
from mistral.paths import CHECKPOINT_DIR

STEP_FILE = re.compile(r"step_([0-9]+)\.pt")


def list_checkpoints(checkpoint_dir: str | Path = CHECKPOINT_DIR) -> list[Path]:
    resolved = Path(checkpoint_dir).expanduser()
    if not resolved.is_dir():
        return []
    checkpoints = []
    for path in resolved.glob("step_*.pt"):
        match = STEP_FILE.fullmatch(path.name)
        if match and path.is_file():
            checkpoints.append((int(match[1]), path.name, path))
    return [path for _, _, path in sorted(checkpoints)]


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
    cfg.validate()
    resolved = Path(path).expanduser()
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
    tmp_path = None
    try:
        with NamedTemporaryFile(dir=resolved.parent, suffix=".tmp", delete=False) as handle:
            tmp_path = Path(handle.name)
            torch.save(payload, handle)
            handle.flush()
            os.fsync(handle.fileno())
        tmp_path.replace(resolved)
    finally:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)
    return resolved


def load_checkpoint_payload(
    path: str | Path,
    map_location: str | torch.device = "cpu",
    unsafe_load: bool = False,
) -> tuple[dict[str, Any], MistralConfig]:
    resolved = Path(path).expanduser()
    payload = torch.load(resolved, map_location=map_location, weights_only=not unsafe_load)
    if not isinstance(payload, dict):
        raise ValueError(f"Checkpoint {resolved} must contain a dictionary")
    raw_config = payload.get("cfg")
    if raw_config is None:
        raw_config = payload.get("config")
    try:
        cfg = config_from_dict(raw_config)
    except ValueError as exc:
        raise ValueError(f"Invalid model configuration in checkpoint {resolved}: {exc}") from exc
    return payload, cfg


def _require_model_state(payload: dict[str, Any], path: str | Path) -> Mapping[str, Any]:
    state = payload.get("model")
    if state is None:
        state = payload.get("state_dict")
    if state is None:
        raise KeyError(f"No model state found in {path}")
    if not isinstance(state, Mapping):
        raise ValueError(f"Model state in {path} must contain a mapping")
    return state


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
        model.load_state_dict(_require_model_state(payload, path), strict=strict)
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
    state = _require_model_state(payload, path)
    model = Mistral(cfg)
    model.load_state_dict(state, strict=strict)
    return model, cfg, payload
