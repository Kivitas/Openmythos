from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import asdict, fields, is_dataclass
from pathlib import Path
from typing import Any

from mistral.main import MistralConfig

CONFIG_FIELDS = {field.name for field in fields(MistralConfig)}


def config_to_dict(cfg: MistralConfig | dict[str, Any]) -> dict[str, Any]:
    if isinstance(cfg, MistralConfig):
        return asdict(cfg)
    if is_dataclass(cfg):
        return asdict(cfg)
    return dict(cfg)


def config_from_dict(
    data: Mapping[str, Any] | MistralConfig | None,
    *,
    strict: bool = False,
) -> MistralConfig:
    if isinstance(data, MistralConfig):
        data.validate()
        return data
    if data is None:
        return MistralConfig()
    if not isinstance(data, Mapping):
        raise ValueError("Model configuration must be a JSON object")
    unknown_fields = data.keys() - CONFIG_FIELDS
    if strict and unknown_fields:
        raise ValueError(f"Unknown model configuration fields: {', '.join(sorted(unknown_fields))}")
    values = {key: value for key, value in data.items() if key in CONFIG_FIELDS}
    return MistralConfig(**values)


def load_config(path: str | Path) -> MistralConfig:
    resolved = Path(path).expanduser()
    try:
        data = json.loads(resolved.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("Model configuration must be a JSON object")
        return config_from_dict(data, strict=True)
    except ValueError as exc:
        raise ValueError(f"Invalid model configuration in {resolved}: {exc}") from exc


def save_config(cfg: MistralConfig, path: str | Path) -> Path:
    cfg.validate()
    resolved = Path(path).expanduser()
    resolved.parent.mkdir(parents=True, exist_ok=True)
    resolved.write_text(
        json.dumps(config_to_dict(cfg), indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return resolved
