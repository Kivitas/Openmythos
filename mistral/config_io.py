from __future__ import annotations

import json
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


def config_from_dict(data: dict[str, Any] | MistralConfig | None) -> MistralConfig:
    if isinstance(data, MistralConfig):
        return data
    raw = {} if data is None else dict(data)
    values = {key: raw[key] for key in CONFIG_FIELDS if key in raw}
    return MistralConfig(**values)


def load_config(path: str | Path) -> MistralConfig:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return config_from_dict(data)


def save_config(cfg: MistralConfig, path: str | Path) -> Path:
    resolved = Path(path)
    resolved.parent.mkdir(parents=True, exist_ok=True)
    resolved.write_text(
        json.dumps(config_to_dict(cfg), indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return resolved
