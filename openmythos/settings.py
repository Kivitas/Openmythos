from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass, field
from pathlib import Path

from openmythos.secure_store import decrypt_text, encrypt_text


PROVIDERS = ("local", "openai", "anthropic", "gemini", "mistral")

DEFAULT_MODELS = {
    "local": "",
    "openai": "gpt-5-mini",
    "anthropic": "claude-sonnet-4-20250514",
    "gemini": "gemini-2.5-flash",
    "mistral": "mistral-small-latest",
}

DEFAULT_STRATEGY = "Balanced"
ENV_KEYS = {
    "openai": "OPENAI_API_KEY",
    "anthropic": "ANTHROPIC_API_KEY",
    "gemini": "GEMINI_API_KEY",
    "mistral": "MISTRAL_API_KEY",
}


def config_dir() -> Path:
    raw = os.environ.get("OPENMYTHOS_CONFIG_DIR")
    if raw:
        return Path(raw).expanduser()
    return Path.home() / ".openmythos"


def default_settings_path() -> Path:
    raw = os.environ.get("OPENMYTHOS_SETTINGS")
    if raw:
        return Path(raw).expanduser()
    return config_dir() / "settings.json"


def default_model_dir() -> str:
    return (
        os.environ.get("OPENMYTHOS_MODEL_DIR")
        or os.environ.get("MISTRAL_MODEL_DIR")
        or "models/mistral"
    )


@dataclass
class OpenmythosSettings:
    provider: str = "local"
    model: str = DEFAULT_MODELS["local"]
    strategy: str = DEFAULT_STRATEGY
    max_cycles: int = 0
    max_branches: int = 3
    quality_threshold: float = 1.0
    local_model_dir: str = field(default_factory=default_model_dir)
    save_keys: bool = True
    api_keys: dict[str, str] = field(default_factory=lambda: {provider: os.environ.get(ENV_KEYS.get(provider, ""), "") for provider in PROVIDERS if provider != "local"})

    @classmethod
    def load(cls, path: str | Path | None = None) -> "OpenmythosSettings":
        # Load .env file using python-dotenv for API keys
        try:
            from dotenv import load_dotenv
            load_dotenv()
        except ImportError:
            pass

        resolved = Path(path).expanduser() if path else default_settings_path()
        if not resolved.is_file():
            return cls()
        data = json.loads(resolved.read_text(encoding="utf-8"))
        encrypted = data.pop("encrypted_api_keys", {})
        api_keys = data.get("api_keys") or {}
        for provider, value in encrypted.items():
            api_keys[provider] = decrypt_text(value)
        data["api_keys"] = {provider: api_keys.get(provider) or os.environ.get(ENV_KEYS.get(provider, ""), "") for provider in PROVIDERS if provider != "local"}
        settings = cls(**{key: value for key, value in data.items() if key in cls.__dataclass_fields__})
        if settings.provider not in PROVIDERS:
            settings.provider = "local"
        if not settings.model:
            settings.model = DEFAULT_MODELS.get(settings.provider, "")
        return settings

    def save(self, path: str | Path | None = None) -> Path:
        resolved = Path(path).expanduser() if path else default_settings_path()
        resolved.parent.mkdir(parents=True, exist_ok=True)
        data = asdict(self)
        keys = data.pop("api_keys", {})
        has_keys = any(str(value).strip() for value in keys.values())
        if self.save_keys or has_keys:
            data["encrypted_api_keys"] = {provider: encrypt_text(value) for provider, value in keys.items() if value}
            data["api_keys"] = {}
            data["save_keys"] = True
        else:
            data["encrypted_api_keys"] = {}
            data["api_keys"] = {}
        resolved.write_text(json.dumps(data, indent=2), encoding="utf-8")
        return resolved

    def api_key(self) -> str:
        return self.api_keys.get(self.provider, "")

    def normalized(self) -> "OpenmythosSettings":
        self.max_cycles = max(0, min(100, int(self.max_cycles)))
        self.max_branches = max(1, min(12, int(self.max_branches)))
        self.quality_threshold = max(0.0, min(25.0, float(self.quality_threshold)))
        if self.provider not in PROVIDERS:
            self.provider = "local"
        if not self.model:
            self.model = DEFAULT_MODELS.get(self.provider, "")
        return self
