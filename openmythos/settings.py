from __future__ import annotations

import json
import logging
import math
import os
from dataclasses import asdict, dataclass, field
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import TypeVar

from openmythos.secure_store import CredentialError, decrypt_text, encrypt_text


log = logging.getLogger(__name__)

MODEL_OPTIONS = {
    "local": ("",),
    "openai": ("gpt-6.3-astra", "gpt-6.2-sol", "gpt-6.1-terra"),
    "anthropic": ("claude-sonnet-5-5", "claude-opus-5-5", "claude-haiku-5-5"),
    "gemini": (
        "gemini-4-neon",
        "gemini-4-carbon",
        "gemini-4-hydrogen",
        "gemini-3.8-flash",
    ),
    "mistral": ("mistral-large-latest", "mistral-medium-latest", "mistral-small-latest"),
    "openrouter": (
        "openrouter/auto",
        "openai/gpt-6.3-astra",
        "anthropic/claude-sonnet-5.5",
        "google/gemini-4-neon",
        "mistralai/mistral-large-4-0",
    ),
}
PROVIDERS = tuple(MODEL_OPTIONS)
DEFAULT_MODELS = {provider: models[0] for provider, models in MODEL_OPTIONS.items()}

DEFAULT_STRATEGY = "Balanced"
ENV_KEYS = {
    "openai": "OPENAI_API_KEY",
    "anthropic": "ANTHROPIC_API_KEY",
    "gemini": "GEMINI_API_KEY",
    "mistral": "MISTRAL_API_KEY",
    "openrouter": "OPENROUTER_API_KEY",
}

_Number = TypeVar("_Number", int, float)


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


def _text(value: object) -> str:
    return value.strip() if isinstance(value, str) else ""


def _environment_keys() -> dict[str, str]:
    return {provider: _text(os.environ.get(name)) for provider, name in ENV_KEYS.items()}


def _bounded(
    value: object, default: _Number, minimum: _Number, maximum: _Number
) -> _Number:
    if isinstance(value, bool):
        return default
    try:
        number = type(default)(value)
    except (TypeError, ValueError, OverflowError):
        return default
    if isinstance(number, float) and not math.isfinite(number):
        return default
    return max(minimum, min(maximum, number))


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
    api_keys: dict[str, str] = field(default_factory=_environment_keys, repr=False)
    pipeline_max_tokens: int = 900
    pipeline_temperature: float = 0.2

    @classmethod
    def load(cls, path: str | Path | None = None) -> OpenmythosSettings:
        try:
            from dotenv import load_dotenv
        except ImportError:
            pass
        else:
            load_dotenv()

        resolved = Path(path).expanduser() if path else default_settings_path()
        try:
            data = json.loads(resolved.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return cls()
        except (OSError, ValueError, RecursionError):
            log.warning("Could not read Openmythos settings. Using defaults.")
            return cls()
        if not isinstance(data, dict):
            log.warning("Openmythos settings must be a JSON object. Using defaults.")
            return cls()

        api_keys = _environment_keys()
        legacy = data.get("api_keys")
        encrypted = data.get("encrypted_api_keys")
        key_path = resolved.with_name(".credentials.key")
        if data.get("save_keys", True) is True:
            for provider in api_keys:
                if isinstance(legacy, dict):
                    api_keys[provider] = _text(legacy.get(provider)) or api_keys[provider]
                if isinstance(encrypted, dict) and encrypted.get(provider):
                    try:
                        recovered = decrypt_text(encrypted[provider], key_path=key_path)
                    except CredentialError:
                        log.warning("Could not read the saved %s API key.", provider)
                    else:
                        api_keys[provider] = _text(recovered) or api_keys[provider]

        data["api_keys"] = api_keys
        return cls(
            **{key: value for key, value in data.items() if key in cls.__dataclass_fields__}
        ).normalized()

    def save(self, path: str | Path | None = None) -> Path:
        resolved = Path(path).expanduser() if path else default_settings_path()
        resolved.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        data = asdict(self.normalized())
        keys = data.pop("api_keys")
        environment_keys = _environment_keys()
        key_path = resolved.with_name(".credentials.key")
        data["encrypted_api_keys"] = {}
        data["api_keys"] = {}
        if self.save_keys:
            data["encrypted_api_keys"] = {
                provider: encrypt_text(value, key_path=key_path)
                for provider, value in keys.items()
                if value and value != environment_keys[provider]
            }

        temp_path = None
        try:
            with NamedTemporaryFile(
                mode="w", encoding="utf-8", dir=resolved.parent, delete=False
            ) as stream:
                temp_path = Path(stream.name)
                json.dump(data, stream, indent=2, allow_nan=False)
                stream.write("\n")
                stream.flush()
                os.fsync(stream.fileno())
            temp_path.replace(resolved)
        finally:
            if temp_path is not None:
                temp_path.unlink(missing_ok=True)
        return resolved

    def api_key(self) -> str:
        return self.api_keys.get(self.provider, "")

    def normalized(self) -> OpenmythosSettings:
        self.max_cycles = _bounded(self.max_cycles, 0, 0, 100)
        self.max_branches = _bounded(self.max_branches, 3, 1, 12)
        self.quality_threshold = _bounded(self.quality_threshold, 1.0, 0.0, 25.0)
        self.pipeline_max_tokens = _bounded(self.pipeline_max_tokens, 900, 100, 16000)
        self.pipeline_temperature = _bounded(self.pipeline_temperature, 0.2, 0.0, 2.0)
        provider = _text(self.provider).lower()
        self.provider = provider if provider in PROVIDERS else "local"
        self.model = _text(self.model) or DEFAULT_MODELS[self.provider]
        self.strategy = _text(self.strategy) or DEFAULT_STRATEGY
        self.local_model_dir = _text(self.local_model_dir) or default_model_dir()
        self.save_keys = self.save_keys is True
        if not isinstance(self.api_keys, dict):
            self.api_keys = {}
        self.api_keys = {provider: _text(self.api_keys.get(provider)) for provider in ENV_KEYS}
        return self
