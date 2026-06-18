from __future__ import annotations

import hashlib
import json
import os
import time
from pathlib import Path


CACHE_MAX_AGE_DAYS = float(os.environ.get("OPENMYTHOS_PLUS_CACHE_MAX_AGE_DAYS", "30"))
CACHE_MAX_MB = float(os.environ.get("OPENMYTHOS_PLUS_CACHE_MAX_MB", "256"))


def cache_dir() -> Path:
    raw = os.environ.get("OPENMYTHOS_PLUS_CACHE_DIR")
    if raw:
        return Path(raw).expanduser()
    return Path.home() / ".openmythos_plus" / "cache"


def cache_key(prompt: str, provider: str, model: str, strategy: str = "", cycle: int = 0) -> str:
    parts = f"{provider}:{model}:{strategy}:cycle{cycle}:{prompt}"
    digest = hashlib.sha256(parts.encode("utf-8")).hexdigest()
    return digest


def load_cached(
    prompt: str,
    provider: str,
    model: str,
    strategy: str = "",
    cycle: int = 0,
) -> str | None:
    path = cache_dir() / f"{cache_key(prompt, provider, model, strategy, cycle)}.json"
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    created_at = float(data.get("created_at") or path.stat().st_mtime)
    if CACHE_MAX_AGE_DAYS > 0 and time.time() - created_at > CACHE_MAX_AGE_DAYS * 86400:
        try:
            path.unlink()
        except OSError:
            pass
        return None
    return data.get("text")


def save_cached(
    prompt: str,
    provider: str,
    model: str,
    text: str,
    strategy: str = "",
    cycle: int = 0,
) -> None:
    path = cache_dir() / f"{cache_key(prompt, provider, model, strategy, cycle)}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"text": text, "created_at": time.time()}, indent=2), encoding="utf-8")
    prune_cache()


def prune_cache() -> None:
    root = cache_dir()
    try:
        files = [p for p in root.glob("*.json") if p.is_file()]
    except OSError:
        return
    max_bytes = int(CACHE_MAX_MB * 1024 * 1024)
    if max_bytes <= 0:
        return
    total = sum(p.stat().st_size for p in files if p.exists())
    if total <= max_bytes:
        return
    for path in sorted(files, key=lambda p: p.stat().st_mtime):
        try:
            total -= path.stat().st_size
            path.unlink()
        except OSError:
            continue
        if total <= max_bytes:
            break
