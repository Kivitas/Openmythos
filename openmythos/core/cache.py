from __future__ import annotations

import hashlib
import json
import math
import os
import time
from contextlib import suppress
from pathlib import Path
from tempfile import NamedTemporaryFile


def _limit(name: str, default: float) -> float:
    try:
        value = float(os.environ.get(name, default))
    except ValueError:
        return default
    return value if math.isfinite(value) else default


CACHE_MAX_AGE_DAYS = _limit("OPENMYTHOS_CACHE_MAX_AGE_DAYS", 30)
CACHE_MAX_MB = _limit("OPENMYTHOS_CACHE_MAX_MB", 256)
MAX_ENTRY_BYTES = 2 * 1024 * 1024


def cache_dir() -> Path:
    raw = os.environ.get("OPENMYTHOS_CACHE_DIR")
    if raw:
        return Path(raw).expanduser()
    return Path.home() / ".openmythos" / "cache"


def cache_key(prompt: str, provider: str, model: str, strategy: str = "", cycle: int = 0) -> str:
    parts = json.dumps((provider, model, strategy, cycle, prompt), separators=(",", ":"))
    return hashlib.sha256(parts.encode("ascii")).hexdigest()


def load_cached(
    prompt: str,
    provider: str,
    model: str,
    strategy: str = "",
    cycle: int = 0,
) -> str | None:
    path = cache_dir() / f"{cache_key(prompt, provider, model, strategy, cycle)}.json"
    try:
        if path.is_symlink() or not path.is_file():
            return None
        with path.open("rb") as handle:
            raw = handle.read(MAX_ENTRY_BYTES + 1)
        if len(raw) > MAX_ENTRY_BYTES:
            return None
        data = json.loads(raw)
        if not isinstance(data, dict) or not isinstance(data.get("text"), str):
            return None
        created_at = float(data["created_at"])
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        return None
    if not math.isfinite(created_at) or _expired(created_at):
        return None
    return data["text"]


def _expired(timestamp: float) -> bool:
    return CACHE_MAX_AGE_DAYS > 0 and time.time() - timestamp > CACHE_MAX_AGE_DAYS * 86400


def save_cached(
    prompt: str,
    provider: str,
    model: str,
    text: str,
    strategy: str = "",
    cycle: int = 0,
) -> None:
    path = cache_dir() / f"{cache_key(prompt, provider, model, strategy, cycle)}.json"
    data = json.dumps({"text": text, "created_at": time.time()}).encode("ascii")
    if len(data) > MAX_ENTRY_BYTES:
        return
    temporary = None
    try:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with NamedTemporaryFile(dir=path.parent, delete=False) as handle:
            temporary = Path(handle.name)
            handle.write(data)
        temporary.replace(path)
    except OSError:
        return
    finally:
        if temporary is not None:
            with suppress(OSError):
                temporary.unlink(missing_ok=True)
    with suppress(OSError):
        prune_cache()


def prune_cache() -> None:
    root = cache_dir()
    max_bytes = CACHE_MAX_MB * 1024 * 1024
    entries = []
    for path in root.glob("*.json"):
        try:
            if not path.is_symlink() and path.is_file():
                info = path.stat()
                entries.append((info.st_mtime, path, info.st_size))
        except OSError:
            continue
    total = sum(size for _, _, size in entries)
    for modified, path, size in sorted(entries):
        if not _expired(modified) and (max_bytes <= 0 or total <= max_bytes):
            continue
        try:
            if path.stat().st_mtime == modified:
                path.unlink()
                total -= size
        except OSError:
            continue
