from __future__ import annotations

import json
import logging
import os
import time
from collections import deque
from pathlib import Path

log = logging.getLogger(__name__)


def memory_dir() -> Path:
    raw = os.environ.get("OPENMYTHOS_MEMORY_DIR")
    if raw:
        return Path(raw).expanduser()
    return Path.home() / ".openmythos" / "memory"


class MemoryEngine:
    def __init__(self, root: str | Path | None = None):
        self.root = Path(root).expanduser() if root else memory_dir()
        self._index: dict[str, str] = {}  # In-memory document store

    def append_project_event(self, event: dict) -> Path:
        path = self.root / "project_memory.jsonl"
        payload = dict(event)
        payload["time"] = time.time()
        try:
            self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
            flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
            with os.fdopen(os.open(path, flags, 0o600), "a", encoding="utf-8") as handle:
                handle.write(json.dumps(payload) + "\n")
        except OSError:
            log.debug("Could not save scan metadata to local memory.")
        return path

    def recent_project_events(self, limit: int = 20) -> list[dict]:
        path = self.root / "project_memory.jsonl"
        if limit <= 0 or path.is_symlink():
            return []
        rows: deque[dict] = deque(maxlen=limit)
        try:
            with path.open("rb") as handle:
                for line in handle:
                    try:
                        event = json.loads(line)
                    except (ValueError, RecursionError):
                        continue
                    if isinstance(event, dict):
                        rows.append(event)
        except OSError:
            return []
        return list(rows)

    def build_index(self, directory: Path) -> None:
        """Scan the directory and build a lightweight string index for RAG."""
        import math
        from collections import Counter
        self._index.clear()
        
        # Simple local index of source files
        for path in directory.rglob("*"):
            if path.is_dir() or any(p.startswith(".") for p in path.parts):
                continue
            if path.suffix.lower() not in {".py", ".js", ".ts", ".java", ".go", ".rs", ".c", ".cpp"}:
                continue
            try:
                text = path.read_text(encoding="utf-8")
                # Store truncated document for context retrieval
                self._index[str(path.relative_to(directory))] = text[:3000]
            except (OSError, UnicodeDecodeError) as exc:
                log.debug("Skipping index file %s: %s", path, exc)

    def query(self, search_terms: list[str], top_k: int = 3) -> str:
        """Simple TF scoring for searching indexed documents."""
        if not self._index:
            return ""
        
        scores: list[tuple[float, str]] = []
        for rel_path, content in self._index.items():
            lower_content = content.lower()
            score = 0.0
            for term in search_terms:
                term_l = term.lower()
                if term_l in lower_content:
                    # Weight by occurrences
                    score += lower_content.count(term_l)
            if score > 0:
                scores.append((score, rel_path))
                
        if not scores:
            return ""
            
        scores.sort(reverse=True, key=lambda x: x[0])
        results = []
        for _, rp in scores[:top_k]:
            results.append(f"File: {rp}\nContent snippet:\n{self._index[rp][:500]}...")
            
        return "\n\n".join(results)
