from openmythos.core import cache
from openmythos.core.memory_engine import MemoryEngine


def test_response_cache_is_optional_and_skips_invalid_entries(tmp_path, monkeypatch):
    monkeypatch.setenv("OPENMYTHOS_CACHE_DIR", str(tmp_path))
    cache.save_cached("prompt", "provider", "model", "text")
    assert cache.load_cached("prompt", "provider", "model") == "text"
    entry = next(tmp_path.glob("*.json"))
    entry.write_text('{"created_at": "invalid", "text": "text"}', encoding="utf-8")
    assert cache.load_cached("prompt", "provider", "model") is None

    monkeypatch.setenv("OPENMYTHOS_CACHE_DIR", str(entry))
    cache.save_cached("prompt", "provider", "model", "text")
    assert cache.load_cached("prompt", "provider", "model") is None


def test_memory_reads_recent_valid_events_after_an_interrupted_write(tmp_path):
    memory = MemoryEngine(tmp_path)
    path = memory.append_project_event({"findings": 1})
    with path.open("ab") as handle:
        handle.write(b'{"findings":broken\n[]\n')
    memory.append_project_event({"findings": 2})
    assert [row["findings"] for row in memory.recent_project_events()] == [1, 2]
    assert [row["findings"] for row in memory.recent_project_events(1)] == [2]
    assert memory.recent_project_events(0) == []
