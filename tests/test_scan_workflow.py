import json

import pytest

from mistral_scanner.cli import main
from mistral_scanner.engine import ScanCancelled, scan_cache_path, scan_path, scan_path_with_cycles


def test_project_rules_are_local_and_invalidate_cached_results(tmp_path, monkeypatch):
    monkeypatch.setenv("OPENMYTHOS_DATA_DIR", str(tmp_path / "cache"))
    first = tmp_path / "first"
    second = tmp_path / "second"
    for project in (first, second):
        (project / "fixtures").mkdir(parents=True)
        (project / "fixtures" / "sample.txt").write_text("review marker", encoding="utf-8")
        (project / "notes.txt").write_text("review marker", encoding="utf-8")
    config = first / ".openmythos.toml"
    config.write_text(
        'skip_dirs = ["fixtures"]\n[[custom_rules]]\nregex = "^review marker"\ntitle = "Review note"\n',
        encoding="utf-8",
    )

    assert not any(finding.title == "Review note" for finding in scan_path_with_cycles(first).findings)
    trusted = scan_path_with_cycles(first, allow_custom_rules=True)
    assert [finding.file for finding in trusted.findings if finding.title == "Review note"] == ["notes.txt"]
    assert scan_path_with_cycles(second, allow_custom_rules=True).scanned_files == 2
    assert scan_path_with_cycles(first, allow_custom_rules=True).cache_hits == trusted.scanned_files

    config.write_text('[[custom_rules]]\nregex = "^review marker"\ntitle = "Updated note"\n', encoding="utf-8")
    refreshed = scan_path_with_cycles(first, allow_custom_rules=True)
    assert refreshed.cache_hits == 0
    assert any(finding.title == "Updated note" for finding in refreshed.findings)
    assert not any(finding.title == "Review note" for finding in refreshed.findings)


def test_scanner_recovers_from_corrupt_cache_and_skips_oversized_dotfile(tmp_path, monkeypatch):
    monkeypatch.setenv("OPENMYTHOS_DATA_DIR", str(tmp_path / "cache"))
    target = tmp_path / "src"
    target.mkdir()
    (target / ".oversized").write_text("x" * 500, encoding="utf-8")
    (target / "notes.txt").write_text("ordinary notes", encoding="utf-8")
    assert scan_path_with_cycles(target, max_size=100).scanned_files == 1
    cache = scan_cache_path(target)
    payload = json.loads(cache.read_text(encoding="utf-8"))
    payload["files"]["notes.txt"]["findings"] = [{"line": "not a number"}]
    cache.write_text(json.dumps(payload), encoding="utf-8")

    result = scan_path_with_cycles(target, max_size=100)
    assert result.cache_hits == 0
    assert result.findings == []
    assert scan_path_with_cycles(target, max_size=100).cache_hits == 1
    assert scan_path_with_cycles(target, max_size=1000).cache_hits == 0
    (target / "notes.txt").unlink()
    scan_path_with_cycles(target, max_size=1000)
    assert "notes.txt" not in json.loads(cache.read_text(encoding="utf-8"))["files"]


def test_cli_json_export_and_threshold_have_separate_streams(tmp_path, capsys):
    source = tmp_path / "notes.txt"
    source.write_text("ordinary notes", encoding="utf-8")
    report = tmp_path / "report.json"
    assert main([str(source), "--no-cache", "--format", "json", "--output", str(report), "--fail-on", "low"]) == 0
    messages = capsys.readouterr()
    assert json.loads(messages.out)["scanned_files"] == 1
    assert str(report) in messages.err
    assert json.loads(report.read_text(encoding="utf-8"))["static_cycles"]

    source.write_text("email=helpdesk@example.test\n", encoding="utf-8")
    assert main([str(source), "--no-cache", "--format", "json", "--fail-on", "info"]) == 1
    assert json.loads(capsys.readouterr().out)["summary"]["total"] > 0


def test_cli_refuses_missing_target_and_self_overwrite(tmp_path):
    path = tmp_path / "notes.txt"
    with pytest.raises(SystemExit, match="2"):
        main([str(path)])
    path.write_text("ordinary notes", encoding="utf-8")
    with pytest.raises(SystemExit, match="2"):
        main([str(path), "--output", str(path)])
    assert path.read_text(encoding="utf-8") == "ordinary notes"


def test_entropy_is_checked_separately_for_each_blob(tmp_path):
    path = tmp_path / "notes.txt"
    varied = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789" * 2
    path.write_text(f"{varied}\n{'A' * 130}\n", encoding="utf-8")
    matches = [finding for finding in scan_path(path, use_cache=False) if finding.title == "High Entropy Base64 Secret"]
    assert [finding.line for finding in matches] == [1]
    assert varied not in matches[0].evidence


def test_stopped_scan_preserves_last_complete_cache(tmp_path, monkeypatch):
    from threading import Event

    from mistral_scanner import engine

    monkeypatch.setenv("OPENMYTHOS_DATA_DIR", str(tmp_path / "cache"))
    target = tmp_path / "notes.txt"
    target.write_text("initial notes", encoding="utf-8")
    scan_path_with_cycles(target)
    cached = scan_cache_path(target).read_bytes()
    target.write_text("changed notes", encoding="utf-8")
    stop = Event()
    original = engine.scan_file_for_findings

    def stop_after_file(*args, **kwargs):
        result = original(*args, **kwargs)
        stop.set()
        return result

    monkeypatch.setattr(engine, "scan_file_for_findings", stop_after_file)
    with pytest.raises(ScanCancelled):
        scan_path_with_cycles(target, cancelled=stop.is_set)
    assert scan_cache_path(target).read_bytes() == cached
