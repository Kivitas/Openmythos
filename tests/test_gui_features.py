from __future__ import annotations

import os
import json
from time import monotonic

import pytest


os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PyQt6")

from PyQt6.QtCore import Qt
from PyQt6.QtTest import QTest
from PyQt6.QtWidgets import QApplication, QLabel, QPushButton

from mistral_scanner.engine import Finding


def _app() -> QApplication:
    return QApplication.instance() or QApplication([])


def _wait_until(predicate) -> None:
    deadline = monotonic() + 5
    while not predicate() and monotonic() < deadline:
        QTest.qWait(10)
    assert predicate()


def test_gui_api_key_chat_logo_and_plain_table(monkeypatch, tmp_path):
    monkeypatch.setenv("OPENMYTHOS_SETTINGS", str(tmp_path / "settings.json"))

    from apps.mistral_scanner_gui import APP_VERSION, OpenmythosScannerGui
    from mistral_scanner.reports import COPYRIGHT, DISCLAIMER

    app = _app()
    window = OpenmythosScannerGui()
    window.show()
    app.processEvents()

    assert APP_VERSION == "1.0"
    assert DISCLAIMER == "This is only a theoretical representation of how Clause Mythos might work."
    assert COPYRIGHT == "Copyright \u00a9 2026 kivitas"
    assert window.progress._value == 0
    assert not window.use_ai.isChecked()

    copyright_labels = [w.text() for w in window.findChildren(QLabel) if w.objectName() == "copyright"]
    assert copyright_labels == ["Copyright \u00a9 2026 kivitas"]

    notes = [w.text() for w in window.findChildren(QLabel) if w.objectName() == "logoDisclaimer"]
    assert notes == ["this is an unofficial logo that looks like claude but isn't claude"]

    window.settings.provider = "local"
    window.settings.local_model_dir = str(tmp_path / "missing-model")
    window.settings.api_keys = {"openai": "", "anthropic": "", "gemini": "key", "mistral": ""}
    window.refresh_status()
    app.processEvents()

    assert window.settings.provider == "local"
    assert not window.chat_btn.isVisible()
    window.settings.provider = "gemini"
    window.refresh_status()
    assert window.chat_btn.isVisible()

    window.populate(
        [
            Finding(
                severity="high",
                category="security",
                file="app.py",
                line=1,
                title="Dynamic execution",
                detail="dynamic call",
                suggestion="Use a fixed dispatch table.",
                evidence="dynamic execution marker",
                engine="test",
            )
        ]
    )

    assert window.table.item(0, 0).background().style() != Qt.BrushStyle.NoBrush
    window.close()


def test_gui_static_status_when_no_model_or_api(monkeypatch, tmp_path):
    monkeypatch.setenv("OPENMYTHOS_SETTINGS", str(tmp_path / "settings.json"))

    from apps.mistral_scanner_gui import OpenmythosScannerGui

    app = _app()
    window = OpenmythosScannerGui()
    window.settings.provider = "local"
    window.settings.model = "local-placeholder"
    window.settings.local_model_dir = str(tmp_path / "missing-model")
    window.settings.api_keys = {"openai": "", "anthropic": "", "gemini": "", "mistral": ""}
    window.refresh_status()
    app.processEvents()

    assert "No AI provider" in window.provider_label.text()
    assert "mistral" not in window.provider_label.text().lower()
    window.close()


def test_build_notice_shows_every_frozen_launch(monkeypatch, tmp_path):
    monkeypatch.setenv("OPENMYTHOS_SETTINGS", str(tmp_path / "settings.json"))

    import apps.mistral_scanner_gui as gui

    app = _app()
    calls = []
    monkeypatch.setattr(gui.sys, "frozen", True, raising=False)
    monkeypatch.setattr(gui.QMessageBox, "information", lambda *args, **kwargs: calls.append(args))

    window = gui.OpenmythosScannerGui()
    window._show_build_notice()
    window._show_build_notice()
    app.processEvents()

    assert len(calls) == 2
    assert "Why build this yourself?" in calls[0][1]
    assert "https://mistral.ai/news/announcing-mistral-7b/" in calls[0][2]
    assert "models/mistral" in calls[0][2]
    assert ".tar.gz" in calls[0][2]
    window.close()


def test_gui_exports_empty_scan_and_keeps_results_after_stop(monkeypatch, tmp_path):
    from apps import mistral_scanner_gui as gui
    from mistral_scanner.engine import ScanCancelled

    monkeypatch.setenv("OPENMYTHOS_SETTINGS", str(tmp_path / "settings.json"))
    monkeypatch.setenv("OPENMYTHOS_DATA_DIR", str(tmp_path / "app-data"))
    app = _app()
    window = gui.OpenmythosScannerGui()
    source = tmp_path / "clean.py"
    source.write_text("number = 3\n", encoding="utf-8")
    window.folder_edit.setText(str(source))
    window.start_scan()
    _wait_until(lambda: not window.scanning)

    assert window.all_findings == []
    assert window.export_btn.isEnabled()
    later_target = tmp_path / "later.py"
    later_target.touch()
    window.folder_edit.setText(str(later_target))
    report_path = tmp_path / "report.json"
    monkeypatch.setattr(gui.QFileDialog, "getSaveFileName", lambda *args: (str(report_path), ""))
    window.export(".json")
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["target"] == str(source)
    assert report["summary"]["total"] == 0

    def stop_when_requested(*args, cancelled, **kwargs):
        deadline = monotonic() + 5
        while not cancelled() and monotonic() < deadline:
            from time import sleep
            sleep(0.005)
        assert cancelled()
        raise ScanCancelled

    monkeypatch.setattr(gui, "scan_path_with_cycles", stop_when_requested)
    window.start_scan()
    window.stop_scan()
    _wait_until(lambda: not window.scanning)
    assert window.stage_label.text() == "Stopped"
    assert window._last_target == source
    assert window.export_btn.isEnabled()
    window.close()
    app.processEvents()


def test_gui_keeps_custom_model_when_openrouter_catalog_refreshes(monkeypatch, tmp_path):
    from apps import mistral_scanner_gui as gui
    from openmythos.providers import openrouter_provider
    from openmythos.settings import DEFAULT_MODELS

    monkeypatch.setenv("OPENMYTHOS_SETTINGS", str(tmp_path / "settings.json"))
    monkeypatch.setenv("OPENMYTHOS_DATA_DIR", str(tmp_path / "app-data"))
    recent = tuple(f"provider/model-{index}" for index in range(50))
    monkeypatch.setattr(openrouter_provider, "fetch_openrouter_models", lambda: recent)

    app = _app()
    window = gui.OpenmythosScannerGui()
    settings = gui.SettingsDialog(window)
    settings.provider.setCurrentIndex(settings.provider.findData("openrouter"))
    assert settings.model.currentText() == DEFAULT_MODELS["openrouter"]
    custom = "account/custom-model"
    settings.model.setEditText(custom)
    settings.provider.setCurrentIndex(settings.provider.findData("anthropic"))
    settings.provider.setCurrentIndex(settings.provider.findData("openrouter"))
    assert settings.model.currentText() == custom
    settings.refresh_models_btn.click()
    _wait_until(settings.refresh_models_btn.isEnabled)
    assert settings.model.currentText() == custom
    assert settings.model.findText(recent[0]) >= 0
    assert settings.model.findText(recent[-1]) == -1
    settings.key_edits["openrouter"].setText("example-test-key")
    settings.save_keys.setChecked(False)
    settings.max_tokens.setValue(1200)
    settings._save()

    assert window.settings.provider == "openrouter"
    assert window.settings.model == custom
    assert window.settings.api_key() == "example-test-key"
    saved = gui.OpenmythosSettings.load()
    assert saved.model == custom
    assert saved.pipeline_max_tokens == 1200
    assert not saved.api_key()
    window.close()
    app.processEvents()


def test_gui_can_select_and_save_a_gguf_file(monkeypatch, tmp_path):
    from apps import mistral_scanner_gui as gui

    monkeypatch.setenv("OPENMYTHOS_SETTINGS", str(tmp_path / "settings.json"))
    selected = tmp_path / "selected.GGUF"
    selected.write_bytes(b"GGUF fixture")

    def choose_model(_parent, _title, _location, filters):
        assert "*.gguf" in filters and "*.tar.gz" in filters
        return str(selected), filters

    monkeypatch.setattr(gui.QFileDialog, "getOpenFileName", choose_model)
    app = _app()
    window = gui.OpenmythosScannerGui()
    settings = gui.SettingsDialog(window)
    next(button for button in settings.findChildren(QPushButton) if button.text() == "Model file...").click()
    assert settings.local_model_dir.text() == str(selected)
    settings._save()

    assert gui.OpenmythosSettings.load().local_model_dir == str(selected)
    assert window.provider_label.text() == "Local model · selected.GGUF"
    window.close()
    app.processEvents()
