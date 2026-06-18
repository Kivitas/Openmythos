from __future__ import annotations

import os

import pytest


os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PyQt6")

from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import QApplication, QLabel

from mistral_scanner.engine import Finding


def _app() -> QApplication:
    return QApplication.instance() or QApplication([])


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

    copyright_labels = [w.text() for w in window.findChildren(QLabel) if w.objectName() == "copyright"]
    assert copyright_labels == ["Copyright \u00a9 2026 kivitas"]

    notes = [w.text() for w in window.findChildren(QLabel) if w.objectName() == "logoDisclaimer"]
    assert notes == ["this is an unofficial logo that looks like claude but isn't claude"]

    window.settings.provider = "local"
    window.settings.local_model_dir = str(tmp_path / "missing-model")
    window.settings.api_keys = {"openai": "", "anthropic": "", "gemini": "key", "mistral": ""}
    window.refresh_status()
    app.processEvents()

    assert window.settings.provider == "gemini"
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
