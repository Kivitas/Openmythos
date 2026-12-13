from __future__ import annotations

import json
import math
import queue
import sys
import threading
from copy import deepcopy
from dataclasses import dataclass, replace
from html import escape
from pathlib import Path

from PyQt6.QtCore import QIODevice, QRect, QSaveFile, QSignalBlocker, QTimer, Qt, QUrl, pyqtSignal
from PyQt6.QtGui import (
    QColor, QDesktopServices, QFont, QIcon,
    QKeyEvent, QKeySequence, QPainter, QPen, QPixmap, QShortcut,
)
from PyQt6.QtWidgets import (
    QApplication, QCheckBox, QComboBox, QDialog, QDoubleSpinBox,
    QFileDialog, QFormLayout, QFrame, QGridLayout, QGroupBox,
    QHBoxLayout, QHeaderView, QLabel, QLineEdit, QMainWindow,
    QMenu, QMessageBox, QPlainTextEdit, QPushButton, QSizePolicy,
    QSpinBox, QStyle, QStyleOptionButton, QTableWidget,
    QTableWidgetItem, QTextEdit, QVBoxLayout, QWidget,
    QScrollArea,
)

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from mistral_scanner.engine import (
    Finding, ScanCancelled, scan_path_with_cycles, static_cycle_report,
    summarize_findings, user_data_dir,
)
from mistral_scanner.reports import COPYRIGHT, DISCLAIMER, write_report
from openmythos import CognitivePipeline, OpenmythosSettings, PipelineConfig, build_provider
from openmythos.settings import DEFAULT_MODELS, MODEL_OPTIONS, PROVIDERS, default_model_dir

APP_VERSION = "1.0"
LOGO_NAME   = "openmythos_logo.png"
ICON_NAME   = "openmythos_logo.ico"
PROVIDER_LABELS = {"openai": "OpenAI", "openrouter": "OpenRouter"}
EMPTY_DETAILS = "Select a finding to see details. Press Enter for the full finding."
OPENROUTER_MODEL_LIMIT = 40


@dataclass
class CompletedScan:
    target: Path
    findings: list[Finding]
    analysis: str
    static_cycles: list[dict]
    ai_cycles: list[dict]
    stopped: bool
    ai_error: str
    provider: str

# -- Win97 system colours ------------------------------------------------------
C_FACE      = QColor(0xD4, 0xD0, 0xC8)
C_HILIT     = QColor(0xFF, 0xFF, 0xFF)
C_LIGHT     = QColor(0xEC, 0xE9, 0xD8)
C_SHADOW    = QColor(0x80, 0x80, 0x80)
C_DKSHADOW  = QColor(0x40, 0x40, 0x40)
C_WINDOW    = QColor(0xFF, 0xFF, 0xFF)
C_BTNTEXT   = QColor(0x00, 0x00, 0x00)
C_ACTIVE    = QColor(0x00, 0x00, 0x80)
C_ACTIVETXT = QColor(0xFF, 0xFF, 0xFF)
C_HILIGHT   = QColor(0x00, 0x00, 0x80)
C_HILITXT   = QColor(0xFF, 0xFF, 0xFF)
C_GRAYED    = QColor(0x80, 0x80, 0x80)
C_TOOLTIP   = QColor(0xFF, 0xFF, 0xE1)
C_RED       = QColor(0xCC, 0x00, 0x00)
C_GREEN     = QColor(0x00, 0x60, 0x00)

W_FACE      = C_FACE.name()
W_HILIT     = C_HILIT.name()
W_LIGHT     = C_LIGHT.name()
W_SHADOW    = C_SHADOW.name()
W_DKSHADOW  = C_DKSHADOW.name()
W_WINDOW    = C_WINDOW.name()
W_BTNTEXT   = C_BTNTEXT.name()
W_ACTIVE    = C_ACTIVE.name()
W_ACTIVETXT = C_ACTIVETXT.name()
W_HILIGHT   = C_HILIGHT.name()
W_HILITXT   = C_HILITXT.name()
W_GRAYED    = C_GRAYED.name()
W_TOOLTIP   = C_TOOLTIP.name()
W_RED       = C_RED.name()
W_GREEN     = C_GREEN.name()

WIN97_QSS = f"""
QWidget {{
    background-color: {W_FACE};
    color: {W_BTNTEXT};
    font-family: "MS Sans Serif", "Tahoma", "Arial";
    font-size: 8pt;
}}
QMainWindow, QDialog {{ background-color: {W_FACE}; }}

QFrame#raisedPanel {{
    background: {W_FACE};
    border-top:    2px solid {W_HILIT};
    border-left:   2px solid {W_HILIT};
    border-bottom: 2px solid {W_DKSHADOW};
    border-right:  2px solid {W_DKSHADOW};
}}
QFrame#sunkenPanel {{
    background: {W_WINDOW};
    border-top:    2px solid {W_SHADOW};
    border-left:   2px solid {W_SHADOW};
    border-bottom: 2px solid {W_HILIT};
    border-right:  2px solid {W_HILIT};
}}
QFrame[frameShape="4"] {{
    border: none;
    border-top:    1px solid {W_SHADOW};
    border-bottom: 1px solid {W_HILIT};
    max-height: 2px;
    background: transparent;
}}

QPushButton {{
    background-color: {W_FACE};
    color: {W_BTNTEXT};
    border-top:    2px solid {W_HILIT};
    border-left:   2px solid {W_HILIT};
    border-bottom: 2px solid {W_DKSHADOW};
    border-right:  2px solid {W_DKSHADOW};
    padding: 3px 12px;
    min-height: 23px;
    min-width:  75px;
    font-family: "MS Sans Serif", "Tahoma", "Arial";
    font-size: 8pt;
    color: {W_BTNTEXT};
}}
QPushButton:pressed {{
    border-top:    2px solid {W_DKSHADOW};
    border-left:   2px solid {W_DKSHADOW};
    border-bottom: 2px solid {W_HILIT};
    border-right:  2px solid {W_HILIT};
    padding: 4px 11px 2px 13px;
}}
QPushButton:default {{
    border: 2px solid {W_BTNTEXT};
    color: {W_BTNTEXT};
}}
QPushButton:focus {{
    border: 2px solid {W_BTNTEXT};
    color: {W_BTNTEXT};
}}
QPushButton:disabled {{
    color: {W_GRAYED};
    border-top:    2px solid {W_HILIT};
    border-left:   2px solid {W_HILIT};
    border-bottom: 2px solid {W_SHADOW};
    border-right:  2px solid {W_SHADOW};
}}
QPushButton:hover {{
    background-color: {W_LIGHT};
    color: {W_BTNTEXT};
}}

QLineEdit, QPlainTextEdit, QTextEdit {{
    background-color: {W_WINDOW};
    color: {W_BTNTEXT};
    border-top:    2px solid {W_SHADOW};
    border-left:   2px solid {W_SHADOW};
    border-bottom: 2px solid {W_HILIT};
    border-right:  2px solid {W_HILIT};
    padding: 1px 3px;
    selection-background-color: {W_HILIGHT};
    selection-color: {W_HILITXT};
}}
QLineEdit:disabled, QPlainTextEdit:disabled, QTextEdit:disabled {{
    background-color: {W_FACE};
    color: {W_GRAYED};
}}
QLineEdit:read-only {{
    background-color: {W_FACE};
    color: {W_BTNTEXT};
}}

QSpinBox, QDoubleSpinBox {{
    background-color: {W_WINDOW};
    color: {W_BTNTEXT};
    border-top:    2px solid {W_SHADOW};
    border-left:   2px solid {W_SHADOW};
    border-bottom: 2px solid {W_HILIT};
    border-right:  2px solid {W_HILIT};
    padding: 1px 3px;
    min-height: 22px;
}}
QSpinBox::up-button, QDoubleSpinBox::up-button {{
    subcontrol-origin: border; subcontrol-position: top right;
    width: 16px; background: {W_FACE};
    border-top: 1px solid {W_HILIT}; border-left: 1px solid {W_SHADOW};
    border-bottom: 1px solid {W_SHADOW}; border-right: 1px solid {W_HILIT};
}}
QSpinBox::down-button, QDoubleSpinBox::down-button {{
    subcontrol-origin: border; subcontrol-position: bottom right;
    width: 16px; background: {W_FACE};
    border-top: 1px solid {W_SHADOW}; border-left: 1px solid {W_SHADOW};
    border-bottom: 1px solid {W_HILIT}; border-right: 1px solid {W_HILIT};
}}
QSpinBox::up-arrow, QDoubleSpinBox::up-arrow {{
    width:0; height:0;
    border-left: 4px solid transparent; border-right: 4px solid transparent;
    border-bottom: 5px solid {W_BTNTEXT};
}}
QSpinBox::down-arrow, QDoubleSpinBox::down-arrow {{
    width:0; height:0;
    border-left: 4px solid transparent; border-right: 4px solid transparent;
    border-top: 5px solid {W_BTNTEXT};
}}

QComboBox {{
    background-color: {W_WINDOW};
    color: {W_BTNTEXT};
    border-top:    2px solid {W_SHADOW};
    border-left:   2px solid {W_SHADOW};
    border-bottom: 2px solid {W_HILIT};
    border-right:  2px solid {W_HILIT};
    padding: 1px 3px;
    min-height: 22px;
}}
QComboBox::drop-down {{
    subcontrol-origin: border; subcontrol-position: top right;
    width: 17px; background: {W_FACE};
    border-top: 1px solid {W_HILIT}; border-left: 1px solid {W_SHADOW};
    border-bottom: 1px solid {W_SHADOW}; border-right: 1px solid {W_HILIT};
}}
QComboBox::down-arrow {{
    width:0; height:0;
    border-left: 4px solid transparent; border-right: 4px solid transparent;
    border-top: 5px solid {W_BTNTEXT};
}}
QComboBox QAbstractItemView {{
    background: {W_WINDOW}; color: {W_BTNTEXT};
    border: 2px solid {W_DKSHADOW};
    selection-background-color: {W_HILIGHT};
    selection-color: {W_HILITXT};
}}

QLineEdit:focus, QComboBox:focus, QPlainTextEdit:focus,
QTextEdit:focus, QSpinBox:focus, QDoubleSpinBox:focus {{
    border: 2px solid {W_ACTIVE};
}}

QCheckBox {{ spacing: 5px; background: transparent; color: {W_BTNTEXT}; }}
QCheckBox::indicator {{
    width: 13px; height: 13px;
    background: {W_WINDOW};
    border-top:    1px solid {W_DKSHADOW};
    border-left:   1px solid {W_DKSHADOW};
    border-bottom: 1px solid {W_HILIT};
    border-right:  1px solid {W_HILIT};
}}
QCheckBox::indicator:checked {{ background: {W_WINDOW}; }}
QCheckBox::indicator:disabled {{ background: {W_FACE}; }}

QGroupBox {{
    background: {W_FACE};
    border-top:    1px solid {W_SHADOW};
    border-left:   1px solid {W_SHADOW};
    border-bottom: 1px solid {W_HILIT};
    border-right:  1px solid {W_HILIT};
    margin-top: 10px;
    padding: 10px 6px 6px 6px;
    color: {W_BTNTEXT};
}}
QGroupBox::title {{
    subcontrol-origin: margin;
    subcontrol-position: top left;
    left: 8px; top: -1px;
    padding: 0 3px;
    background: {W_FACE};
    color: {W_BTNTEXT};
    font-weight: bold;
}}

QTableWidget {{
    background-color: {W_WINDOW};
    color: {W_BTNTEXT};
    gridline-color: {W_SHADOW};
    border-top:    2px solid {W_SHADOW};
    border-left:   2px solid {W_SHADOW};
    border-bottom: 2px solid {W_HILIT};
    border-right:  2px solid {W_HILIT};
    selection-background-color: {W_HILIGHT};
    selection-color: {W_HILITXT};
}}
QTableWidget::item {{ padding: 1px 3px; border: none; }}
QTableWidget::item:selected {{ background: {W_HILIGHT}; color: {W_HILITXT}; }}
QHeaderView {{ background: {W_FACE}; }}
QHeaderView::section {{
    background-color: {W_FACE}; color: {W_BTNTEXT};
    padding: 2px 5px; font-weight: bold;
    border-top:    1px solid {W_HILIT};
    border-left:   1px solid {W_HILIT};
    border-bottom: 2px solid {W_SHADOW};
    border-right:  2px solid {W_SHADOW};
}}

QScrollBar:vertical {{
    background: {W_FACE}; width: 16px;
    margin: 16px 0 16px 0;
    border: 1px solid {W_SHADOW};
}}
QScrollBar::handle:vertical {{
    background: {W_FACE}; min-height: 20px;
    border-top:    1px solid {W_HILIT}; border-left:   1px solid {W_HILIT};
    border-bottom: 1px solid {W_SHADOW}; border-right: 1px solid {W_SHADOW};
}}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{
    background: {W_FACE}; height: 16px;
    border-top:    1px solid {W_HILIT}; border-left:   1px solid {W_HILIT};
    border-bottom: 1px solid {W_SHADOW}; border-right: 1px solid {W_SHADOW};
}}
QScrollBar::sub-line:vertical {{ subcontrol-position: top; subcontrol-origin: margin; }}
QScrollBar::add-line:vertical {{ subcontrol-position: bottom; subcontrol-origin: margin; }}
QScrollBar::up-arrow:vertical {{
    width:0; height:0;
    border-left: 4px solid transparent; border-right: 4px solid transparent;
    border-bottom: 5px solid {W_BTNTEXT};
}}
QScrollBar::down-arrow:vertical {{
    width:0; height:0;
    border-left: 4px solid transparent; border-right: 4px solid transparent;
    border-top: 5px solid {W_BTNTEXT};
}}
QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical {{
    background: qlineargradient(x1:0,y1:0,x2:1,y2:1,
        stop:0.00 {W_FACE}, stop:0.25 {W_FACE},
        stop:0.25 {W_SHADOW}, stop:0.50 {W_SHADOW},
        stop:0.50 {W_FACE}, stop:0.75 {W_FACE},
        stop:0.75 {W_SHADOW}, stop:1.00 {W_SHADOW});
}}

QScrollBar:horizontal {{
    background: {W_FACE}; height: 16px;
    margin: 0 16px 0 16px;
    border: 1px solid {W_SHADOW};
}}
QScrollBar::handle:horizontal {{
    background: {W_FACE}; min-width: 20px;
    border-top:    1px solid {W_HILIT}; border-left:   1px solid {W_HILIT};
    border-bottom: 1px solid {W_SHADOW}; border-right: 1px solid {W_SHADOW};
}}
QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal {{
    background: {W_FACE}; width: 16px;
    border-top:    1px solid {W_HILIT}; border-left:   1px solid {W_HILIT};
    border-bottom: 1px solid {W_SHADOW}; border-right: 1px solid {W_SHADOW};
}}
QScrollBar::sub-line:horizontal {{ subcontrol-position: left; subcontrol-origin: margin; }}
QScrollBar::add-line:horizontal {{ subcontrol-position: right; subcontrol-origin: margin; }}
QScrollBar::left-arrow:horizontal {{
    width:0; height:0;
    border-top: 4px solid transparent; border-bottom: 4px solid transparent;
    border-right: 5px solid {W_BTNTEXT};
}}
QScrollBar::right-arrow:horizontal {{
    width:0; height:0;
    border-top: 4px solid transparent; border-bottom: 4px solid transparent;
    border-left: 5px solid {W_BTNTEXT};
}}
QScrollBar::add-page:horizontal, QScrollBar::sub-page:horizontal {{
    background: qlineargradient(x1:0,y1:0,x2:1,y2:1,
        stop:0.00 {W_FACE}, stop:0.25 {W_FACE},
        stop:0.25 {W_SHADOW}, stop:0.50 {W_SHADOW},
        stop:0.50 {W_FACE}, stop:0.75 {W_FACE},
        stop:0.75 {W_SHADOW}, stop:1.00 {W_SHADOW});
}}

QMenuBar {{
    background: {W_FACE};
    color: {W_BTNTEXT};
    border-bottom: 1px solid {W_SHADOW};
}}
QMenuBar::item {{ padding: 3px 7px; background: transparent; color: {W_BTNTEXT}; }}
QMenuBar::item:selected, QMenuBar::item:pressed {{
    background: {W_ACTIVE}; color: {W_ACTIVETXT};
}}
QMenu {{
    background: {W_FACE};
    color: {W_BTNTEXT};
    border: 2px solid {W_DKSHADOW};
    padding: 2px;
}}
QMenu::item {{ padding: 3px 22px; color: {W_BTNTEXT}; }}
QMenu::item:selected {{ background: {W_ACTIVE}; color: {W_ACTIVETXT}; }}
QMenu::item:disabled {{ color: {W_GRAYED}; }}
QMenu::separator {{
    height: 1px; background: {W_SHADOW}; margin: 3px 4px;
    border-bottom: 1px solid {W_HILIT};
}}

QToolTip {{
    background: {W_TOOLTIP}; color: #000000;
    border: 1px solid {W_DKSHADOW}; padding: 2px 4px;
}}

QScrollArea {{ border: none; background: {W_FACE}; }}
QScrollArea > QWidget > QWidget {{ background: {W_FACE}; }}

QLabel#titleBar {{
    background: qlineargradient(x1:0,y1:0,x2:1,y2:0, stop:0 {W_ACTIVE}, stop:1 #1084d0);
    color: {W_ACTIVETXT};
    font-weight: bold; font-size: 8pt;
    padding: 2px 6px; border: none;
}}
QLabel#copyright  {{ color:{W_RED};   font-weight:bold; font-size:14pt; background:transparent; }}
QLabel#parcae     {{ color:{W_GREEN}; background:transparent; font-size:8pt; }}
QLabel#disclaimer {{ background:transparent; font-size:8pt; color:{W_BTNTEXT}; }}
QLabel#providerLabel {{
    background: {W_WINDOW}; color: {W_ACTIVE};
    border-top:    2px solid {W_SHADOW}; border-left:   2px solid {W_SHADOW};
    border-bottom: 2px solid {W_HILIT};  border-right:  2px solid {W_HILIT};
    padding: 1px 5px; font-weight: bold; font-size: 8pt;
}}
QLabel#logoDisclaimer {{ color:{W_BTNTEXT}; font-size:6pt; font-weight:bold; background:transparent; }}
QLabel#statusText     {{ color:{W_BTNTEXT}; background:transparent; font-size:8pt; }}
QLabel#stageLabel {{
    color: {W_ACTIVE}; font-weight: bold; font-size: 8pt;
    background: transparent;
}}
QLabel#cycleLabel {{
    color: #006400; font-weight: bold; font-size: 8pt;
    background: transparent;
}}
"""


#  Custom painter widgets

class Win97ProgressBar(QWidget):
    SEG_W = 11
    SEG_GAP = 2
    MARQUEE_SEGS = 5

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self.setAccessibleName("Operation progress")
        self.setAccessibleDescription("Idle")
        self._minimum = 0
        self._maximum = 100
        self._value   = 0
        self._indeterminate = False
        self._marquee_x = 0
        self._marquee_timer = QTimer(self)
        self._marquee_timer.timeout.connect(self._tick)
        self.setFixedHeight(17)
        self.setMinimumWidth(80)

    def setRange(self, minimum: int, maximum: int) -> None:
        self._minimum = minimum
        self._maximum = maximum
        indeterminate = (minimum == 0 and maximum == 0)
        if indeterminate != self._indeterminate:
            self._indeterminate = indeterminate
            if indeterminate:
                self._marquee_x = 0
                self._marquee_timer.start(35)
            else:
                self._marquee_timer.stop()
        self.setAccessibleDescription("In progress" if indeterminate else "Idle")
        self.update()

    def setValue(self, value: int) -> None:
        self._value = max(self._minimum, min(self._maximum, value))
        if not self._indeterminate:
            self.update()

    def _tick(self) -> None:
        inner_w = max(1, self.width() - 4)
        step = self.SEG_W + self.SEG_GAP
        group_w = self.MARQUEE_SEGS * step
        self._marquee_x += step // 2
        if self._marquee_x >= inner_w + group_w:
            self._marquee_x = -group_w
        self.update()

    def paintEvent(self, _event) -> None:
        p = QPainter(self)
        W, H = self.width(), self.height()
        p.setPen(QPen(C_DKSHADOW, 1))
        p.drawLine(0, 0, W-2, 0)
        p.drawLine(0, 0, 0, H-2)
        p.setPen(QPen(C_HILIT, 1))
        p.drawLine(W-1, 0, W-1, H-1)
        p.drawLine(0, H-1, W-1, H-1)
        p.setPen(QPen(C_SHADOW, 1))
        p.drawLine(1, 1, W-3, 1)
        p.drawLine(1, 1, 1, H-3)
        p.setPen(QPen(C_LIGHT, 1))
        p.drawLine(W-2, 1, W-2, H-2)
        p.drawLine(1, H-2, W-2, H-2)
        ix, iy = 2, 2
        iw, ih = W - 4, H - 4
        if iw <= 0 or ih <= 0:
            p.end()
            return
        p.fillRect(ix, iy, iw, ih, C_WINDOW)
        p.setClipRect(ix, iy, iw, ih)
        SW, GAP = self.SEG_W, self.SEG_GAP
        if self._indeterminate:
            step = SW + GAP
            group_w = self.MARQUEE_SEGS * step
            base = ix - group_w + self._marquee_x
            for k in range(self.MARQUEE_SEGS):
                sx = base + k * step
                ex = sx + SW
                if ex > ix and sx < ix + iw:
                    draw_x = max(sx, ix)
                    draw_w = min(ex, ix + iw) - draw_x
                    if draw_w > 0:
                        p.fillRect(draw_x, iy, draw_w, ih, C_ACTIVE)
        else:
            span = self._maximum - self._minimum
            if span > 0:
                ratio = (self._value - self._minimum) / span
                filled_px = int(iw * ratio)
                sx = ix
                while sx + SW <= ix + filled_px:
                    p.fillRect(sx, iy, SW, ih, C_ACTIVE)
                    sx += SW + GAP
                remaining = (ix + filled_px) - sx
                if remaining >= 3:
                    p.fillRect(sx, iy, remaining, ih, C_ACTIVE)
        p.end()


class Win97StatusBar(QWidget):
    GRIP = 16
    PAD  = 2

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self._message   = "Ready"
        self._secondary = ""
        self.setFixedHeight(20)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)

    def showMessage(self, msg: str) -> None:
        self._message = msg
        self.setAccessibleName(msg)
        self.setToolTip(msg)
        self.update()

    def clearMessage(self) -> None:
        self.showMessage("")

    def setSecondary(self, text: str) -> None:
        self._secondary = text
        self.setAccessibleDescription(text)
        self.update()

    def _draw_sunken_panel(self, p: QPainter, x: int, y: int, w: int, h: int) -> None:
        p.setPen(QPen(C_SHADOW, 1))
        p.drawLine(x, y, x+w-2, y)
        p.drawLine(x, y, x, y+h-2)
        p.setPen(QPen(C_HILIT, 1))
        p.drawLine(x+w-1, y, x+w-1, y+h-1)
        p.drawLine(x, y+h-1, x+w-1, y+h-1)
        p.fillRect(x+1, y+1, w-2, h-2, C_FACE)

    def paintEvent(self, _event) -> None:
        p = QPainter(self)
        W, H = self.width(), self.height()
        font = QFont("MS Sans Serif", 8)
        p.setFont(font)
        p.fillRect(0, 0, W, H, C_FACE)
        p.setPen(QPen(C_SHADOW, 1))
        p.drawLine(0, 0, W, 0)
        PY, PH = 2, H - 4
        right_boundary = W - self.GRIP - 2
        if self._secondary:
            sec_w = min(160, right_boundary // 3)
            main_w = right_boundary - sec_w - 2
            self._draw_sunken_panel(p, self.PAD, PY, main_w, PH)
            tr = QRect(self.PAD + 4, PY + 1, main_w - 6, PH - 2)
            p.setClipRect(tr)
            p.setPen(QPen(C_BTNTEXT, 1))
            p.drawText(tr, Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft, self._message)
            p.setClipping(False)
            sx = self.PAD + main_w + 2
            self._draw_sunken_panel(p, sx, PY, sec_w, PH)
            sr = QRect(sx + 4, PY + 1, sec_w - 6, PH - 2)
            p.setClipRect(sr)
            p.setPen(QPen(C_BTNTEXT, 1))
            p.drawText(sr, Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft, self._secondary)
            p.setClipping(False)
        else:
            pw = right_boundary - self.PAD
            self._draw_sunken_panel(p, self.PAD, PY, pw, PH)
            tr = QRect(self.PAD + 4, PY + 1, pw - 6, PH - 2)
            p.setClipRect(tr)
            p.setPen(QPen(C_BTNTEXT, 1))
            p.drawText(tr, Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft, self._message)
            p.setClipping(False)
        gx0 = W - self.GRIP + 2
        gy0 = H - self.GRIP + 2
        DOT = 2
        for row in range(3):
            for col in range(3 - row):
                dx = gx0 + (2 - row + col) * 4
                dy = gy0 + (row + col) * 4
                p.fillRect(dx, dy, DOT, DOT, C_HILIT)
                p.fillRect(dx + 1, dy + 1, DOT, DOT, C_SHADOW)
        p.end()


class Win97TitleBar(QWidget):
    def __init__(self, title: str, parent: QWidget | None = None):
        super().__init__(parent)
        lay = QHBoxLayout(self)
        lay.setContentsMargins(4, 2, 4, 2)
        lbl = QLabel(title)
        lbl.setTextFormat(Qt.TextFormat.PlainText)
        lbl.setObjectName("titleBar")
        lbl.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        lay.addWidget(lbl)
        self.setFixedHeight(22)


class Win97CheckBox(QCheckBox):
    def paintEvent(self, event) -> None:
        super().paintEvent(event)
        if not self.isChecked():
            return
        p = QPainter(self)
        opt = QStyleOptionButton()
        opt.initFrom(self)
        r = self.style().subElementRect(QStyle.SubElement.SE_CheckBoxIndicator, opt, self)
        col = C_BTNTEXT if self.isEnabled() else C_GRAYED
        p.setPen(QPen(col, 2))
        p.setRenderHint(QPainter.RenderHint.Antialiasing, False)
        cx, cy = r.center().x(), r.center().y()
        p.drawLine(cx - 3, cy, cx - 1, cy + 2)
        p.drawLine(cx - 1, cy + 2, cx + 4, cy - 3)
        p.end()


class EnterTextEdit(QPlainTextEdit):
    send_requested = pyqtSignal()

    def keyPressEvent(self, event: QKeyEvent) -> None:
        if event.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter) and not (
            event.modifiers() & Qt.KeyboardModifier.ShiftModifier
        ):
            self.send_requested.emit()
            return
        super().keyPressEvent(event)


def resource_path(name: str) -> Path:
    base = Path(getattr(sys, "_MEIPASS", ROOT))
    return base / "assets" / name


def app_icon() -> QIcon:
    for name in (ICON_NAME, LOGO_NAME):
        p = resource_path(name)
        if p.is_file():
            return QIcon(str(p))
    return QIcon()


def open_url(url: str) -> None:
    QDesktopServices.openUrl(QUrl(url))


def w97_btn(text: str, parent: QWidget | None = None, min_w: int = 75) -> QPushButton:
    btn = QPushButton(text, parent)
    btn.setMinimumWidth(min_w)
    btn.setMinimumHeight(23)
    return btn


def w97_combo(min_w: int, popup_w: int | None = None) -> QComboBox:
    combo = QComboBox()
    combo.setMinimumWidth(min_w)
    combo.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToContents)
    combo.view().setMinimumWidth(popup_w or min_w)
    return combo


def _hr() -> QFrame:
    line = QFrame()
    line.setFrameShape(QFrame.Shape.HLine)
    line.setFrameShadow(QFrame.Shadow.Sunken)
    return line


#  Settings dialog

class SettingsDialog(QDialog):
    def __init__(self, app: "OpenmythosScannerGui"):
        super().__init__(app)
        self.app = app
        self.setWindowTitle("Settings - Openmythos+")
        self.setWindowIcon(app_icon())
        # Fixed reasonable size so buttons are never hidden
        self.setMinimumSize(520, 560)
        self.resize(560, 660)
        self.setMaximumHeight(900)
        self.key_edits: dict[str, QLineEdit] = {}
        self._active_provider: str | None = None
        self._model_drafts = {app.settings.provider: app.settings.model}
        self._openrouter_models: tuple[str, ...] = ()
        self._catalog_results: queue.Queue = queue.Queue()
        self._catalog_timer = QTimer(self)
        self._catalog_timer.setInterval(80)
        self._catalog_timer.timeout.connect(self._finish_model_refresh)
        self._build()

    def _build(self) -> None:
        # Outer layout: title bar + scroll area + fixed button strip
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        outer.addWidget(Win97TitleBar("Settings - Openmythos+"))

        # -- Scrollable content area -------------------------------------------
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        scroll.setFrameShape(QFrame.Shape.NoFrame)

        content = QWidget()
        content.setObjectName("settingsContent")
        root = QVBoxLayout(content)
        root.setContentsMargins(10, 10, 10, 10)
        root.setSpacing(8)

        # -- Provider & Model --------------------------------------------------
        pg = QGroupBox("Provider && Model")
        pf = QFormLayout(pg)
        pf.setSpacing(6)
        pf.setLabelAlignment(Qt.AlignmentFlag.AlignRight)

        self.provider = QComboBox()
        for provider in PROVIDERS:
            self.provider.addItem(PROVIDER_LABELS.get(provider, provider.title()), provider)
        self.provider.setCurrentIndex(self.provider.findData(self.app.settings.provider))
        self.model = QComboBox()
        self.model.setEditable(True)
        self.model.setInsertPolicy(QComboBox.InsertPolicy.NoInsert)
        self.model.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.model.setMinimumContentsLength(18)
        self.model.lineEdit().setPlaceholderText("Select a recommended model or enter a model ID")
        self.model.setToolTip("Available models depend on your provider and account.")
        self.refresh_models_btn = w97_btn("Refresh models", min_w=110)
        self.refresh_models_btn.setToolTip("Load the public OpenRouter model catalog.")
        self.refresh_models_btn.clicked.connect(self._refresh_model_catalog)
        model_selector = QWidget()
        model_layout = QHBoxLayout(model_selector)
        model_layout.setContentsMargins(0, 0, 0, 0)
        model_layout.addWidget(self.model, 1)
        model_layout.addWidget(self.refresh_models_btn)
        self.catalog_status = QLabel("")
        self.catalog_status.setWordWrap(True)
        self.catalog_status.setVisible(False)
        self.provider.currentIndexChanged.connect(self._provider_changed)
        self._provider_changed()

        self.strategy = QComboBox()
        self.strategy.addItems(["Fast", "Balanced", "Deep", "Research", "Recursive"])
        self.strategy.setCurrentText(self.app.settings.strategy)

        pf.addRow("&Provider:", self.provider)
        model_label = QLabel("&Model:")
        model_label.setBuddy(self.model)
        pf.addRow(model_label, model_selector)
        pf.addRow(self.catalog_status)
        pf.addRow("S&trategy:", self.strategy)
        root.addWidget(pg)

        # -- Pipeline Tuning ---------------------------------------------------
        tg = QGroupBox("Pipeline Tuning (Looped Inference)")
        tf = QFormLayout(tg)
        tf.setSpacing(6)
        tf.setLabelAlignment(Qt.AlignmentFlag.AlignRight)

        self.max_branches = QSpinBox()
        self.max_branches.setRange(1, 12)
        self.max_branches.setValue(self.app.settings.max_branches)
        self.max_branches.setToolTip("Number of parallel reasoning branches in Recursive strategy")

        self.quality = QDoubleSpinBox()
        self.quality.setRange(0, 25)
        self.quality.setDecimals(2)
        self.quality.setValue(self.app.settings.quality_threshold)
        self.quality.setToolTip("Min quality improvement per cycle before early stopping")

        self.max_tokens = QSpinBox()
        self.max_tokens.setRange(100, 16000)
        self.max_tokens.setValue(self.app.settings.pipeline_max_tokens)
        self.max_tokens.setToolTip("Default max tokens (overridden per stage by stage budgets)")

        self.temperature = QDoubleSpinBox()
        self.temperature.setRange(0, 2)
        self.temperature.setDecimals(2)
        self.temperature.setSingleStep(0.05)
        self.temperature.setValue(self.app.settings.pipeline_temperature)
        self.temperature.setToolTip("Default temperature (each stage uses its own optimised value)")

        model_row = QWidget()
        ml = QHBoxLayout(model_row)
        ml.setContentsMargins(0, 0, 0, 0)
        ml.setSpacing(3)
        self.local_model_dir = QLineEdit(self.app.settings.local_model_dir)
        self.local_model_dir.setPlaceholderText("Model folder, GGUF file, or archive")
        browse_btn = w97_btn("Folder...", min_w=70)
        browse_btn.clicked.connect(self._browse_model)
        model_file_btn = w97_btn("Model file...", min_w=75)
        model_file_btn.clicked.connect(self._browse_model_file)
        ml.addWidget(self.local_model_dir, 1)
        ml.addWidget(browse_btn)
        ml.addWidget(model_file_btn)

        tf.addRow("Max branches:",    self.max_branches)
        tf.addRow("Quality stop:",    self.quality)
        tf.addRow("Max tokens:",      self.max_tokens)
        tf.addRow("Temperature:",     self.temperature)
        tf.addRow("Local model:", model_row)
        root.addWidget(tg)

        # -- API Keys ----------------------------------------------------------
        kg = QGroupBox("API Keys")
        kl = QGridLayout(kg)
        kl.setSpacing(6)
        kl.setColumnStretch(1, 1)

        for i, prov in enumerate(provider for provider in PROVIDERS if provider != "local"):
            name = PROVIDER_LABELS.get(prov, prov.title())
            lbl = QLabel(f"{name}:")
            lbl.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            edit = QLineEdit(self.app.settings.api_keys.get(prov, ""))
            edit.setEchoMode(QLineEdit.EchoMode.Password)
            edit.setPlaceholderText(f"Enter {name} API key…")
            edit.setAccessibleName(f"{name} API key")
            lbl.setBuddy(edit)
            edit.setMinimumHeight(24)

            show_btn = w97_btn("Show", min_w=52)
            show_btn.setCheckable(True)
            show_btn.setAccessibleName(f"Show or hide {name} API key")
            show_btn.setMinimumHeight(24)
            show_btn.setMaximumHeight(26)
            show_btn.toggled.connect(
                lambda checked, f=edit, b=show_btn: (
                    f.setEchoMode(QLineEdit.EchoMode.Normal if checked else QLineEdit.EchoMode.Password),
                    b.setText("Hide" if checked else "Show"),
                )
            )
            kl.addWidget(lbl,     i, 0)
            kl.addWidget(edit,    i, 1)
            kl.addWidget(show_btn, i, 2)
            self.key_edits[prov] = edit

        self.save_keys = Win97CheckBox("Encrypt and save API keys to disk")
        self.save_keys.setChecked(self.app.settings.save_keys)
        kl.addWidget(self.save_keys, len(self.key_edits), 0, 1, 3)
        root.addWidget(kg)
        self._add_information_group(root)

        root.addStretch(1)
        scroll.setWidget(content)
        outer.addWidget(scroll, 1)

        # -- Button strip -----------------------------------------------------
        btn_container = QWidget()
        btn_container.setObjectName("btnContainer")
        btn_container.setStyleSheet(f"QWidget#btnContainer {{ background: {W_FACE}; border-top: 1px solid {W_SHADOW}; }}")
        btn_layout = QVBoxLayout(btn_container)
        btn_layout.setContentsMargins(0, 0, 0, 0)
        btn_layout.setSpacing(0)
        btn_layout.addWidget(_hr())

        btn_row = QHBoxLayout()
        btn_row.setSpacing(8)
        btn_row.setContentsMargins(10, 6, 10, 8)

        reset_btn  = w97_btn("Reset Defaults", min_w=110)
        save_btn   = w97_btn("Save", min_w=90)
        cancel_btn = w97_btn("Cancel", min_w=90)

        # Ensure text is always black - explicit style override
        for btn in (reset_btn, save_btn, cancel_btn):
            btn.setStyleSheet(f"QPushButton {{ color: {W_BTNTEXT}; background-color: {W_FACE}; }}")

        save_btn.setDefault(True)
        reset_btn.clicked.connect(self._reset)
        save_btn.clicked.connect(self._save)
        cancel_btn.clicked.connect(self.reject)

        btn_row.addWidget(reset_btn)
        btn_row.addStretch(1)
        btn_row.addWidget(save_btn)
        btn_row.addSpacing(4)
        btn_row.addWidget(cancel_btn)
        btn_layout.addLayout(btn_row)

        outer.addWidget(btn_container)

    def _benchmark_metrics(self) -> dict:
        candidates = [
            ROOT / "benchmarks" / "results" / "latest_metrics.json",
            ROOT / "benchmarks" / "latest_metrics.json",
        ]
        for path in candidates:
            try:
                if path.is_file():
                    data = json.loads(path.read_text(encoding="utf-8"))
                    return data if isinstance(data, dict) else {}
            except (OSError, ValueError):
                continue
        return {}

    @staticmethod
    def _metric_percent(value) -> int:
        if value is None or value == "":
            return 0
        try:
            number = float(value)
        except (TypeError, ValueError):
            return 0
        if not math.isfinite(number):
            return 0
        if 0.0 <= number <= 1.0:
            number *= 100.0
        return max(0, min(100, int(round(number))))

    @staticmethod
    def _metric_text(value) -> str:
        pct = SettingsDialog._metric_percent(value)
        return "Not benchmarked" if pct == 0 and value in (None, "") else f"{pct}%"

    def _add_information_group(self, root: QVBoxLayout) -> None:
        box = QGroupBox("Diagnostics")
        grid = QGridLayout(box)
        grid.setColumnStretch(1, 1)
        grid.setSpacing(5)
        metrics = self._benchmark_metrics()
        memory_text = "Unavailable"
        try:
            from mistral_scanner.ai import estimate_model_memory
            source = self.app._model_source()
            if source.is_dir() or source.suffix.lower() == ".gguf":
                memory = estimate_model_memory(source)
                if memory.get("estimated_ram_gb"):
                    memory_text = f"{memory['estimated_ram_gb']} GB"
        except (OSError, ValueError):
            pass
        rows = [
            ("Local model memory estimate", memory_text),
            ("Precision", self._metric_text(metrics.get("precision"))),
            ("Recall", self._metric_text(metrics.get("recall"))),
            ("F1 score", self._metric_text(metrics.get("f1", metrics.get("f1_score")))),
        ]
        for row, (name, value) in enumerate(rows):
            grid.addWidget(QLabel(name + ":"), row, 0)
            grid.addWidget(QLabel(value), row, 1)
        root.addWidget(box)
    def _provider_changed(self) -> None:
        if self._active_provider:
            self._model_drafts[self._active_provider] = self.model.currentText()
        self._active_provider = self.provider.currentData()
        self._set_model_options(self._model_drafts.get(self._active_provider, ""))
        is_openrouter = self._active_provider == "openrouter"
        self.refresh_models_btn.setVisible(is_openrouter)
        self.catalog_status.setVisible(is_openrouter and bool(self.catalog_status.text()))

    def _set_model_options(self, selected: str) -> None:
        provider = self._active_provider
        models = tuple(model for model in MODEL_OPTIONS.get(provider, ()) if model)
        if provider == "openrouter":
            models = tuple(dict.fromkeys((*models, *self._openrouter_models)))
        self.model.clear()
        self.model.addItems(models)
        self.model.setEditText(selected or DEFAULT_MODELS.get(provider, ""))

    def _refresh_model_catalog(self) -> None:
        if self._catalog_timer.isActive():
            return
        results = self._catalog_results

        def fetch() -> None:
            try:
                from openmythos.providers.openrouter_provider import fetch_openrouter_models

                results.put(fetch_openrouter_models()[:OPENROUTER_MODEL_LIMIT])
            except Exception:
                results.put(())

        self.refresh_models_btn.setEnabled(False)
        self.catalog_status.setText("Loading OpenRouter models…")
        self.catalog_status.show()
        self._catalog_timer.start()
        threading.Thread(target=fetch, daemon=True).start()

    def _finish_model_refresh(self) -> None:
        try:
            models = self._catalog_results.get_nowait()
        except queue.Empty:
            return
        self._catalog_timer.stop()
        self.refresh_models_btn.setEnabled(True)
        if models:
            self._openrouter_models = models
            self.catalog_status.setText(f"Loaded {len(models)} recent OpenRouter models.")
        else:
            self.catalog_status.setText("Could not load the OpenRouter catalog. Enter a model ID or select an available option.")
        if self._active_provider == "openrouter":
            self._set_model_options(self.model.currentText())

    def _browse_model(self) -> None:
        sel = QFileDialog.getExistingDirectory(
            self, "Select local model folder",
            self.local_model_dir.text() or str(Path.home()),
        )
        if sel:
            self.local_model_dir.setText(sel)

    def _browse_model_file(self) -> None:
        sel, _ = QFileDialog.getOpenFileName(
            self,
            "Select a GGUF model or model archive",
            self.local_model_dir.text() or str(Path.home()),
            "Local model files (*.gguf *.GGUF *.tar *.tar.gz *.tgz);;All files (*)",
        )
        if sel:
            self.local_model_dir.setText(sel)

    def _reset(self) -> None:
        s = OpenmythosSettings()
        self._active_provider = None
        self._model_drafts = {}
        with QSignalBlocker(self.provider):
            self.provider.setCurrentIndex(self.provider.findData(s.provider))
        self._provider_changed()
        self.strategy.setCurrentText(s.strategy)
        self.max_branches.setValue(s.max_branches)
        self.quality.setValue(s.quality_threshold)
        self.local_model_dir.setText(s.local_model_dir)
        self.max_tokens.setValue(s.pipeline_max_tokens)
        self.temperature.setValue(s.pipeline_temperature)
        for e in self.key_edits.values():
            e.clear()
        self.save_keys.setChecked(s.save_keys)

    def _save(self) -> None:
        try:
            provider = self.provider.currentData()
            keys = {n: e.text().strip() for n, e in self.key_edits.items()}
            settings = replace(
                self.app.settings,
                provider=provider,
                model=self.model.currentText().strip() or DEFAULT_MODELS.get(provider, ""),
                strategy=self.strategy.currentText(),
                max_branches=self.max_branches.value(),
                quality_threshold=self.quality.value(),
                local_model_dir=self.local_model_dir.text().strip() or default_model_dir(),
                save_keys=self.save_keys.isChecked(),
                api_keys=keys,
                pipeline_max_tokens=self.max_tokens.value(),
                pipeline_temperature=self.temperature.value(),
            ).normalized()
            settings.save()
            self.app.settings = settings
            self.app.refresh_status()
            self.accept()
        except Exception as exc:
            QMessageBox.critical(self, "Settings error", str(exc))


#  Pipeline log window - shows live looping stages

class PipelineLogDialog(QDialog):
    def __init__(self, parent: "OpenmythosScannerGui"):
        super().__init__(parent, Qt.WindowType.Window)
        self.parent_app = parent
        self.setWindowTitle("Pipeline Loop Log - Openmythos+")
        self.setWindowIcon(app_icon())
        self.resize(700, 500)
        self.setMinimumSize(500, 300)
        self._build()

    def _build(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(6, 6, 6, 6)
        root.setSpacing(4)
        root.addWidget(Win97TitleBar("Live Pipeline Loop Log"))

        self.log_view = QTextEdit()
        self.log_view.setReadOnly(True)
        self.log_view.setFont(QFont("Courier New", 8))
        root.addWidget(self.log_view, 1)

        root.addWidget(_hr())
        br = QHBoxLayout()
        clear_btn = w97_btn("Clear", min_w=70)
        clear_btn.clicked.connect(self.clear_log)
        close_btn = w97_btn("Close", min_w=70)
        close_btn.clicked.connect(self.hide)
        br.addWidget(clear_btn)
        br.addStretch(1)
        br.addWidget(close_btn)
        root.addLayout(br)

    def append(self, msg: str, colour: str = W_BTNTEXT) -> None:
        safe_msg = escape(msg).replace("\n", "<br>")
        self.log_view.append(f'<span style="color:{colour};">{safe_msg}</span>')
        sb = self.log_view.verticalScrollBar()
        sb.setValue(sb.maximum())

    def clear_log(self) -> None:
        self.parent_app._stage_log_lines.clear()
        self.log_view.clear()


#  Chat dialog

class ChatDialog(QDialog):
    def __init__(self, app: "OpenmythosScannerGui"):
        super().__init__(app)
        self.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        self.app     = app
        self.history: list[dict[str, str]] = []
        self._q: queue.Queue = queue.Queue()
        self.thinking = False
        self.setWindowTitle("Chat - Openmythos+")
        self.setWindowIcon(app_icon())
        self.resize(720, 580)
        self.setMinimumSize(500, 380)
        self._build()
        self._timer = QTimer(self)
        self._timer.timeout.connect(self._drain)
        self._timer.start(80)

    def _build(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(6, 6, 6, 6)
        root.setSpacing(4)
        provider = self.app.settings.provider
        name = PROVIDER_LABELS.get(provider, provider.title())
        root.addWidget(Win97TitleBar(f"Chat - {name} / {self.app.settings.model}"))

        self.output = QTextEdit()
        self.output.setReadOnly(True)
        root.addWidget(self.output, 1)

        self.prompt = EnterTextEdit()
        prompt_label = QLabel("&Message (Enter sends, Shift+Enter adds a new line)")
        prompt_label.setBuddy(self.prompt)
        root.addWidget(prompt_label)
        self.prompt.setFixedHeight(72)
        self.prompt.send_requested.connect(self._send)
        root.addWidget(self.prompt)

        root.addWidget(_hr())
        self.progress = Win97ProgressBar()
        self.progress.setRange(0, 1)
        self.progress.setValue(0)
        root.addWidget(self.progress)

        br = QHBoxLayout()
        br.setSpacing(5)
        self.status_lbl = QLabel("Ready")
        self.send_btn   = w97_btn("Send", min_w=80)
        close_btn       = w97_btn("Close", min_w=80)
        self.clear_btn  = w97_btn("Clear", min_w=80)
        self.send_btn.setDefault(True)
        close_btn.clicked.connect(self.reject)
        self.clear_btn.clicked.connect(self._clear)
        self.send_btn.clicked.connect(self._send)
        br.addWidget(close_btn)
        br.addWidget(self.clear_btn)
        br.addStretch(1)
        br.addWidget(self.status_lbl)
        br.addSpacing(8)
        br.addWidget(self.send_btn)
        root.addLayout(br)

    def _append(self, role: str, text: str) -> None:
        colour = W_ACTIVE if role == "assistant" else W_RED if role == "error" else W_BTNTEXT
        safe_text = escape(text).replace("\n", "<br>")
        self.output.append(
            f'<span style="color:{colour};font-weight:bold">{role.upper()}:</span> '
            f'{safe_text}<br>'
        )

    def _send(self) -> None:
        if self.thinking:
            return
        text = self.prompt.toPlainText().strip()
        if not text:
            return
        self.prompt.clear()
        self.history.append({"role": "user", "content": text})
        self._append("user", text)
        self.thinking = True
        self.send_btn.setEnabled(False)
        self.clear_btn.setEnabled(False)
        self.status_lbl.setText("Waiting...")
        self.progress.setRange(0, 0)
        context = [
            "You are an Openmythos assistant. Help review, prioritize, and remediate scan findings.",
        ]
        if self.app._last_target is not None:
            context.append(f"Findings summary: {summarize_findings(self.app.findings)}")
            for finding in self.app.findings[:15]:
                context.append(f"[{finding.severity.upper()}] {finding.title} in {finding.file}:{finding.line}")
        messages = (f"{message['role'].title()}: {message['content']}" for message in self.history)
        prompt = "\n\n".join(("\n".join(context), *messages))
        threading.Thread(
            target=self._worker,
            args=(deepcopy(self.app.settings), prompt, self._q),
            daemon=True,
        ).start()

    @staticmethod
    def _worker(settings: OpenmythosSettings, prompt: str, results: queue.Queue) -> None:
        try:
            provider = build_provider(settings)
            resp = provider.generate(
                prompt,
                max_tokens=settings.pipeline_max_tokens,
                temperature=settings.pipeline_temperature,
            )
            results.put(("ok", resp.text))
        except Exception as exc:
            results.put(("error", str(exc)))

    def _drain(self) -> None:
        try:
            while True:
                kind, text = self._q.get_nowait()
                self.thinking = False
                self.send_btn.setEnabled(True)
                self.clear_btn.setEnabled(True)
                self.progress.setRange(0, 1)
                self.progress.setValue(0)
                if kind == "ok":
                    self.history.append({"role": "assistant", "content": text})
                    self._append("assistant", text)
                    self.status_lbl.setText("Ready")
                else:
                    self._append("error", text)
                    self.status_lbl.setText("Error")
        except queue.Empty:
            pass

    def _clear(self) -> None:
        self.history.clear()
        self.output.clear()
        self.status_lbl.setText("Ready")


#  About dialog

class AboutDialog(QDialog):
    def __init__(self, app: "OpenmythosScannerGui"):
        super().__init__(app)
        self.setWindowTitle("About Openmythos+")
        self.setWindowIcon(app_icon())
        self.setFixedSize(520, 360)
        root = QVBoxLayout(self)
        root.setContentsMargins(8, 8, 8, 8)
        root.setSpacing(4)
        root.addWidget(Win97TitleBar("About Openmythos+"))
        root.addSpacing(6)
        t = QLabel("Openmythos+")
        t.setFont(QFont("MS Sans Serif", 11, QFont.Weight.Bold))
        root.addWidget(t)
        root.addWidget(QLabel(f"Version {APP_VERSION}   {COPYRIGHT}"))
        root.addWidget(_hr())
        root.addWidget(QLabel(DISCLAIMER))
        root.addSpacing(4)
        feat = QLabel(
            "Static scanner  -  Multi-pass looped CognitivePipeline\n"
            "Evidence ledger per-cycle  -  Per-stage temperature + token budgets\n"
            "ACT-halting looped Mistral model  -  LTI slow-decay injection\n"
            "Code context injection from source files  -  Secure key storage\n"
            "Export: Markdown / HTML / JSON / TXT / PDF"
        )
        feat.setWordWrap(True)
        root.addWidget(feat)
        lr = QHBoxLayout()
        lr.addWidget(QLabel("Parcae Paper:"))
        lnk = QLabel('<a href="https://arxiv.org/html/2604.12946">https://arxiv.org/html/2604.12946</a>')
        lnk.setOpenExternalLinks(True)
        lr.addWidget(lnk)
        lr.addStretch(1)
        root.addLayout(lr)
        root.addStretch(1)
        root.addWidget(_hr())
        br = QHBoxLayout()
        br.addStretch(1)
        ok = w97_btn("OK", min_w=80)
        ok.setDefault(True)
        ok.clicked.connect(self.accept)
        br.addWidget(ok)
        root.addLayout(br)


#  Finding detail dialog

class FindingDetailDialog(QDialog):
    def __init__(self, app: "OpenmythosScannerGui", finding: Finding):
        super().__init__(app)
        self.setWindowTitle(finding.title)
        self.setWindowIcon(app_icon())
        self.resize(700, 480)
        root = QVBoxLayout(self)
        root.setContentsMargins(8, 8, 8, 8)
        root.setSpacing(4)
        root.addWidget(Win97TitleBar(f"[{finding.severity.upper()}] {finding.title}"))
        text = QTextEdit()
        text.setReadOnly(True)
        text.setFont(QFont("Courier New", 9))
        lines = [
            f"Severity  : {finding.severity}",
            f"Category  : {finding.category}",
            f"Engine    : {finding.engine}",
            f"File      : {finding.file}",
            f"Line      : {finding.line}",
            "",
            f"Finding   : {finding.title}",
            "",
            "Detail:",
            f"  {finding.detail}",
            "",
            "Suggestion:",
            f"  {finding.suggestion}",
            "",
            "Evidence:",
            f"  {finding.evidence}",
        ]
        if getattr(finding, "code_context", None):
            lines += ["", "Source context:", finding.code_context]
        text.setPlainText("\n".join(lines))
        root.addWidget(text, 1)
        root.addWidget(_hr())
        br = QHBoxLayout()
        br.addStretch(1)
        c = w97_btn("Close", min_w=80)
        c.setDefault(True)
        c.clicked.connect(self.accept)
        br.addWidget(c)
        root.addLayout(br)


#  Main window

class OpenmythosScannerGui(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Openmythos+")
        self.setWindowIcon(app_icon())
        self.resize(1240, 840)
        self.setMinimumSize(900, 620)

        self.settings = OpenmythosSettings.load().normalized()
        self.findings:     list[Finding] = []
        self.all_findings: list[Finding] = []
        self.display_findings: list[Finding] = []
        self.analysis = ""
        self._last_target: Path | None = None
        self._false_positives = self._load_false_positives()
        self._q: queue.Queue = queue.Queue()
        self.scanning = False
        self.stop_event = threading.Event()
        self._close_after_scan = False
        self._stage_log_lines: list[str] = []
        self._pipeline_log: PipelineLogDialog | None = None
        self._cycle_count = 0
        self._static_cycles: list[dict] = []
        self._ai_cycles: list[dict] = []

        self._build_ui()
        self.refresh_status()
        QTimer.singleShot(400, self._show_build_notice)
        self._timer = QTimer(self)
        self._timer.timeout.connect(self._drain_queue)
        self._timer.start(80)

    # -- UI build --------------------------------------------------------------

    def _build_ui(self) -> None:
        central = QWidget()
        root = QVBoxLayout(central)
        root.setContentsMargins(4, 4, 4, 0)
        root.setSpacing(2)
        self.setCentralWidget(central)

        # Header
        header = QFrame()
        header.setObjectName("raisedPanel")
        hl = QHBoxLayout(header)
        hl.setContentsMargins(8, 6, 8, 6)
        hl.setSpacing(8)
        left = QVBoxLayout()
        left.setSpacing(3)
        cr = QLabel(COPYRIGHT)
        cr.setObjectName("copyright")
        di = QLabel(DISCLAIMER)
        di.setObjectName("disclaimer")
        pr = QHBoxLayout()
        pr.setSpacing(3)
        pl = QLabel("This project was made possible using the Parcae Paper: ")
        pl.setObjectName("parcae")
        lnk = QLabel('<a href="https://arxiv.org/html/2604.12946">https://arxiv.org/html/2604.12946</a>')
        lnk.setOpenExternalLinks(True)
        pr.addWidget(pl)
        pr.addWidget(lnk)
        pr.addStretch(1)
        left.addWidget(cr)
        left.addWidget(di)
        left.addLayout(pr)
        lf = QFrame()
        lf.setObjectName("raisedPanel")
        lf.setFixedSize(90, 90)
        lfl = QVBoxLayout(lf)
        lfl.setContentsMargins(3, 3, 3, 3)
        ll = QLabel()
        ll.setAlignment(Qt.AlignmentFlag.AlignCenter)
        px = QPixmap(str(resource_path(LOGO_NAME)))
        if not px.isNull():
            ll.setPixmap(px.scaled(80, 80, Qt.AspectRatioMode.KeepAspectRatio,
                                   Qt.TransformationMode.SmoothTransformation))
        lfl.addWidget(ll)
        lc = QVBoxLayout()
        lc.setSpacing(2)
        lc.addWidget(lf, alignment=Qt.AlignmentFlag.AlignHCenter)
        nt = QLabel("this is an unofficial logo that looks like claude but isn't claude")
        nt.setObjectName("logoDisclaimer")
        nt.setAlignment(Qt.AlignmentFlag.AlignCenter)
        nt.setWordWrap(True)
        nt.setFixedWidth(130)
        lc.addWidget(nt, alignment=Qt.AlignmentFlag.AlignHCenter)
        hl.addLayout(left, 1)
        hl.addLayout(lc)
        root.addWidget(header)

        # Scan path
        sp = QFrame()
        sp.setObjectName("raisedPanel")
        sl = QHBoxLayout(sp)
        sl.setContentsMargins(6, 5, 6, 5)
        sl.setSpacing(4)
        target_label = QLabel("Scan &target:")
        self.folder_edit = QLineEdit()
        self.folder_edit.setPlaceholderText("Enter a file or folder path")
        self.folder_edit.returnPressed.connect(self.start_scan)
        target_label.setBuddy(self.folder_edit)
        sl.addWidget(target_label)
        sl.addWidget(self.folder_edit, 1)
        self.browse_btn = w97_btn("Browse…", min_w=88)
        browse_menu = QMenu(self.browse_btn)
        browse_menu.addAction("Choose folder…", self.browse)
        browse_menu.addAction("Choose file…", self.browse_file)
        self.browse_btn.setMenu(browse_menu)
        self.scan_btn = w97_btn("&Scan", min_w=88)
        self.stop_btn = w97_btn("Stop", min_w=70)
        self.stop_btn.setEnabled(False)
        self.scan_btn.clicked.connect(self.start_scan)
        self.stop_btn.clicked.connect(self.stop_scan)
        sl.addWidget(self.browse_btn)
        sl.addWidget(self.scan_btn)
        sl.addWidget(self.stop_btn)
        root.addWidget(sp)

        # Options bar
        op = QFrame()
        op.setObjectName("raisedPanel")
        ol = QHBoxLayout(op)
        ol.setContentsMargins(6, 4, 6, 4)
        ol.setSpacing(6)
        self.use_ai = Win97CheckBox("Include &AI review")
        self.use_ai.setToolTip("Review findings using the selected local model or API provider.")
        self.provider_label = QLabel("")
        self.provider_label.setObjectName("providerLabel")
        self.provider_label.setTextFormat(Qt.TextFormat.PlainText)
        self.provider_label.setWordWrap(True)
        self.count_label = QLabel("")
        self.stage_label = QLabel("")
        self.stage_label.setObjectName("stageLabel")
        self.stage_label.setTextFormat(Qt.TextFormat.PlainText)
        self.stage_label.setWordWrap(True)
        self.cycle_label = QLabel("")
        self.cycle_label.setObjectName("cycleLabel")
        ol.addWidget(self.use_ai)
        ol.addWidget(self.provider_label, 1)
        log_btn      = w97_btn("Scan Log", min_w=75)
        self.chat_btn = w97_btn("Chat", min_w=70)
        self.settings_btn = w97_btn("Settings…", min_w=85)
        log_btn.clicked.connect(self._open_pipeline_log)
        self.chat_btn.clicked.connect(self.open_chat)
        self.settings_btn.clicked.connect(self.open_settings)
        ol.addWidget(log_btn)
        ol.addWidget(self.chat_btn)
        ol.addWidget(self.settings_btn)
        root.addWidget(op)

        # Table
        self.table = QTableWidget(0, 5)
        self.table.setAccessibleName("Scan findings")
        self.table.setHorizontalHeaderLabels(["Severity", "Category", "File", "Line", "Finding"])
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.table.setAlternatingRowColors(False)
        self.table.setShowGrid(True)
        self.table.verticalHeader().setVisible(False)
        self.table.verticalHeader().setDefaultSectionSize(18)
        hh = self.table.horizontalHeader()
        hh.setMinimumSectionSize(55)
        hh.setSectionResizeMode(0, QHeaderView.ResizeMode.Interactive)
        hh.setSectionResizeMode(1, QHeaderView.ResizeMode.Interactive)
        hh.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        hh.setSectionResizeMode(3, QHeaderView.ResizeMode.Interactive)
        hh.setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        self.table.setColumnWidth(0, 95)
        self.table.setColumnWidth(1, 125)
        self.table.setColumnWidth(3, 70)
        self.table.itemSelectionChanged.connect(self.show_selected)
        self.table.itemActivated.connect(self.open_detail)

        # Filters
        fp = QFrame()
        fp.setObjectName("raisedPanel")
        fl = QHBoxLayout(fp)
        fl.setContentsMargins(6, 4, 6, 4)
        fl.setSpacing(6)
        self.search_edit = QLineEdit()
        self.search_edit.setPlaceholderText("Search findings")
        self.search_edit.setAccessibleName("Search findings")
        self.search_edit.setClearButtonEnabled(True)
        self.search_edit.textChanged.connect(self.apply_filters)
        find_shortcut = QShortcut(QKeySequence.StandardKey.Find, self)
        find_shortcut.activated.connect(self.search_edit.setFocus)
        fl.addWidget(self.search_edit, 1)
        self.severity_filter = w97_combo(100, 130)
        self.severity_filter.addItems(["All", "critical", "high", "medium", "low", "info"])
        self.severity_filter.currentTextChanged.connect(self.apply_filters)
        self.category_filter = w97_combo(125, 190)
        self.category_filter.addItem("All")
        self.category_filter.currentTextChanged.connect(self.apply_filters)
        self.evidence_filter = w97_combo(155, 220)
        self.evidence_filter.addItems(["All", "High confidence", "Evidence-backed", "Hide false positives"])
        self.evidence_filter.currentTextChanged.connect(self.apply_filters)
        for label, control in (
            ("S&everity:", self.severity_filter),
            ("Cate&gory:", self.category_filter),
            ("E&vidence:", self.evidence_filter),
        ):
            filter_label = QLabel(label)
            filter_label.setBuddy(control)
            fl.addWidget(filter_label)
            fl.addWidget(control)
        root.addWidget(fp)
        root.addWidget(self.table, 1)

        # Finding actions
        actions = QHBoxLayout()
        actions.addWidget(self.count_label)
        actions.addStretch(1)
        self.open_btn = w97_btn("Open folder", min_w=82)
        self.copy_btn = w97_btn("Copy finding", min_w=85)
        self.fp_btn = w97_btn("Mark false positive", min_w=132)
        hist_btn = w97_btn("History", min_w=70)
        hist_btn.setToolTip("Show recent scan history.")
        self.open_btn.setToolTip("Open the selected finding's folder.")
        self.open_btn.clicked.connect(self.open_file_location)
        self.copy_btn.clicked.connect(self.copy_finding)
        self.fp_btn.clicked.connect(self.mark_false_positive)
        hist_btn.clicked.connect(self.open_scan_history)
        for button in (self.open_btn, self.copy_btn, self.fp_btn):
            button.setEnabled(False)
            actions.addWidget(button)
        actions.addWidget(hist_btn)
        root.addLayout(actions)

        # Detail pane
        df = QFrame()
        df.setObjectName("sunkenPanel")
        dfl = QVBoxLayout(df)
        dfl.setContentsMargins(2, 2, 2, 2)
        self.detail = QTextEdit()
        self.detail.setAccessibleName("Finding details")
        self.detail.setReadOnly(True)
        self.detail.setFixedHeight(110)
        self.detail.setFrameStyle(QFrame.Shape.NoFrame.value)
        self.detail.setFont(QFont("Courier New", 8))
        self.detail.setPlainText(EMPTY_DETAILS)
        dfl.addWidget(self.detail)
        root.addWidget(df)

        # Progress + cycle info
        pb_row = QHBoxLayout()
        pb_row.setSpacing(6)
        self.progress = Win97ProgressBar()
        self.progress.setRange(0, 1)
        self.progress.setValue(0)
        pb_row.addWidget(self.progress, 1)
        pb_row.addWidget(self.stage_label)
        pb_row.addWidget(self.cycle_label)
        root.addLayout(pb_row)

        # Bottom toolbar
        bt = QFrame()
        bt.setObjectName("raisedPanel")
        bl = QHBoxLayout(bt)
        bl.setContentsMargins(5, 4, 5, 4)
        bl.setSpacing(3)
        about_btn  = w97_btn("About",  min_w=65)
        github_btn = w97_btn("GitHub", min_w=65)
        about_btn.clicked.connect(self.open_about)
        github_btn.clicked.connect(lambda: open_url("https://github.com/Kivitas/Openmythos"))
        bl.addWidget(about_btn)
        bl.addWidget(github_btn)
        bl.addStretch(1)
        self.clear_btn = w97_btn("Clear results", min_w=85)
        self.clear_btn.setEnabled(False)
        self.clear_btn.clicked.connect(self.clear)
        bl.addWidget(self.clear_btn)
        self.export_btn = w97_btn("Export report…", min_w=100)
        self.export_btn.setEnabled(False)
        export_menu = QMenu(self.export_btn)
        for label, suffix in (
            ("Text (.txt)", ".txt"),
            ("JSON (.json)", ".json"),
            ("Markdown (.md)", ".md"),
            ("HTML (.html)", ".html"),
            ("PDF (.pdf)", ".pdf"),
            ("SARIF (.sarif)", ".sarif"),
        ):
            export_menu.addAction(label, lambda _checked=False, s=suffix: self.export(s))
        self.export_btn.setMenu(export_menu)
        bl.addWidget(self.export_btn)
        root.addWidget(bt)

        # Status bar
        self._status_bar = Win97StatusBar()
        root.addWidget(self._status_bar)
        self.statusBar().setVisible(False)

    # -- Helpers ---------------------------------------------------------------

    def _show_status(self, msg: str) -> None:
        self._status_bar.showMessage(msg)

    def _show_status_with_counts(self, msg: str, counts: dict) -> None:
        self._status_bar.showMessage(msg)
        self._status_bar.setSecondary(
            f"C:{counts.get('critical',0)}  H:{counts.get('high',0)}  "
            f"M:{counts.get('medium',0)}  L:{counts.get('low',0)}"
        )

    def _finding_signature(self, finding: Finding) -> str:
        raw = f"{finding.file}|{finding.line}|{finding.title}|{finding.engine}"
        import hashlib
        return hashlib.sha256(raw.encode("utf-8", errors="replace")).hexdigest()

    def _false_positive_path(self) -> Path:
        return user_data_dir() / "false_positives.json"

    def _history_path(self) -> Path:
        return user_data_dir() / "scan_history.json"

    def _load_false_positives(self) -> set[str]:
        path = self._false_positive_path()
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return set()
        return {item for item in data if isinstance(item, str)} if isinstance(data, list) else set()

    @staticmethod
    def _write_json(path: Path, data: list) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(data, indent=2).encode("utf-8")
        target = QSaveFile(str(path))
        if not target.open(QIODevice.OpenModeFlag.WriteOnly):
            raise OSError(target.errorString())
        if target.write(payload) != len(payload) or not target.commit():
            raise OSError(target.errorString())

    def _save_scan_history(
        self, target: Path, findings: list[Finding], provider: str, outcome: str,
    ) -> None:
        path = self._history_path()
        try:
            existing = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else []
        except (OSError, ValueError):
            existing = []
        if not isinstance(existing, list):
            existing = []
        existing.insert(0, {
            "target": str(target),
            "provider": provider,
            "outcome": outcome,
            "findings": summarize_findings(findings),
        })
        try:
            self._write_json(path, existing[:50])
        except OSError as exc:
            self._show_status(f"Could not save scan history: {exc}")

    def _refresh_category_filter(self) -> None:
        current = self.category_filter.currentText()
        categories = sorted({finding.category for finding in self.all_findings})
        with QSignalBlocker(self.category_filter):
            self.category_filter.clear()
            self.category_filter.addItems(["All", *categories])
            if current in categories:
                self.category_filter.setCurrentText(current)
        longest = max([len(item) for item in ["All", *categories]], default=3)
        self.category_filter.view().setMinimumWidth(max(190, min(320, 18 + longest * 8)))

    def apply_filters(self) -> None:
        if not hasattr(self, "severity_filter"):
            return
        severity = self.severity_filter.currentText()
        category = self.category_filter.currentText()
        evidence = self.evidence_filter.currentText()
        terms = self.search_edit.text().casefold().split()
        filtered: list[Finding] = []
        for finding in self.all_findings:
            finding.false_positive = self._finding_signature(finding) in self._false_positives
            if severity != "All" and finding.severity != severity:
                continue
            if category != "All" and finding.category != category:
                continue
            if evidence == "High confidence" and finding.confidence < 0.8:
                continue
            if evidence == "Evidence-backed" and finding.evidence_level in {"", "weak_pattern"}:
                continue
            if evidence == "Hide false positives" and finding.false_positive:
                continue
            if terms:
                text = f"{finding.title} {finding.category} {finding.file} {finding.detail}".casefold()
                if not all(term in text for term in terms):
                    continue
            filtered.append(finding)
        self.populate(filtered)

    def refresh_status(self) -> None:
        self.provider_label.setText(self._provider_status_text())
        ready = self.settings.provider != "local" and bool(self.settings.api_key())
        self.chat_btn.setEnabled(ready and not self.scanning)
        self.chat_btn.setVisible(ready)

    def _provider_status_text(self) -> str:
        provider = self.settings.provider
        if provider == "local":
            source = self._model_source()
            if self._local_model_ready(source):
                model_name = self.settings.model.strip() or source.name or "local model"
                return f"Local model · {model_name}"
            return "No AI provider configured"
        name = PROVIDER_LABELS.get(provider, provider.title())
        if not self.settings.api_key():
            return f"No {name} API key"
        model_name = self.settings.model.strip() or DEFAULT_MODELS.get(provider, "")
        return f"{name} · {model_name}"

    def _model_source(self) -> Path:
        source = Path(self.settings.local_model_dir)
        try:
            source = source.expanduser()
        except RuntimeError:
            pass
        return source if source.is_absolute() else ROOT / source

    @staticmethod
    def _local_model_ready(source: Path) -> bool:
        try:
            from mistral_scanner.ai import is_local_model_source_ready
            return is_local_model_source_ready(source, extract_archives=False)
        except (OSError, ValueError):
            return False

    @staticmethod
    def _format_ai_cycle_report(result) -> tuple[str, list[dict]]:
        cycles: list[dict] = []
        lines = ["AI Multi-Pass Cycle Log", ""]
        for stage in result.stages:
            scores = stage.scores or {}
            text = " ".join((stage.text or "").split())
            excerpt = text[:700] + ("..." if len(text) > 700 else "")
            row = {
                "cycle": stage.cycle,
                "stage": stage.stage,
                "provider": stage.provider,
                "model": stage.model,
                "cached": stage.cached,
                "tokens_used": stage.tokens_used,
                "improvement": stage.improvement,
                "scores": scores,
                "excerpt": excerpt,
            }
            cycles.append(row)
            lines.extend([
                f"Cycle {stage.cycle}: {stage.stage}",
                f"Provider: {stage.provider} / {stage.model}",
                f"Cached: {stage.cached}; tokens: {stage.tokens_used}; improvement: {stage.improvement}",
                "Scores: "
                + ", ".join(f"{key}={value}" for key, value in scores.items()),
                f"Found: {excerpt or 'No model text returned.'}",
                "",
            ])
        if not cycles:
            lines.append("No AI cycles were executed.")
        return "\n".join(lines).strip(), cycles

    def _open_pipeline_log(self) -> None:
        if self._pipeline_log is None:
            self._pipeline_log = PipelineLogDialog(self)
        self._pipeline_log.log_view.clear()
        if self._stage_log_lines:
            for line in self._stage_log_lines:
                self._pipeline_log.append(line, W_BTNTEXT)
        else:
            self._pipeline_log.append(
                "No loop events yet. Run a static or multi-pass scan to create cycle details.",
                W_GRAYED,
            )
        self._pipeline_log.show()
        self._pipeline_log.raise_()

    def _show_build_notice(self) -> None:
        if not getattr(sys, "frozen", False):
            return
        QMessageBox.information(
            self,
            "Why build this yourself?",
            "Developer says: I am too poor to afford a fancy code-signing certificate.\n\n"
            "So the clean trust path is: build Openmythos on your own machine, from the source you can read. "
            "That helps avoid downloading a mysterious unsigned EXE from the internet.\n\n"
            "For multi-pass AI analysis, download a Mistral-family model from "
            "https://mistral.ai/news/announcing-mistral-7b/ and put the extracted model files in models/mistral. "
            "You can also choose the full .tar, .tar.gz, or .tgz archive in Settings, and Openmythos will unpack it into its app cache. "
            "You can also select a hosted provider in Settings and enter its API key.\n\n"
            "If a company is testing this product: the developer is open to being rescued from the certificate-budget lifestyle. "
            "Job emails are welcome, and the inbox is waiting with suspiciously professional enthusiasm.\n\n"
            "Tiny legal note: local builds are still unsigned; Windows SmartScreen and macOS Gatekeeper may still complain. "
            "They are doing their job. Annoying, but fair.",
        )

    # -- Scan ------------------------------------------------------------------

    def browse(self) -> None:
        sel = QFileDialog.getExistingDirectory(
            self, "Select folder", self.folder_edit.text() or str(Path.home()))
        if sel:
            self.folder_edit.setText(sel)

    def browse_file(self) -> None:
        selected, _ = QFileDialog.getOpenFileName(
            self, "Select file", self.folder_edit.text() or str(Path.home()),
        )
        if selected:
            self.folder_edit.setText(selected)

    def start_scan(self) -> None:
        if self.scanning:
            return
        entered = self.folder_edit.text().strip()
        if not entered:
            self._show_status("Choose a file or folder to scan.")
            self.folder_edit.setFocus()
            return
        try:
            target = Path(entered).expanduser().resolve(strict=True)
            if not (target.is_file() or target.is_dir()):
                raise ValueError("Choose a regular file or folder.")
        except (OSError, RuntimeError, ValueError) as exc:
            self._show_status(str(exc))
            self.folder_edit.setFocus()
            return

        settings = deepcopy(self.settings) if self.use_ai.isChecked() else None
        if settings and settings.provider == "local":
            settings.local_model_dir = str(self._model_source())
        self.scanning = True
        self.stop_event.clear()
        self._stage_log_lines.clear()
        if self._pipeline_log:
            self._pipeline_log.log_view.clear()
        self._cycle_count = 0
        self.cycle_label.clear()
        self._set_scan_controls()
        self.stop_btn.setEnabled(True)
        self.progress.setRange(0, 0)
        self._show_status("Scanning files...")
        self.stage_label.setText("Static scan")
        threading.Thread(target=self._scan_worker, args=(target, settings), daemon=True).start()

    def stop_scan(self) -> None:
        if not self.scanning or self.stop_event.is_set():
            return
        self.stop_event.set()
        self.stop_btn.setEnabled(False)
        self.stage_label.setText("Stopping…")
        self._show_status("Stopping after the current operation…")

    def closeEvent(self, event) -> None:
        if self.scanning:
            self._close_after_scan = True
            self.stop_scan()
            event.ignore()
            return
        super().closeEvent(event)

    def _scan_worker(self, target: Path, settings: OpenmythosSettings | None) -> None:
        try:
            scan_result = scan_path_with_cycles(
                target, use_cache=True, only_changed=True, cancelled=self.stop_event.is_set,
            )
            findings = scan_result.findings
            static_cycles = [cycle.to_dict() for cycle in scan_result.cycles]
            analysis = static_cycle_report(scan_result.cycles)
        except ScanCancelled:
            self._q.put(("cancelled",))
            return
        except Exception as exc:
            self._q.put(("error", str(exc)))
            return

        self._q.put(("static_cycles", static_cycles, analysis))
        provider_name = "Static scan"
        ai_error = ""
        ai_cycles: list[dict] = []
        if settings and findings and not self.stop_event.is_set():
            try:
                result, model_name = self._review_findings(settings, findings)
                ai_report, ai_cycles = self._format_ai_cycle_report(result)
                self._q.put(("ai_cycles", ai_report))
                analysis += (
                    f"\n\n{'=' * 60}\n\n{result.final_text}\n\n"
                    f"{'=' * 60}\n\n{ai_report}\n\n"
                    f"Stopped  : {result.stopped_reason}\n"
                    f"Scores   : {result.final_scores}\n"
                    f"Tokens   : {result.total_tokens_used}"
                )
                provider_name = model_name
            except ScanCancelled:
                pass
            except Exception as exc:
                if not self.stop_event.is_set():
                    ai_error = f"AI review failed: {exc}"
                    analysis += f"\n\n{ai_error}"
        self._q.put(("done", CompletedScan(
            target, findings, analysis, static_cycles, ai_cycles,
            self.stop_event.is_set(), ai_error, provider_name,
        )))

    def _review_findings(self, settings: OpenmythosSettings, findings: list[Finding]):
        def progress(msg: str) -> None:
            if self.stop_event.is_set():
                raise ScanCancelled
            self._q.put(("stage", msg))

        if settings.provider == "local":
            if not self._local_model_ready(Path(settings.local_model_dir)):
                raise FileNotFoundError("Choose a local model folder, GGUF file, or archive in Settings.")
        elif not settings.api_key():
            name = PROVIDER_LABELS.get(settings.provider, settings.provider.title())
            raise ValueError(f"Enter a {name} API key in Settings.")
        provider = build_provider(settings)
        name = PROVIDER_LABELS.get(provider.name, provider.name.title())
        model_name = f"{name} / {provider.model}" if provider.model else name
        self._q.put(("status", f"Reviewing findings with {model_name}…"))
        if self.stop_event.is_set():
            raise ScanCancelled
        config = PipelineConfig(
            strategy=settings.strategy,
            max_cycles=settings.max_cycles,
            max_branches=settings.max_branches,
            quality_threshold=settings.quality_threshold,
            max_tokens=settings.pipeline_max_tokens,
            temperature=settings.pipeline_temperature,
        )
        pipeline = CognitivePipeline(provider, config, progress=progress)
        result = pipeline.run([finding.to_dict() for finding in findings])
        if self.stop_event.is_set():
            raise ScanCancelled
        return result, model_name

    def _drain_queue(self) -> None:
        try:
            while True:
                item = self._q.get_nowait()
                tag  = item[0]
                if tag == "status":
                    if not self.stop_event.is_set():
                        self._show_status(item[1])
                    line = f"[status] {item[1]}"
                    self._stage_log_lines.append(line)
                    if self._pipeline_log and self._pipeline_log.isVisible():
                        self._pipeline_log.append(line, W_GRAYED)
                elif tag == "stage":
                    msg = item[1]
                    if not self.stop_event.is_set():
                        self.stage_label.setText(msg)
                        self._show_status(f"Review: {msg}")
                    line = f"> {msg}"
                    self._stage_log_lines.append(line)
                    self._cycle_count += 1
                    self.cycle_label.setText(f"[Cycle {self._cycle_count}]")
                    if self._pipeline_log and self._pipeline_log.isVisible():
                        colour = W_ACTIVE if "Final" in msg else (W_GREEN if "Improve" in msg else W_BTNTEXT)
                        self._pipeline_log.append(line, colour)
                elif tag == "static_cycles":
                    cycles, report = item[1], item[2]
                    for cycle in cycles:
                        line = (
                            f"> Static cycle {cycle.get('cycle')}: {cycle.get('stage')} "
                            f"({cycle.get('findings_before')} -> {cycle.get('findings_after')}, added {cycle.get('added')})"
                        )
                        self._stage_log_lines.append(line)
                        for detail in cycle.get("details", [])[:6]:
                            self._stage_log_lines.append(f"  - {detail}")
                    self._cycle_count = max(self._cycle_count, len(cycles))
                    self.cycle_label.setText(f"[{self._cycle_count} cycles]")
                    if self._pipeline_log and self._pipeline_log.isVisible():
                        self._pipeline_log.append(report, W_BTNTEXT)
                elif tag == "ai_cycles":
                    report = item[1]
                    self._stage_log_lines.append(report)
                    if self._pipeline_log and self._pipeline_log.isVisible():
                        self._pipeline_log.append("\n" + report, W_ACTIVE)
                elif tag in {"error", "cancelled"}:
                    self._finish_scan()
                    self.cycle_label.clear()
                    if tag == "cancelled":
                        self.stage_label.setText("Stopped")
                        self._show_status("Scan stopped")
                    else:
                        self.stage_label.setText("Scan failed")
                        self._show_status("Scan failed")
                        if not self._close_after_scan:
                            QMessageBox.critical(self, "Scan failed", item[1])
                elif tag == "done":
                    self._show_completed_scan(item[1])
        except queue.Empty:
            pass

    def _show_completed_scan(self, result: CompletedScan) -> None:
        self.findings = self.all_findings = result.findings
        self._last_target = result.target
        self.analysis = result.analysis
        self._static_cycles = result.static_cycles
        self._ai_cycles = result.ai_cycles
        self._finish_scan()
        self._refresh_category_filter()
        self.apply_filters()
        outcome, colour = "Scan complete", W_GREEN
        if result.stopped:
            outcome, colour = "Stopped after static scan", W_GRAYED
        elif result.ai_error:
            outcome, colour = "Static scan complete · AI review failed", W_RED
            self._stage_log_lines.append(result.ai_error)
            if self._pipeline_log and self._pipeline_log.isVisible():
                self._pipeline_log.append(result.ai_error, W_RED)
        self._save_scan_history(result.target, result.findings, result.provider, outcome)
        counts = summarize_findings(result.findings)
        summary = f"{outcome} · {counts['total']} findings"
        self._show_status_with_counts(summary, counts)
        self.stage_label.setText(outcome)
        self._cycle_count = len(result.static_cycles) + len(result.ai_cycles)
        self.cycle_label.setText(f"{self._cycle_count} cycles")
        self._stage_log_lines.append(summary)
        if self._pipeline_log and self._pipeline_log.isVisible():
            self._pipeline_log.append(summary, colour)
        if not result.stopped:
            self.progress.setValue(1)
            self.progress.setAccessibleDescription(outcome)

    def _set_scan_controls(self) -> None:
        for control in (self.scan_btn, self.browse_btn, self.folder_edit, self.use_ai, self.settings_btn):
            control.setEnabled(not self.scanning)
        has_results = self._last_target is not None and not self.scanning
        self.export_btn.setEnabled(has_results)
        self.clear_btn.setEnabled(has_results)
        self.refresh_status()

    def _finish_scan(self) -> None:
        self.scanning = False
        self._set_scan_controls()
        self.stop_btn.setEnabled(False)
        self.progress.setRange(0, 1)
        self.progress.setValue(0)
        if self._close_after_scan:
            QTimer.singleShot(0, self.close)

    # -- Table -----------------------------------------------------------------

    def populate(self, findings: list[Finding]) -> None:
        previous = self.selected_finding()
        self.display_findings = findings
        SEV_BG: dict[str, QColor] = {
            "critical": QColor(0xFF, 0xCC, 0xCC),
            "high":     QColor(0xFF, 0xE0, 0xCC),
            "medium":   QColor(0xFF, 0xFA, 0xCC),
            "low":      C_WINDOW,
        }
        with QSignalBlocker(self.table):
            self.table.setSortingEnabled(False)
            self.table.clearSelection()
            self.table.clearContents()
            self.table.setRowCount(len(findings))
            selected_item = None
            for row, finding in enumerate(findings):
                values = (finding.severity, finding.category, finding.file, finding.line, finding.title)
                for column, value in enumerate(values):
                    item = QTableWidgetItem()
                    item.setData(Qt.ItemDataRole.DisplayRole, value)
                    item.setData(Qt.ItemDataRole.UserRole, row)
                    item.setFlags(item.flags() & ~Qt.ItemFlag.ItemIsEditable)
                    item.setBackground(SEV_BG.get(finding.severity.lower(), C_WINDOW))
                    item.setForeground(C_BTNTEXT)
                    self.table.setItem(row, column, item)
                    if finding is previous and column == 0:
                        selected_item = item
            self.table.setSortingEnabled(True)
            if selected_item is not None:
                self.table.setCurrentItem(selected_item)
        total = len(self.all_findings)
        count = len(findings)
        self.count_label.setText(f"{count} of {total} findings" if count < total else f"{count} findings")
        self.show_selected()

    def selected_finding(self) -> Finding | None:
        items = self.table.selectedItems()
        if not items:
            return None
        idx = items[0].data(Qt.ItemDataRole.UserRole)
        return self.display_findings[idx] if isinstance(idx, int) and 0 <= idx < len(self.display_findings) else None

    def show_selected(self) -> None:
        f = self.selected_finding()
        for button in (self.open_btn, self.copy_btn, self.fp_btn):
            button.setEnabled(f is not None)
        self.fp_btn.setText("Unmark false positive" if f and f.false_positive else "Mark false positive")
        if not f:
            self.detail.setPlainText(self.analysis or EMPTY_DETAILS)
            return
        lines = [
            f"{f.severity.upper()} | {f.category.upper()} | engine: {f.engine}",
            f"File : {f.file}  (line {f.line})",
            f"Title: {f.title}",
            f"Confidence: {f.confidence:.2f} | evidence: {f.evidence_level} | group: {f.dedupe_group} | occurrences: {f.occurrences}",
            f"Fix  : {f.suggestion}",
            f"Evid : {f.evidence}",
        ]
        if f.false_positive:
            lines.insert(1, "Marked false positive")
        if getattr(f, "code_context", None):
            lines += ["", "Source context:", f.code_context]
        self.detail.setPlainText("\n".join(lines))

    def open_detail(self) -> None:
        f = self.selected_finding()
        if f:
            FindingDetailDialog(self, f).exec()

    # -- Actions ---------------------------------------------------------------

    def open_settings(self) -> None:
        SettingsDialog(self).exec()

    def open_chat(self) -> None:
        if self.settings.provider == "local" or not self.settings.api_key():
            QMessageBox.critical(self, "Chat unavailable",
                "Choose a hosted provider and enter its API key in Settings to use Chat.")
            return
        ChatDialog(self).exec()

    def open_about(self) -> None:
        AboutDialog(self).exec()

    def open_file_location(self) -> None:
        finding = self.selected_finding()
        if not finding or self._last_target is None:
            QMessageBox.information(self, "No selection", "Select a finding first.")
            return
        base = self._last_target.parent if self._last_target.is_file() else self._last_target
        try:
            target = (base / finding.file).resolve(strict=True)
        except (OSError, RuntimeError, ValueError):
            self._show_status("The finding's file is no longer available.")
            return
        if not target.is_relative_to(base):
            self._show_status("The finding's path is outside the scanned project.")
            return
        folder = target if target.is_dir() else target.parent
        if not QDesktopServices.openUrl(QUrl.fromLocalFile(str(folder))):
            self._show_status(f"Could not open {folder}")

    def copy_finding(self) -> None:
        finding = self.selected_finding()
        if not finding:
            QMessageBox.information(self, "No selection", "Select a finding first.")
            return
        text = (
            f"{finding.severity.upper()} | {finding.category} | {finding.file}:{finding.line}\n"
            f"{finding.title}\n"
            f"Confidence: {finding.confidence:.2f} | Evidence: {finding.evidence_level} | Group: {finding.dedupe_group}\n"
            f"Detail: {finding.detail}\n"
            f"Evidence: {finding.evidence}\n"
            f"Fix: {finding.suggestion}"
        )
        QApplication.clipboard().setText(text)
        self._show_status("Finding copied")

    def mark_false_positive(self) -> None:
        finding = self.selected_finding()
        if not finding:
            QMessageBox.information(self, "No selection", "Select a finding first.")
            return
        sig = self._finding_signature(finding)
        marked = not finding.false_positive
        updated = self._false_positives | {sig} if marked else self._false_positives - {sig}
        try:
            self._write_json(self._false_positive_path(), sorted(updated))
        except OSError as exc:
            self._show_status(f"Could not save false-positive list: {exc}")
            return
        self._false_positives = updated
        self.apply_filters()
        self._show_status("Marked false positive" if marked else "Removed false-positive mark")

    def open_scan_history(self) -> None:
        path = self._history_path()
        try:
            history = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else []
        except (OSError, ValueError):
            history = []
        rows = []
        for item in history[:25] if isinstance(history, list) else []:
            if not isinstance(item, dict):
                continue
            counts = item.get("findings", {})
            if not isinstance(counts, dict):
                counts = {}
            rows.append(
                f"{item.get('target', '')}\n"
                f"  {item.get('provider', '')} · {item.get('outcome', 'Scan complete')}\n"
                f"  total={counts.get('total', 0)} critical={counts.get('critical', 0)} high={counts.get('high', 0)} medium={counts.get('medium', 0)} low={counts.get('low', 0)}"
            )
        QMessageBox.information(self, "Scan History", "\n\n".join(rows) if rows else "No scan history yet.")

    def export(self, suffix: str) -> None:
        if self._last_target is None or self.scanning:
            QMessageBox.information(self, "No report available", "Complete a scan before exporting.")
            return
        filters = {
            ".md":   "Markdown report (*.md)",
            ".html": "HTML report (*.html)",
            ".json": "JSON report (*.json)",
            ".txt":  "Text report (*.txt)",
            ".pdf":  "PDF report (*.pdf)",
            ".sarif": "SARIF report (*.sarif)",
        }
        path, _ = QFileDialog.getSaveFileName(
            self, "Export report",
            str(Path.home() / f"openmythos_report{suffix}"),
            filters.get(suffix, "Report (*)"),
        )
        if not path:
            return
        if not path.lower().endswith(suffix):
            path += suffix
        try:
            written = write_report(
                Path(path),
                self.all_findings,
                self._last_target,
                self.analysis,
                static_cycles=self._static_cycles,
                ai_cycles=self._ai_cycles,
            )
            self._show_status(f"Exported: {written}")
        except Exception as exc:
            QMessageBox.critical(self, "Export failed", str(exc))

    def clear(self) -> None:
        if self.scanning:
            return
        self.findings     = []
        self.all_findings = []
        self.display_findings = []
        self.analysis     = ""
        self._last_target = None
        self._static_cycles = []
        self._ai_cycles = []
        self._cycle_count = 0
        self._stage_log_lines.clear()
        if self._pipeline_log:
            self._pipeline_log.log_view.clear()
        self.table.setRowCount(0)
        self.show_selected()
        self.count_label.setText("")
        self._refresh_category_filter()
        self._set_scan_controls()
        self.stage_label.setText("")
        self.cycle_label.setText("")
        self.progress.setRange(0, 1)
        self.progress.setValue(0)
        self._show_status("Ready")
        self._status_bar.setSecondary("")


#  Entry point

def main() -> None:
    app = QApplication(sys.argv)
    app.setStyle("Windows")
    app.setStyleSheet(WIN97_QSS)
    app.setWindowIcon(app_icon())
    window = OpenmythosScannerGui()
    window.show()
    raise SystemExit(app.exec())


if __name__ == "__main__":
    main()

