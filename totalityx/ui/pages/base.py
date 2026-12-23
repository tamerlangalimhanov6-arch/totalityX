"""Common base class and helpers for pages."""
from __future__ import annotations

import time

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QHBoxLayout, QLabel, QVBoxLayout, QWidget

from ..widgets import make_scroll, run_task


def clear_layout(layout):
    while layout.count():
        item = layout.takeAt(0)
        widget = item.widget()
        if widget is not None:
            widget.deleteLater()
        else:
            child = item.layout()
            if child is not None:
                clear_layout(child)


class BasePage(QWidget):
    title = ""
    subtitle = ""

    def __init__(self, main):
        super().__init__()
        self.main = main
        self._loaded = False
        self._loading = False
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)
        self.content = QWidget()
        self.lay = QVBoxLayout(self.content)
        self.lay.setContentsMargins(28, 24, 28, 28)
        self.lay.setSpacing(16)
        outer.addWidget(make_scroll(self.content))

    # -- lifecycle ---------------------------------------------------------
    def on_show(self):
        if not self._loaded and not self._loading:
            self.reload()

    def reload(self):
        self._loaded = True

    # -- helpers -----------------------------------------------------------
    def notify(self, text: str, tone: str = "ok"):
        self.main.notify(text, tone)

    def run(self, fn, on_done=None, on_error=None, on_finished=None, error_title: str = "Ошибка"):
        self._loading = True

        def finish():
            self._loading = False
            if on_finished:
                on_finished()

        return run_task(self, fn, on_done=on_done, on_error=on_error, on_finished=finish,
                        error_title=error_title)

    def shutdown(self, timeout_ms: int = 5000):
        """Wait for this page's background workers so none are destroyed while still running."""
        deadline = time.monotonic() + max(0, timeout_ms) / 1000.0
        for worker in list(getattr(self, "_tx_workers", [])):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            try:
                if worker.isRunning():
                    worker.wait(int(remaining * 1000) + 1)
            except RuntimeError:
                pass  # the worker was already deleted by Qt

    def tool_row(self, *widgets, spacing: int = 8) -> QWidget:
        row = QWidget()
        lay = QHBoxLayout(row)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(spacing)
        for w in widgets:
            if w is None:
                lay.addStretch(1)
            elif isinstance(w, QWidget):
                lay.addWidget(w)
            else:
                lay.addLayout(w)
        return row


def kv_row(key: str, value_widget_or_text, wrap: bool = True) -> QWidget:
    row = QWidget()
    lay = QHBoxLayout(row)
    lay.setContentsMargins(0, 3, 0, 3)
    lay.setSpacing(12)
    key_label = QLabel(key)
    key_label.setObjectName("muted")
    key_label.setFixedWidth(170)
    key_label.setAlignment(Qt.AlignLeft | Qt.AlignTop)
    lay.addWidget(key_label)
    if isinstance(value_widget_or_text, QWidget):
        lay.addWidget(value_widget_or_text, 1)
    else:
        val = QLabel(str(value_widget_or_text))
        val.setWordWrap(wrap)
        val.setTextInteractionFlags(Qt.TextSelectableByMouse)
        lay.addWidget(val, 1)
    return row
