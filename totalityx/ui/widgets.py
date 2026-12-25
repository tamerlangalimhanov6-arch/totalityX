"""Reusable UI building blocks for totalityX pages."""
from __future__ import annotations

from typing import Callable

from PySide6.QtCore import Qt, QThread, QTimer, Signal, QSize
from PySide6.QtGui import QBrush, QColor, QFont, QIcon, QLinearGradient, QPainter, QPen, QPixmap
from PySide6.QtWidgets import (
    QAbstractItemView, QComboBox, QFrame, QGraphicsOpacityEffect, QHBoxLayout, QHeaderView, QLabel,
    QLineEdit, QMessageBox, QProgressBar, QPushButton, QScrollArea, QSizePolicy, QTableWidget,
    QTableWidgetItem, QVBoxLayout, QWidget,
)

from ..core.logger import get_logger

ui_log = get_logger("ui")

COLOR_OK = "#4ade80"
COLOR_WARN = "#fbbf24"
COLOR_BAD = "#f87171"
COLOR_MUTED = "#8b94aa"
COLOR_DIM = "#5f6880"
COLOR_INFO = "#7dd3fc"
COLOR_ACCENT = "#b3a4ff"


def ru_plural(n: int, one: str, few: str, many: str) -> str:
    """Russian plural form: ru_plural(3, 'ядра', 'ядра', 'ядер') → 'ядра'."""
    n = abs(int(n)) % 100
    if 11 <= n <= 19:
        return many
    n %= 10
    if n == 1:
        return one
    if 2 <= n <= 4:
        return few
    return many


# ---------------------------------------------------------------------------
# Background tasks
# ---------------------------------------------------------------------------

class Worker(QThread):
    done = Signal(object)
    failed = Signal(str)

    def __init__(self, fn: Callable, parent=None):
        super().__init__(parent)
        self._fn = fn

    def run(self):  # noqa: D401
        try:
            result = self._fn()
        except Exception as exc:  # noqa: BLE001
            ui_log.exception("Background task failed")
            self.failed.emit(str(exc) or exc.__class__.__name__)
        else:
            self.done.emit(result)


def run_task(owner, fn: Callable, on_done=None, on_error=None, on_finished=None, error_title: str = "Ошибка"):
    """Run `fn` in a background thread, deliver result on the UI thread."""
    workers = getattr(owner, "_tx_workers", None)
    if workers is None:
        workers = []
        owner._tx_workers = workers
    worker = Worker(fn, owner)
    workers.append(worker)
    state = {"finished": False}

    def finish():
        if state["finished"]:
            return
        state["finished"] = True
        if on_finished:
            try:
                on_finished()
            except Exception:  # noqa: BLE001
                ui_log.exception("on_finished callback failed")
        # The done/failed signal is emitted from the worker thread just before run() returns.
        # Wait for the QThread to actually finish so it is never removed from the tracking list
        # (and never destroyed with its owner) while still running.
        try:
            if worker.isRunning():
                worker.wait(1500)
        except RuntimeError:
            pass  # the worker was already deleted by Qt
        if worker in workers:
            workers.remove(worker)
        worker.deleteLater()

    def handle_done(result):
        try:
            if on_done:
                on_done(result)
        except Exception as exc:  # noqa: BLE001
            ui_log.exception("on_done callback failed")
            default_error(owner, str(exc), error_title)
        finally:
            finish()

    def handle_failed(message: str):
        try:
            if on_error:
                on_error(message)
            else:
                default_error(owner, message, error_title)
        finally:
            finish()

    worker.done.connect(handle_done)
    worker.failed.connect(handle_failed)
    worker.start()
    return worker


def default_error(parent, message: str, title: str = "Ошибка"):
    box = QMessageBox(parent)
    box.setIcon(QMessageBox.Critical)
    box.setWindowTitle(title)
    box.setText(message)
    box.exec()


def confirm(parent, title: str, text: str, ok_text: str = "Подтвердить", danger: bool = False,
            detail: str = "") -> bool:
    box = QMessageBox(parent)
    box.setIcon(QMessageBox.Warning if danger else QMessageBox.Question)
    box.setWindowTitle(title)
    box.setText(text)
    if detail:
        box.setInformativeText(detail)
    yes = box.addButton(ok_text, QMessageBox.AcceptRole)
    if danger:
        yes.setObjectName("dangerButton")
    no = box.addButton("Отмена", QMessageBox.RejectRole)
    box.setDefaultButton(no)
    box.exec()
    return box.clickedButton() is yes


def info(parent, title: str, text: str, detail: str = ""):
    box = QMessageBox(parent)
    box.setIcon(QMessageBox.Information)
    box.setWindowTitle(title)
    box.setText(text)
    if detail:
        box.setInformativeText(detail)
    box.addButton("OK", QMessageBox.AcceptRole)
    box.exec()


# ---------------------------------------------------------------------------
# Small widgets
# ---------------------------------------------------------------------------

def make_button(text: str, variant: str = "default", tip: str | None = None) -> QPushButton:
    btn = QPushButton(text)
    if variant != "default":
        btn.setProperty("variant", variant)
    if tip:
        btn.setToolTip(tip)
    btn.setCursor(Qt.PointingHandCursor)
    return btn


class Pill(QLabel):
    def __init__(self, text: str = "", tone: str = "muted", parent=None):
        super().__init__(text, parent)
        self.setObjectName("pill")
        self.setAlignment(Qt.AlignCenter)
        self.setSizePolicy(QSizePolicy.Maximum, QSizePolicy.Fixed)
        self.set_tone(tone)

    def set_tone(self, tone: str):
        self.setProperty("tone", tone)
        self.style().unpolish(self)
        self.style().polish(self)


class Card(QFrame):
    def __init__(self, title: str | None = None, subtitle: str | None = None, parent=None):
        super().__init__(parent)
        self.setObjectName("card")
        self.body = QVBoxLayout(self)
        self.body.setContentsMargins(18, 16, 18, 16)
        self.body.setSpacing(10)
        if title:
            self.title_label = QLabel(title)
            self.title_label.setObjectName("cardTitle")
            self.body.addWidget(self.title_label)
        if subtitle:
            sub = QLabel(subtitle)
            sub.setObjectName("cardSubtitle")
            sub.setWordWrap(True)
            self.body.addWidget(sub)

    def add(self, widget, stretch: int = 0):
        self.body.addWidget(widget, stretch)
        return widget

    def add_layout(self, layout, stretch: int = 0):
        self.body.addLayout(layout, stretch)
        return layout


class StatCard(QFrame):
    def __init__(self, label: str, value: str = "—", hint: str = "", parent=None):
        super().__init__(parent)
        self.setObjectName("statCard")
        lay = QVBoxLayout(self)
        lay.setContentsMargins(16, 14, 16, 14)
        lay.setSpacing(6)
        top = QHBoxLayout()
        top.setSpacing(6)
        self.label = QLabel(label)
        self.label.setObjectName("statLabel")
        top.addWidget(self.label)
        top.addStretch(1)
        self.pill = Pill("", "muted")
        self.pill.hide()
        top.addWidget(self.pill)
        lay.addLayout(top)
        self.value = QLabel(value)
        self.value.setObjectName("statValue")
        lay.addWidget(self.value)
        self.bar = QProgressBar()
        self.bar.setRange(0, 100)
        self.bar.setTextVisible(False)
        self.bar.setFixedHeight(6)
        lay.addWidget(self.bar)
        self.hint = QLabel(hint)
        self.hint.setObjectName("statHint")
        self.hint.setWordWrap(True)
        lay.addWidget(self.hint)
        self._set_bar_tone("accent")

    def _set_bar_tone(self, tone: str):
        self.bar.setProperty("tone", tone)
        self.bar.style().unpolish(self.bar)
        self.bar.style().polish(self.bar)

    def set_value(self, value: str, hint: str | None = None, percent: int | None = None,
                  tone: str | None = None, pill: tuple[str, str] | None = None):
        self.value.setText(value)
        if hint is not None:
            self.hint.setText(hint)
        if percent is not None:
            self.bar.setValue(max(0, min(100, int(percent))))
        if tone is not None:
            self._set_bar_tone(tone)
        if pill is not None:
            self.pill.setText(pill[0])
            self.pill.set_tone(pill[1])
            self.pill.setVisible(bool(pill[0]))
        elif pill is None and self.pill.isVisible() and value is not None and False:
            pass


class PageHeader(QWidget):
    def __init__(self, title: str, subtitle: str = "", parent=None):
        super().__init__(parent)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 6)
        lay.setSpacing(10)
        self.title_label = QLabel(title)
        self.title_label.setObjectName("pageTitle")
        lay.addWidget(self.title_label)
        row = QHBoxLayout()
        row.setSpacing(12)
        self.subtitle_label = QLabel(subtitle)
        self.subtitle_label.setObjectName("pageSubtitle")
        self.subtitle_label.setWordWrap(True)
        row.addWidget(self.subtitle_label, 1)
        self.actions = QHBoxLayout()
        self.actions.setSpacing(8)
        row.addLayout(self.actions)
        lay.addLayout(row)


def search_box(placeholder: str = "Поиск...") -> QLineEdit:
    box = QLineEdit()
    box.setPlaceholderText(placeholder)
    box.setClearButtonEnabled(True)
    box.setObjectName("searchBox")
    box.setMinimumWidth(220)
    return box


def hline() -> QFrame:
    line = QFrame()
    line.setObjectName("hline")
    line.setFixedHeight(1)
    return line


def field(label_text: str, widget: QWidget, hint: str = "") -> QWidget:
    wrapper = QWidget()
    lay = QVBoxLayout(wrapper)
    lay.setContentsMargins(0, 0, 0, 0)
    lay.setSpacing(5)
    lbl = QLabel(label_text)
    lbl.setObjectName("statLabel")
    lay.addWidget(lbl)
    lay.addWidget(widget)
    if hint:
        h = QLabel(hint)
        h.setObjectName("dim")
        h.setWordWrap(True)
        lay.addWidget(h)
    return wrapper


def make_scroll(page: QWidget) -> QScrollArea:
    area = QScrollArea()
    area.setWidgetResizable(True)
    area.setFrameShape(QFrame.NoFrame)
    area.setWidget(page)
    # On narrow logical screens (high-DPI scaling 150–200% or snapped quarters) some pages are
    # wider than the viewport: allow horizontal scrolling then instead of clipping the right side.
    area.setHorizontalScrollBarPolicy(Qt.ScrollBarAsNeeded)
    return area


def make_page_layout(widget: QWidget) -> QVBoxLayout:
    lay = QVBoxLayout(widget)
    lay.setContentsMargins(28, 24, 28, 28)
    lay.setSpacing(16)
    return lay


def make_app_icon(accent: str = "#7c5cff", size: int = 256) -> QIcon:
    """Application icon: crimson shield with the TX monogram.

    ``accent`` and ``size`` are kept for backwards compatibility with older callers; the icon has
    its own fixed palette and is rendered at every standard size so Windows picks a crisp frame.
    """
    from .icon import ICON_SIZES, render_icon

    icon = QIcon()
    for px_size in ICON_SIZES:
        icon.addPixmap(QPixmap.fromImage(render_icon(px_size)))
    return icon


# ---------------------------------------------------------------------------
# Tables
# ---------------------------------------------------------------------------

def make_table(headers: list[str], stretch_col: int | None = None, widths: dict[int, int] | None = None,
               min_height: int = 320, multi: bool = False, sortable: bool = False) -> QTableWidget:
    table = QTableWidget(0, len(headers))
    table.setHorizontalHeaderLabels(headers)
    table.verticalHeader().setVisible(False)
    table.verticalHeader().setDefaultSectionSize(36)
    table.verticalHeader().setSectionResizeMode(QHeaderView.Fixed)
    table.setSelectionBehavior(QAbstractItemView.SelectRows)
    table.setSelectionMode(QAbstractItemView.ExtendedSelection if multi else QAbstractItemView.SingleSelection)
    table.setEditTriggers(QAbstractItemView.NoEditTriggers)
    table.setShowGrid(False)
    table.setAlternatingRowColors(True)
    table.setWordWrap(False)
    table.setTextElideMode(Qt.ElideRight)
    table.setMinimumHeight(min_height)
    table.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Expanding)
    header = table.horizontalHeader()
    header.setHighlightSections(False)
    header.setDefaultAlignment(Qt.AlignLeft | Qt.AlignVCenter)
    header.setStretchLastSection(True)
    header.setSectionResizeMode(QHeaderView.Interactive)
    header.setMinimumSectionSize(40)
    if stretch_col is not None:
        header.setSectionResizeMode(stretch_col, QHeaderView.Stretch)
    if widths:
        for col, width in widths.items():
            table.setColumnWidth(col, width)
    table.setSortingEnabled(sortable)
    if sortable:
        table.horizontalHeader().setSortIndicatorShown(True)
    table.setContextMenuPolicy(Qt.CustomContextMenu)
    return table


def table_card(table: QTableWidget) -> QFrame:
    frame = QFrame()
    frame.setObjectName("tableCard")
    lay = QVBoxLayout(frame)
    lay.setContentsMargins(6, 6, 6, 6)
    lay.addWidget(table)
    return frame


def cell(text, color: str | None = None, data=None, bold: bool = False, tooltip: str | None = None,
         align=None) -> dict:
    return {"text": "" if text is None else str(text), "color": color, "data": data, "bold": bold,
            "tooltip": tooltip, "align": align}


def set_rows(table: QTableWidget, rows: list[list[dict]]):
    """Replace table contents. Each cell is a dict produced by `cell()` or a plain string."""
    sorting = table.isSortingEnabled()
    if sorting:
        table.setSortingEnabled(False)
    table.setUpdatesEnabled(False)
    try:
        table.clearContents()
        table.setRowCount(len(rows))
        for r, row in enumerate(rows):
            for c, spec in enumerate(row):
                if not isinstance(spec, dict):
                    spec = cell(spec)
                item = QTableWidgetItem(spec.get("text", ""))
                color = spec.get("color")
                if color:
                    item.setForeground(QColor(color))
                if spec.get("bold"):
                    font = item.font()
                    font.setBold(True)
                    item.setFont(font)
                if spec.get("data") is not None:
                    item.setData(Qt.UserRole, spec["data"])
                tip = spec.get("tooltip")
                if tip:
                    item.setToolTip(tip)
                align = spec.get("align")
                if align is not None:
                    item.setTextAlignment(align)
                table.setItem(r, c, item)
    finally:
        table.setUpdatesEnabled(True)
        if sorting:
            table.setSortingEnabled(True)


def selected_data(table: QTableWidget, column: int = 0):
    rows = table.selectionModel().selectedRows() if table.selectionModel() else []
    if not rows:
        return None
    row = rows[0].row()
    item = table.item(row, column)
    if item is None:
        return None
    return item.data(Qt.UserRole)


def selected_row(table: QTableWidget) -> int:
    rows = table.selectionModel().selectedRows() if table.selectionModel() else []
    return rows[0].row() if rows else -1


def select_row_by_data(table: QTableWidget, value, column: int = 0) -> bool:
    for r in range(table.rowCount()):
        item = table.item(r, column)
        if item is not None and item.data(Qt.UserRole) == value:
            table.selectRow(r)
            return True
    return False


def filter_table(table: QTableWidget, text: str, columns: list[int] | None = None):
    needle = (text or "").strip().lower()
    cols = columns if columns is not None else range(table.columnCount())
    for r in range(table.rowCount()):
        if not needle:
            table.setRowHidden(r, False)
            continue
        match = False
        for c in cols:
            item = table.item(r, c)
            if item is not None and needle in item.text().lower():
                match = True
                break
        table.setRowHidden(r, not match)


# ---------------------------------------------------------------------------
# Toast notifications
# ---------------------------------------------------------------------------

class Toast(QLabel):
    def __init__(self, parent: QWidget):
        super().__init__(parent)
        self.setObjectName("toast")
        self.setAlignment(Qt.AlignCenter)
        self.setWordWrap(False)
        self.hide()
        self._effect = QGraphicsOpacityEffect(self)
        self.setGraphicsEffect(self._effect)
        self._timer = QTimer(self)
        self._timer.setSingleShot(True)
        self._timer.timeout.connect(self.hide)

    def show_message(self, text: str, tone: str = "info", msec: int = 3400):
        self.setProperty("tone", tone)
        self.setText(text)
        self.style().unpolish(self)
        self.style().polish(self)
        self.adjustSize()
        self.reposition()
        self._effect.setOpacity(1.0)
        self.show()
        self.raise_()
        self._timer.start(msec)

    def reposition(self):
        parent = self.parentWidget()
        if not parent:
            return
        self.adjustSize()
        x = max(12, parent.width() - self.width() - 28)
        y = max(12, parent.height() - self.height() - 24)
        self.move(x, y)
