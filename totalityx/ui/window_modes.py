"""Window size/position presets: labels, geometry helpers and primary-screen lookup."""
from __future__ import annotations

from PySide6.QtCore import QRect
from PySide6.QtWidgets import QApplication

NORMAL_WIDTH = 1380
NORMAL_HEIGHT = 890
COMPACT_WIDTH = 1150
COMPACT_HEIGHT = 740
NORMAL_MIN_WIDTH = 1120
NORMAL_MIN_HEIGHT = 720

SNAP_MODES: tuple[str, ...] = (
    "left", "right", "top", "bottom",
    "top_left", "top_right", "bottom_left", "bottom_right",
)

WINDOW_MODE_LABELS: dict[str, str] = {
    "normal": "Обычное окно",
    "compact": "Компактное окно",
    "maximized": "Во весь экран (развёрнутое окно)",
    "fullscreen": "Полный экран (без рамок)",
    "left": "Половина экрана — слева",
    "right": "Половина экрана — справа",
    "top": "Половина экрана — сверху",
    "bottom": "Половина экрана — снизу",
    "top_left": "Четверть экрана — верхняя левая",
    "top_right": "Четверть экрана — верхняя правая",
    "bottom_left": "Четверть экрана — нижняя левая",
    "bottom_right": "Четверть экрана — нижняя правая",
}

WINDOW_MODE_HINTS: dict[str, str] = {
    "normal": "Обычное окно 1380×890 по центру основного монитора; размер можно менять вручную.",
    "compact": "Компактное обычное окно 1150×740 по центру основного монитора — меньше стандартного 1380×890; размер можно менять вручную.",
    "maximized": "Развёрнутое окно Windows: с заголовком и видимой панелью задач.",
    "fullscreen": "Окно занимает весь монитор без рамки и панели задач.",
    "left": "Левая половина рабочей области основного монитора (без панели задач).",
    "right": "Правая половина рабочей области основного монитора (без панели задач).",
    "top": "Верхняя половина рабочей области основного монитора (без панели задач).",
    "bottom": "Нижняя половина рабочей области основного монитора (без панели задач).",
    "top_left": "Верхняя левая четверть рабочей области основного монитора.",
    "top_right": "Верхняя правая четверть рабочей области основного монитора.",
    "bottom_left": "Нижняя левая четверть рабочей области основного монитора.",
    "bottom_right": "Нижняя правая четверть рабочей области основного монитора.",
}


def primary_available_geometry() -> QRect:
    """Working area of the primary monitor (without taskbar); safe fallback for headless runs."""
    app = QApplication.instance()
    screen = app.primaryScreen() if app is not None else None
    if screen is not None:
        rect = screen.availableGeometry()
        if rect.isValid() and rect.width() > 0 and rect.height() > 0:
            return rect
    return QRect(0, 0, 1920, 1040)


def _centered_rect(width: int, height: int, available: QRect) -> QRect:
    width = min(width, available.width())
    height = min(height, available.height())
    x = available.x() + (available.width() - width) // 2
    y = available.y() + (available.height() - height) // 2
    return QRect(x, y, width, height)


def normal_rect(available: QRect) -> QRect:
    """Centered normal window rectangle fitted to the available primary-screen area."""
    return _centered_rect(NORMAL_WIDTH, NORMAL_HEIGHT, available)


def compact_rect(available: QRect) -> QRect:
    """Centered compact (slightly smaller than normal) window rectangle."""
    return _centered_rect(COMPACT_WIDTH, COMPACT_HEIGHT, available)


def windowed_rect(mode: str, available: QRect) -> QRect:
    """Rectangle for centered windowed presets ('normal' or 'compact')."""
    if mode == "compact":
        return compact_rect(available)
    return normal_rect(available)


def snap_rect(mode: str, available: QRect) -> QRect:
    """Rectangle of a half/quarter preset inside the available primary-screen area."""
    if mode not in SNAP_MODES:
        raise ValueError(f"unsupported snap mode: {mode!r}")
    x, y = available.x(), available.y()
    width, height = available.width(), available.height()
    mid_x = width // 2
    mid_y = height // 2
    if mode == "left":
        return QRect(x, y, mid_x, height)
    if mode == "right":
        return QRect(x + mid_x, y, width - mid_x, height)
    if mode == "top":
        return QRect(x, y, width, mid_y)
    if mode == "bottom":
        return QRect(x, y + mid_y, width, height - mid_y)
    if mode == "top_left":
        return QRect(x, y, mid_x, mid_y)
    if mode == "top_right":
        return QRect(x + mid_x, y, width - mid_x, mid_y)
    if mode == "bottom_left":
        return QRect(x, y + mid_y, mid_x, height - mid_y)
    return QRect(x + mid_x, y + mid_y, width - mid_x, height - mid_y)  # bottom_right
