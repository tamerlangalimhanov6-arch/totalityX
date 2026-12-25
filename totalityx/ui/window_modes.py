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


def adaptive_minimum_size(available: QRect) -> tuple[int, int]:
    """Minimum window size that never exceeds the available area.

    On small or high-DPI logical screens (e.g. 1920×1080 at 150–200% scaling the work area is
    only 1280×680 or 960×500 logical pixels) the fixed 1120×720 minimum would push the window
    past the screen edges, so it is lowered to the work-area size.
    """
    return (
        min(NORMAL_MIN_WIDTH, max(1, available.width())),
        min(NORMAL_MIN_HEIGHT, max(1, available.height())),
    )


def windowed_client_rect(mode: str, available: QRect,
                         margins: tuple[int, int, int, int] = (0, 0, 0, 0)) -> tuple[QRect, tuple[int, int]]:
    """Client rectangle and adaptive minimum size for a centered windowed preset.

    ``margins`` is the native frame thickness ``(left, top, right, bottom)`` around the client
    area.  The outer frame (client + margins) is centered in ``available``; if it does not fit
    (small or high-DPI logical screen), it is clamped to the work area and the client area is
    reduced by the frame margins, so the title bar and borders stay on screen.
    """
    left, top, right, bottom = (max(0, int(m)) for m in margins)
    target = windowed_rect(mode, available)
    outer_w = min(target.width() + left + right, available.width())
    outer_h = min(target.height() + top + bottom, available.height())
    client_w = max(1, outer_w - left - right)
    client_h = max(1, outer_h - top - bottom)
    x = available.x() + (available.width() - outer_w) // 2 + left
    y = available.y() + (available.height() - outer_h) // 2 + top
    client = QRect(x, y, client_w, client_h)
    return client, (min(NORMAL_MIN_WIDTH, client_w), min(NORMAL_MIN_HEIGHT, client_h))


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
