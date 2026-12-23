"""Application icon for totalityX: crimson shield with the TX monogram.

Everything is drawn with QPainter as vector shapes, so the icon stays crisp at
any size (from 16 px in the taskbar to 256 px in Explorer). The same renderer
is used by the GUI (window icon), ``scripts/make_icon.py`` (.ico/.png) and tests.
"""
from __future__ import annotations

from PySide6.QtCore import QPointF, QRectF, Qt
from PySide6.QtGui import QColor, QImage, QLinearGradient, QPainter, QPainterPath, QPen

ICON_SIZES: tuple[int, ...] = (16, 20, 24, 32, 40, 48, 64, 128, 256)

_RED_LIGHT = QColor("#f23a45")
_RED_MID = QColor("#d51f2b")
_RED_DARK = QColor("#8c0f19")
_SHADOW = QColor(60, 0, 6, 36)


def _px(value: float, size: float) -> float:
    return value * size


def _shield_path(size: float, top: float = 0.085, shoulder: float = 0.855, shoulder_y: float = 0.20,
                 waist_y: float = 0.46, bottom: float = 0.915, cx: float = 0.5) -> QPainterPath:
    """Heraldic shield silhouette scaled to the 0..1 unit square."""
    half_w = shoulder - cx
    path = QPainterPath()
    path.moveTo(_px(cx, size), _px(top, size))
    path.lineTo(_px(shoulder, size), _px(shoulder_y, size))
    path.lineTo(_px(shoulder, size), _px(waist_y, size))
    path.cubicTo(
        _px(shoulder, size), _px(waist_y + (bottom - waist_y) * 0.47, size),
        _px(cx + half_w * 0.55, size), _px(bottom - (bottom - waist_y) * 0.12, size),
        _px(cx, size), _px(bottom, size),
    )
    path.cubicTo(
        _px(cx - half_w * 0.55, size), _px(bottom - (bottom - waist_y) * 0.12, size),
        _px(cx - half_w, size), _px(waist_y + (bottom - waist_y) * 0.47, size),
        _px(cx - half_w, size), _px(waist_y, size),
    )
    path.lineTo(_px(cx - half_w, size), _px(shoulder_y, size))
    path.closeSubpath()
    return path


def _t_path(size: float, x0: float, x1: float, y0: float, y1: float, thick: float) -> QPainterPath:
    """Geometric T with square (90°) corners: rectangular crossbar and stem."""
    cx = (x0 + x1) / 2
    stem = thick * 0.90
    bar = QPainterPath()
    bar.addRect(QRectF(_px(x0, size), _px(y0, size), _px(x1 - x0, size), _px(thick, size)))
    stem_path = QPainterPath()
    stem_path.addRect(QRectF(_px(cx - stem / 2, size), _px(y0, size), _px(stem, size), _px(y1 - y0, size)))
    return bar.united(stem_path)


def _x_path(size: float, x0: float, x1: float, y0: float, y1: float, thick: float) -> QPainterPath:
    """Geometric X with flat horizontal cuts at the ends."""
    path = QPainterPath()
    path.setFillRule(Qt.WindingFill)
    path.moveTo(_px(x0, size), _px(y0, size))
    path.lineTo(_px(x0 + thick, size), _px(y0, size))
    path.lineTo(_px(x1, size), _px(y1, size))
    path.lineTo(_px(x1 - thick, size), _px(y1, size))
    path.closeSubpath()
    path.moveTo(_px(x1, size), _px(y0, size))
    path.lineTo(_px(x1 - thick, size), _px(y0, size))
    path.lineTo(_px(x0, size), _px(y1, size))
    path.lineTo(_px(x0 + thick, size), _px(y1, size))
    path.closeSubpath()
    return path


def _monogram_gradient(size: float) -> QLinearGradient:
    grad = QLinearGradient(_px(0.24, size), _px(0.33, size), _px(0.77, size), _px(0.67, size))
    grad.setColorAt(0.0, QColor("#ffffff"))
    grad.setColorAt(0.45, QColor("#f2fbff"))
    grad.setColorAt(0.78, QColor("#c9f2ff"))
    grad.setColorAt(1.0, QColor("#82e5ff"))
    return grad


def render_icon(size: int) -> QImage:
    """Render the totalityX icon at ``size`` x ``size`` pixels (transparent background)."""
    s = int(size)
    if s < 8:
        raise ValueError("icon size must be at least 8 px")
    image = QImage(s, s, QImage.Format_ARGB32_Premultiplied)
    image.fill(Qt.transparent)
    painter = QPainter(image)
    painter.setRenderHint(QPainter.Antialiasing, True)

    # Soft drop shadow behind the shield.
    for grow, alpha in ((0.022, 30), (0.010, 46)):
        painter.setPen(Qt.NoPen)
        painter.setBrush(QColor(0, 0, 0, alpha))
        painter.drawPath(
            _shield_path(
                s, top=0.085 + grow, shoulder=0.855 + grow, shoulder_y=0.20 + grow * 0.6,
                bottom=0.915 + grow * 1.8,
            )
        )

    shield = _shield_path(s)
    grad = QLinearGradient(_px(0.2, s), _px(0.1, s), _px(0.8, s), _px(0.9, s))
    grad.setColorAt(0.0, _RED_LIGHT)
    grad.setColorAt(0.45, _RED_MID)
    grad.setColorAt(1.0, _RED_DARK)
    painter.setBrush(grad)
    painter.setPen(Qt.NoPen)
    painter.drawPath(shield)

    # Subtle glossy highlight along the top.
    painter.save()
    painter.setClipPath(shield)
    sheen = QLinearGradient(0, _px(0.08, s), 0, _px(0.55, s))
    sheen.setColorAt(0.0, QColor(255, 255, 255, 44))
    sheen.setColorAt(1.0, QColor(255, 255, 255, 0))
    painter.setPen(Qt.NoPen)
    painter.setBrush(sheen)
    painter.drawEllipse(QPointF(_px(0.5, s), _px(0.10, s)), _px(0.42, s), _px(0.50, s))
    painter.restore()

    # Light rim and a thin inset edge for depth.
    painter.setBrush(Qt.NoBrush)
    painter.setPen(QPen(QColor(255, 255, 255, 70), max(1.0, _px(0.012, s))))
    painter.drawPath(shield)
    painter.save()
    painter.translate(0, _px(0.004, s))
    painter.setPen(QPen(QColor(0, 0, 0, 70), max(1.0, _px(0.012, s))))
    painter.drawPath(_shield_path(s, top=0.119, shoulder=0.825, shoulder_y=0.218, waist_y=0.46, bottom=0.875))
    painter.restore()

    # TX monogram: square-cornered T + X, both in the same white -> icy-cyan gradient.
    x0, x1, y0, y1 = 0.245, 0.755, 0.345, 0.655
    total_w = x1 - x0
    gap = total_w * 0.085
    t_w = total_w * 0.375
    tx0, tx1 = x0, x0 + t_w
    xx0, xx1 = tx1 + gap, x1
    t_path = _t_path(s, tx0, tx1, y0, y1, 0.076)
    x_path = _x_path(s, xx0, xx1, y0, y1, 0.078)

    for dx, dy, alpha in ((0.012, 0.021, 34), (0.006, 0.011, 38)):
        painter.save()
        painter.translate(_px(dx, s), _px(dy, s))
        painter.setPen(Qt.NoPen)
        painter.setBrush(QColor(60, 0, 6, alpha))
        painter.drawPath(t_path)
        painter.drawPath(x_path)
        painter.restore()

    painter.setPen(Qt.NoPen)
    painter.setBrush(_monogram_gradient(s))
    painter.drawPath(t_path)
    painter.drawPath(x_path)
    painter.end()
    return image
